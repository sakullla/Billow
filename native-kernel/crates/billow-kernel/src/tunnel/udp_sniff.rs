//! Bounded read-ahead for new UDP flows eligible for QUIC domain sniffing.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

use crate::engine::SessionContext;
use crate::rules::Target;
use crate::sniff::quic::{InitialInspection, InitialSniffer};

use super::{UdpFlowKey, UdpIn};

const WAIT: Duration = Duration::from_secs(3);
const MAX_PENDING_FLOWS: usize = 8;
const MAX_PENDING_BYTES: usize = 256 * 1024;
const MAX_FLOW_BYTES: usize = 96 * 1024;
const MAX_FLOW_DATAGRAMS: usize = 64;

#[derive(Clone)]
pub(super) struct SniffedName {
    pub host: String,
    pub rewrite: bool,
}

#[derive(Clone)]
pub(super) struct OriginalTarget {
    host: String,
    ip: Option<IpAddr>,
}

impl OriginalTarget {
    pub(super) fn matches(&self, target: &Target) -> bool {
        self.ip == target.ip && self.host == target.host
    }
}

struct Pending {
    deadline: Instant,
    decoder: InitialSniffer,
    datagrams: Vec<UdpIn>,
    bytes: usize,
}

enum State {
    Pending(Box<Pending>),
    Ready(Option<SniffedName>),
}

struct Flow {
    original: OriginalTarget,
    state: State,
}

pub(super) struct Ready {
    pub buffered: Vec<UdpIn>,
    pub current: UdpIn,
    pub sniffed: Option<SniffedName>,
}

pub(super) struct TimedOut {
    pub original: OriginalTarget,
    pub datagrams: Vec<UdpIn>,
}

#[derive(Default)]
pub(super) struct UdpSniffs {
    flows: HashMap<UdpFlowKey, Flow>,
    pending_flows: usize,
    pending_bytes: usize,
    next: Option<Instant>,
}

impl UdpSniffs {
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.next.filter(|_| self.pending_flows != 0)
    }

    pub(super) fn mapping_changed(&self, key: UdpFlowKey, target: &Target) -> bool {
        self.flows
            .get(&key)
            .is_some_and(|flow| !flow.original.matches(target))
    }

    pub(super) fn receive(
        &mut self,
        session: &SessionContext,
        target: &Target,
        datagram: UdpIn,
        new_flow: bool,
        now: Instant,
    ) -> Option<Ready> {
        let sniffer = &session.runtime.config.sniffer;
        let flow = match self.flows.entry(datagram.key()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry)
                if new_flow
                    && self.pending_flows < MAX_PENDING_FLOWS
                    && datagram
                        .payload
                        .first()
                        .is_some_and(|flags| flags & 0xc0 == 0xc0)
                    && sniffer.wants_tun_quic(datagram.src, datagram.dst) =>
            {
                let deadline = now + WAIT;
                self.next = Some(self.next.map_or(deadline, |next| next.min(deadline)));
                self.pending_flows += 1;
                entry.insert(Flow {
                    original: OriginalTarget {
                        host: target.host.clone(),
                        ip: target.ip,
                    },
                    state: State::Pending(Box::new(Pending {
                        deadline,
                        decoder: InitialSniffer::default(),
                        datagrams: Vec::new(),
                        bytes: 0,
                    })),
                })
            }
            _ => {
                return Some(Ready {
                    buffered: Vec::new(),
                    current: datagram,
                    sniffed: None,
                })
            }
        };
        let pending = match &mut flow.state {
            State::Ready(sniffed) => {
                return Some(Ready {
                    buffered: Vec::new(),
                    current: datagram,
                    sniffed: sniffed.clone(),
                })
            }
            State::Pending(pending) => pending,
        };

        let inspection = if now < pending.deadline {
            pending.decoder.inspect(&datagram.payload)
        } else {
            InitialInspection::Stop
        };
        let sniffed = match inspection {
            InitialInspection::Pending => {
                let bytes = datagram.payload.capacity();
                if pending.bytes + bytes <= MAX_FLOW_BYTES
                    && self.pending_bytes + bytes <= MAX_PENDING_BYTES
                    && pending.datagrams.len() < MAX_FLOW_DATAGRAMS
                {
                    pending.bytes += bytes;
                    self.pending_bytes += bytes;
                    pending.datagrams.push(datagram);
                    return None;
                }
                None // Fall back to the original route when read-ahead is full.
            }
            InitialInspection::Host(host) => sniffer
                .quic_rewrite(&host, &session.runtime.rules)
                .map(|rewrite| SniffedName { host, rewrite }),
            InitialInspection::Stop => None,
        };

        self.pending_flows -= 1;
        self.pending_bytes -= pending.bytes;
        if self.pending_flows == 0 {
            self.next = None;
        }
        let buffered = std::mem::take(&mut pending.datagrams);
        flow.state = State::Ready(sniffed.clone());
        Some(Ready {
            buffered,
            current: datagram,
            sniffed,
        })
    }

    pub(super) fn expired(&mut self, now: Instant) -> Vec<TimedOut> {
        if self.next_deadline().is_none_or(|deadline| deadline > now) {
            return Vec::new();
        }
        let mut expired = Vec::new();
        self.next = None;
        for flow in self.flows.values_mut() {
            let State::Pending(pending) = &mut flow.state else {
                continue;
            };
            if pending.deadline > now {
                self.next = Some(
                    self.next
                        .map_or(pending.deadline, |next| next.min(pending.deadline)),
                );
                continue;
            }
            self.pending_flows -= 1;
            self.pending_bytes -= pending.bytes;
            if self.pending_flows == 0 {
                self.next = None;
            }
            expired.push(TimedOut {
                original: flow.original.clone(),
                datagrams: std::mem::take(&mut pending.datagrams),
            });
            flow.state = State::Ready(None);
        }
        expired
    }

    pub(super) fn discard(&mut self, key: UdpFlowKey) -> usize {
        if let Some(Flow {
            state: State::Pending(pending),
            ..
        }) = self.flows.remove(&key)
        {
            self.pending_flows -= 1;
            self.pending_bytes -= pending.bytes;
            return pending.datagrams.len();
        }
        0
    }

    pub(super) fn retain(&mut self, mut is_live: impl FnMut(&UdpFlowKey) -> bool) -> usize {
        let mut dropped = 0;
        self.flows.retain(|key, flow| {
            let keep = is_live(key);
            if let (false, State::Pending(pending)) = (keep, &flow.state) {
                self.pending_flows -= 1;
                self.pending_bytes -= pending.bytes;
                dropped += pending.datagrams.len();
            }
            keep
        });
        if self.pending_flows == 0 {
            self.next = None;
        }
        dropped
    }
}
