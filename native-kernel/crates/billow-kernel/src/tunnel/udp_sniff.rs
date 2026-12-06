//! Bounded read-ahead for new UDP flows eligible for QUIC domain sniffing.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::engine::SessionContext;
use crate::rules::Target;
use crate::sniff::quic::{InitialInspection, InitialSniffer};

use super::{UdpFlowKey, UdpIn};

const WAIT: Duration = Duration::from_secs(3);
const MAX_PENDING_FLOWS: usize = 8;
const MAX_PENDING_BYTES: usize = 256 * 1024;
const MAX_FLOW_BYTES: usize = 96 * 1024;
pub(super) const MAX_FLOW_DATAGRAMS: usize = 64;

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

/// Queue permits stay with the payload through sniffing, activation and replay.
pub(crate) struct QueueReservation {
    _global_bytes: OwnedSemaphorePermit,
    _global_datagrams: OwnedSemaphorePermit,
    _flow_bytes: OwnedSemaphorePermit,
    _flow_datagrams: OwnedSemaphorePermit,
}

pub(super) struct QueueBudget {
    global_bytes: Arc<Semaphore>,
    global_datagrams: Arc<Semaphore>,
    flow_bytes: Arc<Semaphore>,
    flow_datagrams: Arc<Semaphore>,
}

impl QueueBudget {
    fn new(global_bytes: Arc<Semaphore>, global_datagrams: Arc<Semaphore>) -> Self {
        Self {
            global_bytes,
            global_datagrams,
            flow_bytes: Arc::new(Semaphore::new(MAX_FLOW_BYTES)),
            flow_datagrams: Arc::new(Semaphore::new(MAX_FLOW_DATAGRAMS)),
        }
    }

    pub(super) fn buffer(&self, mut datagram: UdpIn) -> Option<UdpIn> {
        let count = datagram.payload.capacity() as u32;
        let global_bytes = self
            .global_bytes
            .clone()
            .try_acquire_many_owned(count)
            .ok()?;
        let global_datagrams = self.global_datagrams.clone().try_acquire_owned().ok()?;
        let flow_bytes = self.flow_bytes.clone().try_acquire_many_owned(count).ok()?;
        let flow_datagrams = self.flow_datagrams.clone().try_acquire_owned().ok()?;
        datagram.reservation = Some(QueueReservation {
            _global_bytes: global_bytes,
            _global_datagrams: global_datagrams,
            _flow_bytes: flow_bytes,
            _flow_datagrams: flow_datagrams,
        });
        Some(datagram)
    }
}

struct Pending {
    deadline: Instant,
    decoder: InitialSniffer,
    activation: Activation,
}

struct Flow {
    original: OriginalTarget,
    pending: Option<Box<Pending>>,
}

pub(super) struct Activation {
    pub budget: QueueBudget,
    pub slot: OwnedSemaphorePermit,
    pub datagrams: Vec<UdpIn>,
    pub sniffed: Option<SniffedName>,
    pub dropped: usize,
}

pub(super) struct TimedOut {
    pub original: OriginalTarget,
    pub activation: Activation,
}

pub(super) enum Receive {
    Pending,
    Plain(UdpIn),
    Activate(Activation),
}

pub(super) struct UdpSniffs {
    flows: HashMap<UdpFlowKey, Flow>,
    slots: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    datagrams: Arc<Semaphore>,
    next: Option<Instant>,
}

impl Default for UdpSniffs {
    fn default() -> Self {
        Self {
            flows: HashMap::new(),
            slots: Arc::new(Semaphore::new(MAX_PENDING_FLOWS)),
            bytes: Arc::new(Semaphore::new(MAX_PENDING_BYTES)),
            datagrams: Arc::new(Semaphore::new(MAX_PENDING_FLOWS * MAX_FLOW_DATAGRAMS)),
            next: None,
        }
    }
}

impl UdpSniffs {
    pub(super) fn queue_budget(&self) -> QueueBudget {
        QueueBudget::new(self.bytes.clone(), self.datagrams.clone())
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.next
    }

    pub(super) fn receive(
        &mut self,
        session: &SessionContext,
        target: &Target,
        datagram: UdpIn,
        new_flow: bool,
        now: Instant,
    ) -> Receive {
        let sniffer = &session.runtime.config.sniffer;
        let flow = match self.flows.entry(datagram.key()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry)
                if new_flow && session.runtime.sniffing()
                    && datagram
                        .payload
                        .first()
                        .is_some_and(|flags| flags & 0xc0 == 0xc0)
                    && sniffer.wants_quic("", datagram.src.ip(), Some(datagram.dst.ip()), datagram.dst.port(), &session.runtime.rules) =>
            {
                let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                    return Receive::Plain(datagram);
                };
                let deadline = now + WAIT;
                self.next = Some(self.next.map_or(deadline, |next| next.min(deadline)));
                entry.insert(Flow {
                    original: OriginalTarget {
                        host: target.host.clone(),
                        ip: target.ip,
                    },
                    pending: Some(Box::new(Pending {
                        deadline,
                        decoder: InitialSniffer::default(),
                        activation: Activation {
                            budget: QueueBudget::new(self.bytes.clone(), self.datagrams.clone()),
                            slot,
                            datagrams: Vec::new(),
                            sniffed: None,
                            dropped: 0,
                        },
                    })),
                })
            }
            _ => return Receive::Plain(datagram),
        };
        let Some(pending) = &mut flow.pending else {
            return Receive::Plain(datagram);
        };
        let inspection = if now < pending.deadline {
            pending.decoder.inspect(&datagram.payload)
        } else {
            InitialInspection::Stop
        };
        let need_more = matches!(inspection, InitialInspection::Pending);
        let sniffed = match inspection {
            InitialInspection::Host(host) => sniffer
                .quic_rewrite(&host, &session.runtime.rules)
                .map(|rewrite| SniffedName { host, rewrite }),
            _ => None,
        };
        if !need_more && pending.activation.datagrams.is_empty() && sniffed.is_none() {
            flow.pending = None;
            return Receive::Plain(datagram);
        }
        let buffered = pending.activation.budget.buffer(datagram);
        if let Some(buffered) = buffered {
            pending.activation.datagrams.push(buffered);
            if need_more {
                return Receive::Pending;
            }
        } else {
            pending.activation.dropped += 1;
        }
        let Pending { mut activation, .. } = *flow.pending.take().expect("pending above");
        activation.sniffed = sniffed;
        Receive::Activate(activation)
    }

    pub(super) fn expired(&mut self, now: Instant) -> Vec<TimedOut> {
        if self.next.is_none_or(|deadline| deadline > now) {
            return Vec::new();
        }
        let mut expired = Vec::new();
        self.next = None;
        for flow in self.flows.values_mut() {
            let Some(pending) = &flow.pending else {
                continue;
            };
            if pending.deadline > now {
                self.next = Some(
                    self.next
                        .map_or(pending.deadline, |next| next.min(pending.deadline)),
                );
                continue;
            }
            let Pending { activation, .. } = *flow.pending.take().expect("pending above");
            expired.push(TimedOut {
                original: flow.original.clone(),
                activation,
            });
        }
        expired
    }

    pub(super) fn discard(&mut self, key: UdpFlowKey) -> usize {
        self.flows
            .remove(&key)
            .and_then(|flow| flow.pending)
            .map_or(0, |pending| pending.activation.datagrams.len())
    }

    pub(super) fn retain(&mut self, mut is_live: impl FnMut(&UdpFlowKey) -> bool) -> usize {
        let mut dropped = 0;
        self.flows.retain(|key, flow| {
            let keep = is_live(key);
            if !keep {
                dropped += flow
                    .pending
                    .as_ref()
                    .map_or(0, |pending| pending.activation.datagrams.len());
            }
            keep
        });
        if self.flows.is_empty() {
            self.next = None;
        }
        dropped
    }
}
