//! Read ahead only for eligible QUIC destinations. Each destination waits
//! independently so a fragmented handshake cannot block other UDP traffic on
//! the same association. Permits cover buffered packets through replay.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::outbound::Target;
use crate::sniff::quic::{InitialInspection, InitialSniffer};
use crate::sniff::quic_header::LongHeader;

use super::{SessionContext, UdpSource};

const WAIT: Duration = Duration::from_secs(3);
const MAX_PENDING_FLOWS: usize = 32;
const MAX_PENDING_BYTES: usize = 256 * 1024;
pub(super) const MAX_FLOW_DATAGRAMS: usize = 8;

pub(super) struct Budget {
    flows: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            flows: Arc::new(Semaphore::new(MAX_PENDING_FLOWS)),
            bytes: Arc::new(Semaphore::new(MAX_PENDING_BYTES)),
        }
    }
}

pub(super) struct Name {
    pub host: String,
    pub rewrite: bool,
}

pub(super) struct Buffered {
    pub wire: Vec<u8>,
    pub source: SocketAddr,
    reservation: OwnedSemaphorePermit,
}

struct Pending {
    decoder: InitialSniffer,
    expires: Instant,
    packets: Vec<Buffered>,
    _slot: OwnedSemaphorePermit,
}

#[derive(Default)]
pub(super) struct Sniffs {
    pending: HashMap<Target, Pending>,
    ready: VecDeque<(Buffered, Option<Arc<Name>>)>,
}

pub(super) enum Incoming<'a> {
    Wire(Cow<'a, [u8]>, SocketAddr),
    Replay(Buffered, Option<Arc<Name>>),
}

pub(super) enum Outcome {
    Route(Option<Name>),
    Queued,
}

impl Sniffs {
    pub async fn recv<'a>(
        &mut self,
        source: &mut UdpSource,
        scratch: &'a mut Vec<u8>,
    ) -> std::io::Result<Incoming<'a>> {
        if let Some((packet, name)) = self.ready.pop_front() {
            return Ok(Incoming::Replay(packet, name));
        }
        if let Some(deadline) = self.pending.values().map(|flow| flow.expires).min() {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => {
                    let now = Instant::now();
                    self.pending.retain(|_, flow| {
                        if flow.expires > now { return true; }
                        self.ready.extend(flow.packets.drain(..).map(|packet| (packet, None)));
                        false
                    });
                    let (packet, name) = self.ready.pop_front().expect("an expired flow held a packet");
                    Ok(Incoming::Replay(packet, name))
                }
                result = source.recv(scratch) => {
                    result.map(|(packet, peer)| Incoming::Wire(packet, peer))
                }
            }
        } else {
            source
                .recv(scratch)
                .await
                .map(|(packet, peer)| Incoming::Wire(packet, peer))
        }
    }

    pub fn inspect(
        &mut self,
        context: &SessionContext,
        target: &Target,
        peer: SocketAddr,
        wire: &[u8],
        payload: &[u8],
    ) -> Outcome {
        let sniffer = &context.runtime.config.sniffer;
        let rules = &context.runtime.rules;
        let classify = |inspection| match inspection {
            InitialInspection::Host(host) => sniffer
                .quic_rewrite(&host, rules)
                .map(|rewrite| Name { host, rewrite }),
            _ => None,
        };
        let buffer = |budget: &Budget| {
            let reservation = budget
                .bytes
                .clone()
                .try_acquire_many_owned(wire.len() as u32)
                .ok()?;
            Some(Buffered {
                wire: wire.to_vec(),
                source: peer,
                reservation,
            })
        };
        if let Some(flow) = self.pending.get_mut(target) {
            let inspection = flow.decoder.inspect(payload);
            let budget = context
                .counters
                .udp_sniff_budget
                .get_or_init(Budget::default);
            if let Some(packet) = buffer(budget) {
                flow.packets.push(packet);
                if flow.packets.len() < MAX_FLOW_DATAGRAMS
                    && inspection == InitialInspection::Pending
                {
                    return Outcome::Queued;
                }
            }
            let name = classify(inspection).map(Arc::new);
            let flow = self.pending.remove(target).expect("pending datagram flow");
            self.ready.extend(
                flow.packets
                    .into_iter()
                    .map(|packet| (packet, name.clone())),
            );
            return Outcome::Queued;
        }

        let destination = target.host.parse().ok();
        let host = if destination.is_some() {
            ""
        } else {
            target.host.as_str()
        };
        if !context.runtime.sniffing()
            || !sniffer.wants_quic(host, peer.ip(), destination, target.port, rules)
            || LongHeader::parse(payload).is_none()
        {
            return Outcome::Route(None);
        }
        let mut decoder = InitialSniffer::default();
        match decoder.inspect(payload) {
            InitialInspection::Pending => {
                let budget = context
                    .counters
                    .udp_sniff_budget
                    .get_or_init(Budget::default);
                let reserved = budget
                    .flows
                    .clone()
                    .try_acquire_owned()
                    .ok()
                    .and_then(|slot| buffer(budget).map(|packet| (slot, packet)));
                if let Some((slot, packet)) = reserved {
                    self.pending.insert(
                        target.clone(),
                        Pending {
                            decoder,
                            expires: Instant::now() + WAIT,
                            packets: vec![packet],
                            _slot: slot,
                        },
                    );
                    Outcome::Queued
                } else {
                    Outcome::Route(None)
                }
            }
            terminal => Outcome::Route(classify(terminal)),
        }
    }
}

impl Buffered {
    pub fn into_parts(self) -> (Vec<u8>, SocketAddr, OwnedSemaphorePermit) {
        (self.wire, self.source, self.reservation)
    }
}
