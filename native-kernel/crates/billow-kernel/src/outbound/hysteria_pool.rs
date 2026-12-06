use std::collections::{HashMap, hash_map::Entry as MapEntry};
use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::sync::mpsc;

use super::DialError;
use super::quic_pool::{Carrier, CarrierPath, QuicPool};

pub(crate) type HysteriaPool = QuicPool<Sessions>;
pub(super) type Lease = super::quic_pool::Lease<Sessions>;

pub(crate) struct Sessions {
    protocol: &'static str,
    _hold: Vec<quinn::SendStream>,
    udp_enabled: bool,
    routes: Mutex<UdpRoutes>,
}

#[derive(Default)]
struct UdpRoutes {
    next_id: u64,
    inboxes: HashMap<u32, mpsc::Sender<Bytes>>,
}

impl Lease {
    pub(super) fn register_udp(self, assigned_id: Option<u32>) -> Result<PacketSession, DialError> {
        let id;
        let incoming;
        {
            let carrier = &self.carrier;
            let mut udp = carrier.state.routes.lock().expect("Hysteria UDP routes");
            let reject = |kind, message| DialError::Handshake {
                protocol: carrier.state.protocol,
                source: io::Error::new(kind, message),
            };
            if self.connection().close_reason().is_some() {
                return Err(reject(
                    io::ErrorKind::ConnectionAborted,
                    "carrier closed during UDP setup",
                ));
            }
            if !carrier.state.udp_enabled || self.connection().max_datagram_size().is_none() {
                return Err(reject(io::ErrorKind::Unsupported, "UDP disabled by server"));
            }
            id = if let Some(id) = assigned_id {
                id
            } else {
                let id = u32::try_from(udp.next_id).map_err(|_| {
                    reject(
                        io::ErrorKind::ConnectionAborted,
                        "UDP session IDs exhausted",
                    )
                })?;
                udp.next_id += 1;
                if id == u32::MAX {
                    // Delayed datagrams must never match a new session after wrap.
                    carrier.drain();
                }
                id
            };
            let MapEntry::Vacant(entry) = udp.inboxes.entry(id) else {
                return Err(reject(
                    io::ErrorKind::InvalidData,
                    "peer assigned an active UDP session ID",
                ));
            };
            let (sender, receiver) = mpsc::channel(32);
            entry.insert(sender);
            incoming = receiver;
        }
        Ok(PacketSession {
            lease: self,
            id,
            incoming,
        })
    }
}

pub(super) struct PacketSession {
    pub(super) lease: Lease,
    pub(super) id: u32,
    pub(super) incoming: mpsc::Receiver<Bytes>,
}

impl Drop for PacketSession {
    fn drop(&mut self) {
        self.lease
            .carrier
            .state
            .routes
            .lock()
            .expect("Hysteria UDP routes")
            .inboxes
            .remove(&self.id);
    }
}

pub(super) fn authenticated(
    protocol: &'static str,
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
    hold: Vec<quinn::SendStream>,
    udp_enabled: bool,
    path: Option<Arc<CarrierPath>>,
) -> Arc<Carrier<Sessions>> {
    let carrier = Carrier::with_path(
        connection,
        endpoint,
        Sessions {
            protocol,
            _hold: hold,
            udp_enabled,
            routes: Mutex::default(),
        },
        path,
    );
    if udp_enabled {
        let owner = Arc::downgrade(&carrier);
        let connection = carrier.connection.clone();
        tokio::spawn(async move {
            while let Ok(frame) = connection.read_datagram().await {
                let Some(id) = frame.first_chunk().copied().map(u32::from_be_bytes) else {
                    continue;
                };
                let Some(carrier) = owner.upgrade() else {
                    return;
                };
                let routes = carrier.state.routes.lock().expect("Hysteria UDP routes");
                if let Some(sender) = routes.inboxes.get(&id) {
                    let _ = sender.try_send(frame);
                }
            }
            if let Some(carrier) = owner.upgrade() {
                carrier
                    .state
                    .routes
                    .lock()
                    .expect("Hysteria UDP routes")
                    .inboxes
                    .clear();
            }
        });
    }
    carrier
}
