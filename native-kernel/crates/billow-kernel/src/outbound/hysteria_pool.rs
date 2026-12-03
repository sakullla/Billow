use std::collections::{HashMap, hash_map::Entry as MapEntry};
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::{self, Instant};

use crate::proxies::Proxy;

use super::quic::DialRoute;
use super::tls::ClientTls;
use super::{DialError, DialSetup};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);

/// One authenticated carrier per route for both TCP streams and UDP sessions.
pub(crate) struct HysteriaPool {
    protocol: &'static str,
    connecting: tokio::sync::Mutex<()>,
    state: Mutex<State>,
}

impl std::fmt::Debug for HysteriaPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HysteriaPool")
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl PartialEq for HysteriaPool {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for HysteriaPool {}

#[derive(Default)]
struct State {
    generation: u64,
    sweeper: Option<tokio::task::JoinHandle<()>>,
    entries: Vec<Entry>,
}

struct Entry {
    route: DialRoute,
    carrier: Arc<Carrier>,
    active: usize,
    idle_since: Instant,
}

pub(super) struct Authenticated {
    pub(super) connection: quinn::Connection,
    pub(super) endpoint: quinn::Endpoint,
    /// Hysteria2 keeps its HTTP/3 control and QPACK streams open.
    pub(super) _hold: Vec<quinn::SendStream>,
    pub(super) udp_enabled: bool,
}

struct Carrier {
    protocol: &'static str,
    authenticated: Authenticated,
    udp: Mutex<UdpRoutes>,
    draining: AtomicBool,
}

#[derive(Default)]
struct UdpRoutes {
    next_id: u64,
    inboxes: HashMap<u32, mpsc::Sender<Bytes>>,
}

pub(super) struct Lease {
    carrier: Arc<Carrier>,
    pool: Weak<HysteriaPool>,
}

impl Lease {
    pub(super) fn connection(&self) -> &quinn::Connection {
        &self.carrier.authenticated.connection
    }

    pub(super) fn endpoint(&self) -> &quinn::Endpoint {
        &self.carrier.authenticated.endpoint
    }

    pub(super) fn register_udp(self, assigned_id: Option<u32>) -> Result<PacketSession, DialError> {
        let id;
        let incoming;
        {
            let carrier = &self.carrier;
            let mut udp = carrier.udp.lock().expect("Hysteria UDP routes");
            let reject = |kind, message| DialError::Handshake {
                protocol: carrier.protocol,
                source: io::Error::new(kind, message),
            };
            if self.connection().close_reason().is_some() {
                return Err(reject(
                    io::ErrorKind::ConnectionAborted,
                    "carrier closed during UDP setup",
                ));
            }
            if !carrier.authenticated.udp_enabled || self.connection().max_datagram_size().is_none()
            {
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
                    carrier.draining.store(true, Ordering::Relaxed);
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

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut state = pool.state.lock().expect("Hysteria pool");
        let Some(index) = state
            .entries
            .iter()
            .position(|e| Arc::ptr_eq(&e.carrier, &self.carrier))
        else {
            return;
        };
        let entry = &mut state.entries[index];
        entry.active -= 1;
        if entry.active == 0 {
            entry.idle_since = Instant::now();
            if !entry.carrier.usable()
                || state
                    .entries
                    .iter()
                    .enumerate()
                    .any(|(i, other)| i != index && other.active == 0 && other.carrier.usable())
            {
                state.entries.swap_remove(index);
            }
        }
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
            .udp
            .lock()
            .expect("Hysteria UDP routes")
            .inboxes
            .remove(&self.id);
    }
}

impl Carrier {
    fn new(protocol: &'static str, authenticated: Authenticated) -> Arc<Self> {
        let carrier = Arc::new(Self {
            protocol,
            authenticated,
            udp: Mutex::default(),
            draining: AtomicBool::new(false),
        });
        if carrier.authenticated.udp_enabled {
            let owner = Arc::downgrade(&carrier);
            let connection = carrier.authenticated.connection.clone();
            tokio::spawn(async move {
                while let Ok(frame) = connection.read_datagram().await {
                    let Some(id) = frame.first_chunk().copied().map(u32::from_be_bytes) else {
                        continue;
                    };
                    let Some(carrier) = owner.upgrade() else {
                        return;
                    };
                    let routes = carrier.udp.lock().expect("Hysteria UDP routes");
                    if let Some(sender) = routes.inboxes.get(&id) {
                        let _ = sender.try_send(frame);
                    }
                }
                if let Some(carrier) = owner.upgrade() {
                    carrier
                        .udp
                        .lock()
                        .expect("Hysteria UDP routes")
                        .inboxes
                        .clear();
                }
            });
        }
        carrier
    }

    fn usable(&self) -> bool {
        !self.draining.load(Ordering::Relaxed)
            && self.authenticated.connection.close_reason().is_none()
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.authenticated
            .connection
            .close(0u32.into(), b"Hysteria carrier released");
    }
}

impl State {
    fn sweep(&mut self) {
        let now = Instant::now();
        self.entries.retain(|entry| {
            entry
                .carrier
                .authenticated
                .connection
                .close_reason()
                .is_none()
                && (entry.active != 0
                    || (entry.carrier.usable()
                        && now.duration_since(entry.idle_since) < IDLE_TIMEOUT))
        });
    }

    fn check_generation(&self, generation: u64, protocol: &'static str) -> Result<(), DialError> {
        if self.generation == generation {
            return Ok(());
        }
        Err(DialError::Handshake {
            protocol,
            source: io::Error::new(io::ErrorKind::Interrupted, "network changed during dial"),
        })
    }
}

impl HysteriaPool {
    pub(crate) fn new(protocol: &'static str) -> Self {
        Self {
            protocol,
            connecting: tokio::sync::Mutex::new(()),
            state: Mutex::default(),
        }
    }

    pub(super) async fn acquire<F, Fut>(
        self: &Arc<Self>,
        hops: &[&Proxy],
        tls: &ClientTls,
        timeout: Duration,
        connect: F,
    ) -> Result<(Lease, DialSetup), DialError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Authenticated, DialError>>,
    {
        let route = DialRoute::current(hops, tls);
        let reuse = |state: &mut State| {
            state.sweep();
            let entry = state
                .entries
                .iter_mut()
                .find(|entry| entry.route.matches(&route) && entry.carrier.usable())?;
            entry.active += 1;
            Some((
                Lease {
                    carrier: Arc::clone(&entry.carrier),
                    pool: Arc::downgrade(self),
                },
                DialSetup::Reused,
            ))
        };
        let generation = {
            let mut state = self.state.lock().expect("Hysteria pool");
            if let Some(reused) = reuse(&mut state) {
                return Ok(reused);
            }
            state.generation
        };
        // Serialize authentication, then check the pool again. If the opener
        // is cancelled, the guard releases and a waiter can open the carrier.
        let _connect = time::timeout(timeout, self.connecting.lock())
            .await
            .map_err(|_| DialError::Timeout(timeout))?;
        {
            let mut state = self.state.lock().expect("Hysteria pool");
            state.check_generation(generation, self.protocol)?;
            if let Some(reused) = reuse(&mut state) {
                return Ok(reused);
            }
        }

        let carrier = Carrier::new(self.protocol, connect().await?);
        let mut state = self.state.lock().expect("Hysteria pool");
        state.check_generation(generation, self.protocol)?;
        state.entries.push(Entry {
            route,
            carrier: Arc::clone(&carrier),
            active: 1,
            idle_since: Instant::now(),
        });
        if state
            .sweeper
            .as_ref()
            .is_none_or(tokio::task::JoinHandle::is_finished)
        {
            let owner = Arc::downgrade(self);
            state.sweeper = Some(tokio::spawn(async move {
                loop {
                    time::sleep(SWEEP_INTERVAL).await;
                    let Some(pool) = owner.upgrade() else { return };
                    let mut state = pool.state.lock().expect("Hysteria pool");
                    state.sweep();
                    if state.entries.is_empty() {
                        state.sweeper = None;
                        return;
                    }
                }
            }));
        }
        Ok((
            Lease {
                carrier,
                pool: Arc::downgrade(self),
            },
            DialSetup::Fresh,
        ))
    }

    /// Both versions open session streams on the cached carrier. If the peer
    /// closes between checkout and open, reacquire before sending a request.
    pub(super) async fn open_stream<F, Fut>(
        self: &Arc<Self>,
        hops: &[&Proxy],
        tls: &ClientTls,
        timeout: Duration,
        connect: F,
    ) -> Result<(Lease, DialSetup, quinn::SendStream, quinn::RecvStream), DialError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Authenticated, DialError>>,
    {
        let (mut lease, mut setup) = self.acquire(hops, tls, timeout, &connect).await?;
        let mut opened = time::timeout(timeout, lease.connection().open_bi())
            .await
            .map_err(|_| DialError::Timeout(timeout))?;
        if opened.is_err() && setup == DialSetup::Reused {
            drop(lease);
            (lease, setup) = self.acquire(hops, tls, timeout, connect).await?;
            opened = time::timeout(timeout, lease.connection().open_bi())
                .await
                .map_err(|_| DialError::Timeout(timeout))?;
        }
        let (send, recv) = opened.map_err(|source| DialError::Handshake {
            protocol: self.protocol,
            source: io::Error::other(source),
        })?;
        Ok((lease, setup, send, recv))
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn invalidate(&self) {
        let mut state = self.state.lock().expect("Hysteria pool");
        state.generation += 1;
        for entry in state.entries.drain(..) {
            entry
                .carrier
                .authenticated
                .connection
                .close(0u32.into(), b"network changed");
        }
    }
}
