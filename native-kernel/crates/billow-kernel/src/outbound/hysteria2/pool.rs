use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::{self, Instant};

use crate::proxies::{Hysteria2Outbound, Proxy};

use super::super::quic::DialRoute;
use super::super::tls::ClientTls;
use super::super::{DialError, DialSetup};
use super::{Authenticated, connect_authenticated};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);

/// One authenticated carrier per route for both TCP streams and UDP sessions.
#[derive(Default)]
pub(crate) struct Hysteria2Pool {
    connecting: tokio::sync::Mutex<()>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Hysteria2Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Pool").finish_non_exhaustive()
    }
}

impl PartialEq for Hysteria2Pool {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for Hysteria2Pool {}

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

struct Carrier {
    authenticated: Authenticated,
    udp: Mutex<UdpRoutes>,
    draining: AtomicBool,
}

#[derive(Default)]
struct UdpRoutes {
    next_id: u64,
    inboxes: HashMap<u32, mpsc::Sender<Bytes>>,
}

pub(in crate::outbound) struct Lease {
    carrier: Arc<Carrier>,
    pool: Weak<Hysteria2Pool>,
}

impl Lease {
    pub(in crate::outbound) fn connection(&self) -> &quinn::Connection {
        &self.carrier.authenticated.connection
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut state = pool.state.lock().expect("Hysteria2 pool");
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

pub(in crate::outbound) struct PacketSession {
    pub(in crate::outbound) lease: Lease,
    pub(in crate::outbound) id: u32,
    pub(in crate::outbound) incoming: mpsc::Receiver<Bytes>,
}

impl Drop for PacketSession {
    fn drop(&mut self) {
        // Hysteria2 peers expire UDP sessions after their own idle timeout.
        self.lease
            .carrier
            .udp
            .lock()
            .expect("Hysteria2 UDP routes")
            .inboxes
            .remove(&self.id);
    }
}

impl Carrier {
    fn new(authenticated: Authenticated) -> Arc<Self> {
        let carrier = Arc::new(Self {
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
                    let routes = carrier.udp.lock().expect("Hysteria2 UDP routes");
                    if let Some(sender) = routes.inboxes.get(&id) {
                        let _ = sender.try_send(frame);
                    }
                }
                if let Some(carrier) = owner.upgrade() {
                    carrier
                        .udp
                        .lock()
                        .expect("Hysteria2 UDP routes")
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
            .close(0u32.into(), b"Hysteria2 carrier released");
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

    fn check_generation(&self, generation: u64) -> Result<(), DialError> {
        if self.generation == generation {
            return Ok(());
        }
        Err(DialError::Handshake {
            protocol: "hysteria2",
            source: io::Error::new(
                io::ErrorKind::Interrupted,
                "network changed during Hysteria2 dial",
            ),
        })
    }
}

impl Hysteria2Pool {
    pub(in crate::outbound) async fn acquire(
        self: &Arc<Self>,
        option: &Hysteria2Outbound,
        hops: &[&Proxy],
        tls: &ClientTls,
        timeout: Duration,
    ) -> Result<(Lease, DialSetup), DialError> {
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
            let mut state = self.state.lock().expect("Hysteria2 pool");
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
            let mut state = self.state.lock().expect("Hysteria2 pool");
            state.check_generation(generation)?;
            if let Some(reused) = reuse(&mut state) {
                return Ok(reused);
            }
        }

        let carrier = Carrier::new(connect_authenticated(option, hops, tls, timeout).await?);
        let mut state = self.state.lock().expect("Hysteria2 pool");
        state.check_generation(generation)?;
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
                    let mut state = pool.state.lock().expect("Hysteria2 pool");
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

    pub(in crate::outbound) async fn packets(
        self: &Arc<Self>,
        option: &Hysteria2Outbound,
        hops: &[&Proxy],
        tls: &ClientTls,
        timeout: Duration,
    ) -> Result<PacketSession, DialError> {
        let (lease, _) = self.acquire(option, hops, tls, timeout).await?;
        let id;
        let incoming;
        {
            let carrier = &lease.carrier;
            let mut udp = carrier.udp.lock().expect("Hysteria2 UDP routes");
            let reject = |kind, message| DialError::Handshake {
                protocol: "hysteria2",
                source: io::Error::new(kind, message),
            };
            if lease.connection().close_reason().is_some() {
                return Err(reject(
                    io::ErrorKind::ConnectionAborted,
                    "carrier closed during UDP setup",
                ));
            }
            if !carrier.authenticated.udp_enabled
                || lease.connection().max_datagram_size().is_none()
            {
                return Err(reject(io::ErrorKind::Unsupported, "UDP disabled by server"));
            }
            id = u32::try_from(udp.next_id).map_err(|_| {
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
            let (sender, receiver) = mpsc::channel(32);
            udp.inboxes.insert(id, sender);
            incoming = receiver;
        }
        Ok(PacketSession {
            lease,
            id,
            incoming,
        })
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn invalidate(&self) {
        let mut state = self.state.lock().expect("Hysteria2 pool");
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
