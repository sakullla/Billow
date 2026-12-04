//! XMUX leases for one configured XHTTP endpoint.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{self, Instant};

use super::super::{BoxStream, DialError, DialSetup, handshake, quic::DialRoute};
use super::{Connection, Multiplex, PROTOCOL, http1};
use crate::proxies::xhttp::ReuseLimits;

const IDLE: Duration = Duration::from_secs(30);

pub(crate) struct Pool {
    limits: ReuseLimits,
    max_connections: usize,
    max_concurrency: usize,
    opening: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    changed: Arc<Notify>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XhttpPool")
            .field("limits", &self.limits)
            .finish()
    }
}

impl PartialEq for Pool {
    fn eq(&self, other: &Self) -> bool {
        self.limits == other.limits
    }
}

impl Eq for Pool {}

#[derive(Default)]
struct State {
    generation: u64,
    next_id: u64,
    entries: Vec<Entry>,
    sweeper: Option<JoinHandle<()>>,
}

struct Entry {
    id: u64,
    route: DialRoute,
    peer: SocketAddr,
    cached: Cached,
    active: usize,
    reusable: usize,
    remaining: Option<usize>,
    expires: Option<Instant>,
    idle_until: Instant,
}

enum Cached {
    Http1(Option<BoxStream>),
    Mux(Multiplex),
}

impl Entry {
    fn usable(&self, now: Instant) -> bool {
        self.reusable > 0
            && self.remaining != Some(0)
            && self.expires.is_none_or(|deadline| now < deadline)
            && match &self.cached {
                Cached::Http1(stream) => self.active > 0 || stream.is_some(),
                Cached::Mux(carrier) => carrier.usable(),
            }
    }

    fn idle_deadline(&self) -> Instant {
        self.expires
            .map_or(self.idle_until, |expires| expires.min(self.idle_until))
    }
}

pub(in crate::outbound) struct Checkout {
    pub(in crate::outbound) connection: Connection,
    pub(in crate::outbound) peer: SocketAddr,
    pub(in crate::outbound) setup: DialSetup,
    pub(in crate::outbound) lease: Option<Arc<Lease>>,
}

pub(in crate::outbound) struct Lease {
    pool: Weak<Pool>,
    id: u64,
}

impl Lease {
    pub(super) fn return_http1(&self, stream: BoxStream) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut state = pool.state.lock().expect("XHTTP pool");
        if let Some(entry) = state.entries.iter_mut().find(|entry| entry.id == self.id) {
            let Cached::Http1(cached) = &mut entry.cached else {
                unreachable!()
            };
            *cached = Some(stream);
        }
    }

    // A connection that failed during session establishment must not be
    // checked out again. Other active leases retain their carrier.
    pub(in crate::outbound) fn retire(&self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        pool.state
            .lock()
            .expect("XHTTP pool")
            .entries
            .retain(|entry| entry.id != self.id);
        pool.changed.notify_one();
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut state = pool.state.lock().expect("XHTTP pool");
        let Some(index) = state.entries.iter().position(|entry| entry.id == self.id) else {
            return;
        };
        let entry = &mut state.entries[index];
        entry.active -= 1;
        if entry.active == 0 {
            let now = Instant::now();
            entry.idle_until = now + IDLE;
            if !entry.usable(now)
                || state
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(other_index, other)| {
                        *other_index != index
                            && other.active == 0
                            && other.usable(now)
                            && other.route.matches(&state.entries[index].route)
                    })
                    .count()
                    >= pool.max_connections.max(1)
            {
                state.entries.swap_remove(index);
            }
            pool.changed.notify_one();
        }
    }
}

impl Pool {
    pub(crate) fn new(limits: ReuseLimits) -> Self {
        Self {
            max_connections: limits.max_connections.sample(),
            max_concurrency: limits.max_concurrency.sample(),
            limits,
            opening: tokio::sync::Mutex::new(()),
            state: Mutex::default(),
            changed: Arc::new(Notify::new()),
        }
    }

    pub(super) async fn acquire<F, Fut>(
        self: &Arc<Self>,
        route: DialRoute,
        timeout: Duration,
        connect: F,
    ) -> Result<Checkout, DialError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(Connection, SocketAddr), DialError>>,
    {
        let (generation, cached) = {
            let mut state = self.state.lock().expect("XHTTP pool");
            (state.generation, self.reuse(&mut state, &route))
        };
        if let Some(cached) = ready_cached(cached).await {
            return Ok(cached);
        }

        // Avoid duplicate opens on a single route when concurrent requests
        // can use the same connection. A cancelled opener releases the guard.
        let _opening = time::timeout(timeout, self.opening.lock())
            .await
            .map_err(|_| DialError::Timeout(timeout))?;
        let cached = {
            let mut state = self.state.lock().expect("XHTTP pool");
            state.check_generation(generation)?;
            self.reuse(&mut state, &route)
        };
        if let Some(cached) = ready_cached(cached).await {
            return Ok(cached);
        }

        let (connection, peer) = connect().await?;
        let mut state = self.state.lock().expect("XHTTP pool");
        state.check_generation(generation)?;
        let id = state.next_id;
        state.next_id = id.wrapping_add(1);
        let now = Instant::now();
        state.entries.push(Entry {
            id,
            route,
            peer,
            cached: match &connection {
                Connection::H1(_) => Cached::Http1(None),
                Connection::Mux(carrier) => Cached::Mux(carrier.clone()),
            },
            active: 1,
            reusable: match self.limits.max_reuses.sample() {
                0 => usize::MAX,
                times => times,
            },
            remaining: self
                .limits
                .max_requests
                .sample_limit()
                .map(|limit| limit.saturating_sub(1)),
            expires: self
                .limits
                .max_age
                .sample_limit()
                .map(|seconds| now + Duration::from_secs(seconds as u64)),
            idle_until: now,
        });
        if state.sweeper.is_none() {
            state.sweeper = Some(tokio::spawn(sweep(Arc::downgrade(self))));
        }
        Ok(self.checkout(connection, peer, id, DialSetup::Fresh))
    }

    fn reuse(self: &Arc<Self>, state: &mut State, route: &DialRoute) -> Option<Checkout> {
        let now = Instant::now();
        state.reap(now);
        let mut count = 0;
        let mut best: Option<&mut Entry> = None;
        for entry in &mut state.entries {
            if !entry.route.matches(route) || !entry.usable(now) {
                continue;
            }
            count += 1;
            let available = match &entry.cached {
                Cached::Http1(stream) => stream.is_some(),
                Cached::Mux(_) => self.max_concurrency == 0 || entry.active < self.max_concurrency,
            };
            if available
                && best
                    .as_ref()
                    .is_none_or(|chosen| entry.active < chosen.active)
            {
                best = Some(entry);
            }
        }
        if count < self.max_connections {
            return None;
        }
        let entry = best?;
        let connection = match &mut entry.cached {
            Cached::Http1(stream) => Connection::H1(stream.take()?),
            Cached::Mux(carrier) => Connection::Mux(carrier.clone()),
        };
        entry.active += 1;
        entry.reusable -= 1;
        if let Some(remaining) = &mut entry.remaining {
            *remaining -= 1;
        }
        Some(self.checkout(connection, entry.peer, entry.id, DialSetup::Reused))
    }

    fn checkout(
        self: &Arc<Self>,
        connection: Connection,
        peer: SocketAddr,
        id: u64,
        setup: DialSetup,
    ) -> Checkout {
        Checkout {
            connection,
            peer,
            setup,
            lease: Some(Arc::new(Lease {
                pool: Arc::downgrade(self),
                id,
            })),
        }
    }

    #[cfg(any(test, feature = "device-vpn"))]
    pub(crate) fn invalidate(&self) {
        let mut state = self.state.lock().expect("XHTTP pool");
        state.generation = state.generation.wrapping_add(1);
        for entry in state.entries.drain(..) {
            if let Cached::Mux(carrier) = entry.cached {
                carrier.close();
            }
        }
        self.changed.notify_one();
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        if let Some(sweeper) = self.state.get_mut().expect("XHTTP pool").sweeper.take() {
            sweeper.abort();
        }
    }
}

impl State {
    fn reap(&mut self, now: Instant) {
        self.entries
            .retain(|entry| entry.active > 0 || (entry.usable(now) && now < entry.idle_deadline()));
    }

    fn check_generation(&self, generation: u64) -> Result<(), DialError> {
        if self.generation == generation {
            return Ok(());
        }
        Err(handshake(
            PROTOCOL,
            io::Error::new(
                io::ErrorKind::Interrupted,
                "network changed during XHTTP dial",
            ),
        ))
    }
}

async fn ready_cached(cached: Option<Checkout>) -> Option<Checkout> {
    let mut checkout = cached?;
    if let Connection::H1(stream) = &mut checkout.connection {
        if !http1::idle(stream).await {
            checkout
                .lease
                .as_ref()
                .expect("cached connection lease")
                .retire();
            return None;
        }
    }
    Some(checkout)
}

async fn sweep(pool: Weak<Pool>) {
    loop {
        let Some(owner) = pool.upgrade() else { return };
        let deadline = {
            let mut state = owner.state.lock().expect("XHTTP pool");
            state.reap(Instant::now());
            if state.entries.is_empty() {
                state.sweeper = None;
                return;
            }
            state
                .entries
                .iter()
                .filter(|entry| entry.active == 0)
                .map(Entry::idle_deadline)
                .min()
        };
        let changed = Arc::clone(&owner.changed);
        drop(owner);
        if let Some(deadline) = deadline {
            tokio::select! {
                _ = changed.notified() => {},
                _ = time::sleep_until(deadline) => {},
            }
        } else {
            changed.notified().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_config;
    use crate::outbound::tls::ClientTls;
    use crate::proxies::{Protocol, VlessNetwork};
    use tokio::io::AsyncReadExt;

    #[tokio::test(start_paused = true)]
    async fn recycles_idle_http1_and_rejects_connections_from_the_previous_network() {
        let yaml = "proxies:\n  - {name: node, type: vless, server: localhost, port: 80, uuid: d902af81-80df-4083-af24-525bf0d02e2f, network: xhttp, alpn: ['http/1.1'], xhttp-opts: {reuse-settings: {c-max-reuse-times: 1}}}\nrules: ['MATCH,node']\n";
        let config = load_config(yaml, "xhttp-pool").unwrap();
        let Protocol::Vless(option) = &config.config.proxies[0].protocol else {
            panic!("expected VLESS");
        };
        let VlessNetwork::Xhttp(settings) = &option.network else {
            panic!("expected XHTTP");
        };
        let pool = settings.request.pool.as_ref().unwrap();
        let route = DialRoute::current(&[], &ClientTls::new(&[]));
        let peer = SocketAddr::from(([127, 0, 0, 1], 80));
        let (client, mut server) = tokio::io::duplex(256);
        let checkout = pool
            .acquire(route.clone(), IDLE, || async {
                Ok((Connection::H1(Box::new(client)), peer))
            })
            .await
            .unwrap();
        let Connection::H1(stream) = checkout.connection else {
            unreachable!()
        };
        checkout.lease.unwrap().return_http1(stream);

        let checkout = pool
            .acquire(route.clone(), IDLE, || async {
                panic!("idle socket should be reused");
            })
            .await
            .unwrap();
        assert_eq!(checkout.setup, DialSetup::Reused);
        let Connection::H1(stream) = checkout.connection else {
            unreachable!()
        };
        checkout.lease.unwrap().return_http1(stream);
        assert_eq!(
            server.read(&mut [0]).await.unwrap(),
            0,
            "retire at the reuse limit"
        );

        let (client, mut server) = tokio::io::duplex(256);
        let checkout = pool
            .acquire(route.clone(), IDLE, || async {
                Ok((Connection::H1(Box::new(client)), peer))
            })
            .await
            .unwrap();
        assert_eq!(checkout.setup, DialSetup::Fresh);
        let Connection::H1(stream) = checkout.connection else {
            unreachable!()
        };
        checkout.lease.unwrap().return_http1(stream);
        time::advance(IDLE).await;
        assert_eq!(
            server.read(&mut [0]).await.unwrap(),
            0,
            "retire at the idle timeout"
        );

        let (client, mut server) = tokio::io::duplex(256);
        let error = pool
            .acquire(route, IDLE, || async {
                pool.invalidate();
                Ok((Connection::H1(Box::new(client)), peer))
            })
            .await
            .err()
            .expect("old-network dial must fail");
        assert!(error.to_string().contains("network changed"));
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    }
}
