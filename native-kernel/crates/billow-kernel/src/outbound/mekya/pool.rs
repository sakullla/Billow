use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use tokio::task::JoinHandle;
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;

use super::{BoxStream, Connector, h2_stream, http1};
use crate::outbound::quic::DialRoute;

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// An outbound can resolve different dialer-proxy chains over time.
#[derive(Default)]
pub(crate) struct Pool {
    routes: Mutex<Vec<(DialRoute, Arc<RoutePool>)>>,
}

/// Each concrete route negotiates its own ALPN and assigns HTTP/2 POSTs
/// round-robin across its physical carriers.
#[derive(Default)]
pub(super) struct RoutePool {
    state: Mutex<State>,
    opening: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct State {
    next_slot: u32,
    http1: bool,
    carriers: HashMap<u32, Arc<Http2>>,
    generation: CancellationToken,
    route_revision: u64,
    sweeper: Option<JoinHandle<()>>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MekyaPool").finish_non_exhaustive()
    }
}

impl PartialEq for Pool {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Pool {}

impl Pool {
    pub(super) fn route(&self, key: DialRoute) -> Arc<RoutePool> {
        let mut routes = self.routes.lock().expect("Mekya routes");
        routes.retain(|(_, pool)| Arc::strong_count(pool) > 1 || pool.has_carriers());
        if let Some((_, pool)) = routes.iter().find(|(existing, _)| existing.matches(&key)) {
            return pool.clone();
        }
        let pool = Arc::<RoutePool>::default();
        routes.push((key, pool.clone()));
        pool
    }

    pub(crate) fn invalidate(&self) {
        for (_, pool) in self.routes.lock().expect("Mekya routes").drain(..) {
            pool.invalidate();
        }
    }

    pub(crate) fn retire_cached(&self) {
        for (_, pool) in self.routes.lock().expect("Mekya routes").iter() {
            pool.retire_cached();
        }
    }
}

pub(super) enum Connection {
    Http1(http1::Reader<BoxStream>, SocketAddr),
    Http2(Lease),
}

impl Connection {
    pub(super) fn peer(&self) -> SocketAddr {
        match self {
            Self::Http1(_, peer) => *peer,
            Self::Http2(lease) => lease.carrier.peer,
        }
    }
}

struct Http2 {
    sender: SendRequest<Bytes>,
    driver: h2_stream::Driver,
    peer: SocketAddr,
    last_used: Mutex<Instant>,
}

pub(super) struct Lease {
    slot: u32,
    carrier: Arc<Http2>,
}

impl Lease {
    pub(super) fn sender(&self) -> &SendRequest<Bytes> {
        &self.carrier.sender
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        *self.carrier.last_used.lock().expect("Mekya H2 activity") = Instant::now();
    }
}

impl RoutePool {
    fn has_carriers(&self) -> bool {
        !self.state.lock().expect("Mekya pool").carriers.is_empty()
    }

    pub(super) fn generation(&self) -> CancellationToken {
        self.state.lock().expect("Mekya pool").generation.clone()
    }

    pub(super) fn uses_http1(&self) -> bool {
        self.state.lock().expect("Mekya pool").http1
    }

    fn invalidate(&self) {
        let (carriers, sweeper) = {
            let mut state = self.state.lock().expect("Mekya pool");
            state.generation.cancel();
            (std::mem::take(&mut state.carriers), state.sweeper.take())
        };
        if let Some(sweeper) = sweeper {
            sweeper.abort();
        }
        for carrier in carriers.into_values() {
            carrier.driver.abort();
        }
    }

    fn retire_cached(&self) {
        let old = {
            let mut state = self.state.lock().expect("Mekya pool");
            state.route_revision = state.route_revision.wrapping_add(1);
            state.next_slot = 0;
            state.http1 = false;
            std::mem::take(&mut state.carriers)
        };
        // Existing POSTs keep their lease until the response completes.
        drop(old);
    }

    pub(super) fn retire(&self, lease: &Lease) {
        let mut state = self.state.lock().expect("Mekya pool");
        if state
            .carriers
            .get(&lease.slot)
            .is_some_and(|cached| Arc::ptr_eq(cached, &lease.carrier))
        {
            state.carriers.remove(&lease.slot);
        }
    }

    pub(super) async fn checkout(
        self: &Arc<Self>,
        connector: &Connector,
    ) -> io::Result<Connection> {
        let slot = {
            let mut state = self.state.lock().expect("Mekya pool");
            connector.check_generation()?;
            if state.http1 {
                None
            } else {
                let slot = state.advance(connector.pool_size);
                if let Some(lease) = state.lease(slot) {
                    return Ok(Connection::Http2(lease));
                }
                Some(slot)
            }
        };
        // Serialize TLS negotiation, as the ALPN result also selects the
        // transport for the callers waiting to dial.
        let _opening = self.opening.lock().await;
        let (slot, route_revision) = {
            let mut state = self.state.lock().expect("Mekya pool");
            connector.check_generation()?;
            let slot = if state.http1 {
                None
            } else {
                let slot = slot.unwrap_or_else(|| state.advance(connector.pool_size));
                if let Some(lease) = state.lease(slot) {
                    return Ok(Connection::Http2(lease));
                }
                Some(slot)
            };
            (slot, state.route_revision)
        };
        self.dial(connector, slot, route_revision).await
    }

    async fn dial(
        self: &Arc<Self>,
        connector: &Connector,
        slot: Option<u32>,
        route_revision: u64,
    ) -> io::Result<Connection> {
        let (stream, peer, h2) = connector.open().await?;
        if !h2 {
            let mut state = self.state.lock().expect("Mekya pool");
            connector.check_generation()?;
            state.check_route(route_revision)?;
            state.http1 = true;
            return Ok(Connection::Http1(
                http1::Reader::for_protocol(stream, "mekya"),
                peer,
            ));
        }

        let (sender, driver) = h2_stream::open(stream).await?;
        let mut state = self.state.lock().expect("Mekya pool");
        connector.check_generation()?;
        state.check_route(route_revision)?;
        state.http1 = false;
        let slot = slot.unwrap_or_else(|| state.advance(connector.pool_size));
        if let Some(lease) = state.lease(slot) {
            return Ok(Connection::Http2(lease));
        }
        let carrier = Arc::new(Http2 {
            sender,
            driver,
            peer,
            last_used: Mutex::new(Instant::now()),
        });
        state.carriers.insert(slot, carrier.clone());
        if state.sweeper.is_none() {
            state.sweeper = Some(tokio::spawn(sweep(
                Arc::downgrade(self),
                state.generation.clone(),
            )));
        }
        Ok(Connection::Http2(Lease { slot, carrier }))
    }
}

impl Drop for RoutePool {
    fn drop(&mut self) {
        if let Some(sweeper) = self.state.get_mut().expect("Mekya pool").sweeper.take() {
            sweeper.abort();
        }
    }
}

impl State {
    fn check_route(&self, revision: u64) -> io::Result<()> {
        if self.route_revision == revision {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "Mekya dial route changed",
            ))
        }
    }

    fn advance(&mut self, size: u32) -> u32 {
        let slot = self.next_slot % size;
        self.next_slot = (slot + 1) % size;
        slot
    }

    fn lease(&self, slot: u32) -> Option<Lease> {
        let carrier = self.carriers.get(&slot)?;
        (!self.http1 && !carrier.driver.is_finished()).then(|| Lease {
            slot,
            carrier: carrier.clone(),
        })
    }
}

async fn sweep(pool: Weak<RoutePool>, generation: CancellationToken) {
    loop {
        time::sleep(SWEEP_INTERVAL).await;
        let Some(pool) = pool.upgrade() else { return };
        let mut state = pool.state.lock().expect("Mekya pool");
        if generation.is_cancelled() {
            return;
        }
        state.carriers.retain(|_, carrier| {
            !carrier.driver.is_finished()
                && (Arc::strong_count(carrier) > 1
                    || carrier
                        .last_used
                        .lock()
                        .expect("Mekya H2 activity")
                        .elapsed()
                        < IDLE_TIMEOUT)
        });
        if state.carriers.is_empty() {
            state.sweeper = None;
            return;
        }
    }
}
