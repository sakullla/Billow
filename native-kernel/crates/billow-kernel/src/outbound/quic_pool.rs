use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::{self, Instant};

use crate::proxies::Proxy;
use crate::smart_udp::DIALER_FEEDBACK;

use super::quic::DialRoute;
use super::tls::ClientTls;
use super::{DialError, DialSetup};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);
const CARRIER_RETRY_DELAY: Duration = Duration::from_secs(2);
const CARRIER_SEND_INTERVAL_MS: u64 = 250;
const CARRIER_SILENCE_FLOOR: Duration = Duration::from_secs(3);

/// Watches an authenticated UDP carrier using traffic that already exists.
/// The relay confirms wire progress and the QUIC socket vetoes silence on a
/// packet from its expected peer. The observer owns neither socket nor pool.
#[derive(Debug)]
pub(super) struct CarrierPath {
    epoch: Instant,
    state: AtomicU64,
}

impl CarrierPath {
    const IDLE: u64 = 0;
    const QUEUED: u64 = 1;
    const REPEATED: u64 = 1;

    pub(super) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            state: AtomicU64::new(Self::IDLE),
        }
    }

    pub(super) fn submitted(&self) {
        if self.state.load(Ordering::Relaxed) == Self::IDLE {
            let _ = self.state.compare_exchange(
                Self::IDLE,
                Self::QUEUED,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
    }

    pub(super) fn sent(&self) {
        let state = self.state.load(Ordering::Relaxed);
        let next = match state {
            Self::IDLE => return,
            // Reserve 0 and 1 for idle and queued. The low bit records a
            // second send outside the initial burst.
            Self::QUEUED => (self.elapsed_ms() + 1) << 1,
            state
                if state & Self::REPEATED == 0
                    && self.silence_ms(state) >= CARRIER_SEND_INTERVAL_MS =>
            {
                state | Self::REPEATED
            }
            _ => return,
        };
        let _ = self
            .state
            .compare_exchange(state, next, Ordering::Relaxed, Ordering::Relaxed);
    }

    pub(super) fn clear(&self) {
        if self.state.load(Ordering::Relaxed) != Self::IDLE {
            self.state.store(Self::IDLE, Ordering::Relaxed);
        }
    }

    fn elapsed_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn silence_ms(&self, state: u64) -> u64 {
        self.elapsed_ms().saturating_sub((state >> 1) - 1)
    }

    fn unresponsive(&self, connection: &quinn::Connection) -> bool {
        self.unresponsive_with_rtt(|| connection.rtt())
    }

    fn unresponsive_with_rtt(&self, rtt: impl FnOnce() -> Duration) -> bool {
        let state = self.state.load(Ordering::Relaxed);
        if state <= Self::QUEUED || state & Self::REPEATED == 0 {
            return false;
        }
        let silence = Duration::from_millis(self.silence_ms(state));
        silence >= CARRIER_SILENCE_FLOOR
            && silence
                >= rtt()
                    .saturating_mul(6)
                    .saturating_add(Duration::from_millis(40))
            && self.state.load(Ordering::Relaxed) == state
    }
}

/// One authenticated carrier per route for both TCP streams and UDP sessions.
pub(crate) struct QuicPool<T> {
    protocol: &'static str,
    connecting: tokio::sync::Mutex<()>,
    state: Mutex<State<T>>,
}

impl<T> std::fmt::Debug for QuicPool<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicPool")
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl<T> PartialEq for QuicPool<T> {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl<T> Eq for QuicPool<T> {}

struct State<T> {
    generation: u64,
    sweeper: Option<tokio::task::JoinHandle<()>>,
    entries: Vec<Entry<T>>,
}

struct Entry<T> {
    route: DialRoute,
    carrier: Arc<Carrier<T>>,
    active: usize,
    idle_since: Instant,
    retry_at: Option<Instant>,
}

pub(super) struct Carrier<T> {
    pub(super) connection: quinn::Connection,
    pub(super) endpoint: quinn::Endpoint,
    pub(super) state: T,
    pub(super) path: Option<Arc<CarrierPath>>,
    draining: AtomicBool,
}

impl<T> Carrier<T> {
    pub(super) fn new(
        connection: quinn::Connection,
        endpoint: quinn::Endpoint,
        state: T,
    ) -> Arc<Self> {
        Self::with_path(connection, endpoint, state, None)
    }

    pub(super) fn with_path(
        connection: quinn::Connection,
        endpoint: quinn::Endpoint,
        state: T,
        path: Option<Arc<CarrierPath>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            connection,
            endpoint,
            state,
            path,
            draining: AtomicBool::new(false),
        })
    }

    pub(super) fn drain(&self) {
        self.draining.store(true, Ordering::Relaxed);
    }

    fn usable(&self) -> bool {
        !self.draining.load(Ordering::Relaxed) && self.connection.close_reason().is_none()
    }
}

impl<T> Drop for Carrier<T> {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"QUIC carrier released");
    }
}

pub(super) struct Lease<T> {
    pub(super) carrier: Arc<Carrier<T>>,
    pool: Weak<QuicPool<T>>,
}

impl<T> Lease<T> {
    pub(super) fn connection(&self) -> &quinn::Connection {
        &self.carrier.connection
    }

    pub(super) fn endpoint(&self) -> &quinn::Endpoint {
        &self.carrier.endpoint
    }

    pub(super) fn unpooled(carrier: Arc<Carrier<T>>) -> Self {
        Self {
            carrier,
            pool: Weak::new(),
        }
    }

    pub(super) fn reader(self, recv: quinn::RecvStream) -> StreamReader<T> {
        StreamReader { recv, _lease: self }
    }
}

pub(super) struct StreamReader<T> {
    recv: quinn::RecvStream,
    _lease: Lease<T>,
}

impl<T> AsyncRead for StreamReader<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl<T> Drop for Lease<T> {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut state = pool.state.lock().expect("QUIC pool");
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
            if entry.retry_at.is_none_or(|at| at <= entry.idle_since)
                && (!entry.carrier.usable()
                    || state.entries.iter().enumerate().any(|(i, other)| {
                        i != index && other.active == 0 && other.carrier.usable()
                    }))
            {
                state.entries.swap_remove(index);
            }
        }
    }
}

impl<T> State<T> {
    fn sweep(&mut self) {
        let now = Instant::now();
        self.entries.retain(|entry| {
            entry.retry_at.is_some_and(|retry_at| now < retry_at)
                || (entry.carrier.connection.close_reason().is_none()
                    && (entry.active != 0
                        || (entry.carrier.usable()
                            && now.duration_since(entry.idle_since) < IDLE_TIMEOUT)))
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

impl<T: Send + Sync + 'static> QuicPool<T> {
    pub(crate) fn new(protocol: &'static str) -> Self {
        Self {
            protocol,
            connecting: tokio::sync::Mutex::new(()),
            state: Mutex::new(State {
                generation: 0,
                sweeper: None,
                entries: Vec::new(),
            }),
        }
    }

    pub(super) async fn acquire<F, Fut>(
        self: &Arc<Self>,
        hops: &[&Proxy],
        tls: &ClientTls,
        timeout: Duration,
        connect: F,
    ) -> Result<(Lease<T>, DialSetup), DialError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<Carrier<T>>, DialError>>,
    {
        let route = DialRoute::current(hops, tls);
        let feedback = DIALER_FEEDBACK
            .try_with(|feedback| {
                matches!(hops, [hop] if feedback.matches(hop)).then(|| feedback.may_fallback())
            })
            .ok()
            .flatten();
        let may_fallback = feedback == Some(true);
        let reuse = |state: &mut State<T>| {
            state.sweep();
            let Some(entry) = state
                .entries
                .iter_mut()
                .find(|entry| entry.route.matches(&route) && entry.carrier.usable())
            else {
                // Another flow may already have selected this route before
                // Smart recorded the failure. Keep it off the same dial for
                // the first cooldown window, while existing leases survive.
                if may_fallback
                    && state.entries.iter().any(|entry| {
                        entry.route.matches(&route)
                            && entry.retry_at.is_some_and(|at| Instant::now() < at)
                    })
                {
                    return Err(DialError::UnresponsiveQuicCarrier { report: false });
                }
                return Ok(None);
            };
            if feedback.is_some()
                && entry
                    .carrier
                    .path
                    .as_ref()
                    .is_some_and(|path| path.unresponsive(&entry.carrier.connection))
            {
                entry.carrier.drain();
                if may_fallback {
                    entry.retry_at = Some(Instant::now() + CARRIER_RETRY_DELAY);
                    return Err(DialError::UnresponsiveQuicCarrier { report: true });
                }
                return Ok(None);
            }
            entry.active += 1;
            Ok(Some((
                Lease {
                    carrier: Arc::clone(&entry.carrier),
                    pool: Arc::downgrade(self),
                },
                DialSetup::Reused,
            )))
        };
        let generation = {
            let mut state = self.state.lock().expect("QUIC pool");
            if let Some(reused) = reuse(&mut state)? {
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
            let mut state = self.state.lock().expect("QUIC pool");
            state.check_generation(generation, self.protocol)?;
            if let Some(reused) = reuse(&mut state)? {
                return Ok(reused);
            }
        }

        let carrier = connect().await?;
        let mut state = self.state.lock().expect("QUIC pool");
        state.check_generation(generation, self.protocol)?;
        state.entries.push(Entry {
            route,
            carrier: Arc::clone(&carrier),
            active: 1,
            idle_since: Instant::now(),
            retry_at: None,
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
                    let mut state = pool.state.lock().expect("QUIC pool");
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

    /// Open a session stream on the cached carrier. If the peer
    /// closes between checkout and open, reacquire before sending a request.
    pub(super) async fn open_stream<F, Fut>(
        self: &Arc<Self>,
        hops: &[&Proxy],
        tls: &ClientTls,
        timeout: Duration,
        connect: F,
    ) -> Result<(Lease<T>, DialSetup, quinn::SendStream, quinn::RecvStream), DialError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Arc<Carrier<T>>, DialError>>,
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

    pub(crate) fn invalidate(&self) {
        let mut state = self.state.lock().expect("QUIC pool");
        state.generation += 1;
        for entry in state.entries.drain(..) {
            entry
                .carrier
                .connection
                .close(0u32.into(), b"network changed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn pooled_silence_requires_application_and_spaced_wire_sends_without_peer_packets() {
        let path = CarrierPath::new();
        let silent = || path.unresponsive_with_rtt(|| Duration::from_millis(10));
        path.sent();
        time::advance(Duration::from_secs(4)).await;
        assert!(!silent());

        path.submitted();
        time::advance(Duration::from_secs(4)).await;
        assert!(!silent());
        path.sent();
        path.sent();
        time::advance(Duration::from_millis(250)).await;
        path.sent();
        assert!(!silent());
        time::advance(Duration::from_millis(2750)).await;
        assert!(silent());
        assert!(!path.unresponsive_with_rtt(|| Duration::from_secs(1)));

        path.clear();
        assert!(!silent());
        path.submitted();
        assert!(!silent());
    }
}
