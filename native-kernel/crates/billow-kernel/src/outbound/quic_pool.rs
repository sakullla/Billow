use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::{self, Instant};

use crate::proxies::Proxy;

use super::quic::DialRoute;
use super::tls::ClientTls;
use super::{DialError, DialSetup};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);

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
}

pub(super) struct Carrier<T> {
    pub(super) connection: quinn::Connection,
    pub(super) endpoint: quinn::Endpoint,
    pub(super) state: T,
    draining: AtomicBool,
}

impl<T> Carrier<T> {
    pub(super) fn new(
        connection: quinn::Connection,
        endpoint: quinn::Endpoint,
        state: T,
    ) -> Arc<Self> {
        Arc::new(Self {
            connection,
            endpoint,
            state,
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

impl<T> State<T> {
    fn sweep(&mut self) {
        let now = Instant::now();
        self.entries.retain(|entry| {
            entry.carrier.connection.close_reason().is_none()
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
        let reuse = |state: &mut State<T>| {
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
            let mut state = self.state.lock().expect("QUIC pool");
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
            let mut state = self.state.lock().expect("QUIC pool");
            state.check_generation(generation, self.protocol)?;
            if let Some(reused) = reuse(&mut state) {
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

    #[cfg(feature = "device-vpn")]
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
