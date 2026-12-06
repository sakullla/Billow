use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::time::Instant;

use super::{doh::Http3Mode, NameServer, RouteStreamBox, StreamTarget, UpstreamAddrs};

const MAX_IDLE_STREAMS: usize = 16;
const IDLE_LIMIT: Duration = Duration::from_secs(10);

#[derive(PartialEq, Eq)]
struct TlsIdentity {
    host: String,
    skip_cert_verify: bool,
    http3: Http3Mode,
    name_cert_verify: Option<String>,
}

#[derive(PartialEq, Eq)]
pub(super) struct StreamKey {
    addrs: UpstreamAddrs,
    tls_identity: Option<TlsIdentity>,
    plain_http_host: Option<String>,
}

impl StreamKey {
    pub fn for_server(server: &NameServer, target: &StreamTarget<'_>, tls: bool) -> Option<Self> {
        let StreamTarget::Direct(addrs) = target else { return None };
        Self::for_direct_server(server, addrs, tls)
    }

    pub fn for_doh(server: &NameServer, target: &StreamTarget<'_>) -> Option<Self> {
        let mut key = Self::for_server(server, target, !server.plain_http)?;
        key.plain_http_host = server.plain_http.then(|| server.host.clone());
        Some(key)
    }

    pub fn for_direct_server(server: &NameServer, addrs: &UpstreamAddrs, tls: bool) -> Option<Self> {
        // A policy or selection may change the physical socket between queries.
        if server.respect_rules
            || server
                .proxy
                .as_deref()
                .is_some_and(|proxy| proxy != "DIRECT")
            || server.param("disable-reuse") == Some("true")
        {
            return None;
        }
        Some(Self {
            addrs: addrs.clone(),
            plain_http_host: None,
            tls_identity: tls.then(|| TlsIdentity {
                host: server.host.clone(),
                skip_cert_verify: server.skip_cert_verify(),
                http3: server.http3_mode(),
                name_cert_verify: server.name_cert_verify().map(str::to_owned),
            }),
        })
    }
}

struct IdleStream<T> {
    key: StreamKey,
    stream: T,
    expires: Instant,
}

pub(super) struct StreamPool<T = RouteStreamBox> {
    generation: AtomicU64,
    state: Mutex<PoolState<T>>,
}

struct PoolState<T> {
    streams: VecDeque<IdleStream<T>>,
    expiry_running: bool,
}

impl<T> Default for StreamPool<T> {
    fn default() -> Self {
        Self {
            generation: AtomicU64::new(0),
            state: Mutex::new(PoolState {
                streams: VecDeque::new(),
                expiry_running: false,
            }),
        }
    }
}

impl<T> PoolState<T> {
    fn discard_expired(&mut self, now: Instant) {
        // put() assigns each deadline under the lock, so the front is oldest.
        while self.streams.front().is_some_and(|idle| idle.expires <= now) {
            self.streams.pop_front();
        }
    }
}

impl<T: Send + 'static> StreamPool<T> {
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn take(&self, generation: u64, key: &StreamKey) -> Option<T> {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if generation != self.generation() {
            return None;
        }
        state.discard_expired(now);
        let index = state.streams.iter().rposition(|idle| &idle.key == key)?;
        state.streams.remove(index).map(|idle| idle.stream)
    }

    pub fn put(self: &Arc<Self>, generation: u64, key: StreamKey, stream: T) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if generation == self.generation() {
            self.put_locked(&mut state, key, stream);
        }
    }

    // HTTP/2 queries share a slot, including concurrent first handshakes.
    // An active stream holds its own session reference across eviction.
    pub fn shared(self: &Arc<Self>, generation: u64, key: StreamKey) -> T
    where
        T: Default + Clone,
    {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if generation != self.generation() {
            return T::default();
        }
        state.discard_expired(Instant::now());
        let slot = state
            .streams
            .iter()
            .position(|idle| idle.key == key)
            .and_then(|index| state.streams.remove(index))
            .map(|idle| idle.stream)
            .unwrap_or_default();
        self.put_locked(&mut state, key, slot.clone());
        slot
    }

    fn put_locked(self: &Arc<Self>, state: &mut PoolState<T>, key: StreamKey, stream: T) {
        if state.streams.len() == MAX_IDLE_STREAMS {
            state.streams.pop_front();
        }
        state.streams.push_back(IdleStream {
            key,
            stream,
            expires: Instant::now() + IDLE_LIMIT,
        });
        if !state.expiry_running {
            state.expiry_running = true;
            tokio::spawn(Self::expire(Arc::downgrade(self)));
        }
    }

    pub fn clear(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        // Framed queries may still be using a checked-out connection. Their
        // completions must not repopulate the pool after the flush.
        self.generation.fetch_add(1, Ordering::Release);
        state.streams.clear();
    }

    pub fn reclaim_expired(&self) {
        let now = Instant::now();
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .discard_expired(now);
    }

    async fn expire(pool: Weak<Self>) {
        loop {
            let deadline = {
                let Some(pool) = pool.upgrade() else { return };
                let mut state = pool.state.lock().unwrap_or_else(|error| error.into_inner());
                let now = Instant::now();
                state.discard_expired(now);
                match state.streams.front() {
                    Some(idle) => idle.expires,
                    None => {
                        state.expiry_running = false;
                        return;
                    }
                }
            };
            tokio::time::sleep_until(deadline).await;
        }
    }
}
