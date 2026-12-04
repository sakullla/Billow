//! Manual and scheduled HTTP subscription updates for one installed configuration.
use super::*;
use std::net::Shutdown;
use tokio::sync::{oneshot, watch, Semaphore};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    Rule,
    Proxy,
}

impl Kind {
    pub(super) fn label(self) -> &'static str {
        match self {
            Kind::Rule => "rule",
            Kind::Proxy => "proxy",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Stamp {
    pub(super) digest: [u8; 32],
    pub(super) file: Option<files::FileIdentity>,
    pub(super) at: SystemTime,
}

impl Stamp {
    pub(super) fn from_payload(payload: &VehiclePayload) -> Self {
        let modified = match &payload.cache {
            VehicleCache::Reused(path) => path.metadata().and_then(|meta| meta.modified()).ok(),
            _ => None,
        };
        Self {
            file: None,
            digest: payload.digest(),
            at: modified.unwrap_or_else(SystemTime::now),
        }
    }
}

#[derive(Debug)]
pub(super) enum Trigger {
    Http(Option<Duration>),
    File(PathBuf),
}

#[derive(Debug)]
pub(super) struct Refresh {
    pub(super) trigger: Trigger,
    pub(super) gate: Mutex<()>,
    state: Mutex<RefreshState>,
}

#[derive(Debug)]
struct RefreshState {
    stamp: Option<Stamp>,
    subscription: Option<subscription::Info>,
}

impl Refresh {
    pub(super) fn new(trigger: Trigger, stamp: Option<Stamp>, subscription: Option<subscription::Info>) -> Self {
        Self {
            trigger,
            gate: Mutex::default(),
            state: Mutex::new(RefreshState { stamp, subscription }),
        }
    }

    pub(super) fn stamp(&self) -> Option<Stamp> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).stamp
    }

    pub(super) fn record(&self, stamp: Stamp) {
        self.record_http(stamp, None);
    }

    pub(super) fn record_http(&self, stamp: Stamp, subscription: Option<subscription::Info>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.stamp = Some(stamp);
        if let Some(info) = subscription {
            state.subscription = Some(info);
        }
    }
}

// A stopped runtime drops the timer immediately. Interrupt an established TCP
// or TLS read even when the server has sent only part of the response.
#[derive(Default)]
pub(crate) struct Transfer {
    state: Mutex<TransferState>,
    cancelled: watch::Sender<bool>,
}

#[derive(Default)]
struct TransferState {
    cancelled: bool,
    socket: Option<TcpStream>,
}

impl Transfer {
    pub(crate) fn active(&self) -> Result<(), String> {
        if self.state.lock().unwrap_or_else(|e| e.into_inner()).cancelled {
            return Err("provider refresh cancelled".into());
        }
        Ok(())
    }

    pub(crate) fn cancel(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.cancelled = true;
        self.cancelled.send_replace(true);
        if let Some(tcp) = state.socket.take() {
            let _ = tcp.shutdown(Shutdown::Both);
        }
    }

    pub(super) fn attach(&self, tcp: &TcpStream) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.cancelled {
            return Err("provider refresh cancelled".into());
        }
        state.socket = Some(tcp.try_clone().map_err(|error| error.to_string())?);
        Ok(())
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<bool> {
        self.cancelled.subscribe()
    }
}

struct CancelTransfer {
    transfer: Arc<Transfer>,
}

impl Drop for CancelTransfer {
    fn drop(&mut self) {
        self.transfer.cancel();
    }
}

const CONCURRENCY: usize = if cfg!(target_os = "ios") { 2 } else { 4 };
// DNS and connect are blocking platform calls. Keep the permit with the
// worker until it exits, including across kernel restarts and config reloads.
static WORKERS: Semaphore = Semaphore::const_new(CONCURRENCY);

impl RuleProviders {
    pub(crate) fn spawn_refreshes(self: &Arc<Self>, stop: watch::Receiver<bool>) {
        self.spawn_file_watcher(stop.clone());
        for ((kind, name), refresh) in &self.refreshes {
            let Trigger::Http(Some(interval)) = refresh.trigger else {
                continue;
            };
            if interval.is_zero() && refresh.stamp().is_some() {
                continue;
            }
            let registry = self.clone();
            let (kind, name) = (*kind, name.clone());
            let mut stop = stop.clone();
            let remaining = refresh.stamp().map_or(Duration::ZERO, |stamp| {
                interval.saturating_sub(stamp.at.elapsed().unwrap_or_default())
            });
            tokio::spawn(async move {
                if *stop.borrow() {
                    return;
                }
                tokio::select! {
                    biased;
                    _ = stop.changed() => {}
                    _ = registry.poll_provider(kind, name, interval, remaining) => {}
                }
            });
        }
    }

    async fn poll_provider(
        self: Arc<Self>,
        kind: Kind,
        name: String,
        interval: Duration,
        mut delay: Duration,
    ) {
        let base = interval.min(Duration::from_secs(10));
        let mut retry = base;
        loop {
            tokio::time::sleep(delay).await;
            let permit = WORKERS
                .acquire()
                .await
                .expect("provider semaphore is never closed");
            let cancel = CancelTransfer {
                transfer: Arc::default(),
            };
            let transfer = cancel.transfer.clone();
            let registry = self.clone();
            let worker_name = name.clone();
            let (tx, mut rx) = oneshot::channel();
            // Do not put the blocking fetch on the listener runtime. Dropping
            // that runtime waits for every spawn_blocking task, including DNS.
            let worker = std::thread::Builder::new()
                .name("provider-refresh".into())
                .spawn(move || {
                    let _permit = permit;
                    let result = registry.egress.in_thread(|| registry.update_http(kind, &worker_name, Some(&transfer)));
                    let _ = tx.send(result);
                });
            let success = if worker.is_err() {
                false
            } else {
                match tokio::time::timeout(Duration::from_secs(60), &mut rx).await {
                    Ok(reply) => matches!(reply, Ok(Ok(_))),
                    Err(_) => {
                        drop(cancel);
                        matches!(rx.await, Ok(Ok(_)))
                    }
                }
            };
            if interval.is_zero() {
                if !success {
                    tracing::warn!(provider = %name, ?kind, "initial provider fetch failed");
                }
                break;
            }
            if success {
                retry = base;
                delay = interval;
            } else {
                retry = retry.saturating_mul(2).min(interval);
                delay = retry;
                tracing::warn!(provider = %name, ?kind, retry_seconds = delay.as_secs(), "provider refresh failed");
            }
        }
    }

    pub(super) fn update_provider(&self, kind: Kind, name: &str) -> Result<ProviderUpdate, ConfigError> {
        match self.refreshes.get(&(kind, name.to_owned())).map(|refresh| &refresh.trigger) {
            Some(Trigger::File(path)) => self.update_file(kind, name, path, false),
            Some(Trigger::Http(_)) => self.egress.in_thread(|| self.update_http(kind, name, None)),
            None => match kind {
                Kind::Rule => self.update_rule_inner(name, None, None),
                Kind::Proxy => self.update_proxy_inner(name, None, GeneratedCachePolicy::BestEffort),
            },
        }
    }

    fn update_http(&self, kind: Kind, name: &str, transfer: Option<&Arc<Transfer>>) -> Result<ProviderUpdate, ConfigError> {
        let refresh = &self.refreshes[&(kind, name.to_owned())];
        let _guard = refresh.gate.lock().unwrap_or_else(|e| e.into_inner());
        let active = || -> Result<(), ConfigError> {
            if let Some(transfer) = transfer { transfer.active().map_err(ConfigError::Unsupported)?; }
            Ok(())
        };
        self.lock_commits().check_active()?;
        active()?;
        let (vehicle, headers, limit, proxy) = match kind {
            Kind::Rule => {
                let cfg = &self.slots[name].config;
                (&cfg.vehicle, &cfg.header, cfg.size_limit, cfg.proxy.as_deref())
            }
            Kind::Proxy => {
                let cfg = &self.proxy_slots[name].config;
                (&cfg.vehicle, &cfg.header, cfg.size_limit, cfg.proxy.as_deref())
            }
        };
        let ProviderVehicle::Http { url, path } = vehicle else {
            unreachable!("only HTTP providers have an HTTP refresh entry")
        };
        let proxy = named_route(vehicle, proxy);
        let route = self.router.get().map(|router| (router, proxy));
        if route.is_none() && proxy.is_some() {
            return Err(ConfigError::Unsupported("provider route is not running".into()));
        }
        let cache = http_cache_path(&self.base_dir, url, path.as_deref(), headers)
            .map_err(ConfigError::Unsupported)?;
        let old = refresh.stamp();
        let accepted = old.filter(|_| std::fs::symlink_metadata(&cache).is_ok_and(|meta| meta.is_file()))
            .map(|stamp| stamp.digest);
        let request = ResourceRequest {
            headers, tls: &self.tls, size_limit: limit, user_agent: &self.http.user_agent,
            transfer: transfer.map(Arc::as_ref), route, force_full: old.is_some() && accepted.is_none(),
        };
        let fetch = |request: &ResourceRequest<'_>, accepted| {
            let get = || download_http(request, url, &cache, path.is_none(), &self.base_dir, self.http.etag, accepted, kind);
            if route.is_some() { route::blocking(get) } else { get() }
                .map_err(|error| ConfigError::Unsupported(format!("{}-provider '{name}': {error}", kind.label())))
        };
        let payload = match fetch(&request, accepted)? {
            HttpDownload::Body(payload) => payload,
            HttpDownload::NotModified(subscription) => {
                let mut stamp = old.expect("304 requires an accepted snapshot");
                {
                    let commit = self.lock_commits();
                    commit.check_active()?;
                    active()?;
                    stamp.at = SystemTime::now();
                    if etag::verify_and_touch(&cache, stamp.digest, limit, stamp.at) {
                        let info = subscription.as_ref().map(subscription::Update::info);
                        if let Some(update) = subscription {
                            update.commit();
                        }
                        refresh.record_http(stamp, info);
                        return Ok(self.unchanged_update(kind, name, "http", stamp.at));
                    }
                }
                // The local body was removed or modified during the request.
                // An unconditional response lets us repair it from the origin.
                active()?;
                match fetch(&ResourceRequest { force_full: true, ..request }, None)? {
                    HttpDownload::Body(mut payload) => {
                        payload.metadata.subscription = payload.metadata.subscription.or(subscription);
                        payload
                    }
                    HttpDownload::NotModified(_) => unreachable!("retry does not send a validator"),
                }
            }
        };
        active()?;
        let stamp = Stamp::from_payload(&payload);
        let cache_policy = if transfer.is_some() {
            GeneratedCachePolicy::Required
        } else {
            GeneratedCachePolicy::BestEffort
        };
        if (kind == Kind::Proxy || transfer.is_some()) && old.is_some_and(|old| old.digest == stamp.digest) {
            let info = payload.subscription_info();
            let mut commit = self.lock_commits();
            commit.check_active()?;
            active()?;
            if touch_matching_cache(&cache, &payload.bytes, stamp.at) {
                payload.commit_metadata();
            } else {
                payload.save(cache_policy).map_err(ConfigError::Unsupported)?;
                commit.revision += 1;
            }
            refresh.record_http(stamp, info);
            return Ok(self.unchanged_update(kind, name, "http", stamp.at));
        }
        let source = Some(Source::Body(payload));
        match kind {
            Kind::Rule => self.update_rule_inner(name, source, transfer.cloned()),
            Kind::Proxy => self.update_proxy_inner(name, source, cache_policy),
        }
    }

    pub(super) fn unchanged_update(
        &self, kind: Kind, name: &str, vehicle: &'static str, updated_at: SystemTime,
    ) -> ProviderUpdate {
        let (generation, entries) = match kind {
            Kind::Rule => {
                let snapshot = self.slots[name].snapshot();
                (snapshot.generation, snapshot.compiled.count)
            }
            Kind::Proxy => {
                let snapshot = self.proxy_slots[name].snapshot();
                (snapshot.generation, snapshot.proxies.len())
            }
        };
        ProviderUpdate { name: name.to_owned(), generation, entries, vehicle, updated_at }
    }

    pub(crate) fn last_rule_check(&self, name: &str, fallback: SystemTime) -> SystemTime {
        self.last_check(Kind::Rule, name, fallback)
    }

    pub(crate) fn proxy_refresh_info(
        &self, name: &str, fallback: SystemTime,
    ) -> (SystemTime, Option<subscription::Info>) {
        self.refreshes.get(&(Kind::Proxy, name.to_owned()))
            .map_or((fallback, None), |refresh| {
                let state = refresh.state.lock().unwrap_or_else(|e| e.into_inner());
                (state.stamp.map_or(fallback, |stamp| stamp.at), state.subscription)
            })
    }

    fn last_check(&self, kind: Kind, name: &str, fallback: SystemTime) -> SystemTime {
        self.refreshes
            .get(&(kind, name.to_owned()))
            .and_then(Refresh::stamp)
            .map_or(fallback, |stamp| stamp.at)
    }
}

fn touch_matching_cache(path: &Path, bytes: &[u8], at: SystemTime) -> bool {
    if !std::fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.len() == bytes.len() as u64)
    {
        return false;
    }
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    else {
        return false;
    };
    let mut buffer = [0; 8192];
    for part in bytes.chunks(buffer.len()) {
        if file.read_exact(&mut buffer[..part.len()]).is_err() || &buffer[..part.len()] != part {
            return false;
        }
    }
    file.set_modified(at).is_ok()
}
