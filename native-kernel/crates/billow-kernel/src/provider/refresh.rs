//! Positive-interval HTTP subscriptions of one installed configuration.
use super::*;
use sha2::{Digest, Sha256};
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
            digest: Sha256::digest(&payload.bytes).into(),
            at: modified.unwrap_or_else(SystemTime::now),
        }
    }
}

#[derive(Debug)]
pub(super) enum Trigger {
    Http(Duration),
    File(PathBuf),
}

#[derive(Debug)]
pub(super) struct Refresh {
    pub(super) trigger: Trigger,
    pub(super) gate: Mutex<()>,
    stamp: Mutex<Option<Stamp>>,
}

impl Refresh {
    pub(super) fn new(trigger: Trigger, stamp: Option<Stamp>) -> Self {
        Self {
            trigger,
            gate: Mutex::default(),
            stamp: Mutex::new(stamp),
        }
    }

    pub(super) fn stamp(&self) -> Option<Stamp> {
        *self.stamp.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn record(&self, stamp: Stamp) {
        *self.stamp.lock().unwrap_or_else(|e| e.into_inner()) = Some(stamp);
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
            let Trigger::Http(interval) = refresh.trigger else {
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
                    let result = registry.egress.in_thread(|| registry.pull_once(kind, &worker_name, &transfer));
                    let _ = tx.send(result);
                });
            let success = if worker.is_err() {
                false
            } else {
                match tokio::time::timeout(Duration::from_secs(60), &mut rx).await {
                    Ok(reply) => matches!(reply, Ok(Ok(()))),
                    Err(_) => {
                        drop(cancel);
                        matches!(rx.await, Ok(Ok(())))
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

    fn pull_once(&self, kind: Kind, name: &str, transfer: &Arc<Transfer>) -> Result<(), ConfigError> {
        let refresh = &self.refreshes[&(kind, name.to_owned())];
        let _guard = refresh.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.lock_commits().check_active()?;
        transfer.active().map_err(ConfigError::Unsupported)?;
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
        let fetch = Fetch::Scheduled(transfer);
        let payload = if let Some(proxy) = named_route(vehicle, proxy) {
            self.fetch_routed(vehicle, headers, limit, proxy, fetch)?
        } else {
            read_vehicle(vehicle, headers, limit, &self.base_dir, &self.tls, fetch, None)
                .map_err(ConfigError::Unsupported)?
        };
        transfer.active().map_err(ConfigError::Unsupported)?;
        let stamp = Stamp::from_payload(&payload);
        if let Some(old) = refresh.stamp().filter(|old| old.digest == stamp.digest) {
            let mut commit = self.lock_commits();
            commit.check_active()?;
            // Recreate a deleted or altered cache before acknowledging success.
            if let VehicleCache::Download { path, .. } = &payload.cache {
                if !touch_matching_cache(path, &payload.bytes, old.at, stamp.at) {
                    payload
                        .save(GeneratedCachePolicy::Required)
                        .map_err(ConfigError::Unsupported)?;
                    commit.revision += 1;
                }
            }
            refresh.record(stamp);
            return Ok(());
        }
        match kind {
            Kind::Rule => self.update_rule_inner(name, Some(Source::Body(payload)), Some(transfer.clone()))?,
            Kind::Proxy => self.update_proxy_inner(name, Some(Source::Body(payload)))?,
        };
        Ok(())
    }

    pub(crate) fn last_rule_check(&self, name: &str, fallback: SystemTime) -> SystemTime {
        self.last_check(Kind::Rule, name, fallback)
    }

    pub(crate) fn last_proxy_check(&self, name: &str, fallback: SystemTime) -> SystemTime {
        self.last_check(Kind::Proxy, name, fallback)
    }

    fn last_check(&self, kind: Kind, name: &str, fallback: SystemTime) -> SystemTime {
        self.refreshes
            .get(&(kind, name.to_owned()))
            .and_then(Refresh::stamp)
            .map_or(fallback, |stamp| stamp.at)
    }
}

fn touch_matching_cache(path: &Path, bytes: &[u8], last: SystemTime, at: SystemTime) -> bool {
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
    if file.metadata().and_then(|meta| meta.modified()).ok() == Some(last) {
        return file.set_modified(at).is_ok();
    }
    let mut buffer = [0; 8192];
    for part in bytes.chunks(buffer.len()) {
        if file.read_exact(&mut buffer[..part.len()]).is_err() || &buffer[..part.len()] != part {
            return false;
        }
    }
    file.set_modified(at).is_ok()
}
