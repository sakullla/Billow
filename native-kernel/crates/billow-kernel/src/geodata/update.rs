//! One download per configuration. Blocking DNS and HTTP run outside Tokio
//! so retiring a configuration never has to join a resolver or connect call.
use super::{
    live::Selector, GeoDownload, GeoFile, GeoFiles, GeoIpSource, GeoSiteDatabase, Geodata,
};
use crate::config::{ConfigError, GeoUrls, GeodataRequirements};
use crate::engine::RuntimeSnapshot;
use crate::provider::{geodata_source, ReloadCaches, Transfer};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use tokio::sync::{oneshot, watch, Semaphore};

static WORKERS: Semaphore = Semaphore::const_new(2);

#[derive(Default)]
struct State {
    retired: bool,
    transfer: Option<Arc<Transfer>>,
    hashes: BTreeMap<GeoFile, [u8; 32]>,
}

pub(crate) struct GeoUpdater {
    dir: Option<PathBuf>,
    source: GeoIpSource,
    urls: GeoUrls,
    state: Mutex<State>,
    ready: Condvar,
    requirements_changed: watch::Sender<()>,
}

impl std::fmt::Debug for GeoUpdater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoUpdater")
            .field("dir", &self.dir)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl GeoUpdater {
    pub(crate) fn new(dir: Option<PathBuf>, source: GeoIpSource, urls: GeoUrls) -> Self {
        Self {
            dir,
            source,
            urls,
            state: Mutex::default(),
            ready: Condvar::new(),
            requirements_changed: watch::channel(()).0,
        }
    }

    fn begin(
        self: &Arc<Self>,
        transfer: Option<Arc<Transfer>>,
        wait: bool,
    ) -> Result<GeoJob, String> {
        let transfer = transfer.unwrap_or_default();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if state.retired {
                return Err("GEO configuration retired".into());
            }
            transfer.active()?;
            if state.transfer.is_none() {
                break;
            }
            if !wait {
                return Err("GEO database is updating".into());
            }
            state = self
                .ready
                .wait_timeout(state, Duration::from_millis(250))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        let permit = WORKERS.try_acquire().map_err(|_| "GEO workers are busy")?;
        state.transfer = Some(transfer.clone());
        Ok(GeoJob {
            updater: self.clone(),
            transfer,
            permit: Some(permit),
        })
    }

    pub(crate) fn load_additions(
        self: &Arc<Self>,
        live: &Arc<super::live::LiveGeodata>,
        selectors: &BTreeSet<Selector>,
        tls: &Arc<crate::outbound::tls::ClientTls>,
        user_agent: &str,
        transfer: Option<Arc<Transfer>>,
    ) -> Result<(super::live::Addition, ReloadCaches, GeoJob), ConfigError> {
        let dir = self.dir.as_deref().ok_or_else(|| {
            ConfigError::Unsupported("GEOSITE/GEOIP/IP-ASN rules require --geosite-dir".into())
        })?;
        let job = self
            .begin(transfer, true)
            .map_err(ConfigError::InvalidValue)?;
        let base = live.snapshot();
        let mut caches = ReloadCaches::default();
        let data = Geodata::load_additions(
            &base,
            dir,
            self.source,
            selectors,
            &live.active_selectors(),
            GeoDownload {
                urls: &self.urls,
                tls,
                user_agent,
                caches: &mut caches,
                transfer: Some(&job.transfer),
            },
        )?;
        Ok((live.addition(base, data), caches, job))
    }

    pub(crate) fn retire(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.retired = true;
        if let Some(transfer) = &state.transfer {
            transfer.cancel();
        }
        self.ready.notify_all();
    }
}

pub(crate) struct GeoJob {
    updater: Arc<GeoUpdater>,
    transfer: Arc<Transfer>,
    permit: Option<tokio::sync::SemaphorePermit<'static>>,
}

impl GeoJob {
    pub(crate) fn active(&self) -> Result<(), ConfigError> {
        self.transfer.active().map_err(ConfigError::InvalidValue)
    }

    pub(crate) fn notify_requirements_changed(&self) {
        self.updater.requirements_changed.send_replace(());
    }
}

impl Drop for GeoJob {
    fn drop(&mut self) {
        drop(self.permit.take());
        self.updater
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .transfer
            .take();
        self.updater.ready.notify_all();
    }
}

impl RuntimeSnapshot {
    fn geo_files(&self, dir: &Path, req: &GeodataRequirements) -> GeoFiles {
        GeoFiles::resolve(
            dir,
            geodata_source(&self.config),
            !req.geosite_keys.is_empty(),
            req.geoip,
            req.asn,
            &req.geosite_keys,
        )
    }

    pub(crate) async fn update_geo(self: &Arc<Self>) -> Result<(), String> {
        if self.geo_update.dir.is_none() {
            return Ok(());
        }
        let job = self.geo_update.begin(None, false)?;

        let runtime = self.clone();
        let (tx, rx) = oneshot::channel();
        let worker = std::thread::Builder::new()
            .name("geo-update".into())
            .spawn(move || {
                let result = runtime.groups.egress.in_thread(|| runtime.prepare_geo(&job.transfer))
                    .map_err(|e| e.to_string());
                drop(job);
                let _ = tx.send(result);
            });
        worker.map_err(|error| error.to_string())?;
        rx.await
            .map_err(|_| "GEO update worker stopped".to_string())?
    }

    fn prepare_geo(&self, transfer: &Transfer) -> Result<(), ConfigError> {
        let dir = self
            .geo_update
            .dir
            .as_deref()
            .expect("update requires a directory");
        let live = &self.providers.geodata;
        let revision = self.providers.lock_commits().revision;
        let requirements = live.requirements();
        let files = self.geo_files(dir, &requirements);
        if files.remote.is_empty() {
            return Ok(());
        }
        let mut hashes = BTreeMap::new();
        let mut sources = Vec::new();
        let mut caches = ReloadCaches::default();
        for (kind, path) in files.remote {
            transfer.active().map_err(ConfigError::InvalidValue)?;
            let (source, hash) = caches.download_geo(
                path.clone(),
                kind.url(&self.config.geox_url),
                &self.tls,
                &self.config.resource_http.user_agent,
                Some(transfer),
            )?;
            hashes.insert(kind, hash);
            let changed = source != path;
            sources.push((kind, source, changed));
        }
        let bytes_changed = caches.changes_files();
        let state = self
            .geo_update
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if state.retired {
            return Err(ConfigError::InvalidValue(
                "GEO configuration retired".into(),
            ));
        }
        if !bytes_changed && state.hashes == hashes {
            return Ok(());
        }
        drop(state);

        let mut data = Geodata {
            mode: Some(geodata_source(&self.config)),
            ..Default::default()
        };
        if files.local_sites {
            data.geosite = GeoSiteDatabase::load_text(dir, &requirements.geosite_keys)?;
        }
        for (kind, source, changed) in sources {
            transfer.active().map_err(ConfigError::InvalidValue)?;
            kind.read_into(&source, &mut data, changed, &requirements, None)?;
        }
        data.geosite
            .add_local_lists(dir, &requirements.geosite_keys)?;
        let replacement = live.prepare(data)?;
        let mut commits = self.providers.lock_commits();
        let mut state = self
            .geo_update
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if state.retired || commits.retired || commits.revision != revision {
            return Err(ConfigError::InvalidValue(
                "configuration or providers changed during GEO update".into(),
            ));
        }
        live.install(replacement, caches)?;
        state.hashes = hashes;
        commits.revision += 1;
        if let Some(dns) = &self.dns {
            dns.clear_cache();
        }
        Ok(())
    }

    pub(crate) fn spawn_geo_scheduler(self: &Arc<Self>, mut stop: watch::Receiver<bool>) {
        let hours = self.config.geo_update_interval;
        let Some(dir) = &self.geo_update.dir else {
            return;
        };
        if !self.config.geo_auto_update || hours == 0 {
            return;
        }
        let interval = Duration::from_secs(hours.saturating_mul(3600));
        let runtime = self.clone();
        let dir = dir.clone();
        let mut requirements = self.geo_update.requirements_changed.subscribe();
        tokio::spawn(async move {
            let due = || {
                runtime
                    .geo_files(&dir, &runtime.providers.geodata.requirements())
                    .remote
                    .iter()
                    .map(|(_, path)| {
                        let age = std::fs::metadata(path)
                            .and_then(|file| file.modified())
                            .ok()
                            .map_or(interval, |mtime| mtime.elapsed().unwrap_or_default());
                        interval.saturating_sub(age)
                    })
                    .min()
            };
            let mut delay = due();
            while !*stop.borrow_and_update() {
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    changed = requirements.changed() => {
                        if changed.is_err() { break; }
                        delay = due();
                        continue;
                    }
                    _ = async {
                        match delay {
                            Some(delay) => tokio::time::sleep(delay).await,
                            None => std::future::pending().await,
                        }
                    } => {}
                }
                let result = runtime.update_geo().await;
                delay = Some(if let Err(error) = result {
                    tracing::warn!(%error, "scheduled GEO update failed");
                    interval.min(Duration::from_secs(300))
                } else {
                    interval
                });
            }
        });
    }
}
