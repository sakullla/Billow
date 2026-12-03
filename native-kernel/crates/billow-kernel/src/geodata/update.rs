//! One download per configuration. Blocking DNS and HTTP run outside Tokio
//! so retiring a configuration never has to join a resolver or connect call.
use super::{GeoFile, GeoFiles, GeoSiteDatabase, Geodata};
use crate::config::{ConfigError, GeodataRequirements};
use crate::engine::RuntimeSnapshot;
use crate::provider::{ReloadCaches, Transfer, geodata_source};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Semaphore, oneshot, watch};

static WORKERS: Semaphore = Semaphore::const_new(2);

#[derive(Default)]
struct State {
    retired: bool,
    transfer: Option<Arc<Transfer>>,
    hashes: BTreeMap<GeoFile, [u8; 32]>,
}

pub(crate) struct GeoUpdater {
    dir: Option<PathBuf>,
    state: Mutex<State>,
}

impl GeoUpdater {
    pub(crate) fn new(dir: Option<PathBuf>) -> Self {
        Self {
            dir,
            state: Mutex::default(),
        }
    }

    pub(crate) fn retire(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.retired = true;
        if let Some(transfer) = &state.transfer {
            transfer.cancel();
        }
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
        let (permit, transfer) = {
            let mut state = self
                .geo_update
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.retired {
                return Err("GEO configuration retired".into());
            }
            if state.transfer.is_some() {
                return Err("GEO database is updating".into());
            }
            let permit = WORKERS.try_acquire().map_err(|_| "GEO workers are busy")?;
            let transfer = Arc::new(Transfer::default());
            state.transfer = Some(transfer.clone());
            (permit, transfer)
        };

        let runtime = self.clone();
        let (tx, rx) = oneshot::channel();
        let worker = std::thread::Builder::new()
            .name("geo-update".into())
            .spawn(move || {
                let _permit = permit;
                let result = runtime.prepare_geo(&transfer).map_err(|e| e.to_string());
                runtime
                    .geo_update
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .transfer
                    .take();
                let _ = tx.send(result);
            });
        if let Err(e) = worker {
            self.geo_update
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .transfer
                .take();
            return Err(e.to_string());
        }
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
            kind.read_into(&source, &mut data, changed)?;
        }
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
        let files = self.geo_files(dir, &self.providers.geodata.requirements());
        if files.remote.is_empty() {
            return;
        }
        let age = files
            .remote
            .iter()
            .map(|(_, path)| {
                std::fs::metadata(path)
                    .and_then(|file| file.modified())
                    .ok()
                    .map_or(interval, |mtime| mtime.elapsed().unwrap_or_default())
            })
            .max()
            .unwrap_or_default();
        let mut delay = interval.saturating_sub(age);
        let runtime = self.clone();
        tokio::spawn(async move {
            while !*stop.borrow_and_update() {
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    _ = tokio::time::sleep(delay) => {}
                }
                let result = runtime.update_geo().await;
                delay = if let Err(error) = result {
                    tracing::warn!(%error, "scheduled GEO update failed");
                    interval.min(Duration::from_secs(300))
                } else {
                    interval
                };
            }
        });
    }
}
