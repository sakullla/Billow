//! A file provider is identified by its configured path, including when an
//! editor or subscription client atomically replaces the underlying file.
use super::*;
use notify::{Event, EventKind, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Seek};
use std::sync::{Condvar, Weak};
use std::time::Instant;

pub(super) enum Source {
    Body(VehiclePayload),
    Indexable(File, FileIdentity),
    Missing(PathBuf),
    Failed(String),
}

impl Source {
    pub(super) fn bytes(self, limit: Option<u64>) -> Result<VehiclePayload, String> {
        match self {
            Self::Body(body) => Ok(body),
            Self::Indexable(mut file, identity) => {
                file.rewind().map_err(|e| e.to_string())?;
                let mut bytes = Vec::new();
                read_to(&mut file, &mut bytes, limit)?;
                identity.check(&file)?;
                Ok(VehiclePayload::saved(bytes))
            }
            Self::Missing(path) => Err(format!("provider file {} does not exist", path.display())),
            Self::Failed(error) => Err(error),
        }
    }
}

fn read_to(file: &mut File, writer: &mut impl Write, limit: Option<u64>) -> Result<(), String> {
    let length = io::copy(
        &mut file.take(limit.unwrap_or(u64::MAX).saturating_add(1)),
        writer,
    )
    .map_err(|error| error.to_string())?;
    if let Some(max) = limit.filter(|max| length > *max) {
        return Err(format!("payload is {length} bytes, above size-limit {max}"));
    }
    Ok(())
}

pub(super) fn open(
    input: ProviderInput<'_>,
    path: &Path,
) -> Result<Option<(Source, Stamp)>, String> {
    let (limit, indexable) = match input {
        ProviderInput::Rule(cfg) => (
            cfg.size_limit,
            cfg.behavior == RuleBehavior::Classical
                && matches!(cfg.format, RuleFormat::Text | RuleFormat::Yaml),
        ),
        ProviderInput::Proxy(cfg) => (cfg.size_limit, false),
    };
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular provider file", path.display()));
    }
    if let Some(limit) = limit {
        if meta.len() > limit {
            return Err(format!(
                "payload is {} bytes, above size-limit {limit}",
                meta.len()
            ));
        }
    }
    let identity = FileIdentity::of(&meta);
    let at = meta.modified().unwrap_or_else(|_| SystemTime::now());
    let (source, digest) = if indexable && meta.len() >= 1024 * 1024 {
        let mut hash = Sha256::new();
        read_to(&mut file, &mut hash, limit)?;
        file.rewind().map_err(|e| e.to_string())?;
        identity.check(&file)?;
        (Source::Indexable(file, identity), hash.finalize().into())
    } else {
        let mut bytes = Vec::new();
        read_to(&mut file, &mut bytes, limit)?;
        identity.check(&file)?;
        let digest = Sha256::digest(&bytes).into();
        (Source::Body(VehiclePayload::saved(bytes)), digest)
    };
    Ok(Some((
        source,
        Stamp {
            digest,
            at,
            file: Some(identity),
        },
    )))
}

impl RuleProviders {
    pub(super) fn update_file(
        &self,
        kind: Kind,
        name: &str,
        path: &Path,
        automatic: bool,
    ) -> Result<ProviderUpdate, ConfigError> {
        let refresh = &self.refreshes[&(kind, name.to_owned())];
        let _guard = refresh.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.lock_commits().check_active()?;
        let input = match kind {
            Kind::Rule => ProviderInput::Rule(&self.slots[name].config),
            Kind::Proxy => ProviderInput::Proxy(&self.proxy_slots[name].config),
        };
        let (source, mut stamp) = open(input, path)
            .map_err(|e| {
                ConfigError::Unsupported(format!("{}-provider '{name}': {e}", kind.label()))
            })?
            .ok_or_else(|| {
                ConfigError::Unsupported(format!(
                    "{}-provider '{name}': file {} does not exist",
                    kind.label(),
                    path.display()
                ))
            })?;
        if automatic
            && refresh
                .stamp()
                .is_some_and(|old| old.digest == stamp.digest)
        {
            let (generation, entries) = match kind {
                Kind::Rule => {
                    let current = self.slots[name].snapshot();
                    (current.generation, current.compiled.count)
                }
                Kind::Proxy => {
                    let current = self.proxy_slots[name].snapshot();
                    (current.generation, current.proxies.len())
                }
            };
            stamp.at = SystemTime::now();
            refresh.record(stamp);
            return Ok(ProviderUpdate {
                name: name.to_owned(),
                generation,
                entries,
                vehicle: "file",
                updated_at: stamp.at,
            });
        }
        let update = match kind {
            Kind::Rule => self.update_rule_inner(name, Some(source), None)?,
            Kind::Proxy => self.update_proxy_inner(name, Some(source), GeneratedCachePolicy::Required)?,
        };
        stamp.at = update.updated_at;
        refresh.record(stamp);
        Ok(update)
    }
}

const DEBOUNCE: Duration = Duration::from_millis(100);
const RECONCILE: Duration = Duration::from_secs(30);
const FIRST_REBIND: Duration = Duration::from_millis(250);
// Reload may retire a registry while its worker is still compiling a large
// local rule file. Bound these expensive operations across all generations.
static FILE_READERS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(if cfg!(target_os = "ios") { 1 } else { 2 });

#[derive(Default)]
struct Queue {
    state: Mutex<Pending>,
    wake: Condvar,
}

#[derive(Default)]
struct Pending {
    // At most one deadline per configured path, regardless of event volume.
    paths: BTreeMap<usize, Instant>,
    stopped: bool,
}

impl Queue {
    fn mark(&self, indices: impl IntoIterator<Item = usize>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + DEBOUNCE;
        let mut changed = false;
        for index in indices {
            state.paths.insert(index, deadline);
            changed = true;
        }
        if changed {
            self.wake.notify_one();
        }
    }

    fn next(&self, scan: Instant) -> Option<Vec<usize>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if state.stopped {
                return None;
            }
            let now = Instant::now();
            let mut due = Vec::new();
            state.paths.retain(|&index, deadline| {
                if *deadline > now {
                    return true;
                }
                due.push(index);
                false
            });
            if !due.is_empty() || scan <= now {
                return Some(due);
            }
            let deadline = state
                .paths
                .values()
                .copied()
                .min()
                .unwrap_or(scan)
                .min(scan);
            state = self
                .wake
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn stop(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).stopped = true;
        self.wake.notify_one();
    }
}

// Dropping the Tokio runtime may cancel the stop listener before it is polled.
struct StopFileWatcher(Arc<Queue>);
impl Drop for StopFileWatcher {
    fn drop(&mut self) {
        self.0.stop();
    }
}

struct WatchedPath {
    path: PathBuf,
    subscribers: Vec<(Kind, String)>,
    observed: Option<FileIdentity>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileIdentity {
    modified: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    changed: (i64, i64),
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    device: u64,
}

impl FileIdentity {
    fn read(path: &Path) -> Option<Self> {
        path.metadata().ok().map(|meta| Self::of(&meta))
    }

    pub(super) fn check(&self, file: &File) -> Result<(), String> {
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if Self::of(&meta) != *self {
            return Err("file changed while reading provider".into());
        }
        Ok(())
    }

    pub(super) fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            #[cfg(unix)]
            changed: (meta.ctime(), meta.ctime_nsec()),
            #[cfg(unix)]
            inode: meta.ino(),
            #[cfg(unix)]
            device: meta.dev(),
        }
    }
}

impl RuleProviders {
    pub(super) fn spawn_file_watcher(
        self: &Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut paths = BTreeMap::<PathBuf, Vec<_>>::new();
        for (key, refresh) in &self.refreshes {
            if let Trigger::File(path) = &refresh.trigger {
                paths.entry(path.clone()).or_default().push(key.clone());
            }
        }
        if paths.is_empty() || *stop.borrow() {
            return;
        }
        let paths = paths
            .into_iter()
            .map(|(path, subscribers)| {
                // Shared files may have been replaced between two startup reads.
                let stamps = || {
                    subscribers
                        .iter()
                        .map(|key| self.refreshes[key].stamp().and_then(|s| s.file))
                };
                let first = stamps().next().flatten();
                let observed = first.filter(|id| stamps().all(|s| s == Some(*id)));
                WatchedPath {
                    path,
                    subscribers,
                    observed,
                }
            })
            .collect();
        let queue = Arc::new(Queue::default());
        let guard = StopFileWatcher(queue.clone());
        let registry = Arc::downgrade(self);
        if let Err(error) = std::thread::Builder::new()
            .name("provider-files".into())
            .spawn(move || monitor(registry, paths, queue))
        {
            tracing::warn!(%error, "could not start file provider watcher");
            return;
        }
        tokio::spawn(async move {
            let _guard = guard;
            let _ = stop.changed().await;
        });
    }
}

fn event_targets(
    event: notify::Result<Event>,
    names: &BTreeMap<PathBuf, Vec<usize>>,
    count: usize,
    queue: &Queue,
) {
    let event = match event {
        Ok(event) if !event.need_rescan() && !event.paths.is_empty() => event,
        _ => {
            queue.mark(0..count);
            return;
        }
    };
    match event.kind {
        EventKind::Access(notify::event::AccessKind::Close(notify::event::AccessMode::Write)) => {}
        EventKind::Access(_)
        | EventKind::Modify(notify::event::ModifyKind::Metadata(
            notify::event::MetadataKind::AccessTime,
        )) => return,
        _ => {}
    }
    queue.mark(
        event
            .paths
            .iter()
            .filter_map(|path| names.get(path))
            .flatten()
            .copied(),
    );
}

fn monitor(registry: Weak<RuleProviders>, mut paths: Vec<WatchedPath>, queue: Arc<Queue>) {
    let mut names = BTreeMap::<PathBuf, Vec<usize>>::new();
    let mut watch_paths = BTreeSet::new();
    for (index, entry) in paths.iter().enumerate() {
        // FSEvents reports canonical paths (e.g. /private/var on macOS).
        // Keep both the directory entry and the resolved symlink destination.
        let mut aliases = BTreeSet::from([entry.path.clone()]);
        if let (Some(parent), Some(name)) = (entry.path.parent(), entry.path.file_name()) {
            if let Ok(parent) = parent.canonicalize() {
                aliases.insert(parent.join(name));
            }
        }
        if let Ok(target) = entry.path.canonicalize() {
            aliases.insert(target);
        }
        for alias in aliases {
            #[cfg(target_os = "ios")]
            watch_paths.insert(alias.clone());
            #[cfg(not(target_os = "ios"))]
            if let Some(parent) = alias.parent() {
                watch_paths.insert(
                    parent
                        .canonicalize()
                        .unwrap_or_else(|_| parent.to_path_buf()),
                );
            }
            names.entry(alias).or_default().push(index);
        }
    }
    let callback_queue = queue.clone();
    let count = paths.len();
    let mut watcher = notify::recommended_watcher(move |event| {
        event_targets(event, &names, count, &callback_queue)
    })
    .ok();
    let mut watched = BTreeMap::new();
    let mut scan = Instant::now();
    let mut retry = FIRST_REBIND;
    // The first scan reconciles the parsed file identities after registration.
    while let Some(due) = queue.next(scan) {
        let now = Instant::now();
        if now >= scan {
            // Recover from missing directories, event overflow and filesystems
            // that do not deliver native events. Idle scans read metadata only.
            let mut incomplete = watcher.is_none();
            for target in &watch_paths {
                let identity = target
                    .metadata()
                    .ok()
                    .filter(|m| {
                        if cfg!(target_os = "ios") {
                            m.is_file()
                        } else {
                            m.is_dir()
                        }
                    })
                    .map(|m| FileIdentity::of(&m));
                // Directory mtimes change when unrelated siblings are edited.
                // Re-arm a watch when the watched object itself is replaced.
                let key = identity.as_ref().map(|id| {
                    #[cfg(unix)]
                    {
                        (id.device, id.inode)
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = id;
                        ()
                    }
                });
                if watched.get(target) != key.as_ref() {
                    if let Some(watcher) = &mut watcher {
                        if watched.remove(target).is_some() {
                            let _ = watcher.unwatch(target);
                        }
                        if let Some(key) = key {
                            if watcher.watch(target, RecursiveMode::NonRecursive).is_ok() {
                                watched.insert(target.clone(), key);
                            }
                        }
                    }
                }
                incomplete |= !watched.contains_key(target);
            }
            for (index, entry) in paths.iter_mut().enumerate() {
                let identity = FileIdentity::read(&entry.path);
                if identity != entry.observed {
                    entry.observed = identity;
                    queue.mark([index]);
                }
            }
            if incomplete {
                scan = now + retry;
                retry = (retry * 2).min(Duration::from_secs(2));
            } else {
                scan = now + RECONCILE;
                retry = FIRST_REBIND;
            }
        }
        for index in due {
            let Ok(_permit) = FILE_READERS.try_acquire() else {
                queue.mark([index]);
                continue;
            };
            let Some(registry) = registry.upgrade() else {
                return;
            };
            if registry.lock_commits().retired {
                return;
            }
            let entry = &mut paths[index];
            entry.observed = FileIdentity::read(&entry.path);
            #[cfg(target_os = "ios")]
            {
                scan = Instant::now();
            }
            if entry.observed.is_none() {
                continue;
            }
            for (kind, name) in &entry.subscribers {
                if let Err(error) = registry.update_file(*kind, name, &entry.path, true) {
                    tracing::debug!(provider = %name, %error, "file provider update failed");
                }
            }
        }
    }
}
