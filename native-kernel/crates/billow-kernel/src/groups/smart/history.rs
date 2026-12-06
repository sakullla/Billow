//! Profile-local persisted evidence. Only keyed digests and aggregate timings
//! leave the in-memory router. The lock covers read/merge/replace and clear.
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use memmap2::{MmapMut, MmapOptions};
use rand::{rngs::OsRng, RngCore};
use ring::hmac;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use sha2::{Digest, Sha256};

use super::{Affinity, Quality, RouteId, Scope, Timing, HISTORY_TTL, MAX_WARMUP_TRIALS};

const VERSION: u8 = 2;
const QUARANTINED: u64 = 1 << 63;
const MAX_ROWS: usize = 512;
const MAX_FILE: usize = 512 * 1024;
const BATCH_DELAY: Duration = Duration::from_secs(5);
const RETRY_DELAY: Duration = Duration::from_secs(60);

type Key = String;
type Rows = BTreeMap<Key, Row>;

fn millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedTiming {
    n: u32,
    age: u32,
    mean: f64,
    best: f64,
    recent: [f64; 3],
}

fn age(now: Instant, moment: Option<Instant>) -> Option<u32> {
    let age = now.saturating_duration_since(moment?);
    (age < HISTORY_TTL).then(|| age.as_millis() as u32)
}

fn moment(now: Instant, age: u32, offline_ms: u64) -> Option<Instant> {
    let d = Duration::from_millis(offline_ms.saturating_add(u64::from(age)));
    (d < HISTORY_TTL).then(|| now.checked_sub(d)).flatten()
}

impl SavedTiming {
    fn capture(t: &Timing, now: Instant) -> Option<Self> {
        Some(Self {
            n: t.samples,
            age: age(now, t.updated)?,
            mean: t.mean,
            best: t.best,
            recent: t.recent,
        })
    }
    fn restore(&self, now: Instant, offline_ms: u64) -> Option<Timing> {
        if self.n == 0
            || ![self.mean, self.best]
                .into_iter()
                .chain(self.recent)
                .all(|v| (0.0..=86_400_000.0).contains(&v))
        {
            return None;
        }
        Some(Timing {
            samples: self.n,
            updated: Some(moment(now, self.age, offline_ms)?),
            mean: self.mean,
            best: self.best,
            recent: self.recent,
            order: 0,
            previous_order: 0,
            slow_since: None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedQuality {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    usage: Option<Key>,
    dial: Option<SavedTiming>,
    response: Option<SavedTiming>,
    transfer: Option<SavedTiming>,
    failures: u32,
    last_failure: Option<u32>,
    last_silence: Option<u32>,
    uses: f64,
    last_use: Option<u32>,
}
impl SavedQuality {
    fn capture(q: &Quality, now: Instant, usage: Option<Key>) -> Self {
        Self {
            usage,
            dial: SavedTiming::capture(&q.dial, now),
            response: SavedTiming::capture(&q.response, now),
            transfer: SavedTiming::capture(&q.transfer, now),
            failures: q.failures,
            last_failure: age(now, q.last_failure),
            last_silence: age(now, q.last_silence),
            uses: q.uses,
            last_use: age(now, q.last_use),
        }
    }
    fn restore(&self, now: Instant, offline_ms: u64) -> Option<Quality> {
        if !(0.0..=1e12).contains(&self.uses) {
            return None;
        }
        let t = |s: &Option<SavedTiming>| {
            s.as_ref()
                .and_then(|s| s.restore(now, offline_ms))
                .unwrap_or_default()
        };
        Some(Quality {
            updated: moment(now, 0, offline_ms)?,
            dial: t(&self.dial),
            response: t(&self.response),
            last_trial: 0,
            transfer: t(&self.transfer),
            failures: self.failures,
            last_failure: self.last_failure.and_then(|d| moment(now, d, offline_ms)),
            last_silence: self.last_silence.and_then(|d| moment(now, d, offline_ms)),
            uses: self.uses,
            last_use: self.last_use.and_then(|d| moment(now, d, offline_ms)),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Value {
    Affinity { route: Key, trials: u32 },
    Quality(SavedQuality),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Row {
    #[serde(default)]
    facts: Vec<Key>,
    at: u64,
    #[serde(default)]
    revision: u64,
    value: Value,
}

impl Row {
    fn supersedes(&self, old: &Self) -> bool {
        (self.at, self.revision) > (old.at, old.revision)
    }

    fn offline_ms(&self, wall: u64) -> Option<u64> {
        wall.checked_sub(self.at)
            .filter(|d| *d < HISTORY_TTL.as_millis() as u64)
    }
}

// Stable source time ordering prevents a delayed writer from replacing newer
// evidence when two processes use one profile. Equal revisions keep the
// committed row. The cache is a recent hint, not a cross-process event log.
#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u8,
    epoch: u64,
    rows: Rows,
}

fn seal_fact(key: &hmac::Key, fact: &super::Fact) -> Key {
    hex::encode(&hmac::sign(key, fact).as_ref()[..16])
}
fn retain_catalog(rows: &mut Rows, key: &hmac::Key, catalog: &super::Membership) {
    if rows.is_empty() {
        return;
    }
    let wanted: std::collections::HashSet<_> = rows.values().flat_map(|r| r.facts.iter()).collect();
    // The temporary set is proportional to the small retained snapshot,
    // including when the subscription contains thousands of members.
    let valid: std::collections::HashSet<_> = catalog
        .facts()
        .map(|f| seal_fact(key, f))
        .filter(|f| wanted.contains(f))
        .collect();
    rows.retain(|_, r| !r.facts.is_empty() && r.facts.iter().all(|f| valid.contains(f)));
}

fn valid_key(key: &str) -> bool {
    key.len() == 32 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

fn prune(rows: &mut Rows, now: u64) {
    rows.retain(|key, row| {
        valid_key(key)
            && row.offline_ms(now).is_some()
            && match &row.value {
                Value::Affinity { route, .. } => valid_key(route),
                Value::Quality(q) => q.usage.as_deref().is_none_or(valid_key),
            }
    });
    if rows.len() > MAX_ROWS {
        let mut ordered: Vec<_> = rows.iter().map(|(k, r)| (r.at, k.clone())).collect();
        ordered.sort_unstable();
        for (_, k) in ordered.into_iter().take(rows.len() - MAX_ROWS) {
            rows.remove(&k);
        }
    }
}

pub(super) fn open_private(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

// A suspended extension can hold an OS lock until it wakes. Local history is
// optional: do not indefinitely delay another host's startup, clear or stop.
pub(super) fn lock_for_cache(file: &File) -> io::Result<()> {
    let until = Instant::now() + Duration::from_millis(250);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(e)) => return Err(e),
            Err(TryLockError::WouldBlock) if Instant::now() < until => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Smart history is busy",
                ))
            }
        }
    }
}

fn guard(dir: &Path) -> io::Result<File> {
    let file = open_private(&dir.join("lock"))?;
    lock_for_cache(&file)?;
    Ok(file)
}

pub(super) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

fn read_rows(dir: &Path, epoch: u64) -> io::Result<Rows> {
    let file = match File::open(dir.join("history.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Rows::new()),
        result => result?,
    };
    if file.metadata()?.len() > MAX_FILE as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Smart history exceeds size limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take((MAX_FILE + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FILE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Smart history exceeds size limit",
        ));
    }
    let snap: Snapshot = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Smart history"))?;
    if snap.version != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported Smart history version",
        ));
    }
    if snap.epoch != epoch {
        return Ok(Rows::new());
    }
    let mut rows = snap.rows;
    prune(&mut rows, millis());
    Ok(rows)
}

fn save_rows(dir: &Path, epoch: u64, rows: Rows) -> io::Result<()> {
    let mut snapshot = Snapshot {
        version: VERSION,
        epoch,
        rows,
    };
    let mut bytes = serde_json::to_vec(&snapshot)?;
    // Nested routes add dependency tags. Evict the oldest rows if their
    // actual encoded size reaches the byte bound before the entry bound.
    if bytes.len() > MAX_FILE {
        let mut newest: Vec<_> = std::mem::take(&mut snapshot.rows).into_iter().collect();
        newest.sort_unstable_by(|a, b| b.1.at.cmp(&a.1.at).then(a.0.cmp(&b.0)));
        let mut size = serde_json::to_vec(&snapshot)?.len();
        for (key, row) in newest {
            let cost = key.len() + 4 + serde_json::to_vec(&row)?.len();
            if size + cost <= MAX_FILE {
                snapshot.rows.insert(key, row);
                size += cost;
            }
        }
        bytes = serde_json::to_vec(&snapshot)?;
    }
    // Writers hold the permanent lock. A killed writer leaves at most one
    // unused temporary file, reused by the next successful transaction.
    let tmp = dir.join("next");
    let mut file = open_private(&tmp)?;
    file.set_len(0)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, dir.join("history.json"))?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

struct Backing {
    dir: PathBuf,
    fence: MmapMut,
    member_key: Mutex<[u8; 32]>,
    _lease: File,
}

fn mapped_counter(map: &MmapMut) -> &AtomicU64 {
    // SAFETY: each map is eight bytes, page-aligned at offset zero; all access
    // is atomic. Billow never truncates an initialized epoch file. Eviction
    // may unlink the file, but the mapping still pins the same file object.
    unsafe { &*map.as_ptr().cast::<AtomicU64>() }
}

// Capture the file *and* its observed generation before waiting for a lock.
// A writer advancing the counter or an eviction/recreation cannot redirect
// this operation to a newer owner, even in a legacy directory without a v2
// lease. Nothing is created, linked, truncated or reopened on commit.
struct PendingFence {
    fence: MmapMut,
    epoch: u64,
}

impl PendingFence {
    fn capture(dir: &Path, members: [u8; 32]) -> io::Result<Option<Self>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("epoch"))?;
        if file.metadata()?.len() != 8 {
            return Ok(None);
        }
        // SAFETY: the open file pins this incarnation; see mapped_counter.
        let fence = unsafe { MmapOptions::new().len(8).map_mut(&file)? };
        let epoch = mapped_counter(&fence).load(Ordering::Acquire);
        // Only a verified matching owner can keep its generation on a failed
        // open. An inaccessible or malformed key/marker leaves ownership
        // unknown, but cannot undo the already-pinned file and generation.
        let matches = Self::tag(&dir.join("key")).and_then(|salt| {
            let key = hmac::Key::new(hmac::HMAC_SHA256, &salt);
            Self::tag(&dir.join("members"))
                .map(|owner| hmac::sign(&key, &members).as_ref() == owner)
        });
        Ok((matches != Some(true)).then_some(Self { fence, epoch }))
    }

    fn tag(path: &Path) -> Option<[u8; 32]> {
        let metadata = fs::metadata(path).ok()?;
        if !metadata.is_file() || metadata.len() != 32 {
            return None;
        }
        let mut f = File::open(path).ok()?;
        let mut bytes = [0; 32];
        f.read_exact(&mut bytes).ok()?;
        Some(bytes)
    }

    fn apply(self) -> io::Result<()> {
        quarantine(&self.fence, self.epoch)
    }
}

fn quarantine(fence: &MmapMut, epoch: u64) -> io::Result<()> {
    if mapped_counter(fence)
        .compare_exchange(
            epoch,
            epoch | QUARANTINED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    {
        fence.flush()?;
    }
    Ok(())
}

impl Backing {
    fn counter(&self) -> &AtomicU64 {
        mapped_counter(&self.fence)
    }
    fn current(&self) -> u64 {
        self.counter().load(Ordering::Acquire)
    }

    fn bump_locked(&self, allow_reopen: bool) -> io::Result<u64> {
        let next = |v: u64| {
            ((v.wrapping_add(1) & !QUARANTINED).max(1))
                | if allow_reopen { 0 } else { v & QUARANTINED }
        };
        let old = self
            .counter()
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| Some(next(v)))
            .unwrap();
        let epoch = next(old);
        self.fence.flush()?;
        Ok(epoch)
    }

    fn member_key(&self) -> [u8; 32] {
        *self.member_key.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn recorded_members(&self) -> io::Result<Option<[u8; 32]>> {
        let mut recorded = [0u8; 32];
        let mut f = match File::open(self.dir.join("members")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            r => r?,
        };
        if f.metadata()?.len() != 32 {
            return Ok(None);
        }
        f.read_exact(&mut recorded)?;
        Ok(Some(recorded))
    }

    fn matches_members(&self) -> io::Result<bool> {
        Ok(self.recorded_members()? == Some(self.member_key()))
    }
    fn write_members(&self, members: [u8; 32]) -> io::Result<()> {
        let mut marker = open_private(&self.dir.join("members"))?;
        marker.set_len(0)?;
        marker.write_all(&members)?;
        marker.sync_all()
    }
    fn install(&self, members: [u8; 32], rows: Rows) -> io::Result<u64> {
        let epoch = self.bump_locked(true)?;
        if let Err(e) = self
            .write_members(members)
            .and_then(|()| save_rows(&self.dir, epoch, rows))
        {
            quarantine(&self.fence, epoch)?;
            return Err(e);
        }
        Ok(epoch)
    }
    fn merge(&self, epoch: u64, updates: &[(Key, Arc<Row>)]) -> io::Result<()> {
        let _lock = guard(&self.dir)?;
        if epoch & QUARANTINED != 0 || self.current() != epoch {
            return Ok(());
        }
        let owner = self.recorded_members()?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Smart history owner is unreadable",
            )
        })?;
        if owner != self.member_key() {
            return Ok(());
        }
        // A corrupt snapshot cannot be trusted. Cold start with the new
        // samples, leaving no unbounded backup of the invalid file.
        let mut rows = match read_rows(&self.dir, epoch) {
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Rows::new(),
            result => result?,
        };
        for (k, r) in updates {
            if rows.get(k).is_none_or(|old| r.supersedes(old)) {
                rows.insert(k.clone(), r.as_ref().clone());
            }
        }
        prune(&mut rows, millis());
        save_rows(&self.dir, epoch, rows)
    }
}

struct Pending {
    epoch: u64,
    rows: lru::LruCache<Key, Arc<Row>>,
    last_revision: u64,
    stop: bool,
    failed: bool,
}

struct Writer {
    backing: Arc<Backing>,
    disabled: AtomicBool,
    batch: Mutex<Pending>,
    // Never take this on the routing hot path. It serializes a foreground
    // graceful flush with any batch already handed to the background worker.
    writing: Mutex<()>,
    ready: Condvar,
}

impl Writer {
    fn batch(&self) -> MutexGuard<'_, Pending> {
        self.batch.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn put(&self, epoch: u64, key: Key, mut row: Row) {
        let mut batch = self.batch();
        if self.disabled.load(Ordering::Acquire)
            || epoch & QUARANTINED != 0
            || epoch != self.backing.current()
        {
            return;
        }
        if batch.epoch != epoch {
            batch.rows.clear();
            batch.epoch = epoch;
            batch.failed = false;
        }
        if batch.rows.peek(&key).is_some_and(|newer| newer.at > row.at) {
            return;
        }
        if batch.rows.is_empty() {
            self.ready.notify_one();
        }
        // Distinguish updates within the same source millisecond, including
        // replacements that arrive while an older revision is being saved.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        batch.last_revision = nanos.max(batch.last_revision.saturating_add(1));
        row.revision = batch.last_revision;
        batch.rows.put(key, Arc::new(row));
    }

    fn flush(&self) -> io::Result<()> {
        if self.disabled.load(Ordering::Acquire) {
            return Ok(());
        }
        let _serial = self.writing.lock().unwrap_or_else(|p| p.into_inner());
        let (epoch, rows) = {
            let b = self.batch();
            if b.rows.is_empty() {
                return Ok(());
            }
            let rows: Vec<_> = b
                .rows
                .iter()
                .map(|(k, r)| (k.clone(), Arc::clone(r)))
                .collect();
            (b.epoch, rows)
        };
        let result = self.backing.merge(epoch, &rows);
        let mut b = self.batch();
        if b.epoch == epoch && !self.disabled.load(Ordering::Acquire) {
            if result.is_ok() {
                for (key, saved) in rows {
                    if b.rows
                        .peek(&key)
                        .is_some_and(|current| Arc::ptr_eq(current, &saved))
                    {
                        b.rows.pop(&key);
                    }
                }
            } else if !b.failed {
                tracing::warn!("Smart history could not be saved; routing continues in memory");
            }
            if b.failed != result.is_err() || b.rows.is_empty() {
                self.ready.notify_one();
            }
            b.failed = result.is_err();
        }
        result
    }

    fn run(&self) {
        loop {
            let b = self
                .ready
                .wait_while(self.batch(), |b| b.rows.is_empty() && !b.stop)
                .unwrap_or_else(|e| e.into_inner());
            if b.stop {
                return;
            }
            // Foreground checkpoints always retry immediately. A busy store
            // gets one periodic background attempt, even with continuous traffic.
            let (epoch, failed) = (b.epoch, b.failed);
            let delay = if failed { RETRY_DELAY } else { BATCH_DELAY };
            let (b, timeout) = self
                .ready
                .wait_timeout_while(b, delay, |b| {
                    !b.stop && !b.rows.is_empty() && b.epoch == epoch && b.failed == failed
                })
                .unwrap_or_else(|e| e.into_inner());
            if b.stop {
                return;
            }
            if timeout.timed_out() {
                drop(b);
                let _ = self.flush();
            }
        }
    }
}

pub(super) struct History {
    key: hmac::Key,
    epoch: u64,
    restored: Rows,
    writer: Arc<Writer>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for History {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmartHistory")
            .field("restored_entries", &self.restored.len())
            .finish_non_exhaustive()
    }
}

/// An epoch alone can recur after directory eviction. The persisted member
/// tag is keyed by this directory's random salt, including in legacy caches.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Generation {
    epoch: u64,
    owner: [u8; 32],
}

impl Generation {
    pub(super) fn observe(dir: &Path) -> Option<Self> {
        let mut bytes = [0; 8];
        let file = File::open(dir.join("epoch")).ok()?;
        if file.metadata().ok()?.len() != 8 {
            return None;
        }
        (&file).read_exact(&mut bytes).ok()?;
        Some(Self {
            // A failed update may quarantine its own original generation.
            epoch: u64::from_ne_bytes(bytes) & !QUARANTINED,
            owner: PendingFence::tag(&dir.join("members"))?,
        })
    }
}

struct Retirement {
    generation: Generation,
    catalog_changed: bool,
    clear: bool,
}

impl History {
    #[cfg(test)]
    pub(super) fn open(root: &Path, profile: &str, members: [u8; 32]) -> io::Result<(Self, bool)> {
        Self::open_catalog(root, profile, members, None)
    }
    pub(super) fn open_catalog(
        root: &Path,
        profile: &str,
        members: [u8; 32],
        catalog: Option<&super::Membership>,
    ) -> io::Result<(Self, bool)> {
        let dir = super::profile_cache::path(root, profile);
        let pending = PendingFence::capture(&dir, members).ok().flatten();
        let result = Self::open_storage(dir, members, catalog, None)
            .map(|opened| opened.expect("an active open returns a writer"));
        if result.is_err() {
            if let Some(pending) = pending {
                pending.apply()?;
            }
        }
        result
    }

    pub(super) fn generation(&self) -> Generation {
        Generation {
            epoch: self.epoch & !QUARANTINED,
            owner: self.writer.backing.member_key(),
        }
    }

    pub(super) fn finish_pending(
        root: &Path,
        profile: &str,
        members: [u8; 32],
        catalog: Option<&super::Membership>,
        generation: Generation,
        catalog_changed: bool,
        clear: bool,
    ) -> io::Result<()> {
        let dir = super::profile_cache::path(root, profile);
        // If quota eviction already removed the original, it has no history to
        // invalidate. Recheck the identity under lock before any write.
        if !dir.try_exists()? {
            return Ok(());
        }
        let closing = Retirement { generation, catalog_changed, clear };
        Self::open_storage(dir, members, catalog, Some(closing)).map(|_| ())
    }

    fn open_storage(
        dir: PathBuf,
        members: [u8; 32],
        catalog: Option<&super::Membership>,
        closing: Option<Retirement>,
    ) -> io::Result<Option<(Self, bool)>> {
        let lease = super::profile_cache::acquire(&dir)?;
        let _lock = guard(&dir)?;
        if let Some(closing) = &closing {
            let current = Generation::observe(&dir).ok_or_else(|| {
                io::Error::other("could not verify the Smart history generation on retirement")
            })?;
            if current != closing.generation {
                // A later owner committed or replaced this directory. The
                // retiring process must neither take ownership nor clear it.
                return Ok(None);
            }
        }
        let file = open_private(&dir.join("epoch"))?;
        if file.metadata()?.len() < 8 {
            file.set_len(8)?;
        }
        // SAFETY: see Backing::counter. The fixed-size file is initialized
        // under lock and all Billow processes keep its mapping size stable.
        let fence = unsafe { MmapOptions::new().len(8).map_mut(&file)? };
        let mut salt = [0u8; 32];
        let mut secret = open_private(&dir.join("key"))?;
        if secret.metadata()?.len() == 32 {
            secret.read_exact(&mut salt)?;
        } else {
            OsRng.try_fill_bytes(&mut salt).map_err(io::Error::other)?;
            secret.set_len(0)?;
            secret.write_all(&salt)?;
            secret.sync_all()?;
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, &salt);
        let member_key = hmac::sign(&key, &members)
            .as_ref()
            .try_into()
            .expect("SHA-256 output size");
        let backing = Arc::new(Backing {
            dir: dir.clone(),
            fence,
            member_key: Mutex::new(member_key),
            _lease: lease,
        });
        let mut epoch = backing.current();
        let mut damaged = false;
        let mut restored = if epoch & QUARANTINED != 0 {
            Rows::new()
        } else {
            match read_rows(&dir, epoch) {
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    damaged = true;
                    Rows::new()
                }
                other => other?,
            }
        };
        let owns = backing.matches_members()?;
        if let Some(c) = catalog {
            retain_catalog(&mut restored, &key, c);
        }
        let changed = closing.as_ref().is_some_and(|r| r.catalog_changed || r.clear);
        if epoch == 0 || epoch & QUARANTINED != 0 || !owns || damaged || changed {
            if catalog.is_none() || closing.as_ref().is_some_and(|r| r.clear) {
                restored.clear();
            }
            epoch = backing.install(member_key, restored.clone())?;
        }
        if closing.is_some() {
            return Ok(None);
        }
        let writer = Arc::new(Writer {
            backing,
            disabled: AtomicBool::new(false),
            batch: Mutex::new(Pending {
                epoch,
                rows: lru::LruCache::sparse(std::num::NonZeroUsize::new(MAX_ROWS).unwrap()),
                last_revision: 0,
                stop: false,
                failed: false,
            }),
            writing: Mutex::new(()),
            ready: Condvar::new(),
        });
        let bg = writer.clone();
        let thread = thread::Builder::new()
            .name("billow-smart-history".into())
            .stack_size(192 * 1024)
            .spawn(move || bg.run())?;
        Ok(Some((
            Self {
                key,
                epoch,
                restored,
                writer,
                thread: Some(thread),
            },
            damaged,
        )))
    }
    pub(super) fn changed(&self) -> bool {
        self.writer.backing.current() != self.epoch
    }
    pub(super) fn adopt(&mut self) {
        self.epoch = self.writer.backing.current();
        self.restored.clear();
    }
    pub(super) fn clear(&mut self, explicit: bool) -> io::Result<()> {
        self.restored.clear();
        let backing = &self.writer.backing;
        let _lock = guard(&backing.dir)?;
        if !explicit && (self.epoch != backing.current() || !backing.matches_members()?) {
            self.epoch = backing.current();
            return Ok(());
        }
        self.epoch = backing.bump_locked(false)?;
        save_rows(&backing.dir, self.epoch, Rows::new())?;
        let mut batch = self.writer.batch();
        batch.rows.clear();
        batch.epoch = self.epoch;
        batch.failed = false;
        self.writer.ready.notify_one();
        Ok(())
    }
    pub(super) fn change_catalog(
        &mut self,
        members: [u8; 32],
        catalog: Option<&super::Membership>,
        removed: bool,
    ) -> io::Result<()> {
        let desired = hmac::sign(&self.key, &members)
            .as_ref()
            .try_into()
            .expect("SHA-256 output size");
        let backing = &self.writer.backing;
        if desired == backing.member_key() && !removed {
            return Ok(());
        }
        // Filter the read-side view before doing any fallible IO. A same-name
        // replacement can already be returned by the controller on error.
        if let Some(c) = catalog {
            retain_catalog(&mut self.restored, &self.key, c);
        } else if removed {
            self.restored.clear();
        }
        let original = self.epoch;
        let result = self.change_locked(desired, catalog, removed);
        if result.is_err() {
            // A suspended writer may hold the OS lock throughout this update.
            // Close this writer and invalidate its generation without that
            // lock. Other old writers cannot commit in quarantine. The next
            // successfully opened configuration starts a fresh generation.
            let backing = &self.writer.backing;
            self.writer.disabled.store(true, Ordering::Release);
            self.writer.batch().rows.clear();
            self.restored.clear();
            if backing
                .recorded_members()
                .ok()
                .flatten()
                .is_none_or(|owner| owner == backing.member_key())
                && backing
                    .counter()
                    .compare_exchange(
                        original,
                        original | QUARANTINED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            {
                backing.fence.flush()?;
            }
            self.epoch = backing.current();
        }
        result
    }

    fn change_locked(
        &mut self,
        desired: [u8; 32],
        catalog: Option<&super::Membership>,
        removed: bool,
    ) -> io::Result<()> {
        let w = &self.writer;
        let _serial = w.writing.lock().unwrap_or_else(|p| p.into_inner());
        let backing = &w.backing;
        let _lock = guard(&backing.dir)?;
        let recorded = backing.recorded_members()?;
        let old_owner = backing.member_key();
        if recorded != Some(old_owner) && recorded != Some(desired) {
            return Err(io::Error::other(
                "another Smart configuration owns this history",
            ));
        }
        let epoch = backing.current();
        let mut rows = if epoch & QUARANTINED == 0 {
            read_rows(&backing.dir, epoch)?
        } else {
            Rows::new()
        };
        let mut pending = w.batch();
        if epoch != self.epoch {
            self.restored.clear();
        }
        while let Some((k, r)) = pending.rows.pop_lru() {
            if pending.epoch == epoch
                && epoch == self.epoch
                && recorded == Some(old_owner)
                && rows.get(&k).is_none_or(|old| r.supersedes(old))
            {
                rows.insert(k, Arc::unwrap_or_clone(r));
            }
        }
        if let Some(c) = catalog {
            retain_catalog(&mut rows, &self.key, c);
        } else if removed {
            rows.clear();
        }
        if recorded != Some(desired)
            || epoch & QUARANTINED != 0
            || (removed && old_owner == desired && epoch == self.epoch)
        {
            prune(&mut rows, millis());
            self.epoch = backing.install(desired, rows)?;
        } else {
            self.epoch = epoch;
        }
        *backing.member_key.lock().unwrap_or_else(|e| e.into_inner()) = desired;
        pending.epoch = self.epoch;
        pending.failed = false;
        w.ready.notify_one();
        w.disabled.store(false, Ordering::Release);
        Ok(())
    }

    pub(super) fn disabled(&self) -> bool {
        self.writer.disabled.load(Ordering::Acquire)
    }
    pub(super) fn failed(&self) -> bool {
        self.disabled() || self.writer.batch().failed
    }
    pub(super) fn flush(&self) -> io::Result<()> {
        self.writer.flush()
    }

    fn digest(&self, domain: &[u8], fields: &[&[u8]]) -> Key {
        let mut c = hmac::Context::with_key(&self.key);
        c.update(domain);
        for f in fields {
            c.update(&(f.len() as u64).to_be_bytes());
            c.update(f);
        }
        hex::encode(&c.sign().as_ref()[..16])
    }
    pub(super) fn route_key(&self, route: &RouteId) -> Key {
        // The stable identity already includes source, actual leaf, endpoint,
        // protocol and authentication/transport fingerprint. Nothing from it
        // is serialized in the clear.
        self.digest(b"route", &[format!("{route:?}").as_bytes()])
    }
    pub(super) fn scope_key(&self, kind: &[u8], s: &Scope, target: &str, route: &str) -> Key {
        let fields: [&[u8]; 6] = [
            s.group.as_bytes(),
            &[u8::from(s.udp)],
            &s.udp_port.to_be_bytes(),
            target.as_bytes(),
            route.as_bytes(),
            &s.udp_port_pool.to_be_bytes(),
        ];
        // Fixed-port scopes retain their existing history keys.
        self.digest(kind, &fields[..5 + usize::from(s.udp_port_pool != 0)])
    }
    pub(super) fn seal_route(
        &self,
        catalog: &super::Membership,
        group: &str,
        id: &RouteId,
    ) -> Option<Vec<Key>> {
        let facts = catalog.route(group, &id.path, &id.leaf, &id.source)?;
        Some(facts.iter().map(|f| seal_fact(&self.key, f)).collect())
    }
    pub(super) fn usage_key(&self, group: &str, member: &super::Fact) -> Key {
        self.digest(b"usage", &[group.as_bytes(), member])
    }
    pub(super) fn add_restored_uses<'a>(
        &self,
        group: &str,
        members: &BTreeMap<super::Fact, &'a str>,
        now: Instant,
        uses: &mut BTreeMap<&'a str, f64>,
    ) {
        if self.restored.is_empty() {
            return;
        }
        let member_names: std::collections::HashMap<_, _> = members
            .iter()
            .map(|(identity, name)| (self.usage_key(group, identity), *name))
            .collect();
        let wall = millis();
        for row in self.restored.values() {
            let Value::Quality(q) = &row.value else {
                continue;
            };
            let Some(name) = q.usage.as_ref().and_then(|key| member_names.get(key)) else {
                continue;
            };
            let Some(q) = row.offline_ms(wall).and_then(|d| q.restore(now, d)) else {
                continue;
            };
            let weight = q.recent_uses(now);
            if weight > 0.0 {
                *uses.entry(name).or_default() += weight;
            }
        }
    }

    pub(super) fn has_restored(&self) -> bool {
        !self.restored.is_empty()
    }
    pub(super) fn take_restored(&mut self, key: &str) {
        self.restored.remove(key);
    }
    pub(super) fn quality(&mut self, key: &str, now: Instant) -> Option<Quality> {
        let row = self.restored.remove(key)?;
        let Value::Quality(q) = &row.value else {
            return None;
        };
        q.restore(now, row.offline_ms(millis())?)
    }
    pub(super) fn affinity(&self, key: &str, now: Instant) -> Option<(&str, u32, Instant)> {
        let row = self.restored.get(key)?;
        let Value::Affinity { route, trials } = &row.value else {
            return None;
        };
        Some((
            route,
            (*trials).min(MAX_WARMUP_TRIALS),
            moment(now, 0, row.offline_ms(millis())?)?,
        ))
    }
    pub(super) fn put_quality(
        &self,
        key: Key,
        quality: &Quality,
        now: Instant,
        usage: Option<Key>,
        facts: Vec<Key>,
    ) {
        if let Some(updated_ms) = age(now, Some(quality.updated)) {
            self.writer.put(
                self.epoch,
                key,
                Row {
                    revision: 0,
                    at: millis().saturating_sub(u64::from(updated_ms)),
                    value: Value::Quality(SavedQuality::capture(quality, quality.updated, usage)),
                    facts,
                },
            );
        }
    }
    pub(super) fn put_affinity(
        &self,
        key: Key,
        route: Key,
        affinity: &Affinity,
        now: Instant,
        facts: Vec<Key>,
    ) {
        if let Some(updated_ms) = age(now, Some(affinity.updated)) {
            self.writer.put(
                self.epoch,
                key,
                Row {
                    revision: 0,
                    at: millis().saturating_sub(u64::from(updated_ms)),
                    facts,
                    value: Value::Affinity {
                        route,
                        trials: affinity.exploration_trials,
                    },
                },
            );
        }
    }
}

impl Drop for History {
    fn drop(&mut self) {
        self.writer.batch().stop = true;
        self.writer.ready.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = self.writer.flush();
    }
}

#[cfg(test)]
mod tests;
