//! Profile-local persisted evidence. Only keyed digests and aggregate timings
//! leave the in-memory router. The lock covers read/merge/replace and clear.
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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

const VERSION: u8 = 1;
const MAX_ROWS: usize = 512;
const MAX_FILE: usize = 512 * 1024;
const BATCH_DELAY: Duration = Duration::from_secs(5);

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
    at: u64,
    value: Value,
}

impl Row {
    fn offline_ms(&self, wall: u64) -> Option<u64> {
        wall.checked_sub(self.at)
            .filter(|d| *d < HISTORY_TTL.as_millis() as u64)
    }
}

// Stable source time ordering prevents a delayed writer from replacing newer
// evidence when two processes use one profile. Equal timestamps keep the
// committed row. The cache is a recent hint, not a cross-process event log.
#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u8,
    epoch: u64,
    rows: Rows,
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
    let bytes = serde_json::to_vec(&Snapshot {
        version: VERSION,
        epoch,
        rows,
    })?;
    if bytes.len() > MAX_FILE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Smart history exceeds size limit",
        ));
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

impl Backing {
    fn counter(&self) -> &AtomicU64 {
        // SAFETY: this eight-byte map begins at page offset zero, is aligned
        // for AtomicU64, and all access uses atomics. The dedicated fence file
        // is private and never replaced, shrunk or unlinked by the kernel.
        unsafe { &*self.fence.as_ptr().cast::<AtomicU64>() }
    }
    fn current(&self) -> u64 {
        self.counter().load(Ordering::Acquire)
    }

    fn bump_locked(&self) -> io::Result<u64> {
        let epoch = self.current().wrapping_add(1).max(1);
        self.counter().store(epoch, Ordering::Release);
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
    fn merge(&self, epoch: u64, updates: &Rows) -> io::Result<()> {
        let _lock = guard(&self.dir)?;
        if self.current() != epoch {
            return Ok(());
        }
        if !self.matches_members()? {
            return Ok(());
        }
        // A corrupt snapshot cannot be trusted. Cold start with the new
        // samples, leaving no unbounded backup of the invalid file.
        let mut rows = match read_rows(&self.dir, epoch) {
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Rows::new(),
            result => result?,
        };
        for (k, r) in updates {
            if rows.get(k).is_none_or(|old| old.at < r.at) {
                rows.insert(k.clone(), r.clone());
            }
        }
        prune(&mut rows, millis());
        save_rows(&self.dir, epoch, rows)
    }
}

struct Pending {
    epoch: u64,
    rows: lru::LruCache<Key, Row>,
    stop: bool,
    failed: bool,
}

struct Writer {
    backing: Arc<Backing>,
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
    fn put(&self, epoch: u64, key: Key, row: Row) {
        let mut batch = self.batch();
        if batch.epoch != epoch {
            batch.rows.clear();
            batch.epoch = epoch;
        }
        if batch.rows.is_empty() {
            self.ready.notify_one();
        }
        batch.rows.put(key, row);
    }

    fn flush(&self) -> io::Result<()> {
        let _serial = self.writing.lock().unwrap_or_else(|p| p.into_inner());
        let (epoch, rows) = {
            let mut b = self.batch();
            let mut rows = Rows::new();
            while let Some((key, row)) = b.rows.pop_lru() {
                rows.insert(key, row);
            }
            (b.epoch, rows)
        };
        if rows.is_empty() {
            return Ok(());
        }
        let res = self.backing.merge(epoch, &rows);
        let mut b = self.batch();
        if res.is_err() && !b.failed {
            tracing::warn!("Smart history could not be saved; routing continues in memory");
        }
        b.failed = res.is_err();
        res
    }
    fn run(&self) {
        loop {
            let b = self.batch();
            let b = self
                .ready
                .wait_while(b, |b| b.rows.is_empty() && !b.stop)
                .unwrap_or_else(|e| e.into_inner());
            if b.stop {
                return;
            }
            let (b, _) = self
                .ready
                .wait_timeout_while(b, BATCH_DELAY, |b| !b.stop)
                .unwrap_or_else(|e| e.into_inner());
            if b.stop {
                return;
            }
            drop(b);
            let _ = self.flush();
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

impl History {
    pub(super) fn open(root: &Path, profile: &str, members: [u8; 32]) -> io::Result<(Self, bool)> {
        let dir = super::profile_cache::path(root, profile);
        let lease = super::profile_cache::acquire(&dir)?;
        let _lock = guard(&dir)?;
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
        if backing.current() == 0 || !backing.matches_members()? {
            // Invalidate first: interruption during the marker write must
            // never restore a snapshot from an old membership on restart.
            let epoch = backing.bump_locked()?;
            backing.write_members(member_key)?;
            save_rows(&dir, epoch, Rows::new())?;
        }
        let mut damaged = false;
        let mut epoch = backing.current();
        let restored = match read_rows(&dir, epoch) {
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                damaged = true;
                epoch = backing.bump_locked()?;
                save_rows(&dir, epoch, Rows::new())?;
                Rows::new()
            }
            rows => rows?,
        };
        let writer = Arc::new(Writer {
            backing,
            batch: Mutex::new(Pending {
                epoch,
                rows: lru::LruCache::sparse(std::num::NonZeroUsize::new(MAX_ROWS).unwrap()),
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
        Ok((
            Self {
                key,
                epoch,
                restored,
                writer,
                thread: Some(thread),
            },
            damaged,
        ))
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
        self.epoch = backing.bump_locked()?;
        save_rows(&backing.dir, self.epoch, Rows::new())?;
        let mut batch = self.writer.batch();
        batch.rows.clear();
        batch.epoch = self.epoch;
        batch.failed = false;
        Ok(())
    }
    pub(super) fn replace_membership(
        &mut self,
        members: [u8; 32],
        removed: bool,
    ) -> io::Result<()> {
        let desired = hmac::sign(&self.key, &members)
            .as_ref()
            .try_into()
            .expect("SHA-256 output size");
        let backing = &self.writer.backing;
        if !removed && desired == backing.member_key() {
            return Ok(());
        }
        if !removed {
            self.writer.flush()?;
        }
        let _lock = guard(&backing.dir)?;
        let recorded = backing.recorded_members()?;
        if recorded != Some(backing.member_key()) && recorded != Some(desired) {
            self.adopt();
            return Err(io::Error::other(
                "another Smart configuration owns this history",
            ));
        }
        let same_live_owner = backing.member_key() == desired && backing.current() == self.epoch;
        if recorded != Some(desired) || (removed && same_live_owner) {
            let rows = if removed {
                Rows::new()
            } else {
                read_rows(&backing.dir, backing.current())?
            };
            self.epoch = backing.bump_locked()?;
            backing.write_members(desired)?;
            save_rows(&backing.dir, self.epoch, rows)?;
        } else {
            self.epoch = backing.current();
        }
        *backing.member_key.lock().unwrap_or_else(|e| e.into_inner()) = desired;
        if removed {
            self.restored.clear();
        }
        Ok(())
    }
    pub(super) fn failed(&self) -> bool {
        self.writer.batch().failed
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
        self.digest(
            kind,
            &[
                s.group.as_bytes(),
                &[u8::from(s.udp)],
                &s.udp_port.to_be_bytes(),
                target.as_bytes(),
                route.as_bytes(),
            ],
        )
    }
    pub(super) fn usage_key(&self, group: &str, member: &str) -> Key {
        self.digest(b"usage", &[group.as_bytes(), member.as_bytes()])
    }
    pub(super) fn add_restored_uses<'a>(
        &self,
        group: &str,
        members: &'a [super::Member],
        now: Instant,
        uses: &mut BTreeMap<&'a str, f64>,
    ) {
        if self.restored.is_empty() {
            return;
        }
        let member_names: std::collections::HashMap<_, _> = members
            .iter()
            .map(|m| (self.usage_key(group, &m.name), m.name.as_str()))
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
    ) {
        if let Some(updated_ms) = age(now, Some(quality.updated)) {
            self.writer.put(
                self.epoch,
                key,
                Row {
                    at: millis().saturating_sub(u64::from(updated_ms)),
                    value: Value::Quality(SavedQuality::capture(quality, quality.updated, usage)),
                },
            );
        }
    }
    pub(super) fn put_affinity(&self, key: Key, route: Key, affinity: &Affinity, now: Instant) {
        if let Some(updated_ms) = age(now, Some(affinity.updated)) {
            self.writer.put(
                self.epoch,
                key,
                Row {
                    at: millis().saturating_sub(u64::from(updated_ms)),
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
