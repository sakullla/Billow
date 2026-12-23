//! Traffic history (R43).
//!
//! Off by default. While it is on, a background thread samples the controller's
//! `/connections` and folds the cumulative traffic and per-connection deltas into
//! `date × profile × group × node` buckets in `traffic-history.json`. Names are
//! frozen when a sample lands, so renaming or deleting a profile or a node later
//! keeps the history readable under its old name. The file is a plain aggregate,
//! never part of a backup (R38), and everything older than [`RETENTION_DAYS`] is
//! dropped on load and on every write.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::diagnostics::{civil_from_days, ConnectionTraffic, TrafficTotals};
use crate::traffic_insights::{InsightsView, TrafficInsights};
use crate::traffic_links::{LinkKind, TrafficDetailView, TrafficLinks};

/// Records older than this many days (including today) are removed.
pub const RETENTION_DAYS: i64 = 90;
/// Hourly buckets are kept for the most recent 7 local days (up to 168 buckets).
pub const HOURLY_RETENTION_DAYS: i64 = 7;
const MAX_HOURLY_BUCKETS: usize = (HOURLY_RETENTION_DAYS as usize) * 24;
/// Checkpoint on the existing sample loop, independent of its foreground or background cadence.
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(60);

const VERSION: u32 = 2;
/// Built-in policies have no profile group or exit server of their own, so their
/// traffic is shown as one "Direct" row (R43).
const DIRECT_POLICIES: [&str; 6] = ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE"];

/// One aggregated row: how much traffic one profile sent through one group and
/// node on one local date.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TrafficEntry {
    #[serde(default)]
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub node: String,
    /// DIRECT / REJECT traffic, which has no real group or node.
    #[serde(default)]
    pub direct: bool,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
}

/// A dated row for the stats view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DatedTrafficEntry {
    pub date: String,
    #[serde(flatten)]
    pub entry: TrafficEntry,
}

/// One hourly slot (`0..=23`) for a single local date (R8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HourlyTrafficPoint {
    pub hour: u8,
    pub upload: u64,
    pub download: u64,
}

/// Full stats view including today's 24 hourly slots (R8). The app and
/// billow-server both return exactly this shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrafficHistoryView {
    pub enabled: bool,
    pub retention_days: i64,
    pub today: String,
    pub from: String,
    pub to: String,
    pub entries: Vec<DatedTrafficEntry>,
    pub hourly_today: Vec<HourlyTrafficPoint>,
    /// The 24 slots of a single-day range; empty for longer ranges and for days
    /// without hourly data.
    pub hourly: Vec<HourlyTrafficPoint>,
    /// Tells "no hourly data for this day" apart from 24 slots of zero traffic.
    pub hourly_available: bool,
    /// The earliest date with history, so earlier days are not read as zero.
    pub recorded_since: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct HistoryFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    days: BTreeMap<String, Vec<TrafficEntry>>,
    #[serde(default)]
    hourly: BTreeMap<String, TrafficTotals>,
}

#[derive(Serialize)]
struct HistoryOutput<'a> {
    version: u32,
    #[serde(serialize_with = "serialize_days")]
    days: &'a BTreeMap<String, DayBuckets>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    hourly: &'a BTreeMap<String, TrafficTotals>,
}

fn serialize_days<S: serde::Serializer>(
    days: &BTreeMap<String, DayBuckets>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    struct Day<'a>(&'a DayBuckets);

    impl Serialize for Day<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_seq(day_entries(self.0))
        }
    }

    serializer.collect_map(days.iter().map(|(date, buckets)| (date, Day(buckets))))
}

fn default_version() -> u32 {
    VERSION
}

type ProfileNames = BTreeMap<String, ProfileBuckets>;

// Keep the captured name alongside the ID so renames preserve earlier labels.
// Separate old rows that predate IDs and use borrowed lookups when recording.
#[derive(Default)]
struct DayBuckets {
    profiles: BTreeMap<String, ProfileNames>,
    legacy: ProfileNames,
}

#[derive(Default)]
struct ProfileBuckets {
    groups: BTreeMap<String, BTreeMap<String, BucketTraffic>>,
    unattributed: Option<TrafficTotals>,
}

struct BucketTraffic {
    direct: bool,
    totals: TrafficTotals,
}

#[derive(Serialize)]
struct TrafficEntryRef<'a> {
    profile: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_id: Option<&'a str>,
    group: &'a str,
    node: &'a str,
    direct: bool,
    upload: u64,
    download: u64,
}

impl TrafficEntryRef<'_> {
    fn into_owned(self) -> TrafficEntry {
        TrafficEntry {
            profile: self.profile.to_owned(),
            profile_id: self.profile_id.map(str::to_owned),
            group: self.group.to_owned(),
            node: self.node.to_owned(),
            direct: self.direct,
            upload: self.upload,
            download: self.download,
        }
    }
}

// The bucket keys already own the names. Borrow them for persistence and copy
// them only for the requested dates when sending owned rows to the stats view.
fn day_entries(day: &DayBuckets) -> impl Iterator<Item = TrafficEntryRef<'_>> {
    day.profiles
        .iter()
        .map(|(id, names)| (Some(id.as_str()), names))
        .chain(std::iter::once((None, &day.legacy)))
        .flat_map(|(profile_id, names)| {
            names.iter().flat_map(move |(profile, buckets)| {
                let entry = move |group, node, direct, TrafficTotals { upload, download }| {
                    TrafficEntryRef {
                        profile,
                        profile_id,
                        group,
                        node,
                        direct,
                        upload,
                        download,
                    }
                };
                buckets
                    .groups
                    .iter()
                    .flat_map(move |(group, nodes)| {
                        nodes.iter().map(move |(node, traffic)| {
                            entry(group.as_str(), node.as_str(), traffic.direct, traffic.totals)
                        })
                    })
                    .chain(buckets.unattributed.map(|totals| entry("", "", false, totals)))
            })
        })
}

fn traffic_bucket<'a>(
    day: &'a mut DayBuckets,
    profile_id: Option<&str>,
    profile: &str,
    group: &str,
    node: &str,
    direct: bool,
) -> &'a mut TrafficTotals {
    let names = match profile_id {
        Some(id) => named_entry(&mut day.profiles, id, ProfileNames::new),
        None => &mut day.legacy,
    };
    let profile_buckets = named_entry(names, profile, ProfileBuckets::default);
    if group.is_empty() && node.is_empty() && !direct {
        return profile_buckets.unattributed.get_or_insert_default();
    }
    let nodes = named_entry(&mut profile_buckets.groups, group, BTreeMap::new);
    &mut named_entry(nodes, node, || BucketTraffic {
        direct,
        totals: TrafficTotals::default(),
    })
    .totals
}

fn named_entry<'a, V>(
    map: &'a mut BTreeMap<String, V>,
    name: &str,
    new: impl FnOnce() -> V,
) -> &'a mut V {
    if map.contains_key(name) {
        return map.get_mut(name).expect("existing bucket");
    }
    map.entry(name.to_owned()).or_insert_with(new)
}

struct Baseline {
    upload: u64,
    download: u64,
    mark: bool,
}

#[derive(Default)]
struct AggregateBaseline {
    totals: TrafficTotals,
    // Detail-only samples may account for bytes before the aggregate catches up.
    recorded: TrafficTotals,
}

impl AggregateBaseline {
    fn reconcile(&mut self, totals: TrafficTotals) -> TrafficTotals {
        let remaining = |total: u64, old: u64, recorded: &mut u64| {
            let Some(delta) = total.checked_sub(old) else {
                // A reset in one direction does not reset the other counter.
                *recorded = 0;
                return total;
            };
            let remaining = delta.saturating_sub(*recorded);
            *recorded = recorded.saturating_sub(delta);
            remaining
        };
        let budget = TrafficTotals {
            upload: remaining(totals.upload, self.totals.upload, &mut self.recorded.upload),
            download: remaining(totals.download, self.totals.download, &mut self.recorded.download),
        };
        self.totals = totals;
        budget
    }
}

/// In-memory aggregate plus the file it is written to. Shared by the recorder
/// thread and the stats commands behind one mutex.
pub struct TrafficHistory {
    path: PathBuf,
    /// Mirrors the stored setting so a sample that races a switch-off is dropped.
    enabled: bool,
    loaded: bool,
    sample_revision: u64,
    session: Option<(String, Option<crate::profile::KernelSession>)>,
    days: BTreeMap<String, DayBuckets>,
    /// Local hourly totals (`YYYY-MM-DD HH`) kept for the most recent 7 days (up to 168 buckets).
    hourly: BTreeMap<String, TrafficTotals>,
    /// Last upload/download counter per connection id. Never persisted: a new
    /// process cannot see the counters of connections the old one sampled.
    baselines: HashMap<String, Baseline>,
    by_chain: Option<bool>,
    aggregate: Option<AggregateBaseline>,
    unattributed_baseline: TrafficTotals,
    // Flipped each sample so absent connections can be removed in place.
    sample_mark: bool,
    /// When recording began or the view was cleared. The first successful
    /// sample from an already-running kernel adopts its counters as a baseline.
    seed_since: Option<Instant>,
    last_checkpoint: Instant,
    dirty: bool,
    /// Per-app / per-domain insights folded from the same samples (R7).
    insights: TrafficInsights,
    /// App × domain × node links, switched and cleared together with the insights.
    links: TrafficLinks,
}

impl TrafficHistory {
    /// Read the file next to the other app data. A missing file starts empty; a
    /// damaged or newer file is kept aside and also starts empty instead of
    /// failing the app.
    #[cfg(test)]
    pub fn open(path: PathBuf) -> Self {
        let mut history = Self::new(path);
        history.load_if_needed();
        history
    }

    pub fn new(path: PathBuf) -> Self {
        let insights = TrafficInsights::new(path.with_file_name("traffic-insights.json"));
        let links = TrafficLinks::new(path.with_file_name("traffic-links.json"));
        Self {
            insights,
            links,
            path,
            enabled: false,
            loaded: false,
            sample_revision: 0,
            session: None,
            days: BTreeMap::new(),
            hourly: BTreeMap::new(),
            baselines: HashMap::new(),
            by_chain: None,
            aggregate: None,
            unattributed_baseline: TrafficTotals::default(),
            sample_mark: false,
            seed_since: None,
            last_checkpoint: Instant::now(),
            dirty: false,
        }
    }

    pub fn load_if_needed(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        let Ok(file) = File::open(&self.path) else {
            return;
        };
        let file = match serde_json::from_reader::<_, HistoryFile>(BufReader::new(file)) {
            Ok(file) if file.version == 1 || file.version == VERSION => file,
            Err(error) if error.is_io() => return,
            _ => {
                // Keep damaged or newer files before a save can overwrite them.
                self.preserve_damaged();
                return;
            }
        };
        for (date, rows) in file.days {
            if parse_date(&date).is_none() {
                continue;
            }
            let day = self.days.entry(date).or_default();
            for row in rows {
                let entry = traffic_bucket(
                    day,
                    row.profile_id.as_deref(),
                    &row.profile,
                    &row.group,
                    &row.node,
                    row.direct,
                );
                entry.upload = entry.upload.saturating_add(row.upload);
                entry.download = entry.download.saturating_add(row.download);
            }
        }
        for (key, totals) in file.hourly {
            if let Some((days, hour)) = parse_hour_key(&key) {
                let normalized = format_hour_key(&date_from_days(days), hour);
                let bucket = self.hourly.entry(normalized).or_default();
                bucket.upload = bucket.upload.saturating_add(totals.upload);
                bucket.download = bucket.download.saturating_add(totals.download);
            }
        }
        self.dirty = false;
    }

    /// Move a file that could not be read out of the way, under a
    /// `.damaged-<timestamp>` name next to it. Best effort: a failed rename only
    /// means the user keeps the original layout and the app still starts empty.
    fn preserve_damaged(&self) {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_secs())
            .unwrap_or(0);
        let mut preserved = self.path.with_extension(format!("damaged-{stamp}.json"));
        let mut suffix = 1;
        while preserved.exists() {
            preserved = self
                .path
                .with_extension(format!("damaged-{stamp}-{suffix}.json"));
            suffix += 1;
        }
        let _ = fs::rename(&self.path, preserved);
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Reflect the stored switch. Turning it on drops the old id table and marks
    /// the next sample as a seed: the open connections' counters predate
    /// recording, so they are only adopted as a baseline and add nothing.
    pub fn set_enabled(&mut self, enabled: bool) {
        if self.enabled == enabled {
            return;
        }
        if enabled {
            self.load_if_needed();
            self.last_checkpoint = Instant::now();
        }
        self.enabled = enabled;
        self.sync_meta_decoding();
        self.session = None;
        self.reset_baselines();
        self.seed_since = enabled.then(Instant::now);
        if !enabled {
            self.save_if_dirty();
            self.release_if_idle();
        }
    }

    pub fn release_if_idle(&mut self) {
        if !self.enabled && !self.dirty {
            self.days.clear();
            self.hourly.clear();
            self.loaded = false;
        }
        if !self.enabled {
            self.insights.release_if_idle();
        }
        self.release_idle_links();
    }

    /// Reflect the stored insights switch (R7). Insights are only recorded
    /// while the history itself records; the samples stay as frequent as before.
    pub fn set_insights_enabled(&mut self, enabled: bool) {
        self.insights.set_enabled(enabled);
        self.sync_meta_decoding();
        if !enabled {
            self.links.save_if_dirty();
        }
        self.release_idle_links();
    }

    fn records_links(&self) -> bool {
        self.enabled && self.insights.enabled()
    }

    fn release_idle_links(&mut self) {
        if !self.records_links() {
            self.links.release();
        }
    }

    pub fn insights_enabled(&self) -> bool {
        self.insights.enabled()
    }

    /// The recorder decodes host and process only while both switches are on (R7, R9).
    fn sync_meta_decoding(&self) {
        crate::diagnostics::TRAFFIC_META.store(
            self.records_links(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Apps and domains for the stats view (R7).
    pub fn insights(&mut self, from: &str, to: &str) -> InsightsView {
        self.insights.view(from, to)
    }

    /// One app, domain or node with its trend and related rows.
    pub fn detail(
        &mut self,
        kind: LinkKind,
        name: &str,
        from: Option<&str>,
        to: Option<&str>,
        today: &str,
    ) -> TrafficDetailView {
        let (start, end) = range_bounds("custom", from, to, today);
        self.links.load_if_needed();
        self.links.prune(today);
        let mut view = self.links.detail(kind, name, &start, &end);
        view.enabled = self.records_links();
        if !view.enabled {
            self.links.save_if_dirty();
            self.links.release();
        }
        view
    }

    /// "Clear insights data": the links go too, the history rows stay (R7).
    pub fn clear_insights(&mut self) {
        self.insights.clear();
        self.links.clear();
        self.release_idle_links();
    }

    /// "Clear history": the insights and links folded from it go too.
    pub fn clear_all(&mut self) {
        self.clear();
        self.clear_insights();
    }

    /// Reserve a sample before querying the controller. A later checkpoint
    /// supersedes an in-flight read from before a profile or kernel change.
    pub(crate) fn begin_sample(
        &mut self,
        profile_id: String,
        kernel: Option<crate::profile::KernelSession>,
    ) -> Option<u64> {
        if !self.enabled {
            return None;
        }
        let same_session = self.session.as_ref().is_some_and(|(old_profile, old_kernel)| {
            match (*old_kernel, kernel) {
                (Some(old), Some(new)) => old == new,
                _ => old_profile == &profile_id,
            }
        });
        if !same_session {
            self.reset_baselines();
            self.save_if_dirty();
        }
        if let (Some(seed), Some(crate::profile::KernelSession::Process(started))) =
            (self.seed_since, kernel)
        {
            if started > seed {
                // Recording was already on before this process could forward traffic.
                self.seed_since = None;
            }
        }
        self.session = Some((profile_id, kernel));
        self.sample_revision = self.sample_revision.wrapping_add(1);
        Some(self.sample_revision)
    }

    pub(crate) fn record_reserved_sample(
        &mut self,
        revision: u64,
        date: &str,
        profile: &str,
        sample: &crate::diagnostics::TrafficHistorySample,
    ) {
        self.record_reserved_sample_at_hour(revision, date, current_local_hour(), profile, sample);
    }

    #[allow(dead_code)]
    pub(crate) fn record_reserved_sample_at_hour(
        &mut self,
        revision: u64,
        date: &str,
        hour: u8,
        profile: &str,
        sample: &crate::diagnostics::TrafficHistorySample,
    ) {
        if self.is_reserved_sample(revision) {
            if self.by_chain != Some(sample.by_chain) {
                self.baselines.clear();
                self.by_chain = Some(sample.by_chain);
            }
            self.record_sample_with_unattributed_at_hour(
                date, hour, profile, &sample.connections, sample.totals, sample.unattributed,
            );
        }
    }

    pub(crate) fn is_reserved_sample(&self, revision: u64) -> bool {
        self.enabled && self.sample_revision == revision
    }

    #[cfg(any(target_os = "android", test))]
    pub(crate) fn uses_cumulative_routes(&self) -> bool {
        self.by_chain == Some(true)
    }

    pub(crate) fn end_session(&mut self) {
        if self.session.take().is_some() {
            self.reset_baselines();
            self.save_if_dirty();
        }
    }

    /// Housekeeping can proceed without rows after the aggregate catches up.
    pub fn idle_baseline(&self) -> Option<TrafficTotals> {
        // Ask a new kernel for one full read even when both totals are zero.
        // An early 204 would leave its counter format unknown.
        let by_chain = self.by_chain?;
        let sample = self.aggregate.as_ref()?;
        (self.seed_since.is_none()
            && (by_chain || self.baselines.is_empty())
            && sample.recorded == TrafficTotals::default())
            .then_some(sample.totals)
    }

    /// Forget every counter so a restarted kernel's connections count from zero.
    /// A pending seed is kept: turning recording on while the kernel is already
    /// running must still adopt those connections instead of counting their
    /// pre-enable bytes.
    pub fn reset_baselines(&mut self) {
        self.baselines = HashMap::new();
        self.by_chain = None;
        self.aggregate = Some(AggregateBaseline::default());
        self.unattributed_baseline = TrafficTotals::default();
        self.sample_revision = self.sample_revision.wrapping_add(1);
    }

    /// Fold one `/connections` sample into today's buckets. Returns whether any
    /// counter moved. A sample taken while recording is off changes nothing.
    #[cfg(test)]
    fn record(&mut self, date: &str, profile: &str, connections: &[ConnectionTraffic]) -> bool {
        self.record_sample(date, profile, connections, None)
    }

    #[cfg(test)]
    fn record_at_hour(&mut self, date: &str, hour: u8, profile: &str, connections: &[ConnectionTraffic]) -> bool {
        self.record_sample_with_unattributed_at_hour(date, hour, profile, connections, None, None)
    }

    #[cfg(test)]
    fn record_sample(
        &mut self,
        date: &str,
        profile: &str,
        connections: &[ConnectionTraffic],
        totals: Option<TrafficTotals>,
    ) -> bool {
        self.record_sample_with_unattributed(date, profile, connections, totals, None)
    }

    #[cfg(test)]
    fn record_sample_with_unattributed(
        &mut self,
        date: &str,
        profile: &str,
        connections: &[ConnectionTraffic],
        totals: Option<TrafficTotals>,
        unattributed: Option<TrafficTotals>,
    ) -> bool {
        self.record_sample_with_unattributed_at_hour(
            date,
            current_local_hour(),
            profile,
            connections,
            totals,
            unattributed,
        )
    }

    fn record_sample_with_unattributed_at_hour(
        &mut self,
        date: &str,
        hour: u8,
        profile: &str,
        connections: &[ConnectionTraffic],
        totals: Option<TrafficTotals>,
        unattributed: Option<TrafficTotals>,
    ) -> bool {
        if !self.enabled || parse_date(date).is_none() {
            return false;
        }
        let hour = hour.min(23);
        let by_chain = *self.by_chain.get_or_insert(false);
        // The first successful sample after the switch went on only adopts the
        // open connections (a closer included), so pre-enable bytes add nothing.
        let seeding = self.seed_since.take().is_some();
        // Native route and unattributed counters advance independently. The
        // aggregate is still used to skip requests when the kernel is idle.
        let unattributed_delta = unattributed.and_then(|current| {
            let previous = std::mem::replace(&mut self.unattributed_baseline, current);
            (!seeding).then_some(TrafficTotals {
                upload: current.upload.saturating_sub(previous.upload),
                download: current.download.saturating_sub(previous.download),
            })
        });
        let mut remaining = if seeding || unattributed.is_some() {
            self.aggregate = totals.map(|totals| AggregateBaseline { totals, ..Default::default() });
            None
        } else {
            // Older controllers only provide a single aggregate budget.
            totals.and_then(|totals| {
                if let Some(aggregate) = &mut self.aggregate {
                    return Some(aggregate.reconcile(totals));
                }
                // No aggregate was available when recording started. Adopt
                // the first one without counting traffic from before enable.
                self.aggregate = Some(AggregateBaseline { totals, ..Default::default() });
                None
            })
        };
        let profile = profile.trim();
        let active_id = self.session.as_ref().map(|(id, _)| id.as_str());
        self.sample_mark = !self.sample_mark;
        let mark = self.sample_mark;
        let mut changed = false;
        let mut hour_upload = 0u64;
        let mut hour_download = 0u64;
        for connection in connections {
            // Billow's own per-node checks (`BILLOW-PROBE*`) are not the user's traffic (R1, R8).
            if connection.chains.iter().any(|name| crate::nodes::is_probe_group(name)) {
                continue;
            }
            let Some((group, node, direct)) = attribution(&connection.chains) else {
                continue;
            };
            let next = Baseline {
                upload: connection.upload,
                download: connection.download,
                mark,
            };
            let last = if let Some(previous) = self.baselines.get_mut(&connection.id) {
                Some(std::mem::replace(previous, next))
            } else {
                self.baselines.insert(connection.id.clone(), next);
                None
            };
            if seeding {
                continue;
            }
            let (mut upload, mut download) = match last {
                None => (connection.upload, connection.download),
                Some(previous) => (
                    connection.upload.saturating_sub(previous.upload),
                    connection.download.saturating_sub(previous.download),
                ),
            };
            if let Some(budget) = &mut remaining {
                upload = upload.min(budget.upload);
                download = download.min(budget.download);
                budget.upload -= upload;
                budget.download -= download;
            }
            if upload == 0 && download == 0 {
                continue;
            }
            let (route_id, route_profile) = connection
                .profile
                .as_ref()
                .filter(|identity| by_chain && Some(identity.id.as_str()) != active_id)
                .map_or((active_id, profile), |identity| {
                    (
                        Some(identity.id.as_str()),
                        identity.name.as_deref().unwrap_or(&identity.id),
                    )
                });
            let day = named_entry(&mut self.days, date, DayBuckets::default);
            let entry = traffic_bucket(day, route_id, route_profile, group, node, direct);
            entry.upload = entry.upload.saturating_add(upload);
            entry.download = entry.download.saturating_add(download);
            hour_upload = hour_upload.saturating_add(upload);
            hour_download = hour_download.saturating_add(download);
            if self.insights.enabled() {
                let meta = connection.meta.as_ref();
                let app = meta.and_then(|meta| meta.process.as_deref());
                let host = meta.and_then(|meta| meta.host.as_deref());
                self.insights.record(date, app, host, direct, upload, download);
                self.links.record(date, app, host, node, direct, upload, download);
            }
            if totals.is_none() {
                if let Some(aggregate) = &mut self.aggregate {
                    aggregate.recorded.upload = aggregate.recorded.upload.saturating_add(upload);
                    aggregate.recorded.download = aggregate.recorded.download.saturating_add(download);
                }
            }
            changed = true;
        }
        if let Some(bytes) = unattributed_delta.or(remaining).filter(|bytes| bytes.upload > 0 || bytes.download > 0) {
            let day = named_entry(&mut self.days, date, DayBuckets::default);
            let entry = traffic_bucket(day, active_id, profile, "", "", false);
            entry.upload = entry.upload.saturating_add(bytes.upload);
            entry.download = entry.download.saturating_add(bytes.download);
            hour_upload = hour_upload.saturating_add(bytes.upload);
            hour_download = hour_download.saturating_add(bytes.download);
            changed = true;
        }
        if hour_upload > 0 || hour_download > 0 {
            let hour_key = format_hour_key(date, hour);
            let bucket = self.hourly.entry(hour_key).or_default();
            bucket.upload = bucket.upload.saturating_add(hour_upload);
            bucket.download = bucket.download.saturating_add(hour_download);
        }
        // Only live connection IDs expire. Cumulative chain IDs remain
        // stable until a kernel restart resets the entire baseline.
        if !by_chain {
            self.baselines.retain(|_, counter| counter.mark == mark);
            if self.baselines.capacity() > self.baselines.len().saturating_mul(4).max(64) {
                self.baselines.shrink_to_fit();
            }
        }
        self.dirty |= changed;
        self.checkpoint_if_due(date);
        changed
    }

    pub(crate) fn checkpoint_if_due(&mut self, date: &str) {
        let now = Instant::now();
        if now.duration_since(self.last_checkpoint) >= CHECKPOINT_INTERVAL {
            self.last_checkpoint = now;
            self.prune(date);
            self.save_if_dirty();
            self.insights.prune(date);
            self.insights.save_if_dirty();
            self.links.prune(date);
            self.links.save_if_dirty();
        }
    }

    /// Delete days and hourly buckets outside their retention windows.
    pub fn prune(&mut self, today: &str) {
        let Some(today_days) = parse_date(today) else {
            return;
        };
        let oldest = today_days - (RETENTION_DAYS - 1);
        let before = self.days.len();
        self.days.retain(|date, _| match parse_date(date) {
            Some(days) => days >= oldest,
            None => false,
        });
        let oldest_hourly = today_days - (HOURLY_RETENTION_DAYS - 1);
        let before_hourly = self.hourly.len();
        self.hourly.retain(|key, _| match parse_hour_key(key) {
            Some((days, _)) => days >= oldest_hourly,
            None => false,
        });
        while self.hourly.len() > MAX_HOURLY_BUCKETS {
            if let Some(oldest_key) = self.hourly.keys().next().cloned() {
                self.hourly.remove(&oldest_key);
            } else {
                break;
            }
        }
        if self.days.len() != before || self.hourly.len() != before_hourly {
            self.dirty = true;
        }
    }

    /// Drop every record. While recording is on the next sample only refreshes
    /// the id table, so the view stays empty until new traffic arrives.
    pub fn clear(&mut self) {
        self.load_if_needed();
        self.days.clear();
        self.hourly.clear();
        self.reset_baselines();
        self.seed_since = self.enabled.then(Instant::now);
        self.dirty = true;
        self.last_checkpoint = Instant::now();
        self.save_if_dirty();
        self.release_if_idle();
    }

    /// Whether the hourly slots of `date` mean something. Outside the hourly
    /// window, or for a day recorded before hourly buckets existed, they do not.
    fn has_hourly(&self, date: &str, today: &str) -> bool {
        let (Some(day), Some(today)) = (parse_date(date), parse_date(today)) else {
            return false;
        };
        if day <= today - HOURLY_RETENTION_DAYS {
            return false;
        }
        let recorded = (0u8..24).any(|hour| self.hourly.contains_key(&format_hour_key(date, hour)));
        recorded
            || !self.days.get(date).is_some_and(|buckets| {
                day_entries(buckets).any(|entry| entry.upload > 0 || entry.download > 0)
            })
    }

    /// Always returns 24 local-hour slots (`0..24`) for `date` (`YYYY-MM-DD`).
    pub fn hourly_for_date(&self, date: &str) -> Vec<HourlyTrafficPoint> {
        let normalized = parse_date(date).map(date_from_days);
        (0u8..24)
            .map(|hour| {
                let totals = normalized
                    .as_deref()
                    .and_then(|d| self.hourly.get(&format_hour_key(d, hour)))
                    .copied()
                    .unwrap_or_default();
                HourlyTrafficPoint {
                    hour,
                    upload: totals.upload,
                    download: totals.download,
                }
            })
            .collect()
    }

    /// Build a complete [`TrafficHistoryView`] for the requested range, including
    /// today's 24 hourly buckets (`hourly_today`) and those of a single-day range.
    pub fn view(
        &mut self,
        range: &str,
        from: Option<&str>,
        to: Option<&str>,
        today: &str,
    ) -> TrafficHistoryView {
        let (start, end) = range_bounds(range, from, to, today);
        self.load_if_needed();
        self.prune(today);
        let enabled = self.enabled;
        let entries = self.entries(&start, &end);
        let hourly_today = self.hourly_for_date(today);
        let hourly_available = start == end && self.has_hourly(&start, today);
        let hourly = if hourly_available { self.hourly_for_date(&start) } else { Vec::new() };
        let recorded_since = self.days.keys().next().cloned();
        if !enabled {
            self.save_if_dirty();
            self.release_if_idle();
        }
        TrafficHistoryView {
            enabled,
            retention_days: RETENTION_DAYS,
            today: today.to_string(),
            from: start,
            to: end,
            entries,
            hourly_today,
            hourly,
            hourly_available,
            recorded_since,
        }
    }

    /// Rows inside `[from, to]`, newest date first, larger totals first.
    pub fn entries(&self, from: &str, to: &str) -> Vec<DatedTrafficEntry> {
        let (Some(from), Some(to)) = (parse_date(from), parse_date(to)) else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        for (date, buckets) in self.days.iter().rev() {
            let Some(days) = parse_date(date) else {
                continue;
            };
            if days < from || days > to {
                continue;
            }
            for entry in day_entries(buckets) {
                rows.push(DatedTrafficEntry {
                    date: date.clone(),
                    entry: entry.into_owned(),
                });
            }
        }
        rows.sort_unstable_by(|left, right| {
            right
                .date
                .cmp(&left.date)
                .then_with(|| total(&right.entry).cmp(&total(&left.entry)))
                .then_with(|| left.entry.profile.cmp(&right.entry.profile))
                .then_with(|| left.entry.group.cmp(&right.entry.group))
                .then_with(|| left.entry.node.cmp(&right.entry.node))
                .then_with(|| left.entry.profile_id.cmp(&right.entry.profile_id))
        });
        rows
    }

    /// Total bytes per local date inside `[from, to]`, including days with no
    /// traffic so the bar chart keeps an even axis.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn daily(&self, from: &str, to: &str) -> Vec<(String, u64, u64)> {
        let (Some(from_days), Some(to_days)) = (parse_date(from), parse_date(to)) else {
            return Vec::new();
        };
        if to_days < from_days {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut day = from_days;
        while day <= to_days {
            let date = date_from_days(day);
            let mut upload = 0u64;
            let mut download = 0u64;
            if let Some(buckets) = self.days.get(&date) {
                for entry in day_entries(buckets) {
                    upload = upload.saturating_add(entry.upload);
                    download = download.saturating_add(entry.download);
                }
            }
            out.push((date, upload, download));
            day += 1;
        }
        out
    }

    pub fn save_if_dirty(&mut self) {
        self.insights.save_if_dirty();
        self.links.save_if_dirty();
        if !self.dirty {
            return;
        }
        if self.save().is_ok() {
            self.dirty = false;
        }
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
        }
        let file = HistoryOutput {
            version: VERSION,
            days: &self.days,
            hourly: &self.hourly,
        };
        let temporary = self.path.with_extension("json.tmp");
        let mut writer = BufWriter::new(File::create(&temporary).map_err(|err| err.to_string())?);
        serde_json::to_writer(&mut writer, &file).map_err(|err| err.to_string())?;
        writer.flush().map_err(|err| err.to_string())?;
        drop(writer);
        fs::rename(&temporary, &self.path).map_err(|err| err.to_string())
    }

    #[cfg(test)]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

fn total(entry: &TrafficEntry) -> u64 {
    entry.upload.saturating_add(entry.download)
}

/// Group, node and whether this is built-in direct/reject traffic. Mihomo lists
/// `chains` from the exit server back to the rule's target, so the first name is
/// the exit node and the last one the policy group.
fn attribution(chains: &[String]) -> Option<(&str, &str, bool)> {
    let node = chains.first().map(String::as_str).unwrap_or("").trim();
    let group = chains.last().map(String::as_str).unwrap_or("").trim();
    if node.is_empty() && group.is_empty() {
        return None;
    }
    if DIRECT_POLICIES
        .iter()
        .any(|policy| node.eq_ignore_ascii_case(policy) || group.eq_ignore_ascii_case(policy))
    {
        return Some(("", "", true));
    }
    let group = if group.is_empty() { node } else { group };
    Some((group, node, false))
}

/// Resolve a stats request into inclusive local dates, clamped to the retained
/// window. Unknown values fall back to today instead of failing the dialog.
pub fn range_bounds(
    range: &str,
    from: Option<&str>,
    to: Option<&str>,
    today: &str,
) -> (String, String) {
    let Some(today_days) = parse_date(today) else {
        return (today.to_string(), today.to_string());
    };
    let oldest = today_days - (RETENTION_DAYS - 1);
    let clamp = |days: i64| days.clamp(oldest, today_days);
    match range {
        "7d" => (date_from_days(clamp(today_days - 6)), today.to_string()),
        "30d" => (date_from_days(clamp(today_days - 29)), today.to_string()),
        "custom" => {
            let mut start = from.and_then(parse_date).map(clamp).unwrap_or(today_days);
            let mut end = to.and_then(parse_date).map(clamp).unwrap_or(today_days);
            if start > end {
                std::mem::swap(&mut start, &mut end);
            }
            (date_from_days(start), date_from_days(end))
        }
        _ => (today.to_string(), today.to_string()),
    }
}

fn days_in_month(year: i64, month: u32) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 30,
    }
}

/// Days since 1970-01-01 for a valid civil date.
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_index = if month > 2 { month - 3 } else { month + 9 } as i64;
    let day_of_year = (153 * month_index + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

pub fn parse_date(text: &str) -> Option<i64> {
    let mut parts = text.trim().split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    if day as i64 > days_in_month(year, month) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

pub fn parse_hour_key(text: &str) -> Option<(i64, u8)> {
    let (date, hour) = text.trim().split_once(' ')?;
    let days = parse_date(date)?;
    if hour.len() != 2 || !hour.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hour: u8 = hour.parse().ok()?;
    if hour >= 24 {
        return None;
    }
    Some((days, hour))
}

pub fn format_hour_key(date: &str, hour: u8) -> String {
    format!("{date} {:02}", hour.min(23))
}

pub fn date_from_days(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The user's local calendar date and hour (`0..=23`) read atomically.
#[allow(dead_code)]
pub fn today_and_hour() -> (String, u8) {
    match local_date_hour_parts() {
        Some((year, month, day, hour)) => (format!("{year:04}-{month:02}-{day:02}"), hour),
        None => (date_from_days(utc_days_now()), utc_hour_now()),
    }
}

/// The user's local calendar date, which is what a traffic day means.
pub fn today() -> String {
    today_and_hour().0
}

/// The user's current local hour (`0..=23`).
pub fn current_local_hour() -> u8 {
    today_and_hour().1
}

fn utc_days_now() -> i64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs() as i64)
        .unwrap_or(0);
    seconds.div_euclid(86_400)
}

fn utc_hour_now() -> u8 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0);
    ((seconds % 86_400) / 3600) as u8
}

#[cfg(windows)]
fn local_date_hour_parts() -> Option<(i64, u32, u32, u8)> {
    // `std` has no local time; one Win32 call is cheaper than a dependency.
    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLocalTime(value: *mut SystemTime);
    }
    let mut value = std::mem::MaybeUninit::<SystemTime>::zeroed();
    // SAFETY: GetLocalTime writes one SYSTEMTIME into the pointer it is given.
    unsafe { GetLocalTime(value.as_mut_ptr()) };
    // SAFETY: the call above initialized every field.
    let value = unsafe { value.assume_init() };
    Some((
        value.year as i64,
        value.month as u32,
        value.day as u32,
        (value.hour as u8).min(23),
    ))
}

#[cfg(unix)]
fn local_date_hour_parts() -> Option<(i64, u32, u32, u8)> {
    use std::os::raw::{c_char, c_int, c_long};
    // `time_t` follows the pointer width on every platform Billow builds for;
    // matching it avoids handing `localtime_r` a wrong-sized value on 32-bit.
    #[cfg(target_pointer_width = "32")]
    type TimeT = i32;
    #[cfg(target_pointer_width = "64")]
    type TimeT = i64;
    // POSIX `struct tm`; only the first six fields are read. The tail exists so
    // the platform's own layout is not overwritten.
    #[repr(C)]
    struct Tm {
        tm_sec: c_int,
        tm_min: c_int,
        tm_hour: c_int,
        tm_mday: c_int,
        tm_mon: c_int,
        tm_year: c_int,
        tm_wday: c_int,
        tm_yday: c_int,
        tm_isdst: c_int,
        tm_gmtoff: c_long,
        tm_zone: *const c_char,
    }
    unsafe extern "C" {
        fn localtime_r(timep: *const TimeT, result: *mut Tm) -> *mut Tm;
    }
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as TimeT;
    let mut value = std::mem::MaybeUninit::<Tm>::zeroed();
    // SAFETY: localtime_r fills one struct tm and the input lives for the call.
    let filled = unsafe { localtime_r(&seconds, value.as_mut_ptr()) };
    if filled.is_null() {
        return None;
    }
    // SAFETY: localtime_r succeeded, so every field was written.
    let value = unsafe { value.assume_init() };
    Some((
        value.tm_year as i64 + 1900,
        (value.tm_mon + 1) as u32,
        value.tm_mday as u32,
        value.tm_hour.clamp(0, 23) as u8,
    ))
}

#[cfg(not(any(windows, unix)))]
fn local_date_hour_parts() -> Option<(i64, u32, u32, u8)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(id: &str, chains: &[&str], upload: u64, download: u64) -> ConnectionTraffic {
        ConnectionTraffic {
            id: id.to_string(),
            chains: chains.iter().map(|item| item.to_string()).collect(),
            profile: None,
            upload,
            download,
            meta: None,
        }
    }

    fn temporary_history(name: &str) -> TrafficHistory {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "billow-traffic-{name}-{}-{nanos}",
            std::process::id()
        ));
        TrafficHistory::open(dir.join("traffic-history.json"))
    }

    #[test]
    fn dates_round_trip_and_reject_nonsense() {
        assert_eq!(date_from_days(days_from_civil(2026, 11, 20)), "2026-11-20");
        assert_eq!(
            parse_date("2026-11-20"),
            Some(days_from_civil(2026, 11, 20))
        );
        assert_eq!(parse_date("2024-02-29"), Some(days_from_civil(2024, 2, 29)));
        assert_eq!(parse_date("2026-02-29"), None);
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(parse_date("2026-00-10"), None);
        assert_eq!(parse_date("2026-1"), None);
        assert_eq!(parse_date("not-a-date"), None);
    }

    #[test]
    fn chains_map_to_group_and_exit_node_with_direct_kept_apart() {
        let chains = ["香港 01".to_string(), "节点选择".to_string()];
        assert_eq!(
            attribution(&chains),
            Some(("节点选择", "香港 01", false))
        );
        // A single-hop chain has the node as its own group, so it still groups.
        let single = ["香港 01".to_string()];
        assert_eq!(
            attribution(&single),
            Some(("香港 01", "香港 01", false))
        );
        for policy in ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE", "direct"] {
            let chains = [policy.to_string()];
            assert_eq!(
                attribution(&chains),
                Some(("", "", true))
            );
        }
        assert_eq!(attribution(&[]), None);
    }

    fn with_meta(mut row: ConnectionTraffic, process: Option<&str>, host: Option<&str>) -> ConnectionTraffic {
        row.meta = Some(crate::diagnostics::ConnectionTrafficMeta {
            host: host.map(str::to_owned),
            process: process.map(str::to_owned),
        });
        row
    }

    #[test]
    fn insights_fold_the_same_deltas_only_while_switched_on() {
        let mut history = temporary_history("insights");
        history.set_enabled(true);
        let date = "2026-12-10";
        let chain = ["HK", "Proxy"];
        let row = |id: &str, up, down| with_meta(connection(id, &chain, up, down), Some("curl"), Some("api.github.com"));
        let direct = |id: &str, up, down| with_meta(connection(id, &["DIRECT"], up, down), None, Some("intranet.example.com"));

        // Insights off: the history counts, insights stay empty.
        assert!(!history.record(date, "A", &[row("c1", 0, 0)]));
        assert!(history.record(date, "A", &[row("c1", 10, 10)]));
        assert!(history.insights(date, date).apps.is_empty());

        history.set_insights_enabled(true);
        assert!(history.insights_enabled());
        assert!(history.record(date, "A", &[row("c1", 30, 50), direct("c2", 5, 5)]));
        let view = history.insights(date, date);
        assert_eq!(view.apps[0].name, "curl");
        assert_eq!((view.apps[0].totals.upload, view.apps[0].totals.download), (20, 40));
        assert_eq!(view.apps[1].name, crate::traffic_insights::UNKNOWN_APP);
        assert_eq!((view.proxy, view.direct), (60, 10));
        assert_eq!(view.domains[0].name, "github.com");
        assert_eq!(view.domains[1].name, "example.com");
        // The history rows are the same as without insights.
        let rows = history.entries(date, date);
        assert_eq!(rows.iter().map(|row| row.entry.upload + row.entry.download).sum::<u64>(), 20 + 60 + 10);

        // Clearing insights leaves the history alone.
        history.clear_insights();
        assert!(history.insights(date, date).apps.is_empty());
        assert!(!history.entries(date, date).is_empty());
        history.set_insights_enabled(false);
        assert!(history.record(date, "A", &[row("c1", 40, 60)]));
        assert!(history.insights(date, date).apps.is_empty());
    }

    #[test]
    fn links_follow_both_switches_and_match_the_insights() {
        let mut history = temporary_history("links");
        let path = history.path().to_path_buf();
        let links_path = path.with_file_name("traffic-links.json");
        let date = "2026-12-10";
        let row = |id: &str, bytes| {
            with_meta(connection(id, &["HK", "Proxy"], bytes, 2 * bytes), Some("curl"), Some("api.github.com"))
        };
        let direct = |id: &str, bytes| with_meta(connection(id, &["DIRECT"], bytes, bytes), Some("curl"), None);
        let detail = |history: &mut TrafficHistory| {
            history.detail(LinkKind::App, "curl", Some(date), Some(date), date)
        };

        // The history alone, or the insights alone, record no links.
        history.set_enabled(true);
        history.record(date, "A", &[row("c1", 0)]);
        history.record(date, "A", &[row("c1", 10)]);
        history.set_enabled(false);
        history.set_insights_enabled(true);
        assert!(!history.record(date, "A", &[row("c1", 20)]));
        let empty = detail(&mut history);
        assert!(!empty.enabled && empty.links_since.is_none() && !empty.daily[0].recorded);
        assert!(!links_path.exists());

        history.set_enabled(true);
        history.record(date, "A", &[row("c1", 20)]);
        assert!(history.record(date, "A", &[row("c1", 30), direct("c2", 4)]));
        let view = detail(&mut history);
        assert!(view.enabled);
        assert_eq!((view.totals.upload, view.totals.download), (14, 24));
        assert_eq!(history.insights(date, date).apps[0].totals, view.totals);
        let nodes: Vec<_> = view.nodes.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(nodes, ["HK", crate::traffic_links::DIRECT]);
        let domains: Vec<_> = view.domains.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(domains, ["github.com", crate::traffic_links::UNKNOWN]);

        // Off keeps the rows readable from disk; clearing works while off.
        history.set_insights_enabled(false);
        assert!(history.record(date, "A", &[row("c1", 90)]));
        let kept = detail(&mut history);
        assert!(!kept.enabled);
        assert_eq!(kept.totals, view.totals);
        history.clear_insights();
        assert!(detail(&mut history).links_since.is_none());
        assert!(!history.entries(date, date).is_empty(), "the history stays");

        history.set_insights_enabled(true);
        assert!(history.record(date, "A", &[row("c1", 95)]));
        history.clear_all();
        assert!(history.entries(date, date).is_empty());
        assert!(history.insights(date, date).apps.is_empty());
        assert!(detail(&mut history).links_since.is_none());
        assert!(!fs::read_to_string(&links_path).unwrap().contains("curl"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn files_from_before_links_stay_complete_whatever_the_links_file_holds() {
        for links in [None, Some("{broken"), Some(r#"{"version":7,"days":{}}"#)] {
            let path = temporary_history("links-upgrade").path().to_path_buf();
            let dir = path.parent().unwrap().to_path_buf();
            fs::create_dir_all(&dir).unwrap();
            fs::write(&path, r#"{"version":2,"days":{"2026-12-10":[{"profile":"A","group":"G","node":"HK","upload":3,"download":4}]}}"#).unwrap();
            let insights = r#"{"version":1,"days":{"2026-12-10":{"apps":{"curl":{"upload":3,"download":4,"proxy":7,"direct":0}},"domains":{}}}}"#;
            fs::write(dir.join("traffic-insights.json"), insights).unwrap();
            if let Some(links) = links {
                fs::write(dir.join("traffic-links.json"), links).unwrap();
            }
            let mut history = TrafficHistory::new(path);
            history.set_enabled(true);
            history.set_insights_enabled(true);
            let detail = history.detail(LinkKind::App, "curl", Some("2026-12-10"), None, "2026-12-11");
            assert_eq!(detail.links_since, None);
            assert!(detail.daily.iter().all(|day| !day.recorded));
            assert_eq!(history.daily("2026-12-10", "2026-12-10"), vec![("2026-12-10".into(), 3, 4)]);
            assert_eq!(history.insights("2026-12-10", "2026-12-10").apps[0].name, "curl");
            history.save_if_dirty();
            let text = fs::read_to_string(dir.join("traffic-insights.json")).unwrap();
            assert!(text.contains(r#""version":1"#), "{text}");
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn a_single_day_carries_its_hours_and_says_when_there_are_none() {
        let mut history = temporary_history("hourly-day");
        history.set_enabled(true);
        let today = "2026-12-20";
        history.record_at_hour("2026-12-08", 1, "A", &[connection("s", &["X"], 0, 0)]);
        history.record_at_hour("2026-12-08", 1, "A", &[connection("a", &["X"], 1, 1)]);
        history.record_at_hour("2026-12-18", 9, "A", &[connection("b", &["X"], 5, 7)]);
        let day = |history: &mut TrafficHistory, date: &str| history.view("custom", Some(date), Some(date), today);

        let recorded = day(&mut history, "2026-12-18");
        assert!(recorded.hourly_available);
        assert_eq!(recorded.hourly.len(), 24);
        assert_eq!(recorded.hourly[9], HourlyTrafficPoint { hour: 9, upload: 5, download: 7 });
        assert_eq!(recorded.hourly_today.len(), 24);
        assert_eq!(recorded.recorded_since.as_deref(), Some("2026-12-08"));
        // A quiet day inside the window is a real zero.
        let quiet = day(&mut history, "2026-12-14");
        assert!(quiet.hourly_available && quiet.hourly.len() == 24);
        // Past the hourly window there is nothing to show.
        for date in ["2026-12-13", "2026-12-08"] {
            let old = day(&mut history, date);
            assert!(!old.hourly_available && old.hourly.is_empty(), "{date}");
        }
        // Daily rows without hourly buckets come from an older version.
        history.hourly.clear();
        assert!(!day(&mut history, "2026-12-18").hourly_available);
        let week = history.view("7d", None, None, today);
        assert!(!week.hourly_available && week.hourly.is_empty());
    }

    #[test]
    fn probe_traffic_is_not_recorded() {
        let mut history = temporary_history("probe");
        history.set_enabled(true);
        let date = "2026-12-10";
        let probe = ["HK", crate::nodes::PROBE_GROUP];
        assert!(!history.record(date, "A", &[connection("p", &probe, 0, 0)]));
        assert!(!history.record(date, "A", &[connection("p", &probe, 100, 100)]));
        assert!(history.entries(date, date).is_empty());
    }

    #[test]
    fn one_connection_sampled_repeatedly_counts_each_delta_once() {
        let mut history = temporary_history("deltas");
        history.set_enabled(true);
        let date = "2026-11-20";
        let chain = ["香港 01", "节点选择"];

        // The first sample after switching on only adopts the open connection.
        assert!(!history.record(date, "星河云", &[connection("c1", &chain, 0, 0)]));
        assert!(history.record(date, "星河云", &[connection("c1", &chain, 1_000, 4_000)]));
        // Same counters: nothing new.
        assert!(!history.record(date, "星河云", &[connection("c1", &chain, 1_000, 4_000)]));
        // 500 up / 2_000 down more.
        assert!(history.record(date, "星河云", &[connection("c1", &chain, 1_500, 6_000)]));

        let rows = history.entries(date, date);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].entry.upload, 1_500);
        assert_eq!(rows[0].entry.download, 6_000);
        assert_eq!(rows[0].entry.profile, "星河云");
        assert_eq!(rows[0].entry.group, "节点选择");
        assert_eq!(rows[0].entry.node, "香港 01");
        assert!(!rows[0].entry.direct);
    }

    #[test]
    fn controller_totals_keep_short_connections_and_cap_racing_live_rows() {
        let mut history = temporary_history("short-connections");
        history.set_enabled(true);
        let date = "2026-11-20";
        let totals = |upload, download| Some(TrafficTotals { upload, download });
        assert!(!history.record_sample(date, "配置 A", &[], totals(100, 200)));
        assert!(history.record_sample(
            date, "配置 A", &[connection("direct", &["DIRECT"], 4, 8)], totals(104, 208),
        ));
        assert!(history.record_sample(date, "配置 A", &[], totals(110, 230)));
        assert!(!history.record_sample(date, "配置 A", &[], totals(110, 230)));
        assert!(history.record_sample(
            date, "配置 A", &[connection("busy", &["节点"], 20, 40)], totals(115, 240),
        ));
        history.reset_baselines();
        assert!(history.record_sample(date, "配置 A", &[], totals(2, 7)));
        assert!(!history.path().exists());
        history.last_checkpoint -= CHECKPOINT_INTERVAL;
        assert!(!history.record_sample(date, "配置 A", &[], totals(2, 7)));

        let reopened = TrafficHistory::open(history.path().to_path_buf());
        let rows = reopened.entries(date, date);
        assert_eq!(rows.len(), 3);
        assert_eq!(reopened.daily(date, date), vec![(date.into(), 17, 47)]);
        let direct = &rows.iter().find(|row| row.entry.direct).unwrap().entry;
        let unattributed = &rows.iter().find(|row| !row.entry.direct && row.entry.node.is_empty()).unwrap().entry;
        let node = &rows.iter().find(|row| row.entry.node == "节点").unwrap().entry;
        assert_eq!((direct.upload, direct.download), (4, 8));
        assert_eq!((unattributed.upload, unattributed.download), (8, 29));
        assert_eq!((node.upload, node.download), (5, 10));
    }

    #[test]
    fn cumulative_routes_keep_profile_attribution_across_idle_samples_and_hot_reload() {
        use crate::diagnostics::{ConnectionTrafficProfile, TrafficHistorySample};

        let mut history = temporary_history("route-totals");
        let date = "2026-11-20";
        let path = history.path().to_owned();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"version":1,"days":{"2026-11-20":[
            {"profile":"同名订阅","group":"日常","node":"同名节点","upload":3,"download":6}
        ]}}"#).unwrap();
        history = TrafficHistory::new(path);
        history.set_enabled(true);
        let kernel = Some(crate::profile::KernelSession::PacketTunnel(42));
        let attributed = |id, bytes, profile_id: &str, name: &str| {
            let mut row = connection(id, &["同名节点", "日常"], bytes, 2 * bytes);
            row.profile = Some(ConnectionTrafficProfile {
                id: profile_id.into(),
                name: Some(name.into()),
            });
            row
        };
        let sample = |history: &mut TrafficHistory, active: &str, name: &str, a, b| {
            let revision = history.begin_sample(active.into(), kernel).unwrap();
            let totals = TrafficTotals { upload: a + b, download: 2 * (a + b) };
            history.record_reserved_sample(revision, date, name, &TrafficHistorySample {
                connections: vec![
                    attributed("chain-0", a, "profile-a", "同名订阅"),
                    attributed("chain-1", b, "profile-b", "同名订阅"),
                ],
                totals: Some(totals),
                by_chain: true,
                unattributed: None,
            });
            totals
        };
        sample(&mut history, "profile-a", "同名订阅", 60, 0);
        let idle = sample(&mut history, "profile-a", "同名订阅", 65, 0);
        assert_eq!(history.idle_baseline(), Some(idle));
        history.checkpoint_if_due(date);
        sample(&mut history, "profile-b", "同名订阅", 67, 20);
        sample(&mut history, "profile-b", "改名订阅", 67, 32);
        sample(&mut history, "profile-b", "改名订阅", 67, 32);
        history.save_if_dirty();
        let reopened = TrafficHistory::open(history.path().to_owned());
        let rows = reopened.entries(date, date);
        assert_eq!(rows.len(), 4);
        for (id, name, upload) in [
            (None, "同名订阅", 3),
            (Some("profile-a"), "同名订阅", 7),
            (Some("profile-b"), "同名订阅", 20),
            (Some("profile-b"), "改名订阅", 12),
        ] {
            let row = rows
                .iter()
                .find(|row| row.entry.profile_id.as_deref() == id && row.entry.profile == name)
                .unwrap();
            let entry = &row.entry;
            assert_eq!(entry.group, "日常");
            assert_eq!(entry.node, "同名节点");
            assert_eq!((entry.upload, entry.download), (upload, 2 * upload));
        }
        assert_eq!(reopened.daily(date, date), vec![(date.into(), 42, 84)]);
        let _ = fs::remove_dir_all(history.path().parent().unwrap());
    }

    #[test]
    fn recovering_totals_reconcile_detail_samples_in_each_direction() {
        let mut history = temporary_history("reconcile-totals");
        history.set_enabled(true);
        let date = "2026-11-20";
        let totals = |upload, download| Some(TrafficTotals { upload, download });
        let profile = "配置 A";
        assert_eq!(history.idle_baseline(), None);
        assert!(!history.record_sample(date, profile, &[], totals(100, 200)));
        assert_eq!(history.idle_baseline(), totals(100, 200));
        assert!(history.record_sample(
            date, profile, &[connection("live", &["DIRECT"], 15, 30)], None,
        ));
        assert_eq!(history.idle_baseline(), None);
        // This total includes both the saved detail and a short connection
        // that opened and closed during the gap.
        assert!(history.record_sample(date, profile, &[], totals(140, 280)));
        assert_eq!(history.daily(date, date), vec![(date.into(), 40, 80)]);
        assert_eq!(history.idle_baseline(), totals(140, 280));
        assert!(!history.record_sample(date, profile, &[], totals(140, 280)));

        assert!(history.record_sample(date, profile, &[], totals(3, 290)));
        assert_eq!(history.daily(date, date), vec![(date.into(), 43, 90)]);

        // Some live bytes can briefly lead the aggregate. Subtract them as
        // the controller's totals catch up across more than one sample.
        assert!(history.record_sample(
            date, profile, &[connection("ahead", &["节点"], 20, 30)], None,
        ));
        assert!(!history.record_sample(date, profile, &[], totals(13, 310)));
        assert!(history.record_sample(date, profile, &[], totals(28, 330)));
        assert_eq!(history.daily(date, date), vec![(date.into(), 68, 130)]);

        // If the seed had only detail, the first aggregate includes bytes
        // from before recording. Adopt it without counting them.
        history.clear();
        assert!(!history.record_sample(
            date, profile, &[connection("held", &["DIRECT"], 400, 800)], None,
        ));
        assert!(history.record_sample(
            date, profile, &[connection("held", &["DIRECT"], 404, 808)], totals(500, 900),
        ));
        assert!(history.record_sample(date, profile, &[], totals(502, 903)));
        assert_eq!(history.daily(date, date), vec![(date.into(), 6, 11)]);
    }

    #[test]
    fn profiles_groups_and_nodes_are_counted_separately_and_direct_is_one_row() {
        let mut history = temporary_history("grouping");
        history.set_enabled(true);
        let date = "2026-11-20";
        // The first sample after switching on only adopts the open connection.
        history.record(
            date,
            "配置 A",
            &[connection("a1", &["香港 01", "节点选择"], 0, 0)],
        );
        history.record(
            date,
            "配置 A",
            &[connection("a1", &["香港 01", "节点选择"], 10, 100)],
        );
        history.record(
            date,
            "配置 B",
            &[connection("b1", &["日本 02", "自动选择"], 20, 200)],
        );
        history.record(
            date,
            "配置 A",
            &[
                connection("d1", &["DIRECT"], 5, 50),
                connection("r1", &["REJECT"], 1, 1),
            ],
        );

        let rows = history.entries(date, date);
        assert_eq!(rows.len(), 3);
        let total_for = |profile: &str| -> u64 {
            rows.iter()
                .filter(|row| row.entry.profile == profile)
                .map(|row| row.entry.download)
                .sum()
        };
        assert_eq!(total_for("配置 A"), 151);
        assert_eq!(total_for("配置 B"), 200);
        let direct: Vec<_> = rows.iter().filter(|row| row.entry.direct).collect();
        assert_eq!(direct.len(), 1);
        assert_eq!(
            direct[0].entry.download, 51,
            "DIRECT and REJECT share the Direct row"
        );
        assert_eq!(direct[0].entry.upload, 6);
        let totals: u64 = rows.iter().map(|row| total(&row.entry)).sum();
        assert_eq!(totals, 10 + 100 + 20 + 200 + 6 + 51);
    }

    #[test]
    fn a_kernel_restart_starts_a_new_id_table_instead_of_subtracting_old_counters() {
        let mut history = temporary_history("restart");
        history.set_enabled(true);
        let date = "2026-11-20";
        let started = Instant::now() + Duration::from_secs(1);
        let old = crate::profile::KernelSession::Process(started);
        history.begin_sample("p1".into(), Some(old)).unwrap();
        // The first read can be the last before disconnect. Traffic from a
        // kernel launched after recording was enabled already belongs in history.
        assert!(history.record(
            date,
            "星河云",
            &[connection("c1", &["香港 01"], 100, 200)]
        ));
        assert!(history.record(
            date,
            "星河云",
            &[connection("c1", &["香港 01"], 900, 9_000)]
        ));
        let replacement = crate::profile::KernelSession::Process(started + Duration::from_secs(1));
        history.begin_sample("p1".into(), Some(replacement)).unwrap();
        // The same id after a restart is a different connection: its counters are
        // counted from zero rather than as a negative delta.
        history.record(date, "星河云", &[connection("c1", &["香港 01"], 100, 200)]);
        let rows = history.entries(date, date);
        assert_eq!(rows[0].entry.upload, 1_000);
        assert_eq!(rows[0].entry.download, 9_200);

        // A fresh process loads the buckets but no ids: its first sample only
        // adopts the open connections, so a restart cannot re-count their totals.
        let path = history.path().to_path_buf();
        history.save().unwrap();
        let mut reopened = TrafficHistory::open(path.clone());
        reopened.set_enabled(true);
        reopened.begin_sample("p1".into(), None).unwrap();
        assert!(!reopened.record(
            date,
            "星河云",
            &[connection("c1", &["香港 01"], 900, 9_000)]
        ));
        assert!(!reopened.record(
            date,
            "星河云",
            &[connection("c1", &["香港 01"], 900, 9_000)]
        ));
        assert!(reopened.record(
            date,
            "星河云",
            &[connection("c1", &["香港 01"], 1_100, 9_500)]
        ));
        let reopened_rows = reopened.entries(date, date);
        assert_eq!(reopened_rows.len(), 1);
        assert_eq!(reopened_rows[0].entry.profile_id.as_deref(), Some("p1"));
        assert_eq!(reopened_rows[0].entry.upload, 1_200);
        assert_eq!(reopened_rows[0].entry.download, 9_700);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn closed_connections_leave_the_id_table() {
        let mut history = temporary_history("closed");
        history.set_enabled(true);
        let date = "2026-11-20";
        history.record(date, "A", &[connection("c1", &["香港 01"], 10, 10)]);
        // The next sample no longer carries c1.
        history.record(date, "A", &[connection("c2", &["香港 01"], 1, 1)]);
        assert!(!history.baselines.contains_key("c1"));
        assert!(history.baselines.contains_key("c2"));
    }

    #[test]
    fn days_past_the_retention_window_are_removed() {
        let mut history = temporary_history("retention");
        history.set_enabled(true);
        let today = "2026-11-20";
        let oldest = date_from_days(parse_date(today).unwrap() - (RETENTION_DAYS - 1));
        let too_old = date_from_days(parse_date(today).unwrap() - RETENTION_DAYS);
        history.record(&oldest, "A", &[connection("c1", &["X"], 0, 0)]);
        history.record(&oldest, "A", &[connection("c1", &["X"], 1, 1)]);
        history.record(&too_old, "A", &[connection("c2", &["X"], 1, 1)]);
        history.prune(today);
        let dates: Vec<_> = history.days.keys().cloned().collect();
        assert_eq!(dates, vec![oldest]);
    }

    #[test]
    fn renamed_profiles_keep_their_recorded_name() {
        let mut history = temporary_history("rename");
        history.set_enabled(true);
        let date = "2026-11-20";
        history.record(date, "旧名字", &[connection("c1", &["香港 01"], 0, 0)]);
        history.record(date, "旧名字", &[connection("c1", &["香港 01"], 10, 100)]);
        history.record(date, "新名字", &[connection("c2", &["香港 01"], 1, 10)]);
        let rows = history.entries(date, date);
        let names: Vec<_> = rows.iter().map(|row| row.entry.profile.as_str()).collect();
        assert!(names.contains(&"旧名字"));
        assert!(names.contains(&"新名字"));
        assert_eq!(
            rows.iter()
                .find(|row| row.entry.profile == "旧名字")
                .map(|row| row.entry.download),
            Some(100),
            "the bytes recorded before the rename stay under the old name"
        );
    }

    #[test]
    fn turning_recording_off_keeps_data_and_stops_growth() {
        let mut history = temporary_history("off");
        let date = "2026-11-20";
        // Off by default: connecting and browsing records nothing.
        assert!(!history.record(date, "A", &[connection("c1", &["香港 01"], 1_000, 1_000)]));
        assert!(history.entries(date, date).is_empty());

        history.set_enabled(true);
        // The first sample after switching on only adopts the open connection.
        assert!(!history.record(date, "A", &[connection("c1", &["香港 01"], 1_000, 1_000)]));
        assert!(history.record(date, "A", &[connection("c1", &["香港 01"], 1_500, 1_400)]));
        history.set_enabled(false);
        assert!(!history.loaded);
        assert!(history.days.is_empty());
        assert_eq!(history.baselines.capacity(), 0);
        assert!(!history.record(date, "A", &[connection("c1", &["香港 01"], 9_000, 9_000)]));
        history.load_if_needed();
        let rows = history.entries(date, date);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].entry.upload, 500);
        assert_eq!(rows[0].entry.profile, "A");
        assert_eq!(rows[0].entry.group, "香港 01");
        assert_eq!(rows[0].entry.node, "香港 01");

        // The switch is stored, so a restart keeps the data and the off state.
        let path = history.path().to_path_buf();
        history.release_if_idle();
        let reopened = TrafficHistory::open(path.clone());
        assert!(!reopened.enabled());
        assert_eq!(reopened.entries(date, date), rows);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_connection_spike_does_not_keep_the_baseline_table_at_its_peak() {
        let mut history = temporary_history("spike");
        let date = "2026-11-20";
        let rows: Vec<_> = (0..4_096)
            .map(|index| connection(&index.to_string(), &["DIRECT"], 0, 0))
            .collect();
        history.set_enabled(true);
        history.record(date, "A", &rows);
        assert_eq!(history.baselines.len(), rows.len());

        for _ in 0..4 {
            history.record(date, "A", &rows[..1]);
            assert_eq!(history.baselines.len(), 1);
            assert!(history.baselines.capacity() < 64);
        }
    }

    #[test]
    fn turning_recording_back_on_adopts_open_counters_instead_of_recounting() {
        let mut history = temporary_history("reenable");
        history.set_enabled(true);
        let date = "2026-11-20";
        history.record(date, "A", &[connection("c1", &["香港 01"], 0, 0)]);
        history.record(date, "A", &[connection("c1", &["香港 01"], 1_000, 4_000)]);
        let recorded = total(&history.entries(date, date)[0].entry);
        assert_eq!(recorded, 5_000);

        // While off the connection keeps sending, and those bytes are not recorded.
        history.set_enabled(false);
        assert!(!history.record(date, "A", &[connection("c1", &["香港 01"], 9_000, 40_000)]));
        // Turning it back on adopts the open counters: no already-recorded bytes
        // come back and the traffic from while it was off is not counted either.
        history.set_enabled(true);
        assert!(!history.record(date, "A", &[connection("c1", &["香港 01"], 9_000, 40_000)]));
        assert_eq!(total(&history.entries(date, date)[0].entry), recorded);
        // Growth after the seed is counted once.
        assert!(history.record(date, "A", &[connection("c1", &["香港 01"], 9_100, 40_500)]));
        let rows = history.entries(date, date);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].entry.upload, 1_100);
        assert_eq!(rows[0].entry.download, 4_500);
    }

    #[test]
    fn enabling_while_a_connection_is_open_adds_nothing_for_its_earlier_bytes() {
        let mut history = temporary_history("enable-connected");
        let date = "2026-11-20";
        history.set_enabled(true);
        // The connection was already open and had sent bytes before the switch.
        assert!(!history.record(date, "A", &[connection("c1", &["香港 01"], 50_000, 8_000_000)]));
        assert!(history.entries(date, date).is_empty());
        assert!(history.record(date, "A", &[connection("c1", &["香港 01"], 50_300, 8_000_900)]));
        let rows = history.entries(date, date);
        assert_eq!(rows[0].entry.upload, 300);
        assert_eq!(rows[0].entry.download, 900);
    }

    #[test]
    fn connections_opened_after_re_enabling_count_from_zero() {
        let mut history = temporary_history("reenable-new");
        history.set_enabled(true);
        let date = "2026-11-20";
        history.record(date, "A", &[connection("c1", &["香港 01"], 1_000, 2_000)]);
        history.set_enabled(false);
        history.set_enabled(true);
        // The open connection only seeds the table.
        assert!(!history.record(date, "A", &[connection("c1", &["香港 01"], 5_000, 9_000)]));
        // A connection opened after the switch is new traffic from its own zero,
        // while the old connection's lifetime counters stay out.
        assert!(history.record(
            date,
            "A",
            &[
                connection("c1", &["香港 01"], 5_000, 9_000),
                connection("c2", &["日本 02"], 100, 400),
            ],
        ));
        let rows = history.entries(date, date);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].entry.node, "日本 02");
        assert_eq!(total(&rows[0].entry), 500);
    }

    #[test]
    fn clear_all_empties_the_view_and_does_not_recount_the_same_bytes() {
        let mut history = temporary_history("clear");
        history.set_enabled(true);
        let date = "2026-11-20";
        history.record(date, "A", &[connection("c1", &["香港 01"], 0, 0)]);
        history.record(date, "A", &[connection("c1", &["香港 01"], 500, 800)]);
        history.clear();
        assert!(history.entries(date, date).is_empty());
        // The open connection is sampled again with its old counters: those bytes
        // were already cleared, so only growth after the clear is recorded.
        history.record(date, "A", &[connection("c1", &["香港 01"], 550, 900)]);
        assert!(history.entries(date, date).is_empty());
        history.record(date, "A", &[connection("c1", &["香港 01"], 600, 1_000)]);
        let rows = history.entries(date, date);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].entry.upload, 50);
        assert_eq!(rows[0].entry.download, 100);
    }

    #[test]
    fn clear_all_does_not_resurrect_bytes_across_a_switch_cycle() {
        let mut history = temporary_history("clear-reenable");
        history.set_enabled(true);
        let date = "2026-11-20";
        history.record(date, "A", &[connection("c1", &["香港 01"], 0, 0)]);
        history.record(date, "A", &[connection("c1", &["香港 01"], 500, 800)]);
        history.clear();
        assert!(history.entries(date, date).is_empty());
        // Off and on again seeds the open connection, so the cleared bytes and the
        // traffic from while it was off both stay out.
        history.set_enabled(false);
        history.set_enabled(true);
        assert!(!history.record(date, "A", &[connection("c1", &["香港 01"], 500, 800)]));
        assert!(history.entries(date, date).is_empty());
        assert!(history.record(date, "A", &[connection("c1", &["香港 01"], 550, 900)]));
        let rows = history.entries(date, date);
        assert_eq!(rows[0].entry.upload, 50);
        assert_eq!(rows[0].entry.download, 100);
    }

    #[test]
    fn stats_ranges_stay_inside_the_retained_window() {
        let today = "2026-11-20";
        assert_eq!(
            range_bounds("today", None, None, today),
            (today.to_string(), today.to_string())
        );
        assert_eq!(
            range_bounds("7d", None, None, today),
            ("2026-11-14".to_string(), today.to_string())
        );
        assert_eq!(
            range_bounds("30d", None, None, today),
            ("2026-10-22".to_string(), today.to_string())
        );
        assert_eq!(
            range_bounds("custom", Some("2026-11-01"), Some("2026-11-03"), today),
            ("2026-11-01".to_string(), "2026-11-03".to_string())
        );
        // Reversed dates are swapped, and anything outside the window is clamped.
        assert_eq!(
            range_bounds("custom", Some("2026-11-03"), Some("2026-11-01"), today),
            ("2026-11-01".to_string(), "2026-11-03".to_string())
        );
        assert_eq!(
            range_bounds("custom", Some("2020-01-01"), Some("2030-01-01"), today),
            ("2026-08-23".to_string(), today.to_string())
        );
        assert_eq!(
            range_bounds("custom", Some("nope"), None, today),
            (today.to_string(), today.to_string())
        );
        assert_eq!(
            range_bounds("weird", None, None, today),
            (today.to_string(), today.to_string())
        );
    }

    #[test]
    fn daily_totals_fill_empty_days_for_the_chart() {
        let mut history = temporary_history("daily");
        history.set_enabled(true);
        history.record("2026-11-19", "A", &[connection("c1", &["X"], 0, 0)]);
        history.record("2026-11-19", "A", &[connection("c1", &["X"], 10, 20)]);
        history.record("2026-11-20", "A", &[connection("c2", &["X"], 30, 40)]);
        let daily = history.daily("2026-11-18", "2026-11-20");
        assert_eq!(
            daily,
            vec![
                ("2026-11-18".to_string(), 0, 0),
                ("2026-11-19".to_string(), 10, 20),
                ("2026-11-20".to_string(), 30, 40),
            ]
        );
    }

    #[test]
    fn a_damaged_or_newer_file_is_kept_aside_and_starts_empty() {
        let date = "2026-11-20";
        for text in [
            "{not json".to_string(),
            r#"{"version":99,"days":{"2026-11-20":[{"profile":"A","group":"G","node":"N","upload":1,"download":2}]}}"#
                .to_string(),
        ] {
            let history = temporary_history("damaged");
            let path = history.path().to_path_buf();
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, &text).unwrap();
            let mut reopened = TrafficHistory::open(path.clone());
            reopened.set_enabled(true);
            assert!(reopened.entries(date, date).is_empty());

            // The unreadable file is preserved instead of being overwritten by the
            // next save, so damage or a downgrade cannot erase the rows.
            let preserved: Vec<_> = fs::read_dir(path.parent().unwrap())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|entry| {
                    entry
                        .file_name()
                        .is_some_and(|name| name.to_string_lossy().contains(".damaged-"))
                })
                .collect();
            assert_eq!(preserved.len(), 1, "the unreadable file is kept aside");
            assert_eq!(fs::read_to_string(&preserved[0]).unwrap(), text);

            // Saving starts a fresh file and leaves the preserved copy untouched.
            reopened.save().unwrap();
            assert_eq!(fs::read_to_string(&preserved[0]).unwrap(), text);
            let _ = fs::remove_dir_all(path.parent().unwrap());
        }
    }

    #[test]
    fn v1_history_loads_cleanly_and_upgrades_to_v2_with_hourly_buckets() {
        let history = temporary_history("v1-compat");
        let path = history.path().to_path_buf();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let v1_json = r#"{"version":1,"days":{"2026-12-19":[{"profile":"Sub","group":"Proxy","node":"HK","upload":100,"download":250}]}}"#;
        fs::write(&path, v1_json).unwrap();

        let mut loaded = TrafficHistory::open(path.clone());
        let view = loaded.view("7d", None, None, "2026-12-20");
        assert_eq!(view.entries.len(), 1);
        assert_eq!(view.entries[0].entry.upload, 100);
        assert_eq!(view.entries[0].entry.download, 250);
        assert_eq!(view.hourly_today.len(), 24);
        assert!(view.hourly_today.iter().all(|slot| slot.upload == 0 && slot.download == 0));

        loaded.set_enabled(true);
        assert!(!loaded.record_at_hour("2026-12-20", 9, "Sub", &[connection("c1", &["HK", "Proxy"], 0, 0)]));
        assert!(loaded.record_at_hour("2026-12-20", 9, "Sub", &[connection("c1", &["HK", "Proxy"], 40, 80)]));
        assert!(loaded.record_at_hour("2026-12-20", 14, "Sub", &[connection("c1", &["HK", "Proxy"], 100, 300)]));
        loaded.save().unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(json["version"], 2);
        assert_eq!(json["hourly"]["2026-12-20 09"]["upload"], 40);
        assert_eq!(json["hourly"]["2026-12-20 09"]["download"], 80);
        assert_eq!(json["hourly"]["2026-12-20 14"]["upload"], 60);
        assert_eq!(json["hourly"]["2026-12-20 14"]["download"], 220);

        let mut reopened = TrafficHistory::open(path.clone());
        assert_eq!(reopened.daily("2026-12-20", "2026-12-20"), vec![("2026-12-20".into(), 100, 300)]);
        let view = reopened.view("today", None, None, "2026-12-20");
        assert_eq!(view.hourly_today.len(), 24);
        assert_eq!(view.hourly_today[9], HourlyTrafficPoint { hour: 9, upload: 40, download: 80 });
        assert_eq!(view.hourly_today[14], HourlyTrafficPoint { hour: 14, upload: 60, download: 220 });
        assert_eq!(view.hourly_today[0], HourlyTrafficPoint { hour: 0, upload: 0, download: 0 });
        let hourly_up: u64 = view.hourly_today.iter().map(|p| p.upload).sum();
        let hourly_down: u64 = view.hourly_today.iter().map(|p| p.download).sum();
        assert_eq!((hourly_up, hourly_down), (100, 300));
        // Disabled view releases in-memory days and hourly maps after reading.
        assert!(!reopened.loaded && reopened.days.is_empty() && reopened.hourly.is_empty());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn hourly_buckets_retain_at_most_seven_days_and_168_slots() {
        let mut history = temporary_history("hourly-prune");
        history.set_enabled(true);
        let today = "2026-12-20";
        let today_days = parse_date(today).unwrap();
        // Seed first so subsequent samples count.
        history.record_at_hour(today, 0, "A", &[connection("seed", &["X"], 0, 0)]);

        // Populate 9 full days of hourly buckets (216 buckets).
        for offset in 0..9 {
            let date = date_from_days(today_days - offset);
            for hour in 0u8..24 {
                let id = format!("c-{offset}-{hour}");
                history.record_at_hour(&date, hour, "A", &[connection(&id, &["X"], 1, 2)]);
            }
        }
        assert_eq!(history.hourly.len(), 216);

        history.prune(today);
        assert_eq!(history.hourly.len(), MAX_HOURLY_BUCKETS);
        let oldest_kept = date_from_days(today_days - (HOURLY_RETENTION_DAYS - 1));
        let pruned_day = date_from_days(today_days - HOURLY_RETENTION_DAYS);
        assert!(history.hourly.contains_key(&format_hour_key(&oldest_kept, 0)));
        assert!(history.hourly.contains_key(&format_hour_key(today, 23)));
        assert!(!history.hourly.contains_key(&format_hour_key(&pruned_day, 23)));
        // Daily retention (90d) keeps the 9-day daily buckets intact.
        assert!(history.days.contains_key(&pruned_day));

        // Clear empties hourly buckets too.
        history.clear();
        assert!(history.hourly.is_empty());
        assert!(history.hourly_for_date(today).iter().all(|slot| slot.upload == 0 && slot.download == 0));
    }

    #[test]
    fn all_billow_probe_prefix_chains_are_skipped_in_daily_and_hourly_buckets() {
        let mut history = temporary_history("probe-prefix");
        history.set_enabled(true);
        let date = "2026-12-20";
        assert!(!history.record_at_hour(date, 10, "A", &[connection("seed", &["HK", "Proxy"], 0, 0)]));
        assert!(!history.record_at_hour(
            date,
            10,
            "A",
            &[
                connection("p1", &["HK", "BILLOW-PROBE"], 100, 200),
                connection("p2", &["JP", "BILLOW-PROBE-2"], 300, 400),
                connection("p3", &["SG", "BILLOW-PROBE-3"], 500, 600),
                connection("p4", &["US", "BILLOW-PROBE-custom"], 700, 800),
            ],
        ));
        assert!(history.entries(date, date).is_empty());
        assert!(history.hourly.is_empty());
    }

    #[test]
    fn local_date_hour_helpers_return_valid_date_and_hour() {
        let (date, hour) = today_and_hour();
        assert!(parse_date(&date).is_some(), "invalid date {date}");
        assert!(hour < 24, "invalid hour {hour}");
        assert_eq!(parse_hour_key("2026-12-20 00"), Some((days_from_civil(2026, 12, 20), 0)));
        assert_eq!(parse_hour_key("2026-12-20 23"), Some((days_from_civil(2026, 12, 20), 23)));
        assert_eq!(parse_hour_key("2026-12-20 24"), None);
        assert_eq!(parse_hour_key("2026-12-20 9"), None);
        assert_eq!(parse_hour_key("not-a-date 10"), None);
    }
}
