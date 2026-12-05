//! Traffic history (R43).
//!
//! Off by default. While it is on, a background thread samples the controller's
//! `/connections` once a second and folds the per-connection counter deltas into
//! `date × profile × group × node` buckets in `traffic-history.json`. Names are
//! frozen when a sample lands, so renaming or deleting a profile or a node later
//! keeps the history readable under its old name. The file is a plain aggregate,
//! never part of a backup (R38), and everything older than [`RETENTION_DAYS`] is
//! dropped on load and on every write.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::diagnostics::civil_from_days;

/// Records older than this many days (including today) are removed.
pub const RETENTION_DAYS: i64 = 90;
/// Writes at most this often; a crash loses at most this many samples.
const SAMPLES_PER_WRITE: u32 = 60;

const VERSION: u32 = 1;
/// Built-in policies have no profile group or exit server of their own, so their
/// traffic is shown as one "Direct" row (R43).
const DIRECT_POLICIES: [&str; 6] = ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE"];

/// One aggregated row: how much traffic one profile sent through one group and
/// node on one local date.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TrafficEntry {
    #[serde(default)]
    pub profile: String,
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

#[derive(Serialize, Deserialize)]
struct HistoryFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    days: BTreeMap<String, Vec<TrafficEntry>>,
}

#[derive(Serialize)]
struct HistoryOutput<'a> {
    version: u32,
    #[serde(serialize_with = "serialize_days")]
    days: &'a BTreeMap<String, DayBuckets>,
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

// Index each name separately so an existing route can be updated using &str.
type DayBuckets = BTreeMap<String, BTreeMap<String, BTreeMap<String, TrafficEntry>>>;

fn day_entries(day: &DayBuckets) -> impl Iterator<Item = &TrafficEntry> {
    day.values().flat_map(|groups| groups.values()).flat_map(|nodes| nodes.values())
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

/// In-memory aggregate plus the file it is written to. Shared by the recorder
/// thread and the stats commands behind one mutex.
pub struct TrafficHistory {
    path: PathBuf,
    /// Mirrors the stored setting so a sample that races a switch-off is dropped.
    enabled: bool,
    loaded: bool,
    sample_revision: u64,
    days: BTreeMap<String, DayBuckets>,
    /// Last upload/download counter per connection id. Never persisted: a new
    /// process cannot see the counters of connections the old one sampled.
    baselines: HashMap<String, Baseline>,
    // Flipped each sample so absent connections can be removed in place.
    sample_mark: bool,
    /// Set when recording is switched on or the view is cleared. The next
    /// successful sample only adopts the open connections' counters, so bytes
    /// from before the switch (or before the clear) are never added.
    seed_next: bool,
    samples_since_write: u32,
    dirty: bool,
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
        Self {
            path,
            enabled: false,
            loaded: false,
            sample_revision: 0,
            days: BTreeMap::new(),
            baselines: HashMap::new(),
            sample_mark: false,
            seed_next: false,
            samples_since_write: 0,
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
            Ok(file) if file.version == VERSION => file,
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
                let groups = named_entry(day, &row.profile, BTreeMap::new);
                let nodes = named_entry(groups, &row.group, BTreeMap::new);
                nodes.entry(row.node.clone())
                    .and_modify(|entry| {
                        entry.upload = entry.upload.saturating_add(row.upload);
                        entry.download = entry.download.saturating_add(row.download);
                    })
                    .or_insert(row);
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
        }
        self.enabled = enabled;
        self.reset_baselines();
        self.seed_next = enabled;
        if !enabled {
            self.save_if_dirty();
            self.release_if_idle();
        }
    }

    pub fn release_if_idle(&mut self) {
        if !self.enabled && !self.dirty {
            self.days.clear();
            self.loaded = false;
        }
    }

    pub fn sample_revision(&self) -> u64 {
        self.sample_revision
    }

    /// Forget every counter so a restarted kernel's connections count from zero.
    /// A pending seed is kept: turning recording on while the kernel is already
    /// running must still adopt those connections instead of counting their
    /// pre-enable bytes.
    pub fn reset_baselines(&mut self) {
        self.baselines = HashMap::new();
        self.sample_revision = self.sample_revision.wrapping_add(1);
    }

    /// Fold one `/connections` sample into today's buckets. Returns whether any
    /// counter moved. A sample taken while recording is off changes nothing.
    pub fn record(
        &mut self,
        date: &str,
        profile: &str,
        connections: &[crate::diagnostics::ConnectionTraffic],
    ) -> bool {
        if !self.enabled || parse_date(date).is_none() {
            return false;
        }
        // The first successful sample after the switch went on only adopts the
        // open connections (a closer included), so pre-enable bytes add nothing.
        let seeding = std::mem::replace(&mut self.seed_next, false);
        let profile = profile.trim();
        self.sample_mark = !self.sample_mark;
        let mark = self.sample_mark;
        let mut changed = false;
        for connection in connections {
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
            let (upload, download) = match last {
                None => (connection.upload, connection.download),
                Some(previous) => (
                    connection.upload.saturating_sub(previous.upload),
                    connection.download.saturating_sub(previous.download),
                ),
            };
            if upload == 0 && download == 0 {
                continue;
            }
            let day = named_entry(&mut self.days, date, DayBuckets::new);
            let groups = named_entry(day, profile, BTreeMap::new);
            let nodes = named_entry(groups, group, BTreeMap::new);
            let entry = named_entry(nodes, node, || TrafficEntry {
                profile: profile.to_string(),
                group: group.to_string(),
                node: node.to_string(),
                direct,
                upload: 0,
                download: 0,
            });
            entry.upload = entry.upload.saturating_add(upload);
            entry.download = entry.download.saturating_add(download);
            changed = true;
        }
        // Closed connections keep no counter of their own; a stale id would only
        // grow the table while the app runs.
        self.baselines.retain(|_, counter| counter.mark == mark);
        if self.baselines.capacity() > self.baselines.len().saturating_mul(4).max(64) {
            self.baselines.shrink_to_fit();
        }
        self.dirty |= changed;
        self.samples_since_write += 1;
        if self.samples_since_write >= SAMPLES_PER_WRITE {
            self.housekeeping(date);
        }
        changed
    }

    /// Persist on a timer and drop expired days.
    fn housekeeping(&mut self, today: &str) {
        self.samples_since_write = 0;
        self.prune(today);
        self.save_if_dirty();
    }

    /// Delete days outside the retention window.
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
        if self.days.len() != before {
            self.dirty = true;
        }
    }

    /// Drop every record. While recording is on the next sample only refreshes
    /// the id table, so the view stays empty until new traffic arrives.
    pub fn clear(&mut self) {
        self.load_if_needed();
        self.days.clear();
        self.reset_baselines();
        self.seed_next = self.enabled;
        self.dirty = true;
        self.samples_since_write = 0;
        self.save_if_dirty();
        self.release_if_idle();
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
                    entry: entry.clone(),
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

pub fn date_from_days(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The user's local calendar date, which is what a traffic day means.
pub fn today() -> String {
    match local_date_parts() {
        Some((year, month, day)) => format!("{year:04}-{month:02}-{day:02}"),
        None => date_from_days(utc_days_now()),
    }
}

fn utc_days_now() -> i64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs() as i64)
        .unwrap_or(0);
    seconds.div_euclid(86_400)
}

#[cfg(windows)]
fn local_date_parts() -> Option<(i64, u32, u32)> {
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
    Some((value.year as i64, value.month as u32, value.day as u32))
}

#[cfg(unix)]
fn local_date_parts() -> Option<(i64, u32, u32)> {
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
    ))
}

#[cfg(not(any(windows, unix)))]
fn local_date_parts() -> Option<(i64, u32, u32)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::ConnectionTraffic;

    fn connection(id: &str, chains: &[&str], upload: u64, download: u64) -> ConnectionTraffic {
        ConnectionTraffic {
            id: id.to_string(),
            chains: chains.iter().map(|item| item.to_string()).collect(),
            upload,
            download,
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
        // A connection opened after switching on is adopted, then its growth counts.
        assert!(!history.record(
            date,
            "星河云",
            &[connection("c1", &["香港 01"], 0, 0)]
        ));
        assert!(history.record(
            date,
            "星河云",
            &[connection("c1", &["香港 01"], 900, 9_000)]
        ));
        history.reset_baselines();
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
}
