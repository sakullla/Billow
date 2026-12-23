//! Traffic insights (R7).
//!
//! Off by default and only recorded on top of the traffic history (R43): the
//! same `/connections` sample is folded into `date × app` and
//! `date × registrable domain` buckets with upload/download and a proxy/direct
//! split. Every day keeps at most [`MAX_APPS`] apps and [`MAX_DOMAINS`] domains;
//! the rest is summed under [`OTHER`]. Days older than [`RETENTION_DAYS`] are
//! dropped. The data lives in its own `traffic-insights.json` and never travels
//! with a backup or sync.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::traffic_history::parse_date;

/// Days kept, today included.
pub const RETENTION_DAYS: i64 = 30;
/// Apps kept per day before the rest is folded into [`OTHER`].
pub const MAX_APPS: usize = 100;
/// Registrable domains kept per day before the rest is folded into [`OTHER`].
pub const MAX_DOMAINS: usize = 300;
/// Bucket for everything past the per-day Top-K; the UI translates it.
pub const OTHER: &str = "*other*";
/// Connections whose process the kernel could not name (Mihomo depends on
/// `find-process-mode`; iOS and the macOS Packet Tunnel never report one). The UI translates it.
pub const UNKNOWN_APP: &str = "*unknown*";

const VERSION: u32 = 1;

/// Bytes of one app or domain: total upload/download plus how many of those
/// bytes went through a proxy or straight out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct InsightTotals {
    pub upload: u64,
    pub download: u64,
    pub proxy: u64,
    pub direct: u64,
}

impl InsightTotals {
    pub(crate) fn add(&mut self, other: &InsightTotals) {
        self.upload = self.upload.saturating_add(other.upload);
        self.download = self.download.saturating_add(other.download);
        self.proxy = self.proxy.saturating_add(other.proxy);
        self.direct = self.direct.saturating_add(other.direct);
    }

    fn total(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
struct DayInsights {
    apps: BTreeMap<String, InsightTotals>,
    domains: BTreeMap<String, InsightTotals>,
}

#[derive(Serialize, Deserialize)]
struct InsightsFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    days: BTreeMap<String, DayInsights>,
}

/// One row of the stats view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InsightRow {
    pub name: String,
    #[serde(flatten)]
    pub totals: InsightTotals,
}

/// Apps and domains summed over a date range, largest first, plus the overall
/// proxy/direct split.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct InsightsView {
    pub apps: Vec<InsightRow>,
    pub domains: Vec<InsightRow>,
    pub proxy: u64,
    pub direct: u64,
}

pub struct TrafficInsights {
    path: PathBuf,
    enabled: bool,
    loaded: bool,
    days: BTreeMap<String, DayInsights>,
    dirty: bool,
}

impl TrafficInsights {
    pub fn new(path: PathBuf) -> Self {
        Self { path, enabled: false, loaded: false, days: BTreeMap::new(), dirty: false }
    }

    #[cfg(test)]
    pub fn open(path: PathBuf) -> Self {
        let mut insights = Self::new(path);
        insights.load_if_needed();
        insights
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Mirror the stored switch. Turning it off stops recording and keeps the
    /// data until the user clears it.
    pub fn set_enabled(&mut self, enabled: bool) {
        if self.enabled == enabled {
            return;
        }
        self.enabled = enabled;
        if enabled {
            self.load_if_needed();
        } else {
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

    pub fn load_if_needed(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        let Ok(file) = File::open(&self.path) else {
            return;
        };
        let file = match serde_json::from_reader::<_, InsightsFile>(BufReader::new(file)) {
            Ok(file) if file.version == VERSION => file,
            Err(error) if error.is_io() => return,
            _ => {
                self.preserve_damaged();
                return;
            }
        };
        for (date, mut day) in file.days {
            if parse_date(&date).is_none() {
                continue;
            }
            compact(&mut day.apps, MAX_APPS);
            compact(&mut day.domains, MAX_DOMAINS);
            self.days.insert(date, day);
        }
        self.dirty = false;
    }

    fn preserve_damaged(&self) {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_secs())
            .unwrap_or(0);
        let _ = fs::rename(&self.path, self.path.with_extension(format!("damaged-{stamp}.json")));
    }

    /// Fold one connection's new bytes into `date`. A missing process counts as
    /// [`UNKNOWN_APP`]; a missing host only skips the domain side.
    pub fn record(
        &mut self,
        date: &str,
        app: Option<&str>,
        host: Option<&str>,
        direct: bool,
        upload: u64,
        download: u64,
    ) {
        if !self.enabled || (upload == 0 && download == 0) || parse_date(date).is_none() {
            return;
        }
        self.load_if_needed();
        let bytes = upload.saturating_add(download);
        let delta = InsightTotals {
            upload,
            download,
            proxy: if direct { 0 } else { bytes },
            direct: if direct { bytes } else { 0 },
        };
        let day = self.days.entry(date.to_owned()).or_default();
        let app = app.map(str::trim).filter(|name| !name.is_empty()).unwrap_or(UNKNOWN_APP);
        add_bucket(&mut day.apps, app, &delta, MAX_APPS);
        if let Some(domain) = host.map(registrable_domain).filter(|domain| !domain.is_empty()) {
            add_bucket(&mut day.domains, &domain, &delta, MAX_DOMAINS);
        }
        self.dirty = true;
    }

    /// Delete days outside the retention window and fold each day to its Top-K.
    pub fn prune(&mut self, today: &str) {
        let Some(today_days) = parse_date(today) else {
            return;
        };
        let oldest = today_days - (RETENTION_DAYS - 1);
        let before = self.days.len();
        self.days.retain(|date, _| parse_date(date).is_some_and(|days| days >= oldest));
        if self.days.len() != before {
            self.dirty = true;
        }
        for day in self.days.values_mut() {
            self.dirty |= compact(&mut day.apps, MAX_APPS);
            self.dirty |= compact(&mut day.domains, MAX_DOMAINS);
        }
    }

    /// Drop every insight row; the traffic history itself is untouched.
    pub fn clear(&mut self) {
        self.load_if_needed();
        self.days.clear();
        self.dirty = true;
        self.save_if_dirty();
        self.release_if_idle();
    }

    /// Apps and domains inside `[from, to]`, each list capped at its Top-K.
    pub fn view(&mut self, from: &str, to: &str) -> InsightsView {
        self.load_if_needed();
        let mut view = InsightsView::default();
        let (Some(from), Some(to)) = (parse_date(from), parse_date(to)) else {
            return view;
        };
        let mut apps: BTreeMap<String, InsightTotals> = BTreeMap::new();
        let mut domains: BTreeMap<String, InsightTotals> = BTreeMap::new();
        for (date, day) in &self.days {
            if !parse_date(date).is_some_and(|days| days >= from && days <= to) {
                continue;
            }
            for (name, totals) in &day.apps {
                apps.entry(name.clone()).or_default().add(totals);
                view.proxy = view.proxy.saturating_add(totals.proxy);
                view.direct = view.direct.saturating_add(totals.direct);
            }
            for (name, totals) in &day.domains {
                domains.entry(name.clone()).or_default().add(totals);
            }
        }
        compact(&mut apps, MAX_APPS);
        compact(&mut domains, MAX_DOMAINS);
        view.apps = sorted_rows(apps);
        view.domains = sorted_rows(domains);
        view
    }

    pub fn save_if_dirty(&mut self) {
        if self.dirty && self.save().is_ok() {
            self.dirty = false;
        }
    }

    fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
        }
        #[derive(Serialize)]
        struct Output<'a> {
            version: u32,
            days: &'a BTreeMap<String, DayInsights>,
        }
        let temporary = self.path.with_extension("json.tmp");
        let mut writer = BufWriter::new(File::create(&temporary).map_err(|err| err.to_string())?);
        serde_json::to_writer(&mut writer, &Output { version: VERSION, days: &self.days })
            .map_err(|err| err.to_string())?;
        writer.flush().map_err(|err| err.to_string())?;
        drop(writer);
        fs::rename(&temporary, &self.path).map_err(|err| err.to_string())
    }

    #[cfg(test)]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

fn add_bucket(map: &mut BTreeMap<String, InsightTotals>, name: &str, delta: &InsightTotals, limit: usize) {
    match map.get_mut(name) {
        Some(totals) => totals.add(delta),
        None => {
            map.insert(name.to_owned(), *delta);
        }
    }
    // Between checkpoints a day may hold twice its Top-K; past that it is
    // folded right away so a burst of new hosts cannot grow memory freely.
    if map.len() > limit.saturating_mul(2) + 1 {
        compact(map, limit);
    }
}

/// Keep the `limit` largest entries and sum the rest into [`OTHER`]. Returns
/// whether anything was folded.
pub(crate) fn compact(map: &mut BTreeMap<String, InsightTotals>, limit: usize) -> bool {
    let named = map.len() - usize::from(map.contains_key(OTHER));
    if named <= limit {
        return false;
    }
    let mut other = map.remove(OTHER).unwrap_or_default();
    let mut entries: Vec<(String, InsightTotals)> = std::mem::take(map).into_iter().collect();
    entries.sort_by(|left, right| right.1.total().cmp(&left.1.total()).then_with(|| left.0.cmp(&right.0)));
    for (index, (name, totals)) in entries.into_iter().enumerate() {
        if index < limit {
            map.insert(name, totals);
        } else {
            other.add(&totals);
        }
    }
    map.insert(OTHER.to_owned(), other);
    true
}

pub(crate) fn sorted_rows(map: BTreeMap<String, InsightTotals>) -> Vec<InsightRow> {
    let mut rows: Vec<InsightRow> = map.into_iter().map(|(name, totals)| InsightRow { name, totals }).collect();
    rows.sort_by(|left, right| {
        // "Other" always goes last, whatever its size.
        (left.name == OTHER)
            .cmp(&(right.name == OTHER))
            .then_with(|| right.totals.total().cmp(&left.totals.total()))
            .then_with(|| left.name.cmp(&right.name))
    });
    rows
}

/// Second-level labels under which registrations happen one level deeper.
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "ac", "co", "com", "edu", "gov", "ltd", "me", "mil", "ne", "net", "nom", "or", "org", "plc", "sch",
];

/// The registrable domain of a host (`www.bbc.co.uk` → `bbc.co.uk`,
/// `api.github.com` → `github.com`). IP addresses stay as they are. A small
/// built-in heuristic instead of the full public suffix list keeps it light.
pub fn registrable_domain(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return bare.to_owned();
    }
    let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let tld = labels[labels.len() - 1];
    let second = labels[labels.len() - 2];
    let keep = if tld.len() == 2 && MULTI_LABEL_SUFFIXES.contains(&second) { 3 } else { 2 };
    labels[labels.len() - keep.min(labels.len())..].join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary(name: &str) -> TrafficInsights {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("billow-insights-{name}-{}-{nanos}", std::process::id()));
        TrafficInsights::open(dir.join("traffic-insights.json"))
    }

    #[test]
    fn registrable_domains_group_subdomains_and_keep_ips() {
        assert_eq!(registrable_domain("api.github.com"), "github.com");
        assert_eq!(registrable_domain("www.bbc.co.uk."), "bbc.co.uk");
        assert_eq!(registrable_domain("a.b.example.com.cn"), "example.com.cn");
        assert_eq!(registrable_domain("Example.COM"), "example.com");
        assert_eq!(registrable_domain("localhost"), "localhost");
        assert_eq!(registrable_domain("1.2.3.4"), "1.2.3.4");
        assert_eq!(registrable_domain("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(registrable_domain("x.y.io"), "y.io");
    }

    #[test]
    fn records_apps_and_domains_with_the_proxy_split_and_ignores_when_off() {
        let mut insights = temporary("record");
        insights.record("2026-12-10", Some("curl"), Some("api.github.com"), false, 10, 90);
        assert!(insights.view("2026-12-10", "2026-12-10").apps.is_empty(), "off records nothing");

        insights.set_enabled(true);
        insights.record("2026-12-10", Some("curl"), Some("api.github.com"), false, 10, 90);
        insights.record("2026-12-10", Some("curl"), Some("www.github.com"), true, 5, 5);
        insights.record("2026-12-10", None, None, false, 1, 1);
        insights.record("2026-12-10", Some("curl"), Some("x.com"), false, 0, 0);
        let view = insights.view("2026-12-10", "2026-12-10");
        assert_eq!(view.apps[0].name, "curl");
        assert_eq!(view.apps[0].totals, InsightTotals { upload: 15, download: 95, proxy: 100, direct: 10 });
        assert_eq!(view.apps[1].name, UNKNOWN_APP);
        assert_eq!(view.domains.len(), 1, "no host only skips the domain side");
        assert_eq!(view.domains[0].name, "github.com");
        assert_eq!((view.proxy, view.direct), (102, 10));
    }

    #[test]
    fn top_k_folds_the_rest_into_other_and_retention_drops_old_days() {
        let mut insights = temporary("topk");
        insights.set_enabled(true);
        for index in 0..(MAX_APPS * 3) {
            let bytes = index as u64 + 1;
            insights.record("2026-12-10", Some(&format!("app-{index}")), Some(&format!("h{index}.example{index}.com")), false, bytes, 0);
        }
        // Bounded even before a checkpoint compacts it.
        let raw = &insights.days["2026-12-10"];
        assert!(raw.apps.len() <= MAX_APPS * 2 + 2, "{}", raw.apps.len());
        insights.prune("2026-12-10");
        let day = &insights.days["2026-12-10"];
        assert_eq!(day.apps.len(), MAX_APPS + 1);
        assert!(day.apps.contains_key(OTHER));
        assert!(day.apps.contains_key(&format!("app-{}", MAX_APPS * 3 - 1)), "largest kept");
        assert!(!day.apps.contains_key("app-0"), "smallest folded");
        let total: u64 = day.apps.values().map(|totals| totals.upload).sum();
        let expected: u64 = (1..=(MAX_APPS * 3) as u64).sum();
        assert_eq!(total, expected, "folding never loses bytes");
        let view = insights.view("2026-12-10", "2026-12-10");
        assert_eq!(view.apps.last().unwrap().name, OTHER, "other sorts last");
        assert!(view.domains.len() <= MAX_DOMAINS + 1);

        insights.record("2026-11-01", Some("old"), None, false, 1, 1);
        insights.prune("2026-12-10");
        assert!(!insights.days.contains_key("2026-11-01"), "older than {RETENTION_DAYS} days");
        insights.record("2026-11-11", Some("edge"), None, false, 1, 1);
        insights.prune("2026-12-10");
        assert!(insights.days.contains_key("2026-11-11"), "the 30th day is kept");
    }

    #[test]
    fn data_survives_a_restart_and_clear_removes_it() {
        let mut insights = temporary("persist");
        insights.set_enabled(true);
        insights.record("2026-12-10", Some("curl"), Some("example.com"), true, 3, 4);
        insights.save_if_dirty();
        let path = insights.path().to_path_buf();

        let mut reopened = TrafficInsights::open(path.clone());
        let view = reopened.view("2026-12-01", "2026-12-31");
        assert_eq!(view.apps[0].totals.direct, 7);

        reopened.clear();
        let mut cleared = TrafficInsights::open(path.clone());
        assert!(cleared.view("2026-12-01", "2026-12-31").apps.is_empty());

        fs::write(&path, b"{broken").unwrap();
        let mut damaged = TrafficInsights::open(path.clone());
        assert!(damaged.view("2026-12-01", "2026-12-31").apps.is_empty());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
