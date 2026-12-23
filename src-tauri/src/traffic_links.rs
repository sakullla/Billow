//! App × domain × node links behind the traffic drill-down.
//!
//! Recorded from the same `/connections` deltas as the traffic insights and only
//! while both the history and the insights are on. Each local date keeps at most
//! [`MAX_ROWS`] `(app, registrable domain, node or direct)` rows. Past that the
//! smallest rows give up their domain first, then their node, then their app, so
//! a day's total never changes. Days older than [`RETENTION_DAYS`] are dropped.
//! The data lives in its own `traffic-links.json`: older versions keep reading
//! `traffic-insights.json`, and it never travels with a backup or sync.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::traffic_history::{date_from_days, parse_date};
use crate::traffic_insights::{
    compact, registrable_domain, sorted_rows, InsightRow, InsightTotals, OTHER, UNKNOWN_APP,
};

/// Days kept, today included.
pub const RETENTION_DAYS: i64 = 30;
/// Rows kept per day. Thirty full days with long names come to about 2 MB, which
/// a debug build writes in about 50 ms; both grow linearly with this limit and
/// the file is rewritten once a minute while recording.
/// `large_days_stay_bounded_and_report_their_cost` prints the current figures.
pub const MAX_ROWS: usize = 1_000;
/// Related rows returned per list before the rest is summed into [`OTHER`].
const MAX_RELATED: usize = 300;
/// Connections without a host. The UI translates it, like [`UNKNOWN_APP`].
pub const UNKNOWN: &str = UNKNOWN_APP;
/// The row name standing for direct traffic, which has no node.
pub const DIRECT: &str = "*direct*";

const VERSION: u32 = 1;

/// Upload and download bytes, stored as `[upload, download]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Bytes(u64, u64);

impl Bytes {
    fn add(&mut self, other: Bytes) {
        self.0 = self.0.saturating_add(other.0);
        self.1 = self.1.saturating_add(other.1);
    }

    fn total(self) -> u64 {
        self.0.saturating_add(self.1)
    }
}

/// Where one app's traffic to one domain left. Direct has its own field, so a
/// node can carry any name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Routes {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    nodes: BTreeMap<String, Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    direct: Option<Bytes>,
}

/// app → domain → routes.
type DayLinks = BTreeMap<String, BTreeMap<String, Routes>>;

#[derive(Deserialize)]
struct LinksFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    days: BTreeMap<String, DayLinks>,
}

#[derive(Default)]
struct Day {
    links: DayLinks,
    rows: usize,
}

/// `(app, domain, node)`; no node means direct.
type LinkKey = (String, String, Option<String>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkKind {
    App,
    Domain,
    Node,
}

/// One date of the detail trend. `recorded` is false on dates without any link
/// data, which is not the same as zero traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetailDay {
    pub date: String,
    pub upload: u64,
    pub download: u64,
    pub recorded: bool,
}

/// One app, domain or node over a date range. The list of its own kind is empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrafficDetailView {
    /// Whether links are being recorded right now.
    pub enabled: bool,
    pub kind: LinkKind,
    pub name: String,
    pub from: String,
    pub to: String,
    pub retention_days: i64,
    /// The earliest date with link data in the file, whatever the range.
    pub links_since: Option<String>,
    /// The dimensions that lost rows to [`OTHER`] at the daily limit on any date
    /// of the range. When this holds `kind`, traffic of `name` may sit in
    /// [`OTHER`], so its totals can be too low and zero does not mean no traffic.
    pub folded_kinds: Vec<LinkKind>,
    #[serde(flatten)]
    pub totals: InsightTotals,
    pub daily: Vec<DetailDay>,
    pub apps: Vec<InsightRow>,
    pub domains: Vec<InsightRow>,
    pub nodes: Vec<InsightRow>,
}

pub struct TrafficLinks {
    path: PathBuf,
    loaded: bool,
    days: BTreeMap<String, Day>,
    dirty: bool,
}

impl TrafficLinks {
    pub fn new(path: PathBuf) -> Self {
        Self { path, loaded: false, days: BTreeMap::new(), dirty: false }
    }

    pub fn load_if_needed(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        let Ok(file) = File::open(&self.path) else {
            return;
        };
        let file = match serde_json::from_reader::<_, LinksFile>(BufReader::new(file)) {
            Ok(file) if file.version == VERSION => file,
            Err(error) if error.is_io() => return,
            _ => {
                // Keep damaged or newer files before a save can overwrite them.
                self.preserve_damaged();
                return;
            }
        };
        for (date, links) in file.days {
            if parse_date(&date).is_some() {
                let rows = count_rows(&links);
                self.days.insert(date, Day { links, rows });
            }
        }
    }

    fn preserve_damaged(&self) {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_secs())
            .unwrap_or(0);
        let _ = fs::rename(&self.path, self.path.with_extension(format!("damaged-{stamp}.json")));
    }

    /// Drop the in-memory rows once they are on disk.
    pub fn release(&mut self) {
        if !self.dirty {
            self.days.clear();
            self.loaded = false;
        }
    }

    /// Fold one connection's new bytes into `date`. A missing process or host is
    /// kept as [`UNKNOWN`], so an app's domains always add up to the app.
    pub fn record(
        &mut self,
        date: &str,
        app: Option<&str>,
        host: Option<&str>,
        node: &str,
        direct: bool,
        upload: u64,
        download: u64,
    ) {
        if (upload == 0 && download == 0) || parse_date(date).is_none() {
            return;
        }
        self.load_if_needed();
        let app = app.map(str::trim).filter(|name| !name.is_empty()).unwrap_or(UNKNOWN);
        let domain = host
            .map(registrable_domain)
            .filter(|domain| !domain.is_empty())
            .unwrap_or_else(|| UNKNOWN.to_owned());
        let node = if node.is_empty() { UNKNOWN } else { node };
        if !self.days.contains_key(date) {
            self.days.insert(date.to_owned(), Day::default());
        }
        let day = self.days.get_mut(date).expect("day was just inserted");
        // Most samples hit existing rows; only new names are copied.
        if !day.links.contains_key(app) {
            day.links.insert(app.to_owned(), BTreeMap::new());
        }
        let routes = day.links.get_mut(app).expect("app was just inserted").entry(domain).or_default();
        let bytes = Bytes(upload, download);
        if direct {
            if routes.direct.is_none() {
                day.rows += 1;
            }
            routes.direct.get_or_insert_default().add(bytes);
        } else if let Some(known) = routes.nodes.get_mut(node) {
            known.add(bytes);
        } else {
            routes.nodes.insert(node.to_owned(), bytes);
            day.rows += 1;
        }
        // Like the insights, a day may hold twice its limit between checkpoints.
        if day.rows > MAX_ROWS * 2 {
            fold_day(day, MAX_ROWS);
        }
        self.dirty = true;
    }

    /// Delete days outside the retention window and fold each day to its limit.
    pub fn prune(&mut self, today: &str) {
        let Some(today_days) = parse_date(today) else {
            return;
        };
        let oldest = today_days - (RETENTION_DAYS - 1);
        let before = self.days.len();
        self.days.retain(|date, _| parse_date(date).is_some_and(|days| days >= oldest));
        self.dirty |= self.days.len() != before;
        for day in self.days.values_mut() {
            self.dirty |= fold_day(day, MAX_ROWS);
        }
    }

    pub fn clear(&mut self) {
        self.load_if_needed();
        self.days.clear();
        self.dirty = true;
        self.save_if_dirty();
    }

    /// Totals, daily trend and related rows of one item inside `[from, to]`.
    pub fn detail(&mut self, kind: LinkKind, name: &str, from: &str, to: &str) -> TrafficDetailView {
        self.load_if_needed();
        let mut view = TrafficDetailView {
            enabled: false,
            kind,
            name: name.to_owned(),
            from: from.to_owned(),
            to: to.to_owned(),
            retention_days: RETENTION_DAYS,
            links_since: self.days.keys().next().cloned(),
            folded_kinds: Vec::new(),
            totals: InsightTotals::default(),
            daily: Vec::new(),
            apps: Vec::new(),
            domains: Vec::new(),
            nodes: Vec::new(),
        };
        let (Some(from), Some(to)) = (parse_date(from), parse_date(to)) else {
            return view;
        };
        let mut apps = BTreeMap::new();
        let mut domains = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        let mut folded = [false; 3];
        for date in (from..=to).map(date_from_days) {
            let day = self.days.get(&date);
            let mut sum = Bytes::default();
            for (app, domain, node, bytes) in day.into_iter().flat_map(|day| link_rows(&day.links)) {
                let node_name = node.unwrap_or(DIRECT);
                // `fold_day` gives up a row's domain before its node or app, and no
                // host is called `*other*`. So the stored rows alone tell a folded
                // day, and an app or node that merely has that name is not one.
                if domain == OTHER {
                    folded[0] |= app == OTHER;
                    folded[1] = true;
                    folded[2] |= node == Some(OTHER);
                }
                let own = match kind {
                    LinkKind::App => app,
                    LinkKind::Domain => domain,
                    LinkKind::Node => node_name,
                };
                if own != name {
                    continue;
                }
                sum.add(bytes);
                let totals = InsightTotals {
                    upload: bytes.0,
                    download: bytes.1,
                    proxy: if node.is_some() { bytes.total() } else { 0 },
                    direct: if node.is_none() { bytes.total() } else { 0 },
                };
                view.totals.add(&totals);
                if kind != LinkKind::App {
                    add_related(&mut apps, app, &totals);
                }
                if kind != LinkKind::Domain {
                    add_related(&mut domains, domain, &totals);
                }
                if kind != LinkKind::Node {
                    add_related(&mut nodes, node_name, &totals);
                }
            }
            view.daily.push(DetailDay {
                date,
                upload: sum.0,
                download: sum.1,
                recorded: day.is_some(),
            });
        }
        view.folded_kinds = [LinkKind::App, LinkKind::Domain, LinkKind::Node]
            .into_iter()
            .zip(folded)
            .filter_map(|(kind, folded)| folded.then_some(kind))
            .collect();
        let related = |mut rows: BTreeMap<String, InsightTotals>| {
            compact(&mut rows, MAX_RELATED);
            sorted_rows(rows)
        };
        view.apps = related(apps);
        view.domains = related(domains);
        view.nodes = related(nodes);
        view
    }

    pub fn save_if_dirty(&mut self) {
        if self.dirty && self.save().is_ok() {
            self.dirty = false;
        }
    }

    fn save(&self) -> Result<(), String> {
        #[derive(Serialize)]
        struct Output<'a> {
            version: u32,
            days: BTreeMap<&'a str, &'a DayLinks>,
        }
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
        }
        let days = self.days.iter().map(|(date, day)| (date.as_str(), &day.links)).collect();
        let temporary = self.path.with_extension("json.tmp");
        let mut writer = BufWriter::new(File::create(&temporary).map_err(|err| err.to_string())?);
        serde_json::to_writer(&mut writer, &Output { version: VERSION, days })
            .map_err(|err| err.to_string())?;
        writer.flush().map_err(|err| err.to_string())?;
        drop(writer);
        fs::rename(&temporary, &self.path).map_err(|err| err.to_string())
    }
}

fn add_related(rows: &mut BTreeMap<String, InsightTotals>, name: &str, totals: &InsightTotals) {
    match rows.get_mut(name) {
        Some(row) => row.add(totals),
        None => {
            rows.insert(name.to_owned(), *totals);
        }
    }
}

fn link_rows(links: &DayLinks) -> impl Iterator<Item = (&str, &str, Option<&str>, Bytes)> {
    links.iter().flat_map(|(app, domains)| {
        domains.iter().flat_map(move |(domain, routes)| {
            routes
                .nodes
                .iter()
                .map(|(node, bytes)| (Some(node.as_str()), *bytes))
                .chain(routes.direct.map(|bytes| (None, bytes)))
                .map(move |(node, bytes)| (app.as_str(), domain.as_str(), node, bytes))
        })
    })
}

fn count_rows(links: &DayLinks) -> usize {
    links
        .values()
        .flat_map(BTreeMap::values)
        .map(|routes| routes.nodes.len() + usize::from(routes.direct.is_some()))
        .sum()
}

/// Bring a day down to `limit` rows without changing any total: fold domains
/// first, then nodes, then apps, smallest rows first. Direct stays apart from
/// the nodes throughout. Returns whether anything was folded.
fn fold_day(day: &mut Day, limit: usize) -> bool {
    if day.rows <= limit {
        return false;
    }
    let mut rows: BTreeMap<LinkKey, Bytes> = link_rows(&day.links)
        .map(|(app, domain, node, bytes)| {
            ((app.to_owned(), domain.to_owned(), node.map(str::to_owned)), bytes)
        })
        .collect();
    let stages: [fn(&LinkKey) -> LinkKey; 3] = [
        |(app, _, node)| (app.clone(), OTHER.to_owned(), node.clone()),
        |(app, domain, node)| (app.clone(), domain.clone(), node.as_ref().map(|_| OTHER.to_owned())),
        |(_, domain, node)| (OTHER.to_owned(), domain.clone(), node.clone()),
    ];
    for folded_key in stages {
        if rows.len() <= limit {
            break;
        }
        let mut smallest: Vec<(u64, LinkKey)> = rows
            .iter()
            .filter(|(key, _)| folded_key(key) != **key)
            .map(|(key, bytes)| (bytes.total(), key.clone()))
            .collect();
        smallest.sort_unstable();
        for (_, key) in smallest {
            if rows.len() <= limit {
                break;
            }
            if let Some(bytes) = rows.remove(&key) {
                rows.entry(folded_key(&key)).or_default().add(bytes);
            }
        }
    }
    day.rows = rows.len();
    day.links = DayLinks::new();
    for ((app, domain, node), bytes) in rows {
        let routes = day.links.entry(app).or_default().entry(domain).or_default();
        match node {
            Some(node) => {
                routes.nodes.insert(node, bytes);
            }
            None => routes.direct = Some(bytes),
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const TODAY: &str = "2026-12-24";

    fn links(dir: &tempfile::TempDir) -> TrafficLinks {
        TrafficLinks::new(dir.path().join("traffic-links.json"))
    }

    fn sum(rows: &[InsightRow]) -> (u64, u64) {
        rows.iter().fold((0, 0), |sum, row| (sum.0 + row.totals.upload, sum.1 + row.totals.download))
    }

    #[test]
    fn details_relate_the_three_dimensions_and_always_add_up() {
        let dir = tempfile::tempdir().unwrap();
        let mut links = links(&dir);
        links.record("2026-12-22", Some("Chrome"), Some("www.youtube.com"), "HK", false, 10, 100);
        links.record(TODAY, Some("Chrome"), Some("m.youtube.com"), "JP", false, 5, 50);
        links.record(TODAY, Some("Chrome"), None, "HK", false, 1, 2);
        links.record(TODAY, Some("Chrome"), Some("example.com"), "", true, 3, 4);
        links.record(TODAY, None, Some("youtube.com"), "HK", false, 7, 8);
        // A node may carry the same name as the direct marker's label.
        links.record(TODAY, Some("curl"), Some("a.com"), "DIRECT", false, 1, 0);

        let app = links.detail(LinkKind::App, "Chrome", "2026-12-21", TODAY);
        assert_eq!((app.totals.upload, app.totals.download), (19, 156));
        assert_eq!((app.totals.proxy, app.totals.direct), (168, 7));
        assert_eq!(sum(&app.domains), (19, 156), "unknown domains are part of the app");
        assert_eq!(sum(&app.nodes), (19, 156));
        assert!(app.apps.is_empty());
        assert_eq!(app.domains[0].name, "youtube.com");
        assert!(app.domains.iter().any(|row| row.name == UNKNOWN));
        assert!(app.nodes.iter().any(|row| row.name == DIRECT && row.totals.direct == 7));
        assert_eq!(app.links_since.as_deref(), Some("2026-12-22"));
        let days: Vec<_> = app.daily.iter().map(|day| (day.download, day.recorded)).collect();
        assert_eq!(days, [(0, false), (100, true), (0, false), (56, true)]);

        let domain = links.detail(LinkKind::Domain, "youtube.com", "2026-12-21", TODAY);
        assert_eq!((domain.totals.upload, domain.totals.download), (22, 158));
        assert_eq!(sum(&domain.apps), (22, 158));
        assert!(domain.domains.is_empty());
        let node = links.detail(LinkKind::Node, "HK", TODAY, TODAY);
        assert_eq!((node.totals.upload, node.totals.download), (8, 10));
        assert_eq!(sum(&node.domains), (8, 10));
        let direct = links.detail(LinkKind::Node, DIRECT, TODAY, TODAY);
        assert_eq!(direct.totals.direct, 7);

        let missing = links.detail(LinkKind::App, "gone", TODAY, TODAY);
        assert_eq!(missing.totals, InsightTotals::default());
        assert!(missing.daily[0].recorded);
    }

    #[test]
    fn folding_gives_up_domains_then_nodes_then_apps_and_keeps_every_total() {
        let day = || {
            let mut day = Day::default();
            for app in 0..4u64 {
                for domain in 0..5u64 {
                    for node in 0..3u64 {
                        let routes = day
                            .links
                            .entry(format!("app{app}"))
                            .or_default()
                            .entry(format!("d{domain}.com"))
                            .or_default();
                        let bytes = Bytes(app + 1, 10 * domain + node);
                        if node == 0 {
                            routes.direct = Some(bytes);
                        } else {
                            routes.nodes.insert(format!("n{node}"), bytes);
                        }
                    }
                }
            }
            day.rows = count_rows(&day.links);
            day
        };
        let by = |day: &Day, pick: fn(&(&str, &str, Option<&str>, Bytes)) -> String| {
            let mut out: BTreeMap<String, Bytes> = BTreeMap::new();
            for row in link_rows(&day.links) {
                out.entry(pick(&row)).or_default().add(row.3);
            }
            out
        };
        let app = |row: &(&str, &str, Option<&str>, Bytes)| row.0.to_owned();
        let node = |row: &(&str, &str, Option<&str>, Bytes)| row.2.unwrap_or(DIRECT).to_owned();
        let direct = |row: &(&str, &str, Option<&str>, Bytes)| row.2.is_none().to_string();
        let all = |_: &(&str, &str, Option<&str>, Bytes)| String::new();

        let original = day();
        assert_eq!(original.rows, 60);
        // Domains are enough: apps and nodes keep their exact totals.
        let mut domains = day();
        assert!(fold_day(&mut domains, 20));
        assert!(domains.rows <= 20 && domains.rows == count_rows(&domains.links));
        assert_eq!(by(&domains, app), by(&original, app));
        assert_eq!(by(&domains, node), by(&original, node));
        // Then nodes: apps and the direct split are still exact.
        let mut nodes = day();
        fold_day(&mut nodes, 9);
        assert!(nodes.rows <= 9);
        assert_eq!(by(&nodes, app), by(&original, app));
        assert_eq!(by(&nodes, direct), by(&original, direct));
        assert!(by(&nodes, node).contains_key(OTHER));
        // Apps last.
        let mut apps = day();
        fold_day(&mut apps, 3);
        assert!(apps.rows <= 3);
        assert!(by(&apps, app).contains_key(OTHER));
        assert_eq!(by(&apps, direct), by(&original, direct));
        assert_eq!(by(&apps, all), by(&original, all));
        assert!(!fold_day(&mut apps, 3));
    }

    #[test]
    fn details_tell_folded_items_from_items_without_traffic() {
        use LinkKind::{App, Domain, Node};
        const DOMAINS: &str = "2026-12-20";
        const NODES: &str = "2026-12-21";
        const APPS: &str = "2026-12-22";
        const QUIET: &str = "2026-12-23";
        let dir = tempfile::tempdir().unwrap();
        let mut first = links(&dir);
        let over = MAX_ROWS + 200;
        for date in [DOMAINS, NODES, APPS, QUIET] {
            first.record(date, Some("tiny-app"), Some("tiny.com"), "tiny-node", false, 1, 0);
        }
        for index in 0..over {
            let (app, node) = (format!("app{}", index / 40), format!("n{}", index % 40));
            first.record(DOMAINS, Some("Chrome"), Some(&format!("d{index}.com")), "HK", false, 0, 100);
            first.record(NODES, Some(&app), Some("a.com"), &node, false, 0, 100);
            first.record(APPS, Some(&format!("app{index}")), Some("a.com"), "", true, 0, 100);
        }
        // Names a user can really have are not a sign of folding.
        first.record(QUIET, Some(OTHER), Some("a.com"), OTHER, false, 1, 1);
        assert!(first.detail(Domain, "tiny.com", DOMAINS, DOMAINS).folded_kinds.is_empty());
        first.prune(TODAY);
        first.save_if_dirty();

        // The answer comes from the stored rows, so a restart does not change it.
        for links in [&mut first, &mut links(&dir)] {
            let mut read = |kind, name: &str, from: &str, to: &str| {
                let view = links.detail(kind, name, from, to);
                (view.totals.upload + view.totals.download, view.folded_kinds)
            };
            assert_eq!(read(Domain, "tiny.com", DOMAINS, DOMAINS), (0, vec![Domain]));
            assert_eq!(read(Node, "tiny-node", DOMAINS, DOMAINS), (1, vec![Domain]), "nodes stay exact");
            assert_eq!(read(Node, "tiny-node", NODES, NODES), (0, vec![Domain, Node]));
            assert_eq!(read(App, "tiny-app", NODES, NODES), (1, vec![Domain, Node]));
            assert_eq!(read(App, "tiny-app", APPS, APPS).0, 0);
            assert!(read(App, "tiny-app", APPS, APPS).1.contains(&App));
            // No folding inside the range: zero really is no traffic.
            assert_eq!(read(Domain, "gone.com", QUIET, TODAY), (0, vec![]));
            assert_eq!(read(Domain, "tiny.com", DOMAINS, TODAY), (1, vec![App, Domain, Node]));
        }
        let json = serde_json::to_value(first.detail(Node, "tiny-node", NODES, NODES)).unwrap();
        assert_eq!(json["folded_kinds"], serde_json::json!(["domain", "node"]));
    }

    #[test]
    fn old_days_expire_and_data_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = links(&dir);
        first.record("2026-11-24", Some("old"), Some("a.com"), "HK", false, 1, 1);
        first.record("2026-11-25", Some("edge"), Some("a.com"), "HK", false, 1, 1);
        first.record(TODAY, Some("new"), Some("a.com"), "", true, 2, 3);
        first.prune(TODAY);
        first.save_if_dirty();

        let mut reopened = links(&dir);
        let view = reopened.detail(LinkKind::Domain, "a.com", "2026-11-20", TODAY);
        assert_eq!(view.links_since.as_deref(), Some("2026-11-25"), "the 30th day is kept");
        assert_eq!(view.apps.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(), ["new", "edge"]);
        assert_eq!(view.totals.direct, 5);
        reopened.clear();
        assert_eq!(links(&dir).detail(LinkKind::Domain, "a.com", TODAY, TODAY).links_since, None);
    }

    #[test]
    fn missing_damaged_and_newer_files_start_empty_and_are_kept_aside() {
        for text in [None, Some("{broken"), Some(r#"{"version":9,"days":{}}"#), Some(r#"{"version":1,"days":{"2026-12-24":[1]}}"#)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("traffic-links.json");
            if let Some(text) = text {
                fs::write(&path, text).unwrap();
            }
            let mut links = links(&dir);
            assert_eq!(links.detail(LinkKind::App, "x", TODAY, TODAY).links_since, None);
            links.record(TODAY, Some("x"), None, "HK", false, 1, 1);
            links.save_if_dirty();
            assert!(path.exists());
            let kept: Vec<_> = fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.to_string_lossy().contains(".damaged-"))
                .collect();
            assert_eq!(kept.len(), usize::from(text.is_some()));
            if let Some(text) = text {
                assert_eq!(fs::read_to_string(&kept[0]).unwrap(), text);
            }
        }
    }

    #[test]
    fn large_days_stay_bounded_and_report_their_cost() {
        let dir = tempfile::tempdir().unwrap();
        let mut links = links(&dir);
        let today = parse_date(TODAY).unwrap();
        let mut expected = 0;
        let started = Instant::now();
        for offset in 0..RETENTION_DAYS {
            let date = date_from_days(today - offset);
            for index in 0..6_000u64 {
                links.record(
                    &date,
                    Some(&format!("Application Helper {}", index % 120)),
                    Some(&format!("cdn.service-provider-{}.com", index % 1_500)),
                    &format!("🇭🇰 香港 HKT 家宽 {:02} 丨 IPLC 专线", index % 17),
                    index % 5 == 0,
                    1_000_000 + index * 7,
                    50_000_000 + index * 131,
                );
                if offset == 0 {
                    expected += 51_000_000 + index * 138;
                }
            }
            assert!(links.days[&date].rows <= MAX_ROWS * 2);
        }
        let recorded = started.elapsed();
        links.prune(TODAY);
        assert!(links.days.values().all(|day| day.rows <= MAX_ROWS));
        let total: u64 = link_rows(&links.days[TODAY].links).map(|row| row.3.total()).sum();
        assert_eq!(total, expected, "folding never loses bytes");

        let started = Instant::now();
        links.save_if_dirty();
        let saved = started.elapsed();
        let size = fs::metadata(dir.path().join("traffic-links.json")).unwrap().len();
        eprintln!(
            "traffic links: {MAX_ROWS} rows x {RETENTION_DAYS} days = {size} bytes, saved in {saved:?}, recorded in {recorded:?}"
        );
        assert!(size < 4 * 1024 * 1024, "{size}");

        let app = links.detail(LinkKind::App, "Application Helper 1", "2026-11-25", TODAY);
        assert_eq!(sum(&app.domains), (app.totals.upload, app.totals.download));
        assert_eq!(sum(&app.nodes), (app.totals.upload, app.totals.download));
        let node = links.detail(LinkKind::Node, DIRECT, "2026-11-25", TODAY);
        assert!(node.domains.len() <= MAX_RELATED + 1);
        assert_eq!(sum(&node.domains), (node.totals.upload, node.totals.download));
    }

    #[test]
    fn the_window_may_call_the_detail_command() {
        assert!(include_str!("../permissions/traffic.toml").contains(r#"commands.allow = ["traffic_detail"]"#));
        assert!(include_str!("../capabilities/default.json").contains(r#""allow-traffic-detail""#));
    }
}
