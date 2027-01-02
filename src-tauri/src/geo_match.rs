//! Read-only GEO database matchers (`GeoSite.dat`, `GeoIP.dat`, `Country.mmdb`,
//! `ASN.mmdb`) for the rule tester (`diagnostics.rs`), cached by
//! `(path, len, mtime)` so repeated rule tests avoid re-parsing from disk.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

const MAX_DAT_BYTES: u64 = 128 * 1024 * 1024;
const MMDB_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MMDB_MAX_DEPTH: usize = 64;
const MMDB_READ_PAGE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoLookup {
    Matched(bool),
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

impl FileStamp {
    fn of(path: &Path) -> io::Result<Self> {
        let meta = fs::metadata(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

#[derive(Default)]
struct GeoCache {
    geosite: Option<(FileStamp, Arc<GeoSiteDb>)>,
    geoip_dat: Option<(FileStamp, Arc<GeoIpDatDb>)>,
    country_mmdb: Option<(FileStamp, Arc<MmdbDb>)>,
    asn_mmdb: Option<(FileStamp, Arc<MmdbDb>)>,
}

fn cache() -> &'static Mutex<GeoCache> {
    static CACHE: OnceLock<Mutex<GeoCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(GeoCache::default()))
}

pub fn invalidate() {
    *cache().lock().unwrap_or_else(|p| p.into_inner()) = GeoCache::default();
}

fn find_geo_file(dir: &Path, candidates: &[&str], case_insensitive: bool) -> Option<PathBuf> {
    let entries: Vec<String> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            if !meta.is_file() || meta.len() == 0 {
                return None;
            }
            e.file_name().into_string().ok()
        })
        .collect();
    for &candidate in candidates {
        if let Some(actual) = entries.iter().find(|name| {
            name.as_str() == candidate || (case_insensitive && name.eq_ignore_ascii_case(candidate))
        }) {
            return Some(dir.join(actual));
        }
    }
    None
}

pub fn is_private_or_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // Carrier-grade NAT 100.64.0.0/10
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
        }
    }
}

/// Evaluates `GEOSITE,<selector>` against `GeoSite.dat` in `dir`.
pub fn match_geosite(dir: Option<&Path>, host: &str, selector: &str) -> GeoLookup {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return GeoLookup::Matched(false);
    }
    let Some(dir) = dir else {
        return GeoLookup::Unavailable("未找到 GEO 数据库目录，无法判定 GEOSITE 规则".to_string());
    };
    let Some(path) = find_geo_file(dir, &["GeoSite.dat", "geosite.dat"], true) else {
        return GeoLookup::Unavailable(format!(
            "本地缺少 GeoSite.dat，无法判定 GEOSITE,{selector}"
        ));
    };
    let db = match load_geosite_cached(&path) {
        Ok(db) => db,
        Err(reason) => {
            return GeoLookup::Unavailable(format!("GeoSite.dat 读取失败：{reason}"));
        }
    };
    db.match_selector(&host, selector)
}

/// Evaluates `GEOIP,<country>` against `Country.mmdb` / `GeoIP.dat` in `dir`.
pub fn match_geoip(dir: Option<&Path>, ip: IpAddr, country: &str, prefer_dat: bool) -> GeoLookup {
    let raw = country.trim();
    let (negate, code) = match raw.strip_prefix('!') {
        Some(rest) => (true, rest.trim().to_ascii_lowercase()),
        None => (false, raw.to_ascii_lowercase()),
    };
    if code.is_empty() {
        return GeoLookup::Unavailable("GEOIP 国家代码为空".to_string());
    }
    if matches!(code.as_str(), "lan" | "private") {
        let hit = is_private_or_lan(ip);
        return GeoLookup::Matched(hit != negate);
    }
    let Some(dir) = dir else {
        return GeoLookup::Unavailable("未找到 GEO 数据库目录，无法判定 GEOIP 规则".to_string());
    };

    let try_dat = || -> Option<GeoLookup> {
        let path = find_geo_file(dir, &["GeoIP.dat", "geoip.dat"], true)?;
        Some(match load_geoip_dat_cached(&path) {
            Ok(db) => match db.entries.get(&code) {
                Some(ranges) => GeoLookup::Matched(ranges.contains(ip) != negate),
                None => GeoLookup::Unavailable(format!(
                    "GeoIP.dat 中未包含国家代码 {raw}"
                )),
            },
            Err(reason) => GeoLookup::Unavailable(format!("GeoIP.dat 读取失败：{reason}")),
        })
    };

    let try_mmdb = || -> Option<GeoLookup> {
        let path = find_geo_file(
            dir,
            &["Country.mmdb", "country.mmdb", "geoip.db", "geoip.metadb"],
            true,
        )?;
        Some(match load_country_mmdb_cached(&path) {
            Ok(db) => {
                if !db.supports_country() {
                    return Some(GeoLookup::Unavailable(format!(
                        "Country.mmdb 类型不支持（{}）",
                        db.database_type
                    )));
                }
                let hit = db.country_codes(ip).iter().any(|c| c == &code);
                GeoLookup::Matched(hit != negate)
            }
            Err(reason) => GeoLookup::Unavailable(format!("Country.mmdb 读取失败：{reason}")),
        })
    };

    if prefer_dat {
        if let Some(res) = try_dat() {
            return res;
        }
        if let Some(res) = try_mmdb() {
            return res;
        }
    } else {
        if let Some(res) = try_mmdb() {
            return res;
        }
        if let Some(res) = try_dat() {
            return res;
        }
    }

    GeoLookup::Unavailable(format!(
        "本地缺少 Country.mmdb / GeoIP.dat，无法判定 GEOIP,{raw}"
    ))
}

/// Evaluates `IP-ASN,<asn>` against `ASN.mmdb` / `GeoLite2-ASN.mmdb` in `dir`.
pub fn match_ip_asn(dir: Option<&Path>, ip: IpAddr, target_asn: &str) -> GeoLookup {
    let want = target_asn
        .trim()
        .trim_start_matches(['A', 'a'])
        .trim_start_matches(['S', 's'])
        .trim();
    if want.is_empty() || !want.chars().all(|c| c.is_ascii_digit()) {
        return GeoLookup::Unavailable(format!("IP-ASN 目标无效：{target_asn}"));
    }
    let Some(dir) = dir else {
        return GeoLookup::Unavailable("未找到 GEO 数据库目录，无法判定 IP-ASN 规则".to_string());
    };
    let Some(path) = find_geo_file(dir, &["ASN.mmdb", "asn.mmdb", "GeoLite2-ASN.mmdb"], true) else {
        return GeoLookup::Unavailable(format!(
            "本地缺少 ASN.mmdb，无法判定 IP-ASN,{target_asn}"
        ));
    };
    let db = match load_asn_mmdb_cached(&path) {
        Ok(db) => db,
        Err(reason) => {
            return GeoLookup::Unavailable(format!("ASN.mmdb 读取失败：{reason}"));
        }
    };
    if !db.supports_asn() {
        return GeoLookup::Unavailable(format!(
            "ASN.mmdb 类型不支持（{}）",
            db.database_type
        ));
    }
    let (asn, _) = db.asn(ip);
    GeoLookup::Matched(!asn.is_empty() && asn == want)
}

fn load_geosite_cached(path: &Path) -> Result<Arc<GeoSiteDb>, String> {
    let stamp = FileStamp::of(path).map_err(|e| e.to_string())?;
    {
        let guard = cache().lock().unwrap_or_else(|p| p.into_inner());
        if let Some((cached_stamp, db)) = &guard.geosite {
            if cached_stamp == &stamp {
                return Ok(Arc::clone(db));
            }
        }
    }
    let db = Arc::new(GeoSiteDb::open(path)?);
    let mut guard = cache().lock().unwrap_or_else(|p| p.into_inner());
    guard.geosite = Some((stamp, Arc::clone(&db)));
    Ok(db)
}

fn load_geoip_dat_cached(path: &Path) -> Result<Arc<GeoIpDatDb>, String> {
    let stamp = FileStamp::of(path).map_err(|e| e.to_string())?;
    {
        let guard = cache().lock().unwrap_or_else(|p| p.into_inner());
        if let Some((cached_stamp, db)) = &guard.geoip_dat {
            if cached_stamp == &stamp {
                return Ok(Arc::clone(db));
            }
        }
    }
    let db = Arc::new(GeoIpDatDb::open(path)?);
    let mut guard = cache().lock().unwrap_or_else(|p| p.into_inner());
    guard.geoip_dat = Some((stamp, Arc::clone(&db)));
    Ok(db)
}

fn load_country_mmdb_cached(path: &Path) -> Result<Arc<MmdbDb>, String> {
    let stamp = FileStamp::of(path).map_err(|e| e.to_string())?;
    {
        let guard = cache().lock().unwrap_or_else(|p| p.into_inner());
        if let Some((cached_stamp, db)) = &guard.country_mmdb {
            if cached_stamp == &stamp {
                return Ok(Arc::clone(db));
            }
        }
    }
    let db = Arc::new(MmdbDb::open(path)?);
    let mut guard = cache().lock().unwrap_or_else(|p| p.into_inner());
    guard.country_mmdb = Some((stamp, Arc::clone(&db)));
    Ok(db)
}

fn load_asn_mmdb_cached(path: &Path) -> Result<Arc<MmdbDb>, String> {
    let stamp = FileStamp::of(path).map_err(|e| e.to_string())?;
    {
        let guard = cache().lock().unwrap_or_else(|p| p.into_inner());
        if let Some((cached_stamp, db)) = &guard.asn_mmdb {
            if cached_stamp == &stamp {
                return Ok(Arc::clone(db));
            }
        }
    }
    let db = Arc::new(MmdbDb::open(path)?);
    let mut guard = cache().lock().unwrap_or_else(|p| p.into_inner());
    guard.asn_mmdb = Some((stamp, Arc::clone(&db)));
    Ok(db)
}

// ---------------------------------------------------------------------------
// GeoSite.dat (protobuf)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum SitePattern {
    Substring(String),
    Regex(regex::Regex),
    SuffixAndExact(String),
    Exact(String),
}

impl SitePattern {
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Substring(s) => host.contains(s.as_str()),
            Self::Regex(re) => re.is_match(host),
            Self::SuffixAndExact(s) => {
                host == s.as_str()
                    || (host.len() > s.len()
                        && host.ends_with(s.as_str())
                        && host.as_bytes()[host.len() - s.len() - 1] == b'.')
            }
            Self::Exact(s) => host == s.as_str(),
        }
    }
}

#[derive(Debug, Default)]
struct GeoSiteEntry {
    names: String,
    exact: Vec<Range<usize>>,
    suffix: Vec<Range<usize>>,
    patterns: Vec<(SitePattern, Vec<String>)>,
}

impl GeoSiteEntry {
    fn push_literal(&mut self, name: &str, suffix: bool) {
        let start = self.names.len();
        self.names.push_str(name);
        self.names[start..].make_ascii_lowercase();
        let index = if suffix { &mut self.suffix } else { &mut self.exact };
        index.push(start..self.names.len());
    }

    fn sort_literals(&mut self) {
        let names = &self.names;
        for index in [&mut self.exact, &mut self.suffix] {
            index.sort_unstable_by_key(|span| &names[span.clone()]);
        }
    }

    fn matches_literals(&self, host: &str) -> bool {
        let contains = |index: &[Range<usize>], name: &str| {
            index
                .binary_search_by(|span| self.names[span.clone()].cmp(name))
                .is_ok()
        };
        contains(&self.exact, host)
            || (!self.suffix.is_empty()
                && std::iter::once(host)
                    .chain(host.match_indices('.').map(|(dot, _)| &host[dot + 1..]))
                    .any(|suffix| contains(&self.suffix, suffix)))
    }

    fn matches_with_attrs(&self, host: &str, required: &[&str], forbidden: &[&str]) -> bool {
        if required.is_empty() && self.matches_literals(host) {
            return true;
        }
        self.patterns.iter().any(|(pattern, attrs)| {
            let ok_req = required
                .iter()
                .all(|wanted| attrs.iter().any(|a| a.eq_ignore_ascii_case(wanted)));
            let ok_forb = forbidden
                .iter()
                .all(|bad| !attrs.iter().any(|a| a.eq_ignore_ascii_case(bad)));
            ok_req && ok_forb && pattern.matches(host)
        })
    }
}

#[derive(Debug, Default)]
struct GeoSiteDb {
    entries: BTreeMap<String, GeoSiteEntry>,
}

impl GeoSiteDb {
    fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| e.to_string())?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        if len == 0 || len > MAX_DAT_BYTES {
            return Err("文件为空或超过大小限制".to_string());
        }
        Self::parse_reader(BufReader::new(file), len)
    }

    fn parse_reader(input: impl Read, len: u64) -> Result<Self, String> {
        let mut entries: BTreeMap<String, GeoSiteEntry> = BTreeMap::new();
        let mut found = 0usize;
        visit_dat_records(input, len, "GeoSite.dat", |site| {
            let mut code = String::new();
            ProtoReader::new(site).visit_fields(|field, wire, value| {
                if (field, wire) == (1, 2) {
                    code = String::from_utf8_lossy(value).to_ascii_lowercase();
                }
                Ok(())
            })?;
            if code.is_empty() {
                return Ok(());
            }
            found += 1;
            let entry = entries.entry(code).or_default();
            ProtoReader::new(site).visit_fields(|field, wire, domain| {
                if (field, wire) != (2, 2) {
                    return Ok(());
                }
                let mut kind = 0u64;
                let mut text = String::new();
                let mut attrs = Vec::new();
                ProtoReader::new(domain).visit_fields(|field, wire, value| {
                    match (field, wire) {
                        (1, 0) => kind = read_varint(value).unwrap_or(0),
                        (2, 2) => text = String::from_utf8_lossy(value).into_owned(),
                        (3, 2) => {
                            let mut key = String::new();
                            ProtoReader::new(value).visit_fields(|f, w, v| {
                                if f == 1 && w == 2 {
                                    key = String::from_utf8_lossy(v).into_owned();
                                }
                                Ok(())
                            })?;
                            if !key.is_empty() {
                                attrs.push(key);
                            }
                        }
                        _ => {}
                    }
                    Ok(())
                })?;
                if text.is_empty() {
                    return Ok(());
                }
                if attrs.is_empty() && matches!(kind, 2 | 3) {
                    entry.push_literal(&text, kind == 2);
                    return Ok(());
                }
                let pattern = match kind {
                    0 => SitePattern::Substring(text),
                    1 => match regex::Regex::new(&text) {
                        Ok(re) => SitePattern::Regex(re),
                        Err(_) => return Ok(()),
                    },
                    2 => SitePattern::SuffixAndExact(text.to_ascii_lowercase()),
                    3 => SitePattern::Exact(text.to_ascii_lowercase()),
                    _ => return Ok(()),
                };
                entry.patterns.push((pattern, attrs));
                Ok(())
            })?;
            Ok(())
        })?;
        if found == 0 {
            return Err("GeoSite.dat 中没有任何列表".to_string());
        }
        for entry in entries.values_mut() {
            entry.sort_literals();
        }
        Ok(Self { entries })
    }

    fn match_selector(&self, host: &str, selector: &str) -> GeoLookup {
        let mut text = selector.trim();
        let negate = text.starts_with('!');
        if negate {
            text = &text[1..];
        }
        let (list_part, attrs_part) = match text.split_once('@') {
            Some((l, a)) => (l, Some(a)),
            None => (text, None),
        };
        let list_name = list_part.trim().to_ascii_lowercase();
        let Some(entry) = self.entries.get(&list_name) else {
            return GeoLookup::Unavailable(format!(
                "GeoSite.dat 中未找到列表 {selector}"
            ));
        };
        let mut required = Vec::new();
        let mut forbidden = Vec::new();
        if let Some(raw_attrs) = attrs_part {
            for token in raw_attrs.split([',', '@']).map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(neg_attr) = token.strip_prefix('!') {
                    if !neg_attr.is_empty() {
                        forbidden.push(neg_attr);
                    }
                } else {
                    required.push(token);
                }
            }
        }
        let hit = entry.matches_with_attrs(host, &required, &forbidden);
        GeoLookup::Matched(hit != negate)
    }
}

// ---------------------------------------------------------------------------
// GeoIP.dat (protobuf)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct GeoIpRanges {
    ipv4: Vec<(u32, u32)>,
    ipv6: Vec<(u128, u128)>,
}

impl GeoIpRanges {
    fn insert(&mut self, ip: IpAddr, prefix: u8) {
        match ip {
            IpAddr::V4(v4) if prefix <= 32 => {
                let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
                let start = u32::from(v4) & mask;
                let end = start | !mask;
                self.ipv4.push((start, end));
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let mask = if prefix == 0 { 0u128 } else { !0u128 << (128 - prefix) };
                let start = u128::from(v6) & mask;
                let end = start | !mask;
                self.ipv6.push((start, end));
            }
            _ => {}
        }
    }

    fn compact(&mut self) {
        compact_ranges(&mut self.ipv4, |end| end.saturating_add(1));
        compact_ranges(&mut self.ipv6, |end| end.saturating_add(1));
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => contains_range(&self.ipv4, u32::from(v4)),
            IpAddr::V6(v6) => contains_range(&self.ipv6, u128::from(v6)),
        }
    }
}

fn compact_ranges<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, next: impl Fn(T) -> T) {
    ranges.sort_unstable();
    let mut written = 0;
    for read in 0..ranges.len() {
        let (start, end) = ranges[read];
        if written != 0 && start <= next(ranges[written - 1].1) {
            let prev = &mut ranges[written - 1].1;
            *prev = (*prev).max(end);
        } else {
            ranges[written] = (start, end);
            written += 1;
        }
    }
    ranges.truncate(written);
}

fn contains_range<T: Copy + Ord>(ranges: &[(T, T)], address: T) -> bool {
    let next = ranges.partition_point(|(start, _)| *start <= address);
    next != 0 && address <= ranges[next - 1].1
}

#[derive(Debug, Default)]
struct GeoIpDatDb {
    entries: BTreeMap<String, GeoIpRanges>,
}

impl GeoIpDatDb {
    fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| e.to_string())?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        if len == 0 || len > MAX_DAT_BYTES {
            return Err("文件为空或超过大小限制".to_string());
        }
        Self::parse_reader(BufReader::new(file), len)
    }

    fn parse_reader(input: impl Read, len: u64) -> Result<Self, String> {
        let mut entries: BTreeMap<String, GeoIpRanges> = BTreeMap::new();
        let mut found = 0usize;
        visit_dat_records(input, len, "GeoIP.dat", |record| {
            let mut code = String::new();
            ProtoReader::new(record).visit_fields(|field, wire, value| {
                if (field, wire) == (1, 2) {
                    code = String::from_utf8_lossy(value).to_ascii_lowercase();
                }
                Ok(())
            })?;
            if code.is_empty() {
                return Ok(());
            }
            found += 1;
            let ranges = entries.entry(code).or_default();
            ProtoReader::new(record).visit_fields(|field, wire, cidr| {
                if (field, wire) != (2, 2) {
                    return Ok(());
                }
                let mut ip_bytes: &[u8] = &[];
                let mut prefix = 0u64;
                ProtoReader::new(cidr).visit_fields(|f, w, v| {
                    match (f, w) {
                        (1, 2) => ip_bytes = v,
                        (2, 0) => prefix = read_varint(v).unwrap_or(0),
                        _ => {}
                    }
                    Ok(())
                })?;
                let ip = match ip_bytes.len() {
                    4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(ip_bytes).unwrap())),
                    16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(ip_bytes).unwrap())),
                    _ => return Ok(()),
                };
                if let Ok(p) = u8::try_from(prefix) {
                    ranges.insert(ip, p);
                }
                Ok(())
            })?;
            Ok(())
        })?;
        if found == 0 {
            return Err("GeoIP.dat 中没有任何国家记录".to_string());
        }
        for ranges in entries.values_mut() {
            ranges.compact();
        }
        Ok(Self { entries })
    }
}

// ---------------------------------------------------------------------------
// Minimal Protobuf reader for GeoSite.dat / GeoIP.dat
// ---------------------------------------------------------------------------

fn visit_dat_records(
    input: impl Read,
    len: u64,
    name: &str,
    mut visit: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let mut input = input.take(len);
    let mut record = Vec::new();
    while input.limit() != 0 {
        let key = read_stream_varint(&mut input).map_err(|e| format!("{name}: {e}"))?;
        let wire = key & 7;
        let size = match wire {
            0 => {
                read_stream_varint(&mut input).map_err(|e| format!("{name}: {e}"))?;
                continue;
            }
            1 => 8,
            2 => read_stream_varint(&mut input).map_err(|e| format!("{name}: {e}"))?,
            5 => 4,
            _ => return Err(format!("{name} 包含不支持的 protobuf wire 类型 {wire}")),
        };
        if size > input.limit() {
            return Err(format!("{name} 数据截断"));
        }
        if key == 10 {
            let size = usize::try_from(size).map_err(|_| format!("{name} 记录过大"))?;
            if record.len() < size {
                record.resize(size, 0);
            }
            input
                .read_exact(&mut record[..size])
                .map_err(|e| format!("{name}: {e}"))?;
            visit(&record[..size])?;
        } else {
            let skipped = io::copy(&mut input.by_ref().take(size), &mut io::sink())
                .map_err(|e| format!("{name}: {e}"))?;
            if skipped != size {
                return Err(format!("{name} 数据截断"));
            }
        }
    }
    Ok(())
}

fn read_stream_varint(input: &mut impl Read) -> io::Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let mut byte = [0u8];
        input.read_exact(&mut byte)?;
        let b = byte[0];
        value |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "varint too long"))
}

struct ProtoReader<'a> {
    data: &'a [u8],
}

impl<'a> ProtoReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn visit_fields<F>(self, mut visit: F) -> Result<(), String>
    where
        F: FnMut(u64, u8, &'a [u8]) -> Result<(), String>,
    {
        let mut at = 0usize;
        while at < self.data.len() {
            let (key, used) = read_varint_at(self.data, at)?;
            at += used;
            let field = key >> 3;
            let wire = (key & 7) as u8;
            let end = match wire {
                0 => {
                    let (_, used) = read_varint_at(self.data, at)?;
                    at + used
                }
                1 => at + 8,
                2 => {
                    let (len, used) = read_varint_at(self.data, at)?;
                    at += used;
                    usize::try_from(len)
                        .ok()
                        .and_then(|l| at.checked_add(l))
                        .ok_or_else(|| "truncated protobuf field".to_string())?
                }
                5 => at + 4,
                other => return Err(format!("unsupported wire type {other}")),
            };
            let value = self
                .data
                .get(at..end)
                .ok_or_else(|| "truncated protobuf field".to_string())?;
            visit(field, wire, value)?;
            at = end;
        }
        Ok(())
    }
}

fn read_varint(bytes: &[u8]) -> Result<u64, String> {
    read_varint_at(bytes, 0).map(|(v, _)| v)
}

fn read_varint_at(bytes: &[u8], at: usize) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (idx, &b) in bytes[at..].iter().enumerate() {
        if idx >= 10 {
            return Err("varint too long".to_string());
        }
        value |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok((value, idx + 1));
        }
        shift += 7;
    }
    Err("truncated varint".to_string())
}

// ---------------------------------------------------------------------------
// MaxMind DB v2 reader (paged file I/O for low memory footprint)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum MmdbValue {
    String(String),
    Bytes(Vec<u8>),
    UInt(u64),
    Int(i64),
    Double(f64),
    Bool(bool),
    Map(BTreeMap<String, MmdbValue>),
    Array(Vec<MmdbValue>),
}

impl MmdbValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::UInt(v) => Some(*v),
            Self::Int(v) => u64::try_from(*v).ok(),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&MmdbValue> {
        match self {
            Self::Map(map) => map.get(key),
            _ => None,
        }
    }
}

#[derive(Debug)]
enum MmdbStorage {
    Memory(Vec<u8>),
    File { file: File, len: usize },
}

impl MmdbStorage {
    fn len(&self) -> usize {
        match self {
            Self::Memory(b) => b.len(),
            Self::File { len, .. } => *len,
        }
    }
}

struct MmdbReader<'a> {
    storage: &'a MmdbStorage,
    page: [u8; MMDB_READ_PAGE],
    page_start: usize,
    page_end: usize,
    large_value: Vec<u8>,
}

impl<'a> MmdbReader<'a> {
    fn new(storage: &'a MmdbStorage) -> Self {
        Self {
            storage,
            page: [0; MMDB_READ_PAGE],
            page_start: 0,
            page_end: 0,
            large_value: Vec::new(),
        }
    }

    fn read(&mut self, at: usize, size: usize) -> Result<&[u8], String> {
        let file_len = self.storage.len();
        let end = at
            .checked_add(size)
            .filter(|&end| end <= file_len)
            .ok_or_else(|| format!("MMDB 数据截断（offset {at} / len {file_len}）"))?;
        let file = match self.storage {
            MmdbStorage::Memory(bytes) => return Ok(&bytes[at..end]),
            MmdbStorage::File { file, .. } => file,
        };
        if size == 0 {
            return Ok(&[]);
        }
        if size > MMDB_READ_PAGE {
            self.large_value.resize(size, 0);
            read_file_at(file, &mut self.large_value, at as u64).map_err(|e| e.to_string())?;
            return Ok(&self.large_value);
        }
        if at < self.page_start || end > self.page_end {
            let aligned = at - at % MMDB_READ_PAGE;
            let start = aligned.max(end.saturating_sub(MMDB_READ_PAGE));
            let len = (file_len - start).min(MMDB_READ_PAGE);
            read_file_at(file, &mut self.page[..len], start as u64).map_err(|e| e.to_string())?;
            self.page_start = start;
            self.page_end = start + len;
        }
        Ok(&self.page[at - self.page_start..end - self.page_start])
    }

    fn metadata_marker(&mut self) -> Result<usize, String> {
        let mut end = self.storage.len();
        while end >= MMDB_MARKER.len() {
            let start = end.saturating_sub(MMDB_READ_PAGE);
            if let Some(offset) = self
                .read(start, end - start)?
                .windows(MMDB_MARKER.len())
                .rposition(|bytes| bytes == MMDB_MARKER)
            {
                return Ok(start + offset);
            }
            if start == 0 {
                break;
            }
            end = start + MMDB_MARKER.len() - 1;
        }
        Err("缺少 MaxMind DB 元数据标记".to_string())
    }
}

#[cfg(unix)]
fn read_file_at(file: &File, out: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(out, offset)
}

#[cfg(windows)]
fn read_file_at(file: &File, mut out: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !out.is_empty() {
        match file.seek_read(out, offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => {
                out = &mut out[read..];
                offset += read as u64;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[derive(Debug)]
struct MmdbDb {
    storage: MmdbStorage,
    database_type: String,
    ip_version: u8,
    node_count: u64,
    record_size: u8,
    tree_size: usize,
    data_start: usize,
    ipv4_start: u64,
}

impl MmdbDb {
    fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| e.to_string())?;
        let len = usize::try_from(file.metadata().map_err(|e| e.to_string())?.len())
            .map_err(|_| "MMDB 文件过大".to_string())?;
        Self::from_storage(MmdbStorage::File { file, len })
    }

    fn from_storage(storage: MmdbStorage) -> Result<Self, String> {
        let mut reader = MmdbReader::new(&storage);
        let marker = reader.metadata_marker()?;
        let at = marker + MMDB_MARKER.len();
        let (metadata, end) = decode_value(&mut reader, at, 0, 0)?;
        if end != storage.len() {
            return Err("MMDB 元数据后存在多余字节".to_string());
        }
        let node_count = metadata
            .get("node_count")
            .and_then(MmdbValue::as_u64)
            .filter(|&n| n > 0)
            .ok_or_else(|| "MMDB 缺少有效 node_count".to_string())?;
        let record_size = match metadata.get("record_size").and_then(MmdbValue::as_u64) {
            Some(r @ (16 | 24 | 28 | 32)) => r as u8,
            _ => return Err("MMDB record_size 不支持".to_string()),
        };
        let ip_version = match metadata
            .get("ip_version")
            .and_then(MmdbValue::as_u64)
            .unwrap_or(4)
        {
            4 => 4u8,
            6 => 6u8,
            _ => return Err("MMDB ip_version 不支持".to_string()),
        };
        let database_type = metadata
            .get("database_type")
            .and_then(MmdbValue::as_str)
            .unwrap_or("")
            .to_string();
        let tree_size = node_count
            .checked_mul(u64::from(record_size) / 4)
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(|| "MMDB 索引树溢出".to_string())?;
        let data_start = tree_size
            .checked_add(16)
            .filter(|&start| start <= storage.len())
            .ok_or_else(|| "MMDB 索引树超出文件大小".to_string())?;
        if marker < data_start {
            return Err("MMDB 元数据位置无效".to_string());
        }
        let mut db = Self {
            storage,
            database_type,
            ip_version,
            node_count,
            record_size,
            tree_size,
            data_start,
            ipv4_start: 0,
        };
        db.ipv4_start = db.find_ipv4_start()?;
        Ok(db)
    }

    fn supports_country(&self) -> bool {
        matches!(
            self.database_type.as_str(),
            "" | "Meta-geoip0"
                | "sing-geoip"
                | "GeoLite2-Country"
                | "GeoIP2-Country"
                | "DBIP-Country"
                | "DBIP-Country-Lite"
        )
    }

    fn supports_asn(&self) -> bool {
        matches!(
            self.database_type.as_str(),
            "" | "GeoLite2-ASN"
                | "DBIP-ASN-Lite (compat=GeoLite2-ASN)"
                | "ipinfo generic_asn_free.mmdb"
        )
    }

    fn find_ipv4_start(&self) -> Result<u64, String> {
        if self.ip_version != 6 {
            return Ok(0);
        }
        let mut reader = MmdbReader::new(&self.storage);
        let mut node = 0u64;
        for _ in 0..96 {
            let record = self.read_record(&mut reader, node, false)?;
            if record >= self.node_count {
                return Ok(record);
            }
            node = record;
        }
        Ok(node)
    }

    fn read_record(&self, reader: &mut MmdbReader<'_>, node: u64, right: bool) -> Result<u64, String> {
        if node >= self.node_count {
            return Err("MMDB 节点越界".to_string());
        }
        let record_bytes = usize::from(self.record_size) / 4;
        let base = usize::try_from(node)
            .ok()
            .and_then(|n| n.checked_mul(record_bytes))
            .ok_or_else(|| "MMDB 节点偏移溢出".to_string())?;
        let half = record_bytes / 2;
        let all = reader.read(base, record_bytes)?;
        let bytes = if right { &all[half..half * 2] } else { &all[..half] };
        let value = match self.record_size {
            16 => u64::from(u16::from_be_bytes([bytes[0], bytes[1]])),
            24 => (u64::from(bytes[0]) << 16) | (u64::from(bytes[1]) << 8) | u64::from(bytes[2]),
            28 => {
                if right {
                    (u64::from(all[3] & 0x0f) << 24)
                        | (u64::from(all[4]) << 16)
                        | (u64::from(all[5]) << 8)
                        | u64::from(all[6])
                } else {
                    (u64::from(all[3] & 0xf0) << 20)
                        | (u64::from(all[0]) << 16)
                        | (u64::from(all[1]) << 8)
                        | u64::from(all[2])
                }
            }
            32 => u64::from(u32::from_be_bytes(bytes.try_into().unwrap())),
            _ => return Err("MMDB record_size 不支持".to_string()),
        };
        Ok(value)
    }

    fn decode_record_data(
        &self,
        reader: &mut MmdbReader<'_>,
        record: u64,
    ) -> Result<MmdbValue, String> {
        let offset = record
            .checked_sub(self.node_count)
            .and_then(|d| usize::try_from(d).ok())
            .and_then(|d| d.checked_add(self.tree_size))
            .ok_or_else(|| "MMDB 数据指针无效".to_string())?;
        if offset >= self.storage.len() {
            return Err("MMDB 数据指针越界".to_string());
        }
        let (value, _) = decode_value(reader, offset, self.data_start, 0)?;
        Ok(value)
    }

    fn lookup(&self, ip: IpAddr) -> Result<Option<MmdbValue>, String> {
        let mut reader = MmdbReader::new(&self.storage);
        let (total, mut node, raw): (u32, u64, u128) = match (self.ip_version, ip) {
            (4, IpAddr::V4(v4)) => (32, 0, u32::from(v4) as u128),
            (4, IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => (32, 0, u32::from(v4) as u128),
                None => return Ok(None),
            },
            (6, IpAddr::V4(v4)) => (32, self.ipv4_start, u32::from(v4) as u128),
            (6, IpAddr::V6(v6)) => (128, 0, u128::from(v6)),
            _ => return Err("MMDB ip_version 不支持".to_string()),
        };

        if node == self.node_count {
            return Ok(None);
        }
        if node > self.node_count {
            return self.decode_record_data(&mut reader, node).map(Some);
        }

        for bit in (0..total).rev() {
            let record = self.read_record(&mut reader, node, (raw >> bit) & 1 == 1)?;
            if record == self.node_count {
                return Ok(None);
            }
            if record > self.node_count {
                return self.decode_record_data(&mut reader, record).map(Some);
            }
            node = record;
        }
        Ok(None)
    }

    fn country_codes(&self, ip: IpAddr) -> Vec<String> {
        let Ok(Some(value)) = self.lookup(ip) else {
            return Vec::new();
        };
        match self.database_type.as_str() {
            "Meta-geoip0" => match value {
                MmdbValue::String(s) => vec![s.to_ascii_lowercase()],
                MmdbValue::Array(items) => items
                    .iter()
                    .filter_map(MmdbValue::as_str)
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                _ => Vec::new(),
            },
            "sing-geoip" => value
                .as_str()
                .map(|s| vec![s.to_ascii_lowercase()])
                .unwrap_or_default(),
            _ => value
                .get("country")
                .and_then(|c| c.get("iso_code"))
                .and_then(MmdbValue::as_str)
                .map(|s| vec![s.to_ascii_lowercase()])
                .unwrap_or_default(),
        }
    }

    fn asn(&self, ip: IpAddr) -> (String, String) {
        let Ok(Some(value)) = self.lookup(ip) else {
            return (String::new(), String::new());
        };
        match self.database_type.as_str() {
            "" | "GeoLite2-ASN" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" => (
                value
                    .get("autonomous_system_number")
                    .and_then(MmdbValue::as_u64)
                    .map(|n| n.to_string())
                    .unwrap_or_default(),
                value
                    .get("autonomous_system_organization")
                    .and_then(MmdbValue::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
            "ipinfo generic_asn_free.mmdb" => (
                value
                    .get("asn")
                    .and_then(MmdbValue::as_str)
                    .unwrap_or("")
                    .trim_start_matches("AS")
                    .to_string(),
                value
                    .get("name")
                    .and_then(MmdbValue::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
            _ => (String::new(), String::new()),
        }
    }
}

fn decode_value(
    reader: &mut MmdbReader<'_>,
    at: usize,
    pointer_base: usize,
    depth: usize,
) -> Result<(MmdbValue, usize), String> {
    if depth > MMDB_MAX_DEPTH {
        return Err("MMDB 嵌套过深".to_string());
    }
    let control = reader.read(at, 1)?[0];
    let mut position = at + 1;
    let mut kind = control >> 5;
    if kind == 0 {
        kind = reader.read(position, 1)?[0]
            .checked_add(7)
            .ok_or_else(|| "MMDB 扩展类型无效".to_string())?;
        position += 1;
    }
    let mut size = u64::from(control & 0x1f);
    match size {
        29 => {
            size = 29 + u64::from(reader.read(position, 1)?[0]);
            position += 1;
        }
        30 => {
            let raw = reader.read(position, 2)?;
            size = 285 + u64::from(u16::from_be_bytes([raw[0], raw[1]]));
            position += 2;
        }
        31 => {
            let raw = reader.read(position, 3)?;
            size = 65_821
                + u64::from(raw[0]) * 65_536
                + u64::from(raw[1]) * 256
                + u64::from(raw[2]);
            position += 3;
        }
        _ => {}
    }

    match kind {
        1 => {
            let pointer_size = (control >> 3) & 0x3;
            let value = u64::from(control & 0x7);
            let pointed = match pointer_size {
                0 => {
                    let next = reader.read(position, 1)?[0];
                    position += 1;
                    (value << 8) | u64::from(next)
                }
                1 => {
                    let raw = reader.read(position, 2)?;
                    position += 2;
                    ((value << 16) | u64::from(u16::from_be_bytes([raw[0], raw[1]]))) + 2048
                }
                2 => {
                    let raw = reader.read(position, 3)?;
                    position += 3;
                    ((value << 24)
                        | (u64::from(raw[0]) << 16)
                        | (u64::from(raw[1]) << 8)
                        | u64::from(raw[2]))
                        + 526_336
                }
                _ => {
                    let raw = reader.read(position, 4)?;
                    position += 4;
                    u64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
                }
            };
            let target = usize::try_from(pointed)
                .ok()
                .and_then(|p| p.checked_add(pointer_base))
                .ok_or_else(|| "MMDB 指针溢出".to_string())?;
            if target >= reader.storage.len() {
                return Err("MMDB 指针越界".to_string());
            }
            let (value, _) = decode_value(reader, target, pointer_base, depth + 1)?;
            Ok((value, position))
        }
        2 => {
            let raw = reader.read(position, size as usize)?;
            Ok((
                MmdbValue::String(String::from_utf8_lossy(raw).into_owned()),
                position + size as usize,
            ))
        }
        3 => {
            let raw = reader.read(position, 8)?;
            Ok((
                MmdbValue::Double(f64::from_be_bytes(raw.try_into().unwrap())),
                position + 8,
            ))
        }
        4 => {
            let raw = reader.read(position, size as usize)?;
            Ok((MmdbValue::Bytes(raw.to_vec()), position + size as usize))
        }
        5 | 6 | 9 | 10 => {
            let raw = reader.read(position, size as usize)?;
            let mut value = 0u64;
            for &b in raw {
                value = (value << 8) | u64::from(b);
            }
            Ok((MmdbValue::UInt(value), position + size as usize))
        }
        7 => {
            let mut map = BTreeMap::new();
            for _ in 0..size {
                let (key, next) = decode_value(reader, position, pointer_base, depth + 1)?;
                position = next;
                let (value, next) = decode_value(reader, position, pointer_base, depth + 1)?;
                position = next;
                let MmdbValue::String(key) = key else {
                    return Err("MMDB map 键不是字符串".to_string());
                };
                map.insert(key, value);
            }
            Ok((MmdbValue::Map(map), position))
        }
        8 => {
            let raw = reader.read(position, size as usize)?;
            let value = if raw.is_empty() {
                0
            } else {
                let mut v = i64::from(raw[0] as i8);
                for &b in &raw[1..] {
                    v = (v << 8) | i64::from(b);
                }
                v
            };
            Ok((MmdbValue::Int(value), position + size as usize))
        }
        11 => {
            let mut arr = Vec::new();
            for _ in 0..size {
                let (value, next) = decode_value(reader, position, pointer_base, depth + 1)?;
                position = next;
                arr.push(value);
            }
            Ok((MmdbValue::Array(arr), position))
        }
        14 => Ok((MmdbValue::Bool(size != 0), position)),
        15 => {
            let raw = reader.read(position, 4)?;
            Ok((
                MmdbValue::Double(f32::from_be_bytes(raw.try_into().unwrap()) as f64),
                position + 4,
            ))
        }
        other => Err(format!("MMDB 类型 {other} 不支持")),
    }
}

#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            } else {
                out.push(byte | 0x80);
            }
        }
    }

    fn encode_bytes_field(field: u64, data: &[u8], out: &mut Vec<u8>) {
        encode_varint((field << 3) | 2, out);
        encode_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn encode_varint_field(field: u64, value: u64, out: &mut Vec<u8>) {
        encode_varint(field << 3, out);
        encode_varint(value, out);
    }

    /// Builds a valid GeoSite.dat protobuf binary.
    /// `entries`: list of `(code, Vec<(kind, value, attrs)>)`
    /// where `kind`: 0=plain, 1=regex, 2=domain(suffix), 3=full.
    pub fn build_geosite_dat(entries: &[(&str, &[(u64, &str, &[&str])])]) -> Vec<u8> {
        let mut root = Vec::new();
        for &(code, domains) in entries {
            let mut site = Vec::new();
            encode_bytes_field(1, code.as_bytes(), &mut site);
            for &(kind, value, attrs) in domains {
                let mut dom = Vec::new();
                encode_varint_field(1, kind, &mut dom);
                encode_bytes_field(2, value.as_bytes(), &mut dom);
                for &attr_key in attrs {
                    let mut attr = Vec::new();
                    encode_bytes_field(1, attr_key.as_bytes(), &mut attr);
                    encode_bytes_field(3, &attr, &mut dom);
                }
                encode_bytes_field(2, &dom, &mut site);
            }
            encode_bytes_field(1, &site, &mut root);
        }
        root
    }

    /// Builds a valid GeoIP.dat protobuf binary.
    /// `entries`: list of `(country_code, Vec<(IpAddr, prefix)>)`.
    pub fn build_geoip_dat(entries: &[(&str, &[(IpAddr, u8)])]) -> Vec<u8> {
        let mut root = Vec::new();
        for &(code, cidrs) in entries {
            let mut rec = Vec::new();
            encode_bytes_field(1, code.as_bytes(), &mut rec);
            for &(ip, prefix) in cidrs {
                let mut cidr = Vec::new();
                match ip {
                    IpAddr::V4(v4) => encode_bytes_field(1, &v4.octets(), &mut cidr),
                    IpAddr::V6(v6) => encode_bytes_field(1, &v6.octets(), &mut cidr),
                }
                encode_varint_field(2, u64::from(prefix), &mut cidr);
                encode_bytes_field(2, &cidr, &mut rec);
            }
            encode_bytes_field(1, &rec, &mut root);
        }
        root
    }

    fn mmdb_string(s: &str, out: &mut Vec<u8>) {
        let bytes = s.as_bytes();
        if bytes.len() < 29 {
            out.push((2 << 5) | (bytes.len() as u8));
        } else if bytes.len() < 285 {
            out.push((2 << 5) | 29);
            out.push((bytes.len() - 29) as u8);
        } else {
            panic!("test fixture string too long");
        }
        out.extend_from_slice(bytes);
    }

    fn mmdb_uint(kind: u8, val: u64, out: &mut Vec<u8>) {
        let raw = val.to_be_bytes();
        let first = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
        let slice = &raw[first..];
        out.push((kind << 5) | (slice.len() as u8));
        out.extend_from_slice(slice);
    }

    fn mmdb_map_header(len: usize, out: &mut Vec<u8>) {
        assert!(len < 29);
        out.push((7 << 5) | (len as u8));
    }

    /// Builds a minimal valid IPv4 MMDB (record_size = 24) where bit 0 == 0
    /// (0.0.0.0/1, e.g. 1.2.3.4) resolves to `left_data` and bit 0 == 1
    /// (128.0.0.0/1, e.g. 200.1.2.3) resolves to `right_data`.
    pub fn build_simple_mmdb(
        database_type: &str,
        left_data: &[u8],
        right_data: &[u8],
    ) -> Vec<u8> {
        let node_count: u32 = 1;
        // 1 node * 6 bytes (24-bit left + 24-bit right) = 6 bytes tree
        let tree_size = 6usize;
        let left_record = node_count + 16; // data section starts at tree_size + 16
        let right_record = node_count + 16 + left_data.len() as u32;

        let mut out = Vec::new();
        out.extend_from_slice(&left_record.to_be_bytes()[1..4]);
        out.extend_from_slice(&right_record.to_be_bytes()[1..4]);
        assert_eq!(out.len(), tree_size);
        out.extend_from_slice(&[0u8; 16]); // 16-byte separator
        out.extend_from_slice(left_data);
        out.extend_from_slice(right_data);
        out.extend_from_slice(MMDB_MARKER);

        mmdb_map_header(4, &mut out);
        mmdb_string("node_count", &mut out);
        mmdb_uint(6, u64::from(node_count), &mut out);
        mmdb_string("record_size", &mut out);
        mmdb_uint(5, 24, &mut out);
        mmdb_string("ip_version", &mut out);
        mmdb_uint(5, 4, &mut out);
        mmdb_string("database_type", &mut out);
        mmdb_string(database_type, &mut out);
        out
    }

    pub fn build_simple_mmdb_with_version(
        database_type: &str,
        ip_version: u64,
        left_data: Option<&[u8]>,
        right_data: Option<&[u8]>,
    ) -> Vec<u8> {
        let node_count: u32 = 1;
        let tree_size = 6usize;
        let mut data_section = Vec::new();
        let left_record = match left_data {
            Some(bytes) => {
                let rec = node_count + 16 + data_section.len() as u32;
                data_section.extend_from_slice(bytes);
                rec
            }
            None => node_count,
        };
        let right_record = match right_data {
            Some(bytes) => {
                let rec = node_count + 16 + data_section.len() as u32;
                data_section.extend_from_slice(bytes);
                rec
            }
            None => node_count,
        };

        let mut out = Vec::new();
        out.extend_from_slice(&left_record.to_be_bytes()[1..4]);
        out.extend_from_slice(&right_record.to_be_bytes()[1..4]);
        assert_eq!(out.len(), tree_size);
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&data_section);
        out.extend_from_slice(MMDB_MARKER);

        mmdb_map_header(4, &mut out);
        mmdb_string("node_count", &mut out);
        mmdb_uint(6, u64::from(node_count), &mut out);
        mmdb_string("record_size", &mut out);
        mmdb_uint(5, 24, &mut out);
        mmdb_string("ip_version", &mut out);
        mmdb_uint(5, ip_version, &mut out);
        mmdb_string("database_type", &mut out);
        mmdb_string(database_type, &mut out);
        out
    }

    pub fn build_empty_node_mmdb(database_type: &str, ip_version: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(MMDB_MARKER);
        mmdb_map_header(4, &mut out);
        mmdb_string("node_count", &mut out);
        mmdb_uint(6, 0, &mut out);
        mmdb_string("record_size", &mut out);
        mmdb_uint(5, 24, &mut out);
        mmdb_string("ip_version", &mut out);
        mmdb_uint(5, ip_version, &mut out);
        mmdb_string("database_type", &mut out);
        mmdb_string(database_type, &mut out);
        out
    }

    pub fn build_country_mmdb_entry(iso_code: &str) -> Vec<u8> {
        let mut out = Vec::new();
        mmdb_map_header(1, &mut out);
        mmdb_string("country", &mut out);
        mmdb_map_header(1, &mut out);
        mmdb_string("iso_code", &mut out);
        mmdb_string(iso_code, &mut out);
        out
    }

    pub fn build_asn_mmdb_entry(asn: u64, org: &str) -> Vec<u8> {
        let mut out = Vec::new();
        mmdb_map_header(2, &mut out);
        mmdb_string("autonomous_system_number", &mut out);
        mmdb_uint(6, asn, &mut out);
        mmdb_string("autonomous_system_organization", &mut out);
        mmdb_string(org, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::*;
    use super::*;
    use std::time::UNIX_EPOCH;

    fn temp_geo_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("billow-geo-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn matches_geosite_dat_including_attributes_negation_and_cache_invalidation() {
        let dir = temp_geo_dir("geosite");
        let bytes = build_geosite_dat(&[
            (
                "cn",
                &[
                    (2, "baidu.com", &[]),
                    (3, "exact.cn", &[]),
                    (0, "taobao", &[]),
                    (1, r"^cdn\d+\.qq\.com$", &[]),
                ],
            ),
            (
                "google",
                &[
                    (2, "google.com", &[]),
                    (2, "google.cn", &["cn"]),
                ],
            ),
        ]);
        let path = dir.join("GeoSite.dat");
        fs::write(&path, &bytes).unwrap();

        assert_eq!(match_geosite(Some(&dir), "www.baidu.com", "cn"), GeoLookup::Matched(true));
        assert_eq!(match_geosite(Some(&dir), "exact.cn", "cn"), GeoLookup::Matched(true));
        assert_eq!(match_geosite(Some(&dir), "sub.exact.cn", "cn"), GeoLookup::Matched(false));
        assert_eq!(match_geosite(Some(&dir), "m.taobao.org", "cn"), GeoLookup::Matched(true));
        assert_eq!(match_geosite(Some(&dir), "cdn42.qq.com", "cn"), GeoLookup::Matched(true));
        assert_eq!(match_geosite(Some(&dir), "openai.com", "cn"), GeoLookup::Matched(false));
        assert_eq!(match_geosite(Some(&dir), "openai.com", "!cn"), GeoLookup::Matched(true));
        assert_eq!(match_geosite(Some(&dir), "www.google.cn", "google@cn"), GeoLookup::Matched(true));
        assert_eq!(match_geosite(Some(&dir), "www.google.com", "google@cn"), GeoLookup::Matched(false));
        assert_eq!(match_geosite(Some(&dir), "www.google.com", "google@!cn"), GeoLookup::Matched(true));
        assert_eq!(match_geosite(Some(&dir), "www.google.cn", "google@!cn"), GeoLookup::Matched(false));
        assert!(matches!(
            match_geosite(Some(&dir), "openai.com", "nonexistent"),
            GeoLookup::Unavailable(_)
        ));

        // Update file with different length -> cache invalidates automatically.
        let bytes2 = build_geosite_dat(&[("cn", &[(2, "newly-added.cn", &[])])]);
        fs::write(&path, &bytes2).unwrap();
        assert_eq!(
            match_geosite(Some(&dir), "api.newly-added.cn", "cn"),
            GeoLookup::Matched(true)
        );
        assert_eq!(
            match_geosite(Some(&dir), "www.baidu.com", "cn"),
            GeoLookup::Matched(false)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn matches_geoip_dat_country_mmdb_and_asn_mmdb() {
        let dir = temp_geo_dir("geoip-mmdb");

        // Private/LAN works even without database files.
        assert_eq!(
            match_geoip(Some(&dir), "192.168.1.5".parse().unwrap(), "PRIVATE", false),
            GeoLookup::Matched(true)
        );
        assert_eq!(
            match_geoip(Some(&dir), "10.0.0.1".parse().unwrap(), "LAN", false),
            GeoLookup::Matched(true)
        );
        assert_eq!(
            match_geoip(Some(&dir), "1.1.1.1".parse().unwrap(), "!PRIVATE", false),
            GeoLookup::Matched(true)
        );

        // GeoIP.dat
        let dat = build_geoip_dat(&[
            ("cn", &[("223.5.5.0".parse().unwrap(), 24)]),
            ("us", &[("8.8.8.0".parse().unwrap(), 24)]),
        ]);
        fs::write(dir.join("GeoIP.dat"), &dat).unwrap();
        assert_eq!(
            match_geoip(Some(&dir), "223.5.5.5".parse().unwrap(), "CN", true),
            GeoLookup::Matched(true)
        );
        assert_eq!(
            match_geoip(Some(&dir), "8.8.8.8".parse().unwrap(), "CN", true),
            GeoLookup::Matched(false)
        );
        assert_eq!(
            match_geoip(Some(&dir), "8.8.8.8".parse().unwrap(), "!CN", true),
            GeoLookup::Matched(true)
        );

        // Country.mmdb (0.0.0.0/1 => US, 128.0.0.0/1 => CN)
        let country_mmdb = build_simple_mmdb(
            "GeoLite2-Country",
            &build_country_mmdb_entry("US"),
            &build_country_mmdb_entry("CN"),
        );
        fs::write(dir.join("Country.mmdb"), &country_mmdb).unwrap();
        assert_eq!(
            match_geoip(Some(&dir), "1.1.1.1".parse().unwrap(), "US", false),
            GeoLookup::Matched(true)
        );
        assert_eq!(
            match_geoip(Some(&dir), "200.1.2.3".parse().unwrap(), "CN", false),
            GeoLookup::Matched(true)
        );
        assert_eq!(
            match_geoip(Some(&dir), "200.1.2.3".parse().unwrap(), "US", false),
            GeoLookup::Matched(false)
        );

        // ASN.mmdb (0.0.0.0/1 => AS13335 Cloudflare, 128.0.0.0/1 => AS4134 ChinaNet)
        let asn_mmdb = build_simple_mmdb(
            "GeoLite2-ASN",
            &build_asn_mmdb_entry(13335, "Cloudflare"),
            &build_asn_mmdb_entry(4134, "ChinaNet"),
        );
        fs::write(dir.join("ASN.mmdb"), &asn_mmdb).unwrap();
        assert_eq!(
            match_ip_asn(Some(&dir), "1.1.1.1".parse().unwrap(), "13335"),
            GeoLookup::Matched(true)
        );
        assert_eq!(
            match_ip_asn(Some(&dir), "1.1.1.1".parse().unwrap(), "AS13335"),
            GeoLookup::Matched(true)
        );
        assert_eq!(
            match_ip_asn(Some(&dir), "200.1.2.3".parse().unwrap(), "13335"),
            GeoLookup::Matched(false)
        );
        assert_eq!(
            match_ip_asn(Some(&dir), "200.1.2.3".parse().unwrap(), "4134"),
            GeoLookup::Matched(true)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv4_only_mmdb_does_not_fabricate_hits_for_ipv6_addresses() {
        let dir = temp_geo_dir("mmdb-v4-v6");
        let country_mmdb = build_simple_mmdb(
            "GeoLite2-Country",
            &build_country_mmdb_entry("US"),
            &build_country_mmdb_entry("CN"),
        );
        let asn_mmdb = build_simple_mmdb(
            "GeoLite2-ASN",
            &build_asn_mmdb_entry(13335, "Cloudflare"),
            &build_asn_mmdb_entry(4134, "ChinaNet"),
        );
        fs::write(dir.join("Country.mmdb"), &country_mmdb).unwrap();
        fs::write(dir.join("ASN.mmdb"), &asn_mmdb).unwrap();

        // Standard IPv6 addresses must never be reinterpreted through the 32-bit IPv4 trie.
        let v6_low: IpAddr = "2001:db8::1".parse().unwrap();
        let v6_high: IpAddr = "8000::1".parse().unwrap();
        assert_eq!(match_geoip(Some(&dir), v6_low, "US", false), GeoLookup::Matched(false));
        assert_eq!(match_geoip(Some(&dir), v6_low, "CN", false), GeoLookup::Matched(false));
        assert_eq!(match_geoip(Some(&dir), v6_high, "CN", false), GeoLookup::Matched(false));
        assert_eq!(match_ip_asn(Some(&dir), v6_low, "13335"), GeoLookup::Matched(false));
        assert_eq!(match_ip_asn(Some(&dir), v6_high, "4134"), GeoLookup::Matched(false));

        // IPv4-mapped IPv6 addresses (::ffff:0:0/96) still unwrap to their IPv4 target.
        let v4_mapped: IpAddr = "::ffff:1.1.1.1".parse().unwrap();
        assert_eq!(match_geoip(Some(&dir), v4_mapped, "US", false), GeoLookup::Matched(true));
        assert_eq!(match_ip_asn(Some(&dir), v4_mapped, "13335"), GeoLookup::Matched(true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv6_mmdb_honors_early_termination_on_ipv4_subtree_and_rejects_zero_nodes() {
        // Case 1: ::/1 has no data (left == node_count), 8000::/1 maps to CN.
        // Looking up IPv4 200.1.2.3 (leading bit 1) must return None, NOT fall back to root node 0 -> CN.
        let no_v4_subtree = build_simple_mmdb_with_version(
            "GeoLite2-Country",
            6,
            None,
            Some(&build_country_mmdb_entry("CN")),
        );
        let db_no_v4 = MmdbDb::from_storage(MmdbStorage::Memory(no_v4_subtree)).unwrap();
        assert!(db_no_v4.country_codes("200.1.2.3".parse().unwrap()).is_empty());
        assert!(db_no_v4.country_codes("1.1.1.1".parse().unwrap()).is_empty());
        assert_eq!(db_no_v4.country_codes("8000::1".parse().unwrap()), vec!["cn"]);

        // Case 2: ::/1 maps directly to a data record ("US"), covering ::/96 (all IPv4).
        // Both 1.1.1.1 and 200.1.2.3 must resolve to that terminal data record ("US").
        let data_covers_v4 = build_simple_mmdb_with_version(
            "GeoLite2-Country",
            6,
            Some(&build_country_mmdb_entry("US")),
            None,
        );
        let db_covers_v4 = MmdbDb::from_storage(MmdbStorage::Memory(data_covers_v4)).unwrap();
        assert_eq!(db_covers_v4.country_codes("1.1.1.1".parse().unwrap()), vec!["us"]);
        assert_eq!(db_covers_v4.country_codes("200.1.2.3".parse().unwrap()), vec!["us"]);
        assert!(db_covers_v4.country_codes("8000::1".parse().unwrap()).is_empty());

        // Case 3: node_count == 0 must be rejected for both IPv4 and IPv6 MMDBs.
        let zero_v4 = build_empty_node_mmdb("GeoLite2-Country", 4);
        assert!(MmdbDb::from_storage(MmdbStorage::Memory(zero_v4)).is_err());
        let zero_v6 = build_empty_node_mmdb("GeoLite2-Country", 6);
        assert!(MmdbDb::from_storage(MmdbStorage::Memory(zero_v6)).is_err());
    }
}
