//! Geodata readers for the rule engine: Mihomo's MRS rule-set format, the
//! protobuf `GeoSite.dat`/`GeoIP.dat` bundles and MaxMind DB (`.mmdb`) files.
//!
//! Everything here is read-only and independent of Tauri. The MRS listing
//! helper mirrors `src-tauri/src/mrs.rs`; routing uses the packed MRS indexes
//! in `mrs`. The `.dat`
//! reader implements the protobuf messages the pinned Mihomo v1.19.34 declares
//! (`component/geodata/router/config.pb.go`); the `.mmdb` reader follows the
//! MaxMind DB v2 file format used by `Country.mmdb`/`ASN.mmdb`.
//!
//! Matching rules mirror the pinned engine:
//! * geosite `plain` is a case-sensitive substring, `domain` covers the name
//!   and subdomains, `full` is exact and `regex` uses the configured pattern;
//! * geosite `@attr` filters on attribute keys and `!list` negates;
//! * GEOIP reads `GeoIP.dat` in geodata mode and `Country.mmdb` otherwise;
//! * IP-ASN reads `ASN.mmdb` (`GeoLite2-ASN` and the `ipinfo` shape).

pub(crate) mod live;
pub(crate) mod mrs;
pub(crate) mod update;
pub use live::GeoMatch;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::hash::BuildHasher;
use std::io::{self, BufReader, Read, Seek};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use serde::Deserialize;

use crate::config::ipnet_like::IpNet;
use crate::config::{ConfigError, GeodataRequirements};

// ---------------------------------------------------------------------------
// MRS (Mihomo rule set, MRSv1)
// ---------------------------------------------------------------------------

const MRS_MAGIC: [u8; 4] = *b"MRS\x01";
/// Hard cap on decompressed bytes so a crafted file cannot exhaust memory.
const MAX_DECODED: u64 = 128 * 1024 * 1024;
/// Upper bound on emitted entries; real sets stay far below this.
const MAX_ENTRIES: usize = 4_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MrsRules {
    /// `domain` or `ipcidr`.
    pub behavior: &'static str,
    pub rules: Vec<String>,
}

/// Decode an MRS file into `convert-ruleset` style rule lines.
pub fn decode_mrs(compressed: &[u8]) -> Result<MrsRules, String> {
    let body = decompress(compressed)?;
    let mut input = Cursor {
        data: &body,
        at: 0,
    };
    let (behavior, _) = read_mrs_header(&mut input)?;
    match behavior {
        0 => Ok(MrsRules {
            behavior: "domain",
            rules: domain_rules(&mut input)?,
        }),
        1 => Ok(MrsRules {
            behavior: "ipcidr",
            rules: ipcidr_rules(&mut input)?,
        }),
        other => Err(format!("unsupported MRS behavior byte {other}")),
    }
}

fn read_mrs_header(input: &mut Cursor<'_>) -> Result<(u8, i64), String> {
    if input.take(4)? != MRS_MAGIC {
        return Err("not an MRS file".to_string());
    }
    let behavior = input.u8()?;
    let count = input.i64()?;
    let extra = usize::try_from(input.i64()?).map_err(|_| "MRS header is corrupt".to_string())?;
    input.take(extra)?;
    Ok((behavior, count))
}

fn decompress(compressed: &[u8]) -> Result<Vec<u8>, String> {
    use ruzstd::decoding::StreamingDecoder;
    let mut input = compressed;
    let mut out = Vec::new();
    // A zstd stream may consist of several frames; decode them back to back.
    while !input.is_empty() {
        let decoder = match StreamingDecoder::new(&mut input) {
            Ok(decoder) => decoder,
            Err(_) if !out.is_empty() => break,
            Err(err) => return Err(format!("MRS decompression failed: {err}")),
        };
        let budget = MAX_DECODED.saturating_sub(out.len() as u64);
        decoder
            .take(budget + 1)
            .read_to_end(&mut out)
            .map_err(|err| format!("MRS decompression failed: {err}"))?;
        if out.len() as u64 > MAX_DECODED {
            return Err("MRS rule set is too large after decompression".to_string());
        }
    }
    Ok(out)
}

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .at
            .checked_add(len)
            .filter(|&end| end <= self.data.len());
        let Some(end) = end else {
            return Err("MRS file is truncated".to_string());
        };
        let slice = &self.data[self.at..end];
        self.at = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn i64(&mut self) -> Result<i64, String> {
        Ok(i64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    fn len(&mut self, unit: usize) -> Result<usize, String> {
        let len = self.i64()?;
        let rest = self.data.len() - self.at;
        if len < 1 || (len as u128) * (unit as u128) > rest as u128 {
            return Err("MRS data length is invalid".to_string());
        }
        Ok(len as usize)
    }
    fn region(&mut self, unit: usize) -> Result<std::ops::Range<usize>, String> {
        let length = self.len(unit)? * unit;
        let start = self.at;
        self.take(length)?;
        Ok(start..self.at)
    }
}

struct Words<'a>(&'a [u8]);

impl Words<'_> {
    fn len(&self) -> usize {
        self.0.len() / 8
    }
    fn get(&self, index: usize) -> Option<u64> {
        self.0
            .chunks_exact(8)
            .nth(index)
            .map(|bytes| u64::from_be_bytes(bytes.try_into().expect("8 bytes")))
    }
}

fn bit(words: &Words, index: usize) -> Result<bool, String> {
    words
        .get(index >> 6)
        .map(|word| word & (1 << (index & 63)) != 0)
        .ok_or_else(|| "MRS domain trie is corrupt".to_string())
}

struct MrsDomainLayout {
    leaves: std::ops::Range<usize>,
    bitmap: std::ops::Range<usize>,
    labels: std::ops::Range<usize>,
}

fn domain_layout(input: &mut Cursor<'_>) -> Result<MrsDomainLayout, String> {
    if input.u8()? != 1 {
        return Err("unsupported MRS domain set version".to_string());
    }
    Ok(MrsDomainLayout {
        leaves: input.region(8)?,
        bitmap: input.region(8)?,
        labels: input.region(1)?,
    })
}

fn domain_rules(input: &mut Cursor) -> Result<Vec<String>, String> {
    let layout = domain_layout(input)?;
    let leaves = Words(&input.data[layout.leaves]);
    let bitmap = Words(&input.data[layout.bitmap]);
    let labels = &input.data[layout.labels];
    let corrupt = || "MRS domain trie is corrupt".to_string();

    let mut ones: Vec<u32> = Vec::new();
    for (word_index, bytes) in bitmap.0.chunks_exact(8).enumerate() {
        let mut word = u64::from_be_bytes(bytes.try_into().expect("8 bytes"));
        while word != 0 {
            ones.push((word_index * 64 + word.trailing_zeros() as usize) as u32);
            word &= word - 1;
        }
    }

    let child_of = |node: usize, wanted: u8| -> Result<Option<usize>, String> {
        let mut index = if node == 0 {
            0
        } else {
            *ones.get(node - 1).ok_or_else(corrupt)? as usize + 1
        };
        while !bit(&bitmap, index)? {
            let offset = index.checked_sub(node).ok_or_else(corrupt)?;
            let label = *labels.get(offset).ok_or_else(corrupt)?;
            if label == wanted {
                return Ok(Some(offset + 1));
            }
            index += 1;
        }
        Ok(None)
    };
    let mut keys: Vec<String> = Vec::new();
    let mut terminals = 0;
    let mut emit = |key: &[u8], node: usize, ancestors: &[(usize, usize)]| -> Result<(), String> {
        terminals += 1;
        if terminals > MAX_ENTRIES {
            return Err("MRS rule set has too many entries".to_string());
        }
        if key.is_empty() {
            return Ok(());
        }
        // The suffix-only path for x is reverse(x) + ".+"; its exact-domain
        // terminal is two ancestors up, so merge the pair directly in the trie.
        if key.ends_with(b".+")
            && ancestors.len() >= 3
            && bit(&leaves, ancestors[ancestors.len() - 3].0)?
        {
            return Ok(());
        }
        let mut paired = false;
        if let Some(dot) = child_of(node, b'.')? {
            if let Some(suffix) = child_of(dot, b'+')? {
                paired = bit(&leaves, suffix)?;
            }
        }
        let key = String::from_utf8_lossy(key);
        let key = key.strip_suffix('+').unwrap_or(&key);
        let mut rule = String::with_capacity(key.len() + if paired { 2 } else { 0 });
        if paired {
            rule.push_str("+.");
        }
        rule.extend(key.chars().rev());
        keys.push(rule);
        Ok(())
    };

    let mut key: Vec<u8> = Vec::new();
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    if bit(&leaves, 0)? {
        emit(&key, 0, &stack)?;
    }
    let step_limit = bitmap.len() * 64 + labels.len() + 1;
    let mut steps = 0usize;
    while let Some(&(node, index)) = stack.last() {
        steps += 1;
        if steps > step_limit || stack.len() > 4096 {
            return Err(corrupt());
        }
        if bit(&bitmap, index)? {
            stack.pop();
            key.pop();
            continue;
        }
        if let Some(top) = stack.last_mut() {
            top.1 += 1;
        }
        let label = *index
            .checked_sub(node)
            .and_then(|offset| labels.get(offset))
            .ok_or_else(corrupt)?;
        let child = index - node + 1;
        let child_at = *ones.get(child - 1).ok_or_else(corrupt)? as usize + 1;
        key.push(label);
        stack.push((child, child_at));
        if bit(&leaves, child)? {
            emit(&key, child, &stack)?;
        }
    }

    keys.sort_unstable();
    Ok(keys)
}

fn ip_layout(input: &mut Cursor<'_>) -> Result<std::ops::Range<usize>, String> {
    if input.u8()? != 1 {
        return Err("unsupported MRS IP set version".to_string());
    }
    input.region(32)
}

fn ipcidr_rules(input: &mut Cursor) -> Result<Vec<String>, String> {
    let ranges = ip_layout(input)?;
    let mut rules = Vec::new();
    for range in input.data[ranges].chunks_exact(32) {
        let from: [u8; 16] = range[..16].try_into().expect("16 bytes");
        let to: [u8; 16] = range[16..].try_into().expect("16 bytes");
        let (from, to) = (Ipv6Addr::from(from), Ipv6Addr::from(to));
        match (from.to_ipv4_mapped(), to.to_ipv4_mapped()) {
            (Some(from), Some(to)) => {
                let (from, to) = (u32::from(from) as u128, u32::from(to) as u128);
                push_prefixes(&mut rules, from, to, 32, |value| {
                    Ipv4Addr::from(value as u32).to_string()
                })?;
            }
            _ => {
                let (from, to) = (u128::from(from), u128::from(to));
                push_prefixes(&mut rules, from, to, 128, |value| {
                    Ipv6Addr::from(value).to_string()
                })?;
            }
        }
    }
    Ok(rules)
}

fn push_prefixes(
    out: &mut Vec<String>,
    mut from: u128,
    to: u128,
    bits: u32,
    show: impl Fn(u128) -> String,
) -> Result<(), String> {
    if from > to {
        return Err("MRS IP range is corrupt".to_string());
    }
    loop {
        let mut size = if from == 0 {
            bits
        } else {
            from.trailing_zeros().min(bits)
        };
        while size > 0 && block_end(from, size).is_none_or(|end| end > to) {
            size -= 1;
        }
        if out.len() >= MAX_ENTRIES {
            return Err("MRS rule set has too many entries".to_string());
        }
        out.push(format!("{}/{}", show(from), bits - size));
        match block_end(from, size).and_then(|end| end.checked_add(1)) {
            Some(next) if next <= to => from = next,
            _ => return Ok(()),
        }
    }
}

fn block_end(from: u128, size: u32) -> Option<u128> {
    if size >= 128 {
        return if from == 0 { Some(u128::MAX) } else { None };
    }
    from.checked_add((1u128 << size) - 1)
}

// ---------------------------------------------------------------------------
// Domain patterns
// ---------------------------------------------------------------------------

/// One domain pattern in the syntax used by rule providers, geosite `domain`
/// entries and MRS output: `x`, `+.x`, `.x`, `*.x` and a bare substring.
#[derive(Debug, Clone)]
pub enum DomainPattern {
    /// Exact name.
    Exact(String),
    /// Name and all subdomains (`+.x`, geosite `domain`).
    SuffixAndExact(String),
    /// Subdomains only (`.x`).
    Suffix(String),
    /// One leading label (`*.x`).
    Wildcard(String),
    /// A dot-separated pattern with `*` labels anywhere, matching the pinned
    /// `component/trie/domain.go` semantics: each `*` covers exactly one
    /// label. `suffix` follows the leading `.`/`+.` forms (`host` ends with
    /// the pattern), and `include_exact` follows `+.` (the pattern itself is
    /// also a match).
    WildcardSegments {
        segments: Vec<String>,
        suffix: bool,
        include_exact: bool,
    },
    /// Case-sensitive substring (geosite `plain`).
    Substring(String),
    /// Case-sensitive compiled regular expression (geosite `regex`).
    Regex(regex::Regex),
}

impl DomainPattern {
    pub fn parse(pattern: &str) -> DomainPattern {
        let pattern = pattern.trim();
        let (name, suffix, include_exact) = if let Some(rest) = pattern.strip_prefix("+.") {
            (rest, true, true)
        } else if let Some(rest) = pattern.strip_prefix('.') {
            (rest, true, false)
        } else {
            (pattern, false, true)
        };
        if name.contains('*') && name.split('.').any(|label| label == "*") {
            return Self::WildcardSegments {
                segments: name.split('.').map(str::to_ascii_lowercase).collect(),
                suffix,
                include_exact,
            };
        }
        let name = name.to_ascii_lowercase();
        if !suffix {
            Self::Exact(name)
        } else if include_exact {
            Self::SuffixAndExact(name)
        } else {
            Self::Suffix(name)
        }
    }

    /// A leading wildcard can use the entire literal suffix to find candidates.
    /// Keep the original variants so verification retains their label rules.
    fn fixed_name(&self) -> Option<std::borrow::Cow<'_, str>> {
        match self {
            Self::Exact(name) | Self::Suffix(name) | Self::SuffixAndExact(name)
            | Self::Wildcard(name) => Some(name.as_str().into()),
            Self::WildcardSegments { segments, .. } => match segments.as_slice() {
                [first, rest @ ..] if first == "*" && !rest.is_empty()
                    && rest.iter().all(|label| label != "*") => Some(rest.join(".").into()),
                _ => None,
            },
            _ => None,
        }
    }

    fn wildcard_labels(&self) -> impl Iterator<Item = (usize, &str)> {
        let segments = match self {
            Self::WildcardSegments { segments, .. } => segments.as_slice(),
            _ => &[],
        };
        segments
            .iter()
            .enumerate()
            .filter(|(_, label)| label.as_str() != "*")
            .map(move |(i, label)| (segments.len() - i - 1, label.as_str()))
    }

    pub fn matches(&self, host: &str) -> bool {
        let prefix = |value: &str| host.strip_suffix(value)?.strip_suffix('.');
        match self {
            Self::Exact(value) => host == value,
            Self::SuffixAndExact(value) => host == value || prefix(value).is_some(),
            Self::Suffix(value) => prefix(value).is_some(),
            Self::Wildcard(value) => {
                prefix(value).is_some_and(|part| !part.is_empty() && !part.contains('.'))
            }
            Self::WildcardSegments {
                segments,
                suffix,
                include_exact,
            } => {
                let mut labels = host.rsplit('.');
                for segment in segments.iter().rev() {
                    let Some(label) = labels.next() else { return false };
                    if segment != "*" && segment != label {
                        return false;
                    }
                }
                // A leading dot requires at least one additional label.
                if *suffix {
                    *include_exact || labels.next().is_some()
                } else {
                    labels.next().is_none()
                }
            }
            Self::Substring(value) => host.contains(value),
            Self::Regex(regex) => regex.is_match(host),
        }
    }
}

/// Keep the public pattern vector in its original order. Each sorted row is
/// (fingerprint, ordinal). Bucket offsets limit the number of rows to scan,
/// and every candidate is verified against the full pattern.
#[derive(Debug, Clone, Default)]
struct DomainIndex {
    state: std::hash::RandomState,
    rows: Vec<(u32, u32)>,
    buckets: Vec<u32>,
    exact_lengths: u64,
    suffix_lengths: u64,
    wildcard_offsets: u64,
    wildcard_lengths: u64,
    other: Vec<u32>,
}

impl DomainIndex {
    // These masks only discard impossible lookups. Longer names or offsets
    // share one bit so they are never excluded.
    fn bit(n: usize) -> u64 {
        1 << n.min(63)
    }

    fn bucket(&self, hash: u32) -> usize {
        // Scale the 32-bit fingerprint into [0, bucket_count) in sorted order.
        ((u64::from(hash) * (self.buckets.len() - 1) as u64) >> 32) as usize
    }

    fn build(patterns: &[DomainPattern]) -> Self {
        let mut index = Self::default();
        // For interior wildcards prefer an uncommon fixed label. Its offset
        // from the right is unchanged even when the pattern allows subdomains.
        let stride = patterns.len().div_ceil(2048).max(1);
        let mut counts = std::collections::HashMap::new();
        for pattern in patterns.iter().step_by(stride) {
            for key in pattern.wildcard_labels() {
                *counts.entry(key).or_insert(0usize) += 1;
            }
        }
        for (i, pattern) in patterns.iter().enumerate() {
            let hash = if let Some(name) = pattern.fixed_name() {
                let length = Self::bit(name.len());
                if matches!(pattern, DomainPattern::Exact(_) | DomainPattern::SuffixAndExact(_)) {
                    index.exact_lengths |= length;
                }
                if !matches!(pattern, DomainPattern::Exact(_)) {
                    index.suffix_lengths |= length;
                }
                index.state.hash_one(name.as_ref())
            } else if let Some(key) = pattern.wildcard_labels()
                .min_by_key(|key| counts.get(key).copied().unwrap_or(0))
            {
                index.wildcard_offsets |= Self::bit(key.0);
                index.wildcard_lengths |= Self::bit(key.1.len());
                index.state.hash_one(key)
            } else {
                index.other.push(i as u32);
                continue;
            };
            index.rows.push((hash as u32, i as u32));
        }
        index.rows.sort_unstable_by_key(|row| row.0);
        index.rows.shrink_to_fit();
        // Eight rows fit in 64 bytes. Keep an end offset for the last bucket.
        index.buckets.resize(index.rows.len().div_ceil(8) + 1, 0);
        for &(hash, _) in &index.rows {
            let bucket = index.bucket(hash);
            index.buckets[bucket + 1] += 1;
        }
        for i in 1..index.buckets.len() {
            index.buckets[i] += index.buckets[i - 1];
        }
        index
    }

    fn matches(&self, patterns: &[DomainPattern], host: &str) -> bool {
        let hit = |hash: u64| {
            let hash = hash as u32;
            let bucket = self.bucket(hash);
            let start = self.buckets[bucket] as usize;
            let end = self.buckets[bucket + 1] as usize;
            self.rows[start..end].iter()
                .any(|&(stored, i)| stored == hash && patterns[i as usize].matches(host))
        };
        (self.exact_lengths & Self::bit(host.len()) != 0 && hit(self.state.hash_one(host)))
            || (self.suffix_lengths != 0 && host.match_indices('.').any(|(dot, _)| {
                let tail = &host[dot + 1..];
                self.suffix_lengths & Self::bit(tail.len()) != 0 && hit(self.state.hash_one(tail))
            }))
            || (self.wildcard_offsets != 0 && host.rsplit('.').enumerate().any(|key| {
                self.wildcard_offsets & Self::bit(key.0) != 0
                    && self.wildcard_lengths & Self::bit(key.1.len()) != 0
                    && hit(self.state.hash_one(key))
            }))
            || self.other.iter().any(|&i| patterns[i as usize].matches(host))
    }
}

/// A compiled set of domain patterns (rule-provider `behavior: domain`).
#[derive(Debug, Clone, Default)]
pub struct DomainSet {
    patterns: Vec<DomainPattern>,
    index: OnceLock<Box<DomainIndex>>,
}

impl DomainSet {
    pub fn new(patterns: impl IntoIterator<Item = DomainPattern>) -> DomainSet {
        let set = DomainSet {
            patterns: patterns.into_iter().collect(),
            index: OnceLock::new(),
        };
        // Build the index before publishing a new provider snapshot.
        set.index();
        set
    }

    pub fn insert(&mut self, pattern: DomainPattern) {
        self.index.take();
        self.patterns.push(pattern);
    }

    fn index(&self) -> Option<&DomainIndex> {
        // Short lists are cheaper to scan. A user-constructed set may also
        // exceed the range of the compact ordinals.
        if self.patterns.len() < 32 || self.patterns.len() > u32::MAX as usize {
            return None;
        }
        Some(self.index.get_or_init(|| Box::new(DomainIndex::build(&self.patterns))))
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    pub fn matches(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        match self.index() {
            Some(index) => index.matches(&self.patterns, host),
            None => self.patterns.iter().any(|pattern| pattern.matches(host)),
        }
    }

    /// The compiled patterns, used to fold a geosite/rule-set policy into
    /// another domain set (DNS fallback filters, fake-ip filters).
    pub fn patterns(&self) -> &[DomainPattern] {
        &self.patterns
    }
}

// ---------------------------------------------------------------------------
// GeoIP matching
// ---------------------------------------------------------------------------

/// A compiled GEOIP target: an index of IP ranges or an `mmdb` country code,
/// optionally negated (`!cn`).
#[derive(Debug, Clone)]
pub enum GeoIpMatcher {
    Lan,
    NotLan,
    Nets { ranges: Arc<GeoIpRanges>, negate: bool },
    Mmdb {
        code: String,
        negate: bool,
        db: std::sync::Arc<Mmdb>,
    },
}

impl GeoIpMatcher {
    pub fn matches(&self, ip: IpAddr) -> bool {
        match self {
            GeoIpMatcher::Lan => is_lan(ip),
            GeoIpMatcher::NotLan => !is_lan(ip),
            GeoIpMatcher::Nets { ranges, negate } => ranges.contains(ip) != *negate,
            GeoIpMatcher::Mmdb { code, negate, db } => {
                let hit = db.country_codes(ip).iter().any(|found| found == code);
                hit != *negate
            }
        }
    }
}

/// Sorted, disjoint ranges per address family. Keeping the families separate
/// preserves CIDR semantics and lets IPv4 bounds use 32-bit integers.
#[derive(Debug, Clone, Default)]
pub struct GeoIpRanges {
    ipv4: Vec<(u32, u32)>,
    ipv6: Vec<(u128, u128)>,
}

impl GeoIpRanges {
    pub(crate) fn from_networks(networks: &[IpNet]) -> Self {
        let mut ranges = Self::default();
        for &net in networks {
            ranges.insert(net);
        }
        ranges.compact();
        ranges
    }

    fn insert(&mut self, net: IpNet) {
        let net = net.masked();
        let prefix = u32::from(net.prefix());
        match net.network() {
            IpAddr::V4(ip) => {
                let first = u32::from(ip);
                let host = u32::MAX.checked_shr(prefix).unwrap_or(0);
                self.ipv4.push((first, first | host));
            }
            IpAddr::V6(ip) => {
                let first = u128::from(ip);
                let host = u128::MAX.checked_shr(prefix).unwrap_or(0);
                self.ipv6.push((first, first | host));
            }
        }
    }

    fn extend(&mut self, other: Self) {
        self.ipv4.extend(other.ipv4);
        self.ipv6.extend(other.ipv6);
    }

    fn compact(&mut self) {
        compact_ranges(&mut self.ipv4, |end| end.saturating_add(1));
        compact_ranges(&mut self.ipv6, |end| end.saturating_add(1));
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => contains_range(&self.ipv4, u32::from(ip)),
            IpAddr::V6(ip) => contains_range(&self.ipv6, u128::from(ip)),
        }
    }
}

fn compact_ranges<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, next: impl Fn(T) -> T) {
    ranges.sort_unstable();
    let mut written = 0;
    for read in 0..ranges.len() {
        let (start, end) = ranges[read];
        if written != 0 && start <= next(ranges[written - 1].1) {
            let previous = &mut ranges[written - 1].1;
            *previous = (*previous).max(end);
        } else {
            ranges[written] = (start, end);
            written += 1;
        }
    }
    ranges.truncate(written);
    ranges.shrink_to_fit();
}

fn contains_range<T: Copy + Ord>(ranges: &[(T, T)], address: T) -> bool {
    let Some((&(first, end), rest)) = ranges.split_first() else { return false };
    if address <= end {
        return address >= first;
    }
    let Some((&(last, end), middle)) = rest.split_last() else { return false };
    if address >= last {
        return address <= end;
    }
    let next = middle.partition_point(|(start, _)| *start <= address);
    next != 0 && address <= middle[next - 1].1
}

pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
        }
    }
}

// ---------------------------------------------------------------------------
// GeoSite database (text YAML and protobuf `.dat`)
// ---------------------------------------------------------------------------

/// A geosite entry: domain patterns plus the attribute keys used by
/// `GEOSITE,list@attr`.
#[derive(Debug, Clone, Default)]
pub struct GeoSiteEntry {
    pub patterns: Vec<(DomainPattern, Vec<String>)>,
    // Literal names without attributes share one allocation. Both indexes
    // sort their ranges by name so live matchers can search the shared entry.
    names: String,
    exact: Vec<Range<usize>>,
    suffix: Vec<Range<usize>>,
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

    fn is_empty(&self) -> bool {
        self.names.is_empty() && self.patterns.is_empty()
    }

    fn matches(&self, host: &str) -> bool {
        let contains = |index: &[Range<usize>], name: &str| {
            index.binary_search_by(|span| self.names[span.clone()].cmp(name)).is_ok()
        };
        contains(&self.exact, host)
            || (!self.suffix.is_empty()
                && std::iter::once(host)
                    .chain(host.match_indices('.').map(|(dot, _)| &host[dot + 1..]))
                    .any(|suffix| contains(&self.suffix, suffix)))
            || self.patterns.iter().any(|(pattern, _)| pattern.matches(host))
    }

    fn append_to(&self, set: &mut DomainSet) {
        for span in &self.exact {
            set.insert(DomainPattern::Exact(self.names[span.clone()].to_owned()));
        }
        for span in &self.suffix {
            set.insert(DomainPattern::SuffixAndExact(self.names[span.clone()].to_owned()));
        }
        for (pattern, _) in &self.patterns {
            set.insert(pattern.clone());
        }
    }
}

#[derive(Debug)]
enum GeoSiteMatcher {
    Lists(Vec<Arc<GeoSiteEntry>>),
    Filtered(DomainSet),
}

impl GeoSiteMatcher {
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Lists(entries) => entries.iter().any(|entry| entry.matches(host)),
            Self::Filtered(set) => set.matches(host),
        }
    }
}

/// `GeoSite.dat` entries keyed by `(list, tag)`; text databases keep their tag
/// names, protobuf entries use the empty tag (the pinned file has no tags).
#[derive(Debug, Clone, Default)]
pub struct GeoSiteDatabase {
    entries: Arc<BTreeMap<(String, String), Arc<GeoSiteEntry>>>,
    source: Option<Arc<DatSource>>,
}

impl GeoSiteDatabase {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn merge_dat(&mut self, bytes: &[u8]) -> Result<(), ConfigError> {
        self.merge_selected_dat(bytes, bytes.len() as u64, None)
    }

    fn merge_selected_dat(
        &mut self,
        input: impl Read,
        len: u64,
        lists: Option<&BTreeSet<String>>,
    ) -> Result<(), ConfigError> {
        self.source = None;
        let entries = Arc::make_mut(&mut self.entries);
        let mut found = 0usize;
        visit_dat_records(input, len, "GeoSite.dat", |site| {
            let mut code = String::new();
            ProtoReader::new(site).visit_fields(|field, wire, value| {
                if (field, wire) == (1, 2) {
                    code = String::from_utf8_lossy(value).to_ascii_lowercase();
                }
                Ok(())
            })
            .map_err(|e| ConfigError::Unsupported(format!("GeoSite.dat is not readable: {e}")))?;
            if code.is_empty() {
                return Ok(());
            }
            found += 1;
            if lists.is_some_and(|lists| !lists.contains(&code)) {
                return Ok(());
            }
            let mut slot = entries.entry((code.clone(), String::new()));
            let mut new_entry = GeoSiteEntry::default();
            let entry = match &mut slot {
                std::collections::btree_map::Entry::Vacant(_) => &mut new_entry,
                std::collections::btree_map::Entry::Occupied(slot) => Arc::make_mut(slot.get_mut()),
            };
            ProtoReader::new(site).visit_fields(|field, wire, domain| {
                if (field, wire) != (2, 2) {
                    return Ok(());
                }
                let reader = ProtoReader::new(domain);
                let mut kind = 0u64;
                let mut text = std::borrow::Cow::Borrowed("");
                let mut attrs = Vec::new();
                reader
                    .visit_fields(|field, wire, value| {
                        match (field, wire) {
                            (1, 0) => kind = read_varint(value).unwrap_or(0),
                            (2, 2) => text = String::from_utf8_lossy(value),
                            (3, 2) => {
                                let attr = ProtoReader::new(value);
                                let mut key = String::new();
                                attr.visit_fields(|field, wire, value| {
                                    if field == 1 && wire == 2 {
                                        key = String::from_utf8_lossy(value).to_string();
                                    }
                                    Ok(())
                                })
                                .map_err(|e| {
                                    ConfigError::Unsupported(format!(
                                        "GeoSite.dat attribute is not readable: {e}"
                                    ))
                                })?;
                                if !key.is_empty() {
                                    attrs.push(key);
                                }
                            }
                            _ => {}
                        }
                        Ok(())
                    })
                    .map_err(|e| {
                        ConfigError::Unsupported(format!("GeoSite.dat is not readable: {e}"))
                    })?;
                if text.is_empty() {
                    return Ok(());
                }
                if attrs.is_empty() && matches!(kind, 2 | 3) {
                    entry.push_literal(&text, kind == 2);
                    return Ok(());
                }
                let pattern = match kind {
                    0 => DomainPattern::Substring(text.into_owned()),
                    1 => {
                        // Mihomo compiles geosite regex entries with Go's
                        // regexp; the Rust engine rejects look-around and
                        // backreferences at load instead of never matching.
                        let regex = strict_regex(&text).map_err(|e| {
                            ConfigError::Unsupported(format!(
                                "GeoSite.dat {code} regex {text:?}: {e}"
                            ))
                        })?;
                        DomainPattern::Regex(regex)
                    }
                    2 => DomainPattern::SuffixAndExact(text.to_ascii_lowercase()),
                    3 => DomainPattern::Exact(text.to_ascii_lowercase()),
                    other => {
                        return Err(ConfigError::Unsupported(format!(
                            "GeoSite.dat {code} domain type {other}"
                        )))
                    }
                };
                entry.patterns.push((pattern, attrs));
                Ok(())
            })
            .map_err(|e| ConfigError::Unsupported(format!("GeoSite.dat is not readable: {e}")))?;
            entry.sort_literals();
            if let std::collections::btree_map::Entry::Vacant(slot) = slot {
                if !new_entry.is_empty() {
                    slot.insert(Arc::new(new_entry));
                }
            }
            Ok(())
        })?;
        if found == 0 {
            return Err(ConfigError::Unsupported(
                "GeoSite.dat contains no lists".to_string(),
            ));
        }
        Ok(())
    }

    /// Resolve `list`, `list/tag`, `!list` and `list@attr` into one matcher.
    pub fn matcher(&self, value: &str) -> Result<(DomainSet, bool), ConfigError> {
        let (matcher, negate) = self.compile_matcher(value)?;
        let set = match matcher {
            GeoSiteMatcher::Lists(entries) => {
                let mut set = DomainSet::default();
                for entry in entries {
                    entry.append_to(&mut set);
                }
                set
            }
            GeoSiteMatcher::Filtered(set) => set,
        };
        Ok((set, negate))
    }

    fn compile_matcher(&self, value: &str) -> Result<(GeoSiteMatcher, bool), ConfigError> {
        let mut text = value.trim();
        let negate = text.starts_with('!');
        if negate {
            text = &text[1..];
        }
        let (list, attrs) = match text.split_once('@') {
            Some((list, attrs)) => (
                list,
                attrs
                    .split([',', '@'])
                    .map(|a| a.trim().to_ascii_lowercase())
                    .filter(|a| !a.is_empty())
                    .collect::<Vec<_>>(),
            ),
            None => (text, Vec::new()),
        };
        let list = list.trim().to_ascii_lowercase();
        let (key, tag) = list.split_once('/').map_or((list.as_str(), None), |(k, t)| (k, Some(t)));
        let entries: Vec<_> = self.entries.iter()
            .filter(|((name, entry_tag), _)| name == key && tag.is_none_or(|tag| tag == entry_tag))
            .map(|(_, entry)| entry.clone())
            .collect();
        let missing = || ConfigError::Unsupported(format!(
            "GEOSITE list '{value}' has no matching entry in the loaded database"
        ));
        if attrs.is_empty() {
            if entries.iter().all(|entry| entry.is_empty()) {
                return Err(missing());
            }
            return Ok((GeoSiteMatcher::Lists(entries), negate));
        }
        if entries.is_empty() {
            return Err(missing());
        }
        let mut set = DomainSet::default();
        for entry in entries {
            for (pattern, keys) in &entry.patterns {
                if attrs.iter().all(|wanted| keys.iter().any(|key| key.eq_ignore_ascii_case(wanted))) {
                    set.insert(pattern.clone());
                }
            }
        }
        if set.is_empty() {
            tracing::warn!(value, "GEOSITE attribute selector matched no domains");
        }
        Ok((GeoSiteMatcher::Filtered(set), negate))
    }

    // -- the text database kept for tests and small offline fixtures --------

    pub fn merge_yaml(&mut self, yaml: &str) -> Result<(), ConfigError> {
        let documents = serde_yaml::Deserializer::from_str(yaml)
            .map(serde_yaml::Value::deserialize)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                ConfigError::Unsupported(format!("geosite database not readable by this kernel: {e}"))
            })?;
        let mut raw = Vec::new();
        for document in documents {
            match document {
                serde_yaml::Value::Sequence(items) => {
                    for item in items {
                        raw.push(serde_yaml::from_value::<RawGeoSite>(item).map_err(|e| {
                            ConfigError::Unsupported(format!(
                                "geosite database not readable by this kernel: {e}"
                            ))
                        })?);
                    }
                }
                serde_yaml::Value::Null => {}
                other => {
                    let site: RawGeoSite = serde_yaml::from_value(other).map_err(|e| {
                        ConfigError::Unsupported(format!(
                            "geosite database not readable by this kernel: {e}"
                        ))
                    })?;
                    if site.key.is_empty()
                        || site
                            .key
                            .chars()
                            .any(|c| c.is_whitespace() || c == '/' || c == '.' || c == ',')
                    {
                        return Err(ConfigError::Unsupported(format!(
                            "geosite key '{}' (only plain names selectable by GEOSITE,<key> are implemented)",
                            site.key
                        )));
                    }
                    raw.push(site)
                }
            }
        }
        self.source = None;
        let entries = Arc::make_mut(&mut self.entries);
        for site in raw {
            for tag in site.tags {
                let entry = entries
                    .entry((site.key.to_ascii_lowercase(), tag.name.to_ascii_lowercase()))
                    .or_default();
                let entry = Arc::make_mut(entry);
                for rule in tag.rules {
                    if !rule.unknown.is_empty() {
                        return Err(ConfigError::Unsupported(format!(
                            "geosite {}/{} rule fields {:?} (only domain, sub_domain and domain_keyword are implemented)",
                            site.key, tag.name, rule.unknown
                        )));
                    }
                    if rule.domain.is_empty()
                        && rule.sub_domain.is_empty()
                        && rule.domain_keyword.is_empty()
                    {
                        return Err(ConfigError::Unsupported(format!(
                            "geosite {}/{} uses a regex/other rule type",
                            site.key, tag.name
                        )));
                    }
                    for domain in rule.domain {
                        entry
                            .patterns
                            .push((DomainPattern::Exact(domain.to_ascii_lowercase()), Vec::new()));
                    }
                    for suffix in rule.sub_domain {
                        let suffix = suffix.trim_start_matches("*.");
                        if suffix.contains('*') {
                            return Err(ConfigError::Unsupported(format!(
                                "geosite {}/{} sub_domain pattern '{suffix}' (only literal and a single leading '*.' wildcard are implemented)",
                                site.key, tag.name
                            )));
                        }
                        entry.patterns.push((
                            DomainPattern::SuffixAndExact(suffix.to_ascii_lowercase()),
                            Vec::new(),
                        ));
                    }
                    for keyword in rule.domain_keyword {
                        entry.patterns.push((
                            DomainPattern::Substring(keyword.to_ascii_lowercase()),
                            Vec::new(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Load `GeoSite.dat`, or `<key>.yaml` files, for the requested keys.
    pub fn load_from_dir(
        dir: &Path,
        keys: &std::collections::BTreeSet<String>,
    ) -> Result<Self, ConfigError> {
        if let Some(path) = find_case_insensitive(dir, &["GeoSite.dat"]) {
            let selected = (!keys.is_empty()).then_some(keys);
            let mut db = Self::read_dat(&path, selected, None)?;
            db.add_local_lists(dir, keys)?;
            db.validate_keys(keys, &path)?;
            return Ok(db);
        }
        Self::load_text(dir, keys)
    }

    fn read_dat(path: &Path, keys: Option<&BTreeSet<String>>, previous: Option<&Self>) -> Result<Self, ConfigError> {
        let lists = keys.into_iter().flatten().map(|key| site_list_name(key).to_ascii_lowercase()).collect();
        let previous = previous.and_then(|db| db.source.as_ref().map(|source| (db, source)));
        let (mut db, source) = read_dat(path, lists, previous, |input, len, lists| {
            let mut db = Self::default();
            db.merge_selected_dat(input, len, (!lists.is_empty()).then_some(lists))?;
            Ok(db)
        })?;
        db.source = Some(source);
        Ok(db)
    }

    fn validate_keys(&self, keys: &std::collections::BTreeSet<String>, path: &Path) -> Result<(), ConfigError> {
        for key in keys {
            if !self.has_list(key) {
                return Err(ConfigError::Unsupported(format!(
                    "geosite database {} does not contain key '{key}'", path.display()
                )));
            }
        }
        Ok(())
    }

    fn has_list(&self, key: &str) -> bool {
        let list = site_list_name(key).to_ascii_lowercase();
        self.entries.keys().any(|(candidate, _)| candidate == &list)
    }

    fn add_local_lists(&mut self, dir: &Path, keys: &BTreeSet<String>) -> Result<(), ConfigError> {
        let paths: BTreeSet<_> = keys.iter().filter(|key| !self.has_list(key))
            .filter_map(|key| site_text_path(dir, key)).collect();
        let extra = Self::load_text_files(paths)?;
        if !extra.is_empty() {
            self.source = None;
            extend_catalog(&mut self.entries, extra.entries);
        }
        Ok(())
    }

    fn load_text(dir: &Path, keys: &std::collections::BTreeSet<String>) -> Result<Self, ConfigError> {
        let paths = keys.iter().map(|key| {
            site_text_path(dir, key).ok_or_else(|| ConfigError::Unsupported(format!(
                "GEOSITE database '{key}' not found in {} (looked for GeoSite.dat, {key}, {key}.yaml)", dir.display()
            )))
        }).collect::<Result<BTreeSet<_>, _>>()?;
        Self::load_text_files(paths)
    }

    fn load_text_files(paths: BTreeSet<std::path::PathBuf>) -> Result<Self, ConfigError> {
        let mut db = GeoSiteDatabase::default();
        for path in paths {
            let text = std::fs::read_to_string(&path).map_err(|e| {
                ConfigError::Unsupported(format!("cannot read {}: {e}", path.display()))
            })?;
            db.merge_yaml(&text)?;
        }
        Ok(db)
    }
}

fn site_list_name(key: &str) -> &str {
    key.trim_start_matches('!').split(['/', '@']).next().unwrap_or_default()
}

fn site_text_path(dir: &Path, key: &str) -> Option<std::path::PathBuf> {
    let name = site_list_name(key);
    if matches!(name, "" | "." | "..") || name.contains(['\\', ':']) {
        return None;
    }
    [dir.join(name), dir.join(format!("{name}.yaml")), dir.join(format!("{name}.json"))]
        .into_iter().find(|path| path.is_file())
}

#[derive(serde::Deserialize)]
struct RawGeoSite {
    key: String,
    tags: Vec<RawGeoSiteTag>,
}

#[derive(serde::Deserialize)]
struct RawGeoSiteTag {
    name: String,
    #[serde(default)]
    rules: Vec<RawGeoSiteRule>,
}

#[derive(serde::Deserialize)]
struct RawGeoSiteRule {
    #[serde(default)]
    domain: Vec<String>,
    #[serde(default)]
    sub_domain: Vec<String>,
    #[serde(default)]
    domain_keyword: Vec<String>,
    #[serde(flatten)]
    unknown: BTreeMap<String, serde_yaml::Value>,
}

// ---------------------------------------------------------------------------
// GeoIP `.dat`
// ---------------------------------------------------------------------------

/// `GeoIP.dat` entries keyed by lowercase country code.
#[derive(Debug, Clone, Default)]
pub struct GeoIpDatabase {
    entries: Arc<BTreeMap<String, Arc<GeoIpRanges>>>,
    source: Option<Arc<DatSource>>,
}

impl GeoIpDatabase {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn merge_dat(&mut self, bytes: &[u8]) -> Result<(), ConfigError> {
        self.merge_selected_dat(bytes, bytes.len() as u64, |_| true)
    }

    fn merge_selected_dat(
        &mut self,
        input: impl Read,
        len: u64,
        include_country: impl Fn(&str) -> bool,
    ) -> Result<(), ConfigError> {
        let mut additions = BTreeMap::<String, GeoIpRanges>::new();
        let mut found = 0usize;
        visit_dat_records(input, len, "GeoIP.dat", |entry| {
            let mut code = String::new();
            ProtoReader::new(entry)
                .visit_fields(|field, wire, value| {
                    if (field, wire) == (1, 2) {
                        code = String::from_utf8_lossy(value).to_ascii_lowercase();
                    }
                    Ok(())
                })
                .map_err(|e| {
                    ConfigError::Unsupported(format!("GeoIP.dat is not readable: {e}"))
                })?;
            if code.is_empty() {
                return Ok(());
            }
            found += 1;
            if !include_country(&code) {
                return Ok(());
            }
            let parsed = additions.entry(code.clone()).or_default();
            ProtoReader::new(entry).visit_fields(|field, wire, cidr| {
                if (field, wire) != (2, 2) {
                    return Ok(());
                }
                let mut ip: &[u8] = &[];
                let mut prefix = 0u64;
                ProtoReader::new(cidr)
                    .visit_fields(|field, wire, value| {
                        match (field, wire) {
                            (1, 2) => ip = value,
                            (2, 0) => prefix = read_varint(value).unwrap_or(0),
                            _ => {}
                        }
                        Ok(())
                    })
                    .map_err(|e| {
                        ConfigError::Unsupported(format!("GeoIP.dat CIDR is not readable: {e}"))
                    })?;
                let addr: IpAddr = match ip.len() {
                    4 => IpAddr::from(<[u8; 4]>::try_from(ip).expect("4 bytes")),
                    16 => IpAddr::from(<[u8; 16]>::try_from(ip).expect("16 bytes")),
                    other => {
                        return Err(ConfigError::Unsupported(format!(
                            "GeoIP.dat {code} CIDR has {other}-byte address"
                        )))
                    }
                };
                let prefix = u8::try_from(prefix).map_err(|_| {
                    ConfigError::Unsupported(format!("GeoIP.dat {code} CIDR prefix {prefix} is out of range"))
                })?;
                let net = IpNet::new(addr, prefix).map_err(|e| {
                    ConfigError::Unsupported(format!("GeoIP.dat {code} CIDR: {e}"))
                })?;
                parsed.insert(net);
                Ok(())
            })
            .map_err(|e| ConfigError::Unsupported(format!("GeoIP.dat is not readable: {e}")))?;
            Ok(())
        })?;
        if found == 0 {
            return Err(ConfigError::Unsupported(
                "GeoIP.dat contains no countries".to_string(),
            ));
        }
        if !additions.is_empty() {
            self.source = None;
            let entries = Arc::make_mut(&mut self.entries);
            for (code, mut ranges) in additions {
                match entries.entry(code) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        ranges.compact();
                        entry.insert(Arc::new(ranges));
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        let index = Arc::make_mut(entry.get_mut());
                        index.extend(ranges);
                        index.compact();
                    }
                }
            }
        }
        Ok(())
    }

    fn read_dat(path: &Path, keys: BTreeSet<String>, previous: Option<&Self>) -> Result<Self, ConfigError> {
        let previous = previous.and_then(|db| db.source.as_ref().map(|source| (db, source)));
        let (mut db, source) = read_dat(path, keys, previous, |input, len, keys| {
            let mut db = Self::default();
            db.merge_selected_dat(input, len, |key| keys.is_empty() || keys.contains(key))?;
            Ok(db)
        })?;
        db.source = Some(source);
        Ok(db)
    }

    pub fn matcher(&self, country: &str) -> Result<GeoIpMatcher, ConfigError> {
        let mut name = country.trim().to_ascii_lowercase();
        let negate = name.starts_with('!');
        if negate {
            name = name[1..].to_string();
        }
        if name == "lan" {
            return Ok(if negate {
                GeoIpMatcher::NotLan
            } else {
                GeoIpMatcher::Lan
            });
        }
        self.listed_matcher(country, &name, negate)
    }

    fn listed_matcher(&self, country: &str, name: &str, negate: bool) -> Result<GeoIpMatcher, ConfigError> {
        let ranges = self.entries.get(name).ok_or_else(|| {
            ConfigError::Unsupported(format!(
                "GEOIP country '{country}' is not present in GeoIP.dat"
            ))
        })?;
        Ok(GeoIpMatcher::Nets {
            ranges: ranges.clone(),
            negate,
        })
    }
}

// ---------------------------------------------------------------------------
// A tiny protobuf reader for the geodata messages above
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct DatSource {
    keys: BTreeSet<String>,
    len: u64,
    digest: blake3::Hash,
}

fn read_dat<T: Clone>(
    path: &Path,
    keys: BTreeSet<String>,
    previous: Option<(&T, &Arc<DatSource>)>,
    decode: impl FnOnce(&mut dyn Read, u64, &BTreeSet<String>) -> Result<T, ConfigError>,
) -> Result<(T, Arc<DatSource>), ConfigError> {
    let unreadable = |err| ConfigError::Unsupported(format!("cannot read {}: {err}", path.display()));
    let file = File::open(path).map_err(unreadable)?;
    let len = file.metadata().map_err(unreadable)?.len();
    let mut input = BufReader::new(file);
    if let Some((db, source)) = previous.filter(|(_, source)| source.len == len && source.keys == keys) {
        let mut digest = blake3::Hasher::new();
        let counted = io::copy(&mut input, &mut digest).map_err(unreadable)?;
        if counted == len && digest.finalize() == source.digest {
            return Ok((db.clone(), source.clone()));
        }
        input.rewind().map_err(unreadable)?;
    }
    // Compute the proof from the bytes handed to the parser on this descriptor.
    let mut reader = DatReader { input, digest: blake3::Hasher::new() };
    let value = decode(&mut reader, len, &keys)?;
    let source = Arc::new(DatSource { keys, len, digest: reader.digest.finalize() });
    Ok((value, source))
}

struct DatReader {
    input: BufReader<File>,
    digest: blake3::Hasher,
}

impl Read for DatReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.input.read(output)?;
        self.digest.update(&output[..count]);
        Ok(count)
    }
}

/// Walk the outer list without copying the whole database to the heap. One
/// buffer stays available for the next site/country, and nested fields borrow it.
fn visit_dat_records(
    input: impl Read,
    len: u64,
    name: &str,
    mut visit: impl FnMut(&[u8]) -> Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    let unreadable = |err| ConfigError::Unsupported(format!("{name} is not readable: {err}"));
    let mut input = input.take(len);
    let mut record = Vec::new();
    while input.limit() != 0 {
        let key = read_stream_varint(&mut input).map_err(unreadable)?;
        let wire = key & 7;
        let size = match wire {
            0 => {
                read_stream_varint(&mut input).map_err(unreadable)?;
                continue;
            }
            1 => 8,
            2 => read_stream_varint(&mut input).map_err(unreadable)?,
            5 => 4,
            _ => return Err(ConfigError::Unsupported(format!("{name} has unsupported protobuf wire type {wire}"))),
        };
        if size > input.limit() {
            return Err(unreadable(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated protobuf field")));
        }
        if key == 10 {
            let size = usize::try_from(size)
                .map_err(|_| ConfigError::Unsupported(format!("{name} record is too large")))?;
            if record.len() < size {
                record.resize(size, 0);
            }
            let record = &mut record[..size];
            input.read_exact(record).map_err(unreadable)?;
            visit(record)?;
        } else {
            let skipped = io::copy(&mut input.by_ref().take(size), &mut io::sink()).map_err(unreadable)?;
            if skipped != size {
                return Err(unreadable(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated protobuf field")));
            }
        }
    }
    Ok(())
}

fn read_stream_varint(input: &mut impl Read) -> io::Result<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let mut byte = [0];
        input.read_exact(&mut byte)?;
        let byte = byte[0];
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "varint is too long"))
}

struct ProtoReader<'a> {
    data: &'a [u8],
}

impl<'a> ProtoReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        ProtoReader { data }
    }

    /// Walk message fields, calling `visit(field, wire, value)`.
    /// `value` is the raw field bytes for wire type 2 and the raw varint bytes
    /// for wire type 0.
    fn visit_fields<F>(self, mut visit: F) -> Result<(), String>
    where
        F: FnMut(u64, u8, &'a [u8]) -> Result<(), ConfigError>,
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
                    usize::try_from(len).ok().and_then(|len| at.checked_add(len))
                        .ok_or_else(|| "truncated length-delimited field".to_string())?
                }
                5 => at + 4,
                other => return Err(format!("unsupported protobuf wire type {other}")),
            };
            let value = self.data.get(at..end).ok_or_else(|| "truncated protobuf field".to_string())?;
            visit(field, wire, value).map_err(|e| e.to_string())?;
            at = end;
        }
        Ok(())
    }
}

fn read_varint(bytes: &[u8]) -> Result<u64, String> {
    read_varint_at(bytes, 0).map(|(value, _)| value)
}

fn read_varint_at(bytes: &[u8], at: usize) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (index, byte) in bytes[at..].iter().enumerate() {
        if index >= 10 {
            return Err("varint is too long".to_string());
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
        shift += 7;
    }
    Err("truncated varint".to_string())
}

/// Compile a geosite regex with Rust's `regex` (case-sensitive, like the
/// pinned engine's `regexp.Compile`). Rust-only syntax gaps are errors.
fn strict_regex(pattern: &str) -> Result<regex::Regex, String> {
    regex::Regex::new(pattern).map_err(|e| format!("{e}"))
}

// ---------------------------------------------------------------------------
// MaxMind DB reader
// ---------------------------------------------------------------------------

const MMDB_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MMDB_MAX_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub enum MmdbValue {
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
            MmdbValue::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            MmdbValue::UInt(value) => Some(*value),
            MmdbValue::Int(value) => u64::try_from(*value).ok(),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&MmdbValue> {
        match self {
            MmdbValue::Map(map) => map.get(key),
            _ => None,
        }
    }
}

impl fmt::Display for MmdbValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MmdbValue::String(value) => write!(f, "{value}"),
            MmdbValue::UInt(value) => write!(f, "{value}"),
            MmdbValue::Int(value) => write!(f, "{value}"),
            MmdbValue::Double(value) => write!(f, "{value}"),
            MmdbValue::Bool(value) => write!(f, "{value}"),
            other => write!(f, "{other:?}"),
        }
    }
}

#[derive(Debug, Clone)]
enum MmdbStorage {
    Memory(Arc<Vec<u8>>),
    File { file: Arc<File>, len: usize },
}

impl MmdbStorage {
    fn len(&self) -> usize {
        match self {
            Self::Memory(bytes) => bytes.len(),
            Self::File { len, .. } => *len,
        }
    }
}

const MMDB_READ_PAGE: usize = 4096;

/// A small window caches nearby tree nodes and data values for one lookup.
/// Holding the open file also keeps existing matchers on their original
/// database when the host installs an update by renaming a replacement.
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
            .filter(|end| *end <= file_len)
            .ok_or_else(|| format!("MMDB value is truncated at {at} (len {file_len})"))?;
        let file = match self.storage {
            MmdbStorage::Memory(bytes) => return Ok(&bytes[at..end]),
            MmdbStorage::File { file, .. } => file,
        };
        if size == 0 {
            return Ok(&[]);
        }
        let read_at = |target: &mut [u8], offset: usize| {
            read_file_at(file, target, offset as u64)
                .map_err(|error| format!("cannot read MMDB at offset {offset}: {error}"))
        };
        if size > MMDB_READ_PAGE {
            self.large_value.resize(size, 0);
            read_at(&mut self.large_value, at)?;
            return Ok(&self.large_value);
        }
        if at < self.page_start || end > self.page_end {
            let aligned = at - at % MMDB_READ_PAGE;
            let start = aligned.max(end.saturating_sub(MMDB_READ_PAGE));
            let len = (file_len - start).min(MMDB_READ_PAGE);
            read_at(&mut self.page[..len], start)?;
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
        Err("missing MaxMind DB metadata marker".to_string())
    }
}

#[cfg(unix)]
pub(crate) fn read_file_at(file: &File, out: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(out, offset)
}

#[cfg(windows)]
pub(crate) fn read_file_at(file: &File, mut out: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !out.is_empty() {
        match file.seek_read(out, offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => {
                out = &mut out[read..];
                offset += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// A parsed MaxMind DB file (format version 2).
#[derive(Debug, Clone)]
pub struct Mmdb {
    storage: MmdbStorage,
    database_type: String,
    ip_version: u8,
    node_count: u64,
    record_size: u8,
    tree_size: usize,
    data_start: usize,
    ipv4_start: u64,
}

impl Mmdb {
    pub fn open(path: &Path) -> Result<Mmdb, ConfigError> {
        let read_error = |e| {
            ConfigError::Unsupported(format!("cannot read {}: {e}", path.display()))
        };
        let file = File::open(path).map_err(read_error)?;
        let len = usize::try_from(file.metadata().map_err(read_error)?.len())
            .map_err(|_| ConfigError::Unsupported(format!("MMDB {} is too large", path.display())))?;
        Mmdb::from_storage(MmdbStorage::File {
            file: Arc::new(file),
            len,
        })
            .map_err(|e| ConfigError::Unsupported(format!("{}: {e}", path.display())))
    }

    pub fn parse(bytes: Vec<u8>) -> Result<Mmdb, String> {
        Mmdb::from_storage(MmdbStorage::Memory(Arc::new(bytes)))
    }

    fn from_storage(storage: MmdbStorage) -> Result<Mmdb, String> {
        let mut reader = MmdbReader::new(&storage);
        let marker = reader.metadata_marker()?;
        let at = marker + MMDB_MARKER.len();
        // First pass: no data-section base is known yet. This is enough to
        // read `node_count`/`record_size`; real files keep metadata pointers
        // (when any) inside the data section, so decode again below.
        let (metadata, end) = decode_value(&mut reader, at, 0, 0)?;
        if end != storage.len() {
            return Err(format!(
                "{} trailing bytes after MMDB metadata",
                storage.len().saturating_sub(end)
            ));
        }
        let node_count = metadata
            .get("node_count")
            .and_then(MmdbValue::as_u64)
            .ok_or_else(|| "MMDB metadata has no node_count".to_string())?;
        let record_size = metadata
            .get("record_size")
            .and_then(MmdbValue::as_u64)
            .ok_or_else(|| "MMDB metadata has no record_size".to_string())?;
        let record_size = match record_size {
            16 | 24 | 28 | 32 => record_size as u8,
            other => return Err(format!("MMDB record_size {other} is not supported")),
        };
        let ip_version = metadata
            .get("ip_version")
            .and_then(MmdbValue::as_u64)
            .unwrap_or(4) as u8;
        let database_type = metadata
            .get("database_type")
            .and_then(MmdbValue::as_str)
            .unwrap_or("")
            .to_string();
        let tree_size = node_count
            .checked_mul(u64::from(record_size) / 4)
            .and_then(|size| usize::try_from(size).ok())
            .ok_or_else(|| "MMDB tree size overflows".to_string())?;
        let data_start = tree_size
            .checked_add(16)
            .filter(|start| *start <= storage.len())
            .ok_or_else(|| "MMDB tree does not fit in the file".to_string())?;
        if marker < data_start {
            return Err("MMDB metadata marker is inside the search tree".to_string());
        }
        // Second pass resolves metadata pointers against the data section.
        let (metadata, _) = decode_value(&mut reader, at, data_start, 0)?;
        if metadata.get("node_count").and_then(MmdbValue::as_u64) != Some(node_count) {
            return Err("MMDB metadata is inconsistent between passes".to_string());
        }
        let mut db = Mmdb {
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

    pub fn database_type(&self) -> &str {
        &self.database_type
    }

    /// Country shapes the reader can decode. An unknown type is rejected at
    /// rule load instead of silently never matching.
    pub fn supports_country(&self) -> bool {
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

    pub fn supports_asn(&self) -> bool {
        matches!(
            self.database_type.as_str(),
            "" | "GeoLite2-ASN"
                | "DBIP-ASN-Lite (compat=GeoLite2-ASN)"
                | "ipinfo generic_asn_free.mmdb"
        )
    }

    pub fn lookup(&self, ip: IpAddr) -> Result<Option<MmdbValue>, String> {
        let mut reader = MmdbReader::new(&self.storage);
        // In a v6 database, IPv4 addresses live below 96 zero bits.
        let mapped_v4 = matches!((self.ip_version, ip), (6, IpAddr::V4(_)));
        let raw = match ip {
            IpAddr::V4(ip) => u32::from(ip) as u128,
            IpAddr::V6(ip) => u128::from(ip),
        };
        let (total, mut node) = if mapped_v4 {
            (32u32, self.ipv4_start)
        } else if ip.is_ipv4() {
            (32, 0)
        } else {
            (128, 0)
        };
        for bit in (0..total).rev() {
            let record = self.read_record(&mut reader, node, (raw >> bit) & 1 == 1)?;
            if record == self.node_count {
                return Ok(None);
            }
            if record > self.node_count {
                let offset = record
                    .checked_sub(self.node_count)
                    .and_then(|delta| usize::try_from(delta).ok())
                    .and_then(|delta| delta.checked_add(self.tree_size))
                    .ok_or_else(|| "MMDB data pointer is invalid".to_string())?;
                if offset >= self.storage.len() {
                    return Err("MMDB data pointer is outside the file".to_string());
                }
                let (value, _) = decode_value(&mut reader, offset, self.data_start, 0)?;
                return Ok(Some(value));
            }
            node = record;
        }
        Ok(None)
    }

    fn read_record(&self, reader: &mut MmdbReader<'_>, node: u64, right: bool) -> Result<u64, String> {
        if node >= self.node_count {
            return Err("MMDB node index is outside the tree".to_string());
        }
        let record_bytes = usize::from(self.record_size) / 4;
        let base = usize::try_from(node)
            .ok()
            .and_then(|node| node.checked_mul(record_bytes))
            .ok_or_else(|| "MMDB node offset overflows".to_string())?;
        let half = record_bytes / 2;
        let all = reader.read(base, record_bytes)?;
        let bytes = if right { &all[half..half * 2] } else { &all[..half] };
        let value = match self.record_size {
            16 => u64::from(u16::from_be_bytes([bytes[0], bytes[1]])),
            24 => u64::from(bytes[0]) << 16 | u64::from(bytes[1]) << 8 | u64::from(bytes[2]),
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
            32 => u64::from(u32::from_be_bytes(
                bytes.try_into().expect("4 bytes"),
            )),
            other => return Err(format!("MMDB record_size {other} is not supported")),
        };
        Ok(value)
    }

    /// Metadata may carry `ipv4_start_node`; older files require walking 96
    /// zero bits from the root. Both shapes are accepted.
    fn find_ipv4_start(&self) -> Result<u64, String> {
        if self.ip_version != 6 {
            return Ok(0);
        }
        let mut reader = MmdbReader::new(&self.storage);
        let mut node = 0u64;
        for _ in 0..96 {
            let record = self.read_record(&mut reader, node, false)?;
            if record >= self.node_count {
                return Ok(0);
            }
            node = record;
        }
        Ok(node)
    }

    pub fn country_codes(&self, ip: IpAddr) -> Vec<String> {
        let Ok(Some(value)) = self.lookup(ip) else {
            return Vec::new();
        };
        match self.database_type.as_str() {
            "Meta-geoip0" => match value {
                MmdbValue::String(value) => vec![value.to_ascii_lowercase()],
                MmdbValue::Array(items) => items
                    .iter()
                    .filter_map(MmdbValue::as_str)
                    .map(|item| item.to_ascii_lowercase())
                    .collect(),
                _ => Vec::new(),
            },
            "sing-geoip" => value
                .as_str()
                .map(|value| vec![value.to_ascii_lowercase()])
                .unwrap_or_default(),
            _ => value
                .get("country")
                .and_then(|country| country.get("iso_code"))
                .and_then(MmdbValue::as_str)
                .map(|code| vec![code.to_ascii_lowercase()])
                .unwrap_or_default(),
        }
    }

    pub fn asn(&self, ip: IpAddr) -> (String, String) {
        let Ok(Some(value)) = self.lookup(ip) else {
            return (String::new(), String::new());
        };
        match self.database_type.as_str() {
            "GeoLite2-ASN" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" => (
                value
                    .get("autonomous_system_number")
                    .and_then(MmdbValue::as_u64)
                    .map(|number| number.to_string())
                    .unwrap_or_default(),
                value
                    .get("autonomous_system_organization")
                    .and_then(MmdbValue::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
            "ipinfo generic_asn_free.mmdb" => {
                let asn = value
                    .get("asn")
                    .and_then(MmdbValue::as_str)
                    .unwrap_or("")
                    .trim_start_matches("AS")
                    .to_string();
                let name = value
                    .get("name")
                    .and_then(MmdbValue::as_str)
                    .unwrap_or("")
                    .to_string();
                (asn, name)
            }
            _ => (String::new(), String::new()),
        }
    }
}

/// Decode one MaxMind DB data value at `at`. Pointers are resolved against the
/// data section, or the temporary base used to parse metadata.
fn decode_value(
    reader: &mut MmdbReader<'_>,
    at: usize,
    pointer_base: usize,
    depth: usize,
) -> Result<(MmdbValue, usize), String> {
    if depth > MMDB_MAX_DEPTH {
        return Err("MMDB value nesting is too deep".to_string());
    }
    let control = reader.read(at, 1)?[0];
    let mut position = at + 1;
    let mut kind = control >> 5;
    if kind == 0 {
        kind = reader.read(position, 1)?[0]
            .checked_add(7)
            .ok_or_else(|| "MMDB extended type is invalid".to_string())?;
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
            // Pointers are relative to the data section, not the file start.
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
                .and_then(|pointed| pointed.checked_add(pointer_base))
                .ok_or_else(|| "MMDB pointer overflows".to_string())?;
            if target >= reader.storage.len() {
                return Err("MMDB pointer is outside the data section".to_string());
            }
            let (value, _) = decode_value(reader, target, pointer_base, depth + 1)?;
            Ok((value, position))
        }
        2 => {
            let raw = reader.read(position, size as usize)?;
            let value = String::from_utf8_lossy(raw).to_string();
            Ok((MmdbValue::String(value), position + size as usize))
        }
        3 => {
            let raw = reader.read(position, 8)?;
            let value = f64::from_be_bytes(raw.try_into().expect("8 bytes"));
            Ok((MmdbValue::Double(value), position + 8))
        }
        4 => {
            let raw = reader.read(position, size as usize)?;
            Ok((MmdbValue::Bytes(raw.to_vec()), position + size as usize))
        }
        5 | 6 | 9 | 10 => {
            let raw = reader.read(position, size as usize)?;
            let value = read_uint(raw);
            Ok((MmdbValue::UInt(value), position + size as usize))
        }
        7 => {
            let mut map = BTreeMap::new();
            let mut position = position;
            for _ in 0..size {
                let (key, next) =
                    decode_value(reader, position, pointer_base, depth + 1)?;
                position = next;
                let (value, next) =
                    decode_value(reader, position, pointer_base, depth + 1)?;
                position = next;
                let MmdbValue::String(key) = key else {
                    return Err("MMDB map key is not a string".to_string());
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
                let mut value = i64::from(raw[0] as i8);
                for byte in &raw[1..] {
                    value = value
                        .checked_shl(8)
                        .ok_or_else(|| "MMDB signed integer overflows".to_string())?
                        | i64::from(*byte);
                }
                value
            };
            Ok((MmdbValue::Int(value), position + size as usize))
        }
        11 => {
            let mut array = Vec::new();
            let mut position = position;
            for _ in 0..size {
                let (value, next) =
                    decode_value(reader, position, pointer_base, depth + 1)?;
                position = next;
                array.push(value);
            }
            Ok((MmdbValue::Array(array), position))
        }
        14 => Ok((MmdbValue::Bool(size != 0), position)),
        15 => {
            let raw = reader.read(position, 4)?;
            let value = f32::from_be_bytes(raw.try_into().expect("4 bytes")) as f64;
            Ok((MmdbValue::Double(value), position + 4))
        }
        other => Err(format!("MMDB data type {other} is not supported")),
    }
}

fn read_uint(raw: &[u8]) -> u64 {
    let mut value = 0u64;
    for byte in raw {
        value = (value << 8) | u64::from(*byte);
    }
    value
}

// ---------------------------------------------------------------------------
// Loading a geodata directory
// ---------------------------------------------------------------------------

/// Which files back GEOIP: `GeoIP.dat` (geodata mode) or `Country.mmdb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoIpSource {
    Dat,
    Mmdb,
}

/// Everything found under the configured geodata directory.
#[derive(Debug, Default, Clone)]
pub struct Geodata {
    pub geosite: GeoSiteDatabase,
    pub geoip_dat: GeoIpDatabase,
    pub mmdb: Option<std::sync::Arc<Mmdb>>,
    pub asn: Option<std::sync::Arc<Mmdb>>,
    pub mode: Option<GeoIpSource>,
}

impl Geodata {
    pub fn load(
        dir: &Path,
        mode: GeoIpSource,
        need_geosite: bool,
        need_geoip: bool,
        need_asn: bool,
        geosite_keys: &std::collections::BTreeSet<String>,
    ) -> Result<Geodata, ConfigError> {
        let requirements = GeodataRequirements {
            geosite_keys: geosite_keys.clone(),
            geoip: need_geoip,
            asn: need_asn,
            ..GeodataRequirements::default()
        };
        Self::load_resources(dir, mode, need_geosite, &requirements, None, None)
    }

    pub(crate) fn load_resources(
        dir: &Path,
        mode: GeoIpSource,
        need_geosite: bool,
        requirements: &GeodataRequirements,
        previous: Option<&Self>,
        mut download: Option<GeoDownload<'_>>,
    ) -> Result<Self, ConfigError> {
        let mut data = Self { mode: Some(mode), ..Self::default() };
        let geosite_keys = &requirements.geosite_keys;
        let files = GeoFiles::resolve(dir, mode, need_geosite, requirements.geoip, requirements.asn, geosite_keys);
        if files.local_sites {
            data.geosite = GeoSiteDatabase::load_text(dir, geosite_keys)?;
        }
        for (kind, path) in files.remote {
            if let Err(local_error) = kind.read_into(&path, &mut data, false, requirements, previous) {
                let Some(download) = &mut download else { return Err(local_error) };
                let (stage, _) = download_geo_with_fallback(
                    download, &path, kind,
                ).map_err(|e| ConfigError::Unsupported(format!("{}: {local_error}; download failed: {e}", path.display())))?;
                kind.read_into(&stage, &mut data, false, requirements, None)
                    .map_err(|e| ConfigError::Unsupported(format!("invalid replacement for {}: {e}", path.display())))?;
            }
            if kind == GeoFile::Site {
                data.geosite.add_local_lists(dir, geosite_keys)?;
                data.geosite.validate_keys(geosite_keys, &path)?;
            }
        }
        Ok(data)
    }

    pub(crate) fn load_additions(
        base: &Self,
        dir: &Path,
        mode: GeoIpSource,
        selectors: &BTreeSet<live::Selector>,
        active: &[live::Selector],
        mut download: GeoDownload<'_>,
    ) -> Result<Self, ConfigError> {
        let mut data = base.clone();
        data.mode = Some(mode);
        let mut needed = BTreeMap::<GeoFile, Vec<_>>::new();
        for selector in selectors {
            if selector.is_available(&data) { continue; }
            needed.entry(GeoFile::for_selector(selector, mode)).or_default().push(selector);
        }
        for (kind, mut missing) in needed {
            let local = find_case_insensitive(dir, kind.names());
            if kind == GeoFile::Site && local.is_none() {
                let paths: BTreeSet<_> = missing.iter().filter_map(|key| match key {
                    live::Selector::Site(key) => site_text_path(dir, key),
                    _ => None,
                }).collect();
                let local = GeoSiteDatabase::load_text_files(paths)?;
                if !local.is_empty() {
                    data.geosite.source = None;
                    extend_catalog(&mut data.geosite.entries, local.entries);
                }
                missing.retain(|key| !key.is_available(&data));
                if missing.is_empty() { continue; }
            }

            let read = |path: &Path, replacing: bool| {
                let mut new = Self { mode: Some(mode), ..Self::default() };
                let retained = active.iter().filter(|selector| {
                    replacing && GeoFile::for_selector(selector, mode) == kind
                });
                let required = missing.iter().copied().chain(retained);
                let mut requirements = GeodataRequirements::default();
                for selector in required.clone() {
                    selector.add_requirements(&mut requirements);
                }
                kind.read_into(path, &mut new, false, &requirements, None)?;
                if kind == GeoFile::Site {
                    new.geosite.add_local_lists(dir, &requirements.geosite_keys)?;
                }
                if let Some(key) = required.into_iter().find(|selector| !selector.is_available(&new)) {
                    return Err(ConfigError::Unsupported(format!("{} does not contain GEO selector {key:?}", path.display())));
                }
                Ok(new)
            };
            let path = local.unwrap_or_else(|| dir.join(kind.names()[0]));
            let new = match read(&path, false) {
                Ok(new) => new,
                Err(local) => {
                    let (stage, _) = download_geo_with_fallback(
                        &mut download, &path, kind,
                    ).map_err(|error| ConfigError::Unsupported(format!("{}: {local}; download failed: {error}", path.display())))?;
                    read(&stage, true).map_err(|error| ConfigError::Unsupported(format!("invalid replacement for {}: {error}", path.display())))?
                }
            };
            match kind {
                GeoFile::Site => {
                    data.geosite.source = None;
                    extend_catalog(&mut data.geosite.entries, new.geosite.entries);
                }
                GeoFile::CountryDat => {
                    data.geoip_dat.source = None;
                    extend_catalog(&mut data.geoip_dat.entries, new.geoip_dat.entries);
                }
                GeoFile::CountryMmdb => data.mmdb = new.mmdb,
                GeoFile::Asn => data.asn = new.asn,
            }
        }
        Ok(data)
    }

    pub fn geosite_matcher(&self, value: &str) -> Result<(DomainSet, bool), ConfigError> {
        self.geosite.matcher(value)
    }

    pub fn geoip_matcher(&self, country: &str) -> Result<GeoIpMatcher, ConfigError> {
        match self.mode {
            Some(GeoIpSource::Dat) => self.geoip_dat.matcher(country),
            _ => {
                let name = country.trim().to_ascii_lowercase();
                let negate = name.starts_with('!');
                let code = name.trim_start_matches('!').to_string();
                if code == "lan" {
                    return Ok(if negate {
                        GeoIpMatcher::NotLan
                    } else {
                        GeoIpMatcher::Lan
                    });
                }
                self.mmdb_matcher(country, code, negate)
            }
        }
    }

    pub(crate) fn geoip_address_matcher(&self, country: &str) -> Result<GeoIpMatcher, ConfigError> {
        let code = country.to_ascii_lowercase();
        if self.mode == Some(GeoIpSource::Dat) {
            let (code, negate) = code.strip_prefix('!').map_or((code.as_str(), false), |name| (name, true));
            self.geoip_dat.listed_matcher(country, code, negate)
        } else {
            // Mihomo's GEOIP.MatchIp compares MMDB codes literally.
            self.mmdb_matcher(country, code, false)
        }
    }

    fn mmdb_matcher(&self, country: &str, code: String, negate: bool) -> Result<GeoIpMatcher, ConfigError> {
        let db = self.mmdb.clone().ok_or_else(|| {
            ConfigError::Unsupported(format!("GEOIP,{country} needs a loaded Country.mmdb"))
        })?;
        if !db.supports_country() {
            return Err(ConfigError::Unsupported(format!(
                "GEOIP,{country}: Country.mmdb database type '{}' is not a country database",
                db.database_type()
            )));
        }
        Ok(GeoIpMatcher::Mmdb { code, negate, db })
    }

    pub fn country_codes(&self, ip: IpAddr) -> Vec<String> {
        self.mmdb
            .as_ref()
            .map(|mmdb| mmdb.country_codes(ip))
            .unwrap_or_default()
    }

    pub fn asn(&self, ip: IpAddr) -> (String, String) {
        self.asn
            .as_ref()
            .map(|mmdb| mmdb.asn(ip))
            .unwrap_or_default()
    }

    /// `ASN.mmdb` for IP-ASN matchers (compiled once, shared through `Arc`).
    pub fn asn_db(&self) -> Option<std::sync::Arc<Mmdb>> {
        self.asn.clone()
    }
}

pub(crate) struct GeoDownload<'a> {
    pub urls: &'a crate::config::GeoUrls,
    pub tls: &'a Arc<crate::outbound::tls::ClientTls>,
    pub user_agent: &'a str,
    pub caches: &'a mut crate::provider::ReloadCaches,
    pub transfer: Option<&'a crate::provider::Transfer>,
}

const DEFAULT_META_GEO_PREFIX: &str = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/";

fn geo_download_candidates(primary: &str) -> Vec<String> {
    let mut urls = vec![primary.to_string()];
    if let Some(asset) = primary.strip_prefix(DEFAULT_META_GEO_PREFIX) {
        if !asset.is_empty() && !asset.contains('/') {
            urls.push(format!("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/{asset}"));
            urls.push(format!("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/{asset}"));
        }
    }
    urls
}

fn download_geo_with_fallback(
    download: &mut GeoDownload<'_>,
    path: &Path,
    kind: GeoFile,
) -> Result<(std::path::PathBuf, [u8; 32]), ConfigError> {
    let candidates = geo_download_candidates(kind.url(download.urls));
    let mut last_error = None;
    for (index, url) in candidates.iter().enumerate() {
        tracing::info!(file = %path.display(), url = %url, "downloading missing GEO database");
        let deadline = if download.transfer.is_some() {
            None
        } else if index + 1 < candidates.len() {
            Some(std::time::Instant::now() + std::time::Duration::from_secs(10))
        } else {
            Some(std::time::Instant::now() + std::time::Duration::from_secs(20))
        };
        match download.caches.download_geo_with_deadline(
            path.to_path_buf(),
            url,
            download.tls,
            download.user_agent,
            download.transfer,
            deadline,
        ) {
            Ok(result) => return Ok(result),
            Err(err) => {
                if index + 1 < candidates.len() {
                    tracing::warn!(file = %path.display(), url = %url, error = %err, "GEO download failed, trying mirror");
                }
                last_error = Some(err);
            }
        }
    }
    Err(last_error.expect("geo_download_candidates always returns at least one URL"))
}

fn extend_catalog<K: Ord + Clone, V: Clone>(base: &mut Arc<BTreeMap<K, V>>, extra: Arc<BTreeMap<K, V>>) {
    if base.is_empty() {
        *base = extra;
    } else {
        let base = Arc::make_mut(base);
        for (key, value) in extra.iter() {
            base.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum GeoFile { Site, CountryDat, CountryMmdb, Asn }

impl GeoFile {
    fn for_selector(selector: &live::Selector, mode: GeoIpSource) -> Self {
        match selector {
            live::Selector::Site(_) => Self::Site,
            live::Selector::Country(_) | live::Selector::AddressCountry(_) | live::Selector::DnsCountry(_) => {
                match mode {
                    GeoIpSource::Dat => Self::CountryDat,
                    GeoIpSource::Mmdb => Self::CountryMmdb,
                }
            }
            live::Selector::Asn => Self::Asn,
        }
    }

    fn names(self) -> &'static [&'static str] {
        match self {
            Self::Site => &["GeoSite.dat"],
            Self::CountryDat => &["GeoIP.dat"],
            Self::CountryMmdb => &["Country.mmdb", "geoip.db", "geoip.metadb"],
            Self::Asn => &["ASN.mmdb"],
        }
    }

    fn url(self, urls: &crate::config::GeoUrls) -> &str {
        match self { Self::Site => &urls.geosite, Self::CountryDat => &urls.geoip,
            Self::CountryMmdb => &urls.mmdb, Self::Asn => &urls.asn }
    }

    fn read_into(
        self,
        path: &Path,
        data: &mut Geodata,
        verify_cn: bool,
        requirements: &GeodataRequirements,
        previous: Option<&Geodata>,
    ) -> Result<(), ConfigError> {
        match self {
            Self::Site => {
                let geosite_keys = &requirements.geosite_keys;
                let db = if verify_cn {
                    let cn = BTreeSet::from(["cn".to_string()]);
                    let keys = geosite_keys.union(&cn).cloned().collect();
                    let mut db = GeoSiteDatabase::read_dat(path, Some(&keys), None)?;
                    db.validate_keys(&cn, path)?;
                    if !geosite_keys.iter().any(|key| site_list_name(key).eq_ignore_ascii_case("cn")) {
                        Arc::make_mut(&mut db.entries).remove(&("cn".to_string(), String::new()));
                        db.source = None;
                    }
                    db
                } else {
                    let selected = (!geosite_keys.is_empty()).then_some(geosite_keys);
                    GeoSiteDatabase::read_dat(path, selected, previous.map(|data| &data.geosite))?
                };
                data.geosite = db;
            }
            Self::CountryDat => {
                let keys = &requirements.geoip_keys;
                let mut selected = keys.clone();
                if verify_cn && !keys.is_empty() {
                    selected.insert("cn".to_owned());
                }
                let mut db = GeoIpDatabase::read_dat(path, selected, previous.map(|data| &data.geoip_dat))?;
                if verify_cn && !db.entries.contains_key("cn") {
                    return Err(ConfigError::Unsupported("GeoIP.dat does not contain cn".into()));
                }
                if verify_cn && !keys.is_empty() && !keys.contains("cn") {
                    Arc::make_mut(&mut db.entries).remove("cn");
                    db.source = None;
                }
                data.geoip_dat = db;
            }
            Self::CountryMmdb | Self::Asn => {
                let db = Arc::new(Mmdb::open(path)?);
                if self == Self::Asn {
                    if !db.supports_asn() {
                        return Err(ConfigError::Unsupported(format!("ASN.mmdb database type '{}' is not an ASN database", db.database_type())));
                    }
                    data.asn = Some(db);
                } else {
                    if !db.supports_country() {
                        return Err(ConfigError::Unsupported(format!("Country.mmdb database type '{}' is not a country database", db.database_type())));
                    }
                    data.mmdb = Some(db);
                }
            }
        }
        Ok(())
    }
}

struct GeoFiles {
    remote: Vec<(GeoFile, std::path::PathBuf)>,
    local_sites: bool,
}

impl GeoFiles {
    fn resolve(dir: &Path, mode: GeoIpSource, site: bool, country: bool, asn: bool,
        keys: &std::collections::BTreeSet<String>) -> Self {
        let mut files = Self { remote: Vec::new(), local_sites: false };
        let country_kind = if mode == GeoIpSource::Dat { GeoFile::CountryDat } else { GeoFile::CountryMmdb };
        for (needed, kind) in [(site, GeoFile::Site), (country, country_kind), (asn, GeoFile::Asn)] {
            if !needed { continue }
            let local = find_case_insensitive(dir, kind.names());
            if kind == GeoFile::Site && local.is_none() && keys.iter().all(|key| site_text_path(dir, key).is_some()) {
                files.local_sites = true;
            } else {
                files.remote.push((kind, local.unwrap_or_else(|| dir.join(kind.names()[0]))));
            }
        }
        files
    }
}

fn find_case_insensitive(dir: &Path, names: &[&str]) -> Option<std::path::PathBuf> {
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut files: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
        files.sort();
        for name in names {
            if let Some(found) = files.iter().find(|path| {
                path.is_file() && path.file_name()
                    .is_some_and(|file| file.to_string_lossy().eq_ignore_ascii_case(name))
            }) {
                return Some(found.clone());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN_MRS: &[u8] = include_bytes!("../../../../src-tauri/testdata/domain.mrs");
    const DOMAIN_COMPLEX_MRS: &[u8] = include_bytes!("../../../../src-tauri/testdata/domain-complex.mrs");
    const IP_MRS: &[u8] = include_bytes!("../../../../src-tauri/testdata/ipcidr.mrs");

    #[test]
    fn geodata_loads_only_referenced_lists() {
        let folder = std::env::temp_dir().join(format!("billow-geo-select-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&folder).unwrap();
        let bytes = [
            &b"\x18\x85\x01\x21\x00\x00\x00\x00\x00\x00\x00\x00\x2a\x03tag\x35\x00\x00\x00\x00"[..],
            &b"\x0a\x12\x0a\x02CN\x12\x0c\x08\x03\x12\x08one.test"[..],
            &b"\x0a\x12\x0a\x02US\x12\x0c\x08\x03\x12\x08two.test"[..],
        ].concat();
        let lists = BTreeSet::from(["cn".to_string()]);
        let site = folder.join("GeoSite.dat");
        std::fs::write(&site, &bytes).unwrap();
        let db = GeoSiteDatabase::read_dat(&site, Some(&lists), None).unwrap();
        let (domains, negated) = db.matcher("!cn").unwrap();
        assert!(negated && domains.matches("one.test"));
        assert!(db.matcher("us").is_err());
        let same = GeoSiteDatabase::read_dat(&site, Some(&lists), Some(&db)).unwrap();
        assert!(Arc::ptr_eq(&db.entries, &same.entries));
        let other = BTreeSet::from(["us".to_string()]);
        let other = GeoSiteDatabase::read_dat(&site, Some(&other), Some(&db)).unwrap();
        assert!(!Arc::ptr_eq(&db.entries, &other.entries));
        assert!(other.matcher("us").unwrap().0.matches("two.test"));
        let mut truncated = bytes.clone();
        truncated.pop();
        assert!(GeoSiteDatabase::default().merge_dat(&truncated).is_err());

        let bytes = [
            &b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x18"[..],
            &b"\x0a\x0e\x0a\x02US\x12\x08\x0a\x04\xcb\x00\x71\x00\x10\x18"[..],
            &b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\xc0\x00\x03\x00\x10\x18"[..],
        ].concat();
        let country = folder.join("GeoIP.dat");
        std::fs::write(&country, bytes).unwrap();
        let db = GeoIpDatabase::read_dat(&country, lists.clone(), None).unwrap();
        let matcher = db.matcher("!CN").unwrap();
        assert!(!matcher.matches("192.0.2.1".parse().unwrap()));
        assert!(!matcher.matches("192.0.3.255".parse().unwrap()));
        assert_eq!(db.entries["cn"].ipv4.len(), 1);
        assert!(matcher.matches("203.0.113.1".parse().unwrap()));
        assert!(db.matcher("us").is_err());
        let same = GeoIpDatabase::read_dat(&country, lists, Some(&db)).unwrap();
        assert!(Arc::ptr_eq(&db.entries, &same.entries));
        let GeoIpMatcher::Nets { ranges, .. } = matcher else { panic!("expected a CIDR matcher") };
        assert!(Arc::ptr_eq(&ranges, &same.entries["cn"]));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn mrs_domain_sets_dump_like_mihomo() {
        let decoded = decode_mrs(DOMAIN_MRS).unwrap();
        assert_eq!(decoded.behavior, "domain");
        assert_eq!(
            decoded.rules,
            ["*.wild.io", "+.google.com", ".only-sub.net", "a.b.c.d.e", "example.org"]
        );
    }

    #[test]
    fn mrs_trie_pairing_preserves_wildcards_and_unicode() {
        let decoded = decode_mrs(DOMAIN_COMPLEX_MRS).unwrap();
        assert_eq!(
            decoded.rules,
            [
                "*.nested.wild.example",
                "*.wild.example",
                "+.bücher.example",
                "+.exact.example",
                "+.paired.example",
                "+.parent.example",
                ".deep.example",
                ".only.example",
                "child.parent.example",
                "leaf.deep.example",
                "plain.example",
                "中文.example",
            ]
        );
        let matcher = mrs::MrsMatcher::decode(DOMAIN_COMPLEX_MRS, crate::config::RuleBehavior::Domain).unwrap();
        for (host, expected) in [
            ("plain.example", true),
            ("sub.plain.example", false),
            ("only.example", false),
            ("sub.only.example", true),
            ("A.BÜCHER.example", true),
            ("中文.example", true),
            ("x.wild.example", true),
            ("x.y.wild.example", false),
            ("x.nested.wild.example", true),
            ("leaf.deep.example", true),
        ] {
            assert_eq!(matcher.matches_domain(host), expected, "{host}");
        }
    }

    #[test]
    fn mrs_ip_sets_emit_aligned_prefixes() {
        let decoded = decode_mrs(IP_MRS).unwrap();
        assert_eq!(
            decoded.rules,
            ["1.0.0.0/23", "10.0.0.0/8", "192.168.1.0/30", "2001:db8::/32"]
        );
        let matcher = mrs::MrsMatcher::decode(IP_MRS, crate::config::RuleBehavior::IpCidr).unwrap();
        for (address, expected) in [
            ("1.0.1.255", true),
            ("1.0.2.0", false),
            ("192.168.1.3", true),
            ("192.168.1.4", false),
            ("::ffff:10.0.0.1", true),
            ("2001:db8:ffff::ffff", true),
            ("2001:db9::", false),
        ] {
            assert_eq!(matcher.matches_ip(address.parse().unwrap()), expected, "{address}");
        }
    }

    #[test]
    fn mrs_rejects_damaged_files_without_panicking() {
        assert!(decode_mrs(b"not zstd").is_err());
        for cut in 0..DOMAIN_MRS.len() {
            let _ = decode_mrs(&DOMAIN_MRS[..cut]);
            let _ = mrs::MrsMatcher::decode(&DOMAIN_MRS[..cut], crate::config::RuleBehavior::Domain);
        }
        for cut in 0..IP_MRS.len() {
            let _ = decode_mrs(&IP_MRS[..cut]);
            let _ = mrs::MrsMatcher::decode(&IP_MRS[..cut], crate::config::RuleBehavior::IpCidr);
        }
    }

    #[test]
    fn domain_patterns_follow_mihomo_syntax() {
        assert!(DomainPattern::parse("example.com").matches("example.com"));
        assert!(!DomainPattern::parse("example.com").matches("a.example.com"));
        assert!(DomainPattern::parse("+.example.com").matches("example.com"));
        assert!(DomainPattern::parse("+.example.com").matches("a.example.com"));
        assert!(!DomainPattern::parse(".example.com").matches("example.com"));
        assert!(DomainPattern::parse(".example.com").matches("a.example.com"));
        assert!(DomainPattern::parse("*.example.com").matches("a.example.com"));
        assert!(!DomainPattern::parse("*.example.com").matches("b.a.example.com"));
        assert!(DomainPattern::parse("*.example.com").matches("a.example.com"));

        // A `*` label in the middle is a one-label wildcard, not an exact name
        // with a literal asterisk (pinned `component/trie/domain.go`).
        let middle = DomainPattern::parse("sub.*.example.com");
        assert!(middle.matches("sub.a.example.com"));
        assert!(!middle.matches("sub.a.b.example.com"));
        assert!(!middle.matches("sub.example.com"));
        // A `*` label also matches a literal `*` host label, as the trie's
        // wildcard child does.
        assert!(middle.matches("sub.*.example.com"));
        let plus = DomainPattern::parse("+.sub.*.example.com");
        assert!(plus.matches("sub.a.example.com"));
        assert!(plus.matches("x.sub.a.example.com"));
        assert!(!plus.matches("x.sub.a.b.example.com"));
        let dot = DomainPattern::parse(".sub.*.example.com");
        assert!(!dot.matches("sub.a.example.com"));
        assert!(dot.matches("x.sub.a.example.com"));
    }

    #[test]
    fn indexed_domains_preserve_order_boundaries_and_late_inserts() {
        let mut patterns: Vec<_> = (0..150).rev().map(|i| {
            let prefix = ["", "+.", "."][i % 3];
            DomainPattern::parse(&format!("{prefix}node-{i}.TEST"))
        }).collect();
        patterns.extend([
            DomainPattern::parse("node-0.test"),
            DomainPattern::parse("*.one.test"),
            DomainPattern::parse("+.two.*.test"),
            DomainPattern::parse(".three.*.test"),
            DomainPattern::parse("not*a*label.test"),
            DomainPattern::parse("+.中文.测试"),
            DomainPattern::Wildcard("fixed.test".to_owned()),
            DomainPattern::Substring("contains".to_owned()),
            DomainPattern::Regex(regex::Regex::new("^r[0-9]+\\.test$").unwrap()),
        ]);
        let mut set = DomainSet::new(patterns);
        assert_eq!(set.len(), 159);
        assert!(matches!(&set.patterns()[0], DomainPattern::Suffix(s) if s == "node-149.test"));
        for i in 0..150 {
            let host = format!("node-{i}.test");
            assert_eq!(set.matches(&host), i % 3 != 2, "{host}");
            assert_eq!(set.matches(&format!("x.y.{host}")), i % 3 != 0, "{host}");
            assert!(!set.matches(&format!("x{host}")), "{host}");
        }
        for (host, expected) in [
            ("", false), ("one.test", false), ("a.one.test", true),
            ("a.b.one.test", false), ("two.x.test", true), ("x.two.a.test", true),
            ("three.x.test", false), ("x.three.a.test", true),
            ("not*a*label.test", true), ("notalabel.test", false),
            ("x.中文.测试", true), ("ab.fixed.test", true), (".fixed.test", false),
            ("icontainsit.test", true), ("r25.test", true), ("r.test", false),
        ] {
            assert_eq!(set.matches(host), expected, "{host}");
        }
        let original = set.clone();
        set.insert(DomainPattern::parse("+.new.test"));
        assert!(set.matches("child.new.test"));
        assert!(!original.matches("child.new.test"));
    }

    #[test]
    fn common_wildcard_labels_still_require_full_pattern_matches() {
        let mut set = DomainSet::new((0..5000).map(|i| {
            let suffix = if i % 2 == 0 { "test" } else { "example" };
            DomainPattern::parse(&format!("*.cdn.node{i}.{suffix}"))
        }));
        for (host, expected) in [
            ("sub.cdn.node0.test", true),
            ("sub.cdn.node4999.example", true),
            ("sub.cdn.node4999.test", false),
            ("sub.cdn.node5000.test", false),
            ("sub.api.node1234.test", false),
            ("sub.sub.cdn.node1234.test", false),
        ] {
            assert_eq!(set.matches(host), expected, "{host}");
        }
        // Several patterns can share the same chosen literal and offset.
        set.insert(DomainPattern::parse("+.alt.*.node4999.test"));
        assert!(set.matches("a.alt.cdn.node4999.test"));
        assert!(!set.matches("a.else.cdn.node4999.test"));
    }

    #[test]
    fn wildcard_index_agrees_with_linear_matching_for_mixed_suffixes_and_label_counts() {
        let cases = [
            "*.node", "+.*.node", ".*.node", "node.*", "+.node.*",
            ".*.*.node", "*.node.*", "shared.*.node", "*.shared.node", "node",
        ];
        let mut patterns = Vec::new();
        for i in 0..160 {
            let pattern = cases[i % cases.len()].replace("node", &format!("n{i}"));
            patterns.push(DomainPattern::parse(&format!("{pattern}.test")));
        }
        patterns.extend(["*.中文.测试", "+.x.*.中文.测试", ".*.*.*.*.*.*.*"].map(DomainPattern::parse));
        let set = DomainSet::new(patterns);
        let check = |host: &str| {
            let expected = !host.is_empty() && set.patterns().iter().any(|pattern| pattern.matches(host));
            assert_eq!(set.matches(host), expected, "{host}");
        };
        for i in 0..165 {
            for prefix in ["", ".", "a.", "a.b.", "shared.x.", "a.shared."] {
                for suffix in [".test", ".x.test", ".x.y.test", ".other"] {
                    check(&format!("{prefix}n{i}{suffix}"));
                }
            }
        }
        for host in ["", "a.中文.测试", "x.y.中文.测试", "a.b.c.d.e.f.g", "a.b.c.d.e.f.g.h"] {
            check(host);
        }
    }

    #[test]
    fn domain_index_checks_long_keys_shared_suffixes_and_non_indexable_sets() {
        let long = "a.".repeat(70) + "test";
        let patterns = (0..50).map(|i| DomainPattern::parse(&format!("*.n{i}.{long}")))
            .chain([
                DomainPattern::parse(&format!("host.*.{long}")),
                DomainPattern::parse(&format!("+.{long}.example")),
                DomainPattern::parse(&format!("fixed.{long}")),
                DomainPattern::parse("*.same.test"),
                DomainPattern::parse("same.test"),
                DomainPattern::parse(".*.same.test"),
            ]);
        let set = DomainSet::new(patterns);
        for (host, expected) in [
            (format!("x.n1.{long}"), true),
            (format!("x.y.n1.{long}"), false),
            (format!("host.y.{long}"), true),
            (format!("hoax.y.{long}"), false),
            (format!("child.{long}.example"), true),
            (format!("fixed.{long}"), true),
            (format!("child.fixed.{long}"), false),
            ("same.test".into(), true),
            ("a.same.test".into(), true),
            ("a.b.same.test".into(), true),
        ] {
            assert_eq!(set.matches(&host), expected, "{host}");
        }
        let plain = DomainSet::new((0..64).map(|i| DomainPattern::Substring(format!("-{i}-"))));
        assert!(plain.matches("prefix-63-suffix"));
        assert!(!plain.matches("prefix-64-suffix"));
    }

    #[test]
    fn geoip_lan_and_country_matchers() {
        assert!(GeoIpMatcher::Lan.matches("192.168.1.1".parse().unwrap()));
        assert!(GeoIpMatcher::Lan.matches("127.0.0.1".parse().unwrap()));
        assert!(!GeoIpMatcher::Lan.matches("1.1.1.1".parse().unwrap()));
        let mut db = GeoIpDatabase::default();
        let ip = IpAddr::from([10, 0, 0, 0]);
        let cidrs: Vec<IpNet> = [
            "203.0.113.128/25", "10.1.2.3/8", "203.0.113.5/25",
            "10.0.0.1/32", "255.255.255.255/32", "255.255.255.255/32",
            "2001:db8::1234/112", "2001:db8::1:0/112", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        ].into_iter().map(|cidr| cidr.parse().unwrap()).collect();
        let mut ranges = GeoIpRanges::default();
        for net in &cidrs {
            ranges.insert(*net);
        }
        ranges.compact();
        assert_eq!(ranges.ipv4.len(), 3);
        assert_eq!(ranges.ipv6.len(), 2);
        Arc::make_mut(&mut db.entries).insert("cn".to_string(), Arc::new(ranges));
        assert!(db.matcher("CN").unwrap().matches(ip));
        assert!(db.matcher("!cn").unwrap().matches("1.1.1.1".parse().unwrap()));
        assert!(db.matcher("lan").unwrap().matches(ip));
        assert!(db.matcher("!lan").unwrap().matches("1.1.1.1".parse().unwrap()));
        let hit = db.matcher("CN").unwrap();
        let miss = db.matcher("!CN").unwrap();
        for address in [
            "9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0",
            "203.0.113.0", "203.0.113.255", "203.0.114.0", "255.255.255.255",
            "::", "::ffff:10.0.0.1", "2001:db8::", "2001:db8::1:ffff",
            "2001:db8::2:0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let addr = address.parse().unwrap();
            let expected = cidrs.iter().any(|cidr| cidr.contains(addr));
            assert_eq!(hit.matches(addr), expected, "{address}");
            assert_eq!(miss.matches(addr), !expected, "{address}");
        }
        let mut default_routes = GeoIpRanges::default();
        default_routes.insert("::/0".parse().unwrap());
        default_routes.compact();
        assert!(!default_routes.contains(ip));
        assert!(default_routes.contains(Ipv6Addr::from(u128::MAX).into()));
        default_routes.insert("0.0.0.0/0".parse().unwrap());
        default_routes.compact();
        assert!(default_routes.contains(Ipv4Addr::BROADCAST.into()));
    }

    fn minimal_country_mmdb(code: &str) -> Vec<u8> {
        // Build a one-node country database.
        // node 0: left -> data, right -> no data.
        let country = map_value(1, &[str_value("iso_code"), str_value(code)]);
        let data = map_value(1, &[str_value("country"), country]);
        let tree_size = 6u64; // record_size 24
        let mut bytes = vec![0u8; tree_size as usize];
        let data_offset = tree_size + 16;
        let node_count = 1u64;
        let record = node_count + data_offset - tree_size; // pointer - node_count + tree_size
        let record = record as u32;
        bytes[0..3].copy_from_slice(&record.to_be_bytes()[1..4]);
        bytes[3..6].copy_from_slice(&(node_count as u32).to_be_bytes()[1..4]);
        let mut body = bytes;
        body.extend(std::iter::repeat_n(0u8, 16));
        body.extend(data);
        // Metadata: node_count, record_size, ip_version, database_type.
        let meta = [
            str_value("node_count"),
            uint_value(1),
            str_value("record_size"),
            uint_value(24),
            str_value("ip_version"),
            uint_value(4),
            str_value("database_type"),
            str_value("GeoLite2-Country"),
        ];
        body.push(0xab);
        body.push(0xcd);
        body.push(0xef);
        body.extend(b"MaxMind.com");
        let meta_bytes = map_value(4, &meta);
        body.extend(meta_bytes);
        body
    }

    #[test]
    fn mmdb_parses_a_minimal_country_database() {
        let db = Mmdb::parse(minimal_country_mmdb("ZZ")).expect("minimal mmdb");
        assert_eq!(db.database_type(), "GeoLite2-Country");
        assert_eq!(db.country_codes("1.2.3.4".parse().unwrap()), ["zz"]);
        assert!(db.country_codes("200.1.2.3".parse().unwrap()).is_empty());
    }

    #[test]
    fn geodata_loads_mihomo_country_database_aliases() {
        let dir = std::env::temp_dir().join(format!("billow-mmdb-alias-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("Country.mmdb")).unwrap();
        for alias in ["geoip.metadb", "GeoIP.DB"] {
            let path = dir.join(alias);
            std::fs::write(&path, minimal_country_mmdb("CN")).unwrap();
            let db = Geodata::load(&dir, GeoIpSource::Mmdb, false, true, false, &Default::default()).unwrap();
            assert!(db.geoip_matcher("CN").unwrap().matches("1.2.3.4".parse().unwrap()));
            drop(db);
            std::fs::remove_file(path).unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn open_mmdb_retains_its_generation_when_the_file_is_replaced() {
        let dir = std::env::temp_dir().join(format!("billow-mmdb-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let database = dir.join("Country.mmdb");
        let replacement = dir.join("Country.mmdb.new");
        std::fs::write(&database, minimal_country_mmdb("ZZ")).unwrap();
        std::fs::write(&replacement, minimal_country_mmdb("CN")).unwrap();
        let previous = Mmdb::open(&database).unwrap();
        std::fs::rename(&replacement, &database).unwrap();
        let current = Mmdb::open(&database).unwrap();
        let ip = "1.2.3.4".parse().unwrap();
        assert_eq!(previous.country_codes(ip), ["zz"]);
        assert_eq!(current.country_codes(ip), ["cn"]);
        drop((previous, current));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn default_geo_download_urls_include_cdn_mirror_fallbacks_while_custom_urls_stay_exact() {
        let default_url = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat";
        assert_eq!(
            geo_download_candidates(default_url),
            vec![
                default_url.to_string(),
                "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat".to_string(),
                "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat".to_string(),
            ]
        );
        let custom_url = "http://127.0.0.1:9/unavailable";
        assert_eq!(geo_download_candidates(custom_url), vec![custom_url.to_string()]);
    }

    fn str_value(value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((2 << 5) | value.len() as u8);
        out.extend(value.as_bytes());
        out
    }

    fn uint_value(value: u64) -> Vec<u8> {
        let size = if value <= 0xff {
            1
        } else if value <= 0xffff {
            2
        } else if value <= 0xff_ffff {
            3
        } else {
            4
        };
        let mut out = vec![(5 << 5) | size as u8];
        out.extend(&value.to_be_bytes()[8 - size..]);
        out
    }

    fn map_value(size: u8, body: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![(7 << 5) | size];
        for part in body {
            out.extend(part);
        }
        out
    }
}
