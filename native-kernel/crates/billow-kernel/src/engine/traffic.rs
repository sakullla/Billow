use std::collections::BTreeMap;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde::Serialize;

use super::OpenConnection;

const MAX_CHAINS: usize = 1024;
const MAX_CHAIN_NAME_BYTES: usize = 512;
// Rows split by host and process for traffic insights. Once full, further
// flows of a known chain still count toward that chain's plain row.
const MAX_META_ROWS: usize = 2048;
const MAX_META_BYTES: usize = 1024;

#[derive(Clone, Copy, Default, Serialize)]
pub(crate) struct TrafficBytes {
    pub upload: u64,
    pub download: u64,
}

impl TrafficBytes {
    pub(crate) fn add(&mut self, upload: u64, download: u64) {
        self.upload = self.upload.saturating_add(upload);
        self.download = self.download.saturating_add(download);
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct TrafficProfile {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Who made a flow and where it went, named like Mihomo connection metadata.
#[derive(PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TrafficMeta {
    pub host: Box<str>,
    pub sniff_host: Box<str>,
    pub process: Box<str>,
    pub process_path: Box<str>,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct MetaKey<'a> {
    host: &'a str,
    sniff_host: &'a str,
    process: &'a str,
    process_path: &'a str,
}

impl<'a> MetaKey<'a> {
    fn of(connection: &'a OpenConnection) -> Option<Self> {
        let key = Self {
            host: connection.host.trim(),
            sniff_host: connection.sniffed_host.as_deref().unwrap_or_default().trim(),
            process: connection.process_name.as_deref().unwrap_or_default().trim(),
            process_path: connection.process_path.as_deref().unwrap_or_default().trim(),
        };
        let bytes = key.host.len() + key.sniff_host.len() + key.process.len() + key.process_path.len();
        (bytes != 0 && bytes <= MAX_META_BYTES).then_some(key)
    }

    fn matches(&self, meta: &TrafficMeta) -> bool {
        *self == MetaKey {
            host: &meta.host,
            sniff_host: &meta.sniff_host,
            process: &meta.process,
            process_path: &meta.process_path,
        }
    }

    fn digest(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        hasher.finish()
    }

    fn to_meta(self) -> Arc<TrafficMeta> {
        Arc::new(TrafficMeta {
            host: self.host.into(),
            sniff_host: self.sniff_host.into(),
            process: self.process.into(),
            process_path: self.process_path.into(),
        })
    }
}

#[derive(Clone)]
pub(crate) struct ChainTraffic {
    pub profile: Option<Arc<TrafficProfile>>,
    pub node: Arc<str>,
    pub group: Arc<str>,
    pub meta: Option<Arc<TrafficMeta>>,
    pub upload: u64,
    pub download: u64,
}

impl ChainTraffic {
    fn add(&mut self, upload: u64, download: u64) {
        self.upload = self.upload.saturating_add(upload);
        self.download = self.download.saturating_add(download);
    }
}

#[derive(Default)]
pub(crate) struct TrafficCounters {
    pub upload: AtomicU64,
    pub download: AtomicU64,
}

impl TrafficCounters {
    pub(super) fn snapshot(&self) -> TrafficBytes {
        TrafficBytes {
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
        }
    }
}

#[cfg(feature = "device-vpn")]
pub(crate) type UdpChainTraffic = TrafficCounters;

struct ChainSlot {
    closed: ChainTraffic,
    #[cfg(feature = "device-vpn")]
    udp: Option<Arc<UdpChainTraffic>>,
}

impl ChainSlot {
    fn snapshot(&self) -> ChainTraffic {
        #[cfg(feature = "device-vpn")]
        if let Some(udp) = &self.udp {
            let mut row = self.closed.clone();
            row.add(udp.upload.load(Ordering::Relaxed), udp.download.load(Ordering::Relaxed));
            return row;
        }
        self.closed.clone()
    }
}

struct ChainRows {
    node: Arc<str>,
    group: Arc<str>,
    /// Row without host and process; created when first needed.
    plain: Option<usize>,
    /// Rows keyed by a digest of their metadata; collisions share a bucket.
    by_meta: HashMap<u64, Vec<usize>>,
}

type ChainIndices = BTreeMap<Arc<str>, BTreeMap<Arc<str>, ChainRows>>;

#[derive(Default)]
pub(super) struct ByChain {
    // The recorder uses the leaf and the outermost group, so intermediate
    // hops do not need separate counters. Each index stays stable for the
    // process; excess chains are still included in the overall byte totals.
    // Within a chain, rows are split by host and process for traffic insights.
    indices: BTreeMap<Option<Arc<TrafficProfile>>, ChainIndices>,
    chains: usize,
    meta_rows: usize,
    slots: Vec<ChainSlot>,
    overflow: TrafficBytes,
    #[cfg(feature = "device-vpn")]
    udp_overflow: Option<Arc<UdpChainTraffic>>,
}

impl ByChain {
    fn index(
        &mut self,
        profile: &Option<Arc<TrafficProfile>>,
        node: &str,
        group: &str,
        meta: Option<MetaKey<'_>>,
    ) -> Option<usize> {
        let node = node.trim();
        let group = group.trim();
        let known = self.indices.get(profile)
            .and_then(|groups| groups.get(group))
            .is_some_and(|nodes| nodes.contains_key(node));
        if !known {
            if node.is_empty() || node.len().saturating_add(group.len()) > MAX_CHAIN_NAME_BYTES
                || self.chains == MAX_CHAINS
            {
                return None;
            }
            let group: Arc<str> = group.into();
            let node: Arc<str> = node.into();
            self.chains += 1;
            self.indices.entry(profile.clone()).or_default()
                .entry(group.clone()).or_default()
                .insert(node.clone(), ChainRows { node, group, plain: None, by_meta: HashMap::new() });
        }
        let rows = self.indices.get_mut(profile)?.get_mut(group)?.get_mut(node)?;
        let slots = &mut self.slots;
        let push = |slots: &mut Vec<ChainSlot>, rows: &ChainRows, meta: Option<Arc<TrafficMeta>>| {
            slots.push(ChainSlot {
                closed: ChainTraffic {
                    profile: profile.clone(), node: rows.node.clone(), group: rows.group.clone(), meta,
                    upload: 0, download: 0,
                },
                #[cfg(feature = "device-vpn")]
                udp: None,
            });
            slots.len() - 1
        };
        if let Some(meta) = meta {
            let digest = meta.digest();
            let found = rows.by_meta.get(&digest).and_then(|bucket| bucket.iter().copied().find(|index| {
                slots[*index].closed.meta.as_deref().is_some_and(|known| meta.matches(known))
            }));
            if found.is_some() {
                return found;
            }
            if self.meta_rows < MAX_META_ROWS {
                self.meta_rows += 1;
                let index = push(slots, rows, Some(meta.to_meta()));
                rows.by_meta.entry(digest).or_default().push(index);
                return Some(index);
            }
        }
        if rows.plain.is_none() {
            rows.plain = Some(push(slots, rows, None));
        }
        rows.plain
    }

    #[cfg(feature = "device-vpn")]
    pub(super) fn udp(
        &mut self,
        profile: &Option<Arc<TrafficProfile>>,
        node: &str,
        group: &str,
    ) -> Arc<UdpChainTraffic> {
        let slot = match self.index(profile, node, group, None) {
            Some(index) => &mut self.slots[index].udp,
            None => &mut self.udp_overflow,
        };
        slot.get_or_insert_with(Arc::default).clone()
    }

    fn index_for_bytes(
        &mut self,
        connection: &OpenConnection,
        TrafficBytes { upload, download }: TrafficBytes,
    ) -> Option<usize> {
        if upload == 0 && download == 0 {
            return None;
        }
        self.index(
            &connection.traffic_profile, connection.chains.first()?, connection.chains.last()?,
            MetaKey::of(connection),
        )
    }

    pub(super) fn retire(&mut self, connection: &OpenConnection) {
        let bytes = connection.traffic_bytes();
        match self.index_for_bytes(connection, bytes) {
            Some(index) => self.slots[index].closed.add(bytes.upload, bytes.download),
            None => self.overflow.add(bytes.upload, bytes.download),
        }
    }

    pub(super) fn snapshot<'a>(
        &mut self,
        live: impl IntoIterator<Item = &'a OpenConnection>,
    ) -> (Vec<ChainTraffic>, TrafficBytes) {
        let mut rows: Vec<_> = self.slots.iter().map(ChainSlot::snapshot).collect();
        let mut unattributed = self.overflow;
        #[cfg(feature = "device-vpn")]
        if let Some(udp) = &self.udp_overflow {
            let bytes = udp.snapshot();
            unattributed.add(bytes.upload, bytes.download);
        }
        for connection in live {
            let bytes = connection.traffic_bytes();
            match self.index_for_bytes(connection, bytes) {
                Some(index) => {
                    // A live flow may open a new row; take it from the slots.
                    while rows.len() <= index {
                        rows.push(self.slots[rows.len()].snapshot());
                    }
                    rows[index].add(bytes.upload, bytes.download);
                }
                None => unattributed.add(bytes.upload, bytes.download),
            }
        }
        (rows, unattributed)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    fn flow(chains: &[&str], host: &str, process: Option<&str>, upload: u64, download: u64) -> OpenConnection {
        OpenConnection {
            id: String::new(),
            host: host.into(),
            sniffed_host: None,
            sniffed_dns_mode: None,
            destination_ip: None,
            destination_port: 443,
            source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            source_port: 50000,
            kind: "HTTP",
            network: "tcp",
            process_name: process.map(Into::into),
            process_path: process.map(|name| format!("/usr/bin/{name}")),
            uid: None,
            dscp: 0,
            inbound_name: String::new(),
            inbound_user: None,
            special_rules: None,
            rematch_name: None,
            inbound_port: 0,
            chains: chains.iter().map(|name| (*name).to_owned()).collect(),
            traffic_profile: None,
            smart_decision: None,
            rule: String::new(),
            rule_payload: String::new(),
            start: std::time::SystemTime::now(),
            upload: Arc::new(AtomicU64::new(upload)),
            download: Arc::new(AtomicU64::new(download)),
            close: Arc::default(),
        }
    }

    fn meta(row: &ChainTraffic) -> Option<(&str, &str)> {
        row.meta.as_deref().map(|meta| (&*meta.host, &*meta.process))
    }

    fn totals(rows: &[ChainTraffic], unattributed: TrafficBytes) -> (u64, u64) {
        rows.iter().fold((unattributed.upload, unattributed.download), |(up, down), row| {
            (up + row.upload, down + row.download)
        })
    }

    #[test]
    fn chain_rows_are_split_by_host_and_process_with_metadata() {
        let mut traffic = ByChain::default();
        let chain = ["HK", "Proxy"];
        let closed = [
            flow(&chain, "a.example", Some("curl"), 10, 20),
            flow(&chain, "a.example", Some("curl"), 1, 2),
            flow(&chain, "b.example", Some("curl"), 3, 4),
            flow(&chain, "a.example", Some("chrome"), 5, 6),
            flow(&chain, "", None, 7, 8),
        ];
        for connection in &closed {
            traffic.retire(connection);
        }
        let live = [flow(&chain, "b.example", Some("curl"), 100, 200), flow(&chain, "c.example", None, 9, 9)];
        let (rows, unattributed) = traffic.snapshot(live.iter());
        assert_eq!(rows.len(), 5);
        let row = |host, process| rows.iter().find(|row| meta(row) == Some((host, process))).unwrap();
        assert_eq!((row("a.example", "curl").upload, row("a.example", "curl").download), (11, 22));
        assert_eq!((row("b.example", "curl").upload, row("b.example", "curl").download), (103, 204));
        assert_eq!((row("a.example", "chrome").upload, row("a.example", "chrome").download), (5, 6));
        assert_eq!((row("c.example", "").upload, row("c.example", "").download), (9, 9));
        let plain = rows.iter().find(|row| row.meta.is_none()).unwrap();
        assert_eq!((plain.upload, plain.download), (7, 8));
        let full = row("a.example", "curl").meta.clone().unwrap();
        assert_eq!(&*full.process_path, "/usr/bin/curl");
        assert_eq!(&*full.sniff_host, "");
        assert!(rows.iter().all(|row| (&*row.node, &*row.group) == ("HK", "Proxy")));
        // Every byte lands in exactly one row, as before the split.
        assert_eq!(totals(&rows, unattributed), (135, 249));
        assert_eq!((unattributed.upload, unattributed.download), (0, 0));

        // Rows keep their indices once a live flow closes.
        for connection in &live {
            traffic.retire(connection);
        }
        let (after, _) = traffic.snapshot(std::iter::empty());
        assert_eq!(after.len(), rows.len());
        for (before, after) in rows.iter().zip(&after) {
            assert_eq!(meta(before), meta(after));
            assert_eq!((before.upload, before.download), (after.upload, after.download));
        }
    }

    #[test]
    fn metadata_rows_are_bounded_and_overflow_keeps_the_chain() {
        let mut traffic = ByChain::default();
        let hosts: Vec<_> = (0..MAX_META_ROWS + 3).map(|index| format!("h{index}.example")).collect();
        for host in &hosts {
            traffic.retire(&flow(&["JP", "Auto"], host, None, 1, 1));
        }
        // An oversized metadata set is not stored.
        traffic.retire(&flow(&["JP", "Auto"], &"x".repeat(MAX_META_BYTES + 1), None, 2, 2));
        let (rows, unattributed) = traffic.snapshot(std::iter::empty());
        assert_eq!(rows.iter().filter(|row| row.meta.is_some()).count(), MAX_META_ROWS);
        let plain: Vec<_> = rows.iter().filter(|row| row.meta.is_none()).collect();
        assert_eq!(plain.len(), 1);
        assert_eq!((plain[0].upload, plain[0].download), (5, 5));
        assert_eq!(totals(&rows, unattributed), (hosts.len() as u64 + 2, hosts.len() as u64 + 2));
        assert_eq!((unattributed.upload, unattributed.download), (0, 0));

        // Chains are still capped independently of metadata rows.
        for index in 0..MAX_CHAINS {
            traffic.retire(&flow(&[&format!("n{index}"), "G"], "", None, 1, 0));
        }
        let (rows, unattributed) = traffic.snapshot(std::iter::empty());
        assert_eq!(unattributed.upload, 1);
        assert_eq!(rows.len(), MAX_META_ROWS + MAX_CHAINS);
    }
}
