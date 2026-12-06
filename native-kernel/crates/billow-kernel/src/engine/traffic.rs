use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde::Serialize;

use super::OpenConnection;

const MAX_CHAINS: usize = 1024;
const MAX_CHAIN_NAME_BYTES: usize = 512;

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

#[derive(Clone)]
pub(crate) struct ChainTraffic {
    pub profile: Option<Arc<TrafficProfile>>,
    pub node: Arc<str>,
    pub group: Arc<str>,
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

type ChainIndices = BTreeMap<Arc<str>, BTreeMap<Arc<str>, usize>>;

#[derive(Default)]
pub(super) struct ByChain {
    // The recorder uses the leaf and the outermost group, so intermediate
    // hops do not need separate counters. Each index stays stable for the
    // process; excess chains are still included in the overall byte totals.
    indices: BTreeMap<Option<Arc<TrafficProfile>>, ChainIndices>,
    slots: Vec<ChainSlot>,
    overflow: TrafficBytes,
    #[cfg(feature = "device-vpn")]
    udp_overflow: Option<Arc<UdpChainTraffic>>,
}

impl ByChain {
    fn index(&mut self, profile: &Option<Arc<TrafficProfile>>, node: &str, group: &str) -> Option<usize> {
        let node = node.trim();
        let group = group.trim();
        if let Some(index) = self.indices.get(profile)
            .and_then(|groups| groups.get(group))
            .and_then(|nodes| nodes.get(node))
        {
            return Some(*index);
        }
        if node.is_empty() || node.len().saturating_add(group.len()) > MAX_CHAIN_NAME_BYTES
            || self.slots.len() == MAX_CHAINS
        {
            return None;
        }
        let group: Arc<str> = group.into();
        let node: Arc<str> = node.into();
        let index = self.slots.len();
        self.indices.entry(profile.clone()).or_default()
            .entry(group.clone()).or_default().insert(node.clone(), index);
        self.slots.push(ChainSlot {
            closed: ChainTraffic { profile: profile.clone(), node, group, upload: 0, download: 0 },
            #[cfg(feature = "device-vpn")]
            udp: None,
        });
        Some(index)
    }

    #[cfg(feature = "device-vpn")]
    pub(super) fn udp(
        &mut self,
        profile: &Option<Arc<TrafficProfile>>,
        node: &str,
        group: &str,
    ) -> Arc<UdpChainTraffic> {
        let slot = match self.index(profile, node, group) {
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
                    if index == rows.len() {
                        rows.push(self.slots[index].snapshot());
                    }
                    rows[index].add(bytes.upload, bytes.download);
                }
                None => unattributed.add(bytes.upload, bytes.download),
            }
        }
        (rows, unattributed)
    }
}
