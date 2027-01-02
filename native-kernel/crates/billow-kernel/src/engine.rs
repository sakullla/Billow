//! Session engine: binds the mixed listener, evaluates rules, dials DIRECT
//! targets and copies bytes in both directions with bounded buffers.
//!
//! Every accepted connection is tracked until its task has returned, so after
//! [`Kernel::stop`] returns there are no live sessions, tasks or buffers.

use std::collections::HashMap;
use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, RwLock, RwLockReadGuard, Weak};
use std::task::{Context, Poll};
use std::time::Duration;


use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::config::{Action, Config, ConfigError, InType, LoadedConfig, NetworkKind, RoutingMode};
use crate::config::extra_inbound::{ExtraInbound, InboundKind};
use crate::config::{InboundAdmission, ipnet_like::IpNet};
use crate::dns::{DnsDialOptions, DnsPacketRoute, DnsRoute, DnsService, HostValue, HostsTable, RouteStreamBox};
use crate::groups::{DialCandidate, DialPlan, GroupError, GroupRegistry, Selected};
use crate::identity::Identity;
use crate::inbound::{self, HandshakeError, InboundAuth};
use crate::outbound::tls::ClientTls;
use crate::outbound::{self, DialError, DirectStage};
use crate::proxies::{IpVersion, Protocol, Proxy};
use crate::process::{FindProcessMode, LiveProcessMode, Owner, OwnerObservation};
use crate::rules::{MatchInput, RuleRef, RuleSet, RuleStep, Target};
use crate::smart_udp::{TftpRequest, UdpFlow};
use crate::sniff::{Inspection, Sniffer, TcpInspector, TcpSniffAttempt, TcpSniffFailures};
use crate::udp_queue::{PacketBudget, FLOW_PACKETS};

use crate::provider::{BootstrapRouter, Preparation, ReloadCaches, Router};

pub(crate) mod diagnostics;
pub use diagnostics::{
    CircuitBreakerEntry, ConnectionDiagnosticEvent, DiagnosticCode, MAX_DIAGNOSTIC_EVENTS,
};
pub(crate) use diagnostics::{CircuitBreakerRegistry, DiagnosticsBuffer};
mod forward_udp;
mod inbound_stream;
use inbound_stream::InboundStream;
mod listener_marks;
mod hysteria2;
mod naive;
mod tsubasa;
mod traffic;
mod udp_connections;
use udp_connections::{UdpConnections, UdpSlot};
mod udp_replies;
mod udp_streams;
use udp_streams::UdpStreams;
#[cfg(target_os = "linux")]
mod transparent;
mod udp_sniff;

/// Version of this kernel (crate version).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Options a host can set beyond [`Limits`].
#[derive(Debug, Clone, Default)]
pub struct KernelOptions {
    /// Standalone configuration identity, independent of its mutable YAML content.
    pub smart_profile_id: Option<String>,
    /// Directory that holds the selection cache (`cache.yaml`). `None`
    /// disables `profile.store-selected` persistence; the kernel warns when the
    /// configuration asks for it. The CLI and T25 pass the configuration
    /// directory (pinned uses `<homeDir>/cache.db`).
    pub cache_dir: Option<PathBuf>,
    /// Host log bus shared with `/logs`. A host that installs its own tracing
    /// logger can publish the same records to this bus (the CLI does), so the
    /// control stream carries engine events and not only controller events.
    pub log_bus: Option<crate::controller::LogBus>,
}

impl KernelOptions {
    fn smart_profile<'a>(&'a self, config: &'a Config) -> Option<&'a str> {
        self.smart_profile_id.as_deref().or(config.profile.smart_profile_id.as_deref())
    }

    fn attach_smart_history(&self, runtime: &RuntimeSnapshot) {
        if let (Some(dir), Some(id)) = (&self.cache_dir, self.smart_profile(&runtime.config)) {
            runtime.groups.attach_smart_history(dir, id);
        }
    }

    fn fake_ip_cache_path(&self, config: &Config) -> Option<PathBuf> {
        self.cache_dir
            .as_ref()
            .filter(|_| config.profile.store_fake_ip)
            .map(|dir| dir.join("fake-ip.json"))
    }
}

/// Tunables. Defaults keep memory bounded (R3/R4); T7 can shrink buffers for the extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum per-direction relay read size in bytes.
    pub buffer_size: usize,
    /// Sessions holding a slot at once; further connections wait in the backlog.
    pub max_sessions: usize,
    /// Deadline for the inbound handshake.
    pub handshake_timeout: Duration,
    /// Deadline for dialling the DIRECT target.
    pub dial_timeout: Duration,
    /// How long a SOCKS5 UDP association may stay idle before its sockets and
    /// buffers are released (the control connection normally closes first).
    pub udp_idle_timeout: Duration,
    /// Idle time allowed in the remaining direction after the first finishes.
    pub half_close_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            buffer_size: if cfg!(target_os = "ios") { 32 * 1024 } else { 64 * 1024 },
            max_sessions: 256,
            handshake_timeout: crate::config::default_handshake_timeout(),
            dial_timeout: Duration::from_secs(10),
            udp_idle_timeout: Duration::from_secs(60),
            half_close_timeout: Duration::from_secs(30),
        }
    }
}

/// Error returned by [`Kernel::start`].
#[derive(Debug, Clone, thiserror::Error)]
pub enum StartError {
    #[error("invalid kernel limits: {0}")]
    Limits(String),
    #[error("bind {addr} failed: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: Arc<io::Error>,
    },
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),
}

/// Per-session accounting exposed to hosts and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub accepted: u64,
    pub active: u64,
    pub completed: u64,
    pub rejected: u64,
    pub failed: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[derive(Default)]
pub(crate) struct Counters {
    pinned_udp_budget: OnceLock<PinnedUdpBudget>,
    udp_sniff_budget: OnceLock<udp_sniff::Budget>,
    udp_dns_slots: OnceLock<Arc<tokio::sync::Semaphore>>,
    hysteria2_stream_slots: OnceLock<tokio::sync::Semaphore>,
    hysteria2_quic_slots: OnceLock<tokio::sync::Semaphore>,
    naive_stream_slots: OnceLock<tokio::sync::Semaphore>,
    naive_quic_slots: OnceLock<tokio::sync::Semaphore>,
    pub(crate) accepted: AtomicU64,
    active: AtomicU64,
    completed: AtomicU64,
    rejected: AtomicU64,
    failed: AtomicU64,
    pub(crate) bytes_up: Arc<AtomicU64>,
    pub(crate) bytes_down: Arc<AtomicU64>,
    unattributed: traffic::TrafficCounters,
}

impl Counters {
    pub(crate) fn record_upload(&self, bytes: u64, route: Option<&AtomicU64>) {
        route.unwrap_or(&self.unattributed.upload).fetch_add(bytes, Ordering::Relaxed);
        self.bytes_up.fetch_add(bytes, Ordering::Release);
    }

    pub(crate) fn record_download(&self, bytes: u64, route: Option<&AtomicU64>) {
        route.unwrap_or(&self.unattributed.download).fetch_add(bytes, Ordering::Relaxed);
        self.bytes_down.fetch_add(bytes, Ordering::Release);
    }

    pub(crate) fn unattributed_traffic(&self) -> TrafficBytes {
        self.unattributed.snapshot()
    }

    pub(crate) fn snapshot(&self) -> Stats {
        Stats {
            accepted: self.accepted.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            completed: self.completed.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
        }
    }
}

/// One open, routed connection as the control API reports it. Pinned
/// `statistic.TrackerInfo` equivalent for the fields Billow reads.
pub(crate) struct OpenConnection {
    pub id: String,
    pub host: String,
    pub sniffed_host: Option<String>,
    pub sniffed_dns_mode: Option<SniffedDnsMode>,
    pub destination_ip: Option<IpAddr>,
    pub destination_port: u16,
    pub source_ip: IpAddr,
    pub source_port: u16,
    /// Pinned metadata `type`, such as `HTTP`, `Socks5` or `Tun`.
    pub kind: &'static str,
    pub network: &'static str,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub process_pid: Option<u32>,
    pub process_lineage: Option<Arc<crate::process::ProcessLineage>>,
    pub app_rule_id: Option<String>,
    pub match_origin: Option<crate::process::MatchOrigin>,
    pub split_lane_id: Option<String>,
    pub uid: Option<u32>,
    pub dscp: u8,
    pub inbound_name: String,
    pub inbound_user: Option<String>,
    pub special_rules: Option<Arc<str>>,
    pub rematch_name: Option<Arc<str>>,
    pub inbound_port: u16,
    pub chains: Vec<String>,
    pub(crate) traffic_profile: Option<Arc<TrafficProfile>>,
    pub smart_decision: Option<crate::smart_tcp::FlowDecision>,
    pub rule: &'static str,
    pub rule_payload: String,
    pub start: std::time::SystemTime,
    pub upload: Arc<AtomicU64>,
    pub download: Arc<AtomicU64>,
    pub(crate) close: Arc<tokio::sync::Notify>,
    // Several transports can share one UDP client task and one wake-up.
    pub(crate) close_requested: AtomicBool,
}

#[derive(Clone, Copy)]
pub(crate) enum SniffedDnsMode {
    Normal,
    Hosts,
}

impl SniffedDnsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Hosts => "hosts",
        }
    }
}

impl OpenConnection {
    fn traffic_bytes(&self) -> TrafficBytes {
        TrafficBytes {
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
        }
    }

    pub fn request_close(&self) {
        self.close_requested.store(true, Ordering::Release);
        self.close.notify_one();
    }
}

/// Live connection registry (`/connections`, `DELETE /connections/:id`).
#[derive(Default)]
pub(crate) struct ConnectionRegistry {
    state: Mutex<ConnectionState>,
    network_reset: watch::Sender<()>,
    lineage: Option<Arc<crate::process::ProcessLineageTracker>>,
}

#[derive(Default)]
struct ConnectionState {
    entries: std::collections::BTreeMap<String, Arc<OpenConnection>>,
    traffic: traffic::ByChain,
}

pub(crate) use traffic::{ChainTraffic, TrafficBytes, TrafficMeta, TrafficProfile};

impl ConnectionRegistry {
    pub fn with_lineage(lineage: Arc<crate::process::ProcessLineageTracker>) -> Self {
        Self {
            state: Mutex::new(ConnectionState::default()),
            network_reset: watch::Sender::default(),
            lineage: Some(lineage),
        }
    }

    pub fn len(&self) -> usize {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).entries.len()
    }

    pub fn register(self: &Arc<Self>, entry: OpenConnection) -> ConnectionGuard {
        let entry = Arc::new(entry);
        if let (Some(tracker), Some(pid)) = (&self.lineage, entry.process_pid) {
            let creation_time = entry
                .process_lineage
                .as_ref()
                .and_then(|l| l.chain.first())
                .map_or(0, |n| n.creation_time);
            let key = crate::process::ProcessKey { pid, creation_time };
            let domain = entry
                .sniffed_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .or((!entry.host.is_empty()).then_some(entry.host.as_str()));
            let target = entry.chains.last().map(String::as_str);
            let origin = entry.match_origin.unwrap_or_default();
            let session_id = entry
                .process_lineage
                .as_ref()
                .and_then(|l| l.session_id.as_deref());
            tracker.record_connection(
                key,
                domain,
                entry.app_rule_id.as_deref(),
                target,
                origin,
                session_id,
            );
        }
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .insert(entry.id.clone(), entry.clone());
        ConnectionGuard {
            registry: self.clone(),
            entry,
        }
    }

    pub fn snapshot(&self) -> Vec<Arc<OpenConnection>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .values()
            .cloned()
            .collect()
    }

    pub fn close(&self, id: &str) -> bool {
        let entry = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .get(id)
            .cloned();
        match entry {
            Some(entry) => {
                entry.request_close();
                true
            }
            None => false,
        }
    }

    pub fn close_matching<F>(&self, predicate: F) -> usize
    where
        F: Fn(&OpenConnection) -> bool,
    {
        let entries = self.snapshot();
        let mut closed = 0;
        for entry in &entries {
            if predicate(entry) {
                entry.request_close();
                closed += 1;
            }
        }
        closed
    }

    pub fn close_all(&self) -> usize {
        let entries = self.snapshot();
        for entry in &entries {
            entry.request_close();
        }
        entries.len()
    }

    fn subscribe_network_reset(&self) -> watch::Receiver<()> {
        self.network_reset.subscribe()
    }

    pub(crate) fn reset_network(&self) {
        let entries = self.snapshot();
        // Release in-progress dials too, before they can register on the old path.
        self.network_reset.send_replace(());
        for entry in entries {
            entry.request_close();
        }
    }

    fn remove(&self, id: &str) {
        let retired = {
            let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let retired = state.entries.remove(id);
            if let Some(entry) = &retired {
                state.traffic.retire(entry);
            }
            retired
        };
        if let (Some(tracker), Some(entry)) = (&self.lineage, retired.as_ref()) {
            if let Some(pid) = entry.process_pid {
                let creation_time = entry
                    .process_lineage
                    .as_ref()
                    .and_then(|l| l.chain.first())
                    .map_or(0, |n| n.creation_time);
                tracker.release_connection(crate::process::ProcessKey { pid, creation_time });
            }
        }
        drop(retired);
    }

    pub(crate) fn traffic_by_chain(&self) -> (Vec<ChainTraffic>, TrafficBytes) {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let ConnectionState { entries, traffic } = &mut *state;
        traffic.snapshot(entries.values().map(Arc::as_ref))
    }
}

/// Removes the entry when the session task ends for any reason.
pub(crate) struct ConnectionGuard {
    registry: Arc<ConnectionRegistry>,
    pub(crate) entry: Arc<OpenConnection>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.registry.remove(&self.entry.id);
    }
}

/// Shared, immutable session context for one configuration generation.
///
/// A reload builds a new [`RuntimeSnapshot`] and swaps the `Arc`; sessions that
/// already started keep the generation they evaluated until they finish, so
/// their rules, providers and DNS objects are reclaimed exactly then (R4).
pub(crate) struct RuntimeSnapshot {
    pub(crate) geo_update: Arc<crate::geodata::update::GeoUpdater>,
    pub config: Arc<Config>,
    pub(crate) traffic_profile: Option<Arc<TrafficProfile>>,
    mode: Arc<AtomicU8>,
    sniffing: Arc<AtomicBool>,
    tcp_sniff_failures: Option<Arc<TcpSniffFailures>>,
    pub(crate) process_mode: Arc<LiveProcessMode>,
    pub rules: Arc<RuleSet>,
    pub providers: Arc<crate::provider::RuleProviders>,
    pub groups: Arc<GroupRegistry>,
    /// Trust anchors of this generation: platform store plus the
    /// configuration's `tls.custom-cert`/`tls.certificate` entries.
    pub tls: Arc<ClientTls>,
    /// DNS runtime (T22); `None` when `dns.enable` is false or absent,
    /// in which case rule-time lookups use the OS resolver like the pinned
    /// engine's `SystemResolver` fallback.
    pub dns: Option<Arc<DnsService>>,
    /// Configured `hosts` trie plus the built-in `localhost` entry; active
    /// even when DNS is disabled (pinned `updateHosts`).
    pub hosts: Arc<HostsTable>,
    inbound_policy: Arc<RwLock<InboundPolicy>>,
    provider_route_state: Arc<RwLock<ProviderRouteState>>,
}

#[derive(Debug)]
struct ProviderRouteState {
    config: Arc<Config>,
    mode: Arc<AtomicU8>,
    rules: std::sync::Weak<RuleSet>,
}

#[derive(Clone)]
pub(crate) struct InboundPolicy {
    pub(crate) admission: InboundAdmission,
    pub(crate) auth: Arc<InboundAuth>,
}

fn own_runtime_config(mut config: Config) -> Arc<Config> {
    // Embedders can start multiple kernels from the same loaded configuration.
    // A replaced profile must only retire pools belonging to its own runtime.
    for proxy in &mut config.proxies {
        proxy.isolate_runtime_state();
    }
    Arc::new(config)
}

fn current_mode(mode: &AtomicU8) -> RoutingMode {
    match mode.load(Ordering::Relaxed) {
        mode if mode == RoutingMode::Direct as u8 => RoutingMode::Direct,
        mode if mode == RoutingMode::Global as u8 => RoutingMode::Global,
        _ => RoutingMode::Rule,
    }
}

enum PreparedReload {
    RulesOnly {
        next: Arc<RuntimeSnapshot>,
        base_runtime: Arc<RuntimeSnapshot>,
    },
    Full {
        next: Arc<RuntimeSnapshot>,
        caches: crate::provider::ReloadCaches,
        base_providers: Arc<crate::provider::RuleProviders>,
        base_cache_revision: u64,
    },
}

enum ReloadInstallOutcome {
    Installed,
    RetryFull,
}

fn config_non_rules_equal(old: &Config, next: &Config) -> bool {
    old.listen == next.listen
        && old.http_port == next.http_port
        && old.socks_port == next.socks_port
        && old.redir_port == next.redir_port
        && old.tproxy_port == next.tproxy_port
        && old.allow_lan == next.allow_lan
        && old.bind_ip == next.bind_ip
        && old.extra_inbounds == next.extra_inbounds
        && old.inbound_admission == next.inbound_admission
        && old.inbound_tcp == next.inbound_tcp
        && old.experimental == next.experimental
        && old.port_rebound_from == next.port_rebound_from
        && old.unified_delay == next.unified_delay
        && old.tcp_concurrent == next.tcp_concurrent
        && old.interface_name == next.interface_name
        && old.routing_mark == next.routing_mark
        && old.resource_http == next.resource_http
        && old.find_process_mode == next.find_process_mode
        && old.sniffer == next.sniffer
        && old.log_level == next.log_level
        && old.tcp_keepalive == next.tcp_keepalive
        && old.proxies == next.proxies
        && old.rule_providers == next.rule_providers
        && old.proxy_providers == next.proxy_providers
        && old.proxy_groups == next.proxy_groups
        && old.profile == next.profile
        && old.geodata_mode == next.geodata_mode
        && old.geodata_loader == next.geodata_loader
        && old.geosite_matcher == next.geosite_matcher
        && old.geo_auto_update == next.geo_auto_update
        && old.geo_update_interval == next.geo_update_interval
        && old.geox_url == next.geox_url
        && old.inbound_users == next.inbound_users
        && old.tls_roots == next.tls_roots
        && old.dns == next.dns
        && old.hosts == next.hosts
        && old.ipv6 == next.ipv6
        && old.tun == next.tun
        && old.controller == next.controller
        && old.standard_inbounds().collect::<Vec<_>>() == next.standard_inbounds().collect::<Vec<_>>()
}

fn live_runtime_matches_config(current: &RuntimeSnapshot, next: &Config) -> bool {
    let policy = current.inbound_policy();
    current.process_mode.get() == next.find_process_mode
        && current.sniffing() == next.sniffer.enabled
        && current.groups.ipv6.enabled() == next.ipv6
        && current.groups.unified_delay() == next.unified_delay
        && current.groups.egress.tcp_concurrent() == next.tcp_concurrent
        && current.groups.egress.interface() == next.interface_name
        && policy.admission == next.inbound_admission
        && policy.auth.users == next.inbound_users
}

fn rules_geodata_requirements(config: &Config) -> crate::config::GeodataRequirements {
    let mut requirements = crate::config::GeodataRequirements::default();
    for rule in &config.rules {
        requirements.collect_rule(rule);
    }
    for rules in config.sub_rules.values() {
        for rule in rules {
            requirements.collect_rule(rule);
        }
    }
    requirements
}

fn geodata_requirements_covered(
    available: &crate::config::GeodataRequirements,
    needed: &crate::config::GeodataRequirements,
    geodata_mode_dat: bool,
) -> bool {
    needed.geosite_keys.is_subset(&available.geosite_keys)
        && (!needed.geoip
            || (available.geoip
                && (!geodata_mode_dat || needed.geoip_keys.is_subset(&available.geoip_keys))))
        && (!needed.asn || available.asn)
}

struct StartupDownloads<'a> {
    handle: &'a tokio::runtime::Handle,
    stop: watch::Receiver<bool>,
    previous: Option<&'a RuntimeSnapshot>,
}

impl RuntimeSnapshot {
    pub(crate) fn inbound_policy(&self) -> RwLockReadGuard<'_, InboundPolicy> {
        self.inbound_policy.read().unwrap_or_else(|error| error.into_inner())
    }

    /// Returns `None` when the address is denied. Passes `None` to `read` when
    /// an admitted peer may connect without credentials.
    fn with_inbound_auth<T>(
        &self,
        entry: &ExtraInbound,
        address: IpAddr,
        read: impl FnOnce(Option<&Arc<InboundAuth>>) -> T,
    ) -> Option<T> {
        if !entry.uses_global_admission() {
            return Some(read(entry.auth.as_ref().filter(|auth| auth.is_enabled())));
        }
        let address = address.to_canonical();
        let policy = self.inbound_policy();
        policy.admission.allows(address).then(|| {
            let required = policy.auth.is_enabled() && !policy.admission.skips_auth(address);
            read(required.then_some(&policy.auth))
        })
    }

    pub(crate) fn mode(&self) -> RoutingMode {
        current_mode(&self.mode)
    }

    pub(crate) fn set_mode(&self, mode: RoutingMode) {
        self.mode.store(mode as u8, Ordering::Relaxed);
    }

    pub(crate) fn sniffing(&self) -> bool {
        self.sniffing.load(Ordering::Relaxed)
    }

    pub(crate) fn reset_tcp_sniff_failures(&self) {
        if let Some(failures) = &self.tcp_sniff_failures {
            failures.reset_network();
        }
    }

    pub(crate) fn begin_tcp_sniff(
        &self,
        host: &str,
        source: IpAddr,
        destination: Option<IpAddr>,
        port: u16,
        dns_mapped: bool,
    ) -> Option<TcpSniffAttempt<'_>> {
        let failures = self.tcp_sniff_failures.as_ref()?;
        if !self.sniffing()
            || !self.config.sniffer.wants_tcp(host, source, destination, port, dns_mapped, &self.rules)
        {
            return None;
        }
        failures.begin(
            destination.map(|ip| SocketAddr::new(ip, port)),
            Sniffer::forces_domain(host, &self.rules),
        )
    }

    pub(crate) fn sniffed_dns_mode(&self, target: &Target) -> Option<SniffedDnsMode> {
        target.sniffed_host.as_ref()?;
        if !target.host.is_empty() && self.hosts.search(&target.host, false).is_some_and(|(hosts, _)| {
            hosts.ips().iter().any(|ip| self.dns.as_ref().is_none_or(|dns| !dns.is_fake_ip(*ip)))
        }) {
            Some(SniffedDnsMode::Hosts)
        } else {
            Some(SniffedDnsMode::Normal)
        }
    }

    fn with_config(&self, config: Config) -> Self {
        Self {
            config: Arc::new(config),
            traffic_profile: self.traffic_profile.clone(),
            mode: self.mode.clone(),
            sniffing: self.sniffing.clone(),
            tcp_sniff_failures: self.tcp_sniff_failures.clone(),
            process_mode: self.process_mode.clone(),
            rules: self.rules.clone(),
            geo_update: self.geo_update.clone(),
            providers: self.providers.clone(),
            groups: self.groups.clone(),
            tls: self.tls.clone(),
            dns: self.dns.clone(),
            hosts: self.hosts.clone(),
            inbound_policy: self.inbound_policy.clone(),
            provider_route_state: self.provider_route_state.clone(),
        }
    }

    pub fn listen_port(&self) -> u16 {
        self.config.listen.port()
    }

    pub(crate) fn provider_routing(&self) -> ProviderRouting {
        ProviderRouting {
            config: self.config.clone(),
            state: self.provider_route_state.clone(),
            hosts: Arc::downgrade(&self.hosts),
            groups: Arc::downgrade(&self.groups),
            dns: self.dns.as_ref().map(Arc::downgrade),
        }
    }
}

/// The provider registry also belongs to the groups and rule set. A download
/// must not keep its owning profile alive after that profile is retired.
#[derive(Debug)]
pub(crate) struct ProviderRouting {
    pub(crate) config: Arc<Config>,
    state: Arc<RwLock<ProviderRouteState>>,
    hosts: std::sync::Weak<HostsTable>,
    groups: std::sync::Weak<GroupRegistry>,
    dns: Option<std::sync::Weak<DnsService>>,
}

impl ProviderRouting {
    pub(crate) async fn connect(&self, action: Option<Action>, host: &str, port: u16) -> Result<outbound::BoxStream, String> {
        let groups = self.groups.upgrade().ok_or("provider route stopped")?;
        let hosts = self.hosts.upgrade().ok_or("provider route stopped")?;
        let dns = self.dns.as_ref().and_then(std::sync::Weak::upgrade);
        let (host, ip) = prepare_destination(dns.as_deref(), &hosts, host, None)?;
        let mut target = Target::new(&host, ip)
            .with_port(port).with_network(NetworkKind::Tcp).with_inbound(0, InType::Inner)
            .with_process(Some("mihomo"), None);
        let plan = if let Some(action) = action {
            groups.resolve_dial_plan(action, &target, true, false)
        } else {
            let (config, mode, rules) = {
                let state = self.state.read().unwrap_or_else(|error| error.into_inner());
                let rules = state.rules.upgrade().ok_or("provider route stopped")?;
                (state.config.clone(), current_mode(&state.mode), rules)
            };
            let policy = RuleDialPolicy {
                process_mode: FindProcessMode::Off,
                mode,
                config: &config,
                groups: &groups,
                rules: &rules,
                hosts: &hosts,
                dns: dns.as_ref(),
                lineage: None,
                diagnostics: None,
                circuit_breakers: None,
                never_direct_dns_ports: false,
            };
            policy.evaluate(&mut target, None).await.1
        }.map_err(|error| error.to_string())?;
        let host = if target.host.is_empty() {
            target.ip.map(|ip| ip.to_string()).ok_or("provider destination is missing")?
        } else {
            target.host
        };
        groups.connect_provider(plan.primary.selected, &host, port).await
    }
}

/// Per-generation runtime plus the kernel-wide counters/limits.
///
/// Shared with the listener-less data planes (`tunnel`, feature `ios-vpn`), so
/// a packet path evaluates rules, groups and DNS against exactly the same
/// generation an accepted session would.
#[derive(Clone)]
pub(crate) struct SessionContext {
    pub(crate) runtime: Arc<RuntimeSnapshot>,
    live_runtime: Weak<SharedRuntime>,
    pub(crate) limits: Limits,
    pub(crate) counters: Arc<Counters>,
    pub(crate) connections: Arc<ConnectionRegistry>,
    pub(crate) lineage: Arc<crate::process::ProcessLineageTracker>,
    pub(crate) diagnostics: Arc<DiagnosticsBuffer>,
    pub(crate) circuit_breakers: Arc<CircuitBreakerRegistry>,
}

impl SessionContext {
    pub(crate) fn rule_policy(&self) -> RuleDialPolicy<'_> {
        let runtime = &self.runtime;
        RuleDialPolicy {
            process_mode: runtime.process_mode.get(),
            mode: runtime.mode(),
            config: &runtime.config,
            groups: &runtime.groups,
            rules: &runtime.rules,
            hosts: &runtime.hosts,
            dns: runtime.dns.as_ref(),
            lineage: Some(&self.lineage),
            diagnostics: Some(&self.diagnostics),
            circuit_breakers: Some(&self.circuit_breakers),
            never_direct_dns_ports: runtime.config.app_rules.is_active()
                || runtime.config.dns.fail_closed,
        }
    }

    pub(crate) fn listen_port(&self) -> u16 {
        self.runtime.listen_port()
    }

    pub(crate) fn current_dns(&self) -> Option<Arc<DnsService>> {
        self.live_runtime.upgrade()?.dns()
    }

    pub(crate) fn dns_provider(&self) -> impl Fn() -> Option<Arc<DnsService>> + Send + 'static {
        let runtime = self.live_runtime.clone();
        move || runtime.upgrade()?.dns()
    }
}

/// The current runtime generation. Reload swaps the inner `Arc` only after a
/// replacement has been fully built and validated.
pub(crate) struct SharedRuntime {
    current: std::sync::RwLock<Arc<RuntimeSnapshot>>,
    scheduler_stop: Mutex<Option<watch::Sender<bool>>>,
}

impl SharedRuntime {
    fn dns(&self) -> Option<Arc<DnsService>> {
        self.current.read().unwrap_or_else(|error| error.into_inner()).dns.clone()
    }

    pub fn snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Replace the generation; returns the previous one (dropped once its
    /// last session finishes). The caller stops the old scheduler first.
    pub fn replace(&self, next: Arc<RuntimeSnapshot>) -> Arc<RuntimeSnapshot> {
        let mut current = self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::replace(&mut *current, next)
    }
}

/// A running kernel. Dropping it without calling [`Kernel::stop`] stops it too.
pub struct Kernel {
    control: Arc<ControlCore>,
    controller: Option<crate::controller::Controller>,
    stop_tx: watch::Sender<bool>,
    supervisor: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// Shared state of one kernel process: the live generation, identity, counter
/// handles and the supervisor runtime handle. The control API and `Kernel`
/// both use it, so a reload never needs exclusive access to the kernel object.
pub(crate) struct ControlCore {
    pub runtime: Arc<SharedRuntime>,
    identity: std::sync::RwLock<Identity>,
    pub base_dir: PathBuf,
    pub geodata_dir: Option<PathBuf>,
    pub options: KernelOptions,
    pub limits: Limits,
    pub counters: Arc<Counters>,
    pub connections: Arc<ConnectionRegistry>,
    pub lineage: Arc<crate::process::ProcessLineageTracker>,
    pub diagnostics: Arc<DiagnosticsBuffer>,
    pub circuit_breakers: Arc<CircuitBreakerRegistry>,
    runtime_handle: Mutex<Option<tokio::runtime::Handle>>,
    listener_updates: watch::Sender<Option<Arc<InboundListeners>>>,
    pub(crate) controller_updates: watch::Sender<crate::controller::TcpControllers>,
    #[cfg(feature = "device-vpn")]
    pub(crate) device_tunnel: Mutex<std::sync::Weak<crate::tunnel::Inner>>,
    dns_updates: watch::Sender<Option<DnsListeners>>,
    reload_lock: Mutex<()>,
    pub(crate) delivered_network_events: Mutex<[u64; 3]>,
    #[cfg(feature = "desktop-tun")]
    desktop_tun: Mutex<Option<DesktopTunControl>>,
    #[cfg(feature = "desktop-tun")]
    pub(crate) tun_failure: Arc<tokio::sync::Notify>,
    pub log_bus: crate::controller::LogBus,
}

#[cfg(feature = "desktop-tun")]
struct DesktopTunControl {
    options: crate::desktop_tun::DesktopTunOptions,
    active: Option<crate::desktop_tun::DesktopTun>,
    config: Option<Arc<Config>>,
    /// Linux kill switch of a device whose replacement and restore both
    /// failed: it keeps the host blocking (fail-closed) until a later start
    /// adopts it, the TUN is disabled, or the kernel stops.
    held_kill_switch: Option<crate::desktop_tun::LinuxKillSwitch>,
}

#[cfg(feature = "desktop-tun")]
impl Drop for DesktopTunControl {
    fn drop(&mut self) {
        drop(self.active.take());
        if let Some(kill_switch) = self.held_kill_switch.take() {
            kill_switch.remove_now();
        }
    }
}

#[cfg(feature = "desktop-tun")]
impl DesktopTunControl {
    fn apply(&mut self, core: &Arc<ControlCore>, next: Arc<Config>) -> Result<(), StartError> {
        use crate::desktop_tun::route_plan::DeviceAddresses;
        if self.active.is_some() && self.config.as_ref().is_some_and(|old| {
            old.tun == next.tun && DeviceAddresses::from_config(old) == DeviceAddresses::from_config(&next)
        }) {
            return Ok(());
        }
        let retained_rule = self.active.as_ref().and_then(crate::desktop_tun::DesktopTun::retain_strict_ipv6);
        // Both lifetimes enforce the kill switch: hand its rules over so the
        // host keeps blocking while the device is replaced.
        let mut retained_kill_switch = self.held_kill_switch.take();
        if next.tun.kill_switch_active() {
            if let Some(kill_switch) = self.active.as_ref().and_then(crate::desktop_tun::DesktopTun::take_kill_switch) {
                if let Some(stale) = retained_kill_switch.replace(kill_switch) {
                    stale.remove_now();
                }
            }
        }
        drop(self.active.take());
        if !next.tun.enable {
            self.config = None;
            if let Some(kill_switch) = retained_kill_switch.take() {
                kill_switch.remove_now();
            }
            return Ok(());
        }
        let result = self.start_or_restore(core, next, retained_rule.as_ref(), &mut retained_kill_switch);
        // Unconsumed only when no device came up: keep blocking.
        self.held_kill_switch = retained_kill_switch;
        result
    }

    fn start_or_restore(
        &mut self,
        core: &Arc<ControlCore>,
        next: Arc<Config>,
        retained_rule: Option<&Arc<crate::desktop_tun::LinuxStrictIpv6Rule>>,
        retained_kill_switch: &mut Option<crate::desktop_tun::LinuxKillSwitch>,
    ) -> Result<(), StartError> {
        match crate::desktop_tun::DesktopTun::start_attached(&next, core, self.options.clone(), retained_rule, retained_kill_switch) {
            Ok(device) => {
                self.active = Some(device);
                self.config = Some(next);
                Ok(())
            }
            Err(error) => {
                if let Some(old) = self.config.take() {
                    match crate::desktop_tun::DesktopTun::start_attached(&old, core, self.options.clone(), retained_rule, retained_kill_switch) {
                        Ok(device) => {
                            self.active = Some(device);
                            self.config = Some(old);
                        }
                        Err(rollback) => return Err(StartError::Limits(format!("{error}; TUN restore failed: {rollback}"))),
                    }
                }
                Err(StartError::Limits(error))
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct ConfigPatch {
    pub ipv6: Option<bool>,
    pub interface_name: Option<String>,
    pub log_level: Option<crate::logging::LogLevel>,
    pub mode: Option<RoutingMode>,
    pub process_mode: Option<FindProcessMode>,
    pub sniffing: Option<bool>,
    pub unified_delay: Option<bool>,
    pub tcp_concurrent: Option<bool>,
    pub tun: Option<serde_json::Map<String, serde_json::Value>>,
    pub mixed_port: Option<u16>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub redir_port: Option<u16>,
    pub tproxy_port: Option<u16>,
    pub allow_lan: Option<bool>,
    pub bind_ip: Option<Option<IpAddr>>,
    pub authentication: Option<Vec<(String, String)>>,
    pub lan_allowed_ips: Option<Vec<IpNet>>,
    pub lan_disallowed_ips: Option<Vec<IpNet>>,
    pub skip_auth_prefixes: Option<Vec<IpNet>>,
}

impl ControlCore {
    pub(crate) fn update_runtime<T>(&self, update: impl FnOnce(Arc<RuntimeSnapshot>) -> T) -> T {
        let _guard = self.reload_lock.lock().unwrap_or_else(|error| error.into_inner());
        update(self.runtime.snapshot())
    }

    /// A local route lookup must see a complete TUN policy, including when
    /// a failed replacement rolls back. Unrelated reloads keep this identity.
    #[cfg(feature = "desktop-tun")]
    pub(crate) fn sample_desktop_route<T>(&self, probe: impl FnOnce() -> T) -> (Weak<Config>, T) {
        let tun = self.desktop_tun.lock().unwrap_or_else(|p| p.into_inner());
        let policy = tun
            .as_ref()
            .and_then(|control| control.config.as_ref())
            .map(Arc::downgrade)
            .unwrap_or_default();
        (policy, probe())
    }

    #[cfg(feature = "desktop-tun")]
    pub(crate) fn desktop_tun_uplink(&self) -> Option<(String, Option<String>, bool)> {
        let tun = self.desktop_tun.lock().unwrap_or_else(|p| p.into_inner());
        let lifecycle = tun.as_ref()?;
        let current = lifecycle.config.as_ref()?;
        if !(current.tun.auto_route || current.tun.auto_detect_interface) {
            return None;
        }
        let active = lifecycle.active.as_ref()?;
        Some((
            active.device_name().to_owned(),
            active.bound_interface().map(str::to_owned),
            current.tun.auto_detect_interface,
        ))
    }

    #[cfg(feature = "desktop-tun")]
    pub(crate) fn refresh_auto_tun_interface(&self, snapshot: &Arc<RuntimeSnapshot>, device: &str, interface: &str) -> bool {
        let _guard = self.reload_lock.lock().unwrap_or_else(|p| p.into_inner());
        if device == interface || !Arc::ptr_eq(snapshot, &self.runtime.snapshot()) { return false; }
        let mut tun = self.desktop_tun.lock().unwrap_or_else(|p| p.into_inner());
        let Some(active) = tun.as_mut().and_then(|t| t.active.as_mut()) else { return false; };
        if !snapshot.config.tun.auto_detect_interface || active.device_name() != device { return false; }
        active.refresh_auto_interface(interface);
        true
    }

    pub fn identity(&self) -> Identity {
        self.identity
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn set_identity(&self, identity: Identity) {
        *self
            .identity
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = identity;
    }

    pub(crate) fn runtime_resources(
        &self,
    ) -> Option<(Arc<RuntimeSnapshot>, tokio::runtime::Handle, watch::Receiver<bool>)> {
        let _guard = self.reload_lock.lock().unwrap_or_else(|error| error.into_inner());
        let handle = self.runtime_handle.lock().unwrap_or_else(|error| error.into_inner()).clone()?;
        let stop = self.runtime.scheduler_stop.lock().unwrap_or_else(|error| error.into_inner())
            .as_ref().map(watch::Sender::subscribe)?;
        Some((self.runtime.snapshot(), handle, stop))
    }

    fn can_fast_reload_rules(&self, current: &RuntimeSnapshot, next: &Config) -> bool {
        if self.tun_enabled() != next.tun.enable
            || !config_non_rules_equal(&current.config, next)
            || !live_runtime_matches_config(current, next)
        {
            return false;
        }
        // Only active LiveGeodata bindings are guaranteed to survive
        // `GeoUpdater::update_geo`, which rebuilds the database strictly from
        // `live.requirements()` and omits unused rule-provider fallback
        // selectors. Compare against the geodata selectors actually needed by
        // the recompiled `rules` and `sub-rules`.
        let available_geo = current.providers.geodata.requirements();
        let needed_geo = rules_geodata_requirements(next);
        geodata_requirements_covered(&available_geo, &needed_geo, next.geodata_mode)
    }

    /// Validate `yaml` against the live generation and build a replacement.
    /// When only `rules` / `sub-rules` / `x-billow-app-rules` / `mode` changed
    /// and all providers, geodata, proxies, groups, DNS, hosts, TUN, listeners,
    /// TLS roots, controller and sniffer are unchanged, take the pure-rules
    /// fast path: zero network I/O, zero disk I/O, zero `.mrs`/Geo
    /// decompression, reusing live providers/groups/dns/listeners/tun directly.
    fn prepare_reload(
        &self,
        mut loaded: LoadedConfig,
        allow_fast_rules: bool,
    ) -> Result<PreparedReload, StartError> {
        let (current, handle, stop) = self.runtime_resources()
            .ok_or_else(|| StartError::Limits("listener runtime has stopped".into()))?;
        if !loaded.config.controller.same_local_listeners(&current.config.controller) {
            return Err(StartError::Config(ConfigError::Unsupported(
                "external-controller-unix and external-controller-pipe cannot change on reload; restart the kernel"
                    .to_string(),
            )));
        }
        crate::config::extra_inbound::resolve_tunnel_hosts(&mut loaded.config.extra_inbounds)?;
        if allow_fast_rules && self.can_fast_reload_rules(&current, &loaded.config) {
            // Preserve the live proxy runtime carrier pools since `current.groups`
            // is reused directly without retiring outbound carriers.
            loaded.config.proxies = current.config.proxies.clone();
            let next_config = Arc::new(loaded.config);
            let rules = RuleSet::compile(&next_config, current.providers.clone())?;
            let next_mode = next_config
                .mode
                .as_deref()
                .and_then(RoutingMode::parse)
                .unwrap_or(RoutingMode::Rule);
            let next = Arc::new(RuntimeSnapshot {
                geo_update: current.geo_update.clone(),
                config: next_config,
                traffic_profile: current.traffic_profile.clone(),
                mode: Arc::new(AtomicU8::new(next_mode as u8)),
                sniffing: current.sniffing.clone(),
                tcp_sniff_failures: current.tcp_sniff_failures.clone(),
                process_mode: current.process_mode.clone(),
                rules,
                providers: current.providers.clone(),
                groups: current.groups.clone(),
                tls: current.tls.clone(),
                dns: current.dns.clone(),
                hosts: current.hosts.clone(),
                inbound_policy: current.inbound_policy.clone(),
                provider_route_state: current.provider_route_state.clone(),
            });
            return Ok(PreparedReload::RulesOnly {
                next,
                base_runtime: current,
            });
        }
        // Reload takes its compatible Fake-IP state from the actual live
        // generation at install time. A disk snapshot is only for cold start.
        let base_providers = current.providers.clone();
        let base_cache_revision = base_providers.lock_commits().revision;
        let (next, _, caches) = build_runtime(
            own_runtime_config(loaded.config),
            loaded.warnings,
            &self.geodata_dir,
            &self.base_dir,
            self.limits,
            &self.options,
            Preparation::Reload,
            Some(StartupDownloads { handle: &handle, stop, previous: Some(&current) }),
        )?;
        Ok(PreparedReload::Full { next, caches, base_providers, base_cache_revision })
    }

    /// Swap the live generation; the old one is released by its last session.
    fn install_reload(self: &Arc<Self>, prepared: PreparedReload) -> Result<ReloadInstallOutcome, StartError> {
        let _guard = self.reload_lock.lock().unwrap_or_else(|error| error.into_inner());
        let current = self.runtime.snapshot();
        let handle = self.runtime_handle.lock()
            .unwrap_or_else(|error| error.into_inner()).clone();
        let handle = handle.ok_or_else(|| StartError::Limits("listener runtime has stopped".into()))?;
        if self.listener_updates.is_closed() {
            return Err(StartError::Limits("listener runtime has stopped".into()));
        }
        match prepared {
            PreparedReload::RulesOnly { next, base_runtime } => {
                if !Arc::ptr_eq(&current, &base_runtime)
                    || !live_runtime_matches_config(&current, &next.config)
                    || self.tun_enabled() != next.config.tun.enable
                {
                    return Ok(ReloadInstallOutcome::RetryFull);
                }
                let previous_listeners = self
                    .listener_updates
                    .borrow()
                    .clone()
                    .ok_or_else(|| StartError::Limits("listener runtime has stopped".into()))?;
                let next_listeners = InboundListeners {
                    context: self.session_for(next.clone()),
                    tcp: previous_listeners.tcp.clone(),
                    udp: previous_listeners.udp.clone(),
                    _tls_watch: previous_listeners._tls_watch.clone(),
                };
                let next_addr = next_listeners.listen_addr();
                self.log_bus.set_output_level(crate::logging::LogLevel::from_config(&next.config));
                if let Some(dns) = &next.dns {
                    dns.set_route(Arc::new(EngineRoute {
                        mode: next.mode.clone(),
                        process_mode: next.process_mode.clone(),
                        hosts: next.hosts.clone(),
                        config: next.config.clone(),
                        rules: next.rules.clone(),
                        groups: Arc::downgrade(&next.groups),
                        dns: Arc::downgrade(dns),
                        tls: next.tls.clone(),
                        timeout: self.limits.dial_timeout,
                    }));
                }
                {
                    let mut route_state = next
                        .provider_route_state
                        .write()
                        .unwrap_or_else(|error| error.into_inner());
                    *route_state = ProviderRouteState {
                        config: next.config.clone(),
                        mode: next.mode.clone(),
                        rules: Arc::downgrade(&next.rules),
                    };
                }
                let old = self.runtime.replace(next.clone());
                self.listener_updates.send_replace(Some(Arc::new(next_listeners)));
                #[cfg(feature = "device-vpn")]
                self.sync_tunnel_app_policy(&next.config);
                close_connections_for_config_reload(&self.connections, &old, &next);
                self.set_identity({
                    let mut identity = self.identity();
                    identity.listen = next_addr;
                    identity.config_digest = next.config.digest.clone();
                    identity.rules = next.rules.rule_count();
                    identity.features = next.config.feature_summary();
                    identity
                });
                drop(old);
                return Ok(ReloadInstallOutcome::Installed);
            }
            PreparedReload::Full { next, caches, base_providers, base_cache_revision } => {
                let _runtime = handle.enter();
                let next_context = self.session_for(next.clone());
                let next_listeners = StagedInboundUpdate::prepare(self, next_context, &handle)?;
                let next_addr = next_listeners.listeners().listen_addr();
                let controllers = crate::controller::TcpControllers::prepare(
                    &next.config, &self, &self.controller_updates.borrow(), false,
                )?;
                let dns_changed = dns_addr(&next) != dns_addr(&current);
                let dns = if dns_changed { prepare_dns(&next)? } else { None };
                drop(_runtime);
                let mut provider_commit = current.providers.lock_commits();
                if caches.uses_cache
                    && (!Arc::ptr_eq(&base_providers, &current.providers)
                        || base_cache_revision != provider_commit.revision)
                {
                    return Err(StartError::Config(ConfigError::InvalidValue(
                        "provider caches changed while building the replacement configuration".into(),
                    )));
                }
                let installed_caches = caches.install()?;
                let previous_listeners = self.listener_updates.borrow().clone();
                let marks =
                    listener_marks::PendingMarks::stage(previous_listeners.as_deref(), next_listeners.listeners())?;
                self.apply_tun(next.config.clone(), false)?;
                marks.commit();
                drop(previous_listeners);
                if let Some(dns) = &next.dns {
                    dns.install_fake_ip(
                        current.dns.as_deref(),
                        self.options.fake_ip_cache_path(&next.config),
                    );
                } else if let Some(dns) = &current.dns {
                    dns.retire_fake_ip();
                }
                current.groups.retire_health_probes();
                if let Some(stop) = self
                    .runtime
                    .scheduler_stop
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    let _ = stop.send(true);
                }
                current.geo_update.retire();
                provider_commit.retired = true;
                next.groups.inherit_selections(&current.groups);
                let same_profile = self.options.smart_profile(&current.config) == self.options.smart_profile(&next.config);
                next.groups.inherit_smart_network(&current.groups);
                if !next.groups.smart_network_online() {
                    if let Some(dns) = &next.dns {
                        dns.change_network_path(false);
                    }
                }
                if same_profile && current.groups.has_smart() && next.groups.has_smart() {
                    current.groups.transfer_smart_to(&next.groups);
                } else {
                    current.groups.retire_smart();
                    self.options.attach_smart_history(&next);
                }
                self.log_bus.set_output_level(crate::logging::LogLevel::from_config(&next.config));
                let (scheduler_stop, scheduler_rx) = watch::channel(false);
                next.providers.attach_router(
                    &next, handle.clone(), scheduler_rx.clone(),
                );
                let old = self.runtime.replace(next.clone());
                old.groups.retire_outbound_carriers();
                installed_caches.commit();
                drop(provider_commit);
                next_listeners.commit();
                #[cfg(feature = "device-vpn")]
                self.sync_tunnel_app_policy(&next.config);
                close_connections_for_config_reload(&self.connections, &old, &next);
                self.controller_updates.send_replace(controllers);
                if dns_changed {
                    self.dns_updates.send_replace(dns);
                }
                *self
                    .runtime
                    .scheduler_stop
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(scheduler_stop);
                let active = next.clone();
                handle.spawn(async move {
                    active.spawn_geo_scheduler(scheduler_rx.clone());
                    active.providers.spawn_refreshes(scheduler_rx.clone());
                    active.groups.spawn_scheduler(scheduler_rx);
                });
                self.set_identity({
                    let mut identity = self.identity();
                    identity.listen = next_addr;
                    identity.config_digest = next.config.digest.clone();
                    identity.rules = next.rules.rule_count();
                    identity.features = next.config.feature_summary();
                    identity
                });
                drop(old);
                Ok(ReloadInstallOutcome::Installed)
            }
        }
    }

    pub(crate) fn checkpoint_smart_history(
        &self, profile: &str, instance: &str, bearer: &str,
    ) -> io::Result<bool> {
        let _guard = self.reload_lock.lock().unwrap_or_else(|p| p.into_inner());
        let runtime = self.runtime.snapshot();
        if bearer.is_empty() || bearer != runtime.config.controller.secret {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if self.identity().uuid != instance || self.options.smart_profile(&runtime.config) != Some(profile) {
            return Ok(false);
        }
        runtime.groups.checkpoint_smart().map(|()| true).map_err(io::Error::other)
    }

    pub(crate) fn clear_smart_history(&self, expected_profile: Option<&str>) -> std::io::Result<bool> {
        let _guard = self.reload_lock.lock().unwrap_or_else(|p| p.into_inner());
        let runtime = self.runtime.snapshot();
        if expected_profile.is_some() && expected_profile != self.options.smart_profile(&runtime.config) {
            return Ok(false);
        }
        runtime.groups.clear_smart().map(|()| true)
    }

    fn session_for(&self, runtime: Arc<RuntimeSnapshot>) -> Arc<SessionContext> {
        Arc::new(SessionContext {
            runtime,
            live_runtime: Arc::downgrade(&self.runtime),
            limits: self.limits,
            counters: self.counters.clone(),
            connections: self.connections.clone(),
            lineage: self.lineage.clone(),
            diagnostics: self.diagnostics.clone(),
            circuit_breakers: self.circuit_breakers.clone(),
        })
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn quic_policy_hook(self: &Arc<Self>) -> crate::tunnel::QuicPolicyHook {
        let core = Arc::downgrade(self);
        Arc::new(move |target: &Target, _is_proxied: bool| {
            if let Some(allow) = target.app_allow_quic {
                return Some(allow);
            }
            if let Some(lineage) = &target.process_lineage {
                if let Some(allow) = lineage.allow_quic {
                    return Some(allow);
                }
            }
            let core = core.upgrade()?;
            let runtime = core.runtime.snapshot();
            runtime
                .rules
                .app_rules
                .as_ref()
                .and_then(|app_rules| app_rules.quic_override_for_target(target))
        })
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn sync_tunnel_app_policy(self: &Arc<Self>, config: &Config) {
        let tunnel = self
            .device_tunnel
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .upgrade();
        if let Some(tunnel) = tunnel {
            tunnel.set_drop_quic_by_default(config.app_rules.drop_quic_by_default());
            tunnel.set_quic_policy_hook(Some(self.quic_policy_hook()));
            tunnel.set_block_ipv6_from_config(!config.ipv6);
            tunnel.set_dns_fail_closed_from_config(config.dns.fail_closed);
        }
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn packet_session(&self) -> Arc<SessionContext> {
        self.session_for(self.runtime.snapshot())
    }

    #[cfg(test)]
    pub(crate) fn test_session(&self) -> Arc<SessionContext> {
        self.session_for(self.runtime.snapshot())
    }

    pub(crate) fn tun_enabled(&self) -> bool {
        #[cfg(feature = "desktop-tun")]
        if let Some(tun) = self.desktop_tun.lock().unwrap_or_else(|error| error.into_inner()).as_ref() {
            return tun.active.is_some();
        }
        self.runtime.snapshot().config.tun.enable
    }

    fn apply_tun(self: &Arc<Self>, config: Arc<Config>, patch_active_options: bool) -> Result<(), StartError> {
        #[cfg(feature = "desktop-tun")]
        if let Some(tun) = self.desktop_tun.lock().unwrap_or_else(|error| error.into_inner()).as_mut() {
            return tun.apply(self, config);
        }
        if config.tun.enable != self.tun_enabled() {
            return Err(StartError::Config(ConfigError::Unsupported(
                "this host does not support changing tun.enable".into(),
            )));
        }
        if config.tun.enable && patch_active_options {
            return Err(StartError::Config(ConfigError::Unsupported(
                "this host owns the active TUN device and must apply its settings".into(),
            )));
        }
        Ok(())
    }

    pub(crate) fn patch(self: &Arc<Self>, patch: ConfigPatch) -> Result<(), StartError> {
        let _guard = self.reload_lock.lock().unwrap_or_else(|error| error.into_inner());
        let handle = self.runtime_handle.lock().unwrap_or_else(|error| error.into_inner()).clone()
            .ok_or_else(|| StartError::Limits("listener runtime has stopped".into()))?;
        let current = self.runtime.snapshot();
        let move_listener = patch.mixed_port.is_some() || patch.http_port.is_some() || patch.socks_port.is_some()
            || patch.redir_port.is_some() || patch.tproxy_port.is_some()
            || patch.allow_lan.is_some() || patch.bind_ip.is_some();
        let update_policy = patch.authentication.is_some() || patch.lan_allowed_ips.is_some()
            || patch.lan_disallowed_ips.is_some() || patch.skip_auth_prefixes.is_some();
        let config = &current.config;
        let mut warnings = Vec::new();
        let tun = patch.tun.map(|fields| crate::config::patch_tun(&config.tun, fields, &mut warnings))
            .transpose()?
            .filter(|tun| tun != &config.tun || tun.enable != self.tun_enabled());
        let change_tun = tun.is_some();
        let next = if move_listener || change_tun {
            let mut next = (**config).clone();
            if move_listener {
                next.allow_lan = patch.allow_lan.unwrap_or(config.allow_lan);
                next.bind_ip = patch.bind_ip.unwrap_or(config.bind_ip);
                let ip = if next.allow_lan {
                    next.bind_ip.unwrap_or(IpAddr::from([0, 0, 0, 0]))
                } else {
                    next.bind_ip.filter(|ip| ip.is_loopback()).unwrap_or(IpAddr::from([127, 0, 0, 1]))
                };
                next.listen.set_ip(ip);
                if let Some(port) = patch.mixed_port { next.set_mixed_port(port); }
                next.http_port = patch.http_port.unwrap_or(config.http_port);
                next.socks_port = patch.socks_port.unwrap_or(config.socks_port);
                next.redir_port = patch.redir_port.unwrap_or(config.redir_port);
                next.tproxy_port = patch.tproxy_port.unwrap_or(config.tproxy_port);
            }
            if let Some(tun) = tun {
                next.tun = tun;
            }
            let mut next = current.with_config(next);
            if move_listener && update_policy {
                // A retiring LAN listener must keep enforcing its old policy
                // until the replacement address and policy are ready together.
                next.inbound_policy = Arc::new(RwLock::new(current.inbound_policy().clone()));
            }
            Some(Arc::new(next))
        } else {
            None
        };
        let runtime = next.as_ref().unwrap_or(&current);
        let listeners = if move_listener {
            let _runtime = handle.enter();
            Some(StagedInboundUpdate::prepare(
                self,
                self.session_for(runtime.clone()),
                &handle,
            )?)
        } else {
            None
        };
        {
            let previous_listeners = listeners.as_ref().and_then(|_| self.listener_updates.borrow().clone());
            let marks = listeners
                .as_ref()
                .map(|next| listener_marks::PendingMarks::stage(
                    previous_listeners.as_deref(), next.listeners(),
                ))
                .transpose()?;
            if change_tun {
                self.apply_tun(runtime.config.clone(), true)?;
            }
            if let Some(marks) = marks {
                marks.commit();
            }
        }
        if let Some(enabled) = patch.ipv6 {
            runtime.groups.ipv6.set(enabled);
            #[cfg(feature = "device-vpn")]
            if let Some(tunnel) = self
                .device_tunnel
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .upgrade()
            {
                tunnel.set_block_ipv6_from_config(!enabled);
            }
        }
        if let Some(enabled) = patch.tcp_concurrent {
            runtime.groups.egress.set_tcp_concurrent(enabled);
        }
        if patch.interface_name.is_some_and(|name| runtime.groups.egress.set_interface(name)) {
            runtime.reset_tcp_sniff_failures();
            runtime.groups.invalidate_idle_carriers();
            if let Some(dns) = &runtime.dns { dns.change_resolvers(); }
        }
        if let Some(level) = patch.log_level {
            self.log_bus.set_output_level(level);
        }
        if let Some(unified) = patch.unified_delay {
            runtime.groups.set_unified_delay(unified);
        }
        if let Some(process_mode) = patch.process_mode {
            runtime.process_mode.set(process_mode);
        }
        if let Some(enabled) = patch.sniffing {
            runtime.sniffing.store(enabled && runtime.config.sniffer.enabled, Ordering::Relaxed);
        }
        if let Some(mode) = patch.mode {
            let previous_mode = runtime.mode();
            runtime.set_mode(mode);
            if previous_mode != mode {
                close_connections_for_mode_change(&self.connections, runtime, previous_mode, mode);
            }
        }
        let policy_changed = if update_policy {
            let mut policy = runtime.inbound_policy.write().unwrap_or_else(|error| error.into_inner());
            let mut changed = false;
            if let Some(users) = patch.authentication.filter(|users| *users != policy.auth.users) {
                policy.auth = Arc::new(InboundAuth { users });
                changed = true;
            }
            let InboundAdmission { allowed, denied, skip_auth } = &mut policy.admission;
            for (current, updated) in [
                (allowed, patch.lan_allowed_ips),
                (denied, patch.lan_disallowed_ips),
                (skip_auth, patch.skip_auth_prefixes),
            ] {
                if let Some(prefixes) = updated {
                    changed |= current.as_ref() != Some(&prefixes);
                    *current = Some(prefixes);
                }
            }
            changed
        } else {
            false
        };
        if let Some(next) = next {
            self.runtime.replace(next);
        }
        if change_tun {
            self.controller_updates.send_modify(|_| {});
        }
        if let Some(listeners) = listeners {
            let mut identity = self.identity();
            identity.listen = listeners.listeners().listen_addr();
            listeners.commit();
            self.set_identity(identity);
        } else if policy_changed {
            self.listener_updates.send_modify(|_| {});
        }
        for warning in warnings {
            self.log_bus.publish("warning", warning);
        }
        Ok(())
    }

    fn replace_inbound_listeners(&self, next: InboundListeners) {
        let mut retirement = None;
        if let Some(previous) = self.listener_updates.borrow().as_ref() {
            for (socket, _) in &previous.tcp {
                if !next.tcp.iter().any(|(active, _)| Arc::ptr_eq(socket, active)) {
                    socket.notify_on_release(&mut retirement);
                }
            }
            for listener in &previous.udp {
                if !next.udp.iter().any(|active| Arc::ptr_eq(&listener.socket, &active.socket)) {
                    listener.socket.notify_on_release(&mut retirement);
                }
            }
        }
        self.listener_updates.send_replace(Some(Arc::new(next)));
        if let Some((sender, receiver)) = retirement {
            drop(sender);
            // The last UDP forwarding task may still own the socket after the
            // accept loop has swapped generations. Wait before returning to a
            // caller that can immediately enable the same port again.
            if receiver.recv_timeout(Duration::from_secs(2)) == Err(mpsc::RecvTimeoutError::Timeout) {
                warn!("retired inbound sockets still open after configuration update");
            }
        }
    }

    /// `PUT /configs` implementation: build first, then swap.
    pub fn reload(self: &Arc<Self>, yaml: &str) -> Result<Vec<String>, StartError> {
        let loaded = crate::config::load_profile_config_in(yaml, "<reload>", &self.base_dir)?;
        self.reload_loaded(loaded)
    }

    pub(crate) fn reload_loaded(
        self: &Arc<Self>,
        loaded: LoadedConfig,
    ) -> Result<Vec<String>, StartError> {
        let warnings = loaded.warnings.clone();
        let next = self.prepare_reload(loaded.clone(), true)?;
        if matches!(self.install_reload(next)?, ReloadInstallOutcome::RetryFull) {
            let full = self.prepare_reload(loaded, false)?;
            self.install_reload(full)?;
        }
        Ok(warnings)
    }
}

impl Kernel {
    /// Load `path`, compile rules (geodata from `geodata_dir`) and bind the listener.
    pub fn start(
        path: &std::path::Path,
        geodata_dir: Option<PathBuf>,
        limits: Limits,
    ) -> Result<(Kernel, Vec<String>), StartError> {
        let yaml = std::fs::read_to_string(path).map_err(|e| {
            StartError::Config(ConfigError::Invalid(format!("{}: {e}", path.display())))
        })?;
        let loaded = crate::config::load_profile_config(&yaml, &path.display().to_string())?;
        let base_dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        drop(yaml);
        Kernel::start_loaded(loaded, geodata_dir, base_dir, limits, &KernelOptions::default())
    }

    /// Start from YAML text (embedding hosts such as the iOS extension use this entry).
    pub fn start_from_yaml(
        yaml: &str,
        geodata_dir: Option<PathBuf>,
        limits: Limits,
    ) -> Result<(Kernel, Vec<String>), StartError> {
        let base_dir = geodata_dir.clone().unwrap_or_else(|| PathBuf::from("."));
        let loaded = crate::config::load_profile_config_in(yaml, "<inline>", &base_dir)?;
        Kernel::start_loaded(loaded, geodata_dir, base_dir, limits, &KernelOptions::default())
    }

    /// Start from a [`LoadedConfig`]; returns warnings so hosts can surface them.
    pub fn start_with_yaml(
        loaded: &LoadedConfig,
        geodata_dir: Option<PathBuf>,
        limits: Limits,
    ) -> Result<(Kernel, Vec<String>), StartError> {
        let base_dir = geodata_dir.clone().unwrap_or_else(|| PathBuf::from("."));
        Kernel::start_with_dir(loaded, geodata_dir, base_dir, limits)
    }

    /// Start from a [`LoadedConfig`] with an explicit directory for relative
    /// provider paths (the CLI passes the configuration file's directory).
    pub fn start_with_dir(
        loaded: &LoadedConfig,
        geodata_dir: Option<PathBuf>,
        base_dir: PathBuf,
        limits: Limits,
    ) -> Result<(Kernel, Vec<String>), StartError> {
        Kernel::start_with_options(loaded, geodata_dir, base_dir, limits, &KernelOptions::default())
    }

    /// Compile the configuration using local inputs only. Remote providers
    /// contribute their declared fallback until the kernel is started.
    pub fn check_config(
        loaded: &LoadedConfig,
        geodata_dir: Option<PathBuf>,
        base_dir: PathBuf,
        limits: Limits,
    ) -> Result<(), StartError> {
        build_runtime(
            Arc::new(loaded.config.clone()),
            loaded.warnings.clone(),
            &geodata_dir,
            &base_dir,
            limits,
            &KernelOptions::default(),
            Preparation::Check,
            None,
        )?;
        Ok(())
    }

    /// Start with host options (selection cache location).
    pub fn start_with_options(
        loaded: &LoadedConfig,
        geodata_dir: Option<PathBuf>,
        base_dir: PathBuf,
        limits: Limits,
        options: &KernelOptions,
    ) -> Result<(Kernel, Vec<String>), StartError> {
        Self::start_loaded(loaded.clone(), geodata_dir, base_dir, limits, options)
    }

    /// Start with a configuration the caller can transfer to the runtime.
    pub fn start_loaded(
        mut loaded: LoadedConfig,
        geodata_dir: Option<PathBuf>,
        base_dir: PathBuf,
        limits: Limits,
        options: &KernelOptions,
    ) -> Result<(Kernel, Vec<String>), StartError> {
        crate::config::extra_inbound::resolve_tunnel_hosts(&mut loaded.config.extra_inbounds)?;
        let supervisor_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("billow-kernel")
            .enable_all()
            .build()
            .map_err(|error| StartError::Limits(format!("supervisor runtime: {error}")))?;
        let runtime_handle = supervisor_runtime.handle().clone();
        let (scheduler_stop, scheduler_rx) = watch::channel(false);
        let built = build_runtime(
            own_runtime_config(loaded.config),
            loaded.warnings,
            &geodata_dir,
            &base_dir,
            limits,
            options,
            Preparation::Start,
            Some(StartupDownloads { handle: &runtime_handle, stop: scheduler_rx.clone(), previous: None }),
        );
        let (runtime, warnings, caches) = match built {
            Ok(built) => built,
            Err(error) => {
                supervisor_runtime.shutdown_background();
                return Err(error);
            }
        };
        let config = runtime.config.clone();
        let counters = Arc::new(Counters::default());
        let lineage = Arc::new(crate::process::ProcessLineageTracker::new());
        let diagnostics = Arc::new(DiagnosticsBuffer::new());
        let circuit_breakers = Arc::new(CircuitBreakerRegistry::new());
        let connections = Arc::new(ConnectionRegistry::with_lineage(lineage.clone()));
        let (stop_tx, stop_rx) = watch::channel(false);
        let shared = Arc::new(SharedRuntime {
            current: std::sync::RwLock::new(runtime.clone()),
            scheduler_stop: Mutex::new(Some(scheduler_stop)),
        });
        let context = Arc::new(SessionContext {
            runtime: runtime.clone(),
            live_runtime: Arc::downgrade(&shared),
            limits,
            counters: counters.clone(),
            connections: connections.clone(),
            lineage: lineage.clone(),
            diagnostics: diagnostics.clone(),
            circuit_breakers: circuit_breakers.clone(),
        });
        runtime.providers.attach_router(
            &runtime, runtime_handle.clone(), scheduler_rx.clone(),
        );
        let bound = {
            let _runtime = runtime_handle.enter();
            InboundListeners::prepare(context, None).and_then(|listeners| {
                prepare_dns(&runtime).map(|dns| (listeners, dns))
            })
        };
        let (listeners, dns_listeners) = match bound {
            Ok(bound) => bound,
            Err(error) => {
                supervisor_runtime.shutdown_background();
                return Err(error);
            }
        };
        let installed_caches = match caches.install() {
            Ok(installed) => installed,
            Err(error) => {
                supervisor_runtime.shutdown_background();
                return Err(error.into());
            }
        };
        let local = listeners.listen_addr();
        options.attach_smart_history(&runtime);
        if std::env::var_os("BILLOW_NETWORK_OFFLINE").as_deref() == Some(std::ffi::OsStr::new("1")) {
            runtime.groups.set_smart_network(false);
        }
        if std::env::var_os("BILLOW_NETWORK_SLEEPING").as_deref() == Some(std::ffi::OsStr::new("1")) {
            runtime.groups.suspend_health_probes();
        }
        let (listener_updates, listener_rx) = watch::channel(Some(Arc::new(listeners)));
        let (dns_updates, dns_rx) = watch::channel(dns_listeners);
        let shared_for_thread = shared.clone();
        let supervisor = std::thread::Builder::new()
            .name("billow-kernel-supervisor".to_string())
            .spawn(move || {
                supervisor_thread(
                    supervisor_runtime,
                    shared_for_thread,
                    scheduler_rx,
                    stop_rx,
                    listener_rx,
                    dns_rx,
                )
            })
            .map_err(|e| StartError::Limits(format!("spawn supervisor: {e}")))?;
        let mut identity = Identity::new(VERSION, local, &config, &geodata_dir, runtime.rules.rule_count());
        identity.listen = local;
        let (controller_updates, controller_rx) = watch::channel(Default::default());
        let control = Arc::new(ControlCore {
            runtime: shared,
            identity: std::sync::RwLock::new(identity),
            base_dir,
            geodata_dir,
            options: options.clone(),
            limits,
            counters,
            connections,
            lineage,
            diagnostics,
            circuit_breakers,
            runtime_handle: Mutex::new(Some(runtime_handle.clone())),
            controller_updates,
            #[cfg(feature = "device-vpn")]
            device_tunnel: Mutex::new(std::sync::Weak::new()),
            listener_updates,
            dns_updates,
            reload_lock: Mutex::new(()),
            delivered_network_events: Mutex::new([0; 3]),
            #[cfg(feature = "desktop-tun")]
            desktop_tun: Mutex::new(None),
            #[cfg(feature = "desktop-tun")]
            tun_failure: Arc::default(),
            log_bus: options
                .log_bus
                .clone()
                .unwrap_or_else(crate::controller::LogBus::new),
        });
        control.log_bus.set_output_level(crate::logging::LogLevel::from_config(&config));
        let mut kernel = Kernel {
            control,
            controller: None,
            stop_tx,
            supervisor: Mutex::new(Some(supervisor)),
        };
        let controller = crate::controller::Controller::start(&kernel, &runtime_handle, controller_rx);
        kernel.controller = controller;
        let identity = kernel.identity();
        info!(
            instance = %identity.uuid, pid = identity.pid, version = VERSION, listen = %local,
            "billow-kernel started; {}", config.feature_summary()
        );
        installed_caches.commit();
        Ok((kernel, warnings))
    }

    /// A session context for a data plane that owns no listener (the iOS
    /// Packet Tunnel and the Android VpnService fd pump behind
    /// `feature = "device-vpn"`, and, later, a desktop TUN). The snapshot is
    /// the current generation, so a reload affects the next flow and an
    /// in-flight flow keeps the generation it started with.
    #[cfg(feature = "desktop-tun")]
    pub fn configure_desktop_tun(&self, options: crate::desktop_tun::DesktopTunOptions) -> Result<(), StartError> {
        let _guard = self.control.reload_lock.lock().unwrap_or_else(|error| error.into_inner());
        let mut tun = self.control.desktop_tun.lock().unwrap_or_else(|error| error.into_inner());
        if tun.is_some() {
            return Err(StartError::Limits("desktop TUN control already initialized".into()));
        }
        let mut lifecycle = DesktopTunControl { options, active: None, config: None, held_kill_switch: None };
        lifecycle.apply(&self.control, self.config())?;
        *tun = Some(lifecycle);
        Ok(())
    }

    #[cfg(feature = "desktop-tun")]
    pub async fn wait_for_desktop_tun_loss(&self) {
        loop {
            self.control.tun_failure.notified().await;
            let tun = self.control.desktop_tun.lock().unwrap_or_else(|error| error.into_inner());
            if tun.as_ref().and_then(|tun| tun.active.as_ref()).is_some_and(|tun| !tun.running()) {
                return;
            }
        }
    }

    /// Correlatable instance identity (uuid, pid, version, listener, config digest).
    pub fn identity(&self) -> Identity {
        self.control.identity()
    }

    /// First proxy TCP listener, or the configured bind IP with port zero if all are disabled.
    pub fn listen_addr(&self) -> SocketAddr {
        self.control.identity().listen
    }

    /// Host-supplied metadata such as the actual port override used at start.
    pub fn set_identity(&mut self, identity: Identity) {
        self.control.set_identity(identity);
    }

    pub fn config(&self) -> Arc<Config> {
        self.control.runtime.snapshot().config.clone()
    }

    /// The live generation (T25 control API reads one snapshot per request).
    #[allow(dead_code)]
    pub(crate) fn runtime_snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.control.runtime.snapshot()
    }

    /// Actual control-API addresses for hosts and tests.
    pub fn controller_addrs(
        &self,
    ) -> (Option<SocketAddr>, Option<SocketAddr>, Option<PathBuf>) {
        let (tcp, tls) = self.control.controller_updates.borrow().addresses();
        let unix = self.controller.as_ref().and_then(|controller| {
            controller.unix_path().map(std::path::Path::to_path_buf)
        });
        (tcp, tls, unix)
    }

    pub(crate) fn control(&self) -> Arc<ControlCore> {
        self.control.clone()
    }

    pub fn limits(&self) -> Limits {
        self.control.limits
    }

    /// The `/logs` broadcast bus (also usable by a host logger).
    pub fn log_bus(&self) -> crate::controller::LogBus {
        self.control.log_bus.clone()
    }

    /// Process lineage, tombstone & CLI/Job session tracker.
    pub fn lineage_tracker(&self) -> Arc<crate::process::ProcessLineageTracker> {
        self.control.lineage.clone()
    }

    /// Bounded 512-entry connection diagnostic event ring buffer.
    pub fn diagnostics_buffer(&self) -> Arc<DiagnosticsBuffer> {
        self.control.diagnostics.clone()
    }

    /// Active Exit Guard circuit-breaker registry.
    pub fn circuit_breakers(&self) -> Arc<CircuitBreakerRegistry> {
        self.control.circuit_breakers.clone()
    }

    /// Provider registry (rule + proxy snapshots) for hosts and the T25 API.
    pub fn providers(&self) -> Arc<crate::provider::RuleProviders> {
        self.control.runtime.snapshot().providers.clone()
    }

    /// Group runtime: status list, selection and health probes (T25 builds its
    /// API from this handle).
    pub fn groups(&self) -> Arc<GroupRegistry> {
        self.control.runtime.snapshot().groups.clone()
    }

    /// DNS runtime (T22); `None` when the configuration disables DNS.
    pub fn dns(&self) -> Option<Arc<DnsService>> {
        self.control.runtime.snapshot().dns.clone()
    }

    /// Effective `hosts` table (configured entries, `localhost`, and the
    /// platform hosts file when `use-system-hosts` is on).
    pub fn hosts_table(&self) -> Arc<HostsTable> {
        self.control.runtime.snapshot().hosts.clone()
    }

    /// Apply a validated configuration payload to the live kernel (the
    /// `PUT /configs` path). Returns the warnings of the new generation.
    pub fn reload(&self, yaml: &str) -> Result<Vec<String>, StartError> {
        self.control.reload(yaml)
    }

    /// Group statuses (`now`, `all`, per-member liveness/delay).
    pub fn group_statuses(&self) -> Vec<crate::groups::GroupStatus> {
        self.groups().snapshot()
    }

    /// Fix a group's selection; `Ok(false)` means the member does not exist.
    pub fn select_group(&self, group: &str, member: &str) -> Result<bool, crate::groups::GroupError> {
        self.control.update_runtime(|runtime| runtime.groups.select(group, member))
    }

    /// Re-read one rule provider. On failure the old snapshot stays in use.
    pub fn update_rule_provider(
        &self,
        name: &str,
    ) -> Result<crate::provider::ProviderUpdate, ConfigError> {
        self.providers().update_rule_provider(name)
    }

    pub fn update_all_rule_providers(
        &self,
    ) -> (Vec<crate::provider::ProviderUpdate>, Vec<ConfigError>) {
        self.providers().update_all_rule_providers()
    }

    pub fn update_proxy_provider(
        &self,
        name: &str,
    ) -> Result<crate::provider::ProviderUpdate, ConfigError> {
        let groups = self.groups();
        let update = self.providers().update_proxy_provider(name)?;
        // Pinned `baseProvider.setProxies` starts a health check immediately
        // when the snapshot is swapped. The scheduler forces the provider's
        // tasks on its next tick (and the generation watch covers providers
        // updated through `providers()` directly).
        groups.note_provider_update(name);
        Ok(update)
    }

    pub fn stats(&self) -> Stats {
        self.control.counters.snapshot()
    }

    /// Evaluate a destination without accepting a connection (diagnostics/tests).
    /// Returns the action and a human-readable `rule -> ACTION` label.
    pub fn evaluate(&self, host: &str, ip: Option<IpAddr>) -> (Action, String) {
        let runtime = self.control.runtime.snapshot();
        let m = runtime.rules.evaluate_preview(&Target::new(host, ip), None);
        (m.action, m.label(&runtime.config))
    }

    /// Evaluate a full [`Target`] (port, network, source address, listener type,
    /// process metadata). Used by diagnostics and provider/rule tests.
    pub fn evaluate_target(&self, target: &Target) -> (Action, String) {
        let runtime = self.control.runtime.snapshot();
        let m = runtime.rules.evaluate_preview(target, Some(&runtime.groups));
        (m.action, m.label(&runtime.config))
    }

    /// Stop accepting, wait for every session task and the listener to exit.
    pub fn stop(&mut self) -> io::Result<()> {
        {
            let current = self.control.runtime.snapshot();
            current.geo_update.retire();
            current.groups.retire_health_probes();
        }
        // Release probes and routed provider requests before joining a local
        // controller. Recheck the live generation once it cannot reload again.
        if let Some(stop) = self.control.runtime.scheduler_stop.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()).as_ref()
        {
            let _ = stop.send(true);
        }
        if let Some(mut controller) = self.controller.take() {
            controller.stop();
        }
        if let Some(stop) = self
            .control
            .runtime
            .scheduler_stop
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let _ = stop.send(true);
        }
        {
            let _guard = self.control.reload_lock.lock().unwrap_or_else(|error| error.into_inner());
            self.control.runtime_handle.lock().unwrap_or_else(|error| error.into_inner()).take();
            let current = self.control.runtime.snapshot();
            current.providers.lock_commits().retired = true;
            current.geo_update.retire();
            current.groups.retire_health_probes();
            current.groups.retire_smart();
            current.groups.retire_outbound_carriers();
            #[cfg(feature = "desktop-tun")]
            drop(self.control.desktop_tun.lock().unwrap_or_else(|error| error.into_inner()).take());
            self.control.listener_updates.send_replace(None);
            self.control.dns_updates.send_replace(None);
            self.control.controller_updates.send_replace(Default::default());
            let _ = self.stop_tx.send(true);
        }
        let handle = self
            .supervisor
            .lock()
            .expect("supervisor mutex poisoned")
            .take();
        let mut join_error = None;
        if let Some(handle) = handle {
            if handle.join().is_err() {
                join_error = Some(io::Error::other("kernel thread panicked"));
            }
        }
        if let Some(dns) = &self.control.runtime.snapshot().dns {
            dns.retire_fake_ip();
        }
        let stats = self.stats();
        info!(
            instance = %self.control.identity().uuid, sessions = stats.accepted, active = stats.active,
            finished = stats.completed + stats.rejected + stats.failed, "billow-kernel stopped"
        );
        match join_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl Drop for Kernel {
    fn drop(&mut self) {
        if self
            .supervisor
            .get_mut()
            .map(|g| g.is_some())
            .unwrap_or(false)
        {
            debug!(instance = %self.control.identity().uuid, "Kernel dropped without stop(); stopping now");
            let _ = self.stop();
        }
    }
}

/// Build one immutable runtime generation (providers, geodata, DNS, groups,
/// rules) without binding a listener. The initial start and a reload share it,
/// so a rejected reload cannot leave a half-built generation behind.
fn build_runtime(
    config: Arc<Config>,
    mut warnings: Vec<String>,
    geodata_dir: &Option<PathBuf>,
    base_dir: &PathBuf,
    limits: Limits,
    options: &KernelOptions,
    mode: Preparation,
    downloads: Option<StartupDownloads<'_>>,
) -> Result<(Arc<RuntimeSnapshot>, Vec<String>, ReloadCaches), StartError> {
    validate_limits(&limits)?;
    // The configuration's own anchors are part of the kernel instance: they
    // are installed before the listener exists, so no dial can run without
    // them, and a second kernel in this process cannot inherit the first one's
    // private authorities.
    let tls = Arc::new(ClientTls::new(&config.tls_roots));

    // 1. Read every provider vehicle. The payloads decide which geodata files
    //    are needed (a classical provider may use GEOSITE/GEOIP).
    // Only build the pre-install routing policy when a provider really needs
    // the network. Keep it alive for those fetches and release it before
    // compiling the final rules and groups. Its files are never committed.
    let provisional = OnceLock::new();
    let router = || -> Result<&Router, String> {
        let downloads = downloads.as_ref().ok_or("provider route is not running")?;
        let route = provisional.get_or_init(|| {
            let (bootstrap, _, caches) = build_runtime(
                config.clone(), Vec::new(), geodata_dir, base_dir, limits, options, Preparation::Bootstrap, None,
            ).map_err(|error| error.to_string())?;
            if let Some(previous) = downloads.previous {
                bootstrap.groups.inherit_selections(&previous.groups);
            }
            let router = Router::new(&bootstrap, downloads.handle.clone(), downloads.stop.clone());
            Ok::<_, String>((router, bootstrap, caches))
        });
        route.as_ref().map(|(router, ..)| router).map_err(Clone::clone)
    };
    let router = downloads.is_some().then_some(&router as &BootstrapRouter<'_>);
    let previous_providers = downloads
        .as_ref()
        .and_then(|downloads| downloads.previous)
        .map(|runtime| runtime.providers.as_ref());
    let (prepared, mut caches) = crate::provider::prepare_for(
        &config,
        base_dir,
        &tls,
        mode,
        router,
        previous_providers,
    )?;
    warnings.extend(prepared.warnings.iter().cloned());
    let requirements = prepared.requirements.clone();
    // Reuse the local GEO data if the downloaded rules require the same data.
    // Newly downloaded GEO files still need to be staged by the final policy.
    let bootstrap_geodata = provisional.into_inner().and_then(Result::ok).and_then(|(_, bootstrap, staged)| {
        let geodata = &bootstrap.providers.geodata;
        (!staged.changes_files() && geodata.requirements() == requirements).then(|| geodata.snapshot())
    });
    // 2. Load only the referenced geodata. A missing file is a named error.
    let geodata = if requirements.geosite_keys.is_empty()
        && !requirements.geoip
        && !requirements.asn
    {
        Arc::new(crate::geodata::Geodata::default())
    } else if let Some(geodata) = bootstrap_geodata {
        caches.uses_cache = true;
        geodata
    } else {
        let dir = geodata_dir.as_ref().ok_or_else(|| {
            StartError::Config(ConfigError::Unsupported(
                "GEOSITE/GEOIP/IP-ASN rules require --geosite-dir (the directory with GeoSite.dat, GeoIP.dat/Country.mmdb and ASN.mmdb)"
                    .to_string(),
            ))
        })?;
        caches.uses_cache = true;
        let previous = downloads.as_ref().and_then(|downloads| downloads.previous)
            .map(|runtime| runtime.providers.geodata.snapshot());
        Arc::new(prepared.egress.in_thread(|| crate::geodata::Geodata::load_resources(
            dir,
            crate::provider::geodata_source(&config),
            !requirements.geosite_keys.is_empty(),
            &requirements,
            previous.as_deref(),
            (mode != Preparation::Check).then_some(crate::geodata::GeoDownload {
                urls: &config.geox_url, tls: &tls, user_agent: &config.resource_http.user_agent,
                caches: &mut caches, transfer: None,
            }),
        ))?)
    };
    // 3. Compile provider snapshots, then the rule list that references them.
    let providers = crate::provider::finish(
        &config,
        prepared,
        geodata,
        base_dir,
        tls.clone(),
    )?;
    let geo_update = Arc::new(crate::geodata::update::GeoUpdater::new(
        geodata_dir.clone(), crate::provider::geodata_source(&config), config.geox_url.clone(),
    ));
    providers.attach_geo_updater(geo_update.clone());
    // 4. `hosts` and the DNS runtime. Hosts are always active; the DNS runtime
    //    exists only with `dns.enable: true`.
    let hosts = Arc::new(HostsTable::build(
        &config.hosts,
        config.dns.enable && config.dns.use_system_hosts,
    )?);
    let dns = if config.dns.enable {
        Some(Arc::new(DnsService::build_with_dial_options(
            &config.dns,
            DnsDialOptions {
                ipv6: outbound::DialIpv6::new(config.ipv6),
                tcp_keepalive: config.tcp_keepalive,
                egress: Some(providers.egress.clone()),
            },
            hosts.clone(),
            tls.clone(),
            &providers,
            &mut warnings,
            if mode == Preparation::Start { options.fake_ip_cache_path(&config) } else { None },
        )?))
    } else {
        if config.dns.listen.is_some() {
            warnings.push(
                "dns.listen is recorded but DNS is disabled; no DNS server is started (set dns.enable: true)"
                    .to_string(),
            );
        }
        None
    };
    // 5. Group runtime: member expansion, selection and health checks.
    //    `profile.store-selected` without a cache directory is surfaced.
    let cache_path = options.cache_dir.as_ref().map(|dir| dir.join("cache.yaml"));
    if config.profile.store_selected && cache_path.is_none() && !config.proxy_groups.is_empty() {
        warnings.push(
            "profile.store-selected is true but no cache directory was given: manual group selections last only for this process (pass a cache dir to persist them)"
                .to_string(),
        );
    }
    let groups = GroupRegistry::new_with_hosts(
        &config,
        providers.clone(),
        tls.clone(),
        limits.dial_timeout,
        base_dir.clone(),
        cache_path,
        dns.clone(),
        hosts.clone(),
    )?;
    let rules = RuleSet::compile(&config, providers.clone())?;
    let mode = config.mode.as_deref().and_then(RoutingMode::parse).unwrap_or(RoutingMode::Rule);
    let mode = Arc::new(AtomicU8::new(mode as u8));
    let process_mode = Arc::new(LiveProcessMode::new(config.find_process_mode));
    if let Some(dns) = &dns {
        // `respect-rules`: DNS upstreams follow the rule set and proxy groups
        // through the same engine path as client sessions.
        dns.set_route(Arc::new(EngineRoute {
            mode: mode.clone(),
            process_mode: process_mode.clone(),
            hosts: hosts.clone(),
            config: config.clone(),
            rules: rules.clone(),
            groups: Arc::downgrade(&groups),
            dns: Arc::downgrade(dns),
            tls: tls.clone(),
            timeout: limits.dial_timeout,
        }));
    }
    let provider_route_state = Arc::new(RwLock::new(ProviderRouteState {
        config: config.clone(),
        mode: mode.clone(),
        rules: Arc::downgrade(&rules),
    }));
    let snapshot = Arc::new(RuntimeSnapshot {
        geo_update,
        traffic_profile: config.profile.smart_profile_id.as_ref().map(|id| Arc::new(TrafficProfile {
            id: id.clone(),
            name: config.profile.traffic_profile_name.clone(),
        })),
        inbound_policy: Arc::new(RwLock::new(InboundPolicy {
            admission: config.inbound_admission.clone(),
            auth: Arc::new(InboundAuth { users: config.inbound_users.clone() }),
        })),
        provider_route_state,
        sniffing: Arc::new(AtomicBool::new(config.sniffer.enabled)),
        tcp_sniff_failures: config.sniffer.tcp_enabled().then(Arc::default),
        config,
        mode,
        process_mode,
        rules,
        providers,
        groups,
        tls,
        dns,
        hosts,
    });
    Ok((snapshot, warnings, caches))
}

fn validate_limits(limits: &Limits) -> Result<(), StartError> {
    if limits.buffer_size == 0 || limits.buffer_size > 1024 * 1024 {
        return Err(StartError::Limits(format!(
            "buffer_size {} outside 1..=1048576",
            limits.buffer_size
        )));
    }
    if limits.max_sessions == 0 {
        return Err(StartError::Limits("max_sessions must be > 0".to_string()));
    }
    if limits.handshake_timeout.is_zero() || limits.dial_timeout.is_zero() {
        return Err(StartError::Limits("timeouts must be > 0".to_string()));
    }
    Ok(())
}

type SocketRetirement = (mpsc::Sender<()>, mpsc::Receiver<()>);

struct InboundSocket<S> {
    // Drop the socket before disconnecting the retirement channel.
    socket: S,
    release: OnceLock<mpsc::Sender<()>>,
}

impl<S> InboundSocket<S> {
    fn new(socket: S) -> Self {
        Self {
            socket,
            release: OnceLock::new(),
        }
    }

    fn notify_on_release(&self, retirement: &mut Option<SocketRetirement>) {
        self.release.get_or_init(|| {
            let (sender, _) = retirement.get_or_insert_with(mpsc::channel);
            sender.clone()
        });
    }
}

impl<S> std::ops::Deref for InboundSocket<S> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.socket
    }
}

struct StagedInboundUpdate<'a> {
    core: &'a ControlCore,
    handle: &'a tokio::runtime::Handle,
    next: Option<InboundListeners>,
    restore: Option<Arc<SessionContext>>,
}

impl<'a> StagedInboundUpdate<'a> {
    fn prepare(
        core: &'a ControlCore,
        context: Arc<SessionContext>,
        handle: &'a tokio::runtime::Handle,
    ) -> Result<Self, StartError> {
        let mut update = Self { core, handle, next: None, restore: None };
        let previous = core.listener_updates.borrow().clone();
        let next = match InboundListeners::prepare(context.clone(), previous.as_deref()) {
            Ok(listeners) => listeners,
            Err(error) => {
                let StartError::Bind { addr, source } = &error else { return Err(error) };
                if source.kind() != io::ErrorKind::AddrInUse {
                    return Err(error);
                }
                let Some(old) = previous.as_deref() else { return Err(error) };
                let Some(reduced) = old.without_overlapping_standard_ports(
                    &context.runtime.config, addr.port(),
                ) else {
                    return Err(error);
                };
                // Release the old listening sockets before binding the new
                // address. Accepted TCP streams own their sockets separately.
                update.restore = Some(old.context.clone());
                drop(previous);
                core.replace_inbound_listeners(reduced);
                let retained = core.listener_updates.borrow().clone();
                InboundListeners::prepare(context, retained.as_deref())?
            }
        };
        update.next = Some(next);
        Ok(update)
    }

    fn listeners(&self) -> &InboundListeners {
        self.next.as_ref().expect("listener update is staged")
    }

    fn commit(mut self) {
        self.restore = None;
        self.core.replace_inbound_listeners(self.next.take().expect("listener update is staged"));
    }
}

impl Drop for StagedInboundUpdate<'_> {
    fn drop(&mut self) {
        let Some(context) = self.restore.take() else { return };
        drop(self.next.take());
        let _runtime = self.handle.enter();
        let retained = self.core.listener_updates.borrow().clone();
        let retained_addr = retained.as_deref().map(InboundListeners::listen_addr);
        let restored = InboundListeners::prepare(context, retained.as_deref());
        drop(retained);
        match restored {
            Ok(listeners) => self.core.replace_inbound_listeners(listeners),
            Err(error) => {
                if let Some(listen) = retained_addr {
                    let mut identity = self.core.identity();
                    identity.listen = listen;
                    self.core.set_identity(identity);
                }
                self.core.log_bus.publish("error", format!("failed to restore previous proxy listeners: {error}"));
            }
        }
    }
}

/// Supervisor thread: owns the long-lived runtime (listener, accept loop,
/// session tasks) and drops it only after every session has been joined.
struct InboundListeners {
    context: Arc<SessionContext>,
    tcp: Vec<(Arc<InboundSocket<TcpListener>>, Arc<ExtraInbound>)>,
    udp: Vec<forward_udp::Listener>,
    _tls_watch: Option<Arc<notify::RecommendedWatcher>>,
}

fn overlapping_standard_inbounds(
    old_config: &Config,
    next_config: &Config,
    failed_port: u16,
) -> Option<Vec<ExtraInbound>> {
    let next: Vec<_> = next_config.standard_inbounds()
        .filter(|entry| entry.addr.port() != 0)
        .collect();
    let conflicts: Vec<_> = old_config.standard_inbounds()
        .filter(|old| next.iter().any(|new| {
            old.addr.port() == new.addr.port() && old.addr.ip() != new.addr.ip()
                && (old.addr.ip().is_unspecified() || new.addr.ip().is_unspecified())
        }))
        .collect();
    conflicts.iter().any(|entry| entry.addr.port() == failed_port).then_some(conflicts)
}

impl InboundListeners {
    fn without_overlapping_standard_ports(&self, next: &Config, failed_port: u16) -> Option<Self> {
        let conflicts = overlapping_standard_inbounds(&self.context.runtime.config, next, failed_port)?;
        Some(Self {
            context: self.context.clone(),
            tcp: self.tcp.iter().filter(|(_, entry)| !conflicts.contains(entry.as_ref())).cloned().collect(),
            udp: self.udp.iter().filter(|listener| !conflicts.contains(listener.entry.as_ref())).cloned().collect(),
            _tls_watch: self._tls_watch.clone(),
        })
    }

    fn listen_addr(&self) -> SocketAddr {
        self.tcp.first().map_or_else(
            || SocketAddr::new(self.context.runtime.config.listen.ip(), 0),
            |(socket, _)| socket.local_addr().expect("bound listener"),
        )
    }

    /// An established SOCKS control connection has already authenticated to
    /// one listener. Re-evaluate its admission, UDP capability and credentials
    /// before adopting that listener's current forced route. Closing the
    /// control socket asks the client to negotiate again when admission changed.
    fn socks_udp_entry(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
        original: &ExtraInbound,
        authenticated: Option<(&str, &InboundAuth)>,
    ) -> Result<&ExtraInbound, SessionOutcome> {
        let runtime = &self.context.runtime;
        let matches_socket = |socket: &TcpListener| {
            socket.local_addr().is_ok_and(|addr| {
                addr.port() == local.port()
                    && (addr.ip().is_unspecified() || addr.ip() == local.ip())
            })
        };
        let (_, entry) = self.tcp.iter().find(|(socket, entry)| {
            matches_socket(socket)
                && entry.name == original.name
                && entry.udp
                && matches!(entry.kind, InboundKind::Socks | InboundKind::Mixed)
        }).ok_or(SessionOutcome::Rejected)?;
        if entry.tls != original.tls {
            return Err(SessionOutcome::Rejected);
        }
        let allowed = runtime.with_inbound_auth(entry, peer.ip(), |required| {
            required.is_none_or(|auth| authenticated.is_some_and(|(user, original)| {
                auth.still_accepts_user(user, original)
            }))
        });
        if allowed != Some(true) {
            return Err(SessionOutcome::Rejected);
        }
        Ok(entry)
    }

    fn prepare(context: Arc<SessionContext>, previous: Option<&Self>) -> Result<Self, StartError> {
        let config = &context.runtime.config;
        let mut available = previous.map(|set| set.tcp.clone()).unwrap_or_default();
        let mut bind = |entry: &ExtraInbound| {
            let addr = entry.addr;
            // A nonzero address can switch protocol without disrupting its
            // clients. Ephemeral listeners also need their name to distinguish
            // multiple requests for the same address and port zero.
            // Global TCP options apply when binding a new socket.
            if let Some(index) = available.iter().position(|(_, old)| {
                old.addr == addr && (addr.port() != 0 || old.name == entry.name)
                    && (old.kind == InboundKind::Tproxy) == (entry.kind == InboundKind::Tproxy)
                    && old.kind.is_transparent() == entry.kind.is_transparent()
            }) {
                return Ok(available.swap_remove(index).0);
            }
            let bind = |addr: SocketAddr| {
                let bind = || {
                    #[cfg(target_os = "linux")]
                    if entry.kind.is_transparent() {
                        return transparent::bind_tcp(addr, entry.kind == InboundKind::Tproxy);
                    }
                    TcpListener::from_std(crate::inbound_tcp::bind(
                        addr, entry.routing_mark, config.inbound_tcp,
                    )?)
                };
                bind().map_err(|source| StartError::Bind { addr, source: Arc::new(source) })
            };
            bind_proxy_listener(entry, addr, bind).map(InboundSocket::new).map(Arc::new)
        };
        let mut tcp_listeners = Vec::new();
        let mut previous_udp: Vec<_> = previous.into_iter().flat_map(|set| &set.udp).collect();
        let mut bind_udp = |entry: &ExtraInbound, addr: SocketAddr| {
            let previous = previous_udp.iter().position(|old| {
                if old.entry.kind.is_transparent() != entry.kind.is_transparent() {
                    return false;
                }
                if addr.port() == 0 {
                    old.entry.addr == addr && old.entry.name == entry.name
                } else {
                    old.socket.local_addr().ok() == Some(addr)
                }
            });
            match previous {
                Some(index) => Ok(previous_udp.swap_remove(index).socket.clone()),
                None => forward_udp::bind(addr, &entry.kind, entry.routing_mark).map(InboundSocket::new).map(Arc::new),
            }
        };
        let mut udp = Vec::new();
        for entry in config.standard_inbounds().chain(config.extra_inbounds.iter().cloned()) {
            let entry = Arc::new(entry);
            let mut retries = 0;
            loop {
                let tcp = entry.tcp.then(|| bind(&entry)).transpose()?;
                // A TLS client certificate can authorize a negotiated relay,
                // but a datagram sent to the shared port carries no identity.
                if entry.udp && entry.kind != InboundKind::Http
                    && (matches!(entry.kind, InboundKind::Naive { .. } | InboundKind::Hysteria2(_))
                        || !entry.tls.as_ref().is_some_and(|tls| tls.requires_client_certificate))
                {
                    let addr = tcp.as_ref().map(|socket| socket.local_addr().expect("bound listener")).unwrap_or(entry.addr);
                    let result = if tcp.is_some() {
                        bind_udp(&entry, addr)
                    } else {
                        bind_proxy_listener(&entry, addr, |addr| bind_udp(&entry, addr))
                    };
                    match result {
                        Ok(socket) => udp.push(forward_udp::Listener { socket, entry: entry.clone() }),
                        // TCP port zero can choose a port already occupied on UDP.
                        // Drop this attempt and let the OS select another pair.
                        Err(StartError::Bind { source, .. }) if tcp.is_some()
                            && crate::inbound_tcp::retry_ephemeral_pair(entry.addr, retries, &source) => {
                            retries += 1;
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
                if let Some(socket) = tcp { tcp_listeners.push((socket, entry)); }
                break;
            }
        }
        let tls_watch = crate::server_tls::watch_identities(
            tcp_listeners.iter().filter_map(|(_, entry)| entry.tls.as_ref())
                .chain(udp.iter().filter_map(|listener| listener.entry.tls.as_ref())),
        ).map(Arc::new);
        Ok(Self { context, tcp: tcp_listeners, udp, _tls_watch: tls_watch })
    }
}

fn bind_proxy_listener<T>(
    entry: &ExtraInbound,
    addr: SocketAddr,
    mut bind: impl FnMut(SocketAddr) -> Result<T, StartError>,
) -> Result<T, StartError> {
    if !entry.kind.is_transparent() && addr.is_ipv4() && addr.ip().is_unspecified() {
        let dual_stack = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, addr.port()));
        match bind(dual_stack) {
            Err(StartError::Bind { source, .. }) if unavailable_address_family(&source) => {}
            result => return result,
        }
    }
    bind(addr)
}

fn unavailable_address_family(error: &io::Error) -> bool {
    if matches!(error.kind(), io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported) {
        return true;
    }
    #[cfg(unix)]
    const FAMILY_ERRORS: &[i32] = &[libc::EAFNOSUPPORT, libc::EPROTONOSUPPORT, libc::ENOPROTOOPT];
    #[cfg(windows)]
    const FAMILY_ERRORS: &[i32] = &{
        use windows_sys::Win32::Networking::WinSock::{WSAEAFNOSUPPORT, WSAEPROTONOSUPPORT, WSAENOPROTOOPT};
        [WSAEAFNOSUPPORT, WSAEPROTONOSUPPORT, WSAENOPROTOOPT]
    };
    #[cfg(not(any(unix, windows)))]
    const FAMILY_ERRORS: &[i32] = &[];
    error.raw_os_error().is_some_and(|code| FAMILY_ERRORS.contains(&code))
}

type DnsListeners = (Arc<tokio::net::UdpSocket>, Arc<TcpListener>);

fn dns_addr(runtime: &RuntimeSnapshot) -> Option<SocketAddr> {
    runtime.dns.as_ref().and_then(|dns| dns.listen_addr())
}

fn prepare_dns(runtime: &RuntimeSnapshot) -> Result<Option<DnsListeners>, StartError> {
    dns_addr(runtime).map(|addr| {
        crate::dns::bind_dns_listeners_marked(
            addr, runtime.config.dns.listen_routing_mark, runtime.config.inbound_tcp,
        )
            .and_then(|(udp, tcp)| Ok((
                Arc::new(tokio::net::UdpSocket::from_std(udp)?),
                Arc::new(TcpListener::from_std(tcp)?),
            )))
            .map_err(|source| StartError::Bind { addr, source: Arc::new(source) })
    }).transpose()
}

async fn supervise_dns(
    mut listeners: watch::Receiver<Option<DnsListeners>>,
    provider: crate::dns::DnsProvider,
) {
    loop {
        let bound = listeners.borrow_and_update().clone();
        if let Some((udp, tcp)) = bound {
            let (stop, signal) = watch::channel(false);
            let mut task = Box::pin(crate::dns::serve_bound_dns(provider.clone(), udp, tcp, signal));
            let changed = tokio::select! {
                _ = &mut task => listeners.changed().await,
                changed = listeners.changed() => {
                    let _ = stop.send(true);
                    task.await;
                    changed
                }
            };
            if changed.is_err() { break; }
        } else if listeners.changed().await.is_err() {
            break;
        }
    }
}

fn supervisor_thread(
    runtime: tokio::runtime::Runtime,
    shared: Arc<SharedRuntime>,
    scheduler_stop: watch::Receiver<bool>,
    mut stop: watch::Receiver<bool>,
    listener_updates: watch::Receiver<Option<Arc<InboundListeners>>>,
    dns_updates: watch::Receiver<Option<DnsListeners>>,
) {
    let result = runtime.block_on(async {
        {
            let current = shared.snapshot();
            current.spawn_geo_scheduler(scheduler_stop.clone());
            current.providers.spawn_refreshes(scheduler_stop.clone());
            current.groups.spawn_scheduler(scheduler_stop);
        }
        let provider: crate::dns::DnsProvider = {
            let shared = shared.clone();
            Arc::new(move || shared.snapshot().dns.clone())
        };
        tokio::spawn(supervise_dns(dns_updates, provider));
        tokio::spawn(forward_udp::serve(listener_updates.clone(), stop.clone()));
        listen_loop(&mut stop, listener_updates).await
    });
    if let Err(e) = &result {
        warn!("listener stopped with error: {e}");
    }
}

fn has_session_slot(context: &SessionContext) -> bool {
    (context.counters.active.load(Ordering::Relaxed) as usize) < context.limits.max_sessions
}

/// Accept loop: one accept at a time, sessions tracked in a join set that is
/// drained on every iteration so finished tasks release buffers promptly.
async fn listen_loop(
    stop: &mut watch::Receiver<bool>,
    mut listener_updates: watch::Receiver<Option<Arc<InboundListeners>>>,
) -> io::Result<()> {
    let Some(mut listeners) = listener_updates.borrow_and_update().clone() else { return Ok(()); };
    let mut set: JoinSet<()> = JoinSet::new();
    let mut session_id: u64 = 0;
    let mut next_listener = 0;
    loop {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() {
                    return Err(io::Error::other("stop signal dropped"));
                }
                break;
            }
            Ok(()) = listener_updates.changed() => {
                let Some(next) = listener_updates.borrow_and_update().clone() else { break; };
                listeners = next;
            }
            done = set.join_next(), if !set.is_empty() => {
                if let Some(Err(e)) = done {
                    warn!("session task panicked: {e}");
                }
            }
            accepted = accept_inbound(&listeners.tcp, &mut next_listener), if has_session_slot(&listeners.context) => {
                let (stream, peer, entry, listener_addr) = accepted?;
                let session = listeners.context.clone();
                let Some(auth) = session.runtime.with_inbound_auth(&entry, peer.ip(), |auth| auth.cloned()) else {
                    continue;
                };
                session_id += 1;
                session.counters.accepted.fetch_add(1, Ordering::Relaxed);
                session.counters.active.fetch_add(1, Ordering::Relaxed);
                let _ = stream.set_nodelay(true);
                let keepalive = session.runtime.config.tcp_keepalive;
                outbound::apply_tcp_keepalive(&stream, keepalive);
                let egress = session.runtime.groups.egress.clone();
                set.spawn(egress.scope(outbound::with_tcp_keepalive(
                    keepalive,
                    outbound::with_dial_ipv6(
                        session.runtime.groups.ipv6.clone(),
                        outbound::with_direct_hosts(
                            session.runtime.hosts.clone(),
                            serve(stream, peer, session_id, session, stop.clone(), entry, listener_addr, auth, listener_updates.clone()),
                        ),
                    ),
                )));
            }
        }
    }
    info!(
        sessions = session_id,
        "listener stopped; waiting for {} session tasks",
        set.len()
    );
    while let Some(done) = set.join_next().await {
        if let Err(e) = done {
            warn!("session task failed at shutdown: {e}");
        }
    }
    info!("all session tasks joined; listener released");
    Ok(())
}

async fn accept_inbound(
    listeners: &[(Arc<InboundSocket<TcpListener>>, Arc<ExtraInbound>)],
    next: &mut usize,
) -> io::Result<(TcpStream, SocketAddr, Arc<ExtraInbound>, SocketAddr)> {
    std::future::poll_fn(|cx| {
        for offset in 0..listeners.len() {
            let index = (*next + offset) % listeners.len();
            let (listener, entry) = &listeners[index];
            if let std::task::Poll::Ready(result) = listener.poll_accept(cx) {
                *next = index + 1;
                return std::task::Poll::Ready(result.and_then(|(stream, peer)| {
                    let bound = if entry.kind.is_transparent() { listener.local_addr()? } else { entry.addr };
                    Ok((stream, canonical_addr(peer), entry.clone(), bound))
                }));
            }
        }
        std::task::Poll::Pending
    }).await
}

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr {
        if let Some(v4) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::from((v4, v6.port()));
        }
    }
    addr
}

async fn serve(
    stream: TcpStream,
    peer: SocketAddr,
    id: u64,
    context: Arc<SessionContext>,
    mut stop: watch::Receiver<bool>,
    entry: Arc<ExtraInbound>,
    listener_addr: SocketAddr,
    auth: Option<Arc<InboundAuth>>,
    listeners: watch::Receiver<Option<Arc<InboundListeners>>>,
) {
    let no_auth = InboundAuth::none();
    let auth = auth.as_deref().unwrap_or(&no_auth);
    // `DELETE /connections/:id` notifies this future, which drops the client
    // and upstream sockets exactly like a kernel stop does.
    let closed = Arc::new(tokio::sync::Notify::new());
    let mut network_reset = context.connections.subscribe_network_reset();
    let counters = context.counters.clone();
    let session = async {
        let kind = &entry.kind;
        let deadline = tokio::time::Instant::now() + context.limits.handshake_timeout;
        let mut client = if let Some(tls) = &entry.tls {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls.config.clone());
            match tokio::time::timeout_at(deadline, acceptor.accept(stream)).await {
                Ok(Ok(stream)) => InboundStream::Tls(Box::new(stream)),
                Ok(Err(error)) => {
                    debug!(session = id, %peer, %error, "inbound TLS handshake failed");
                    return Err(SessionOutcome::Failed);
                }
                Err(_) => {
                    debug!(session = id, %peer, "inbound TLS handshake timed out");
                    return Err(SessionOutcome::Failed);
                }
            }
        } else {
            InboundStream::Tcp(stream)
        };
        if matches!(kind, InboundKind::Naive { .. }) {
            return Box::pin(naive::serve_tcp(
                client, peer, id, &context, entry, listeners, deadline,
            )).await;
        }
        let request = match kind {
            InboundKind::Forward { host, port } => Ok(forward_request(host.clone(), *port)),
            #[cfg(target_os = "linux")]
            InboundKind::Redir | InboundKind::Tproxy => {
                match transparent::tcp_target(client.socket().ok_or(SessionOutcome::Failed)?, listener_addr, *kind == InboundKind::Tproxy) {
                    Ok(target) => Ok(forward_request(target.ip().to_string(), target.port())),
                    Err(err) => {
                        debug!(session = id, %peer, %err, "transparent TCP destination unavailable");
                        return Err(SessionOutcome::Failed);
                    }
                }
            }
            _ => tokio::time::timeout_at(
                deadline,
                inbound::accept_filtered_request(
                    &mut client, auth, *kind != InboundKind::Http, *kind != InboundKind::Socks,
                ),
            ).await.unwrap_or(Err(HandshakeError::TooLarge)),
        };
        serve_request(client, peer, id, request, context, &closed, auth, &entry, listener_addr, listeners).await
    };
    let outcome = tokio::select! {
        biased;
        _ = stop.changed() => {
            debug!(session = id, "stopped with the kernel");
            None
        }
        _ = network_reset.changed() => {
            debug!(session = id, "closed after network change");
            None
        }
        _ = closed.notified() => {
            debug!(session = id, "closed by the control API");
            None
        }
        outcome = session => Some(outcome),
    };
    let Some(outcome) = outcome else {
        counters.active.fetch_sub(1, Ordering::Relaxed);
        return;
    };
    match outcome {
        Ok(()) => {
            counters.completed.fetch_add(1, Ordering::Relaxed);
        }
        Err(SessionOutcome::Rejected) => {
            counters.rejected.fetch_add(1, Ordering::Relaxed);
        }
        Err(SessionOutcome::Failed) => {
            counters.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
    counters.active.fetch_sub(1, Ordering::Relaxed);
}

fn forward_request(host: String, port: u16) -> inbound::Request {
    inbound::Request {
        host,
        port,
        protocol: inbound::Protocol::Forward,
        command: inbound::Command::Connect,
        headers: Vec::new(),
        http_forward: None,
        auth_user: None,
    }
}

enum SessionOutcome {
    Rejected,
    Failed,
}

/// `respect-rules` routing for DNS upstreams: evaluate the upstream address
/// through the same rule set and group selection as a client session.
struct EngineRoute {
    mode: Arc<AtomicU8>,
    process_mode: Arc<LiveProcessMode>,
    hosts: Arc<HostsTable>,
    config: Arc<Config>,
    rules: Arc<RuleSet>,
    // GroupRegistry holds this DNS service for health probes. Keep the
    // reverse reference weak so a replaced generation can be reclaimed.
    groups: std::sync::Weak<GroupRegistry>,
    dns: std::sync::Weak<DnsService>,
    tls: Arc<ClientTls>,
    timeout: Duration,
}

impl DnsRoute for EngineRoute {
    fn tailscale<'a>(
        &'a self, name: &'a str, raw: &'a [u8],
    ) -> crate::dns::BoxFuture<'a, io::Result<Vec<u8>>> {
        Box::pin(async move {
            let Selected::Proxy { proxy, .. } = self.select("", 53, None, NetworkKind::Tcp, Some(name)).await?
                else { return Err(io::Error::other("expected a Tailscale proxy")); };
            let Protocol::Tailscale(option) = &proxy.protocol
                else { return Err(io::Error::other("expected a Tailscale proxy")); };
            let chain = self
                .groups()?
                .proxy_chain(&proxy, NetworkKind::Tcp, false)
                .map_err(io::Error::other)?;
            let via: Vec<&crate::proxies::Proxy> = chain.iter().skip(1).map(Arc::as_ref).collect();
            let query = outbound::tailscale::dns(option, &via, raw, &self.tls, self.timeout);
            outbound::with_proxy_dns(self.dns()?, outbound::with_dialer(proxy.dialer.clone(), query)).await
        })
    }

    fn has_named_proxy(&self, name: &str) -> bool {
        self.config.outbound_name(name).is_some()
    }

    fn connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> crate::dns::BoxFuture<'a, io::Result<RouteStreamBox>> {
        Box::pin(self.connect_via_rules(host, port, None))
    }

    fn connect_resolved<'a>(
        &'a self,
        host: &'a str,
        addr: SocketAddr,
    ) -> crate::dns::BoxFuture<'a, io::Result<RouteStreamBox>> {
        Box::pin(self.connect_via_rules(host, addr.port(), Some(addr)))
    }

    fn connect_named<'a>(
        &'a self, name: &'a str, host: &'a str, port: u16,
    ) -> crate::dns::BoxFuture<'a, io::Result<RouteStreamBox>> {
        Box::pin(async move {
            let selected = self.select(host, port, host.parse().ok(), NetworkKind::Tcp, Some(name)).await?;
            self.connect_selected(selected, host, port, None).await
        })
    }

    fn connect_named_resolved<'a>(
        &'a self, name: &'a str, host: &'a str, addr: SocketAddr,
    ) -> crate::dns::BoxFuture<'a, io::Result<RouteStreamBox>> {
        Box::pin(async move {
            let selected = self.select(host, addr.port(), Some(addr.ip()), NetworkKind::Tcp, Some(name)).await?;
            self.connect_selected(selected, host, addr.port(), Some(addr)).await
        })
    }

    fn packet_route<'a>(
        &'a self, host: &'a str, addr: SocketAddr, name: Option<&'a str>,
    ) -> crate::dns::BoxFuture<'a, io::Result<DnsPacketRoute>> {
        Box::pin(async move {
            match self.select(host, addr.port(), Some(addr.ip()), NetworkKind::Udp, name).await? {
                selected if selected.proxy_protocol().is_some_and(Protocol::closes_stream) => Ok(DnsPacketRoute::Reject),
                Selected::Direct => Ok(DnsPacketRoute::Direct),
                Selected::Proxy { proxy, .. } => {
                    let hops = self.groups()?.proxy_chain(&proxy, NetworkKind::Udp, false).map_err(io::Error::other)?;
                    if hops.iter().any(|hop| matches!(hop.protocol, Protocol::Dns) || hop.protocol.closes_stream()) {
                        return Ok(DnsPacketRoute::Reject);
                    }
                    Ok(DnsPacketRoute::Proxy { hops, dns: self.dns()? })
                }
                Selected::Reject | Selected::RejectDrop => Ok(DnsPacketRoute::Reject),
            }
        })
    }
}

impl EngineRoute {
    fn groups(&self) -> io::Result<Arc<GroupRegistry>> {
        self.groups.upgrade().ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "DNS route generation expired"))
    }

    fn dns(&self) -> io::Result<Arc<DnsService>> {
        self.dns.upgrade().ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "DNS route generation expired"))
    }

    async fn select(
        &self, host: &str, port: u16, ip: Option<IpAddr>, network: NetworkKind, name: Option<&str>,
    ) -> io::Result<Selected> {
        let mut target = Target::new(host, ip)
            .with_port(port).with_network(network).with_inbound(0, InType::Inner)
            .with_process(None, None);
        let groups = self.groups()?;
        let plan = if let Some(name) = name {
            let action = self.config.outbound_name(name).ok_or_else(|| io::Error::new(
                io::ErrorKind::NotFound, format!("DNS proxy or group '{name}' does not exist"),
            ))?;
            groups.resolve_dial_plan(action, &target, true, network == NetworkKind::Udp)
        } else {
            let dns = self.dns()?;
            let policy = RuleDialPolicy {
                process_mode: self.process_mode.get(),
                mode: current_mode(&self.mode),
                config: &self.config,
                groups: &groups,
                rules: &self.rules,
                hosts: &self.hosts,
                dns: Some(&dns),
                lineage: None,
                diagnostics: None,
                circuit_breakers: None,
                never_direct_dns_ports: false,
            };
            policy.evaluate(&mut target, None).await.1
        };
        plan.map(|plan| plan.primary.selected).map_err(io::Error::other)
    }

    async fn connect_via_rules(
        &self,
        host: &str,
        port: u16,
        addr: Option<SocketAddr>,
    ) -> io::Result<RouteStreamBox> {
        let selected = self.select(host, port, addr.map(|addr| addr.ip()), NetworkKind::Tcp, None).await?;
        self.connect_selected(selected, host, port, addr).await
    }

    async fn connect_selected(
        &self,
        selected: Selected,
        host: &str,
        port: u16,
        addr: Option<SocketAddr>,
    ) -> io::Result<RouteStreamBox> {
        // DNSDialer lets stream proxies resolve a domain remotely. A direct
        // or L3 leaf needs a numeric destination from the bootstrap resolver.
        let resolve = || async {
            match addr {
                Some(addr) => Ok(addr),
                None => self.dns()?.resolve_upstream_addr(host, port).await,
            }
        };
        outbound::with_tcp_keepalive(self.config.tcp_keepalive, async {
            match selected {
                Selected::Direct => {
                    let stream = outbound::connect_bound(resolve().await?).await?;
                    let _ = stream.set_nodelay(true);
                    let stream: RouteStreamBox = Box::new(stream);
                    Ok(stream)
                }
                Selected::Proxy { proxy, .. } => {
                    let chain = self.groups()?.proxy_chain(&proxy, NetworkKind::Tcp, false).map_err(io::Error::other)?;
                    if chain.iter().any(|hop| matches!(hop.protocol, Protocol::Dns)) {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "DNS upstream route points to the local DNS relay"));
                    }
                    let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                    let host = match &proxy.protocol {
                        Protocol::Direct | Protocol::Masque(_) | Protocol::Wireguard(_)
                        | Protocol::OpenVpn(_) | Protocol::Zerotier(_)
                        | Protocol::Easytier(_) => resolve().await?.ip().to_string(),
                        _ => host.to_owned(),
                    };
                    let dns = self.dns()?;
                    let destination = outbound::Target { host, port };
                    let dialed = outbound::with_proxy_dns(
                        dns,
                        outbound::dial_chain(&hops, &destination, self.timeout, &self.tls),
                    ).await.map_err(io::Error::other)?;
                    Ok(dialed.stream)
                }
                Selected::Reject | Selected::RejectDrop => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("DNS upstream {host}:{port} rejected by group"),
                )),
            }
        }).await
    }
}

/// Pinned `preHandleMetadata`: hosts domain mapping, redir-host/fake-ip
/// reconstruction. Without a DNS runtime only the hosts mapping applies.
pub(crate) async fn pre_handle_destination(
    context: &SessionContext,
    host: &str,
    ip: Option<IpAddr>,
) -> Result<(String, Option<IpAddr>), String> {
    prepare_destination(context.runtime.dns.as_deref(), &context.runtime.hosts, host, ip)
}

fn prepare_destination(
    dns: Option<&DnsService>, hosts: &HostsTable, host: &str, ip: Option<IpAddr>,
) -> Result<(String, Option<IpAddr>), String> {
    // Pinned `fixMetadata`: an IP literal in `Host` becomes `DstIP` and the
    // host string is cleared before `preHandleMetadata` runs.
    let (host, ip) = match host.parse::<IpAddr>() {
        Ok(literal) => (String::new(), Some(literal)),
        Err(_) => (host.to_string(), ip),
    };
    match dns {
        Some(dns) => dns.pre_handle(&host, ip),
        None => {
            if let Some((HostValue::Domain(domain), _)) = hosts.search(&host, true) {
                Ok((domain, ip))
            } else {
                Ok((host, ip))
            }
        }
    }
}

/// Retain the original candidate and its eligible backup through the dial.
/// Evaluating the same group twice would advance exploration/round-robin twice.
pub(crate) async fn rule_dial_plan<'a>(
    context: &'a SessionContext,
    target: &mut Target,
    cached_owner: Option<&Owner>,
) -> (RuleRef<'a>, Result<DialPlan, GroupError>) {
    context.rule_policy().evaluate(target, cached_owner).await
}

pub(crate) struct RuleDialPolicy<'a> {
    process_mode: FindProcessMode,
    mode: RoutingMode,
    config: &'a Config,
    pub(crate) groups: &'a GroupRegistry,
    rules: &'a RuleSet,
    hosts: &'a HostsTable,
    dns: Option<&'a Arc<DnsService>>,
    lineage: Option<&'a Arc<crate::process::ProcessLineageTracker>>,
    diagnostics: Option<&'a Arc<DiagnosticsBuffer>>,
    circuit_breakers: Option<&'a Arc<CircuitBreakerRegistry>>,
    never_direct_dns_ports: bool,
}

impl<'a> RuleDialPolicy<'a> {
    fn has_active_sessions(&self) -> bool {
        self.lineage
            .is_some_and(|tracker| !tracker.list_sessions().is_empty())
    }

    pub(crate) fn may_lookup_process(&self) -> bool {
        match self.process_mode {
            FindProcessMode::Off => false,
            FindProcessMode::Always => true,
            FindProcessMode::Strict => {
                self.mode == RoutingMode::Rule
                    && (self.rules.may_match_process || self.has_active_sessions())
            }
        }
    }

    /// Resolve `host` for rule matching (pinned `resolver.ResolveIP`): the DNS
    /// runtime when configured, otherwise the OS resolver.
    async fn resolve_for_rules(&self, host: &str) -> Option<IpAddr> {
        if host.is_empty() {
            return None;
        }
        // Pinned `resolver.LookupIPWithResolver` consults the configured hosts
        // before any resolver, with or without `dns.enable`.
        let hosted = self.hosts.lookup_ips(host);
        if let Some(ip) = hosted.iter().find(|ip| ip.is_ipv4()).or_else(|| hosted.first()) {
            return Some(*ip);
        }
        if let Some(dns) = self.dns {
            return dns.resolve_one(host).await;
        }
        let addrs = outbound::lookup_direct_system(host, 0, self.groups.ipv6.enabled())
            .await
            .ok()?;
        addrs.iter().find(|addr| addr.is_ipv4()).or_else(|| addrs.first()).map(SocketAddr::ip)
    }

    fn check_circuit_breaker(
        &self,
        target: &Target,
        plan: &DialPlan,
        rule_label: &str,
    ) -> Option<CircuitBreakerEntry> {
        let registry = self.circuit_breakers?;
        if registry.is_empty() {
            return None;
        }
        let mut chains = Vec::with_capacity(plan.primary.path.len() + 1);
        chains.push(plan.primary.leaf.clone());
        chains.extend(plan.primary.path.iter().rev().cloned());
        let breaker = registry.matching_breaker(
            target.inbound_name(),
            target.app_rule_id.as_deref(),
            &chains,
        )?;
        if let Some(diag) = self.diagnostics {
            diag.record_target(
                DiagnosticCode::ExitGuardBlocked,
                target,
                rule_label,
                breaker.group.clone().or_else(|| Some(plan.primary.leaf.clone())),
                breaker
                    .reason
                    .clone()
                    .unwrap_or_else(|| format!("circuit breaker '{}' active", breaker.id)),
            );
        }
        Some(breaker)
    }

    fn reject_plan(&self) -> Result<DialPlan, GroupError> {
        self.groups.resolve_dial_plan(Action::Reject, &Target::new("", None), true, false)
    }

    /// Enforce non-negotiable security redlines on every resolved [`DialPlan`]:
    /// 1. IPv6 blocking (`!groups.ipv6.enabled()` or `--strict` CLI session)
    ///    always takes priority over direct bypasses and transparent IPv6 flows;
    /// 2. DNS ports 53/853 never bypass via DIRECT when `never_direct_dns_ports`
    ///    is active (primary DIRECT -> Reject + `DnsFailClosed`; backup DIRECT stripped);
    /// 3. `kill_switch` app rules and `--strict` CLI sessions forbid DIRECT
    ///    fallback unless explicitly granted by a non-DNS, non-blocked-IPv6
    ///    Tailscale/LAN whitelist bypass or explicit direct split-lane
    ///    (primary DIRECT -> Reject + `KillSwitchBlocked`; backup DIRECT stripped).
    fn enforce_plan_guard(
        &self,
        target: &Target,
        plan: &mut DialPlan,
        rule_label: &str,
        app_meta: Option<&crate::rules::app_rules::AppMatchMeta>,
        ipv6_blocked: bool,
    ) -> Result<(), ()> {
        if matches!(plan.primary.selected, Selected::Reject | Selected::RejectDrop) {
            return Ok(());
        }

        let strict_session = app_meta.is_some_and(|m| m.strict_session);
        let effective_ipv6_blocked = ipv6_blocked || strict_session;
        if effective_ipv6_blocked && target_is_ipv6(target) {
            if strict_session
                || app_meta.is_some()
                || is_transparent_inbound_for_app_rules(target)
                || is_direct_selected(&plan.primary.selected)
            {
                if let Some(diag) = self.diagnostics {
                    diag.record_target(
                        DiagnosticCode::Ipv6Blocked,
                        target,
                        rule_label,
                        app_meta
                            .and_then(|m| m.target_name.clone())
                            .or_else(|| Some(plan.primary.leaf.clone())),
                        if strict_session {
                            "strict CLI session independently blocks IPv6 destination".to_string()
                        } else {
                            "IPv6 destination blocked by IPv6 leak protection".to_string()
                        },
                    );
                }
                return Err(());
            }
            if plan
                .backup
                .as_ref()
                .is_some_and(|b| is_direct_selected(&b.selected))
            {
                plan.backup = None;
            }
        }

        if self.never_direct_dns_ports && crate::rules::app_rules::is_dns_port(target.port) {
            if is_direct_selected(&plan.primary.selected) {
                if let Some(diag) = self.diagnostics {
                    diag.record_target(
                        DiagnosticCode::DnsFailClosed,
                        target,
                        rule_label,
                        Some(plan.primary.leaf.clone()),
                        format!("DNS port {} direct bypass forbidden", target.port),
                    );
                }
                return Err(());
            }
            if plan
                .backup
                .as_ref()
                .is_some_and(|b| is_direct_selected(&b.selected))
            {
                plan.backup = None;
            }
        }

        let forbid_direct = app_meta
            .is_some_and(|m| (m.strict_session || m.kill_switch) && !m.explicit_direct_bypass);
        if forbid_direct {
            if is_direct_selected(&plan.primary.selected) {
                if let Some(diag) = self.diagnostics {
                    diag.record_target(
                        DiagnosticCode::KillSwitchBlocked,
                        target,
                        rule_label,
                        app_meta
                            .and_then(|m| m.target_name.clone())
                            .or_else(|| Some(plan.primary.leaf.clone())),
                        format!(
                            "{rule_label} forbids DIRECT fallback (resolved to {})",
                            plan.primary.leaf
                        ),
                    );
                }
                return Err(());
            }
            if plan
                .backup
                .as_ref()
                .is_some_and(|b| is_direct_selected(&b.selected))
            {
                plan.backup = None;
            }
        }

        Ok(())
    }

    pub(crate) async fn evaluate(&self, target: &mut Target, cached_owner: Option<&Owner>) -> (RuleRef<'a>, Result<DialPlan, GroupError>) {
        let process_mode = self.process_mode;
        let process_available = self.may_lookup_process() && crate::process::available();
        let groups = self.groups;
        if process_available && process_mode == FindProcessMode::Always && !target.process_checked {
            lookup_process(target, cached_owner, self.lineage).await;
        }
        // Check inbound-only circuit breakers early (covers Rule, Direct and Global modes).
        if let Some(registry) = self.circuit_breakers {
            if let Some(breaker) = registry.matching_breaker(target.inbound_name(), None, &[]) {
                if let Some(diag) = self.diagnostics {
                    diag.record_target(
                        DiagnosticCode::ExitGuardBlocked,
                        target,
                        "CircuitBreak",
                        breaker.inbound_name.clone(),
                        breaker
                            .reason
                            .clone()
                            .unwrap_or_else(|| format!("circuit breaker '{}' active", breaker.id)),
                    );
                }
                return (RuleRef::forced(Action::Reject), self.reject_plan());
            }
        }
        let ipv6_blocked = !groups.ipv6.enabled();
        let action = match self.mode {
            RoutingMode::Rule => None,
            RoutingMode::Direct => Some(Action::Direct),
            RoutingMode::Global => Some(groups.group_index("GLOBAL").map_or(Action::Direct, Action::Group)),
        };
        if let Some(action) = action {
            // Pinned global mode dials the selected adapter directly. Rule-mode
            // UDP group restrictions are applied when a rule picks the group.
            let mut plan = groups.resolve_dial_plan(action, target, true, false);
            if let Ok(resolved) = &mut plan {
                if self
                    .enforce_plan_guard(target, resolved, "Mode", None, ipv6_blocked)
                    .is_err()
                {
                    return (RuleRef::forced(Action::Reject), self.reject_plan());
                }
                if self.check_circuit_breaker(target, resolved, "Mode").is_some() {
                    return (RuleRef::forced(Action::Reject), self.reject_plan());
                }
            }
            return (RuleRef::forced(action), plan);
        }

        // Pinned `resolveMetadata` applies a hosts entry to `DstIP` before the
        // first rule runs, independently of `no-resolve`.
        if target.ip.is_none() && !target.host.is_empty() {
            let hosted = self.hosts.lookup_ips(&target.host);
            if let Some(ip) = hosted.iter().find(|ip| ip.is_ipv4()).or_else(|| hosted.first()) {
                target.ip = Some(*ip);
            }
        }

        let udp = target.network == Some(NetworkKind::Udp);

        // Native per-app routing & CLI/Job session adjudication (R2, R3):
        // scoped strictly to transparent traffic without listener-specific sub-rules,
        // so custom local proxy inbounds, WSL 2 proxy and mixed-port system proxy
        // continue to execute their own sub-rules / standard rules unaffected.
        let app_rules = self.rules.app_rules.as_ref();
        let has_sessions = self.has_active_sessions();
        let mut active_app_meta: Option<crate::rules::app_rules::AppMatchMeta> = None;
        if is_transparent_inbound_for_app_rules(target) && (app_rules.is_some() || has_sessions) {
            if process_available && !target.process_checked {
                lookup_process(target, cached_owner, self.lineage).await;
            } else if target.process_lineage.is_none() {
                resolve_target_lineage(target, self.lineage);
            }
            let session_decision = self.lineage.and_then(|tracker| {
                let lineage = target.process_lineage.as_ref()?;
                let session = tracker.matching_session_for_lineage(lineage)?;
                Some(crate::rules::app_rules::CompiledAppRules::evaluate_session(
                    &session,
                    lineage,
                    target,
                    self.config,
                    app_rules,
                    ipv6_blocked,
                    self.never_direct_dns_ports,
                ))
            });
            let decision = match session_decision {
                Some(d) => d,
                None => match app_rules {
                    Some(compiled) => compiled.evaluate(
                        target,
                        ipv6_blocked,
                        self.never_direct_dns_ports,
                        &[],
                    ),
                    None => crate::rules::app_rules::AppRuleDecision::Continue,
                },
            };
            match decision {
                crate::rules::app_rules::AppRuleDecision::Continue => {}
                crate::rules::app_rules::AppRuleDecision::DelegateToRules(meta) => {
                    apply_app_match_meta(target, &meta, self.lineage, self.diagnostics);
                    if let Some(registry) = self.circuit_breakers {
                        if let Some(breaker) = registry.matching_breaker(
                            target.inbound_name(),
                            target.app_rule_id.as_deref(),
                            &[],
                        ) {
                            if let Some(diag) = self.diagnostics {
                                diag.record_target(
                                    DiagnosticCode::ExitGuardBlocked,
                                    target,
                                    &meta.label,
                                    meta.target_name.clone(),
                                    breaker
                                        .reason
                                        .clone()
                                        .unwrap_or_else(|| format!("circuit breaker '{}' active", breaker.id)),
                                );
                            }
                            return (RuleRef::forced(Action::Reject), self.reject_plan());
                        }
                    }
                    active_app_meta = Some(meta);
                }
                crate::rules::app_rules::AppRuleDecision::Decided { action, meta } => {
                    apply_app_match_meta(target, &meta, self.lineage, self.diagnostics);
                    if matches!(action, Action::Reject | Action::RejectDrop) {
                        if let Some(diag) = self.diagnostics {
                            let code = if meta.ipv6_blocked {
                                DiagnosticCode::Ipv6Blocked
                            } else if meta.dns_bypass_blocked {
                                DiagnosticCode::DnsFailClosed
                            } else if meta.target_missing {
                                DiagnosticCode::TargetMissing
                            } else if meta.kill_switch || meta.strict_session {
                                DiagnosticCode::KillSwitchBlocked
                            } else {
                                DiagnosticCode::RuleBlocked
                            };
                            diag.record_target(
                                code,
                                target,
                                &meta.label,
                                meta.target_name.clone(),
                                format!("blocked by {}", meta.label),
                            );
                        }
                        return (
                            RuleRef::forced(action),
                            groups.resolve_rule_plan(action, target, udp),
                        );
                    }
                    if let Some(registry) = self.circuit_breakers {
                        if let Some(breaker) = registry.matching_breaker(
                            target.inbound_name(),
                            target.app_rule_id.as_deref(),
                            &[],
                        ) {
                            if let Some(diag) = self.diagnostics {
                                diag.record_target(
                                    DiagnosticCode::ExitGuardBlocked,
                                    target,
                                    &meta.label,
                                    meta.target_name.clone(),
                                    breaker
                                        .reason
                                        .clone()
                                        .unwrap_or_else(|| format!("circuit breaker '{}' active", breaker.id)),
                                );
                            }
                            return (RuleRef::forced(Action::Reject), self.reject_plan());
                        }
                    }
                    let resolved = groups.resolve_rule_plan(action, target, udp);
                    match resolved {
                        Ok(mut plan) => {
                            if self
                                .enforce_plan_guard(
                                    target,
                                    &mut plan,
                                    &meta.label,
                                    Some(&meta),
                                    ipv6_blocked,
                                )
                                .is_err()
                            {
                                return (RuleRef::forced(Action::Reject), self.reject_plan());
                            }
                            if self.check_circuit_breaker(target, &plan, &meta.label).is_some() {
                                return (RuleRef::forced(Action::Reject), self.reject_plan());
                            }
                            return (RuleRef::forced(action), Ok(plan));
                        }
                        Err(error) => {
                            if meta.default_proxy_fallback && !meta.fail_closed && !meta.kill_switch {
                                // R2: Default proxy automatically falls back to DIRECT when proxy target
                                // is unavailable, while still enforcing 53/853 & IPv6 redlines.
                                let mut fallback =
                                    groups.resolve_dial_plan(Action::Direct, target, true, udp);
                                if let Ok(plan) = &mut fallback {
                                    if self
                                        .enforce_plan_guard(
                                            target,
                                            plan,
                                            &meta.label,
                                            Some(&meta),
                                            ipv6_blocked,
                                        )
                                        .is_err()
                                    {
                                        return (RuleRef::forced(Action::Reject), self.reject_plan());
                                    }
                                }
                                return (RuleRef::forced(Action::Direct), fallback);
                            }
                            if let Some(diag) = self.diagnostics {
                                let code = match &error {
                                    GroupError::UdpDisabled | GroupError::SmartUdpDisabled(_) => {
                                        DiagnosticCode::UdpUnsupported
                                    }
                                    _ => DiagnosticCode::TargetMissing,
                                };
                                diag.record_target(
                                    code,
                                    target,
                                    &meta.label,
                                    meta.target_name.clone(),
                                    error.to_string(),
                                );
                            }
                            return (RuleRef::forced(action), Err(error));
                        }
                    }
                }
            }
        }

        let mut input = MatchInput::default();
        let mut start = 0;
        let mut rematched: Vec<Arc<Proxy>> = Vec::new();
        let mut skipped_smart = None;
        let record_top_level_hit = |found: &RuleRef<'_>, target: &Target| {
            if target.special_rules.is_none() && found.matched_rule() {
                self.rules.record_hit(found.index);
            }
        };
        loop {
            let find_process = process_available && process_mode == FindProcessMode::Strict && !target.process_checked;
            match self.rules.evaluate_with_process(target, input, start, find_process, Some(groups)) {
                RuleStep::Matched(found) => {
                    // Only publish a lazy answer after the replay has reached
                    // the resolving rule. Earlier no-resolve rules must see
                    // the original metadata, including any hosts override.
                    target.ip = target.ip.or(input.ip);
                    let selected = groups.resolve_rule_plan(found.action, target, udp);
                    if let Some((proxy, outbound)) = selected.as_ref().ok()
                        .and_then(|plan| plan.primary.selected.rematch()) {
                        if rematched.iter().any(|previous| previous.name == proxy.name) {
                            warn!(proxy = %proxy.name, "rematch cycle detected");
                            return (found, selected);
                        }
                        target.apply_rematch(outbound);
                        rematched.push(proxy.clone());
                        start = 0;
                        skipped_smart = None;
                        continue;
                    }
                    // Explicit later rules may handle UDP. A Smart group without
                    // a usable UDP member must never introduce implicit DIRECT.
                    start = found.index + 1;
                    match selected {
                        Ok(plan) if matches!(plan.primary.selected.proxy_protocol(), Some(Protocol::Pass)) => {}
                        Err(crate::groups::GroupError::UdpDisabled) => {}
                        Err(error @ crate::groups::GroupError::SmartUdpDisabled(_)) => {
                            skipped_smart = Some((found, Err(error)));
                        }
                        Ok(mut plan) => {
                            let label = found.to_string();
                            if self
                                .enforce_plan_guard(
                                    target,
                                    &mut plan,
                                    &label,
                                    active_app_meta.as_ref(),
                                    ipv6_blocked,
                                )
                                .is_err()
                            {
                                return (RuleRef::forced(Action::Reject), self.reject_plan());
                            }
                            if self.check_circuit_breaker(target, &plan, &label).is_some() {
                                return (RuleRef::forced(Action::Reject), self.reject_plan());
                            }
                            record_top_level_hit(&found, target);
                            return (found, Ok(plan));
                        }
                        Err(error) => {
                            record_top_level_hit(&found, target);
                            return (found, Err(error));
                        }
                    }
                }
                RuleStep::Fallthrough => {
                    target.ip = target.ip.or(input.ip);
                    if let Some((found, result)) = skipped_smart {
                        record_top_level_hit(&found, target);
                        return (found, result);
                    }
                    let mut plan = groups.resolve_dial_plan(Action::Direct, target, true, udp);
                    if let Ok(resolved) = &mut plan {
                        if self
                            .enforce_plan_guard(
                                target,
                                resolved,
                                "Fallthrough",
                                active_app_meta.as_ref(),
                                ipv6_blocked,
                            )
                            .is_err()
                        {
                            return (RuleRef::forced(Action::Reject), self.reject_plan());
                        }
                        if self.check_circuit_breaker(target, resolved, "Fallthrough").is_some() {
                            return (RuleRef::forced(Action::Reject), self.reject_plan());
                        }
                    }
                    return (RuleRef::forced(Action::Direct), plan);
                }
                RuleStep::NeedProcess => lookup_process(target, cached_owner, self.lineage).await,
                RuleStep::NeedResolve => {
                    input.ip = self.resolve_for_rules(&target.host).await;
                    input.resolved = true;
                }
            }
        }
    }
}

fn is_transparent_inbound_for_app_rules(target: &Target) -> bool {
    target.special_rules.is_none()
        && matches!(
            target.in_type,
            None | Some(InType::Tun | InType::Redir | InType::Tproxy)
        )
}

fn is_direct_selected(selected: &Selected) -> bool {
    match selected {
        Selected::Direct => true,
        Selected::Proxy { proxy, .. } => matches!(proxy.protocol, Protocol::Direct),
        _ => false,
    }
}

fn target_is_ipv6(target: &Target) -> bool {
    target
        .ip
        .map(|ip| ip.to_canonical().is_ipv6())
        .or_else(|| {
            target
                .host
                .parse::<IpAddr>()
                .ok()
                .map(|ip| ip.to_canonical().is_ipv6())
        })
        .unwrap_or(false)
}

fn resolve_target_lineage(
    target: &mut Target,
    lineage_tracker: Option<&Arc<crate::process::ProcessLineageTracker>>,
) {
    let Some(tracker) = lineage_tracker else { return };
    if target.process_lineage.is_some() {
        return;
    }
    if let Some(meta) = crate::rules::app_rules::fallback_metadata(target) {
        let resolved = tracker.resolve_lineage(meta);
        target.app_match_origin = Some(resolved.origin);
        if resolved.allow_quic.is_some() {
            target.app_allow_quic = resolved.allow_quic;
        }
        target.process_lineage = Some(Arc::new(resolved));
    }
}

fn apply_app_match_meta(
    target: &mut Target,
    meta: &crate::rules::app_rules::AppMatchMeta,
    lineage_tracker: Option<&Arc<crate::process::ProcessLineageTracker>>,
    diagnostics: Option<&Arc<DiagnosticsBuffer>>,
) {
    target.app_rule_id = meta.rule_id.clone();
    target.app_split_lane_id = meta.split_lane_id.clone();
    target.app_match_origin = Some(meta.origin);
    if meta.allow_quic.is_some() {
        target.app_allow_quic = meta.allow_quic;
    }
    target.app_rule_label = Some(meta.label.clone());

    if let (Some(tracker), Some(proc_meta)) = (lineage_tracker, target.process_metadata.as_deref()) {
        if meta.rule_id.is_some() && meta.origin == crate::process::MatchOrigin::Direct {
            let job_id = target
                .process_lineage
                .as_ref()
                .and_then(|l| l.job_id.clone());
            tracker.record_rule_match(
                proc_meta.key(),
                meta.rule_id.clone(),
                meta.target_name.clone(),
                meta.origin,
                meta.session_id.clone(),
                job_id,
            );
        }
    }
    if meta.unmatched_direct {
        if let Some(diag) = diagnostics {
            diag.record_target(
                DiagnosticCode::UnmatchedDirect,
                target,
                &meta.label,
                Some("DIRECT".to_string()),
                "process did not match any explicit app rule; routed via default direct policy",
            );
        }
    } else if meta.target_missing && !meta.fail_closed {
        if let Some(diag) = diagnostics {
            diag.record_target(
                DiagnosticCode::TargetMissing,
                target,
                &meta.label,
                meta.target_name.clone(),
                "bound target missing; falling back to default routing",
            );
        }
    }
}

async fn lookup_process(
    target: &mut Target,
    cached_owner: Option<&Owner>,
    lineage_tracker: Option<&Arc<crate::process::ProcessLineageTracker>>,
) {
    target.process_checked = true;
    let owner = match cached_owner {
        Some(owner) => Some(owner.clone()),
        None => crate::process::find(target.network, target.source_ip, target.source_port, target.process_peer).await,
    };
    if let Some(owner) = owner {
        target.process_name = owner.name;
        target.process_path = owner.path;
        target.uid = owner.uid;
        target.process_pid = owner.pid;
        target.process_metadata = owner.metadata;
        resolve_target_lineage(target, lineage_tracker);
    }
}

fn connection_affected_by_mode_change(
    conn: &OpenConnection,
    new_mode: RoutingMode,
    global_selected: Option<&str>,
) -> bool {
    match new_mode {
        RoutingMode::Direct => !conn
            .chains
            .first()
            .is_some_and(|leaf| leaf.eq_ignore_ascii_case("DIRECT")),
        RoutingMode::Global => match global_selected {
            Some(selected) => !conn.chains.iter().any(|hop| hop == selected),
            None => true,
        },
        RoutingMode::Rule => true,
    }
}

/// Precisely close live connections affected by a routing mode change (R2).
pub(crate) fn close_connections_for_mode_change(
    connections: &ConnectionRegistry,
    runtime: &RuntimeSnapshot,
    _old_mode: RoutingMode,
    new_mode: RoutingMode,
) -> usize {
    let global_selected = if new_mode == RoutingMode::Global {
        runtime
            .groups
            .group_status("GLOBAL")
            .map(|status| status.now)
    } else {
        None
    };
    connections.close_matching(|conn| {
        connection_affected_by_mode_change(conn, new_mode, global_selected.as_deref())
    })
}

/// Precisely close live connections affected by mode, rule, app-rule, sub-rule or
/// custom-inbound changes on `PUT /configs` reload (R2, R3).
pub(crate) fn close_connections_for_config_reload(
    connections: &ConnectionRegistry,
    old: &RuntimeSnapshot,
    next: &RuntimeSnapshot,
) -> usize {
    let old_cfg = &old.config;
    let next_cfg = &next.config;
    let old_mode = old.mode();
    let next_mode = next.mode();
    let mode_changed = old_mode != next_mode;
    let global_selected = if mode_changed && next_mode == RoutingMode::Global {
        next.groups.group_status("GLOBAL").map(|status| status.now)
    } else {
        None
    };

    let app_rules_changed = old_cfg.app_rules != next_cfg.app_rules;
    let mut changed_app_rule_ids = std::collections::HashSet::new();
    let mut app_rules_structural_change = false;
    if app_rules_changed {
        if old_cfg.app_rules.enabled != next_cfg.app_rules.enabled
            || old_cfg.app_rules.default_policy != next_cfg.app_rules.default_policy
            || old_cfg.app_rules.default_target != next_cfg.app_rules.default_target
            || old_cfg.app_rules.lan_bypass_whitelist != next_cfg.app_rules.lan_bypass_whitelist
        {
            app_rules_structural_change = true;
        }
        let old_by_id: HashMap<&str, &crate::config::app_rules::AppRuleConfig> = old_cfg
            .app_rules
            .rules
            .iter()
            .map(|r| (r.id.as_str(), r))
            .collect();
        let next_by_id: HashMap<&str, &crate::config::app_rules::AppRuleConfig> = next_cfg
            .app_rules
            .rules
            .iter()
            .map(|r| (r.id.as_str(), r))
            .collect();
        for (id, old_rule) in &old_by_id {
            if next_by_id.get(id) != Some(old_rule) {
                changed_app_rule_ids.insert((*id).to_string());
            }
        }
        for id in next_by_id.keys() {
            if !old_by_id.contains_key(id) {
                // Newly added rule could capture previously unmatched processes.
                app_rules_structural_change = true;
            }
        }
    }

    let rules_changed = old_cfg.rules != next_cfg.rules;
    let mut changed_sub_rules = std::collections::HashSet::new();
    for (name, old_list) in &old_cfg.sub_rules {
        if next_cfg.sub_rules.get(name) != Some(old_list) {
            changed_sub_rules.insert(name.as_str());
        }
    }
    for name in next_cfg.sub_rules.keys() {
        if !old_cfg.sub_rules.contains_key(name) {
            changed_sub_rules.insert(name.as_str());
        }
    }

    let mut changed_inbounds = std::collections::HashSet::new();
    let old_inbounds: HashMap<&str, &ExtraInbound> = old_cfg
        .extra_inbounds
        .iter()
        .map(|e| (e.name.as_str(), e))
        .collect();
    let next_inbounds: HashMap<&str, &ExtraInbound> = next_cfg
        .extra_inbounds
        .iter()
        .map(|e| (e.name.as_str(), e))
        .collect();
    for (name, old_entry) in &old_inbounds {
        let affected = match next_inbounds.get(name) {
            None => true,
            Some(next_entry) => {
                old_entry.proxy != next_entry.proxy
                    || old_entry.rule != next_entry.rule
                    || old_entry.fail_closed != next_entry.fail_closed
                    || old_entry.missing_target != next_entry.missing_target
            }
        };
        if affected {
            changed_inbounds.insert(*name);
        }
    }

    let app_rules_active = old_cfg.app_rules.is_active() || next_cfg.app_rules.is_active();
    if !mode_changed
        && !app_rules_changed
        && !(app_rules_active && rules_changed)
        && changed_sub_rules.is_empty()
        && changed_inbounds.is_empty()
    {
        return 0;
    }

    connections.close_matching(|conn| {
        if mode_changed
            && connection_affected_by_mode_change(conn, next_mode, global_selected.as_deref())
        {
            return true;
        }
        if changed_inbounds.contains(conn.inbound_name.as_str()) {
            return true;
        }
        if let Some(sub) = conn.special_rules.as_deref() {
            if changed_sub_rules.contains(sub) {
                return true;
            }
        }
        if let Some(rule_id) = conn.app_rule_id.as_deref() {
            if changed_app_rule_ids.contains(rule_id) || app_rules_structural_change {
                return true;
            }
            // If this app rule delegated to standard Clash rules and those changed, close it.
            if rules_changed && conn.rule != "AppRule" {
                return true;
            }
            // Unaffected explicit app rule with explicit target stays alive.
            return false;
        }
        if app_rules_structural_change {
            return true;
        }
        if app_rules_active && rules_changed {
            // Keep connections belonging to an unchanged custom inbound with a fixed proxy.
            let pinned_inbound = next_inbounds
                .get(conn.inbound_name.as_str())
                .is_some_and(|e| e.proxy.is_some());
            if !pinned_inbound && conn.special_rules.is_none() {
                return true;
            }
        }
        false
    })
}

/// DIRECT TCP dial: the pinned `Direct` adapter resolves a domain through
/// `DirectHostResolver` (configured DNS when on, the OS resolver otherwise).
pub(crate) async fn direct_stream(
    context: &SessionContext,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
) -> Result<TcpStream, DialError> {
    let ipv6 = context.runtime.groups.ipv6.enabled();
    let options = Default::default();
    let Some(ip) = ip.or_else(|| host.parse::<IpAddr>().ok()) else {
        return outbound::connect_direct_host(
            host, port, &options, Some(&context.runtime.hosts), context.runtime.dns.as_deref(),
            ipv6, outbound::TcpDestination::Client,
        ).await;
    };
    let candidates = outbound::with_direct_stage(DirectStage::Resolve, async {
        let mut addrs = vec![SocketAddr::new(ip.to_canonical(), port)];
        if !ipv6 {
            outbound::retain_ipv4(&mut addrs, host)?;
        }
        Ok::<_, DialError>(addrs)
    }).await?;
    outbound::with_direct_stage(DirectStage::Connect, outbound::connect_bound_candidates(candidates, &options))
        .await
}

/// DIRECT UDP destination (pinned `Direct.ResolveUDP`).
pub(crate) async fn direct_udp_destination(
    context: &SessionContext,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
    proxy: Option<&Proxy>,
) -> io::Result<SocketAddr> {
    let ip_version = proxy.map_or(IpVersion::Dual, |proxy| proxy.dialer.ip_version);
    let dns = context.runtime.dns.as_deref();
    let ipv6 = context.runtime.groups.ipv6.enabled();
    if let Some(ip) = ip {
        // A literal has no hostname to re-resolve. A domain address from
        // matching may be reused if it meets the configured family and
        // DIRECT does not use a different nameserver from the rule engine.
        let allowed_family = match ip_version {
            IpVersion::V4Only => ip.to_canonical().is_ipv4(),
            IpVersion::V6Only => ipv6 && ip.to_canonical().is_ipv6(),
            _ => true,
        };
        if host.is_empty() || (allowed_family && dns.is_none_or(|dns| !dns.has_direct_resolver())) {
            return Ok(SocketAddr::new(ip, port));
        }
    }
    let addrs = outbound::resolve_direct_addresses(
        host, port, ip_version, Some(&context.runtime.hosts), dns, ipv6,
    )
    .await
    .map_err(|error| io::Error::other(error.to_string()))?;
    // UDP chooses a single peer. TCP's family race is not a packet retry.
    Ok(addrs[0])
}

/// The preferred address from a resolved set according to `ip-version`
/// (pinned `SortationAddr`: v4 unless prefer-6, a single family for ipv4/ipv6).
fn preferred_udp_address(addrs: &[IpAddr], ip_version: IpVersion) -> Option<IpAddr> {
    match ip_version {
        IpVersion::V4Only => addrs.iter().copied().find(IpAddr::is_ipv4),
        IpVersion::V6Only => addrs.iter().copied().find(IpAddr::is_ipv6),
        IpVersion::V6Prefer => addrs
            .iter()
            .copied()
            .find(IpAddr::is_ipv6)
            .or_else(|| addrs.first().copied()),
        IpVersion::Dual | IpVersion::V4Prefer => addrs
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .or_else(|| addrs.first().copied()),
    }
}

/// Resolve a proxied UDP destination the way the pinned `Base.ResolveUDP` does
/// before an outbound whose packet format only carries IP addresses frames it:
/// an already resolved `ip` wins (the pinned early return when `DstIP` is set),
/// a literal is checked against the proxy's `ip-version`, and a name goes
/// through the session `hosts` table and DNS runtime before the system
/// resolver, with `ip-version` filtering/preference (pinned
/// `resolveIPWithResolver`).
pub(crate) async fn proxy_udp_destination(
    context: &SessionContext,
    ip_version: IpVersion,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
) -> io::Result<SocketAddr> {
    if let Some(ip) = ip {
        return Ok(SocketAddr::new(ip, port));
    }
    let ipv6 = context.runtime.groups.ipv6.enabled();
    if !ipv6 && ip_version == IpVersion::V6Only {
        return Err(io::Error::new(io::ErrorKind::NotFound, "IPv6 is disabled"));
    }
    if let Ok(literal) = host.parse::<IpAddr>() {
        if (!ipv6 || ip_version == IpVersion::V4Only) && !literal.to_canonical().is_ipv4()
            || ip_version == IpVersion::V6Only && !literal.is_ipv6()
        {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("address does not match ip-version {}", ip_version.as_str()),
            ));
        }
        return Ok(SocketAddr::new(literal, port));
    }
    // The configured hosts table is consulted before any resolver, with or
    // without `dns.enable` (pinned `DefaultHosts.Search`).
    let hosted = context.runtime.hosts.lookup_ips(host);
    if let Some(ip) = preferred_udp_address(&hosted, ip_version) {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs: Vec<IpAddr> = if let Some(dns) = &context.runtime.dns {
        dns.lookup_main_name(host, ip_version)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?
    } else {
        outbound::lookup_direct_system_for_version(host, port, ip_version, ipv6)
            .await?.into_iter()
            .map(|addr| addr.ip())
            .collect()
    };
    if addrs.is_empty() {
        addrs = hosted;
    }
    preferred_udp_address(&addrs, ip_version)
        .map(|ip| SocketAddr::new(ip, port))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("'{host}' resolves to no address for ip-version {}", ip_version.as_str()),
            )
        })
}

/// Observe an aborted inbound without consuming pipelined application bytes.
/// A client that only finishes its upload can still receive the entire response.
async fn client_aborted(client: Option<&TcpStream>) {
    let Some(client) = client else {
        // Multiplexed streams have their own per-request cancellation.
        return std::future::pending().await;
    };
    #[cfg(not(windows))]
    {
        let _ = client.ready(tokio::io::Interest::ERROR).await;
    }
    #[cfg(windows)]
    {
        // Mio reports AFD_POLL_ABORT as write-closed on Windows. Wait for a
        // read event first: clients waiting for CONNECT need no timer. An
        // early upload or FIN can leave the socket permanently read-ready.
        if client.peek(&mut [0u8; 1]).await.is_ok() {
            loop {
                match client.ready(tokio::io::Interest::WRITABLE).await {
                    Ok(ready) if !ready.is_write_closed() => {}
                    _ => return,
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

async fn read_sniff_prefix(
    client: &mut InboundStream,
    sniffer: &Sniffer,
    rules: &RuleSet,
    port: u16,
    mapped_host: &str,
    dial_deadline: tokio::time::Instant,
) -> io::Result<(Vec<u8>, Inspection)> {
    // A client that waits for the server can still connect after the sniff
    // deadline. Once data arrives, allow a fresh window for fragmented headers.
    let mut deadline = dial_deadline.min(tokio::time::Instant::now() + crate::sniff::TCP_READ_WINDOW);
    let mut prefix = Vec::new();
    let mut inspector = TcpInspector::default();
    loop {
        let first = prefix.is_empty();
        let remaining = inspector.limit() - prefix.len();
        if prefix.len() == prefix.capacity() {
            prefix.reserve(prefix.len().max(1024).min(remaining));
        }
        let mut bounded = (&mut *client).take(remaining as u64);
        match tokio::time::timeout_at(deadline, bounded.read_buf(&mut prefix)).await {
            Ok(Ok(0)) | Err(_) if first => return Ok((Vec::new(), Inspection::NoHost)),
            Ok(Ok(0)) | Err(_) => return Ok((prefix, Inspection::NoHost)),
            Ok(Err(error)) => return Err(error),
            Ok(Ok(_)) => {}
        }
        match sniffer.inspect_tcp_prefix_for_mapped(&prefix, port, mapped_host, rules, &mut inspector) {
            Inspection::NeedMore => {
                if first {
                    deadline = dial_deadline.min(tokio::time::Instant::now() + crate::sniff::TCP_READ_WINDOW);
                }
            }
            inspection => return Ok((prefix, inspection)),
        }
    }
}

async fn reply_route_failure(client: &mut InboundStream, protocol: inbound::Protocol, replied: bool, code: u8) {
    if replied {
        let _ = client.shutdown().await;
    } else {
        inbound::reply_failure(client, protocol, code).await;
    }
}

async fn serve_request(
    mut client: InboundStream,
    peer: SocketAddr,
    id: u64,
    request: Result<inbound::Request, HandshakeError>,
    session: impl std::ops::Deref<Target = SessionContext>,
    closed: &Arc<tokio::sync::Notify>,
    auth: &InboundAuth,
    entry: &ExtraInbound,
    listener_addr: SocketAddr,
    listeners: watch::Receiver<Option<Arc<InboundListeners>>>,
) -> Result<(), SessionOutcome> {
    let context = &*session;
    let limits = context.limits;
    let counters = context.counters.clone();
    let config: &Config = &context.runtime.config;

    let mut request = match request {
        Ok(request) => request,
        Err(err) => {
            if peer.ip().is_loopback() && matches!(err, HandshakeError::Closed) {
                tracing::debug!(session = id, peer = %peer, "local client closed before the proxy handshake");
            } else {
                warn!(session = id, peer = %peer, code = err.code(), "handshake failed: {err}");
            }
            return Err(SessionOutcome::Failed);
        }
    };
    let protocol = request.protocol;
    if matches!(protocol, inbound::Protocol::HttpConnect | inbound::Protocol::HttpForward) {
        request.auth_user = match inbound::http_auth_user(&request, auth) {
            Ok(user) => user,
            Err(()) => {
                info!(session = id, peer = %peer, "HTTP request without a valid Proxy-Authorization");
                inbound::reply_http_auth_required(&mut client).await;
                return Err(SessionOutcome::Failed);
            }
        };
    }
    if request.command == inbound::Command::UdpAssociate {
        if !entry.udp {
            inbound::reply_failure(&mut client, protocol, 0x07).await;
            return Err(SessionOutcome::Rejected);
        }
        let authenticated = request.auth_user.as_deref().map(|user| (user, auth));
        return serve_udp_associate(client, peer, id, context, entry, authenticated, listeners).await;
    }
    let deadline = tokio::time::Instant::now() + limits.dial_timeout;
    let raw_ip: Option<IpAddr> = request.host.parse().ok();
    // Pinned `preHandleMetadata`: a fake-ip/redir-host mapped address becomes
    // its host name again, and a domain-valued `hosts` entry is followed.
    let destination = pre_handle_destination(context, &request.host, raw_ip).await;
    let (mapped_host, mapped_ip) = destination.as_ref().map_or(("", raw_ip), |(host, ip)| {
        (host.as_str(), *ip)
    });
    let sniffer = &config.sniffer;
    let rules = &context.runtime.rules;
    let mut prefix = Vec::new();
    let mut replied = false;
    let mut inspection = Inspection::NoHost;
    let dns_mapped = raw_ip.is_some() && mapped_ip.is_some() && !mapped_host.is_empty();
    if let Some(attempt) = context.runtime.begin_tcp_sniff(mapped_host, peer.ip(), mapped_ip, request.port, dns_mapped) {
        if let Some(forward) = &request.http_forward {
            inspection = sniffer.inspect_tcp_for_mapped(forward.head.as_bytes(), request.port, mapped_host, rules);
        } else {
            // Explicit CONNECT clients send application data after the proxy reply.
            // As with SOCKS4, any subsequent route failure closes the tunnel.
            if matches!(protocol, inbound::Protocol::Socks5 | inbound::Protocol::HttpConnect | inbound::Protocol::Hysteria2) {
                inbound::reply_success(&mut client, &request).await.map_err(|_| SessionOutcome::Failed)?;
                replied = true;
            }
            (prefix, inspection) = read_sniff_prefix(&mut client, sniffer, rules, request.port, mapped_host, deadline)
                .await.map_err(|_| SessionOutcome::Failed)?;
        }
        attempt.finish(&inspection);
    }
    let mut target = match destination {
        Ok((host, ip)) => Target::new(&host, ip),
        // A stale fake IP is usable only if the name replaces the destination.
        Err(_) if matches!(&inspection, Inspection::Host(_, true)) => Target::new("", None),
        Err(reason) => {
            warn!(session = id, target = %request.authority(), "destination mapping failed: {reason}");
            reply_route_failure(&mut client, protocol, replied, 0x01).await;
            return Err(SessionOutcome::Failed);
        }
    };
    if let Inspection::Host(host, rewrite) = inspection {
        target.apply_sniffed_host(host, rewrite);
    }
    let dial_ip = target.ip;
    let inbound_port = if entry.kind.is_transparent() {
        listener_addr.port()
    } else {
        client.local_addr().map(|address| address.port()).unwrap_or(context.listen_port())
    };
    let mut target = target
        .with_port(request.port)
        .with_network(NetworkKind::Tcp)
        .with_source(peer.ip(), peer.port())
        .with_process_peer(client.local_addr().ok().map(canonical_addr))
        .with_inbound(
            inbound_port,
            match protocol {
                inbound::Protocol::Socks4 => InType::Socks4,
                inbound::Protocol::Socks5 => InType::Socks5,
                inbound::Protocol::HttpConnect => InType::Https,
                inbound::Protocol::HttpForward => InType::Http,
                inbound::Protocol::Forward | inbound::Protocol::Hysteria2 => match entry.kind {
                    InboundKind::Hysteria2(_) => InType::Hysteria2,
                    InboundKind::Naive { .. } => InType::Naive,
                    InboundKind::Tsubasa(_) => InType::Tsubasa,
                    InboundKind::Redir => InType::Redir,
                    InboundKind::Tproxy => InType::Tproxy,
                    _ => InType::Tunnel,
                },
            },
        );
    target.in_name = entry.route_name.clone();
    target.in_user = request.auth_user.take();
    target.special_rules = entry.rule.clone();
    if let Some(missing) = &entry.missing_target {
        context.diagnostics.record_target(
            DiagnosticCode::TargetMissing,
            &target,
            "InboundFailClosed",
            Some(missing.clone()),
            format!("inbound '{}' target '{}' is missing (fail-closed)", entry.name, missing),
        );
        reply_route_failure(&mut client, protocol, replied, 0x07).await;
        return Err(SessionOutcome::Rejected);
    }
    let resolve = async {
        match entry.proxy {
            // A listener with an explicit proxy bypasses rule and process lookup.
            Some(action) => {
                if let Some(breaker) = context
                    .circuit_breakers
                    .matching_breaker(target.inbound_name(), None, &[])
                {
                    context.diagnostics.record_target(
                        DiagnosticCode::ExitGuardBlocked,
                        &target,
                        "CircuitBreak",
                        breaker.inbound_name.clone(),
                        breaker
                            .reason
                            .clone()
                            .unwrap_or_else(|| format!("circuit breaker '{}' active", breaker.id)),
                    );
                    return (
                        RuleRef::forced(Action::Reject),
                        context.runtime.groups.resolve_dial_plan(Action::Reject, &target, true, false),
                    );
                }
                let plan = context.runtime.groups.resolve_dial_plan(action, &target, true, false);
                if let Ok(resolved) = &plan {
                    let mut chains = Vec::with_capacity(resolved.primary.path.len() + 1);
                    chains.push(resolved.primary.leaf.clone());
                    chains.extend(resolved.primary.path.iter().rev().cloned());
                    if let Some(breaker) = context.circuit_breakers.matching_breaker(
                        target.inbound_name(),
                        None,
                        &chains,
                    ) {
                        context.diagnostics.record_target(
                            DiagnosticCode::ExitGuardBlocked,
                            &target,
                            "CircuitBreak",
                            breaker.group.clone().or_else(|| Some(resolved.primary.leaf.clone())),
                            breaker
                                .reason
                                .clone()
                                .unwrap_or_else(|| format!("circuit breaker '{}' active", breaker.id)),
                        );
                        return (
                            RuleRef::forced(Action::Reject),
                            context.runtime.groups.resolve_dial_plan(Action::Reject, &target, true, false),
                        );
                    }
                }
                (RuleRef::forced(action), plan)
            }
            None => rule_dial_plan(context, &mut target, None).await,
        }
    };
    let (decision, plan) = match tokio::time::timeout_at(deadline, resolve).await {
        Ok(result) => result,
        Err(_) => {
            warn!(session = id, target = %request.authority(), "rule resolution timed out");
            reply_route_failure(&mut client, protocol, replied, 0x01).await;
            return Err(SessionOutcome::Failed);
        }
    };
    let display_host = if target.host.is_empty() {
        dial_ip.map(|ip| ip.to_string()).unwrap_or_default()
    } else {
        target.host.clone()
    };
    let authority = if display_host.contains(':') {
        format!("[{display_host}]:{}", request.port)
    } else {
        format!("{display_host}:{}", request.port)
    };
    debug!(
        session = id, peer = %peer, protocol = protocol.as_str(), target = %authority,
        rule = %decision, config = %config.digest, "request matched"
    );

    let plan = match plan {
        Ok(plan) => plan,
        Err(error) => {
            if entry.fail_closed {
                context.diagnostics.record_target(
                    DiagnosticCode::TargetMissing,
                    &target,
                    decision.to_string(),
                    None,
                    format!("inbound '{}' fail-closed target resolution error: {error}", entry.name),
                );
            }
            warn!(session = id, target = %authority, rule = %decision, "group resolution failed: {error}");
            reply_route_failure(&mut client, protocol, replied, 0x01).await;
            return Err(SessionOutcome::Failed);
        }
    };
    match plan.primary.selected {
        Selected::Reject => {
            info!(session = id, target = %authority, rule = %decision, "REJECT");
            reply_route_failure(&mut client, protocol, replied, 0x07).await;
            return Err(SessionOutcome::Rejected);
        }
        Selected::RejectDrop => {
            info!(session = id, target = %authority, rule = %decision, "REJECT-DROP");
            return Err(SessionOutcome::Rejected);
        }
        _ => {}
    }
    let cancellable_dial = !plan.primary.smart.is_empty()
        || plan.backup.as_ref().is_some_and(|candidate| candidate.recovers_url_test());
    let dialed = tokio::select! {
        biased;
        _ = client_aborted(client.socket()), if cancellable_dial => {
            debug!(session = id, target = %authority, "client aborted while dialing");
            return Err(SessionOutcome::Failed);
        }
        result = crate::smart_tcp::dial(context, &plan, &target.host, dial_ip, request.port, deadline) => result,
    };
    let opened = match dialed {
        Ok(opened) => opened,
        Err(error) => {
            warn!(session = id, target = %authority, rule = %decision, "outbound dial failed: {error}");
            reply_route_failure(&mut client, protocol, replied, 0x01).await;
            return Err(SessionOutcome::Failed);
        }
    };
    let mut upstream = opened.stream;
    info!(
        session = id, target = %authority, protocol = protocol.as_str(), rule = %decision,
        outbound = %opened.outbound, config = %config.digest, "tunnel established"
    );

    if !replied && inbound::reply_success(&mut client, &request).await.is_err() {
        return Err(SessionOutcome::Failed);
    }

    let upload = Arc::new(AtomicU64::new(0));
    let download = Arc::new(AtomicU64::new(0));
    let (rule_kind, rule_payload) = decision.connection_fields(config, &target);
    let _connection = context.connections.register(OpenConnection {
        id: uuid::Uuid::new_v4().to_string(),
        traffic_profile: context.runtime.traffic_profile.clone(),
        sniffed_dns_mode: context.runtime.sniffed_dns_mode(&target),
        host: std::mem::take(&mut target.host),
        sniffed_host: target.sniffed_host.take(),
        destination_ip: dial_ip,
        destination_port: request.port,
        source_ip: peer.ip(),
        source_port: peer.port(),
        kind: match protocol {
            inbound::Protocol::Socks4 => "Socks4",
            inbound::Protocol::Socks5 => "Socks5",
            inbound::Protocol::HttpConnect => "HTTPS",
            inbound::Protocol::HttpForward => "HTTP",
            inbound::Protocol::Forward | inbound::Protocol::Hysteria2 => match entry.kind {
                InboundKind::Hysteria2(_) => "Hysteria2",
                InboundKind::Naive { .. } => "Naive",
                InboundKind::Tsubasa(_) => "Tsubasa",
                InboundKind::Redir => "Redir",
                InboundKind::Tproxy => "TProxy",
                _ => "Tunnel",
            },
        },
        network: "tcp",
        inbound_name: target.inbound_name().to_owned(),
        special_rules: target.special_rules,
        inbound_user: target.in_user,
        rematch_name: target.rematch_name,
        process_name: target.process_name,
        process_path: target.process_path,
        process_pid: target.process_pid,
        process_lineage: target.process_lineage,
        app_rule_id: target.app_rule_id,
        match_origin: target.app_match_origin,
        split_lane_id: target.app_split_lane_id,
        uid: target.uid,
        dscp: target.dscp,
        inbound_port,
        chains: opened.chains,
        smart_decision: opened.smart_decision,
        rule: rule_kind,
        rule_payload,
        start: std::time::SystemTime::now(),
        upload: upload.clone(),
        download: download.clone(),
        close: closed.clone(),
        close_requested: AtomicBool::new(false),
    });

    let http_body = if let Some(forward) = request.http_forward {
        if upstream.write_all(forward.head.as_bytes()).await.is_err()
            || upstream.flush().await.is_err()
        {
            inbound::reply_failure(&mut client, protocol, 0x01).await;
            return Err(SessionOutcome::Failed);
        }
        counters.record_upload(forward.head.len() as u64, Some(&upload));
        if forward.expect_continue
            && forward.expects_body()
            && (client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err()
                || client.flush().await.is_err())
        {
            return Err(SessionOutcome::Failed);
        }
        Some(forward.body)
    } else {
        None
    };

    // A routed TCP stream already owns its transport and accounting state.
    // Release the accepted session before the potentially long relay, so
    // live connections do not pin every previous generation of rules. A
    // multiplexed inbound borrows its context for subsequent streams.
    drop(session);
    let relayed = relay(
        client,
        upstream,
        prefix,
        http_body,
        opened.supports_half_close,
        limits.buffer_size,
        limits.half_close_timeout,
        upload,
        download,
        counters.bytes_up.clone(),
        counters.bytes_down.clone(),
    )
    .await;
    info!(session = id, target = %authority, bytes_up = relayed.bytes_up, bytes_down = relayed.bytes_down, "session closed");
    if relayed.failed {
        Err(SessionOutcome::Failed)
    } else {
        Ok(())
    }
}

/// Serve a SOCKS5 `UDP ASSOCIATE`: bind the relay socket, tell the client where
/// it is, then forward every datagram through the rule set. The association
/// ends with the control connection (or `udp_idle_timeout`), and both sockets
/// and buffers are released with it.
///
/// Smart destinations have independent bounded queues and transports. Their
/// total concurrency is bounded by the kernel session limit.
async fn serve_udp_associate(
    mut client: InboundStream,
    peer: SocketAddr,
    id: u64,
    context: &SessionContext,
    entry: &ExtraInbound,
    authenticated: Option<(&str, &InboundAuth)>,
    mut listeners: watch::Receiver<Option<Arc<InboundListeners>>>,
) -> Result<(), SessionOutcome> {
    let local = client.local_addr().map(canonical_addr).map_err(|_| SessionOutcome::Failed)?;
    let relay = match forward_udp::bind_association(local.ip(), entry.routing_mark).await {
        Ok(socket) => socket,
        Err(error) => {
            warn!(session = id, "UDP associate: cannot bind relay: {error}");
            inbound::reply_failure(&mut client, inbound::Protocol::Socks5, 0x01).await;
            return Err(SessionOutcome::Failed);
        }
    };
    let relay_addr = relay.local_addr().map_err(|_| SessionOutcome::Failed)?;
    inbound::reply_udp_associate(&mut client, relay_addr)
        .await
        .map_err(|_| SessionOutcome::Failed)?;
    info!(session = id, peer = %peer, relay = %relay_addr, config = %context.runtime.config.digest, "UDP association established");
    let relay = Arc::new(InboundSocket::new(relay));
    let mut source = UdpSource::Socks {
        relay: relay.clone(),
        peer,
    };
    let mut relay_mark = entry.routing_mark;
    let mut association = UdpClientState::new(context.limits.udp_idle_timeout);
    loop {
        let active = listeners
            .borrow_and_update()
            .clone()
            .ok_or(SessionOutcome::Rejected)?;
        let current_entry = active.socks_udp_entry(local, peer, entry, authenticated)?;
        if relay_mark != current_entry.routing_mark {
            let socket = socket2::SockRef::from(&relay.socket);
            if let Err(error) = listener_marks::set_mark(&socket, current_entry.routing_mark) {
                warn!(session = id, %error, "UDP associate: cannot update the relay routing mark");
                return Err(SessionOutcome::Failed);
            }
            relay_mark = current_entry.routing_mark;
        }
        let context = &active.context;
        let config = &context.runtime.config;
        // Only the client-facing relay, bound sender and idle deadline outlive
        // a routing generation. Dropping the route cancels old readers and
        // transport queues. Never resubmit a datagram already read by it.
        let route = context.runtime.groups.egress.scope(outbound::with_tcp_keepalive(
            config.tcp_keepalive,
            outbound::with_dial_ipv6(
                context.runtime.groups.ipv6.clone(),
                outbound::with_direct_hosts(
                    context.runtime.hosts.clone(),
                    route_udp(
                        Some(&mut client),
                        &mut source,
                        id,
                        context,
                        local.port(),
                        Some(current_entry),
                        &mut association,
                        None,
                    ),
                ),
            ),
        ));
        tokio::pin!(route);
        loop {
            tokio::select! {
                biased;
                changed = listeners.changed() => {
                    if changed.is_err() { return Ok(()) }
                    let latest = listeners.borrow_and_update().clone().ok_or(SessionOutcome::Rejected)?;
                    if !Arc::ptr_eq(&active, &latest) {
                        break;
                    }
                    // A PATCH of the authentication exemption uses the same
                    // snapshot. Admitted clients keep their live transports.
                    latest.socks_udp_entry(local, peer, entry, authenticated)?;
                }
                result = &mut route => return result,
            }
        }
    }
}

type TunnelDatagram = (outbound::Target, Vec<u8>);

/// Route a multiplexed tunnel's packets through the same policy, DNS, Smart
/// selection and accounting as the socket-based listeners.
async fn route_tunnel_udp(
    context: &SessionContext,
    entry: &ExtraInbound,
    id: u64,
    local: SocketAddr,
    peer: SocketAddr,
    user: Option<String>,
    packets: tokio::sync::mpsc::Receiver<TunnelDatagram>,
    replies: tokio::sync::mpsc::Sender<TunnelDatagram>,
) -> Result<(), SessionOutcome> {
    let mut source = UdpSource::Tunnel { local, peer, user, packets, replies };
    let mut state = UdpClientState::new(context.limits.udp_idle_timeout);
    route_udp(None, &mut source, id, context, local.port(), Some(entry), &mut state, None).await
}

enum UdpSource {
    Tunnel {
        local: SocketAddr,
        peer: SocketAddr,
        user: Option<String>,
        packets: tokio::sync::mpsc::Receiver<TunnelDatagram>,
        replies: tokio::sync::mpsc::Sender<TunnelDatagram>,
    },
    Socks {
        relay: Arc<InboundSocket<UdpSocket>>,
        peer: SocketAddr,
    },
    Listener {
        relay: Arc<InboundSocket<UdpSocket>>,
        peer: SocketAddr,
        fixed_target: Option<outbound::Target>,
        original_destination: Option<SocketAddr>,
        dscp: Option<u8>,
        queue: tokio::sync::mpsc::Receiver<forward_udp::Packet>,
    },
    Pinned {
        route: Box<PinnedUdpRoute>,
        queue: tokio::sync::mpsc::Receiver<PinnedUdpPacket>,
    },
}

// Pending sockets share a full-size read buffer per worker. Each session's
// buffer grows only when it receives a datagram that needs more capacity.
async fn recv_udp_packet(socket: &UdpSocket, packet: &mut Vec<u8>) -> io::Result<SocketAddr> {
    poll_fn(|cx| poll_udp_packet(socket, packet, cx)).await
}

fn poll_udp_packet(socket: &UdpSocket, packet: &mut Vec<u8>, cx: &mut Context<'_>) -> Poll<io::Result<SocketAddr>> {
    outbound::udp::with_udp_read_buffer(|scratch| {
        let mut buffer = ReadBuf::new(scratch);
        socket.poll_recv_from(cx, &mut buffer).map(|result| {
            result.map(|peer| {
                packet.clear();
                packet.extend_from_slice(buffer.filled());
                peer
            })
        })
    })
}

impl UdpSource {
    async fn recv<'a>(&mut self, scratch: &'a mut Vec<u8>) -> io::Result<(std::borrow::Cow<'a, [u8]>, SocketAddr)> {
        use std::borrow::Cow;
        match self {
            Self::Tunnel { packets, peer, .. } => {
                let (target, payload) = packets.recv().await.ok_or(io::ErrorKind::UnexpectedEof)?;
                // Keep the address in the buffered packet for sniff/replay.
                Ok((Cow::Owned(outbound::udp::socks_packet(&target, &payload)), *peer))
            }
            Self::Socks { relay, .. } => {
                let peer = recv_udp_packet(relay, scratch).await?;
                Ok((Cow::Borrowed(scratch), peer))
            }
            Self::Pinned { route, queue } => {
                let packet = queue.recv().await.ok_or(io::ErrorKind::UnexpectedEof)?;
                route.packet_target = packet.transfer;
                Ok((Cow::Owned(packet.payload), route.peer))
            }
            Self::Listener { queue, peer, dscp, .. } => {
                let packet = queue.recv().await.ok_or(io::ErrorKind::UnexpectedEof)?;
                *dscp = packet.dscp;
                Ok((Cow::Owned(packet.payload), *peer))
            }
        }
    }

    fn peer(&self) -> SocketAddr {
        match self {
            Self::Tunnel { peer, .. } | Self::Socks { peer, .. } | Self::Listener { peer, .. } => *peer,
            Self::Pinned { route, .. } => route.peer,
        }
    }

    fn datagram(&self, bytes: &[u8]) -> Option<outbound::udp::Datagram> {
        match self {
            Self::Tunnel { .. } | Self::Socks { .. } | Self::Listener { fixed_target: None, .. } => outbound::udp::parse_datagram(bytes),
            Self::Pinned { route, .. } => Some(outbound::udp::Datagram {
                target: route
                    .packet_target
                    .as_ref()
                    .unwrap_or(&route.original)
                    .clone(),
                offset: 0,
            }),
            Self::Listener { fixed_target: Some(target), .. } => Some(outbound::udp::Datagram {
                target: target.clone(),
                offset: 0,
            }),
        }
    }

    fn pinned(&self) -> Option<&PinnedUdpRoute> {
        match self {
            Self::Pinned { route, .. } => Some(route),
            _ => None,
        }
    }

    fn original_destination(&self) -> Option<SocketAddr> {
        match self {
            Self::Listener { original_destination, .. } => *original_destination,
            Self::Pinned { route, .. } => route.original_destination,
            Self::Tunnel { .. } | Self::Socks { .. } => None,
        }
    }

    /// Only a confirmed transport refusal/break supplies target failure evidence.
    /// DNS errors, local socket/binding constraints and cancellations stay neutral.
    fn transport_error(&self, error: &(dyn std::error::Error + 'static), observe: fn(&UdpFlow)) {
        let Some(flow) = self.pinned().and_then(|route| route.flow.smart()) else { return };
        let mut cause = Some(error);
        while let Some(error) = cause {
            if matches!(
                error.downcast_ref::<DialError>(),
                Some(
                    DialError::Resolve { .. }
                        | DialError::DirectResolveTimeout(_)
                        | DialError::Chain(_)
                )
            ) {
                return;
            }
            if let Some(io) = error.downcast_ref::<io::Error>() {
                if outbound::udp::is_smart_dialer_closed(io) {
                    flow.discard_pending();
                    return;
                }
                if matches!(
                    io.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                ) {
                    observe(flow);
                }
                return;
            }
            cause = error.source();
        }
    }

    fn transport_closed(&self) {
        if let Some(flow) = self.pinned().and_then(|route| route.flow.smart()) {
            flow.read_failed();
        }
    }

    /// Locally resolved transports keep the exact peer address of this flow;
    /// an unrelated DNS rotation must not disconnect a live conversation.
    async fn resolve_peer(
        &mut self,
        resolver: impl std::future::Future<Output = io::Result<SocketAddr>>,
    ) -> io::Result<SocketAddr> {
        if let Some(route) = self.pinned() {
            if let Some(address) = route.bound_peer {
                let port = route
                    .packet_target
                    .as_ref()
                    .map_or(address.port(), |target| target.port);
                return Ok(SocketAddr::new(address.ip(), port));
            }
        }
        let address = resolver.await?;
        if let Self::Pinned { route, .. } = self {
            route.bound_peer = Some(address);
        }
        Ok(address)
    }

    async fn send_reply(
        &self,
        from: &outbound::Target,
        payload: &[u8],
        peer: SocketAddr,
        counters: &Counters,
        shared_download: Option<&AtomicU64>,
    ) {
        let mut reply_from = from;
        let (relay, socks, download) = match self {
            Self::Tunnel { replies, .. } => {
                send_tunnel_reply(replies, from, payload, counters, shared_download);
                return;
            }
            Self::Socks { relay, .. } => (relay, true, shared_download),
            Self::Listener { relay, fixed_target, .. } => (relay, fixed_target.is_none(), shared_download),
            Self::Pinned { route, .. } => {
                if !route.flow.is_current() {
                    return;
                }
                let source_ip = from.host.parse::<IpAddr>().ok();
                // A rule-time address for a hostname need not be the one the
                // proxy resolved. Only the actual bound peer or an IP literal
                // can authenticate an address without an application exchange.
                let expected = route.bound_peer.map(|peer| peer.ip()).or_else(|| {
                    if route.host.is_empty() {
                        route.ip
                    } else {
                        None
                    }
                });
                let exact_host =
                    !route.host.is_empty() && from.host.eq_ignore_ascii_case(&route.host);
                let known_host = exact_host || source_ip.is_some() && source_ip == expected;
                let remote_dns =
                    !route.host.is_empty() && route.bound_peer.is_none() && source_ip.is_some();
                if from.port != route.original.port {
                    // RFC 1928 exposes the actual datagram source. A server may
                    // reply from a different port (e.g. a TFTP transfer ID).
                    // A fixed-target forward listener has no address header.
                    if !route.socks {
                        return;
                    }
                    if (known_host || remote_dns)
                        && route
                            .transfers
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .accept_reply(from, payload, known_host)
                    {
                        if let Some(flow) = route.flow.smart() { flow.received(payload); }
                    }
                } else if known_host {
                    if let Some(flow) = route.flow.smart() { flow.received(payload); }
                } else if remote_dns {
                    if let (Some(flow), Some(ip)) = (route.flow.smart(), source_ip) {
                        flow.received_from_proxy(payload, SocketAddr::new(ip, from.port));
                    }
                } else if !route.socks {
                    return;
                }
                // An unrelated reply received on this socket is still delivered
                // to its own SOCKS association with its actual source. It cannot
                // keep the flow alive or supply evidence for another target.
                if known_host || remote_dns {
                    *route
                        .last_reply
                        .lock()
                        .unwrap_or_else(|error| error.into_inner()) =
                        Some(tokio::time::Instant::now());
                    if route.restore_source && from.port == route.original.port {
                        reply_from = &route.original;
                    }
                }
                match &route.relay {
                    PinnedRelay::Socket(socket) => (socket, route.socks, Some(route.download.as_ref())),
                    PinnedRelay::Tunnel { replies, .. } => {
                        send_tunnel_reply(replies, reply_from, payload, counters, Some(&route.download));
                        return;
                    }
                }
            }
        };
        #[cfg(target_os = "linux")]
        if let Some(source) = self.original_destination() {
            match transparent::udp_reply(source, peer, payload).await {
                Ok(()) => counters.record_download(payload.len() as u64, download),
                Err(err) => debug!(%source, %peer, %err, "transparent UDP reply failed"),
            }
            return;
        }
        let result = if socks {
            let reply = outbound::udp::socks_packet(reply_from, payload);
            relay.send_to(&reply, peer).await
        } else {
            relay.send_to(payload, peer).await
        };
        match result {
            Ok(_) => counters.record_download(payload.len() as u64, download),
            Err(err) => debug!(%peer, %err, "UDP reply failed"),
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn udp_download_counts_only_forwarded_payload_bytes() {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = client.local_addr().unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = UdpSource::Socks { relay: Arc::new(InboundSocket::new(relay)), peer };
    let from = outbound::Target { host: "127.0.0.1".into(), port: 53 };
    let counters = Counters::default();
    let route = AtomicU64::new(0);
    // The SOCKS header pushes the first datagram past IPv4's payload limit.
    source.send_reply(&from, &vec![0; 65_507], peer, &counters, Some(&route)).await;
    assert_eq!(counters.snapshot().bytes_down, 0);
    assert_eq!(route.load(Ordering::Relaxed), 0);
    for payload in [b"".as_slice(), b"abc"] {
        source.send_reply(&from, payload, peer, &counters, Some(&route)).await;
        let mut packet = [0; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut packet))
            .await.unwrap().unwrap();
        assert_eq!(&packet[..n], outbound::udp::socks_packet(&from, payload));
        assert_eq!(counters.snapshot().bytes_down, payload.len() as u64);
        assert_eq!(route.load(Ordering::Relaxed), payload.len() as u64);
    }
}

fn send_tunnel_reply(
    replies: &tokio::sync::mpsc::Sender<TunnelDatagram>,
    from: &outbound::Target,
    payload: &[u8],
    counters: &Counters,
    download: Option<&AtomicU64>,
) {
    // A stalled stream must not block other targets or timeout processing.
    if let Ok(slot) = replies.try_reserve() {
        slot.send((from.clone(), payload.to_vec()));
        counters.record_download(payload.len() as u64, download);
    }
}

enum PinnedRelay {
    Socket(Arc<InboundSocket<UdpSocket>>),
    Tunnel {
        local: SocketAddr,
        replies: tokio::sync::mpsc::Sender<TunnelDatagram>,
    },
}

/// An upstream association for one ingress target. Separate transports keep
/// replies and any destination rewrite tied to that target.
struct PinnedUdpRoute {
    original: outbound::Target,
    original_destination: Option<SocketAddr>,
    rewrite: bool,
    restore_source: bool,
    packet_target: Option<outbound::Target>,
    transfers: Arc<Mutex<TftpTransfers>>,
    host: String,
    ip: Option<IpAddr>,
    bound_peer: Option<SocketAddr>,
    last_reply: Arc<Mutex<Option<tokio::time::Instant>>>,
    flow: PinnedUdpSelection,
    relay: PinnedRelay,
    socks: bool,
    peer: SocketAddr,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
}

#[derive(Clone)]
enum PinnedUdpSelection {
    Fixed(Arc<DialCandidate>),
    Smart(UdpFlow),
    Preparing(Arc<PreparingPinnedUdp>),
}

struct PreparingPinnedUdp {
    initial: DialCandidate,
    groups: Arc<GroupRegistry>,
    committed: OnceLock<PinnedUdpSelection>,
}

impl PinnedUdpSelection {
    fn new(context: &SessionContext, candidate: DialCandidate, port: u16) -> Option<Self> {
        if candidate.smart.is_empty() {
            Some(Self::Fixed(Arc::new(candidate)))
        } else {
            UdpFlow::new(context.runtime.groups.clone(), candidate, port).map(Self::Smart)
        }
    }

    fn candidate(&self) -> &DialCandidate {
        match self {
            Self::Fixed(candidate) => candidate,
            Self::Smart(flow) => flow.candidate(),
            Self::Preparing(state) => state.committed.get().map_or(&state.initial, Self::candidate),
        }
    }

    fn smart(&self) -> Option<&UdpFlow> {
        match self {
            Self::Fixed(_) => None,
            Self::Smart(flow) => Some(flow),
            Self::Preparing(state) => state.committed.get().and_then(Self::smart),
        }
    }

    fn is_current(&self) -> bool {
        match self {
            Self::Preparing(state) => state.committed.get().map_or_else(
                || state.groups.current_smart_flow(&state.initial),
                Self::is_current,
            ),
            _ => self.smart().is_none_or(UdpFlow::is_current),
        }
    }

    fn end(&self) {
        if let Some(flow) = self.smart() { flow.end(); }
    }
}

struct PinnedUdpBudget {
    tasks: Arc<tokio::sync::Semaphore>,
    packets: PacketBudget,
}

struct PinnedUdpPacket {
    transfer: Option<outbound::Target>,
    payload: Vec<u8>,
    _capacity: tokio::sync::OwnedSemaphorePermit,
}

impl PinnedUdpPacket {
    fn reserve(
        payload: &[u8],
        transfer: Option<&outbound::Target>,
        budget: &PacketBudget,
        backlogged: bool,
    ) -> Option<Self> {
        let permit = budget.reserve(payload.len(), backlogged)?;
        Some(Self {
            transfer: transfer.cloned(),
            payload: payload.to_vec(),
            _capacity: permit,
        })
    }
}

struct TftpTransfers {
    idle: Duration,
    pending: Option<(TftpRequest, tokio::time::Instant)>,
    bindings: Vec<TftpBinding>,
}

struct TftpBinding {
    peer: outbound::Target,
    request: TftpRequest,
    expires: tokio::time::Instant,
    authorized: bool,
    client_sent: bool,
}

impl TftpTransfers {
    fn new(idle: Duration) -> Self {
        Self {
            idle,
            pending: None,
            bindings: Default::default(),
        }
    }

    fn sent_request(&mut self, request: TftpRequest) {
        self.pending = Some((request, tokio::time::Instant::now() + self.idle));
    }

    fn accept_reply(
        &mut self,
        source: &outbound::Target,
        payload: &[u8],
        known_host: bool,
    ) -> bool {
        let now = tokio::time::Instant::now();
        if let Some(binding) = self.bindings.iter_mut().find(|binding| {
            binding.peer == *source
                && binding.expires > now
                && binding.request.accepts_server_packet(payload)
        }) {
            binding.expires = now + self.idle;
            return known_host || binding.client_sent;
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|(request, until)| now < *until && request.accepts_first_reply(payload))
        {
            let (request, _) = self.pending.take().expect("matched pending request");
            self.bindings
                .retain(|binding| binding.peer != *source && binding.expires > now);
            if self.bindings.len() == 8 {
                return known_host; // Keep live transfers on their original transport.
            }
            self.bindings.push(TftpBinding {
                peer: source.clone(),
                request,
                expires: now + self.idle,
                authorized: false,
                client_sent: false,
            });
            return known_host;
        }
        false
    }

    fn binding(&mut self, peer: &outbound::Target, payload: &[u8]) -> Option<&mut TftpBinding> {
        let now = tokio::time::Instant::now();
        self.bindings.iter_mut().find(|binding| {
            binding.peer == *peer
                && binding.expires > now
                && binding.request.accepts_client_packet(payload)
        })
    }
}

struct PinnedUdpTask {
    // A replacement must be admitted as soon as this entry is retired.
    // An aborted worker can take another runtime turn to drop its future.
    _slot: tokio::sync::OwnedSemaphorePermit,
    action: Action,
    transfers: Arc<Mutex<TftpTransfers>>,
    queue: tokio::sync::mpsc::Sender<PinnedUdpPacket>,
    packets: PacketBudget,
    abort: tokio::task::AbortHandle,
    last_reply: Arc<Mutex<Option<tokio::time::Instant>>>,
    flow: PinnedUdpSelection,
}

impl PinnedUdpTask {
    /// False means the flow has retired before accepting this datagram.
    fn enqueue(&self, payload: &[u8], transfer: Option<&outbound::Target>) -> bool {
        if !self.flow.is_current() {
            return false;
        }
        let backlogged = self.queue.capacity() < self.queue.max_capacity();
        match self.queue.try_reserve() {
            Ok(slot) => {
                if let Some(packet) = PinnedUdpPacket::reserve(payload, transfer, &self.packets, backlogged) {
                    slot.send(packet);
                }
                true
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => true,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
}

fn tftp_continuation<'a>(
    tasks: &'a HashMap<outbound::Target, PinnedUdpTask>,
    target: &outbound::Target,
    payload: &[u8],
) -> Option<(&'a PinnedUdpTask, bool)> {
    if !matches!(payload.get(..2), Some([0, 3 | 4 | 5])) {
        return None;
    }
    let mut matches = tasks.values().filter_map(|task| {
        if task.queue.is_closed() || !task.flow.is_current() {
            return None;
        }
        let mut transfers = task.transfers.lock().unwrap_or_else(|e| e.into_inner());
        transfers
            .binding(target, payload)
            .map(|binding| (task, binding.authorized))
    });
    let found = matches.next()?;
    // A shared client association has no other identifier to disambiguate two
    // simultaneous offers of the same TID. Use ordinary routing in that case.
    matches.next().is_none().then_some(found)
}

impl Drop for PinnedUdpTask {
    fn drop(&mut self) {
        self.flow.end();
        self.abort.abort();
    }
}

struct PinnedUdpPlan<'a> {
    original: &'a outbound::Target,
    host: String,
    ip: Option<IpAddr>,
    target: Target,
    decision: RuleRef<'a>,
    plan: DialPlan,
    rewrite: bool,
}

type PinnedUdpExit = (outbound::Target, Option<ConnectionGuard>);

fn start_pinned_udp(
    workers: &mut JoinSet<PinnedUdpExit>,
    source: &UdpSource,
    context: &SessionContext,
    id: u64,
    peer: SocketAddr,
    payload: &[u8],
    selected: PinnedUdpPlan<'_>,
) -> Option<PinnedUdpTask> {
    let PinnedUdpPlan { original, host, ip, target, decision, plan, rewrite } = selected;
    let budget = context
        .counters
        .pinned_udp_budget
        .get_or_init(|| PinnedUdpBudget {
            tasks: Arc::new(tokio::sync::Semaphore::new(context.limits.max_sessions)),
            packets: PacketBudget::default(),
        });
    let slot = budget.tasks.clone().try_acquire_owned().ok()?;
    let packet = PinnedUdpPacket::reserve(payload, None, &budget.packets, false)?;
    let (relay, socks) = match source {
        UdpSource::Tunnel { local, replies, .. } => (
            PinnedRelay::Tunnel { local: *local, replies: replies.clone() }, true,
        ),
        UdpSource::Socks { relay, .. } => (PinnedRelay::Socket(relay.clone()), true),
        UdpSource::Listener { relay, fixed_target, .. } => (PinnedRelay::Socket(relay.clone()), fixed_target.is_none()),
        UdpSource::Pinned { .. } => return None,
    };
    let prepare = crate::smart_udp::association_backup(&plan).is_some();
    let (flow, recovery) = if prepare {
        let state = PreparingPinnedUdp {
            initial: plan.primary.clone(),
            groups: context.runtime.groups.clone(),
            committed: OnceLock::new(),
        };
        (PinnedUdpSelection::Preparing(Arc::new(state)), Some(plan))
    } else {
        (PinnedUdpSelection::new(context, plan.primary, original.port)?, None)
    };
    let mut connection = OpenConnection::udp(context, target, &decision, flow.candidate(), Arc::default());
    connection.smart_decision = flow.smart().map(UdpFlow::decision);
    let upload = connection.upload.clone();
    let download = connection.download.clone();
    let last_reply = Arc::new(Mutex::new(None));
    let transfers = Arc::new(Mutex::new(TftpTransfers::new(context.limits.udp_idle_timeout)));
    let route = PinnedUdpRoute {
        rewrite,
        restore_source: rewrite && original.host.parse::<IpAddr>().is_ok(),
        original: original.clone(),
        original_destination: source.original_destination(),
        transfers: transfers.clone(),
        packet_target: None,
        host,
        ip,
        bound_peer: None,
        last_reply: last_reply.clone(),
        flow: flow.clone(),
        relay,
        socks,
        peer,
        upload,
        download,
    };
    // A Smart or sniffed route can wait on a handshake while the parent
    // keeps reading other destinations. Borrow only from the pooled budget.
    let (queue, receiver) = tokio::sync::mpsc::channel(FLOW_PACKETS);
    queue.try_send(packet).ok()?;
    let pump = run_pinned_udp(
        UdpSource::Pinned {
            route: Box::new(route),
            queue: receiver,
        },
        context.clone(),
        id,
        connection,
        recovery,
        context.connections.subscribe_network_reset(),
    );
    // Tokio task-local dial settings do not cross a spawn boundary.
    let config = &context.runtime.config;
    let abort = workers.spawn(context.runtime.groups.egress.scope(outbound::with_tcp_keepalive(
        config.tcp_keepalive,
        outbound::with_dial_ipv6(
            context.runtime.groups.ipv6.clone(),
            outbound::with_direct_hosts(context.runtime.hosts.clone(), pump),
        ),
    )));
    Some(PinnedUdpTask {
        _slot: slot,
        action: decision.action,
        transfers,
        queue,
        packets: budget.packets.clone(),
        abort,
        last_reply,
        flow,
    })
}

fn run_pinned_udp(
    mut source: UdpSource,
    context: SessionContext,
    id: u64,
    mut connection: OpenConnection,
    recovery: Option<DialPlan>,
    mut network_reset: watch::Receiver<()>,
) -> crate::dns::BoxFuture<'static, PinnedUdpExit> {
    Box::pin(async move {
        let inbound_port = connection.inbound_port;
        let close = connection.close.clone();
        let mut client_state = UdpClientState::new(context.limits.udp_idle_timeout);
        let mut registration = None;
        let run = async {
            let mut prepared_association = None;
            if let Some(plan) = recovery {
                let Some(backup) = plan.backup.as_ref() else { return };
                let UdpSource::Pinned { route, .. } = &mut source else { return };
                let outgoing = udp_outgoing(&route.host, route.ip, route.original.port);
                let (candidate, association) = match crate::smart_udp::prepare_association(&context, &plan, backup, &outgoing).await {
                    Ok(opened) => opened,
                    Err(error) => {
                        debug!(session = id, %error, "initial UDP association failed");
                        return;
                    }
                };
                let PinnedUdpSelection::Preparing(state) = &route.flow else { return };
                let Some(winner) = PinnedUdpSelection::new(&context, candidate, route.original.port) else { return };
                if !winner.is_current() { return; }
                connection.chains = vec![winner.candidate().leaf.clone()];
                connection.chains.extend(winner.candidate().path.iter().rev().cloned());
                connection.smart_decision = winner.smart().map(UdpFlow::decision);
                let _ = state.committed.set(winner);
                prepared_association = Some(association);
            }
            registration = Some(context.connections.register(connection));
            let _ = route_udp(
                None, &mut source, id, &context, inbound_port, None, &mut client_state, prepared_association,
            ).await;
        };
        tokio::select! {
            biased;
            _ = network_reset.changed() => {}
            _ = close.notified() => {}
            _ = run => {}
        }
        let UdpSource::Pinned { route, .. } = source else { unreachable!("pinned UDP worker") };
        route.flow.end();
        (route.original, registration)
    })
}

struct UdpClientState {
    endpoint: Option<SocketAddr>,
    idle_deadline: tokio::time::Instant,
    // A controller close must not hide the last row before the shared
    // listener can admit another client. Hand it back with the task result.
    retiring: Option<ConnectionGuard>,
}

impl UdpClientState {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            endpoint: None,
            idle_deadline: tokio::time::Instant::now() + idle_timeout,
            retiring: None,
        }
    }
}

async fn route_udp(
    client: Option<&mut InboundStream>,
    source: &mut UdpSource,
    id: u64,
    context: &SessionContext,
    inbound_port: u16,
    entry: Option<&ExtraInbound>,
    client_state: &mut UdpClientState,
    prepared_association: Option<Box<crate::smart_udp::PreparedAssociation>>,
) -> Result<(), SessionOutcome> {
    let route = Box::pin(serve_udp_associate_inner(
        client,
        source,
        id,
        context,
        inbound_port,
        entry,
        client_state,
        prepared_association,
    ));
    match context.runtime.dns.clone() {
        Some(dns) => outbound::with_proxy_dns(dns, route).await,
        None => route.await,
    }
}

struct DirectUdpSocket {
    socket: UdpSocket,
    proxy: Option<Arc<crate::proxies::Proxy>>,
    peer: Option<SocketAddr>,
    recent: Option<Box<lru::LruCache<SocketAddr, ()>>>,
}

impl DirectUdpSocket {
    async fn send_to(&mut self, payload: &[u8], destination: SocketAddr) -> io::Result<()> {
        self.socket.send_to(payload, destination).await?;
        // Most sockets have one destination. Allocate a small history only
        // when a client actually interleaves multiple targets on this socket.
        if let Some(old) = self.peer.replace(destination).filter(|old| *old != destination) {
            let recent = self.recent.get_or_insert_with(|| {
                Box::new(lru::LruCache::sparse(std::num::NonZeroUsize::new(16).unwrap()))
            });
            recent.put(old, ());
        }
        Ok(())
    }

    fn knows(&mut self, source: SocketAddr) -> bool {
        self.peer == Some(source)
            || self.recent.as_mut().is_some_and(|peers| peers.promote(&source))
    }
}

fn udp_outgoing(host: &str, ip: Option<IpAddr>, port: u16) -> outbound::Target {
    let host = if host.is_empty() {
        ip.map(|ip| ip.to_string()).unwrap_or_default()
    } else {
        host.to_owned()
    };
    outbound::Target { host, port }
}

async fn serve_udp_associate_inner(
    mut client: Option<&mut InboundStream>,
    udp: &mut UdpSource,
    id: u64,
    context: &SessionContext,
    inbound_port: u16,
    entry: Option<&ExtraInbound>,
    client_state: &mut UdpClientState,
    prepared_association: Option<Box<crate::smart_udp::PreparedAssociation>>,
) -> Result<(), SessionOutcome> {
    let limits = context.limits;
    let counters = &context.counters;
    let peer = udp.peer();
    let relay_addr = match udp {
        UdpSource::Socks { relay, .. } => relay.local_addr().ok(),
        UdpSource::Listener { relay, .. } => relay.local_addr().ok(),
        UdpSource::Tunnel { local, .. } => Some(*local),
        UdpSource::Pinned { route, .. } => match &route.relay {
            PinnedRelay::Socket(socket) => socket.local_addr().ok(),
            PinnedRelay::Tunnel { local, .. } => Some(*local),
        },
    };
    let forwarding = matches!(udp, UdpSource::Listener { fixed_target: Some(_), .. });
    let in_type = if matches!(entry.map(|e| &e.kind), Some(InboundKind::Tsubasa(_))) {
        InType::Tsubasa
    } else if let Some(InboundKind::Hysteria2(_)) = entry.map(|entry| &entry.kind) {
        InType::Hysteria2
    } else if let Some(InboundKind::Naive { .. }) = entry.map(|entry| &entry.kind) {
        InType::Naive
    } else if udp.original_destination().is_some() {
        InType::Tproxy
    } else if forwarding {
        InType::Tunnel
    } else {
        InType::Socks5
    };
    let in_name = entry.and_then(|entry| {
        // The pinned standard REDIR UDP socket belongs to the TPROXY listener.
        if entry.name == "DEFAULT-REDIR" && entry.kind == InboundKind::Redir {
            Some("DEFAULT-TPROXY".into())
        } else {
            entry.route_name.clone()
        }
    });
    let forced_proxy = entry.and_then(|entry| entry.proxy);
    macro_rules! open_chain {
        ($proxy:ident, |$hops:ident, $timeout:ident| $open:expr) => {{
            let connect = crate::smart_udp::connect_chain(
                &context.runtime.groups,
                &$proxy,
                limits.dial_timeout,
                |chain, $timeout| Box::pin(async move {
                    let $hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                    $open.await
                }),
            );
            outbound::with_dialer($proxy.dialer.clone(), connect)
        }};
    }

    use outbound::udp::{DatagramEvent, DatagramTurns};
    use udp_replies::{Relay, Relays, Reply};

    let mut connections = UdpConnections::default();
    let mut relays = Relays::default();
    let mut turns = DatagramTurns::default();
    let mut client_udp = client_state.endpoint;
    if let (Some(association), Some(route)) = (prepared_association, udp.pinned()) {
        if let Selected::Proxy { proxy, .. } = &route.flow.candidate().selected {
            use crate::smart_udp::PreparedAssociation;
            let relays = relays.proxies_mut();
            match *association {
                PreparedAssociation::Socks5(association) => {
                    relays.socks5 = Some(Relay::new(proxy, association));
                }
                PreparedAssociation::Trojan(association) => {
                    relays.trojan = Some(Relay::new(proxy, association));
                }
                PreparedAssociation::Anytls(reader, writer) => {
                    let mut table = UdpStreams::new(limits.max_sessions);
                    table.install(
                        outbound::udp::UotKey { proxy: proxy.name.clone(), target: None },
                        proxy.instance_id(),
                        reader,
                        writer,
                        &mut connections,
                    );
                    relays.streams = Some(table);
                }
            }
        }
    }
    let mut client_buf = Vec::new();
    let mut control_probe = [0u8; 1];
    let mut failed = false;

    // Only one branch wins a select. Retire its transport before polling
    // again, whether it hit EOF or the controller requested a close.
    let mut retire = None;
    let mut pinned_tasks: HashMap<outbound::Target, PinnedUdpTask> = HashMap::new();
    let mut pinned_workers = JoinSet::new();
    let mut pinned_changes = None;
    let mut check_idle = false;
    let mut sniffs = udp_sniff::Sniffs::default();
    // client_udp fixes the sender. Keep a bounded set of recently observed
    // destinations for interleaved datagrams; allocate only on actual lookup.
    let mut process_owners: Option<lru::LruCache<outbound::Target, OwnerObservation>> = None;
    // Keep a single pinned idle timer across UDP packets and only re-arm when
    // it expires rather than touching the timer wheel on every datagram.
    let mut idle_armed = client_state.idle_deadline;
    let mut idle_timer = std::pin::pin!(tokio::time::sleep_until(idle_armed));
    'associate: loop {
        if let Some(route) = udp.pinned() {
            if !route.flow.is_current() {
                break;
            }
        }
        if let Some(slot) = retire.take() {
            let registration = connections.take(slot);
            if check_idle {
                client_state.retiring = registration;
            }
            relays.retire(slot);
        }
        // The last controller close may come from a Smart destination task
        // or from an ordinary transport. Only a shared listener gives up the
        // client slot here. Private relays stay with their TCP control socket.
        if check_idle {
            check_idle = false;
            if connections.is_empty() && pinned_tasks.is_empty() && sniffs.is_empty()
                && relays.dns_queries.as_ref().is_none_or(JoinSet::is_empty)
                && matches!(udp, UdpSource::Listener { queue, .. } if queue.is_empty())
            {
                break 'associate;
            }
            client_state.retiring = None;
        }
        if client_state.idle_deadline < idle_armed {
            idle_armed = client_state.idle_deadline;
            idle_timer.as_mut().reset(idle_armed);
        }
        let event = tokio::select! {
            biased;
            _ = &mut idle_timer => {
                let now = tokio::time::Instant::now();
                if client_state.idle_deadline > now {
                    idle_armed = client_state.idle_deadline;
                    idle_timer.as_mut().reset(idle_armed);
                    continue;
                }
                let newest_reply = udp.pinned().map(|route| &route.last_reply).into_iter()
                    .chain(pinned_tasks.values().map(|task| &task.last_reply))
                    .filter_map(|last| *last.lock().unwrap_or_else(|error| error.into_inner()))
                    .chain(connections.last_reply)
                    .max();
                if let Some(next) = newest_reply.map(|at| at + limits.udp_idle_timeout) {
                    if next > now {
                        client_state.idle_deadline = next;
                        idle_armed = next;
                        idle_timer.as_mut().reset(idle_armed);
                        continue;
                    }
                }
                debug!(session = id, "UDP association idle timeout");
                break 'associate;
            }
            read = async {
                match &mut client {
                    Some(client) => client.read(&mut control_probe).await,
                    None => std::future::pending().await,
                }
            }, if client.is_some() => {
                match read {
                    Ok(0) | Err(_) => break 'associate,
                    // Data on the control connection is not part of RFC 1928's
                    // UDP association; it is discarded, the association stays.
                    Ok(_) => continue,
                }
            }
            slot = poll_fn(|cx| connections.poll_close(cx)) => {
                retire = Some(slot);
                check_idle = true;
                continue;
            }
            Some(done) = pinned_workers.join_next_with_id(), if !pinned_workers.is_empty() => {
                match done {
                    Ok((id, (target, registration))) => {
                        client_state.retiring = registration;
                        // A new flow may already be using this destination.
                        if pinned_tasks.get(&target).is_some_and(|task| task.abort.id() == id) {
                            pinned_tasks.remove(&target);
                        }
                    }
                    // Only dropping an already retired entry aborts a worker.
                    Err(error) if error.is_cancelled() => {}
                    Err(error) => pinned_tasks.retain(|_, task| task.abort.id() != error.id()),
                }
                check_idle = true;
                continue;
            }
            event = turns.next(sniffs.recv(udp, &mut client_buf), relays.recv()) => event,
        };
        match event {
            DatagramEvent::Reply(reply) => match reply {
                Reply::Packet { slot, from, payload, verified } => {
                    if let Some(peer) = client_udp {
                        let download = slot.and_then(|slot| {
                            if verified {
                                connections.download(slot)
                            } else {
                                connections.unverified_download(slot)
                            }
                        });
                        udp.send_reply(&from, &payload, peer, counters, download).await;
                    }
                }
                Reply::UotClosed(key) => {
                    relays.proxies_mut().streams.as_mut().expect("active UDP stream").remove(&key, &mut connections);
                    udp.transport_closed();
                }
                Reply::Closed(slot) => {
                    udp.transport_closed();
                    retire = Some(slot);
                    failed = true;
                }
                Reply::Error(slot, error) => {
                    udp.transport_error(&error, UdpFlow::read_failed);
                    retire = Some(slot);
                    failed = true;
                }
                Reply::Ignored => {}
            },
            DatagramEvent::Upload(received) => {
                let (packet, source, replayed, sniff_name, _reservation) = match received {
                    Ok(udp_sniff::Incoming::Wire(packet, source)) => (packet, source, false, None, None),
                    Ok(udp_sniff::Incoming::Replay(buffered, name)) => {
                        let (packet, source, reservation) = buffered.into_parts();
                        (std::borrow::Cow::Owned(packet), source, true, name, Some(reservation))
                    }
                    Err(e) => {
                        debug!(session = id, "UDP relay read failed: {e}");
                        failed = true;
                        break 'associate;
                    }
                };
                let Some(datagram) = udp.datagram(&packet) else {
                    debug!(session = id, "UDP datagram dropped: malformed or fragmented");
                    continue;
                };
                // RFC 1928: only the client that created the association may use
                // it. The first datagram teaches the port, then it must match.
                match client_udp {
                    Some(known) if known != source => continue,
                    None if source.ip() != peer.ip() => continue,
                    None => { client_udp = Some(source); client_state.endpoint = client_udp; }
                    _ => {}
                }
                client_state.idle_deadline = tokio::time::Instant::now() + limits.udp_idle_timeout;
                let payload = &packet[datagram.offset..];
                let (host, ip, proxy, observation) = if let Some(route) = udp.pinned() {
                    if !route.flow.is_current() {
                        break;
                    }
                    let proxy = match &route.flow.candidate().selected {
                        Selected::Proxy { proxy, .. } => Some(proxy.clone()),
                        Selected::Direct => None,
                        Selected::Reject | Selected::RejectDrop => continue,
                    };
                    let (host, ip) = match &route.packet_target {
                        Some(transfer) => match transfer.host.parse::<IpAddr>() {
                            Ok(ip) => (String::new(), Some(ip)),
                            Err(_) => (transfer.host.clone(), route.ip),
                        },
                        None => (route.host.clone(), route.ip),
                    };
                    (host, ip, proxy, None)
                } else {
                    if let Some(task) = pinned_tasks.get(&datagram.target) {
                        if task.enqueue(payload, None) {
                            continue;
                        }
                        pinned_tasks.remove(&datagram.target);
                    }
                    let continuation = tftp_continuation(&pinned_tasks, &datagram.target, payload);
                    if let Some((task, true)) = continuation {
                        if task.enqueue(payload, Some(&datagram.target)) { continue; }
                    }
                    let raw_ip: Option<IpAddr> = datagram.target.host.parse().ok();
                    let (host, ip) = match pre_handle_destination(
                        context,
                        &datagram.target.host,
                        raw_ip,
                    )
                    .await
                    {
                        Ok(pair) => pair,
                        Err(reason) => {
                            debug!(session = id, target = %datagram.target.host, "UDP destination mapping failed: {reason}");
                            failed = true;
                            continue;
                        }
                    };
                    let observed = if replayed {
                        None
                    } else {
                        match sniffs.inspect(context, &datagram.target, source, &packet, payload) {
                            udp_sniff::Outcome::Route(name) => name,
                            udp_sniff::Outcome::Queued => continue,
                        }
                    };
                    let sniffed = sniff_name.as_deref().or(observed.as_ref());
                    let (host, ip) = match sniffed.filter(|name| name.rewrite) {
                        Some(name) => match pre_handle_destination(context, &name.host, None).await {
                            Ok(destination) => destination,
                            Err(reason) => {
                                debug!(session = id, host = %name.host, "UDP sniffed destination mapping failed: {reason}");
                                failed = true;
                                continue;
                            }
                        },
                        None => (host, ip),
                    };
                    let mut udp_target = Target::new(&host, ip)
                        .with_port(datagram.target.port)
                        .with_network(NetworkKind::Udp)
                        .with_source(source.ip().to_canonical(), source.port())
                        .with_process_peer(relay_addr)
                        .with_inbound(inbound_port, in_type);
                    if let Some(name) = sniffed {
                        udp_target.apply_sniffed_host(name.host.clone(), false);
                    }
                    udp_target.in_name = in_name.clone();
                    if let UdpSource::Tunnel { user, .. } = udp {
                        udp_target.in_user = user.clone();
                    }
                    udp_target.special_rules = entry.and_then(|entry| entry.rule.clone());
                    if let UdpSource::Listener { dscp, .. } = udp {
                        udp_target.dscp = dscp.unwrap_or_default();
                    }
                    let cached = process_owners.as_mut()
                        .and_then(|owners| owners.get(&datagram.target))
                        .and_then(OwnerObservation::recent);
                    if let Some(missing) = entry.and_then(|e| e.missing_target.as_deref()) {
                        context.diagnostics.record_target(
                            DiagnosticCode::TargetMissing,
                            &udp_target,
                            "InboundFailClosed",
                            Some(missing.to_string()),
                            format!(
                                "UDP inbound '{}' target '{}' is missing (fail-closed)",
                                entry.map_or("", |e| e.name.as_str()),
                                missing
                            ),
                        );
                        continue;
                    }
                    let (decision, selected) = match forced_proxy {
                        Some(action) => {
                            if let Some(breaker) = context
                                .circuit_breakers
                                .matching_breaker(udp_target.inbound_name(), None, &[])
                            {
                                context.diagnostics.record_target(
                                    DiagnosticCode::ExitGuardBlocked,
                                    &udp_target,
                                    "CircuitBreak",
                                    breaker.inbound_name.clone(),
                                    breaker
                                        .reason
                                        .clone()
                                        .unwrap_or_else(|| format!("circuit breaker '{}' active", breaker.id)),
                                );
                                (
                                    RuleRef::forced(Action::Reject),
                                    context.runtime.groups.resolve_dial_plan(Action::Reject, &udp_target, true, true),
                                )
                            } else {
                                let plan = context.runtime.groups.resolve_dial_plan(action, &udp_target, true, true);
                                if let Ok(resolved) = &plan {
                                    let mut chains = Vec::with_capacity(resolved.primary.path.len() + 1);
                                    chains.push(resolved.primary.leaf.clone());
                                    chains.extend(resolved.primary.path.iter().rev().cloned());
                                    if let Some(breaker) = context.circuit_breakers.matching_breaker(
                                        udp_target.inbound_name(),
                                        None,
                                        &chains,
                                    ) {
                                        context.diagnostics.record_target(
                                            DiagnosticCode::ExitGuardBlocked,
                                            &udp_target,
                                            "CircuitBreak",
                                            breaker.group.clone().or_else(|| Some(resolved.primary.leaf.clone())),
                                            breaker
                                                .reason
                                                .clone()
                                                .unwrap_or_else(|| format!("circuit breaker '{}' active", breaker.id)),
                                        );
                                        (
                                            RuleRef::forced(Action::Reject),
                                            context.runtime.groups.resolve_dial_plan(Action::Reject, &udp_target, true, true),
                                        )
                                    } else {
                                        (RuleRef::forced(action), plan)
                                    }
                                } else {
                                    (RuleRef::forced(action), plan)
                                }
                            }
                        }
                        None => rule_dial_plan(context, &mut udp_target, cached).await,
                    };
                    if cached.is_none() {
                        if let Some(observation) = OwnerObservation::from_target(&udp_target) {
                            let owners = process_owners.get_or_insert_with(||
                                lru::LruCache::sparse(std::num::NonZeroUsize::new(8).unwrap()));
                            owners.put(datagram.target.clone(), observation);
                        }
                    }
                    let action = decision.action;
                    if matches!(action, Action::Reject | Action::RejectDrop) {
                        debug!(session = id, target = %datagram.target.host, rule = %decision, "UDP REJECT");
                        continue;
                    }
                    let selected = match selected {
                        Ok(selected) => selected,
                        Err(error) => {
                            if entry.is_some_and(|e| e.fail_closed) {
                                context.diagnostics.record_target(
                                    DiagnosticCode::TargetMissing,
                                    &udp_target,
                                    decision.to_string(),
                                    None,
                                    format!(
                                        "UDP inbound '{}' fail-closed target resolution error: {error}",
                                        entry.map_or("", |e| e.name.as_str())
                                    ),
                                );
                            }
                            debug!(session = id, target = %datagram.target.host, "UDP group resolution failed: {error}");
                            failed = true;
                            continue;
                        }
                    };
                    let candidate = &selected.primary;
                    if candidate.selected.proxy_protocol().is_some_and(Protocol::closes_stream) {
                        continue;
                    }
                    let proxy = match &candidate.selected {
                        Selected::Direct => None,
                        Selected::Reject | Selected::RejectDrop => {
                            debug!(session = id, target = %datagram.target.host, rule = %decision, "UDP REJECT (group member)");
                            continue;
                        }
                        Selected::Proxy { proxy, path } => {
                            if (forced_proxy.is_some() || decision.matched_rule())
                                && context.runtime.groups.path_disables_udp(path)
                            {
                                debug!(
                                    session = id, target = %datagram.target.host, group = %path.join("->"),
                                    "UDP datagram dropped: the group sets disable-udp"
                                );
                                failed = true;
                                continue;
                            }
                            Some(proxy.clone())
                        }
                    };
                    if proxy.as_ref().is_some_and(|proxy| matches!(proxy.protocol, Protocol::Dns)) {
                        if payload.len() > crate::dns::relay::UDP_LIMIT {
                            continue;
                        }
                        let queries = relays.dns_queries.get_or_insert_with(JoinSet::new);
                        if queries.len() >= 8 {
                            continue;
                        }
                        let slots = counters.udp_dns_slots.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(64)));
                        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                        let dns = context.current_dns();
                        let query = payload.to_vec();
                        let destination = datagram.target;
                        counters.record_upload(query.len() as u64, None);
                        queries.spawn(async move {
                            let _slot = slot;
                            (destination, crate::dns::relay::answer(dns.as_deref(), &query, true).await)
                        });
                        continue;
                    }
                    if let Some((task, _)) = continuation {
                        let same_group = task.flow.candidate().smart.first().zip(candidate.smart.first())
                            .is_some_and(|(original, current)| original.group == current.group);
                        let same_leaf = match (&task.flow.candidate().selected, &candidate.selected) {
                            (Selected::Direct, Selected::Direct) => true,
                            (Selected::Proxy { proxy: old, .. }, Selected::Proxy { proxy: new, .. }) => Arc::ptr_eq(old, new),
                            _ => false,
                        };
                        if (action == task.action && same_group) || same_leaf {
                            // The transfer port policy permits this leaf. Keep the
                            // initiating TID's original transport and source port.
                            let mut transfers = task.transfers.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(binding) = transfers.binding(&datagram.target, payload) {
                                binding.authorized = true;
                                if task.enqueue(payload, Some(&datagram.target)) { continue; }
                            }
                        }
                    }
                    if sniffed.is_some() || !candidate.smart.is_empty() || in_type == InType::Tproxy
                        || crate::smart_udp::association_backup(&selected).is_some()
                    {
                        // The worker set reaps individual completions. Revisit
                        // unrelated targets only on a reset or provider swap.
                        let runtime = &context.runtime;
                        let generation = runtime.groups.smart_flow_generation();
                        let (previous, providers) = pinned_changes.get_or_insert_with(|| {
                            (generation, runtime.providers.proxy_changes())
                        });
                        if *previous != generation || providers.has_changed().unwrap_or(true) {
                            *previous = generation;
                            providers.mark_unchanged();
                            pinned_tasks.retain(|_, task| !task.queue.is_closed() && task.flow.is_current());
                        }
                        let selected = PinnedUdpPlan {
                            original: &datagram.target,
                            host,
                            ip,
                            target: udp_target,
                            decision,
                            plan: selected,
                            rewrite: sniffed.is_some_and(|name| name.rewrite),
                        };
                        if let Some(task) = start_pinned_udp(&mut pinned_workers, udp, context, id, source, payload, selected) {
                            pinned_tasks.insert(datagram.target, task);
                        }
                        continue;
                    }
                    (host, ip, proxy, Some((udp_target, decision, selected.primary)))
                };
                let port = datagram.target.port;
                let direct_host = if ip.is_some() { "" } else { &host };
                let transport_slot;
                let sent = if proxy.as_ref().is_none_or(|proxy| matches!(proxy.protocol, Protocol::Direct)) {
                    let destination = match udp.resolve_peer(direct_udp_destination(
                        context,
                        direct_host,
                        ip,
                        port,
                        proxy.as_deref(),
                    ))
                    .await
                    {
                        Ok(addr) => addr,
                        Err(e) => {
                            debug!(session = id, target = %datagram.target.host, "UDP resolve failed: {e}");
                            failed = true;
                            continue;
                        }
                    };
                    let index = 2 * usize::from(destination.is_ipv6())
                        + usize::from(destination.ip().to_canonical().is_loopback());
                    transport_slot = UdpSlot::Direct(index);
                    let slot = &mut relays.direct[index];
                    if slot.as_ref().is_none_or(|current| current.proxy != proxy) {
                        match outbound::bind_direct_udp(destination, proxy.as_deref()).await {
                            Ok(socket) => {
                                connections.retire(transport_slot);
                                *slot = Some(Box::new(DirectUdpSocket { socket, proxy, peer: None, recent: None }));
                            }
                            Err(e) => {
                                warn!(session = id, "UDP direct socket: {e}");
                                failed = true;
                                continue;
                            }
                        }
                    }
                    let route = slot.as_mut().expect("bound above");
                    if forwarding || udp.pinned().is_some_and(|route| !route.socks) {
                        if route.peer != Some(destination) {
                            if let Err(error) = route.socket.connect(destination).await {
                                debug!(session = id, "UDP tunnel connect: {error}");
                                failed = true;
                                continue;
                            }
                            route.peer = Some(destination);
                        }
                        route.socket.send(payload).await.map(|_| ())
                    } else {
                        route.send_to(payload, destination).await
                    }
                } else {
                    let proxy = proxy.expect("the built-in direct route was handled above");
                    let outgoing = if outbound::udp::requires_ip_destination(&proxy.protocol) {
                        let resolve = proxy_udp_destination(context, proxy.dialer.ip_version, &host, ip, port);
                        match udp.resolve_peer(resolve).await {
                            Ok(address) => udp_outgoing("", Some(address.ip()), address.port()),
                            Err(error) => {
                                debug!(session = id, proxy = %proxy.name, target = %host, "UDP resolve failed: {error}");
                                failed = true;
                                continue;
                            }
                        }
                    } else {
                        udp_outgoing(&host, ip, port)
                    };
                    let framed_target = if udp.pinned().is_some_and(|route| route.rewrite) {
                        &outgoing
                    } else {
                        &datagram.target
                    };
                    let relays = relays.proxies_mut();
                    macro_rules! reset_on_proxy_change {
                        ($association:ident, $proxy:ident, $kind:ident) => {{
                            // A single protocol slot may be reused across destinations, but
                            // changing the selected node must also retire its controller row.
                            let slot = UdpSlot::$kind;
                            if relays.$association.as_ref().is_some_and(|relay| relay.proxy != $proxy) {
                                relays.$association = None;
                                connections.retire(slot);
                            }
                            slot
                        }};
                    }

                    match &proxy.protocol {
                        crate::proxies::Protocol::Socks5(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(socks5, proxy, Socks5);
                            if relays.socks5.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::socks5::Socks5Udp::connect_via(
                                        option,
                                        &hops,
                                        timeout,
                                        &context.runtime.tls,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.socks5 = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "socks5 UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.socks5
                                .as_mut()
                                .expect("connected above").transport
                                .send(&outgoing, payload)
                                .await
                        }
                        protocol if outbound::udp::addressed_uot(protocol) => {
                            let key = outbound::udp::UotKey {
                                proxy: proxy.name.clone(),
                                target: matches!(protocol, crate::proxies::Protocol::Tsubasa(_))
                                    .then(|| outgoing.clone()),
                            };
                            let proxy_id = proxy.instance_id();
                            let table = relays.streams.get_or_insert_with(|| UdpStreams::new(limits.max_sessions));
                            if !table.reusable(&key, proxy_id, &mut connections) {
                                let destination = &outgoing;
                                let exit = &proxy;
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::udp::connect_addressed_uot(
                                        exit,
                                        destination,
                                        &hops,
                                        timeout,
                                        &context.runtime.tls,
                                    )
                                )
                                .await
                                {
                                    Ok((reader, writer)) => {
                                        table.install(
                                            key.clone(),
                                            proxy_id,
                                            reader,
                                            writer,
                                            &mut connections,
                                        );
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "UoT association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            let (slot, writer) = table.writer(&key);
                            transport_slot = slot;
                            writer.send(&outgoing, payload).await
                        }
                        crate::proxies::Protocol::Vless(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(vless, proxy, Vless);
                            if relays.vless.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::udp::VlessUdp::connect(option, &hops, timeout, &context.runtime.tls)
                                )
                                .await
                                {
                                    Ok(association) => {
                                        let (reader, writer) = association.into_halves();
                                        relays.vless = Some(Relay::new(&proxy, outbound::udp::StreamRelay::from_halves(
                                            outbound::udp::StreamReader::Vless(reader),
                                            outbound::udp::StreamWriter::Vless(writer),
                                        )));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "vless UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.vless
                                .as_mut()
                                .expect("connected above").transport
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::Vmess(option) if option.udp => {
                            if option.xudp || option.packet_addr {
                                // XUDP and packet-addr carry the destination per
                                // frame, so one association serves every target.
                                transport_slot = reset_on_proxy_change!(vmess, proxy, Vmess);
                                if relays.vmess.is_none() {
                                    let destination = &outgoing;
                                    match open_chain!(proxy, |hops, timeout|
                                        outbound::udp::VmessUdp::connect(
                                            option,
                                            destination,
                                            &hops,
                                            timeout,
                                            &context.runtime.tls,
                                        )
                                    )
                                    .await
                                    {
                                        Ok(association) => {
                                            relays.vmess = Some(Relay::new(&proxy, association));
                                        }
                                        Err(e) => {
                                            warn!(session = id, proxy = %proxy.name, "vmess UDP association failed: {e}");
                                            udp.transport_error(&e, UdpFlow::failed);
                                            failed = true;
                                            continue;
                                        }
                                    }
                                }
                                relays.vmess
                                    .as_mut()
                                    .expect("connected above").transport
                                    .send(&outgoing, payload)
                                    .await
                            } else {
                                // Plain `command 2` binds one destination, so
                                // mirror the pinned per-destination packet conn.
                                let key = outbound::udp::UotKey {
                                    proxy: proxy.name.clone(),
                                    target: Some(outgoing.clone()),
                                };
                                let proxy_id = proxy.instance_id();
                                let table = relays.streams.get_or_insert_with(|| UdpStreams::new(limits.max_sessions));
                                if !table.reusable(&key, proxy_id, &mut connections) {
                                    let destination = &outgoing;
                                    match open_chain!(proxy, |hops, timeout|
                                        outbound::udp::VmessUdp::connect(
                                            option,
                                            destination,
                                            &hops,
                                            timeout,
                                            &context.runtime.tls,
                                        )
                                    )
                                    .await
                                    {
                                        Ok(association) => {
                                            let (reader, writer) = association.into_plain_halves();
                                            table.install(
                                                key.clone(),
                                                proxy_id,
                                                outbound::udp::UotReader::Vmess {
                                                    reader,
                                                    bound: outgoing.clone(),
                                                },
                                                outbound::udp::UotWriter::Vmess(writer),
                                                &mut connections,
                                            );
                                        }
                                        Err(e) => {
                                            warn!(session = id, proxy = %proxy.name, "vmess UDP association failed: {e}");
                                            udp.transport_error(&e, UdpFlow::failed);
                                            failed = true;
                                            continue;
                                        }
                                    }
                                }
                                let (slot, writer) = table.writer(&key);
                                transport_slot = slot;
                                writer.send(&outgoing, payload).await
                            }
                        }
                        crate::proxies::Protocol::Shadowsocks(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(ss, proxy, Ss);
                            if relays.ss.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::udp::SsUdp::connect(option, &hops, timeout, &context.runtime.tls)
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.ss = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "ss UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.ss.as_mut().expect("connected above").transport.send(&outgoing, payload).await
                        }
                        crate::proxies::Protocol::Trojan(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(trojan, proxy, Trojan);
                            if relays.trojan.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::udp::TrojanUdp::connect(
                                        option,
                                        &hops,
                                        timeout,
                                        &context.runtime.tls,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.trojan = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "trojan UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.trojan.as_mut().expect("connected above").transport.send(&outgoing, payload).await
                        }
                        crate::proxies::Protocol::Ssr(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(ssr, proxy, Ssr);
                            if relays.ssr.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::udp::SsrUdp::connect(
                                        option,
                                        &hops,
                                        timeout,
                                        &context.runtime.tls,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.ssr = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "ssr UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.ssr.as_mut()
                                .expect("connected above").transport
                                .send(framed_target, payload)
                                .await
                        }
                        crate::proxies::Protocol::GostRelay(option) if option.udp => {
                            // The pinned relay binds one association to one
                            // target, so a new destination replaces the
                            // association (and its in-flight replies).
                            transport_slot = reset_on_proxy_change!(gost, proxy, Gost);
                            let reuse = relays.gost.as_ref().is_some_and(|relay| relay.transport.target() == &outgoing);
                            if !reuse {
                                relays.gost = None;
                                connections.retire(transport_slot);
                                let destination = &outgoing;
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::gost_relay::GostRelayUdp::connect_via(
                                        option,
                                        destination,
                                        &hops,
                                        timeout,
                                        &context.runtime.tls,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => relays.gost = Some(Relay::new(&proxy, association)),
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "gost-relay UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.gost.as_mut().expect("connected above").transport.send(payload).await
                        }
                        crate::proxies::Protocol::Masque(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(masque, proxy, Masque);
                            if relays.masque.is_none() {
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::masque::MasqueUdpAssociation::connect(
                                        option,
                                        &context.runtime.tls,
                                        limits.dial_timeout,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.masque = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "masque UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.masque
                                .as_mut()
                                .expect("connected above").transport
                                .send(framed_target, payload)
                                .await
                        }
                        crate::proxies::Protocol::Snell(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(snell, proxy, Snell);
                            if relays.snell.is_none() {
                                let connect = open_chain!(proxy, |hops, timeout|
                                    outbound::snell_v6::SnellUdp::connect_via(option, &hops, timeout, &context.runtime.tls)
                                );
                                match tokio::time::timeout(limits.dial_timeout, connect).await {
                                    Ok(Ok(association)) => {
                                        relays.snell = Some(Relay::new(&proxy, association));
                                    }
                                    _ => {
                                        warn!(session = id, proxy = %proxy.name, "Snell v6 UDP association failed");
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.snell.as_mut().expect("connected above").transport.send(&outgoing, payload).await
                        }
                        crate::proxies::Protocol::Sudoku(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(sudoku, proxy, Sudoku);
                            if relays.sudoku.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::udp::SudokuUdp::connect(
                                        option,
                                        &hops,
                                        timeout,
                                        &context.runtime.tls,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.sudoku = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "sudoku UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.sudoku
                                .as_mut()
                                .expect("connected above").transport
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::TrustTunnel(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(trusttunnel, proxy, TrustTunnel);
                            if relays.trusttunnel.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::trusttunnel::TrustTunnelUdp::connect(
                                        option,
                                        &hops,
                                        timeout,
                                        &context.runtime.tls,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.trusttunnel = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "trusttunnel UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.trusttunnel
                                .as_mut()
                                .expect("connected above").transport
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::ShadowQuic(option) => {
                            transport_slot = reset_on_proxy_change!(shadowquic, proxy, ShadowQuic);
                            if relays.shadowquic.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::shadowquic::ShadowQuicUdp::connect_via(
                                        option,
                                        &hops[1..],
                                        &context.runtime.tls,
                                        timeout,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.shadowquic = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "shadowquic UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.shadowquic
                                .as_mut()
                                .expect("connected above").transport
                                .send(framed_target, payload)
                                .await
                        }
                        crate::proxies::Protocol::Hysteria(option) => {
                            // Hysteria v1 always enables UDP in the pinned
                            // outbound (`ProxyInfo.UDP: true`): one `udp=1`
                            // session carries every destination.
                            transport_slot = reset_on_proxy_change!(hysteria, proxy, Hysteria);
                            if relays.hysteria.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::udp::HysteriaUdp::connect(
                                        option,
                                        &hops,
                                        timeout,
                                        &context.runtime.tls,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.hysteria = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "hysteria UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.hysteria
                                .as_mut()
                                .expect("connected above").transport
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::Hysteria2(option) => {
                            // Hysteria2 UDP is always enabled in the pinned
                            // outbound: one QUIC datagram session serves every
                            // destination, so the association is reused.
                            transport_slot = reset_on_proxy_change!(hysteria2, proxy, Hysteria2);
                            if relays.hysteria2.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::udp::Hysteria2Udp::connect(
                                        option,
                                        &hops,
                                        timeout,
                                        &context.runtime.tls,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.hysteria2 = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "hysteria2 UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.hysteria2
                                .as_mut()
                                .expect("connected above").transport
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::Tailscale(option) if option.udp => {
                            transport_slot = reset_on_proxy_change!(tailscale, proxy, Tailscale);
                            if relays.tailscale.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::tailscale::TailscaleUdp::connect(
                                        option,
                                        &hops,
                                        &context.runtime.tls,
                                        timeout,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.tailscale = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "tailscale UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.tailscale
                                .as_mut()
                                .expect("connected above").transport
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::Tuic(option) => {
                            transport_slot = reset_on_proxy_change!(tuic, proxy, Tuic);
                            if relays.tuic.is_none() {
                                match open_chain!(proxy, |hops, timeout|
                                    outbound::tuic::TuicUdp::connect(
                                        option,
                                        &hops,
                                        &context.runtime.tls,
                                        timeout,
                                    )
                                )
                                .await
                                {
                                    Ok(association) => {
                                        relays.tuic = Some(Relay::new(&proxy, association));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "tuic UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            relays.tuic
                                .as_mut()
                                .expect("connected above").transport
                                .send(&outgoing, payload)
                                .await
                        }
                        Protocol::Wireguard(_) | Protocol::OpenVpn(_) if proxy.udp_enabled() => {
                            transport_slot = reset_on_proxy_change!(l3, proxy, L3);
                            if relays.l3.is_none() {
                                let connect = outbound::udp::connect_l3_udp(&proxy, limits.dial_timeout);
                                match outbound::with_dialer(proxy.dialer.clone(), connect).await {
                                    Ok(socket) => {
                                        relays.l3 = Some(Relay::new(&proxy, socket));
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "VPN UDP socket failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            let destination = match udp.resolve_peer(direct_udp_destination(
                                context, direct_host, ip, outgoing.port, None,
                            )).await {
                                Ok(addr) => addr,
                                Err(e) => {
                                    debug!(session = id, proxy = %proxy.name, target = %datagram.target.host, "VPN UDP resolve failed: {e}");
                                    failed = true;
                                    continue;
                                }
                            };
                            relays.l3.as_ref().expect("created above").transport.send(destination, payload).await
                        }
                        other => {
                            // The pinned outbound has no UDP association this
                            // kernel implements for this family; dropping is a
                            // recorded gap, never a silent success.
                            debug!(
                                session = id, proxy = %proxy.name, proxy_type = %other_type(other),
                                "UDP datagram dropped: no UDP association for this proxy type"
                            );
                            failed = true;
                            continue;
                        }
                    }
                };
                match sent {
                    Ok(()) => {
                        let route = udp.pinned();
                        if let Some(route) = route {
                            if let Some(flow) = route.flow.smart() { flow.sent(payload); }
                            if let Some(peer) = &route.packet_target {
                                let mut transfers = route.transfers.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(binding) = transfers.binding(peer, payload) {
                                    binding.client_sent = true;
                                    binding.expires = tokio::time::Instant::now() + limits.udp_idle_timeout;
                                }
                            } else if route.socks {
                                if let Some(request) = TftpRequest::parse(payload) {
                                    route.transfers.lock().unwrap_or_else(|e| e.into_inner()).sent_request(request);
                                }
                            }
                        }
                        let upload = match observation {
                            Some((target, decision, candidate)) => Some(connections.upload(
                                transport_slot, context, target, &decision, &candidate,
                            )),
                            None => route.map(|route| route.upload.as_ref()),
                        };
                        counters.record_upload(payload.len() as u64, upload);
                    }
                    Err(e) => {
                        if matches!(transport_slot, UdpSlot::Uot(_)) {
                            retire = Some(transport_slot);
                        }
                        debug!(session = id, "UDP send failed: {e}");
                        udp.transport_error(&e, UdpFlow::failed);
                        failed = true;
                    }
                }
            }
        }
    }
    info!(session = id, "UDP association closed");
    if failed {
        Err(SessionOutcome::Failed)
    } else {
        Ok(())
    }
}

fn other_type(protocol: &crate::proxies::Protocol) -> &'static str {
    match protocol {
        crate::proxies::Protocol::Direct => "direct",
        crate::proxies::Protocol::Dns => "dns",
        crate::proxies::Protocol::Reject => "reject",
        crate::proxies::Protocol::Pass => "pass",
        crate::proxies::Protocol::PassRule => "pass-rule",
        crate::proxies::Protocol::Rematch(_) => "rematch",
        crate::proxies::Protocol::Unavailable(_) => "unavailable",
        crate::proxies::Protocol::Socks5(_) => "socks5",
        crate::proxies::Protocol::Http(_) => "http",
        crate::proxies::Protocol::Shadowsocks(_) => "ss (udp: false)",
        crate::proxies::Protocol::Trojan(_) => "trojan (udp: false)",
        crate::proxies::Protocol::Vless(_) => "vless",
        crate::proxies::Protocol::Anytls(_) => "anytls",
        crate::proxies::Protocol::Naive(_) => "naive (udp/udp-over-tcp: false)",
        crate::proxies::Protocol::Vmess(_) => "vmess (udp: false)",
        crate::proxies::Protocol::Snell(_) => "snell (udp: false)",
        crate::proxies::Protocol::TrustTunnel(_) => "trusttunnel (udp: false)",
        crate::proxies::Protocol::GostRelay(_) => "gost-relay (udp: false)",
        crate::proxies::Protocol::Ssh(_) => "ssh (udp: false)",
        crate::proxies::Protocol::Ssr(_) => "ssr (udp: false)",
        crate::proxies::Protocol::Tuic(_) => "tuic",
        crate::proxies::Protocol::Hysteria(_) => "hysteria",
        crate::proxies::Protocol::Hysteria2(_) => "hysteria2",
        crate::proxies::Protocol::Mieru(_) => "mieru (udp: false)",
        crate::proxies::Protocol::Tsubasa(_) => "tsubasa (udp: false)",
        crate::proxies::Protocol::Sudoku(_) => "sudoku (udp: false)",
        crate::proxies::Protocol::Tsudoku(_) => "sudoku v2",
        crate::proxies::Protocol::Masque(_) => "masque (udp: false)",
        crate::proxies::Protocol::ShadowQuic(_) => "shadowquic",
        crate::proxies::Protocol::Wireguard(_) => "wireguard (udp: false)",
        crate::proxies::Protocol::OpenVpn(_) => "openvpn",
        crate::proxies::Protocol::Tailscale(_) => "tailscale (udp: false)",
        crate::proxies::Protocol::Zerotier(_) => "zerotier (no UDP association)",
        crate::proxies::Protocol::Easytier(_) => "easytier (no UDP association)",
    }
}

struct Relayed {
    bytes_up: u64,
    bytes_down: u64,
    failed: bool,
}

/// Relay between the inbound client socket and its upstream transport (a direct
/// TCP socket or an outbound proxy stream). A proxy stream is not a socket and
/// cannot be duplicated, so both sides are split into read/write halves. The
/// Plain TCP uses `TcpStream::into_split` (owned, lock-free
/// halves): `tokio::io::split` around an accepted socket was observed on this
/// host to leave the first client-to-upstream read pending in rare runs of the
/// peer suite, while the same code path with owned halves never did.
/// Both directions run inside this one session future (a `select` over two
/// pinned copies), so no extra task has to be scheduled, a stop request drops
/// them with the session, and after the session ends nothing is left behind.
/// Each direction reads at most one chunk ahead of its writer.
async fn relay(
    client: InboundStream,
    upstream: Box<dyn outbound::Stream>,
    prefix: Vec<u8>,
    http_body: Option<inbound::HttpForwardBody>,
    supports_half_close: bool,
    buffer_size: usize,
    linger: Duration,
    up_bytes: Arc<AtomicU64>,
    down_bytes: Arc<AtomicU64>,
    total_up: Arc<AtomicU64>,
    total_down: Arc<AtomicU64>,
) -> Relayed {
    let (client_r, client_w) = client.into_split();
    let (upstream_r, mut upstream_w) = tokio::io::split(upstream);
    let mut uploaded = RelayTotals::new(up_bytes.clone(), total_up);
    let downloaded = RelayTotals::new(down_bytes.clone(), total_down);
    if let Some(body) = http_body {
        let failed = relay_http_forward(
            client_r,
            client_w,
            upstream_r,
            upstream_w,
            body,
            buffer_size,
            linger,
            uploaded,
            downloaded,
            &down_bytes,
        )
        .await;
        return Relayed {
            bytes_up: up_bytes.load(Ordering::Relaxed),
            bytes_down: down_bytes.load(Ordering::Relaxed),
            failed,
        };
    }
    let upload = async {
        if !prefix.is_empty() {
            if let Err(error) = uploaded.write_all(&mut upstream_w, &prefix).await {
                debug!("write of sniffed prefix failed: {error}");
                return true;
            }
        }
        drop(prefix);
        // When FIN also closes the response direction (AnyTLS), leave the
        // stream readable after the client finishes sending.
        let end = if supports_half_close { RelayEnd::Shutdown } else { RelayEnd::Flush };
        copy_half(client_r, upstream_w, buffer_size, uploaded, end).await
    };
    let download = copy_half(upstream_r, client_w, buffer_size, downloaded, RelayEnd::Shutdown);
    tokio::pin!(upload);
    tokio::pin!(download);

    let failed = tokio::select! {
        up_error = &mut upload => {
            let down_error = finish_relay(download.as_mut(), &down_bytes, linger).await;
            up_error || down_error
        }
        down_error = &mut download => {
            let up_error = finish_relay(upload.as_mut(), &up_bytes, linger).await;
            up_error || down_error
        }
    };
    Relayed {
        bytes_up: up_bytes.load(Ordering::Relaxed),
        bytes_down: down_bytes.load(Ordering::Relaxed),
        failed,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpUploadOutcome {
    Complete,
    ClientAborted,
    UpstreamFailed,
}

async fn relay_http_forward(
    mut client_r: inbound_stream::InboundRead,
    client_w: inbound_stream::InboundWrite,
    upstream_r: tokio::io::ReadHalf<Box<dyn outbound::Stream>>,
    mut upstream_w: tokio::io::WriteHalf<Box<dyn outbound::Stream>>,
    body: inbound::HttpForwardBody,
    buffer_size: usize,
    linger: Duration,
    mut uploaded: RelayTotals,
    downloaded: RelayTotals,
    down_bytes: &AtomicU64,
) -> bool {
    let download = copy_half(upstream_r, client_w, buffer_size, downloaded, RelayEnd::Shutdown);
    tokio::pin!(download);

    let upload_outcome = {
        let upload = forward_http_body(
            &mut client_r,
            &mut upstream_w,
            body,
            buffer_size,
            &mut uploaded,
        );
        tokio::pin!(upload);
        tokio::select! {
            outcome = &mut upload => outcome,
            down_error = &mut download => {
                // Upstream closed the HTTP response while the request body was
                // still uploading (for example 413/401 or an early drop).
                return down_error;
            }
        }
    };
    uploaded.flush();

    match upload_outcome {
        HttpUploadOutcome::Complete => {
            // Do not half-close upstream_w: HTTP/1.1 servers (such as nginx
            // with proxy_ignore_client_abort off) treat a premature TCP FIN as
            // a client abort and close with an empty reply.
            let _keep_upstream_w = upstream_w;
            tokio::select! {
                biased;
                down_error = &mut download => down_error,
                _ = wait_client_disconnect(&mut client_r) => {
                    debug!("http-forward client disconnected while awaiting response");
                    true
                }
            }
        }
        HttpUploadOutcome::ClientAborted => {
            debug!("http-forward client aborted or sent malformed request body");
            true
        }
        HttpUploadOutcome::UpstreamFailed => {
            // Drain any early error response already buffered from upstream,
            // while still cancelling immediately if the client disconnects.
            let _keep_upstream_w = upstream_w;
            let _ = tokio::select! {
                biased;
                down_error = finish_relay(download.as_mut(), down_bytes, linger) => down_error,
                _ = wait_client_disconnect(&mut client_r) => true,
            };
            true
        }
    }
}

async fn wait_client_disconnect<R>(reader: &mut R)
where
    R: AsyncRead + Unpin,
{
    let mut buf = [0u8; 256];
    loop {
        let read_fut = reader.read(&mut buf);
        #[cfg(target_os = "macos")]
        let result = with_relay_read_retry(read_fut).await;
        #[cfg(not(target_os = "macos"))]
        let result = read_fut.await;
        match result {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

async fn forward_http_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    body: inbound::HttpForwardBody,
    buffer_size: usize,
    totals: &mut RelayTotals,
) -> HttpUploadOutcome
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match body {
        inbound::HttpForwardBody::Fixed(0) => {
            if writer.flush().await.is_err() {
                HttpUploadOutcome::UpstreamFailed
            } else {
                HttpUploadOutcome::Complete
            }
        }
        inbound::HttpForwardBody::Fixed(limit) => {
            copy_fixed_http_body(reader, writer, limit, buffer_size, totals).await
        }
        inbound::HttpForwardBody::Chunked => {
            copy_chunked_http_body(reader, writer, buffer_size, totals).await
        }
    }
}

async fn copy_fixed_http_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    buffer_size: usize,
    totals: &mut RelayTotals,
) -> HttpUploadOutcome
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let cap = (remaining.min(buffer_size as u64) as usize).max(1);
    let mut buf = vec![0u8; cap];
    let mut needs_flush = false;
    while remaining > 0 {
        let to_read = (remaining.min(buf.len() as u64)) as usize;
        let read_fut = poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(&mut buf[..to_read]);
            let result = std::pin::Pin::new(&mut *reader).poll_read(cx, &mut read_buf);
            if result.is_pending() {
                totals.flush();
                if needs_flush {
                    match std::pin::Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => needs_flush = false,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err((true, err))),
                    }
                }
                return Poll::Pending;
            }
            match result {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err((false, err))),
                Poll::Pending => unreachable!(),
            }
        });
        #[cfg(target_os = "macos")]
        let read_res = with_relay_read_retry(read_fut).await;
        #[cfg(not(target_os = "macos"))]
        let read_res = read_fut.await;
        match read_res {
            Ok(0) => {
                totals.flush();
                return HttpUploadOutcome::ClientAborted;
            }
            Ok(n) => {
                if let Err(err) = totals.write_all(writer, &buf[..n]).await {
                    debug!("http-forward body write failed: {err}");
                    totals.flush();
                    return HttpUploadOutcome::UpstreamFailed;
                }
                remaining -= n as u64;
                needs_flush = true;
            }
            Err((true, err)) => {
                debug!("http-forward flush failed: {err}");
                totals.flush();
                return HttpUploadOutcome::UpstreamFailed;
            }
            Err((false, err)) => {
                debug!("http-forward body read failed: {err}");
                totals.flush();
                return HttpUploadOutcome::ClientAborted;
            }
        }
    }
    totals.flush();
    if writer.flush().await.is_err() {
        return HttpUploadOutcome::UpstreamFailed;
    }
    HttpUploadOutcome::Complete
}

struct ChunkedReader<'a, R> {
    inner: &'a mut R,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
}

impl<'a, R: AsyncRead + Unpin> ChunkedReader<'a, R> {
    fn new(inner: &'a mut R, buffer_size: usize) -> Self {
        Self {
            inner,
            buf: vec![0u8; buffer_size.max(64)],
            pos: 0,
            filled: 0,
        }
    }

    async fn fill<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        totals: &mut RelayTotals,
        needs_flush: &mut bool,
    ) -> Result<usize, bool> {
        if self.pos < self.filled {
            return Ok(self.filled - self.pos);
        }
        self.pos = 0;
        self.filled = 0;
        let read_fut = poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(&mut self.buf);
            let result = std::pin::Pin::new(&mut *self.inner).poll_read(cx, &mut read_buf);
            if result.is_pending() {
                totals.flush();
                if *needs_flush {
                    match std::pin::Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => *needs_flush = false,
                        Poll::Ready(Err(_)) => return Poll::Ready(Err(true)),
                    }
                }
                return Poll::Pending;
            }
            match result {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                Poll::Ready(Err(_)) => Poll::Ready(Err(false)),
                Poll::Pending => unreachable!(),
            }
        });
        #[cfg(target_os = "macos")]
        let read_res = with_relay_read_retry(read_fut).await;
        #[cfg(not(target_os = "macos"))]
        let read_res = read_fut.await;
        match read_res {
            Ok(n) => {
                self.filled = n;
                Ok(n)
            }
            Err(upstream_err) => Err(upstream_err),
        }
    }
}

async fn read_crlf_line<R, W>(
    br: &mut ChunkedReader<'_, R>,
    writer: &mut W,
    totals: &mut RelayTotals,
    needs_flush: &mut bool,
    max_len: usize,
) -> Result<Vec<u8>, HttpUploadOutcome>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = Vec::new();
    loop {
        let avail = match br.fill(writer, totals, needs_flush).await {
            Ok(0) => return Err(HttpUploadOutcome::ClientAborted),
            Ok(n) => n,
            Err(true) => return Err(HttpUploadOutcome::UpstreamFailed),
            Err(false) => return Err(HttpUploadOutcome::ClientAborted),
        };
        let slice = &br.buf[br.pos..br.pos + avail];
        if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            if line.len() + nl > max_len + 1 {
                return Err(HttpUploadOutcome::ClientAborted);
            }
            line.extend_from_slice(&slice[..nl]);
            br.pos += nl + 1;
            if line.pop() != Some(b'\r') {
                return Err(HttpUploadOutcome::ClientAborted);
            }
            if line.len() > max_len || line.contains(&b'\r') || line.contains(&0) {
                return Err(HttpUploadOutcome::ClientAborted);
            }
            return Ok(line);
        }
        if line.len() + avail > max_len + 1 {
            return Err(HttpUploadOutcome::ClientAborted);
        }
        line.extend_from_slice(slice);
        br.pos += avail;
    }
}

fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    if line.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n') {
        return None;
    }
    let text = std::str::from_utf8(line).ok()?;
    let size_part = match text.split_once(';') {
        Some((size, _ext)) => size.trim_end_matches([' ', '\t']),
        None => text,
    };
    if size_part.is_empty() || !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(size_part, 16).ok()
}

async fn copy_chunked_http_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    buffer_size: usize,
    totals: &mut RelayTotals,
) -> HttpUploadOutcome
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    const MAX_CHUNK_LINE: usize = 8 * 1024;
    const MAX_TRAILER_BYTES: usize = 8 * 1024;

    let mut br = ChunkedReader::new(reader, buffer_size);
    let mut needs_flush = false;
    loop {
        let line = match read_crlf_line(&mut br, writer, totals, &mut needs_flush, MAX_CHUNK_LINE).await {
            Ok(line) => line,
            Err(outcome) => {
                totals.flush();
                return outcome;
            }
        };
        let Some(chunk_size) = parse_chunk_size(&line) else {
            totals.flush();
            return HttpUploadOutcome::ClientAborted;
        };
        if chunk_size == 0 {
            if let Err(err) = totals.write_all(writer, b"0\r\n").await {
                debug!("http-forward final chunk write failed: {err}");
                totals.flush();
                return HttpUploadOutcome::UpstreamFailed;
            }
            needs_flush = true;
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = match read_crlf_line(
                    &mut br,
                    writer,
                    totals,
                    &mut needs_flush,
                    MAX_TRAILER_BYTES.saturating_sub(trailer_bytes),
                )
                .await
                {
                    Ok(line) => line,
                    Err(outcome) => {
                        totals.flush();
                        return outcome;
                    }
                };
                if trailer.is_empty() {
                    if let Err(err) = totals.write_all(writer, b"\r\n").await {
                        debug!("http-forward chunked end write failed: {err}");
                        totals.flush();
                        return HttpUploadOutcome::UpstreamFailed;
                    }
                    break;
                }
                trailer_bytes += trailer.len() + 2;
                let Ok(text) = std::str::from_utf8(&trailer) else {
                    totals.flush();
                    return HttpUploadOutcome::ClientAborted;
                };
                let Some((name, value)) = text.split_once(':') else {
                    totals.flush();
                    return HttpUploadOutcome::ClientAborted;
                };
                let name = name.trim();
                let value = value.trim();
                if http::HeaderName::from_bytes(name.as_bytes()).is_err()
                    || http::HeaderValue::from_str(value).is_err()
                {
                    totals.flush();
                    return HttpUploadOutcome::ClientAborted;
                }
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "host"
                        | "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "keep-alive"
                        | "te"
                        | "trailer"
                        | "upgrade"
                ) || lower.starts_with("proxy-")
                {
                    continue;
                }
                let forwarded = format!("{lower}: {value}\r\n");
                if let Err(err) = totals.write_all(writer, forwarded.as_bytes()).await {
                    debug!("http-forward trailer write failed: {err}");
                    totals.flush();
                    return HttpUploadOutcome::UpstreamFailed;
                }
                needs_flush = true;
            }
            totals.flush();
            if writer.flush().await.is_err() {
                return HttpUploadOutcome::UpstreamFailed;
            }
            return HttpUploadOutcome::Complete;
        }

        let header = format!("{chunk_size:x}\r\n");
        if let Err(err) = totals.write_all(writer, header.as_bytes()).await {
            debug!("http-forward chunk header write failed: {err}");
            totals.flush();
            return HttpUploadOutcome::UpstreamFailed;
        }
        needs_flush = true;

        let mut remaining = chunk_size;
        while remaining > 0 {
            let avail = match br.fill(writer, totals, &mut needs_flush).await {
                Ok(0) => {
                    totals.flush();
                    return HttpUploadOutcome::ClientAborted;
                }
                Ok(n) => n,
                Err(true) => {
                    totals.flush();
                    return HttpUploadOutcome::UpstreamFailed;
                }
                Err(false) => {
                    totals.flush();
                    return HttpUploadOutcome::ClientAborted;
                }
            };
            let take = (remaining.min(avail as u64)) as usize;
            let slice = &br.buf[br.pos..br.pos + take];
            if let Err(err) = totals.write_all(writer, slice).await {
                debug!("http-forward chunk data write failed: {err}");
                totals.flush();
                return HttpUploadOutcome::UpstreamFailed;
            }
            br.pos += take;
            remaining -= take as u64;
            needs_flush = true;
        }

        let mut crlf = [0u8; 2];
        let mut got = 0;
        while got < 2 {
            let avail = match br.fill(writer, totals, &mut needs_flush).await {
                Ok(0) => {
                    totals.flush();
                    return HttpUploadOutcome::ClientAborted;
                }
                Ok(n) => n,
                Err(true) => {
                    totals.flush();
                    return HttpUploadOutcome::UpstreamFailed;
                }
                Err(false) => {
                    totals.flush();
                    return HttpUploadOutcome::ClientAborted;
                }
            };
            let take = (2 - got).min(avail);
            crlf[got..got + take].copy_from_slice(&br.buf[br.pos..br.pos + take]);
            br.pos += take;
            got += take;
        }
        if &crlf != b"\r\n" {
            totals.flush();
            return HttpUploadOutcome::ClientAborted;
        }
        if let Err(err) = totals.write_all(writer, b"\r\n").await {
            debug!("http-forward chunk terminator write failed: {err}");
            totals.flush();
            return HttpUploadOutcome::UpstreamFailed;
        }
        needs_flush = true;
    }
}

async fn finish_relay(
    mut transfer: std::pin::Pin<&mut impl Future<Output = bool>>,
    bytes: &AtomicU64,
    linger: Duration,
) -> bool {
    use std::future::poll_fn;
    use tokio::time::{timeout_at, Instant};

    let mut previous = bytes.load(Ordering::Relaxed);
    let mut last_progress = Instant::now();
    loop {
        // Keep the timer armed across successful writes. If it expires, use
        // the most recent write to compute the next deadline.
        let deadline = last_progress + linger;
        let progress = poll_fn(|cx| {
            let result = transfer.as_mut().poll(cx);
            let current = bytes.load(Ordering::Relaxed);
            if current != previous {
                last_progress = Instant::now();
                previous = current;
            }
            result
        });
        if let Ok(failed) = timeout_at(deadline, progress).await {
            return failed;
        }
        if Instant::now() >= last_progress + linger {
            debug!(?linger, "relay idle after half-close");
            return true;
        }
    }
}

/// Align long-backoff Darwin retry timers onto a shared per-runtime grid so
/// hundreds of idle connections coalesce into a single OS wakeup.
#[cfg(target_os = "macos")]
fn coalesced_retry_deadline(now: tokio::time::Instant, interval: Duration) -> tokio::time::Instant {
    const COALESCE_FROM: Duration = Duration::from_secs(1);
    if interval < COALESCE_FROM {
        return now + interval;
    }
    let id = tokio::runtime::Handle::current().id();
    thread_local! {
        static LOCAL_EPOCH: std::cell::Cell<Option<(tokio::runtime::Id, tokio::time::Instant)>> =
            const { std::cell::Cell::new(None) };
    }
    let epoch = LOCAL_EPOCH.with(|cell| {
        if let Some((cached_id, epoch)) = cell.get() {
            if cached_id == id {
                return epoch;
            }
        }
        static EPOCHS: OnceLock<Mutex<Vec<(tokio::runtime::Id, tokio::time::Instant)>>> =
            OnceLock::new();
        let mut table = EPOCHS
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let epoch = if let Some(&(_, epoch)) = table.iter().find(|(entry_id, _)| *entry_id == id) {
            epoch
        } else {
            if table.len() >= 8 {
                table.remove(0);
            }
            table.push((id, now));
            now
        };
        cell.set(Some((id, epoch)));
        epoch
    });
    let step_ms = interval.as_millis() as u64;
    let elapsed_ms = now.saturating_duration_since(epoch).as_millis() as u64;
    let next_ms = (elapsed_ms / step_ms + 1) * step_ms;
    epoch + Duration::from_millis(next_ms)
}

/// Darwin reads have occasionally missed a reactor wake while the peer
/// suite runs. Keep a fast first retry and a bounded, coalesced fallback.
/// Normal I/O wakes the original future immediately, even during the longest
/// backoff.
#[cfg(target_os = "macos")]
async fn with_relay_read_retry<F: Future>(read: F) -> F::Output {
    const MAX: Duration = Duration::from_secs(4);
    let mut interval = Duration::from_millis(4);
    tokio::pin!(read);
    let mut timer = std::pin::pin!(None::<tokio::time::Sleep>);
    poll_fn(|cx| {
        if let Poll::Ready(value) = read.as_mut().poll(cx) {
            return Poll::Ready(value);
        }
        // A ready transfer needs neither a timer nor a clock read.
        if timer.is_none() {
            timer.set(Some(tokio::time::sleep(interval)));
        }
        let mut sleep = timer.as_mut().as_pin_mut().expect("initialized above");
        // Poll again after reset to register this task for the next retry.
        while sleep.as_mut().poll(cx).is_ready() {
            interval = (interval * 4).min(MAX);
            let deadline = coalesced_retry_deadline(tokio::time::Instant::now(), interval);
            sleep.as_mut().reset(deadline);
        }
        Poll::Pending
    }).await
}

#[cfg(all(test, target_os = "macos"))]
#[tokio::test(start_paused = true)]
async fn relay_retries_a_lost_wake_and_backs_off_when_idle() {
    let start = tokio::time::Instant::now();
    let mut polls = 0;
    with_relay_read_retry(poll_fn(|_| {
        polls += 1;
        if start.elapsed() >= Duration::from_secs(20) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })).await;
    assert!(polls <= 14, "idle relay was polled {polls} times");
    assert!(start.elapsed() < Duration::from_secs(24));
}

#[cfg(all(test, target_os = "macos"))]
#[tokio::test(start_paused = true)]
async fn relay_wakes_on_data_and_half_close_during_long_backoff() {
    let (mut peer, mut relay) = tokio::io::duplex(64);
    let reader = tokio::spawn(async move {
        let mut data = Vec::new();
        with_relay_read_retry(relay.read_to_end(&mut data)).await.unwrap();
        data
    });
    tokio::time::sleep(Duration::from_secs(20)).await;
    peer.write_all(b"resume").await.unwrap();
    peer.shutdown().await.unwrap();
    let data = tokio::time::timeout(Duration::from_millis(10), reader).await.unwrap().unwrap();
    assert_eq!(data, b"resume");
}

#[cfg(all(test, target_os = "macos"))]
#[tokio::test(start_paused = true)]
async fn long_backoff_retries_coalesce_onto_shared_runtime_grid() {
    let base = tokio::time::Instant::now();
    // Anchor epoch at `base`, then check two later staggered timestamps.
    let _ = coalesced_retry_deadline(base, Duration::from_secs(4));
    let t1 = base + Duration::from_millis(300);
    let t2 = base + Duration::from_millis(2100);
    let first = coalesced_retry_deadline(t1, Duration::from_secs(4));
    let second = coalesced_retry_deadline(t2, Duration::from_secs(4));
    assert_eq!(first, second);
    assert!(first > t2);
    assert!(first <= t1 + Duration::from_secs(4));
}

thread_local! {
    static RELAY_BUFFER: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    static RELAY_TAIL: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

// Keep slow writers from retaining large buffers on every session.
const SMALL_RELAY_READ: usize = 16 * 1024;
static RELAY_PRESSURE: WritePressure = WritePressure(AtomicUsize::new(0));

struct WritePressure(AtomicUsize);
struct LargeWrite<'a>(&'a AtomicUsize);

impl WritePressure {
    fn limit(&self, max: usize) -> usize {
        if max > SMALL_RELAY_READ && self.0.load(Ordering::Relaxed) >= 4 {
            SMALL_RELAY_READ
        } else {
            max
        }
    }

    // Count only buffers retained across a poll, never a synchronous write.
    fn track(&self, bytes: usize) -> Option<LargeWrite<'_>> {
        (bytes > SMALL_RELAY_READ).then(|| {
            self.0.fetch_add(1, Ordering::Relaxed);
            LargeWrite(&self.0)
        })
    }
}

impl Drop for LargeWrite<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct BlockedRelayWrite {
    bytes: Vec<u8>,
    start: usize,
    end: usize,
    borrowed: bool,
    _pressure: Option<LargeWrite<'static>>,
}

impl BlockedRelayWrite {
    fn retain(scratch: &mut Vec<u8>, read: usize, remaining: usize) -> Self {
        let start = read - remaining;
        // A substantial suffix can keep the worker's allocation until the
        // socket wakes. Never pin a large buffer for a small tail.
        let borrowed = remaining > SMALL_RELAY_READ && scratch.capacity() <= remaining.saturating_mul(2);
        let (bytes, start) = if borrowed {
            (std::mem::take(scratch), start)
        } else if (SMALL_RELAY_READ / 2..=SMALL_RELAY_READ).contains(&remaining) {
            // One small allocation per worker can absorb a blocked SS frame
            // or TCP tail. Do not pin it for a tiny suffix.
            let mut tail = RELAY_TAIL.take();
            tail.clear();
            tail.reserve_exact(remaining);
            tail.extend_from_slice(&scratch[start..read]);
            (tail, 0)
        } else {
            (scratch[start..read].to_vec(), 0)
        };
        Self { bytes, start, end: start + remaining, borrowed, _pressure: RELAY_PRESSURE.track(remaining) }
    }

    fn recycle(self) {
        if self.borrowed {
            RELAY_BUFFER.with_borrow_mut(|scratch| {
                if scratch.capacity() < self.bytes.capacity() {
                    *scratch = self.bytes;
                }
            });
        } else if (SMALL_RELAY_READ / 2..=SMALL_RELAY_READ).contains(&self.bytes.capacity()) {
            RELAY_TAIL.set(self.bytes);
        }
    }
}

struct RelayTotals {
    flow: Arc<AtomicU64>,
    counter: Arc<AtomicU64>,
    pending: u64,
}

impl RelayTotals {
    fn new(flow: Arc<AtomicU64>, counter: Arc<AtomicU64>) -> Self {
        Self { flow, counter, pending: 0 }
    }

    fn record(&mut self, written: usize) {
        let written = written as u64;
        self.flow.fetch_add(written, Ordering::Relaxed);
        // The flow counter drives linger and stays live. Batch the updates
        // to the shared counter while the socket drains without waiting.
        self.pending += written;
        if self.pending >= 64 * 1024 {
            self.flush();
        }
    }

    // A short write need not mean backpressure. For example, a Shadowsocks
    // writer can accept one authenticated chunk at a time while the socket
    // remains writable. Keep consuming the caller's slice until it blocks.
    fn write_ready<'a>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut (impl AsyncWrite + Unpin),
        mut remaining: &'a [u8],
    ) -> io::Result<&'a [u8]> {
        let before = remaining.len();
        let result = crate::relay_io::write_available(cx, writer, &mut remaining, usize::MAX);
        let written = before - remaining.len();
        if written > 0 {
            self.record(written);
        }
        match result {
            Poll::Pending => self.flush(),
            Poll::Ready(result) => result?,
        }
        Ok(remaining)
    }

    async fn write_all(
        &mut self, writer: &mut (impl AsyncWrite + Unpin), mut remaining: &[u8],
    ) -> io::Result<()> {
        poll_fn(|cx| {
            remaining = self.write_ready(cx, writer, remaining)?;
            if remaining.is_empty() {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }).await
    }

    fn flush(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        if pending != 0 {
            self.counter.fetch_add(pending, Ordering::Release);
        }
    }
}

impl Drop for RelayTotals {
    fn drop(&mut self) {
        self.flush();
    }
}

enum RelayEnd {
    Shutdown,
    Flush,
}

async fn copy_half<R, W>(
    mut reader: R,
    mut writer: W,
    buffer_size: usize,
    mut totals: RelayTotals,
    end: RelayEnd,
) -> bool
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::task::{ready, Poll};
    use tokio::io::ReadBuf;

    // The caller may already have written a buffered request header or prefix.
    let mut needs_flush = true;
    let mut burst = 0;
    loop {
        let mut pending: Option<BlockedRelayWrite> = None;
        // A pending read holds no flow buffer. Try the write in the same poll
        // and retain only the bytes that cannot be handed to it immediately.
        let transfer = poll_fn(|cx| {
            if let Some(write) = &mut pending {
                let data = &write.bytes[write.start..write.end];
                let left = totals.write_ready(cx, &mut writer, data)?;
                write.start = write.end - left.len();
                return if left.is_empty() {
                    // Count only the bytes written since the last wake.
                    Poll::Ready(Ok(data.len()))
                } else {
                    Poll::Pending
                };
            }
            RELAY_BUFFER.with_borrow_mut(|scratch| {
                let limit = RELAY_PRESSURE.limit(buffer_size);
                if scratch.len() < limit {
                    scratch.resize(limit, 0);
                }
                let mut read = ReadBuf::new(&mut scratch[..limit]);
                let result = Pin::new(&mut reader).poll_read(cx, &mut read);
                if result.is_pending() {
                    burst = 0;
                    totals.flush();
                    if needs_flush {
                        ready!(Pin::new(&mut writer).poll_flush(cx))?;
                        needs_flush = false;
                    }
                }
                match ready!(result) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                        return Poll::Ready(Ok(0));
                    }
                    Err(error) => return Poll::Ready(Err(error)),
                }
                let data = read.filled();
                if data.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let len = data.len();
                let remaining = totals.write_ready(cx, &mut writer, data)?.len();
                if remaining == 0 {
                    return Poll::Ready(Ok(len));
                }
                // poll_write already registered this task's waker. Suspend
                // once instead of immediately polling the blocked writer again.
                burst = 0;
                pending = Some(BlockedRelayWrite::retain(scratch, len, remaining));
                Poll::Pending
            })
        });
        #[cfg(target_os = "macos")]
        let transfer = with_relay_read_retry(transfer);
        match transfer.await {
            Ok(0) => break,
            Ok(read) => burst += read,
            Err(error) => {
                debug!("relay failed: {error}");
                return true;
            }
        }
        if let Some(write) = pending {
            write.recycle();
        }
        // A continuously ready bulk stream can otherwise use a whole Tokio
        // task budget before short requests get a turn.
        if burst >= 512 * 1024 {
            totals.flush();
            burst = 0;
            tokio::task::yield_now().await;
        }
        needs_flush = true;
    }
    totals.flush();
    match end {
        RelayEnd::Shutdown => {
            let _ = writer.shutdown().await;
            false
        }
        RelayEnd::Flush => writer.flush().await.is_err(),
    }
}

#[cfg(test)]
#[test]
fn large_writes_reduce_read_ahead_until_they_drain_or_are_cancelled() {
    let pressure = WritePressure(AtomicUsize::new(0));
    let max = 64 * 1024;
    assert_eq!(pressure.limit(max), max);
    assert!(pressure.track(SMALL_RELAY_READ).is_none());
    let mut writes: Vec<_> = (0..4).map(|_| pressure.track(max).unwrap()).collect();
    assert_eq!(pressure.limit(max), SMALL_RELAY_READ);
    assert_eq!(pressure.limit(8192), 8192);
    writes.pop();
    assert_eq!(pressure.limit(max), max);
    drop(writes);
    assert_eq!(pressure.0.load(Ordering::Relaxed), 0);
}

#[cfg(test)]
#[test]
fn blocked_relay_reuses_large_allocations_but_copies_small_tails() {
    let mut scratch = vec![0x42; 64 * 1024];
    let original = scratch.as_ptr();
    let held = BlockedRelayWrite::retain(&mut scratch, 60 * 1024, 48 * 1024);
    assert_eq!(held.bytes.as_ptr(), original);
    assert_eq!(held.start, 12 * 1024);
    assert_eq!(held.end, 60 * 1024);
    assert_eq!(held.bytes.len(), 64 * 1024);
    assert_eq!(scratch.capacity(), 0);
    RELAY_BUFFER.with_borrow_mut(|slot| *slot = Vec::new());
    held.recycle();
    let mut scratch = RELAY_BUFFER.with_borrow_mut(std::mem::take);
    assert_eq!(scratch.as_ptr(), original);

    let full = BlockedRelayWrite::retain(&mut scratch, 0x3fff, 0x3fff);
    let frame = full.bytes.as_ptr();
    full.recycle();
    scratch[4096..16384].fill(0x53);
    let partial = BlockedRelayWrite::retain(&mut scratch, 16384, 12288);
    assert_eq!(partial.bytes.as_ptr(), frame);
    assert_eq!(partial.end, 12288);
    assert!(partial.bytes.iter().all(|&byte| byte == 0x53));
    partial.recycle();

    scratch[8191] = 0x77;
    let tail = BlockedRelayWrite::retain(&mut scratch, 8192, 1);
    assert_eq!(tail.bytes, [0x77]);
    assert_eq!(tail.start, 0);
    assert!(tail._pressure.is_none());
    assert_eq!(scratch.as_ptr(), original);
}

#[cfg(test)]
#[tokio::test]
async fn blocked_relay_waits_for_wake_and_resets_the_continuous_burst() {
    use std::pin::Pin;

    #[derive(Default)]
    struct OnceBlocked {
        data: Vec<u8>,
        blocked: bool,
    }

    impl AsyncWrite for OnceBlocked {
        fn poll_write(
            mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let limit = 512 * 1024 - 4096;
            if self.data.len() == limit && !self.blocked {
                self.blocked = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = if self.blocked { data.len() } else { data.len().min(limit - self.data.len()) };
            self.data.extend_from_slice(&data[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let data: Vec<_> = (0..=250u8).cycle().take(576 * 1024).collect();
    let mut writer = OnceBlocked::default();
    let bytes = Arc::new(AtomicU64::new(0));
    let total = Arc::new(AtomicU64::new(0));
    {
        let transfer = copy_half(
            &data[..], &mut writer, 64 * 1024,
            RelayTotals::new(bytes.clone(), total.clone()), RelayEnd::Shutdown,
        );
        tokio::pin!(transfer);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(transfer.as_mut().poll(&mut cx).is_pending());
        assert_eq!(total.load(Ordering::Acquire), 512 * 1024 - 4096);
        RELAY_BUFFER.with_borrow_mut(|slot| slot.fill(0));
        assert_eq!(transfer.as_mut().poll(&mut cx), Poll::Ready(false));
    }
    assert_eq!(writer.data, data);
    assert_eq!(bytes.load(Ordering::Relaxed), data.len() as u64);
    assert_eq!(total.load(Ordering::Acquire), data.len() as u64);
}

#[cfg(test)]
#[tokio::test]
async fn ready_short_writes_keep_using_the_relay_read_buffer() {
    use std::pin::Pin;

    #[derive(Default)]
    struct ChunkWriter {
        calls: Vec<(usize, usize)>,
    }

    impl AsyncWrite for ChunkWriter {
        fn poll_write(
            mut self: Pin<&mut Self>, _: &mut Context<'_>, data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let accepted = data.len().min(0x3fff);
            self.calls.push((data.as_ptr() as usize, accepted));
            Poll::Ready(Ok(accepted))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let mut writer = ChunkWriter::default();
    let bytes = Arc::new(AtomicU64::new(0));
    let total = Arc::new(AtomicU64::new(0));
    let payload = vec![7; 64 * 1024];
    assert!(!copy_half(
        &payload[..], &mut writer, payload.len(),
        RelayTotals::new(bytes.clone(), total.clone()), RelayEnd::Shutdown,
    ).await);
    assert_eq!(writer.calls.len(), 5);
    for pair in writer.calls.windows(2) {
        assert_eq!(pair[0].0 + pair[0].1, pair[1].0);
    }
    assert_eq!(bytes.load(Ordering::Relaxed), payload.len() as u64);
    assert_eq!(total.load(Ordering::Relaxed), payload.len() as u64);
}

#[cfg(test)]
#[tokio::test]
async fn blocked_short_write_keeps_only_the_unsent_suffix() {
    let payload: Vec<_> = (0..=255u8).cycle().take(64 * 1024).collect();
    let bytes = Arc::new(AtomicU64::new(0));
    let total = Arc::new(AtomicU64::new(0));
    let (mut writer, mut reader) = tokio::io::duplex(4093);
    let mut totals = RelayTotals::new(bytes.clone(), total.clone());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let remaining = totals.write_ready(&mut cx, &mut writer, &payload).unwrap();
    assert_eq!(remaining, &payload[4093..]);
    assert_eq!(total.load(Ordering::Relaxed), 4093);
    let mut received = Vec::new();
    let ((), read) = tokio::join!(
        async {
            totals.write_all(&mut writer, remaining).await.unwrap();
            totals.flush();
            writer.shutdown().await.unwrap();
        },
        reader.read_to_end(&mut received),
    );
    assert_eq!(read.unwrap(), payload.len());
    assert_eq!(received, payload);
    assert_eq!(bytes.load(Ordering::Relaxed), payload.len() as u64);
    assert_eq!(total.load(Ordering::Relaxed), payload.len() as u64);
}

#[cfg(test)]
#[tokio::test]
async fn busy_relay_yields_and_publishes_progress_before_eof() {
    let bytes = Arc::new(AtomicU64::new(0));
    let total = Arc::new(AtomicU64::new(0));
    let data = vec![42; 1024 * 1024 + 17];
    let transfer = copy_half(
        &data[..], tokio::io::sink(), 64 * 1024,
        RelayTotals::new(bytes.clone(), total.clone()), RelayEnd::Shutdown,
    );
    tokio::pin!(transfer);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(transfer.as_mut().poll(&mut cx).is_pending());
    assert_eq!(total.load(Ordering::Relaxed), 512 * 1024);
    assert!(!transfer.await);
    assert_eq!(bytes.load(Ordering::Relaxed), data.len() as u64);
    assert_eq!(total.load(Ordering::Relaxed), data.len() as u64);
}

#[cfg(test)]
#[tokio::test]
async fn tcp_relay_flushes_a_buffered_request_before_waiting_for_more() {
    use tokio::io::BufWriter;

    let (mut client, reader) = tokio::io::duplex(64);
    let (writer, mut origin) = tokio::io::duplex(64);
    let relay = tokio::spawn(copy_half(
        reader,
        BufWriter::with_capacity(64, writer),
        64,
        RelayTotals::new(Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0))),
        RelayEnd::Shutdown,
    ));
    client.write_all(b"request").await.unwrap();
    let mut request = [0; 7];
    tokio::time::timeout(Duration::from_secs(1), origin.read_exact(&mut request))
        .await
        .expect("the request reaches the peer while the client stays open")
        .unwrap();
    assert_eq!(&request, b"request");
    client.shutdown().await.unwrap();
    assert!(!relay.await.unwrap());
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn half_closed_relay_tracks_partial_writes_until_the_peer_stalls() {
    let payload = b"partial response";
    let (writer, mut peer) = tokio::io::duplex(1);
    let bytes = Arc::new(AtomicU64::new(0));
    let total = Arc::new(AtomicU64::new(0));
    let transfer = copy_half(
        &payload[..], writer, payload.len(), RelayTotals::new(bytes.clone(), total.clone()), RelayEnd::Shutdown,
    );
    let progress = bytes.clone();
    let relay = tokio::spawn(async move {
        tokio::pin!(transfer);
        finish_relay(transfer, &progress, Duration::from_secs(2)).await
    });

    for (index, byte) in payload.iter().enumerate() {
        // One byte gets through each second, while writing the complete
        // upstream buffer takes longer than the half-close time limit.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(peer.read_u8().await.unwrap(), *byte, "response byte {index}");
    }
    assert!(!relay.await.unwrap());
    assert_eq!(bytes.load(Ordering::Relaxed), payload.len() as u64);
    assert_eq!(total.load(Ordering::Relaxed), payload.len() as u64);

    let (writer, mut peer) = tokio::io::duplex(1);
    let bytes = Arc::new(AtomicU64::new(0));
    let total = Arc::new(AtomicU64::new(0));
    let started = tokio::time::Instant::now();
    let stalled = async {
        let transfer = copy_half(
            &payload[..], writer, payload.len(), RelayTotals::new(bytes.clone(), total.clone()), RelayEnd::Shutdown,
        );
        tokio::pin!(transfer);
        assert!(finish_relay(transfer, &bytes, Duration::from_secs(2)).await);
    };
    tokio::join!(stalled, async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(peer.read_u8().await.unwrap(), payload[0]);
    });
    // The first read frees space for one more byte. Then the peer stops
    // reading, so the deadline is two seconds after that second write.
    assert!(started.elapsed().abs_diff(Duration::from_secs(3)) <= Duration::from_millis(1));
    assert_eq!(bytes.load(Ordering::Relaxed), 2);
    assert_eq!(total.load(Ordering::Relaxed), 2);
}

#[cfg(test)]
#[tokio::test]
async fn chunked_http_body_streams_and_counts_bytes_without_shutdown() {
    assert_eq!(parse_chunk_size(b"5"), Some(5));
    assert_eq!(parse_chunk_size(b"0"), Some(0));
    assert_eq!(parse_chunk_size(b"000"), Some(0));
    assert_eq!(parse_chunk_size(b"1a ;ext=1"), Some(26));
    assert_eq!(parse_chunk_size(b" 5"), None);
    assert_eq!(parse_chunk_size(b"5 "), None);
    assert_eq!(parse_chunk_size(b"zz"), None);

    let (mut client, mut reader) = tokio::io::duplex(64);
    let (mut writer, mut origin) = tokio::io::duplex(256);
    let bytes = Arc::new(AtomicU64::new(0));
    let total = Arc::new(AtomicU64::new(0));
    let mut totals = RelayTotals::new(bytes.clone(), total.clone());
    let forward = tokio::spawn(async move {
        let outcome = copy_chunked_http_body(&mut reader, &mut writer, 64, &mut totals).await;
        (outcome, writer)
    });

    client.write_all(b"5;ext=foo\r\nhello\r\n").await.unwrap();
    let mut first = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(1), origin.read_exact(&mut first))
        .await
        .expect("first chunk flushes before second chunk arrives")
        .unwrap();
    assert_eq!(&first, b"5\r\nhello\r\n");

    let large_payload = vec![b'a'; 150];
    client
        .write_all(format!("{:x}\r\n", large_payload.len()).as_bytes())
        .await
        .unwrap();
    client.write_all(&large_payload).await.unwrap();
    client
        .write_all(b"\r\n0\r\nX-Check: ok\r\nProxy-Secret: drop\r\n\r\n")
        .await
        .unwrap();

    let mut expected_rest = format!("{:x}\r\n", large_payload.len()).into_bytes();
    expected_rest.extend_from_slice(&large_payload);
    expected_rest.extend_from_slice(b"\r\n0\r\nx-check: ok\r\n\r\n");
    let mut rest = vec![0u8; expected_rest.len()];
    tokio::time::timeout(Duration::from_secs(1), origin.read_exact(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rest, expected_rest);

    let (outcome, _kept_writer) = forward.await.unwrap();
    assert_eq!(outcome, HttpUploadOutcome::Complete);
    // Keeping writer open must not have sent EOF to origin.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), origin.read(&mut [0u8; 1]))
            .await
            .is_err(),
        "chunked upload must not shutdown upstream"
    );
    let expected_total = (first.len() + expected_rest.len()) as u64;
    assert_eq!(bytes.load(Ordering::Relaxed), expected_total);
    assert_eq!(total.load(Ordering::Relaxed), expected_total);

    // Malformed chunk framing fails as ClientAborted.
    let mut bad = &b"not-hex\r\n"[..];
    let mut sink = tokio::io::sink();
    let mut totals = RelayTotals::new(Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    assert_eq!(
        copy_chunked_http_body(&mut bad, &mut sink, 64, &mut totals).await,
        HttpUploadOutcome::ClientAborted
    );
}

#[cfg(test)]
mod rule_hit_tests {
    use super::*;

    fn start_test_kernel(yaml: &str) -> Kernel {
        Kernel::start_from_yaml(yaml, None, Limits::default())
            .expect("test kernel must start")
            .0
    }

    #[tokio::test]
    async fn tcp_relay_releases_replaced_rules_without_losing_the_stream() {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let yaml = format!("port: {port}\nrules: ['MATCH,DIRECT']\n");
        let mut kernel = start_test_kernel(&yaml);
        let rules = Arc::downgrade(&kernel.runtime_snapshot().rules);
        let config = Arc::downgrade(&kernel.config());
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut client = TcpStream::connect(kernel.listen_addr()).await.unwrap();
            let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let (mut server, _) = origin.accept().await.unwrap();
            let mut response = Vec::new();
            while !response.ends_with(b"\r\n\r\n") {
                response.push(client.read_u8().await.unwrap());
            }
            assert!(response.starts_with(b"HTTP/1.1 200"));
            kernel.reload(&yaml.replace("DIRECT", "REJECT")).unwrap();
            assert_eq!(kernel.evaluate("now.test", None).0, Action::Reject);
            while rules.strong_count() > 0 || config.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            client.write_all(b"q").await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), b'q');
            server.write_all(b"a").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'a');
        }).await.expect("old configuration must be released while TCP is still open");
        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn rule_dial_policy_counts_only_final_top_level_hits() {
        let yaml = r#"
mixed-port: 0
proxy-groups:
  - name: PassGrp
    type: select
    proxies: [PASS]
sub-rules:
  sub:
    - DOMAIN,sub.example,DIRECT
rules:
  - DOMAIN,direct.example,DIRECT
  - DOMAIN,pass-direct.example,PASS
  - DOMAIN,pass-group.example,PassGrp
  - DOMAIN-SUFFIX,example,DIRECT
"#;
        let mut kernel = start_test_kernel(yaml);
        let runtime = kernel.control.runtime.snapshot();

        // Preview calls must never increment hit counts.
        assert_eq!(kernel.evaluate("direct.example", None).0, Action::Direct);
        let preview_target = Target::new("pass-group.example", None);
        assert_eq!(kernel.evaluate_target(&preview_target).0, Action::Direct);
        for index in 0..4 {
            assert_eq!(runtime.rules.hit_stat(index).hit_count, 0);
        }

        async fn eval<'a>(
            runtime: &'a RuntimeSnapshot,
            mode: RoutingMode,
            target: &mut Target,
        ) -> (RuleRef<'a>, Result<DialPlan, GroupError>) {
            RuleDialPolicy {
                process_mode: FindProcessMode::Off,
                mode,
                config: &runtime.config,
                groups: &runtime.groups,
                rules: &runtime.rules,
                hosts: &runtime.hosts,
                dns: runtime.dns.as_ref(),
                lineage: None,
                diagnostics: None,
                circuit_breakers: None,
                never_direct_dns_ports: false,
            }
            .evaluate(target, None)
            .await
        }

        // Direct and Global forced modes must not increment any rule.
        let mut forced_direct = Target::new("direct.example", None);
        let _ = eval(&runtime, RoutingMode::Direct, &mut forced_direct).await;
        let mut forced_global = Target::new("direct.example", None);
        let _ = eval(&runtime, RoutingMode::Global, &mut forced_global).await;
        for index in 0..4 {
            assert_eq!(runtime.rules.hit_stat(index).hit_count, 0);
        }

        // Fallthrough (no MATCH rule) must not increment any rule.
        let mut fallthrough = Target::new("unmatched.invalid", None);
        let (matched, _) = eval(&runtime, RoutingMode::Rule, &mut fallthrough).await;
        assert_eq!(matched.index, usize::MAX);
        for index in 0..4 {
            assert_eq!(runtime.rules.hit_stat(index).hit_count, 0);
        }

        // Sub-rules evaluation (`target.special_rules = Some(...)`) must not increment
        // top-level rule 0 even though the sub-rule matched at sub-index 0.
        let mut sub_target = Target::new("sub.example", None);
        sub_target.special_rules = Some("sub".into());
        let (matched, _) = eval(&runtime, RoutingMode::Rule, &mut sub_target).await;
        assert_eq!(matched.index, 0);
        for index in 0..4 {
            assert_eq!(runtime.rules.hit_stat(index).hit_count, 0);
        }

        // Direct PASS action skips rule 1 and only increments final winning rule 3.
        let mut pass_direct = Target::new("pass-direct.example", None);
        let (matched, _) = eval(&runtime, RoutingMode::Rule, &mut pass_direct).await;
        assert_eq!(matched.index, 3);
        assert_eq!(runtime.rules.hit_stat(1).hit_count, 0);
        assert_eq!(runtime.rules.hit_stat(3).hit_count, 1);

        // Proxy group selecting Protocol::Pass skips rule 2 and only increments rule 3.
        let mut pass_group = Target::new("pass-group.example", None);
        let (matched, _) = eval(&runtime, RoutingMode::Rule, &mut pass_group).await;
        assert_eq!(matched.index, 3);
        assert_eq!(runtime.rules.hit_stat(2).hit_count, 0);
        assert_eq!(runtime.rules.hit_stat(3).hit_count, 2);

        // Normal top-level hit increments rule 0 and records a non-zero timestamp.
        let mut normal = Target::new("direct.example", None);
        let (matched, _) = eval(&runtime, RoutingMode::Rule, &mut normal).await;
        assert_eq!(matched.index, 0);
        let stat0 = runtime.rules.hit_stat(0);
        assert_eq!(stat0.hit_count, 1);
        assert!(stat0.last_hit_ms > 0);

        let _ = kernel.stop();
    }

    #[tokio::test]
    async fn rule_hit_stats_reset_on_reload_and_scale_concurrently() {
        let yaml = r#"
mixed-port: 0
rules:
  - DOMAIN,alpha.example,DIRECT
  - DOMAIN,beta.example,DIRECT
  - MATCH,DIRECT
"#;
        let mut kernel = start_test_kernel(yaml);
        let session = kernel.control.test_session();

        let mut tasks = Vec::new();
        for i in 0..40usize {
            let session = Arc::clone(&session);
            tasks.push(tokio::spawn(async move {
                let host = if i % 2 == 0 { "alpha.example" } else { "beta.example" };
                let mut target = Target::new(host, None);
                let _ = rule_dial_plan(&session, &mut target, None).await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let before = kernel.control.runtime.snapshot();
        assert_eq!(before.rules.hit_stat(0).hit_count, 20);
        assert_eq!(before.rules.hit_stat(1).hit_count, 20);
        assert_eq!(before.rules.hit_stat(2).hit_count, 0);
        assert!(before.rules.hit_stat(0).last_hit_ms > 0);

        // Reload swaps RuntimeSnapshot -> new RuleSet starts at zero.
        let reloaded_yaml = r#"
mixed-port: 0
rules:
  - DOMAIN,beta.example,DIRECT
  - DOMAIN,alpha.example,DIRECT
  - MATCH,DIRECT
"#;
        let loaded = crate::config::load_profile_config(reloaded_yaml, "<reload>").unwrap();
        kernel.control.reload_loaded(loaded).unwrap();
        let after = kernel.control.runtime.snapshot();
        for index in 0..3 {
            assert_eq!(after.rules.hit_stat(index), crate::rules::RuleHitSnapshot::default());
        }

        let _ = kernel.stop();
    }

    #[tokio::test]
    async fn custom_inbound_fail_closed_blocks_missing_target_and_records_diagnostic() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let yaml = format!(
            r#"
mixed-port: 0
listeners:
  - name: jp-custom
    type: mixed
    listen: 127.0.0.1
    port: {port}
    proxy: DeletedNode
    fail-closed: true
rules:
  - MATCH,DIRECT
"#
        );
        let mut kernel = start_test_kernel(&yaml);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            !text.starts_with("HTTP/1.1 200"),
            "fail-closed missing target must not allow connection, got: {text}"
        );

        let events = kernel.diagnostics_buffer().snapshot(
            None,
            Some(DiagnosticCode::TargetMissing),
            None,
            Some("jp-custom"),
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].target.as_deref(), Some("DeletedNode"));
        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn failed_hot_reload_keeps_existing_custom_inbound_alive_without_dropping_stream() {
        let good_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // Occupy a port to force a bind conflict on hot reload.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let conflict_port = occupied.local_addr().unwrap().port();

        let yaml = format!(
            r#"
mixed-port: 0
listeners:
  - name: dev-inbound
    type: mixed
    listen: 127.0.0.1
    port: {good_port}
    proxy: DIRECT
rules:
  - MATCH,DIRECT
"#
        );
        let mut kernel = start_test_kernel(&yaml);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", good_port)).await.unwrap();
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let (mut server, _) = origin.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));

        // Attempt hot reload with a conflicting port on a second listener: must fail cleanly.
        let bad_yaml = format!(
            r#"
mixed-port: 0
listeners:
  - name: dev-inbound
    type: mixed
    listen: 127.0.0.1
    port: {good_port}
    proxy: DIRECT
  - name: broken-inbound
    type: mixed
    listen: 127.0.0.1
    port: {conflict_port}
    proxy: DIRECT
rules:
  - MATCH,DIRECT
"#
        );
        assert!(kernel.reload(&bad_yaml).is_err());

        // Existing stream AND new connections on dev-inbound keep working without interruption.
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.write_all(b"pong").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        drop(occupied);
        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn precise_connection_cleanup_on_mode_and_app_rule_changes() {
        let yaml_v1 = r#"
mixed-port: 0
proxies:
  - name: jp-node
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: us-node
    type: socks5
    server: 127.0.0.1
    port: 1081
rules:
  - MATCH,DIRECT
x-billow-app-rules:
  enabled: true
  default-policy: direct
  rules:
    - id: app-a
      action: proxy
      target: jp-node
      process-name: app-a.exe
    - id: app-b
      action: proxy
      target: us-node
      process-name: app-b.exe
"#;
        let mut kernel = start_test_kernel(yaml_v1);
        let core = kernel.control();

        let mk_conn = |id: &str, app_rule_id: Option<&str>, chains: Vec<String>| {
            core.connections.register(OpenConnection {
                id: id.into(),
                host: "example.com".into(),
                sniffed_host: None,
                sniffed_dns_mode: None,
                destination_ip: None,
                destination_port: 443,
                source_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                source_port: 40000,
                kind: "Tun",
                network: "tcp",
                process_name: None,
                process_path: None,
                process_pid: None,
                process_lineage: None,
                app_rule_id: app_rule_id.map(str::to_string),
                match_origin: None,
                split_lane_id: None,
                uid: None,
                dscp: 0,
                inbound_name: "DEFAULT-TUN".into(),
                inbound_user: None,
                special_rules: None,
                rematch_name: None,
                inbound_port: 0,
                chains,
                traffic_profile: None,
                smart_decision: None,
                rule: "AppRule",
                rule_payload: String::new(),
                start: std::time::SystemTime::now(),
                upload: Arc::default(),
                download: Arc::default(),
                close: Arc::default(),
                close_requested: Default::default(),
            })
        };

        let c_a = mk_conn("c-a", Some("app-a"), vec!["jp-node".into()]);
        let c_b = mk_conn("c-b", Some("app-b"), vec!["us-node".into()]);
        let c_direct = mk_conn("c-direct", None, vec!["DIRECT".into()]);

        // Reload changes only app-a (jp-node -> us-node); app-b and c_direct stay open!
        let yaml_v2 = yaml_v1.replace("target: jp-node", "target: us-node");
        kernel.reload(&yaml_v2).unwrap();
        assert!(c_a.entry.close_requested.load(Ordering::Acquire), "changed app-a must be closed");
        assert!(!c_b.entry.close_requested.load(Ordering::Acquire), "untouched app-b must stay open");
        assert!(!c_direct.entry.close_requested.load(Ordering::Acquire), "direct conn must stay open");

        // Mode switch to Direct closes proxied app-b while keeping c_direct open!
        let mut patch = ConfigPatch::default();
        patch.mode = Some(RoutingMode::Direct);
        core.patch(patch).unwrap();
        assert!(c_b.entry.close_requested.load(Ordering::Acquire), "proxied conn must close on Direct mode");
        assert!(!c_direct.entry.close_requested.load(Ordering::Acquire), "direct conn must survive Direct mode");

        drop((c_a, c_b, c_direct));
        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn non_tun_tcp_sniff_preserves_mapped_host_when_tls_ech_present() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let yaml = format!(
            r#"
port: {port}
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  force-domain:
    - "secret-target.example"
  sniff:
    TLS:
      ports: [443, {origin_port}]
hosts:
  "secret-target.example": "127.0.0.1"
  "outer-ech.example": "127.0.0.1"
rules:
  - DOMAIN,secret-target.example,REJECT
  - DOMAIN,outer-ech.example,DIRECT
  - MATCH,REJECT
"#
        );
        let mut kernel = start_test_kernel(&yaml);

        fn build_client_hello(sni: &str, include_ech: bool) -> Vec<u8> {
            let sni_bytes = sni.as_bytes();
            let mut sni_ext_data = Vec::new();
            let list_len = (1 + 2 + sni_bytes.len()) as u16;
            sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
            sni_ext_data.push(0); // host_name
            sni_ext_data.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
            sni_ext_data.extend_from_slice(sni_bytes);

            let mut exts = Vec::new();
            // SNI extension (0x0000)
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_ext_data);
            if include_ech {
                // ECH extension (0xfe0d)
                exts.extend_from_slice(&0xfe0du16.to_be_bytes());
                exts.extend_from_slice(&4u16.to_be_bytes());
                exts.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);
            }

            let mut body = Vec::new();
            body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
            body.extend_from_slice(&[0x11; 32]); // random
            body.push(0); // session_id len
            body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
            body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
            body.push(1); // compression len
            body.push(0); // null compression
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);

            let mut hs = Vec::new();
            hs.push(1); // ClientHello
            let blen = body.len();
            hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
            hs.extend_from_slice(&body);

            let mut rec = Vec::new();
            rec.push(22); // Handshake
            rec.extend_from_slice(&[0x03, 0x01]);
            rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            rec.extend_from_slice(&hs);
            rec
        }

        // 1. ECH ClientHello on HTTP CONNECT to secret-target.example:
        //    begin_tcp_sniff sends 200, reads ClientHello via inspect_tcp_prefix_for_mapped,
        //    preserves secret-target.example (does NOT overwrite with outer-ech.example),
        //    and therefore hits DOMAIN,secret-target.example,REJECT.
        let ech_hello = build_client_hello("outer-ech.example", true);
        let mut ech_client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "CONNECT secret-target.example:{origin_port} HTTP/1.1\r\nHost: secret-target.example:{origin_port}\r\n\r\n"
        );
        ech_client.write_all(req.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(ech_client.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        ech_client.write_all(&ech_hello).await.unwrap();
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), ech_client.read_to_end(&mut tail))
            .await
            .expect("REJECTed ECH connection must close cleanly")
            .unwrap();
        assert!(tail.is_empty());

        // 2. Counterexample: Non-ECH ClientHello with SNI=outer-ech.example DOES
        //    override destination and reaches our origin via DOMAIN,outer-ech.example,DIRECT.
        let plain_hello = build_client_hello("outer-ech.example", false);
        let mut plain_client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        plain_client.write_all(req.as_bytes()).await.unwrap();
        let mut head2 = Vec::new();
        while !head2.ends_with(b"\r\n\r\n") {
            head2.push(plain_client.read_u8().await.unwrap());
        }
        assert!(head2.starts_with(b"HTTP/1.1 200"));
        plain_client.write_all(&plain_hello).await.unwrap();
        let (mut server, _) = tokio::time::timeout(Duration::from_secs(2), origin.accept())
            .await
            .expect("non-ECH sniffed connection must reach origin")
            .unwrap();
        let mut received = vec![0u8; plain_hello.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, plain_hello);

        kernel.stop().unwrap();
    }

    #[cfg(feature = "device-vpn")]
    #[tokio::test]
    async fn attached_tunnel_auto_wires_app_rule_quic_hook_and_emits_diagnostics() {
        let yaml = r#"
mixed-port: 0
ipv6: false
proxies:
  - name: jp-node
    type: socks5
    server: 127.0.0.1
    port: 1080
rules:
  - MATCH,jp-node
x-billow-app-rules:
  enabled: true
  drop-quic-by-default: true
  rules:
    - id: allow-quic-app
      action: proxy
      target: jp-node
      process-name: quic-app.exe
      allow-quic: true
    - id: block-quic-app
      action: proxy
      target: jp-node
      process-name: default-app.exe
"#;
        let mut kernel = start_test_kernel(yaml);
        let core = kernel.control();
        let mut opts = crate::tunnel::TunnelOptions::default();
        opts.block_ipv6 = true;
        opts.block_dot_doq_853 = true;
        let tunnel = crate::tunnel::Tunnel::start_attached(&core, opts).unwrap();

        // Attached tunnel should auto-sync drop_quic_by_default & quic_policy_hook from ControlCore.
        let inner = core
            .device_tunnel
            .lock()
            .unwrap()
            .upgrade()
            .expect("attached tunnel inner");
        assert!(inner.drop_quic_by_default());

        let allow_target = Target::new("example.com", None)
            .with_port(443)
            .with_process(Some("quic-app.exe"), None);
        assert_eq!(inner.quic_allow_override(&allow_target, true), Some(true));

        let default_target = Target::new("example.com", None)
            .with_port(443)
            .with_process(Some("default-app.exe"), None);
        assert_eq!(inner.quic_allow_override(&default_target, true), None);

        // Inject an IPv6 packet and verify DiagnosticCode::Ipv6Blocked is emitted to core.diagnostics.
        let mut v6_pkt = vec![0u8; 48];
        v6_pkt[0] = 0x60; // IPv6
        v6_pkt[5] = 8; // payload len
        v6_pkt[6] = 17; // UDP
        v6_pkt[7] = 64; // hop limit
        v6_pkt[23] = 1; // ::1
        v6_pkt[24] = 0x20;
        v6_pkt[25] = 0x01; // 2001::
        let _ = tunnel.ingest(&v6_pkt);

        let v6_events = kernel.diagnostics_buffer().snapshot(
            None,
            Some(DiagnosticCode::Ipv6Blocked),
            None,
            None,
        );
        assert!(!v6_events.is_empty(), "expected ipv6_blocked diagnostic event");

        tunnel.stop();
        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn app_rules_do_not_hijack_custom_inbound_sub_rules_wsl_or_mixed_proxy() {
        for default_policy in ["block", "direct"] {
            let yaml = format!(
                r#"
mixed-port: 0
proxies:
  - name: jp-node
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: us-node
    type: socks5
    server: 127.0.0.1
    port: 1081
sub-rules:
  custom-bypass-lan:
    - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
    - MATCH,jp-node
rules:
  - DOMAIN,proxy.example,us-node
  - MATCH,DIRECT
x-billow-app-rules:
  enabled: true
  default-policy: {default_policy}
  rules:
    - id: ide
      action: proxy
      target: jp-node
      process-name: cursor.exe
"#
            );
            let mut kernel = start_test_kernel(&yaml);
            let session = kernel.control.test_session();

            // 1) Custom inbound with bypass_lan + fixed target sub-rules must execute sub-rules
            //    even when x-billow-app-rules is enabled with default-policy=block/direct.
            let mut custom_lan = Target::new("", Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 50))))
                .with_port(80)
                .with_network(NetworkKind::Tcp)
                .with_inbound(17891, InType::Socks5)
                .with_process(Some("unknown.exe"), None);
            custom_lan.in_name = Some("custom-jp".into());
            custom_lan.special_rules = Some("custom-bypass-lan".into());
            let (_r, plan) = rule_dial_plan(&session, &mut custom_lan, None).await;
            assert_eq!(plan.unwrap().primary.leaf, "DIRECT", "policy={default_policy}");

            let mut custom_ext = Target::new("api.example", None)
                .with_port(443)
                .with_network(NetworkKind::Tcp)
                .with_inbound(17891, InType::Socks5)
                .with_process(Some("unknown.exe"), None);
            custom_ext.in_name = Some("custom-jp".into());
            custom_ext.special_rules = Some("custom-bypass-lan".into());
            let (_r, plan) = rule_dial_plan(&session, &mut custom_ext, None).await;
            assert_eq!(plan.unwrap().primary.leaf, "jp-node", "policy={default_policy}");

            // 2) WSL 2 proxy inbound using default split rules (no host process) must run `rules:`.
            let mut wsl_target = Target::new("proxy.example", None)
                .with_port(443)
                .with_network(NetworkKind::Tcp)
                .with_inbound(17892, InType::Http);
            wsl_target.in_name = Some("WSL 代理".into());
            let (_r, plan) = rule_dial_plan(&session, &mut wsl_target, None).await;
            assert_eq!(plan.unwrap().primary.leaf, "us-node", "policy={default_policy}");

            // 3) Mixed-port explicit system proxy without TUN must run `rules:` instead of app default-policy.
            let mut mixed_target = Target::new("proxy.example", None)
                .with_port(443)
                .with_network(NetworkKind::Tcp)
                .with_inbound(7890, InType::Https)
                .with_process(Some("other-app.exe"), None);
            let (_r, plan) = rule_dial_plan(&session, &mut mixed_target, None).await;
            assert_eq!(plan.unwrap().primary.leaf, "us-node", "policy={default_policy}");

            // 4) Counterexample: Transparent TUN traffic DOES evaluate x-billow-app-rules.
            let mut tun_matched = Target::new("proxy.example", None)
                .with_port(443)
                .with_network(NetworkKind::Tcp)
                .with_inbound(0, InType::Tun)
                .with_process(Some("cursor.exe"), None);
            let (_r, plan) = rule_dial_plan(&session, &mut tun_matched, None).await;
            assert_eq!(plan.unwrap().primary.leaf, "jp-node", "policy={default_policy}");

            let mut tun_unmatched = Target::new("proxy.example", None)
                .with_port(443)
                .with_network(NetworkKind::Tcp)
                .with_inbound(0, InType::Tun)
                .with_process(Some("other-app.exe"), None);
            let (decision, plan) = rule_dial_plan(&session, &mut tun_unmatched, None).await;
            if default_policy == "block" {
                assert!(matches!(decision.action, Action::Reject));
            } else {
                assert_eq!(plan.unwrap().primary.leaf, "DIRECT");
            }

            kernel.stop().unwrap();
        }
    }

    #[tokio::test]
    async fn kill_switch_and_strict_session_forbid_resolved_direct_and_block_ipv6_independently() {
        let yaml = r#"
mixed-port: 0
ipv6: true
proxies:
  - name: jp-node
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: SelectGroup
    type: select
    proxies: [DIRECT, jp-node]
rules:
  - DOMAIN,proxied.example,jp-node
  - MATCH,DIRECT
x-billow-app-rules:
  enabled: true
  default-policy: direct
  rules:
    - id: ks-app
      action: proxy
      target: SelectGroup
      kill-switch: true
      bypass-tailscale: true
      process-name: ks.exe
"#;
        let mut kernel = start_test_kernel(yaml);
        let core = kernel.control();
        let session = core.test_session();

        // 1) kill_switch app rule bound to SelectGroup currently selecting DIRECT -> Reject + KillSwitchBlocked.
        let mut ks_target = Target::new("api.openai.com", Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))))
            .with_port(443)
            .with_network(NetworkKind::Tcp)
            .with_inbound(0, InType::Tun)
            .with_process(Some("ks.exe"), None);
        let (decision, _plan) = rule_dial_plan(&session, &mut ks_target, None).await;
        assert!(matches!(decision.action, Action::Reject));
        let ks_events = kernel.diagnostics_buffer().snapshot(
            None,
            Some(DiagnosticCode::KillSwitchBlocked),
            Some("ks.exe"),
            None,
        );
        assert_eq!(ks_events.len(), 1);
        assert_eq!(ks_events[0].rule_id.as_deref(), Some("ks-app"));

        // 2) Explicit Tailscale IPv4 bypass on kill_switch rule is still allowed.
        let mut ks_ts = Target::new("", Some(IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 1, 5))))
            .with_port(8080)
            .with_network(NetworkKind::Tcp)
            .with_inbound(0, InType::Tun)
            .with_process(Some("ks.exe"), None);
        let (_decision, plan) = rule_dial_plan(&session, &mut ks_ts, None).await;
        assert_eq!(plan.unwrap().primary.leaf, "DIRECT");

        // 3) --strict CLI session bound to SelectGroup (selecting DIRECT) -> Reject + KillSwitchBlocked.
        let cli_meta = crate::process::ProcessMetadata {
            pid: 901,
            creation_time: 1001,
            ppid: None,
            name: Some("curl.exe".into()),
            image_path: Some("C:\\tools\\curl.exe".into()),
            cmdline: None,
            redacted_cmdline: None,
            cwd: None,
            msix_package_family: None,
            uid: None,
        };
        core.lineage.register_session(crate::process::CliSession {
            session_id: "strict-group".into(),
            root_pid: 901,
            root_creation_time: 1001,
            job_id: Some("job-1".into()),
            origin: crate::process::MatchOrigin::Job,
            target: Some("SelectGroup".into()),
            strict: true,
            fail_closed: true,
            allow_quic: false,
            inherit_children: true,
            bypass_tailscale: true,
            bypass_lan: false,
            rule_id: None,
            created_at_ms: 1,
        });
        let mut strict_group_target = Target::new("api.ip.sb", Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))))
            .with_port(443)
            .with_network(NetworkKind::Tcp)
            .with_inbound(0, InType::Tun)
            .with_process_metadata(Arc::new(cli_meta.clone()));
        let (decision, _plan) = rule_dial_plan(&session, &mut strict_group_target, None).await;
        assert!(matches!(decision.action, Action::Reject));

        // 4) --strict CLI session with global ipv6=true independently blocks IPv6 (including Tailscale IPv6).
        let mut strict_v6 = Target::new("", Some("fd7a:115c:a1e0::1".parse().unwrap()))
            .with_port(8080)
            .with_network(NetworkKind::Tcp)
            .with_inbound(0, InType::Tun)
            .with_process_metadata(Arc::new(cli_meta));
        let (decision, _plan) = rule_dial_plan(&session, &mut strict_v6, None).await;
        assert!(matches!(decision.action, Action::Reject));
        let v6_events = kernel.diagnostics_buffer().snapshot(
            None,
            Some(DiagnosticCode::Ipv6Blocked),
            None,
            None,
        );
        assert!(!v6_events.is_empty());

        // 5) --strict CLI session without explicit target (DelegateToRules) blocks MATCH,DIRECT
        //    but allows DOMAIN,proxied.example,jp-node.
        let cli_meta2 = crate::process::ProcessMetadata {
            pid: 902,
            creation_time: 1002,
            ppid: None,
            name: Some("python.exe".into()),
            image_path: Some("C:\\Python\\python.exe".into()),
            cmdline: None,
            redacted_cmdline: None,
            cwd: None,
            msix_package_family: None,
            uid: None,
        };
        core.lineage.register_session(crate::process::CliSession {
            session_id: "strict-delegate".into(),
            root_pid: 902,
            root_creation_time: 1002,
            job_id: Some("job-2".into()),
            origin: crate::process::MatchOrigin::Cli,
            target: None,
            strict: true,
            fail_closed: true,
            allow_quic: false,
            inherit_children: true,
            bypass_tailscale: false,
            bypass_lan: false,
            rule_id: None,
            created_at_ms: 2,
        });
        let mut strict_match_direct = Target::new("direct-only.example", Some(IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))))
            .with_port(443)
            .with_network(NetworkKind::Tcp)
            .with_inbound(0, InType::Tun)
            .with_process_metadata(Arc::new(cli_meta2.clone()));
        let (decision, _plan) = rule_dial_plan(&session, &mut strict_match_direct, None).await;
        assert!(matches!(decision.action, Action::Reject));

        let mut strict_match_proxy = Target::new("proxied.example", None)
            .with_port(443)
            .with_network(NetworkKind::Tcp)
            .with_inbound(0, InType::Tun)
            .with_process_metadata(Arc::new(cli_meta2));
        let (_decision, plan) = rule_dial_plan(&session, &mut strict_match_proxy, None).await;
        assert_eq!(plan.unwrap().primary.leaf, "jp-node");

        // 6) Verify enforce_plan_guard strips DIRECT backup while keeping primary proxy for both
        //    kill_switch/strict and DNS 53/853.
        let policy = session.rule_policy();
        let proxy_plan = session
            .runtime
            .groups
            .resolve_dial_plan(Action::Proxy(0), &Target::new("example.com", None), true, false)
            .unwrap();
        let direct_plan = session
            .runtime
            .groups
            .resolve_dial_plan(Action::Direct, &Target::new("example.com", None), true, false)
            .unwrap();
        let mut plan_with_direct_backup = DialPlan {
            primary: proxy_plan.primary.clone(),
            backup: Some(direct_plan.primary.clone()),
        };
        let ks_meta = crate::rules::app_rules::AppMatchMeta {
            kill_switch: true,
            ..Default::default()
        };
        assert!(policy
            .enforce_plan_guard(
                &Target::new("example.com", None).with_port(443),
                &mut plan_with_direct_backup,
                "app-rule:ks",
                Some(&ks_meta),
                false,
            )
            .is_ok());
        assert!(
            plan_with_direct_backup.backup.is_none(),
            "DIRECT backup must be stripped under kill_switch"
        );

        let mut dns_plan_with_direct_backup = DialPlan {
            primary: proxy_plan.primary,
            backup: Some(direct_plan.primary),
        };
        assert!(policy
            .enforce_plan_guard(
                &Target::new("dns.example", None).with_port(53),
                &mut dns_plan_with_direct_backup,
                "app-rule:dns",
                None,
                false,
            )
            .is_ok());
        assert!(
            dns_plan_with_direct_backup.backup.is_none(),
            "DIRECT backup must be stripped on DNS port 53"
        );

        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn rule_dial_policy_enforces_53_853_and_ipv6_redlines_on_resolved_plans() {
        let yaml = r#"
mixed-port: 0
ipv6: false
proxies:
  - name: jp-node
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: DirectSelect
    type: select
    proxies: [DIRECT, jp-node]
rules:
  - MATCH,DIRECT
x-billow-app-rules:
  enabled: true
  default-policy: direct
  rules:
    - id: app-direct-group
      action: proxy
      target: DirectSelect
      process-name: app.exe
"#;
        let mut kernel = start_test_kernel(yaml);
        let session = kernel.control.test_session();

        // 1) App rule bound to a strategy group resolving to DIRECT on ports 53 & 853 -> Reject + DnsFailClosed.
        for port in [53u16, 853u16] {
            let mut t = Target::new("", Some(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8))))
                .with_port(port)
                .with_network(NetworkKind::Udp)
                .with_inbound(0, InType::Tun)
                .with_process(Some("app.exe"), None);
            let (decision, _plan) = rule_dial_plan(&session, &mut t, None).await;
            assert!(
                matches!(decision.action, Action::Reject),
                "group selecting DIRECT must be rejected on port {port}"
            );
        }

        // 2) DefaultAppPolicy::Direct delegating port 53/853 to MATCH,DIRECT -> Reject + DnsFailClosed.
        for port in [53u16, 853u16] {
            let mut t = Target::new("", Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))))
                .with_port(port)
                .with_network(NetworkKind::Udp)
                .with_inbound(0, InType::Tun)
                .with_process(Some("unmatched.exe"), None);
            let (decision, _plan) = rule_dial_plan(&session, &mut t, None).await;
            assert!(
                matches!(decision.action, Action::Reject),
                "DefaultAppPolicy::Direct delegated to MATCH,DIRECT must be rejected on port {port}"
            );
        }

        let dns_events = kernel.diagnostics_buffer().snapshot(
            None,
            Some(DiagnosticCode::DnsFailClosed),
            None,
            None,
        );
        assert_eq!(dns_events.len(), 4);

        // 3) Reload to DefaultAppPolicy::Block and verify system-exempt process still cannot bypass 53/853 or IPv6.
        let block_yaml = yaml.replace("default-policy: direct", "default-policy: block");
        kernel.reload(&block_yaml).unwrap();
        let session2 = kernel.control.test_session();

        let mut defender_dns = Target::new("", Some(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8))))
            .with_port(53)
            .with_network(NetworkKind::Udp)
            .with_inbound(0, InType::Tun)
            .with_process(
                Some("MsMpEng.exe"),
                Some("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe"),
            );
        let (decision, _plan) = rule_dial_plan(&session2, &mut defender_dns, None).await;
        assert!(matches!(decision.action, Action::Reject));

        let mut defender_v6 = Target::new("", Some("2001:db8::99".parse().unwrap()))
            .with_port(443)
            .with_network(NetworkKind::Tcp)
            .with_inbound(0, InType::Tun)
            .with_process(
                Some("MsMpEng.exe"),
                Some("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe"),
            );
        let (decision, _plan) = rule_dial_plan(&session2, &mut defender_v6, None).await;
        assert!(matches!(decision.action, Action::Reject));

        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn put_configs_reload_mode_change_closes_affected_connections() {
        let yaml_rule = r#"
mixed-port: 0
mode: rule
proxies:
  - name: jp-node
    type: socks5
    server: 127.0.0.1
    port: 1080
rules:
  - MATCH,jp-node
"#;
        let mut kernel = start_test_kernel(yaml_rule);
        let core = kernel.control();

        let mk_conn = |id: &str, chains: Vec<String>| {
            core.connections.register(OpenConnection {
                id: id.into(),
                host: "example.com".into(),
                sniffed_host: None,
                sniffed_dns_mode: None,
                destination_ip: None,
                destination_port: 443,
                source_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                source_port: 40000,
                kind: "Tun",
                network: "tcp",
                process_name: None,
                process_path: None,
                process_pid: None,
                process_lineage: None,
                app_rule_id: None,
                match_origin: None,
                split_lane_id: None,
                uid: None,
                dscp: 0,
                inbound_name: "DEFAULT-TUN".into(),
                inbound_user: None,
                special_rules: None,
                rematch_name: None,
                inbound_port: 0,
                chains,
                traffic_profile: None,
                smart_decision: None,
                rule: "MATCH",
                rule_payload: String::new(),
                start: std::time::SystemTime::now(),
                upload: Arc::default(),
                download: Arc::default(),
                close: Arc::default(),
                close_requested: Default::default(),
            })
        };

        let c_proxied = mk_conn("c-proxied", vec!["jp-node".into()]);
        let c_direct = mk_conn("c-direct", vec!["DIRECT".into()]);

        // PUT /configs full reload changing ONLY mode: rule -> direct must close proxied
        // connection while keeping existing DIRECT connection open.
        let yaml_direct = yaml_rule.replace("mode: rule", "mode: direct");
        kernel.reload(&yaml_direct).unwrap();
        assert!(
            c_proxied.entry.close_requested.load(Ordering::Acquire),
            "proxied connection must close when PUT /configs switches mode to direct"
        );
        assert!(
            !c_direct.entry.close_requested.load(Ordering::Acquire),
            "direct connection must stay open when PUT /configs switches mode to direct"
        );

        // Reloading back from direct -> rule closes existing direct connection too.
        kernel.reload(yaml_rule).unwrap();
        assert!(
            c_direct.entry.close_requested.load(Ordering::Acquire),
            "existing direct connection must close when PUT /configs switches mode back to rule"
        );

        drop((c_proxied, c_direct));
        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn kill_switch_explicit_direct_split_lane_allowed_while_redlines_and_group_direct_blocked() {
        let yaml = r#"
mixed-port: 0
ipv6: false
proxies:
  - name: jp-node
    type: socks5
    server: 127.0.0.1
    port: 1080
    udp: true
proxy-groups:
  - name: DirectSelect
    type: select
    proxies: [DIRECT, jp-node]
rules:
  - DOMAIN,proxied.example,jp-node
  - MATCH,DIRECT
x-billow-app-rules:
  enabled: true
  default-policy: direct
  rules:
    - id: ide-ks
      action: proxy
      target: jp-node
      kill-switch: true
      process-name: cursor.exe
      split-lanes:
        - id: gh-direct
          priority: 1
          presets: ["github_releases"]
          action: direct
        - id: group-direct-leak
          priority: 2
          domains: ["group-leak.example"]
          action: proxy
          target: DirectSelect
        - id: default-rules-leak
          priority: 3
          domains: ["default-leak.example"]
          action: default-rules
    - id: ks-select-primary
      action: proxy
      target: DirectSelect
      kill-switch: true
      process-name: code.exe
      split-lanes:
        - id: gh-direct-2
          priority: 1
          presets: ["github_releases"]
          action: direct
"#;
        let mut kernel = start_test_kernel(yaml);
        let session = kernel.control.test_session();

        // 1) Explicit direct split-lane under kill_switch: true allows non-DNS IPv4 traffic directly.
        let mut gh_v4 = Target::new(
            "objects.githubusercontent.com",
            Some(IpAddr::V4(std::net::Ipv4Addr::new(185, 199, 108, 133))),
        )
        .with_port(443)
        .with_network(NetworkKind::Tcp)
        .with_inbound(0, InType::Tun)
        .with_process(Some("cursor.exe"), None);
        let (decision, plan) = rule_dial_plan(&session, &mut gh_v4, None).await;
        assert!(matches!(decision.action, Action::Direct));
        assert_eq!(plan.unwrap().primary.leaf, "DIRECT");
        assert_eq!(gh_v4.app_rule_id.as_deref(), Some("ide-ks"));
        assert_eq!(gh_v4.app_split_lane_id.as_deref(), Some("gh-direct"));
        assert!(
            kernel
                .diagnostics_buffer()
                .snapshot(None, Some(DiagnosticCode::KillSwitchBlocked), Some("cursor.exe"), None)
                .is_empty(),
            "explicit direct split-lane must not emit KillSwitchBlocked"
        );

        // 2) DNS ports 53 & 853 MUST NOT bypass via direct split-lane:
        //    - When primary target is jp-node, falls through to jp-node.
        for dns_port in [53u16, 853u16] {
            let mut gh_dns = Target::new(
                "objects.githubusercontent.com",
                Some(IpAddr::V4(std::net::Ipv4Addr::new(185, 199, 108, 133))),
            )
            .with_port(dns_port)
            .with_network(NetworkKind::Udp)
            .with_inbound(0, InType::Tun)
            .with_process(Some("cursor.exe"), None);
            let (_decision, plan) = rule_dial_plan(&session, &mut gh_dns, None).await;
            assert_eq!(
                plan.unwrap().primary.leaf,
                "jp-node",
                "port {dns_port} must skip direct split-lane and use primary proxy"
            );
            assert_eq!(gh_dns.app_split_lane_id, None);
        }

        //    - When primary target is DirectSelect (selecting DIRECT), ports 53/853 are rejected with DnsFailClosed.
        for dns_port in [53u16, 853u16] {
            let mut code_dns = Target::new(
                "objects.githubusercontent.com",
                Some(IpAddr::V4(std::net::Ipv4Addr::new(185, 199, 108, 133))),
            )
            .with_port(dns_port)
            .with_network(NetworkKind::Udp)
            .with_inbound(0, InType::Tun)
            .with_process(Some("code.exe"), None);
            let (decision, _plan) = rule_dial_plan(&session, &mut code_dns, None).await;
            assert!(
                matches!(decision.action, Action::Reject),
                "port {dns_port} must reject when primary group selects DIRECT"
            );
        }
        assert_eq!(
            kernel
                .diagnostics_buffer()
                .snapshot(None, Some(DiagnosticCode::DnsFailClosed), Some("code.exe"), None)
                .len(),
            2
        );

        // 3) Blocked IPv6 (ipv6: false) still rejects even when matching direct split-lane.
        let mut gh_v6 = Target::new(
            "objects.githubusercontent.com",
            Some("2001:db8::42".parse().unwrap()),
        )
        .with_port(443)
        .with_network(NetworkKind::Tcp)
        .with_inbound(0, InType::Tun)
        .with_process(Some("cursor.exe"), None);
        let (decision, _plan) = rule_dial_plan(&session, &mut gh_v6, None).await;
        assert!(matches!(decision.action, Action::Reject));
        assert_eq!(
            kernel
                .diagnostics_buffer()
                .snapshot(None, Some(DiagnosticCode::Ipv6Blocked), Some("cursor.exe"), None)
                .len(),
            1
        );

        // 4) Split-lane bound to a strategy group resolving to DIRECT is still rejected (KillSwitchBlocked).
        let mut group_leak = Target::new(
            "group-leak.example",
            Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))),
        )
        .with_port(443)
        .with_network(NetworkKind::Tcp)
        .with_inbound(0, InType::Tun)
        .with_process(Some("cursor.exe"), None);
        let (decision, _plan) = rule_dial_plan(&session, &mut group_leak, None).await;
        assert!(matches!(decision.action, Action::Reject));

        // 5) Default-rules split-lane falling into MATCH,DIRECT is still rejected (KillSwitchBlocked).
        let mut default_leak = Target::new(
            "default-leak.example",
            Some(IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))),
        )
        .with_port(443)
        .with_network(NetworkKind::Tcp)
        .with_inbound(0, InType::Tun)
        .with_process(Some("cursor.exe"), None);
        let (decision, _plan) = rule_dial_plan(&session, &mut default_leak, None).await;
        assert!(matches!(decision.action, Action::Reject));
        assert_eq!(
            kernel
                .diagnostics_buffer()
                .snapshot(None, Some(DiagnosticCode::KillSwitchBlocked), Some("cursor.exe"), None)
                .len(),
            2
        );

        // 6) Primary traffic for cursor.exe still routes via jp-node, while code.exe primary
        //    (DirectSelect -> DIRECT) is rejected with KillSwitchBlocked even though its
        //    explicit direct split-lane works online.
        let mut ide_primary = Target::new(
            "api.anthropic.com",
            Some(IpAddr::V4(std::net::Ipv4Addr::new(104, 18, 1, 1))),
        )
        .with_port(443)
        .with_network(NetworkKind::Tcp)
        .with_inbound(0, InType::Tun)
        .with_process(Some("cursor.exe"), None);
        let (_decision, plan) = rule_dial_plan(&session, &mut ide_primary, None).await;
        assert_eq!(plan.unwrap().primary.leaf, "jp-node");

        let mut code_gh = Target::new(
            "objects.githubusercontent.com",
            Some(IpAddr::V4(std::net::Ipv4Addr::new(185, 199, 108, 133))),
        )
        .with_port(443)
        .with_network(NetworkKind::Tcp)
        .with_inbound(0, InType::Tun)
        .with_process(Some("code.exe"), None);
        let (_decision, plan) = rule_dial_plan(&session, &mut code_gh, None).await;
        assert_eq!(plan.unwrap().primary.leaf, "DIRECT");

        let mut code_primary = Target::new(
            "api.openai.com",
            Some(IpAddr::V4(std::net::Ipv4Addr::new(104, 18, 2, 2))),
        )
        .with_port(443)
        .with_network(NetworkKind::Tcp)
        .with_inbound(0, InType::Tun)
        .with_process(Some("code.exe"), None);
        let (decision, _plan) = rule_dial_plan(&session, &mut code_primary, None).await;
        assert!(matches!(decision.action, Action::Reject));
        assert_eq!(
            kernel
                .diagnostics_buffer()
                .snapshot(None, Some(DiagnosticCode::KillSwitchBlocked), Some("code.exe"), None)
                .len(),
            1
        );

        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn pure_rules_hot_reload_reuses_providers_groups_dns_with_zero_http_fetches() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicUsize;

        let hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = listener.local_addr().unwrap();
        let stop_server = Arc::new(AtomicBool::new(false));
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn({
            let hits = hits.clone();
            let stop_server = stop_server.clone();
            move || {
                while !stop_server.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream.set_nonblocking(false).unwrap();
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut req = String::new();
                            {
                                let mut reader = BufReader::new(&mut stream);
                                while !req.ends_with("\r\n\r\n") {
                                    match reader.read_line(&mut req) {
                                        Ok(0) | Err(_) => break,
                                        Ok(_) => {}
                                    }
                                }
                            }
                            hits.fetch_add(1, Ordering::SeqCst);
                            let body = if req.starts_with("GET /rules ") {
                                "payload:\n  - DOMAIN,from-provider.example\n"
                            } else {
                                "proxies:\n  - {name: prov-node, type: socks5, server: 127.0.0.1, port: 1}\n"
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("billow-fast-rules-reload-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let make_yaml = |mode: &str, extra_rule: &str, app_enabled: bool, extra_proxy: &str| {
            format!(
                r#"mixed-port: 0
mode: {mode}
profile:
  store-selected: true
dns:
  enable: true
  nameserver:
    - 127.0.0.1
proxies:
  - {{name: node-a, type: socks5, server: 127.0.0.1, port: 1}}
  - {{name: node-b, type: socks5, server: 127.0.0.1, port: 2}}
{extra_proxy}
proxy-groups:
  - name: Main
    type: select
    proxies: [node-a, node-b]
rule-providers:
  rp:
    type: http
    behavior: classical
    format: yaml
    url: http://{server_addr}/rules
    path: cache/rp.yaml
proxy-providers:
  pp:
    type: http
    url: http://{server_addr}/proxies
    path: cache/pp.yaml
x-billow-app-rules:
  enabled: {app_enabled}
  rules:
    - id: app-1
      name: App1
      action: direct
      process-names: [app1.exe]
rules:
  - {extra_rule}
  - RULE-SET,rp,Main
  - MATCH,DIRECT
"#
            )
        };

        let yaml_v1 = make_yaml("rule", "DOMAIN,first.example,DIRECT", false, "");
        let loaded_v1 = crate::config::load_profile_config_in(&yaml_v1, "v1.yaml", &dir).unwrap();
        let (mut kernel, _) = Kernel::start_loaded(
            loaded_v1,
            None,
            dir.clone(),
            Limits::default(),
            &KernelOptions {
                cache_dir: Some(dir.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2, "cold start fetches both HTTP providers once");

        // Select node-b in Main so we can verify manual selection survives fast reload.
        let before = kernel.control.runtime.snapshot();
        before.groups.select("Main", "node-b").unwrap();

        // Register a live connection that should be closed on mode change.
        let conn = kernel.control.connections.register(OpenConnection {
            id: "fast-reload-conn".into(),
            host: "keep.example".into(),
            sniffed_host: None,
            sniffed_dns_mode: None,
            destination_ip: None,
            destination_port: 443,
            source_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            source_port: 50000,
            kind: "HTTP",
            network: "tcp",
            process_name: None,
            process_path: None,
            process_pid: None,
            process_lineage: None,
            app_rule_id: None,
            match_origin: None,
            split_lane_id: None,
            uid: None,
            dscp: 0,
            inbound_name: "HTTP".into(),
            inbound_user: None,
            special_rules: None,
            rematch_name: None,
            inbound_port: 0,
            chains: vec!["Main".into(), "node-b".into()],
            traffic_profile: None,
            smart_decision: None,
            rule: "DOMAIN",
            rule_payload: "keep.example".into(),
            start: std::time::SystemTime::now(),
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            close: Arc::new(tokio::sync::Notify::new()),
            close_requested: AtomicBool::new(false),
        });

        // 1) Pure rules change: fast path, zero HTTP requests, Arc-identical subsystems.
        let yaml_v2 = make_yaml("rule", "DOMAIN,second.example,Main", false, "");
        let started = std::time::Instant::now();
        kernel.reload(&yaml_v2).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(hits.load(Ordering::SeqCst), 2, "pure rules reload must make zero HTTP requests");
        let after_v2 = kernel.control.runtime.snapshot();
        assert!(Arc::ptr_eq(&before.providers, &after_v2.providers), "providers must be reused in memory");
        assert!(Arc::ptr_eq(&before.groups, &after_v2.groups), "groups must be reused in memory");
        assert!(
            Arc::ptr_eq(before.dns.as_ref().unwrap(), after_v2.dns.as_ref().unwrap()),
            "dns must be reused in memory"
        );
        assert!(Arc::ptr_eq(&before.hosts, &after_v2.hosts), "hosts must be reused in memory");
        assert!(!Arc::ptr_eq(&before.rules, &after_v2.rules), "RuleSet must be recompiled and swapped");
        assert_eq!(after_v2.groups.group_status("Main").unwrap().now, "node-b");
        assert_eq!(kernel.control.identity().config_digest, after_v2.config.digest);
        assert!(elapsed < Duration::from_secs(1), "fast rules reload should complete quickly: {elapsed:?}");

        let session = kernel.control.test_session();
        let mut t = Target::new("second.example", None).with_port(443);
        let (decision, plan) = rule_dial_plan(&session, &mut t, None).await;
        assert!(matches!(
            decision.rule.matcher,
            crate::config::Matcher::Domain(ref d) if d == "second.example"
        ));
        assert_eq!(plan.unwrap().primary.leaf, "node-b");

        // 1b) Pure x-billow-app-rules change also uses fast path with zero HTTP requests.
        let yaml_v2b = make_yaml("rule", "DOMAIN,second.example,Main", true, "");
        kernel.reload(&yaml_v2b).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2, "pure app-rules reload must make zero HTTP requests");
        let after_v2b = kernel.control.runtime.snapshot();
        assert!(Arc::ptr_eq(&after_v2.providers, &after_v2b.providers));
        assert!(Arc::ptr_eq(&after_v2.groups, &after_v2b.groups));
        let app_session = kernel.control.test_session();
        let mut app_target = Target::new("second.example", None)
            .with_port(443)
            .with_inbound(0, InType::Tun)
            .with_process(Some("app1.exe"), None);
        let (_, app_plan) = rule_dial_plan(&app_session, &mut app_target, None).await;
        assert_eq!(app_plan.unwrap().primary.leaf, "DIRECT");

        // 2) Pure mode change (rule -> direct) also uses fast path and precisely closes affected connection.
        let yaml_v3 = make_yaml("direct", "DOMAIN,second.example,Main", false, "");
        kernel.reload(&yaml_v3).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2, "pure mode reload must make zero HTTP requests");
        let after_v3 = kernel.control.runtime.snapshot();
        assert!(Arc::ptr_eq(&after_v2b.providers, &after_v3.providers));
        assert!(Arc::ptr_eq(&after_v2b.groups, &after_v3.groups));
        assert!(conn.entry.close_requested.load(Ordering::Acquire), "proxied connection must close on switch to direct mode");
        drop(conn);

        // 3) Non-rule change (adding a proxy) takes full reload path, yet unchanged HTTP providers
        //    WITHOUT `interval` still reuse their cached snapshots with zero extra network fetches!
        let yaml_v4 = make_yaml(
            "rule",
            "DOMAIN,second.example,Main",
            true,
            "  - {name: node-c, type: socks5, server: 127.0.0.1, port: 3}",
        );
        kernel.reload(&yaml_v4).unwrap();
        let after_v4 = kernel.control.runtime.snapshot();
        assert!(!Arc::ptr_eq(&after_v3.groups, &after_v4.groups), "proxy addition must rebuild groups");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "unchanged HTTP providers without interval must reuse cache on full reload too"
        );
        assert_eq!(after_v4.groups.group_status("Main").unwrap().now, "node-b");

        stop_server.store(true, Ordering::Relaxed);
        kernel.stop().unwrap();
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fast_reload_falls_back_to_full_when_rule_adds_unused_fallback_geosite_after_geo_update() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        // Minimal protobuf GeoSite.dat with two lists: CN (one.test) and US (two.test).
        let geosite_bytes = [
            &b"\x18\x85\x01\x21\x00\x00\x00\x00\x00\x00\x00\x00\x2a\x03tag\x35\x00\x00\x00\x00"[..],
            &b"\x0a\x12\x0a\x02CN\x12\x0c\x08\x03\x12\x08one.test"[..],
            &b"\x0a\x12\x0a\x02US\x12\x0c\x08\x03\x12\x08two.test"[..],
        ]
        .concat();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop_server = Arc::new(AtomicBool::new(false));
        let server_stop = stop_server.clone();
        let served_bytes = geosite_bytes.clone();
        let server = std::thread::spawn(move || {
            while !server_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut req = String::new();
                        {
                            let mut reader = BufReader::new(&mut stream);
                            while !req.ends_with("\r\n\r\n") {
                                match reader.read_line(&mut req) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {}
                                }
                            }
                        }
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            served_bytes.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&served_bytes);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("billow-geo-fast-reload-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("GeoSite.dat"), &geosite_bytes).unwrap();
        // Rule-provider file loads cleanly, so its inline fallback payload
        // (`GEOSITE,us`) is never bound into `LiveGeodata`.
        std::fs::write(dir.join("rp.yaml"), "payload:\n  - 'DOMAIN,active.example'\n").unwrap();

        let make_yaml = |extra_rule: &str| {
            format!(
                r#"mixed-port: 0
mode: rule
geox-url:
  geosite: http://{server_addr}/GeoSite.dat
proxies:
  - {{name: node-a, type: socks5, server: 127.0.0.1, port: 1}}
proxy-groups:
  - name: Main
    type: select
    proxies: [node-a]
rule-providers:
  rp:
    type: file
    behavior: classical
    format: yaml
    path: rp.yaml
    payload:
      - GEOSITE,us
rules:
  - {extra_rule}
  - GEOSITE,cn,DIRECT
  - RULE-SET,rp,Main
  - MATCH,DIRECT
"#
            )
        };

        let yaml_v1 = make_yaml("DOMAIN,first.example,DIRECT");
        let loaded_v1 = crate::config::load_profile_config_in(&yaml_v1, "v1.yaml", &dir).unwrap();
        let (mut kernel, _) = Kernel::start_loaded(
            loaded_v1,
            Some(dir.clone()),
            dir.clone(),
            Limits::default(),
            &KernelOptions {
                cache_dir: Some(dir.clone()),
                ..Default::default()
            },
        )
        .unwrap();

        // Trigger GeoUpdater::update_geo, which rebuilds LiveGeodata strictly
        // from active `live.requirements()` (`cn` only, dropping unused `us`).
        let live_before = kernel.control.runtime.snapshot();
        live_before.update_geo().await.unwrap();
        assert!(
            live_before.providers.geodata.requirements().geosite_keys.contains("cn")
                && !live_before.providers.geodata.requirements().geosite_keys.contains("us"),
            "active LiveGeodata requirements should only contain bound `cn` selector"
        );

        // 1) Adding an unrelated domain rule still takes the pure-rules fast path.
        let yaml_v2 = make_yaml("DOMAIN,second.example,Main");
        kernel.reload(&yaml_v2).unwrap();
        let after_v2 = kernel.control.runtime.snapshot();
        assert!(
            Arc::ptr_eq(&live_before.providers, &after_v2.providers),
            "unrelated rule edit must still reuse providers via RulesOnly fast path"
        );

        // 2) Adding `GEOSITE,us,Main` (which was only in the unused provider
        //    fallback payload and pruned by update_geo) must fall back to Full
        //    reload and succeed rather than failing in RulesOnly compilation.
        let yaml_v3 = make_yaml("GEOSITE,us,Main");
        kernel.reload(&yaml_v3).unwrap();
        let after_v3 = kernel.control.runtime.snapshot();
        assert!(
            !Arc::ptr_eq(&after_v2.providers, &after_v3.providers),
            "adding unloaded GEOSITE selector must fall back to Full reload"
        );
        let session = kernel.control.test_session();
        let mut t = Target::new("two.test", None).with_port(443);
        let (decision, plan) = rule_dial_plan(&session, &mut t, None).await;
        assert!(matches!(
            decision.rule.matcher,
            crate::config::Matcher::GeoSite(ref s) if s.eq_ignore_ascii_case("us")
        ));
        assert_eq!(plan.unwrap().primary.leaf, "node-a");

        stop_server.store(true, Ordering::Relaxed);
        kernel.stop().unwrap();
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "device-vpn")]
    #[test]
    fn sync_tunnel_app_policy_and_patch_ipv6_update_live_tunnel_atomics() {
        use crate::tunnel::{Tunnel, TunnelOptions};
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let yaml = format!(
            "mixed-port: {port}\nipv6: false\ndns:\n  enable: true\n  fail-closed: true\n  nameserver: [1.1.1.1]\nrules: ['MATCH,DIRECT']\n"
        );
        let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
        let core = kernel.control();
        let _tunnel = Tunnel::start_attached(&core, TunnelOptions::default()).unwrap();
        let inner = core
            .device_tunnel
            .lock()
            .unwrap()
            .upgrade()
            .expect("attached tunnel inner");

        // Initial attach auto-syncs ipv6=false (block_ipv6=true) and dns.fail_closed=true.
        assert!(inner.ipv6_blocked());
        assert!(inner.is_dns_fail_closed());

        // PATCH ipv6=true immediately clears live tunnel block_ipv6 without recreating TUN.
        core.patch(ConfigPatch {
            ipv6: Some(true),
            ..Default::default()
        })
        .unwrap();
        assert!(!inner.ipv6_blocked());

        // Reload with ipv6=true & fail-closed=false updates both atomics.
        let yaml_v2 = format!(
            "mixed-port: {port}\nipv6: true\ndns:\n  enable: true\n  fail-closed: false\n  nameserver: [1.1.1.1]\nrules: ['MATCH,DIRECT']\n"
        );
        kernel.reload(&yaml_v2).unwrap();
        assert!(!inner.ipv6_blocked());
        assert!(!inner.is_dns_fail_closed());

        // Reload back to ipv6=false & fail-closed=true re-enables both atomics immediately.
        kernel.reload(&yaml).unwrap();
        assert!(inner.ipv6_blocked());
        assert!(inner.is_dns_fail_closed());

        kernel.stop().unwrap();
    }

    #[test]
    fn without_overlapping_standard_ports_releases_transparent_redir_and_tproxy_on_allow_lan_toggle() {
        let mut loopback_cfg = crate::config::load_profile_config(
            "mixed-port: 7893\nallow-lan: false\nrules: ['MATCH,DIRECT']\n",
            "loopback.yaml",
        )
        .unwrap()
        .config;
        let mut lan_cfg = crate::config::load_profile_config(
            "mixed-port: 7893\nallow-lan: true\nrules: ['MATCH,DIRECT']\n",
            "lan.yaml",
        )
        .unwrap()
        .config;
        // Set transparent ports explicitly so this runs on every host OS.
        loopback_cfg.redir_port = 7892;
        lan_cfg.redir_port = 7892;
        loopback_cfg.tproxy_port = 7894;
        lan_cfg.tproxy_port = 7894;

        let to_lan = overlapping_standard_inbounds(&loopback_cfg, &lan_cfg, 7892)
            .expect("redir-port overlap between 127.0.0.1 and [::] must trigger release");
        assert!(to_lan.iter().any(|entry| entry.addr.port() == 7892 && entry.kind == InboundKind::Redir));
        assert!(to_lan.iter().any(|entry| entry.addr.port() == 7894 && entry.kind == InboundKind::Tproxy));
        assert!(to_lan.iter().any(|entry| entry.addr.port() == 7893 && entry.kind == InboundKind::Mixed));

        let to_loopback = overlapping_standard_inbounds(&lan_cfg, &loopback_cfg, 7892)
            .expect("redir-port overlap between [::] and 127.0.0.1 must also trigger release");
        assert!(to_loopback.iter().any(|entry| entry.addr.port() == 7892 && entry.kind == InboundKind::Redir));
    }
}
