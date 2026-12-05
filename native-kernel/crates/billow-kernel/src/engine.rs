//! Session engine: binds the mixed listener, evaluates rules, dials DIRECT
//! targets and copies bytes in both directions with bounded buffers.
//!
//! Every accepted connection is tracked until its task has returned, so after
//! [`Kernel::stop`] returns there are no live sessions, tasks or buffers.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, RwLock, RwLockReadGuard, Weak};
use std::task::{Context, Poll};
use std::time::Duration;


use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::config::{Action, Config, ConfigError, InType, LoadedConfig, Matcher, NetworkKind, RoutingMode};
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
use crate::rules::{MatchInput, MatchStep, RuleMatch, RuleSet, Target};
use crate::smart_udp::{TftpRequest, UdpFlow};
use crate::sniff::{Inspection, Sniffer, TcpInspector};

use crate::provider::{BootstrapRouter, Preparation, ReloadCaches, Router};

mod forward_udp;
mod listener_marks;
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
    /// Per-direction copy buffer size in bytes.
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
            buffer_size: 16 * 1024,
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
    pub(crate) accepted: AtomicU64,
    active: AtomicU64,
    completed: AtomicU64,
    rejected: AtomicU64,
    failed: AtomicU64,
    pub(crate) bytes_up: Arc<AtomicU64>,
    pub(crate) bytes_down: Arc<AtomicU64>,
}

impl Counters {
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
    /// Pinned metadata `type`: `HTTP` or `Socks5`.
    pub kind: &'static str,
    pub network: &'static str,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub uid: Option<u32>,
    pub dscp: u8,
    pub inbound_name: String,
    pub inbound_user: Option<String>,
    pub special_rules: Option<Arc<str>>,
    pub rematch_name: Option<Arc<str>>,
    pub inbound_port: u16,
    pub chains: Vec<String>,
    pub smart_decision: Option<crate::smart_tcp::FlowDecision>,
    pub rule: String,
    pub rule_payload: String,
    pub start: std::time::SystemTime,
    pub upload: Arc<AtomicU64>,
    pub download: Arc<AtomicU64>,
    pub(crate) close: Arc<tokio::sync::Notify>,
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
    pub fn request_close(&self) {
        self.close.notify_one();
    }
}

/// Live connection registry (`/connections`, `DELETE /connections/:id`).
#[derive(Default)]
pub(crate) struct ConnectionRegistry {
    entries: Mutex<std::collections::BTreeMap<String, Arc<OpenConnection>>>,
}

impl ConnectionRegistry {
    pub fn register(self: &Arc<Self>, entry: OpenConnection) -> ConnectionGuard {
        let id = entry.id.clone();
        let entry = Arc::new(entry);
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id.clone(), entry);
        ConnectionGuard {
            registry: self.clone(),
            id,
        }
    }

    pub fn snapshot(&self) -> Vec<Arc<OpenConnection>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect()
    }

    pub fn close(&self, id: &str) -> bool {
        let entry = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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

    pub fn close_all(&self) -> usize {
        let entries = self.snapshot();
        for entry in &entries {
            entry.request_close();
        }
        entries.len()
    }

    fn remove(&self, id: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(id);
    }
}

/// Removes the entry when the session task ends for any reason.
pub(crate) struct ConnectionGuard {
    registry: Arc<ConnectionRegistry>,
    id: String,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.registry.remove(&self.id);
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
    mode: Arc<AtomicU8>,
    sniffing: Arc<AtomicBool>,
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
    /// `authentication` users for the mixed inbound (SOCKS5 RFC 1929 / HTTP 407).
    pub auth: InboundAuth,
    inbound_admission: Arc<RwLock<InboundAdmission>>,
}

fn current_mode(mode: &AtomicU8) -> RoutingMode {
    match mode.load(Ordering::Relaxed) {
        mode if mode == RoutingMode::Direct as u8 => RoutingMode::Direct,
        mode if mode == RoutingMode::Global as u8 => RoutingMode::Global,
        _ => RoutingMode::Rule,
    }
}

struct PreparedReload {
    next: Arc<RuntimeSnapshot>,
    caches: crate::provider::ReloadCaches,
    base_providers: Arc<crate::provider::RuleProviders>,
    base_cache_revision: u64,
}

struct StartupDownloads<'a> {
    handle: &'a tokio::runtime::Handle,
    stop: watch::Receiver<bool>,
    previous: Option<&'a GroupRegistry>,
}

impl RuntimeSnapshot {
    pub(crate) fn inbound_admission(&self) -> RwLockReadGuard<'_, InboundAdmission> {
        self.inbound_admission.read().unwrap_or_else(|error| error.into_inner())
    }

    /// Decide admission and the authentication exemption from the same policy.
    fn inbound_auth_exemption(&self, entry: &ExtraInbound, address: IpAddr) -> Option<bool> {
        if !entry.uses_global_admission() {
            return Some(false);
        }
        let address = address.to_canonical();
        let admission = self.inbound_admission();
        admission.allows(address).then(|| admission.skips_auth(address))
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
            mode: self.mode.clone(),
            sniffing: self.sniffing.clone(),
            process_mode: self.process_mode.clone(),
            rules: self.rules.clone(),
            geo_update: self.geo_update.clone(),
            providers: self.providers.clone(),
            groups: self.groups.clone(),
            tls: self.tls.clone(),
            dns: self.dns.clone(),
            hosts: self.hosts.clone(),
            auth: self.auth.clone(),
            inbound_admission: self.inbound_admission.clone(),
        }
    }

    pub fn listen_port(&self) -> u16 {
        self.config.listen.port()
    }

    pub(crate) fn provider_routing(&self) -> ProviderRouting {
        ProviderRouting {
            config: self.config.clone(),
            mode: self.mode.clone(),
            hosts: Arc::downgrade(&self.hosts),
            groups: Arc::downgrade(&self.groups),
            rules: Arc::downgrade(&self.rules),
            dns: self.dns.as_ref().map(Arc::downgrade),
        }
    }
}

/// The provider registry also belongs to the groups and rule set. A download
/// must not keep its owning profile alive after that profile is retired.
#[derive(Debug)]
pub(crate) struct ProviderRouting {
    pub(crate) config: Arc<Config>,
    mode: Arc<AtomicU8>,
    hosts: std::sync::Weak<HostsTable>,
    groups: std::sync::Weak<GroupRegistry>,
    rules: std::sync::Weak<RuleSet>,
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
            let rules = self.rules.upgrade().ok_or("provider route stopped")?;
            let policy = RuleDialPolicy {
                process_mode: FindProcessMode::Off,
                mode: current_mode(&self.mode), groups: &groups,
                rules: &rules, hosts: &hosts, dns: dns.as_ref(),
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
}

impl SessionContext {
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
        drop(self.active.take());
        if !next.tun.enable {
            self.config = None;
            return Ok(());
        }
        match crate::desktop_tun::DesktopTun::start_attached(&next, core, self.options.clone(), retained_rule.as_ref()) {
            Ok(device) => {
                self.active = Some(device);
                self.config = Some(next);
                Ok(())
            }
            Err(error) => {
                if let Some(old) = self.config.take() {
                    match crate::desktop_tun::DesktopTun::start_attached(&old, core, self.options.clone(), retained_rule.as_ref()) {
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
    pub lan_allowed_ips: Option<Vec<IpNet>>,
    pub lan_disallowed_ips: Option<Vec<IpNet>>,
    pub skip_auth_prefixes: Option<Vec<IpNet>>,
}

impl ControlCore {
    pub(crate) fn update_runtime<T>(&self, update: impl FnOnce(Arc<RuntimeSnapshot>) -> T) -> T {
        let _guard = self.reload_lock.lock().unwrap_or_else(|error| error.into_inner());
        update(self.runtime.snapshot())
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

    /// Validate `yaml` against the live generation and build a replacement.
    fn build_reload(&self, loaded: LoadedConfig) -> Result<PreparedReload, StartError> {
        let (current, handle, stop) = {
            let _guard = self.reload_lock.lock().unwrap_or_else(|error| error.into_inner());
            let handle = self.runtime_handle.lock().unwrap_or_else(|error| error.into_inner()).clone()
                .ok_or_else(|| StartError::Limits("listener runtime has stopped".into()))?;
            let stop = self.runtime.scheduler_stop.lock().unwrap_or_else(|error| error.into_inner())
                .as_ref().map(watch::Sender::subscribe)
                .ok_or_else(|| StartError::Limits("listener runtime has stopped".into()))?;
            (self.runtime.snapshot(), handle, stop)
        };
        if !loaded.config.controller.same_local_listeners(&current.config.controller) {
            return Err(StartError::Config(ConfigError::Unsupported(
                "external-controller-unix and external-controller-pipe cannot change on reload; restart the kernel"
                    .to_string(),
            )));
        }
        // Reload takes its compatible Fake-IP state from the actual live
        // generation at install time. A disk snapshot is only for cold start.
        let base_providers = current.providers.clone();
        let base_cache_revision = base_providers.lock_commits().revision;
        let (next, _, caches) = build_runtime(
            Arc::new(loaded.config),
            loaded.warnings,
            &self.geodata_dir,
            &self.base_dir,
            self.limits,
            &self.options,
            Preparation::Reload,
            Some(StartupDownloads { handle: &handle, stop, previous: Some(&current.groups) }),
        )?;
        Ok(PreparedReload { next, caches, base_providers, base_cache_revision })
    }

    /// Swap the live generation; the old one is released by its last session.
    fn install_reload(self: &Arc<Self>, prepared: PreparedReload) -> Result<(), StartError> {
        let PreparedReload { next, caches, base_providers, base_cache_revision } = prepared;
        let _guard = self.reload_lock.lock().unwrap_or_else(|error| error.into_inner());
        let current = self.runtime.snapshot();
        let handle = self.runtime_handle.lock()
            .unwrap_or_else(|error| error.into_inner()).clone();
        let handle = handle.ok_or_else(|| StartError::Limits("listener runtime has stopped".into()))?;
        if self.listener_updates.is_closed() {
            return Err(StartError::Limits("listener runtime has stopped".into()));
        }
        let _runtime = handle.enter();
        let next_context = self.session_for(next.clone());
        let previous_listeners = self.listener_updates.borrow().clone();
        let next_listeners = InboundListeners::prepare(next_context, previous_listeners.as_deref())?;
        let next_addr = next_listeners.listen_addr();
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
        let marks =
            listener_marks::PendingMarks::stage(previous_listeners.as_deref(), &next_listeners)?;
        self.apply_tun(next.config.clone(), false)?;
        marks.commit();
        drop(previous_listeners);
        if let Some(dns) = &next.dns {
            dns.install_fake_ip(
                current.dns.as_deref(),
                self.options.fake_ip_cache_path(&next.config),
            );
        } else if let Some(dns) = &current.dns {
            dns.retire_fake_ip(None);
        }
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
        installed_caches.commit();
        drop(provider_commit);
        self.replace_inbound_listeners(next_listeners);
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
        Ok(())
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
        })
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn packet_session(&self) -> Arc<SessionContext> {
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
            Some(Arc::new(current.with_config(next)))
        } else {
            None
        };
        let runtime = next.as_ref().unwrap_or(&current);
        let previous_listeners = if move_listener {
            self.listener_updates.borrow().clone()
        } else {
            None
        };
        let listeners = if move_listener {
            let _runtime = handle.enter();
            Some(InboundListeners::prepare(
                self.session_for(runtime.clone()),
                previous_listeners.as_deref(),
            )?)
        } else {
            None
        };
        {
            let marks = listeners
                .as_ref()
                .map(|next| listener_marks::PendingMarks::stage(previous_listeners.as_deref(), next))
                .transpose()?;
            if change_tun {
                self.apply_tun(runtime.config.clone(), true)?;
            }
            if let Some(marks) = marks {
                marks.commit();
            }
        }
        drop(previous_listeners);
        if let Some(enabled) = patch.ipv6 {
            runtime.groups.ipv6.set(enabled);
        }
        if let Some(enabled) = patch.tcp_concurrent {
            runtime.groups.egress.set_tcp_concurrent(enabled);
        }
        if patch.interface_name.is_some_and(|name| runtime.groups.egress.set_interface(name)) {
            runtime.groups.invalidate_idle_carriers();
            if let Some(dns) = &runtime.dns { dns.reset_network(); }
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
            runtime.set_mode(mode);
        }
        let admission_changed = {
            let mut admission = runtime.inbound_admission.write().unwrap_or_else(|error| error.into_inner());
            let InboundAdmission { allowed, denied, skip_auth } = &mut *admission;
            let mut changed = false;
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
        };
        if let Some(next) = next {
            self.runtime.replace(next);
        }
        if change_tun {
            self.controller_updates.send_modify(|_| {});
        }
        if let Some(listeners) = listeners {
            let mut identity = self.identity();
            identity.listen = listeners.listen_addr();
            self.replace_inbound_listeners(listeners);
            self.set_identity(identity);
        } else if admission_changed {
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
        let loaded = crate::config::load_profile_config(yaml, "<reload>")?;
        self.reload_loaded(loaded)
    }

    pub(crate) fn reload_loaded(
        self: &Arc<Self>,
        loaded: LoadedConfig,
    ) -> Result<Vec<String>, StartError> {
        let warnings = loaded.warnings.clone();
        let next = self.build_reload(loaded)?;
        self.install_reload(next)?;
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
        let loaded = crate::config::load_profile_config(yaml, "<inline>")?;
        let base_dir = geodata_dir.clone().unwrap_or_else(|| PathBuf::from("."));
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
        loaded: LoadedConfig,
        geodata_dir: Option<PathBuf>,
        base_dir: PathBuf,
        limits: Limits,
        options: &KernelOptions,
    ) -> Result<(Kernel, Vec<String>), StartError> {
        let supervisor_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("billow-kernel")
            .enable_all()
            .build()
            .map_err(|error| StartError::Limits(format!("supervisor runtime: {error}")))?;
        let runtime_handle = supervisor_runtime.handle().clone();
        let (scheduler_stop, scheduler_rx) = watch::channel(false);
        let built = build_runtime(
            Arc::new(loaded.config),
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
        let connections = Arc::new(ConnectionRegistry::default());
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
        let mut lifecycle = DesktopTunControl { options, active: None, config: None };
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
        let m = runtime.rules.evaluate(&Target::new(host, ip));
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
        self.control.runtime.snapshot().geo_update.retire();
        // Cancel routed provider requests before joining a local controller
        // whose worker may be waiting for one. Recheck the live scheduler below
        // once the controller can no longer install a concurrent reload.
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
            current.groups.retire_smart();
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
            dns.persist_fake_ip();
        }
        // A mux session holds a socket and background tasks created by this
        // engine; do not let a later engine in the same process reuse it.
        crate::outbound::sudoku::mux::close_all();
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
                bootstrap.groups.inherit_selections(previous);
            }
            let router = Router::new(&bootstrap, downloads.handle.clone(), downloads.stop.clone());
            Ok::<_, String>((router, bootstrap, caches))
        });
        route.as_ref().map(|(router, ..)| router).map_err(Clone::clone)
    };
    let router = downloads.is_some().then_some(&router as &BootstrapRouter<'_>);
    let (prepared, mut caches) = crate::provider::prepare_for(&config, base_dir, &tls, mode, router)?;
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
        Arc::new(prepared.egress.in_thread(|| crate::geodata::Geodata::load_resources(
            dir,
            crate::provider::geodata_source(&config),
            !requirements.geosite_keys.is_empty(),
            requirements.geoip,
            requirements.asn,
            &requirements.geosite_keys,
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
    let snapshot = Arc::new(RuntimeSnapshot {
        geo_update,
        inbound_admission: Arc::new(RwLock::new(config.inbound_admission.clone())),
        sniffing: Arc::new(AtomicBool::new(config.sniffer.enabled)),
        auth: InboundAuth {
            users: config.inbound_users.clone(),
        },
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

/// Supervisor thread: owns the long-lived runtime (listener, accept loop,
/// session tasks) and drops it only after every session has been joined.
struct InboundListeners {
    context: Arc<SessionContext>,
    tcp: Vec<(Arc<InboundSocket<TcpListener>>, Arc<ExtraInbound>)>,
    udp: Vec<forward_udp::Listener>,
}

impl InboundListeners {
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
        authenticated: &InboundAuth,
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
        let skip_auth = runtime.inbound_auth_exemption(entry, peer.ip()).ok_or(SessionOutcome::Rejected)?;
        let required = entry.auth.as_ref().unwrap_or(&runtime.auth);
        if !skip_auth && required.is_enabled() && required != authenticated {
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
            let bind = || {
                #[cfg(target_os = "linux")]
                if entry.kind.is_transparent() {
                    return transparent::bind_tcp(addr, entry.kind == InboundKind::Tproxy);
                }
                TcpListener::from_std(crate::inbound_tcp::bind(
                    addr, entry.routing_mark, config.inbound_tcp,
                )?)
            };
            bind()
                .map(InboundSocket::new)
                .map(Arc::new)
                .map_err(|source| StartError::Bind { addr, source: Arc::new(source) })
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
                if entry.udp && entry.kind != InboundKind::Http {
                    let addr = tcp.as_ref().map(|socket| socket.local_addr().expect("bound listener")).unwrap_or(entry.addr);
                    match bind_udp(&entry, addr) {
                        Ok(socket) => udp.push(forward_udp::Listener { socket, entry: entry.clone() }),
                        // TCP port zero can choose a port already occupied on UDP.
                        // Drop this attempt and let the OS select another pair.
                        Err(StartError::Bind { source, .. }) if entry.addr.port() == 0 && tcp.is_some()
                            && source.kind() == io::ErrorKind::AddrInUse && retries < 8 => {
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
        Ok(Self { context, tcp: tcp_listeners, udp })
    }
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
                let Some(skip_auth) = session.runtime.inbound_auth_exemption(&entry, peer.ip()) else {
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
                            serve(stream, peer, session_id, session, stop.clone(), entry, listener_addr, skip_auth, listener_updates.clone()),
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
                    Ok((stream, peer, entry.clone(), bound))
                }));
            }
        }
        std::task::Poll::Pending
    }).await
}

async fn serve(
    mut stream: TcpStream,
    peer: SocketAddr,
    id: u64,
    context: Arc<SessionContext>,
    mut stop: watch::Receiver<bool>,
    entry: Arc<ExtraInbound>,
    listener_addr: SocketAddr,
    skip_auth: bool,
    listeners: watch::Receiver<Option<Arc<InboundListeners>>>,
) {
    #[cfg(target_os = "linux")]
    let peer = if entry.kind.is_transparent() { transparent::canonical_addr(peer) } else { peer };
    let no_auth = InboundAuth::none();
    let configured_auth = entry.auth.as_ref().unwrap_or(&context.runtime.auth);
    let auth = if skip_auth {
        &no_auth
    } else {
        configured_auth
    };
    // `DELETE /connections/:id` notifies this future, which drops the client
    // and upstream sockets exactly like a kernel stop does.
    let closed = Arc::new(tokio::sync::Notify::new());
    let session = async {
        let kind = &entry.kind;
        let request = match kind {
            InboundKind::Forward { host, port } => Ok(forward_request(host.clone(), *port)),
            #[cfg(target_os = "linux")]
            InboundKind::Redir | InboundKind::Tproxy => {
                match transparent::tcp_target(&stream, listener_addr, *kind == InboundKind::Tproxy) {
                    Ok(target) => Ok(forward_request(target.ip().to_string(), target.port())),
                    Err(err) => {
                        debug!(session = id, %peer, %err, "transparent TCP destination unavailable");
                        return Err(SessionOutcome::Failed);
                    }
                }
            }
            _ => tokio::time::timeout(
                context.limits.handshake_timeout,
                inbound::accept_filtered_request(
                    &mut stream, auth, *kind != InboundKind::Http, *kind != InboundKind::Socks,
                ),
            ).await.unwrap_or(Err(HandshakeError::TooLarge)),
        };
        serve_request(stream, peer, id, request, &context, &closed, auth, &entry, listener_addr, listeners).await
    };
    let outcome = tokio::select! {
        biased;
        _ = stop.changed() => {
            debug!(session = id, "stopped with the kernel");
            None
        }
        _ = closed.notified() => {
            debug!(session = id, "closed by the control API");
            None
        }
        outcome = session => Some(outcome),
    };
    let Some(outcome) = outcome else {
        context.counters.active.fetch_sub(1, Ordering::Relaxed);
        return;
    };
    let counters = &context.counters;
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
                    let hops = self.groups()?.proxy_chain(&proxy, NetworkKind::Udp).map_err(io::Error::other)?;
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
                mode: current_mode(&self.mode), groups: &groups,
                rules: &self.rules, hosts: &self.hosts, dns: Some(&dns),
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
                    let chain = self.groups()?.proxy_chain(&proxy, NetworkKind::Tcp).map_err(io::Error::other)?;
                    if chain.iter().any(|hop| matches!(hop.protocol, Protocol::Dns)) {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "DNS upstream route points to the local DNS relay"));
                    }
                    let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                    let host = match &proxy.protocol {
                        Protocol::Direct | Protocol::Masque(_) | Protocol::Wireguard(_)
                        | Protocol::OpenVpn(_) | Protocol::Tailscale(_) | Protocol::Zerotier(_)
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
pub(crate) async fn rule_dial_plan(
    context: &SessionContext,
    target: &mut Target,
    cached_owner: Option<&Owner>,
) -> (RuleMatch, Result<DialPlan, GroupError>) {
    let runtime = &context.runtime;
    RuleDialPolicy {
        process_mode: runtime.process_mode.get(),
        mode: runtime.mode(), groups: &runtime.groups,
        rules: &runtime.rules, hosts: &runtime.hosts, dns: runtime.dns.as_ref(),
    }.evaluate(target, cached_owner).await
}

struct RuleDialPolicy<'a> {
    process_mode: FindProcessMode,
    mode: RoutingMode,
    groups: &'a GroupRegistry,
    rules: &'a RuleSet,
    hosts: &'a HostsTable,
    dns: Option<&'a Arc<DnsService>>,
}

impl RuleDialPolicy<'_> {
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

    async fn evaluate(&self, target: &mut Target, cached_owner: Option<&Owner>) -> (RuleMatch, Result<DialPlan, GroupError>) {
        let process_mode = self.process_mode;
        let process_available = crate::process::available();
        let groups = self.groups;
        if process_available && process_mode == FindProcessMode::Always && !target.process_checked {
            lookup_process(target, cached_owner).await;
        }
        let action = match self.mode {
            RoutingMode::Rule => None,
            RoutingMode::Direct => Some(Action::Direct),
            RoutingMode::Global => Some(groups.group_index("GLOBAL").map_or(Action::Direct, Action::Group)),
        };
        if let Some(action) = action {
            // Pinned global mode dials the selected adapter directly. Rule-mode
            // UDP group restrictions are applied when a rule picks the group.
            return (forced_action(action), groups.resolve_dial_plan(action, target, true, false));
        }

        // Pinned `resolveMetadata` applies a hosts entry to `DstIP` before the
        // first rule runs, independently of `no-resolve`.
        if target.ip.is_none() && !target.host.is_empty() {
            let hosted = self.hosts.lookup_ips(&target.host);
            if let Some(ip) = hosted.iter().find(|ip| ip.is_ipv4()).or_else(|| hosted.first()) {
                target.ip = Some(*ip);
            }
        }
        let mut input = MatchInput::default();
        let mut start = 0;
        let mut rematched: Vec<Arc<Proxy>> = Vec::new();
        let udp = target.network == Some(NetworkKind::Udp);
        let mut skipped_smart = None;
        loop {
            let find_process = process_available && process_mode == FindProcessMode::Strict && !target.process_checked;
            match self.rules.evaluate_with_process(target, input, start, find_process, Some(groups)) {
                MatchStep::Matched(found) => {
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
                        result => return (found, result),
                    }
                }
                MatchStep::Fallthrough => {
                    return skipped_smart.unwrap_or_else(|| (
                        RuleSet::fallthrough_match(),
                        groups.resolve_dial_plan(Action::Direct, target, true, udp),
                    ));
                }
                MatchStep::NeedProcess => lookup_process(target, cached_owner).await,
                MatchStep::NeedResolve => {
                    let host = target.host.clone();
                    input.ip = self.resolve_for_rules(&host).await;
                    input.resolved = true;
                    if let Some(ip) = input.ip {
                        target.ip = Some(ip);
                    }
                }
            }
        }
    }
}

async fn lookup_process(target: &mut Target, cached_owner: Option<&Owner>) {
    target.process_checked = true;
    let owner = match cached_owner {
        Some(owner) => Some(owner.clone()),
        None => crate::process::find(target.network, target.source_ip, target.source_port, target.process_peer).await,
    };
    if let Some(owner) = owner {
        target.process_name = owner.name;
        target.process_path = owner.path;
        target.uid = owner.uid;
    }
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
/// `resolveIPWithResolver`). Used by TrustTunnel and by Mieru's pinned UDP
/// outbound, which resolves the destination before opening the association.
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

/// The `dialer-proxy` chain of `proxy`, starting with the proxy itself. The
/// loader has already rejected unknown references and cycles.
/// Pinned `RuleType().String()` for one matcher (`/rules` `type`).
pub(crate) fn rule_type_name(matcher: &Matcher) -> String {
    let text = matcher.to_string();
    let kind = text.split(',').next().unwrap_or_default();
    match kind {
        "DOMAIN" => "Domain",
        "DOMAIN-SUFFIX" => "DomainSuffix",
        "DOMAIN-KEYWORD" => "DomainKeyword",
        "DOMAIN-REGEX" => "DomainRegex",
        "DOMAIN-WILDCARD" => "DomainWildcard",
        "GEOSITE" => "GeoSite",
        "GEOIP" => "GeoIP",
        "SRC-GEOIP" => "SrcGeoIP",
        "IP-ASN" => "IPASN",
        "SRC-IP-ASN" => "SrcIPASN",
        "IP-CIDR" => "IPCIDR",
        "SRC-IP-CIDR" => "SrcIPCIDR",
        "IP-SUFFIX" => "IPSuffix",
        "SRC-IP-SUFFIX" => "SrcIPSuffix",
        "SRC-PORT" => "SrcPort",
        "DST-PORT" => "DstPort",
        "IN-PORT" => "InPort",
        "IN-TYPE" => "InType",
        "IN-NAME" => "InName",
        "IN-USER" => "InUser",
        "REMATCH-NAME" => "RematchName",
        "UID" => "Uid",
        "PROCESS-NAME" => "ProcessName",
        "PROCESS-PATH" => "ProcessPath",
        "PROCESS-NAME-REGEX" => "ProcessNameRegex",
        "PROCESS-PATH-REGEX" => "ProcessPathRegex",
        "PROCESS-NAME-WILDCARD" => "ProcessNameWildcard",
        "PROCESS-PATH-WILDCARD" => "ProcessPathWildcard",
        "NETWORK" => "Network",
        "MATCH" => "Match",
        "RULE-SET" => "RuleSet",
        "SUB-RULE" => "SubRules",
        "AND" => "AND",
        "OR" => "OR",
        "NOT" => "NOT",
        other => other,
    }
    .to_string()
}

/// Pinned `Rule.Payload()`: the matcher text without its type and trailing
/// `no-resolve`/`src` options.
pub(crate) fn rule_payload_text(matcher: &Matcher) -> String {
    let text = matcher.to_string();
    let Some((_, rest)) = text.split_once(',') else {
        return String::new();
    };
    let options = ["no-resolve", "src", "no-resolve,src", "src,no-resolve"];
    let mut payload = rest;
    for option in options {
        if let Some(stripped) = payload.strip_suffix(&format!(",{option}")) {
            payload = stripped;
            break;
        }
    }
    payload.to_string()
}

/// Observe an aborted inbound without consuming pipelined application bytes.
/// A client that only finishes its upload can still receive the entire response.
async fn client_aborted(client: &TcpStream) {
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
    client: &mut TcpStream,
    sniffer: &Sniffer,
    rules: &RuleSet,
    port: u16,
    dial_deadline: tokio::time::Instant,
) -> io::Result<(Vec<u8>, Inspection)> {
    // A client that waits for the server can still connect after the sniff
    // deadline. Once data arrives, allow a fresh window for fragmented headers.
    const WAIT: Duration = Duration::from_secs(1);
    let mut deadline = dial_deadline.min(tokio::time::Instant::now() + WAIT);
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
        match sniffer.inspect_tcp_prefix(&prefix, port, rules, &mut inspector) {
            Inspection::NeedMore => {
                if first {
                    deadline = dial_deadline.min(tokio::time::Instant::now() + WAIT);
                }
            }
            inspection => return Ok((prefix, inspection)),
        }
    }
}

async fn reply_route_failure(client: &mut TcpStream, protocol: inbound::Protocol, replied: bool, code: u8) {
    if replied {
        let _ = client.shutdown().await;
    } else {
        inbound::reply_failure(client, protocol, code).await;
    }
}

async fn serve_request(
    mut client: TcpStream,
    peer: SocketAddr,
    id: u64,
    request: Result<inbound::Request, HandshakeError>,
    context: &SessionContext,
    closed: &Arc<tokio::sync::Notify>,
    auth: &InboundAuth,
    entry: &ExtraInbound,
    listener_addr: SocketAddr,
    listeners: watch::Receiver<Option<Arc<InboundListeners>>>,
) -> Result<(), SessionOutcome> {
    let limits = context.limits;
    let counters = &context.counters;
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
        return serve_udp_associate(client, peer, id, context, entry, auth, listeners).await;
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
    if context.runtime.sniffing()
        && sniffer.wants_tcp(mapped_host, peer.ip(), mapped_ip, request.port, dns_mapped, rules)
    {
        if let Some(forward) = &request.http_forward {
            inspection = sniffer.inspect_tcp(forward.head.as_bytes(), request.port, rules);
        } else {
            // Explicit CONNECT clients send application data after the proxy reply.
            // As with SOCKS4, any subsequent route failure closes the tunnel.
            if matches!(protocol, inbound::Protocol::Socks5 | inbound::Protocol::HttpConnect) {
                inbound::reply_success(&mut client, &request).await.map_err(|_| SessionOutcome::Failed)?;
                replied = true;
            }
            (prefix, inspection) = read_sniff_prefix(&mut client, sniffer, rules, request.port, deadline)
                .await.map_err(|_| SessionOutcome::Failed)?;
        }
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
        .with_process_peer(client.local_addr().ok())
        .with_inbound(
            inbound_port,
            match protocol {
                inbound::Protocol::Socks4 => InType::Socks4,
                inbound::Protocol::Socks5 => InType::Socks5,
                inbound::Protocol::HttpConnect => InType::Https,
                inbound::Protocol::HttpForward => InType::Http,
                inbound::Protocol::Forward => match entry.kind {
                    InboundKind::Redir => InType::Redir,
                    InboundKind::Tproxy => InType::Tproxy,
                    _ => InType::Tunnel,
                },
            },
        );
    target.in_name = entry.route_name.clone();
    target.in_user = request.auth_user.take();
    target.special_rules = entry.rule.clone();
    let resolve = async {
        match entry.proxy {
            // A listener with an explicit proxy bypasses rule and process lookup.
            Some(action) => (forced_action(action), context.runtime.groups.resolve_dial_plan(action, &target, true, false)),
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
    let rule_kind = rule_type_name(&decision.rule.matcher);
    let rule_payload = rule_payload_text(&decision.rule.matcher);
    let smart = !plan.primary.smart.is_empty();
    let dialed = tokio::select! {
        biased;
        _ = client_aborted(&client), if smart => {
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
    let body_len = if let Some(forward) = request.http_forward {
        if upstream.write_all(forward.head.as_bytes()).await.is_err() {
            inbound::reply_failure(&mut client, protocol, 0x01).await;
            return Err(SessionOutcome::Failed);
        }
        let written = forward.head.len() as u64;
        upload.store(written, Ordering::Relaxed);
        counters.bytes_up.fetch_add(written, Ordering::Relaxed);
        if forward.expect_continue
            && forward.body_len > 0
            && client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err()
        {
            return Err(SessionOutcome::Failed);
        }
        Some(forward.body_len)
    } else {
        None
    };
    let _connection = context.connections.register(OpenConnection {
        id: uuid::Uuid::new_v4().to_string(),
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
            inbound::Protocol::Forward => match entry.kind {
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
    });

    let relayed = relay(
        client,
        upstream,
        prefix,
        body_len,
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
    mut client: TcpStream,
    peer: SocketAddr,
    id: u64,
    context: &SessionContext,
    entry: &ExtraInbound,
    authenticated: &InboundAuth,
    mut listeners: watch::Receiver<Option<Arc<InboundListeners>>>,
) -> Result<(), SessionOutcome> {
    let local = client.local_addr().map_err(|_| SessionOutcome::Failed)?;
    let relay = match forward_udp::bind(
        SocketAddr::new(local.ip(), 0),
        &entry.kind,
        entry.routing_mark,
    ) {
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

enum UdpSource {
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
    thread_local! {
        static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }
    SCRATCH.with_borrow_mut(|scratch| {
        scratch.resize(outbound::udp::MAX_DATAGRAM, 0);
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
            Self::Socks { peer, .. } | Self::Listener { peer, .. } => *peer,
            Self::Pinned { route, .. } => route.peer,
        }
    }

    fn datagram(&self, bytes: &[u8]) -> Option<outbound::udp::Datagram> {
        match self {
            Self::Socks { .. } | Self::Listener { fixed_target: None, .. } => outbound::udp::parse_datagram(bytes),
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
            Self::Socks { .. } => None,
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

    /// Stream-backed adapters use None for EOF. Datagram adapters can use
    /// None for a malformed individual packet and handle that separately.
    fn stream_ended<T>(&self, received: &io::Result<Option<T>>) -> bool {
        match received {
            Ok(Some(_)) => return false,
            Ok(None) => self.transport_closed(),
            Err(error) => self.transport_error(error, UdpFlow::read_failed),
        }
        true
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
    ) {
        let mut reply_from = from;
        let (relay, socks) = match self {
            Self::Socks { relay, .. } => (relay, true),
            Self::Listener { relay, fixed_target, .. } => (relay, fixed_target.is_none()),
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
                route
                    .download
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                (&route.relay, route.socks)
            }
        };
        counters
            .bytes_down
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        if let Some(source) = self.original_destination() {
            if let Err(err) = transparent::udp_reply(source, peer, payload).await {
                debug!(%source, %peer, %err, "transparent UDP reply failed");
            }
            return;
        }
        if socks {
            let mut reply = outbound::udp::reply_header(reply_from);
            reply.extend_from_slice(payload);
            let _ = relay.send_to(&reply, peer).await;
        } else {
            let _ = relay.send_to(payload, peer).await;
        }
    }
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
    relay: Arc<InboundSocket<UdpSocket>>,
    socks: bool,
    peer: SocketAddr,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
}

#[derive(Clone)]
enum PinnedUdpSelection {
    Fixed(Arc<DialCandidate>),
    Smart(UdpFlow),
}

impl PinnedUdpSelection {
    fn candidate(&self) -> &DialCandidate {
        match self {
            Self::Fixed(candidate) => candidate,
            Self::Smart(flow) => flow.candidate(),
        }
    }

    fn smart(&self) -> Option<&UdpFlow> {
        match self {
            Self::Fixed(_) => None,
            Self::Smart(flow) => Some(flow),
        }
    }

    fn is_current(&self) -> bool {
        self.smart().is_none_or(UdpFlow::is_current)
    }

    fn end(&self) {
        if let Some(flow) = self.smart() { flow.end(); }
    }
}

struct PinnedUdpBudget {
    tasks: Arc<tokio::sync::Semaphore>,
    bytes: Arc<tokio::sync::Semaphore>,
}

struct PinnedUdpPacket {
    transfer: Option<outbound::Target>,
    payload: Vec<u8>,
    _capacity: tokio::sync::OwnedSemaphorePermit,
}

impl PinnedUdpPacket {
    fn reserve(payload: &[u8], transfer: Option<&outbound::Target>, budget: &Arc<tokio::sync::Semaphore>) -> Option<Self> {
        let permit = budget
            .clone()
            .try_acquire_many_owned(payload.len().max(1) as u32)
            .ok()?;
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
    action: Action,
    transfers: Arc<Mutex<TftpTransfers>>,
    queue: tokio::sync::mpsc::Sender<PinnedUdpPacket>,
    bytes: Arc<tokio::sync::Semaphore>,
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
        match self.queue.try_reserve() {
            Ok(slot) => {
                if let Some(packet) = PinnedUdpPacket::reserve(payload, transfer, &self.bytes) {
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

fn start_pinned_udp(
    source: &UdpSource,
    context: &SessionContext,
    id: u64,
    peer: SocketAddr,
    original: outbound::Target,
    host: String,
    ip: Option<IpAddr>,
    target: Target,
    decision: RuleMatch,
    candidate: DialCandidate,
    payload: &[u8],
    rewrite: bool,
) -> Option<PinnedUdpTask> {
    let budget = context
        .counters
        .pinned_udp_budget
        .get_or_init(|| PinnedUdpBudget {
            tasks: Arc::new(tokio::sync::Semaphore::new(context.limits.max_sessions)),
            // Match the bounded UDP payload queue used by the forwarding listener.
            bytes: Arc::new(tokio::sync::Semaphore::new(1024 * 1024)),
        });
    let slot = budget.tasks.clone().try_acquire_owned().ok()?;
    let packet = PinnedUdpPacket::reserve(payload, None, &budget.bytes)?;
    let (relay, socks) = match source {
        UdpSource::Socks { relay, .. } => (relay.clone(), true),
        UdpSource::Listener { relay, fixed_target, .. } => (relay.clone(), fixed_target.is_none()),
        UdpSource::Pinned { .. } => return None,
    };
    let mut chains = vec![candidate.leaf.clone()];
    chains.extend(candidate.path.iter().rev().cloned());
    let flow = if candidate.smart.is_empty() {
        PinnedUdpSelection::Fixed(Arc::new(candidate))
    } else {
        PinnedUdpSelection::Smart(UdpFlow::new(context.runtime.groups.clone(), candidate, original.port)?)
    };
    let close = Arc::new(tokio::sync::Notify::new());
    let upload = Arc::new(AtomicU64::new(0));
    let download = Arc::new(AtomicU64::new(0));
    let inbound_port = target.in_port;
    let connection = context.connections.register(OpenConnection {
        id: uuid::Uuid::new_v4().to_string(),
        host: host.clone(),
        sniffed_dns_mode: context.runtime.sniffed_dns_mode(&target),
        sniffed_host: target.sniffed_host.clone(),
        destination_ip: ip,
        destination_port: original.port,
        source_ip: peer.ip(),
        source_port: peer.port(),
        kind: if socks { "Socks5" } else if source.original_destination().is_some() { "TProxy" } else { "Tunnel" },
        network: "udp",
        inbound_name: target.inbound_name().to_owned(),
        special_rules: target.special_rules,
        inbound_user: target.in_user,
        rematch_name: target.rematch_name,
        process_name: target.process_name,
        process_path: target.process_path,
        uid: target.uid,
        dscp: target.dscp,
        inbound_port,
        chains,
        smart_decision: flow.smart().map(UdpFlow::decision),
        rule: rule_type_name(&decision.rule.matcher),
        rule_payload: rule_payload_text(&decision.rule.matcher),
        start: std::time::SystemTime::now(),
        upload: upload.clone(),
        download: download.clone(),
        close: close.clone(),
    });
    let last_reply = Arc::new(Mutex::new(None));
    let transfers = Arc::new(Mutex::new(TftpTransfers::new(context.limits.udp_idle_timeout)));
    let route = PinnedUdpRoute {
        rewrite,
        restore_source: rewrite && original.host.parse::<IpAddr>().is_ok(),
        original,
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
    let capacity = 8 + target.sniffed_host.as_ref().map_or(0, |_| udp_sniff::MAX_FLOW_DATAGRAMS);
    let (queue, receiver) = tokio::sync::mpsc::channel(capacity);
    queue.try_send(packet).ok()?;
    let pump = run_pinned_udp(
        UdpSource::Pinned {
            route: Box::new(route),
            queue: receiver,
        },
        context.clone(),
        id,
        inbound_port,
        close,
        connection,
        slot,
    );
    // Tokio task-local dial settings do not cross a spawn boundary.
    let config = &context.runtime.config;
    let task = tokio::spawn(context.runtime.groups.egress.scope(outbound::with_tcp_keepalive(
        config.tcp_keepalive,
        outbound::with_dial_ipv6(
            context.runtime.groups.ipv6.clone(),
            outbound::with_direct_hosts(context.runtime.hosts.clone(), pump),
        ),
    )));
    Some(PinnedUdpTask {
        action: decision.action,
        transfers,
        queue,
        bytes: budget.bytes.clone(),
        abort: task.abort_handle(),
        last_reply,
        flow,
    })
}

fn run_pinned_udp(
    mut source: UdpSource,
    context: SessionContext,
    id: u64,
    inbound_port: u16,
    close: Arc<tokio::sync::Notify>,
    connection: ConnectionGuard,
    slot: tokio::sync::OwnedSemaphorePermit,
) -> crate::dns::BoxFuture<'static, ()> {
    Box::pin(async move {
        let (_connection, _slot) = (connection, slot);
        let mut client_state = UdpClientState::new(context.limits.udp_idle_timeout);
        tokio::select! {
            biased;
            _ = close.notified() => {}
            _ = route_udp(None, &mut source, id, &context, inbound_port, None, &mut client_state) => {}
        }
        if let Some(route) = source.pinned() {
            route.flow.end();
        }
    })
}

struct UdpClientState {
    endpoint: Option<SocketAddr>,
    idle_deadline: tokio::time::Instant,
}

impl UdpClientState {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            endpoint: None,
            idle_deadline: tokio::time::Instant::now() + idle_timeout,
        }
    }
}

async fn route_udp(
    client: Option<&mut TcpStream>,
    source: &mut UdpSource,
    id: u64,
    context: &SessionContext,
    inbound_port: u16,
    entry: Option<&ExtraInbound>,
    client_state: &mut UdpClientState,
) -> Result<(), SessionOutcome> {
    let route = Box::pin(serve_udp_associate_inner(
        client,
        source,
        id,
        context,
        inbound_port,
        entry,
        client_state,
    ));
    match context.runtime.dns.clone() {
        Some(dns) => outbound::with_proxy_dns(dns, route).await,
        None => route.await,
    }
}

/// One UDP association with a writer and a reader task.
struct UotEntry {
    id: u64,
    proxy_id: u64,
    writer: outbound::udp::UotWriter,
    abort: tokio::task::AbortHandle,
}

impl Drop for UotEntry {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

fn forced_action(action: Action) -> RuleMatch {
    let mut decision = RuleSet::fallthrough_match();
    decision.action = action;
    decision.rule.action = action;
    decision
}

fn install_uot(
    map: &mut HashMap<outbound::udp::UotKey, UotEntry>,
    next_id: &mut u64,
    events: &tokio::sync::mpsc::Sender<outbound::udp::UotEvent>,
    key: outbound::udp::UotKey,
    proxy_id: u64,
    reader: outbound::udp::UotReader,
    writer: outbound::udp::UotWriter,
) {
    let assoc_id = *next_id;
    *next_id = next_id.wrapping_add(1);
    let abort = outbound::udp::spawn_uot_reader(reader, key.clone(), assoc_id, events.clone());
    map.insert(
        key,
        UotEntry {
            id: assoc_id,
            proxy_id,
            writer,
            abort,
        },
    );
}

/// Send on an existing association; a failed write retires it so
/// the next datagram opens a fresh one instead of losing traffic silently.
async fn send_on_uot(
    map: &mut HashMap<outbound::udp::UotKey, UotEntry>,
    key: &outbound::udp::UotKey,
    target: &outbound::Target,
    payload: &[u8],
) -> io::Result<()> {
    let result = match map.get_mut(key) {
        Some(entry) => entry.writer.send(target, payload).await,
        None => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no association for this destination",
        )),
    };
    if result.is_err() {
        map.remove(key);
    }
    result
}

struct DirectUdpSocket {
    socket: UdpSocket,
    ipv4: bool,
    proxy: Option<Arc<crate::proxies::Proxy>>,
    peer: Option<SocketAddr>,
}

async fn serve_udp_associate_inner(
    mut client: Option<&mut TcpStream>,
    udp: &mut UdpSource,
    id: u64,
    context: &SessionContext,
    inbound_port: u16,
    entry: Option<&ExtraInbound>,
    client_state: &mut UdpClientState,
) -> Result<(), SessionOutcome> {
    let limits = context.limits;
    let counters = &context.counters;
    let peer = udp.peer();
    let relay_addr = match udp {
        UdpSource::Socks { relay, .. } => relay.local_addr().ok(),
        UdpSource::Listener { relay, .. } => relay.local_addr().ok(),
        UdpSource::Pinned { route, .. } => route.relay.local_addr().ok(),
    };
    let forwarding = matches!(udp, UdpSource::Listener { fixed_target: Some(_), .. });
    let in_type = if udp.original_destination().is_some() {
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
    macro_rules! resolve_chain {
        ($proxy:ident, $failed:ident) => {{
            match context.runtime.groups.proxy_chain(&$proxy, NetworkKind::Udp) {
                Ok(chain) => chain,
                Err(error) => {
                    warn!(session = id, proxy = %$proxy.name, "UDP dialer-proxy: {error}");
                    $failed = true;
                    continue;
                }
            }
        }};
    }

    let mut association_proxies: std::collections::HashMap<
        &'static str,
        Arc<crate::proxies::Proxy>,
    > = Default::default();
    macro_rules! reset_on_proxy_change {
        ($association:ident, $proxy:ident) => {
            if association_proxies.get($proxy.type_name()) != Some(&$proxy) {
                $association = None;
                association_proxies.insert($proxy.type_name(), $proxy.clone());
            }
        };
    }

    let mut client_udp = client_state.endpoint;
    // Loopback and remote datagrams use separate sockets because only the
    // remote socket may be bound to an outbound interface.
    let mut direct: [Option<DirectUdpSocket>; 2] = [None, None];
    let mut socks5: Option<outbound::socks5::Socks5Udp> = None;
    let mut ss: Option<outbound::udp::SsUdp> = None;
    let mut vless: Option<outbound::udp::StreamRelay> = None;
    let mut vmess: Option<outbound::udp::VmessUdp> = None;
    let mut trojan: Option<outbound::udp::TrojanUdp> = None;
    let mut ssr: Option<outbound::udp::SsrUdp> = None;
    let mut gost: Option<outbound::gost_relay::GostRelayUdp> = None;
    let mut gost_target: Option<outbound::Target> = None;
    let mut trusttunnel: Option<outbound::trusttunnel::TrustTunnelUdp> = None;
    let mut sudoku: Option<outbound::udp::SudokuUdp> = None;
    let mut snell: Option<(String, outbound::snell_v6::SnellUdp)> = None;
    let mut snell_buf: Option<Vec<u8>> = None;
    let mut snell_eof = false;
    let mut masque: Option<outbound::masque::MasqueUdpAssociation> = None;
    let mut shadowquic: Option<outbound::shadowquic::ShadowQuicUdp> = None;
    let mut hysteria: Option<outbound::udp::HysteriaUdp> = None;
    let mut hysteria2: Option<outbound::udp::Hysteria2Udp> = None;
    let mut tuic: Option<outbound::tuic::TuicUdp> = None;
    // WireGuard/OpenVPN UDP is terminated by the shared userspace L3 stack.
    // The stack owns one unconnected smoltcp UDP socket per association; the
    // association carries every destination of this client flow.
    let mut l3: Option<outbound::l3::L3UdpSocket> = None;
    // Stream-backed UDP associations share a relay event queue and each has a
    // reader task. Addressed UoT reuses one stream per proxy.
    let (uot_tx, mut uot_events) =
        tokio::sync::mpsc::channel::<outbound::udp::UotEvent>(32);
    let mut uot_map: HashMap<outbound::udp::UotKey, UotEntry> = HashMap::new();
    let mut uot_next_id: u64 = 0;
    let mut dns_queries: Option<JoinSet<(outbound::Target, Option<Vec<u8>>)>> = None;
    // One datagram buffer for the client, plus one reply buffer per transport
    // that is actually used: a direct-only association never allocates the ss
    // or trojan buffer.
    let mut client_buf = Vec::new();
    let mut direct_buf = Vec::new();
    let mut socks5_buf: Option<Vec<u8>> = None;
    let mut ss_buf: Option<Vec<u8>> = None;
    let mut vless_buf: Option<Vec<u8>> = None;
    let mut vmess_buf: Option<Vec<u8>> = None;
    let mut trojan_buf: Option<Vec<u8>> = None;
    let mut ssr_buf: Option<Vec<u8>> = None;
    let mut gost_buf: Option<Vec<u8>> = None;
    let mut trusttunnel_buf: Option<Vec<u8>> = None;
    let mut sudoku_buf: Option<Vec<u8>> = None;
    let mut masque_buf: Option<Vec<u8>> = None;
    let mut shadowquic_buf: Option<Vec<u8>> = None;
    let mut hysteria_buf: Option<Vec<u8>> = None;
    let mut hysteria2_buf: Option<Vec<u8>> = None;
    let mut tuic_buf: Option<Vec<u8>> = None;
    let mut l3_buf: Option<Vec<u8>> = None;
    let mut control_probe = [0u8; 1];
    let mut failed = false;

    // A transport that reported EOF/error is dropped outside the `select`, so
    // its branch cannot be polled again against a dead stream (which would spin
    // on an immediate EOF).
    let mut socks5_eof = false;
    let mut ss_eof = false;
    let mut vless_eof = false;
    let mut vmess_eof = false;
    let mut trojan_eof = false;
    let mut ssr_eof = false;
    let mut gost_eof = false;
    let mut trusttunnel_eof = false;
    let mut sudoku_eof = false;
    let mut masque_eof = false;
    let mut shadowquic_eof = false;
    let mut hysteria_eof = false;
    let mut hysteria2_eof = false;
    let mut tuic_eof = false;
    let mut l3_eof = false;

    let mut pinned_tasks: HashMap<outbound::Target, PinnedUdpTask> = HashMap::new();
    let mut sniffs = udp_sniff::Sniffs::default();
    // client_udp fixes the sender. Keep a bounded set of recently observed
    // destinations for interleaved datagrams; allocate only on actual lookup.
    let mut process_owners: Option<lru::LruCache<outbound::Target, OwnerObservation>> = None;
    'associate: loop {
        if let Some(route) = udp.pinned() {
            if !route.flow.is_current() {
                break;
            }
        }
        if socks5_eof {
            socks5 = None;
            socks5_buf = None;
            socks5_eof = false;
        }
        if ss_eof {
            ss = None;
            ss_buf = None;
            ss_eof = false;
        }
        if vless_eof {
            vless = None;
            vless_buf = None;
            vless_eof = false;
        }
        if vmess_eof {
            vmess = None;
            vmess_buf = None;
            vmess_eof = false;
        }
        if trojan_eof {
            trojan = None;
            trojan_buf = None;
            trojan_eof = false;
        }
        if ssr_eof {
            ssr = None;
            ssr_buf = None;
            ssr_eof = false;
        }
        if gost_eof {
            gost = None;
            gost_buf = None;
            gost_target = None;
            gost_eof = false;
        }
        if trusttunnel_eof {
            trusttunnel = None;
            trusttunnel_buf = None;
            trusttunnel_eof = false;
        }
        if snell_eof {
            snell = None;
            snell_buf = None;
            snell_eof = false;
        }
        if sudoku_eof {
            sudoku = None;
            sudoku_buf = None;
            sudoku_eof = false;
        }
        if masque_eof {
            masque = None;
            masque_buf = None;
            masque_eof = false;
        }
        if shadowquic_eof {
            shadowquic = None;
            shadowquic_buf = None;
            shadowquic_eof = false;
        }
        if hysteria_eof {
            hysteria = None;
            hysteria_buf = None;
            hysteria_eof = false;
        }
        if hysteria2_eof {
            hysteria2 = None;
            hysteria2_buf = None;
            hysteria2_eof = false;
        }
        if tuic_eof {
            tuic = None;
            tuic_buf = None;
            tuic_eof = false;
        }
        if l3_eof {
            l3 = None;
            l3_buf = None;
            l3_eof = false;
        }
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(client_state.idle_deadline) => {
                let newest_reply = udp.pinned().map(|route| &route.last_reply).into_iter()
                    .chain(pinned_tasks.values().map(|task| &task.last_reply))
                    .filter_map(|last| *last.lock().unwrap_or_else(|error| error.into_inner()))
                    .max();
                if let Some(next) = newest_reply.map(|at| at + limits.udp_idle_timeout) {
                    if next > tokio::time::Instant::now() {
                        client_state.idle_deadline = next;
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
                    Ok(_) => {}
                }
            }
            event = uot_events.recv() => {
                match event {
                    Some(outbound::udp::UotEvent::Datagram { from, payload }) => {
                        if let Some(client_udp) = client_udp {
                            udp.send_reply(&from, &payload, client_udp, counters).await;
                        }
                    }
                    Some(outbound::udp::UotEvent::Closed { key, id: assoc_id }) => {
                        if uot_map.get(&key).is_some_and(|entry| entry.id == assoc_id) {
                            uot_map.remove(&key);
                            udp.transport_closed();
                        }
                    }
                    None => {}
                }
            }
            reply = async { dns_queries.as_mut().unwrap().join_next().await },
                if dns_queries.as_ref().is_some_and(|queries| !queries.is_empty()) => {
                if let (Some(Ok((from, Some(answer)))), Some(peer)) = (reply, client_udp) {
                    udp.send_reply(&from, &answer, peer, counters).await;
                }
            }
            received = sniffs.recv(udp, &mut client_buf) => {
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
                let (host, ip, proxy) = if let Some(route) = udp.pinned() {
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
                    (host, ip, proxy)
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
                        .with_source(source.ip(), source.port())
                        .with_process_peer(relay_addr)
                        .with_inbound(inbound_port, in_type);
                    if let Some(name) = sniffed {
                        udp_target.apply_sniffed_host(name.host.clone(), false);
                    }
                    udp_target.in_name = in_name.clone();
                    udp_target.special_rules = entry.and_then(|entry| entry.rule.clone());
                    if let UdpSource::Listener { dscp, .. } = udp {
                        udp_target.dscp = dscp.unwrap_or_default();
                    }
                    let cached = process_owners.as_mut()
                        .and_then(|owners| owners.get(&datagram.target))
                        .and_then(OwnerObservation::recent);
                    let (decision, selected) = match forced_proxy {
                        Some(action) => (
                            forced_action(action),
                            context.runtime.groups.resolve_dial_plan(action, &udp_target, true, true),
                        ),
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
                            debug!(session = id, target = %datagram.target.host, "UDP group resolution failed: {error}");
                            failed = true;
                            continue;
                        }
                    };
                    let candidate = selected.primary;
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
                        let queries = dns_queries.get_or_insert_with(JoinSet::new);
                        if queries.len() >= 8 {
                            continue;
                        }
                        let slots = counters.udp_dns_slots.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(64)));
                        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                        let dns = context.current_dns();
                        let query = payload.to_vec();
                        let destination = datagram.target;
                        counters.bytes_up.fetch_add(query.len() as u64, Ordering::Relaxed);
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
                    if sniffed.is_some() || !candidate.smart.is_empty() || in_type == InType::Tproxy {
                        pinned_tasks.retain(|_, task| !task.queue.is_closed() && task.flow.is_current());
                        let rewrite = sniffed.is_some_and(|name| name.rewrite);
                        if let Some(task) = start_pinned_udp(udp, context, id, source, datagram.target.clone(), host, ip, udp_target, decision, candidate, payload, rewrite) {
                            pinned_tasks.insert(datagram.target, task);
                        }
                        continue;
                    }
                    (host, ip, proxy)
                };
                let dial_host = if host.is_empty() {
                    ip.map(|ip| ip.to_string()).unwrap_or_default()
                } else {
                    host.clone()
                };
                let outgoing = outbound::Target {
                    host: dial_host,
                    port: datagram.target.port,
                };
                let framed_target = if udp.pinned().is_some_and(|route| route.rewrite) {
                    &outgoing
                } else {
                    &datagram.target
                };
                let direct_host = if ip.is_some() { "" } else { &host };
                let sent = match proxy {
                    proxy if proxy.as_ref().is_none_or(|proxy| matches!(proxy.protocol, crate::proxies::Protocol::Direct)) => {
                        let destination = match udp.resolve_peer(direct_udp_destination(
                            context,
                            direct_host,
                            ip,
                            outgoing.port,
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
                        let ipv4 = destination.is_ipv4();
                        let slot = &mut direct[usize::from(destination.ip().to_canonical().is_loopback())];
                        if slot.as_ref().is_none_or(|current| current.ipv4 != ipv4 || current.proxy != proxy) {
                            match outbound::bind_direct_udp(destination, proxy.as_deref()).await {
                                Ok(socket) => {
                                    *slot = Some(DirectUdpSocket { socket, ipv4, proxy, peer: None });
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
                            route.socket.send_to(payload, destination).await.map(|_| ())
                        }
                    }
                    Some(proxy) => match &proxy.protocol {
                        crate::proxies::Protocol::Socks5(option) if option.udp => {
                            reset_on_proxy_change!(socks5, proxy);
                            if socks5.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::socks5::Socks5Udp::connect_via(
                                        option,
                                        &hops,
                                        limits.dial_timeout,
                                        &context.runtime.tls,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        socks5 = Some(association);
                                        socks5_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "socks5 UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            socks5
                                .as_mut()
                                .expect("connected above")
                                .send(&outgoing, payload)
                                .await
                        }
                        protocol if outbound::udp::addressed_uot(protocol) => {
                            let outgoing = if matches!(protocol, Protocol::Mieru(_)) {
                                match udp
                                    .resolve_peer(proxy_udp_destination(
                                        context,
                                        proxy.dialer.ip_version,
                                        &outgoing.host,
                                        ip,
                                        outgoing.port,
                                    ))
                                    .await
                                {
                                    Ok(address) => outbound::Target {
                                        host: address.ip().to_string(),
                                        port: address.port(),
                                    },
                                    Err(error) => {
                                        debug!(session = id, proxy = %proxy.name, "mieru UDP destination: {error}");
                                        failed = true;
                                        continue;
                                    }
                                }
                            } else {
                                outgoing
                            };
                            let key = outbound::udp::UotKey {
                                proxy: proxy.name.clone(),
                                target: None,
                            };
                            let proxy_id = proxy.instance_id();
                            if uot_map.get(&key).is_none_or(|entry| entry.proxy_id != proxy_id) {
                                // A provider may replace the definition under the same name.
                                uot_map.remove(&key);
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::udp::connect_addressed_uot(
                                        &proxy,
                                        &outgoing,
                                        &hops,
                                        limits.dial_timeout,
                                        &context.runtime.tls,
                                    ),
                                )
                                .await
                                {
                                    Ok((reader, writer)) => {
                                        install_uot(
                                            &mut uot_map,
                                            &mut uot_next_id,
                                            &uot_tx,
                                            key.clone(),
                                            proxy_id,
                                            reader,
                                            writer,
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
                            send_on_uot(&mut uot_map, &key, &outgoing, payload).await
                        }
                        crate::proxies::Protocol::Vless(option) if option.udp => {
                            reset_on_proxy_change!(vless, proxy);
                            if vless.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::udp::VlessUdp::connect(
                                    option,
                                    &hops,
                                    limits.dial_timeout,
                                    &context.runtime.tls,
                                )
                                .await
                                {
                                    Ok(association) => {
                                        let (reader, writer) = association.into_halves();
                                        vless = Some(outbound::udp::StreamRelay::from_halves(
                                            outbound::udp::StreamReader::Vless(reader),
                                            outbound::udp::StreamWriter::Vless(writer),
                                        ));
                                        vless_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "vless UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            let outgoing = if option.packet_addr && !option.xudp && outgoing.host.parse::<IpAddr>().is_err() {
                                match udp.resolve_peer(proxy_udp_destination(
                                    context,
                                    proxy.dialer.ip_version,
                                    &outgoing.host,
                                    ip,
                                    outgoing.port,
                                )).await {
                                    Ok(address) => outbound::Target {
                                        host: address.ip().to_string(),
                                        port: address.port(),
                                    },
                                    Err(error) => {
                                        warn!(session = id, proxy = %proxy.name, "vless UDP destination: {error}");
                                        failed = true;
                                        continue;
                                    }
                                }
                            } else {
                                outgoing
                            };
                            vless
                                .as_mut()
                                .expect("connected above")
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::Vmess(option) if option.udp => {
                            if option.xudp || option.packet_addr {
                                // XUDP and packet-addr carry the destination per
                                // frame, so one association serves every target.
                                if vmess.is_none() {
                                    let chain = resolve_chain!(proxy, failed);
                                    let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                    match outbound::with_dialer(
                                        proxy.dialer.clone(),
                                        outbound::udp::VmessUdp::connect(
                                            option,
                                            &outgoing,
                                            &hops,
                                            limits.dial_timeout,
                                            &context.runtime.tls,
                                        ),
                                    )
                                    .await
                                    {
                                        Ok(association) => {
                                            vmess = Some(association);
                                            vmess_buf =
                                                Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                        }
                                        Err(e) => {
                                            warn!(session = id, proxy = %proxy.name, "vmess UDP association failed: {e}");
                                            udp.transport_error(&e, UdpFlow::failed);
                                            failed = true;
                                            continue;
                                        }
                                    }
                                }
                                vmess
                                    .as_mut()
                                    .expect("connected above")
                                    .send(&outgoing, payload)
                                    .await
                            } else {
                                // Plain `command 2` binds one destination, so
                                // mirror the pinned per-destination packet conn.
                                let key = outbound::udp::UotKey {
                                    proxy: proxy.name.clone(),
                                    target: Some(outgoing.clone()),
                                };
                                if !uot_map.contains_key(&key) {
                                    let chain = resolve_chain!(proxy, failed);
                                    let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                    match outbound::with_dialer(
                                        proxy.dialer.clone(),
                                        outbound::udp::VmessUdp::connect(
                                            option,
                                            &outgoing,
                                            &hops,
                                            limits.dial_timeout,
                                            &context.runtime.tls,
                                        ),
                                    )
                                    .await
                                    {
                                        Ok(association) => {
                                            let (reader, writer) = association.into_plain_halves();
                                            install_uot(
                                                &mut uot_map,
                                                &mut uot_next_id,
                                                &uot_tx,
                                                key.clone(),
                                                proxy.instance_id(),
                                                outbound::udp::UotReader::Vmess {
                                                    reader,
                                                    bound: outgoing.clone(),
                                                },
                                                outbound::udp::UotWriter::Vmess(writer),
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
                                send_on_uot(&mut uot_map, &key, &outgoing, payload).await
                            }
                        }
                        crate::proxies::Protocol::Shadowsocks(option) if option.udp => {
                            reset_on_proxy_change!(ss, proxy);
                            if ss.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                            match outbound::with_dialer(
                                proxy.dialer.clone(),
                                outbound::udp::SsUdp::connect(
                                    option,
                                    &hops,
                                    limits.dial_timeout,
                                    &context.runtime.tls,
                                ),
                            )
                            .await
                            {
                                    Ok(association) => {
                                        ss = Some(association);
                                        ss_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "ss UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            ss.as_mut().expect("connected above").send(&outgoing, payload).await
                        }
                        crate::proxies::Protocol::Trojan(option) if option.udp => {
                            reset_on_proxy_change!(trojan, proxy);
                            if trojan.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::udp::TrojanUdp::connect(
                                        option,
                                        &hops,
                                        limits.dial_timeout,
                                        &context.runtime.tls,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        trojan = Some(association);
                                        trojan_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "trojan UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            trojan.as_mut().expect("connected above").send(&outgoing, payload).await
                        }
                        crate::proxies::Protocol::Ssr(option) if option.udp => {
                            reset_on_proxy_change!(ssr, proxy);
                            if ssr.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::udp::SsrUdp::connect(
                                        option,
                                        &hops,
                                        limits.dial_timeout,
                                        &context.runtime.tls,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        ssr = Some(association);
                                        ssr_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "ssr UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            ssr.as_mut()
                                .expect("connected above")
                                .send(framed_target, payload)
                                .await
                        }
                        crate::proxies::Protocol::GostRelay(option) if option.udp => {
                            // The pinned relay binds one association to one
                            // target, so a new destination replaces the
                            // association (and its in-flight replies).
                            reset_on_proxy_change!(gost, proxy);
                            let reuse = gost.is_some() && gost_target.as_ref() == Some(&outgoing);
                            if !reuse {
                                gost = None;
                                gost_target = None;
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::gost_relay::GostRelayUdp::connect_via(
                                        option,
                                        &outgoing,
                                        &hops,
                                        limits.dial_timeout,
                                        &context.runtime.tls,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        gost = Some(association);
                                        gost_target = Some(outgoing.clone());
                                        gost_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "gost-relay UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            gost.as_mut().expect("connected above").send(payload).await
                        }
                        crate::proxies::Protocol::Masque(option) if option.udp => {
                            reset_on_proxy_change!(masque, proxy);
                            if masque.is_none() {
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
                                        masque = Some(association);
                                        masque_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "masque UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            masque
                                .as_mut()
                                .expect("connected above")
                                .send(framed_target, payload)
                                .await
                        }
                        crate::proxies::Protocol::Snell(option) if option.udp => {
                            if snell.as_ref().is_none_or(|(name, _)| name != &proxy.name) {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                let connect = outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::snell_v6::SnellUdp::connect_via(option, &hops, limits.dial_timeout, &context.runtime.tls),
                                );
                                match tokio::time::timeout(limits.dial_timeout, connect).await {
                                    Ok(Ok(association)) => {
                                        snell = Some((proxy.name.clone(), association));
                                        snell_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    _ => {
                                        warn!(session = id, proxy = %proxy.name, "Snell v6 UDP association failed");
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            snell.as_mut().expect("connected above").1.send(&outgoing, payload).await
                        }
                        crate::proxies::Protocol::Sudoku(option) if option.udp => {
                            reset_on_proxy_change!(sudoku, proxy);
                            if sudoku.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::udp::SudokuUdp::connect(
                                        option,
                                        &hops,
                                        limits.dial_timeout,
                                        &context.runtime.tls,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        sudoku = Some(association);
                                        sudoku_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "sudoku UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            sudoku
                                .as_mut()
                                .expect("connected above")
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::TrustTunnel(option) if option.udp => {
                            reset_on_proxy_change!(trusttunnel, proxy);
                            if trusttunnel.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::trusttunnel::TrustTunnelUdp::connect(
                                        option,
                                        &hops,
                                        limits.dial_timeout,
                                        &context.runtime.tls,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        trusttunnel = Some(association);
                                        trusttunnel_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "trusttunnel UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            // The `_udp2` record has no address-type field: the
                            // pinned `ListenPacketContext` resolves the
                            // destination (`ResolveUDP`) before framing it, so
                            // a name must go through the session hosts/DNS and
                            // the proxy's `ip-version` here, not the system
                            // resolver inside the transport.
                            let destination = match udp.resolve_peer(proxy_udp_destination(
                                context,
                                proxy.dialer.ip_version,
                                &outgoing.host,
                                ip,
                                outgoing.port,
                            ))
                            .await
                            {
                                Ok(destination) => destination,
                                Err(e) => {
                                    debug!(session = id, proxy = %proxy.name, target = %outgoing.host, "trusttunnel UDP resolve failed: {e}");
                                    failed = true;
                                    continue;
                                }
                            };
                            let resolved = outbound::Target {
                                host: destination.ip().to_string(),
                                port: destination.port(),
                            };
                            trusttunnel
                                .as_mut()
                                .expect("connected above")
                                .send(&resolved, payload)
                                .await
                        }
                        crate::proxies::Protocol::ShadowQuic(option) => {
                            reset_on_proxy_change!(shadowquic, proxy);
                            if shadowquic.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().skip(1).map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::shadowquic::ShadowQuicUdp::connect_via(
                                        option,
                                        &hops,
                                        &context.runtime.tls,
                                        limits.dial_timeout,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        shadowquic = Some(association);
                                        shadowquic_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "shadowquic UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            shadowquic
                                .as_mut()
                                .expect("connected above")
                                .send(framed_target, payload)
                                .await
                        }
                        crate::proxies::Protocol::Hysteria(option) => {
                            // Hysteria v1 always enables UDP in the pinned
                            // outbound (`ProxyInfo.UDP: true`): one `udp=1`
                            // session carries every destination.
                            reset_on_proxy_change!(hysteria, proxy);
                            if hysteria.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::udp::HysteriaUdp::connect(
                                        option,
                                        &hops,
                                        limits.dial_timeout,
                                        &context.runtime.tls,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        hysteria = Some(association);
                                        hysteria_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "hysteria UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            hysteria
                                .as_mut()
                                .expect("connected above")
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::Hysteria2(option) => {
                            // Hysteria2 UDP is always enabled in the pinned
                            // outbound: one QUIC datagram session serves every
                            // destination, so the association is reused.
                            reset_on_proxy_change!(hysteria2, proxy);
                            if hysteria2.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::udp::Hysteria2Udp::connect(
                                        option,
                                        &hops,
                                        limits.dial_timeout,
                                        &context.runtime.tls,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        hysteria2 = Some(association);
                                        hysteria2_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "hysteria2 UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            hysteria2
                                .as_mut()
                                .expect("connected above")
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::Tuic(option) => {
                            reset_on_proxy_change!(tuic, proxy);
                            if tuic.is_none() {
                                let chain = resolve_chain!(proxy, failed);
                                let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::tuic::TuicUdp::connect(
                                        option,
                                        &hops,
                                        &context.runtime.tls,
                                        limits.dial_timeout,
                                    ),
                                )
                                .await
                                {
                                    Ok(association) => {
                                        tuic = Some(association);
                                        tuic_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                    }
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "tuic UDP association failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            tuic
                                .as_mut()
                                .expect("connected above")
                                .send(&outgoing, payload)
                                .await
                        }
                        crate::proxies::Protocol::Wireguard(option) if option.udp => {
                            if l3.is_none() {
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::wireguard::connect_stack(
                                        option,
                                        limits.dial_timeout,
                                    ),
                                )
                                .await
                                {
                                    Ok(stack) => match stack.udp_socket() {
                                        Ok(socket) => {
                                            l3 = Some(socket);
                                            l3_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                            l3_eof = false;
                                        }
                                        Err(e) => {
                                            warn!(session = id, proxy = %proxy.name, "wireguard UDP socket: {e}");
                                            failed = true;
                                            continue;
                                        }
                                    },
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "wireguard UDP stack failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            let destination = match udp.resolve_peer(direct_udp_destination(
                                context,
                                direct_host,
                                ip,
                                outgoing.port,
                                None,
                            ))
                            .await
                            {
                                Ok(addr) => addr,
                                Err(e) => {
                                    debug!(session = id, target = %datagram.target.host, "wireguard UDP resolve failed: {e}");
                                    failed = true;
                                    continue;
                                }
                            };
                            l3.as_ref()
                                .expect("created above")
                                .send(destination, payload)
                                .await
                        }
                        crate::proxies::Protocol::OpenVpn(option) => {
                            if l3.is_none() {
                                match outbound::with_dialer(
                                    proxy.dialer.clone(),
                                    outbound::openvpn::connect_stack(
                                        option,
                                        limits.dial_timeout,
                                    ),
                                )
                                .await
                                {
                                    Ok(stack) => match stack.udp_socket() {
                                        Ok(socket) => {
                                            l3 = Some(socket);
                                            l3_buf = Some(vec![0u8; outbound::udp::MAX_DATAGRAM]);
                                            l3_eof = false;
                                        }
                                        Err(e) => {
                                            warn!(session = id, proxy = %proxy.name, "openvpn UDP socket: {e}");
                                            failed = true;
                                            continue;
                                        }
                                    },
                                    Err(e) => {
                                        warn!(session = id, proxy = %proxy.name, "openvpn UDP stack failed: {e}");
                                        udp.transport_error(&e, UdpFlow::failed);
                                        failed = true;
                                        continue;
                                    }
                                }
                            }
                            let destination = match udp.resolve_peer(direct_udp_destination(
                                context,
                                direct_host,
                                ip,
                                outgoing.port,
                                None,
                            ))
                            .await
                            {
                                Ok(addr) => addr,
                                Err(e) => {
                                    debug!(session = id, target = %datagram.target.host, "openvpn UDP resolve failed: {e}");
                                    failed = true;
                                    continue;
                                }
                            };
                            l3.as_ref()
                                .expect("created above")
                                .send(destination, payload)
                                .await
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
                    },
                    None => unreachable!("the direct branch handles the built-in route"),
                };
                match sent {
                    Ok(()) => {
                        if let Some(route) = udp.pinned() {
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
                            route.upload.fetch_add(payload.len() as u64, Ordering::Relaxed);
                        }
                        counters.bytes_up.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                    Err(e) => {
                        debug!(session = id, "UDP send failed: {e}");
                        udp.transport_error(&e, UdpFlow::failed);
                        failed = true;
                    }
                }
            }
            (index, received) = poll_fn(|cx| {
                for (index, route) in direct.iter().enumerate() {
                    let Some(route) = route else { continue };
                    if let Poll::Ready(received) = poll_udp_packet(&route.socket, &mut direct_buf, cx) {
                        return Poll::Ready((index, received));
                    }
                }
                Poll::Pending
            }), if direct.iter().any(Option::is_some) => {
                if let Err(error) = &received {
                    udp.transport_error(error, UdpFlow::read_failed);
                    direct[index] = None;
                    if direct.iter().all(Option::is_none) { direct_buf = Vec::new(); }
                    failed = true;
                }
                if let Ok(from) = received {
                    if let Some(client_udp) = client_udp {
                        let target = outbound::Target {
                            host: from.ip().to_string(),
                            port: from.port(),
                        };
                        udp.send_reply(&target, &direct_buf, client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (socks5.as_mut(), socks5_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if socks5.is_some() && !socks5_eof => {
                if let Err(error) = &received {
                    udp.transport_error(error, UdpFlow::read_failed);
                    socks5_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, socks5_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (ss.as_mut(), ss_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if ss.is_some() && !ss_eof => {
                // `Ok(None)` is one dropped datagram (a foreign or tampered
                // packet), not the end of the association; only a socket error
                // retires it.
                if let Err(error) = &received {
                    udp.transport_error(error, UdpFlow::read_failed);
                    ss_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, ss_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (vless.as_mut(), vless_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if vless.is_some() && !vless_eof => {
                if udp.stream_ended(&received) {
                    vless_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, vless_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (vmess.as_mut(), vmess_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if vmess.is_some() && !vmess_eof => {
                if udp.stream_ended(&received) {
                    vmess_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, vmess_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (trojan.as_mut(), trojan_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if trojan.is_some() && !trojan_eof => {
                if udp.stream_ended(&received) {
                    trojan_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, trojan_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (ssr.as_mut(), ssr_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if ssr.is_some() && !ssr_eof => {
                if let Err(error) = &received {
                    udp.transport_error(error, UdpFlow::read_failed);
                    ssr_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, ssr_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (gost.as_mut(), gost_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if gost.is_some() && !gost_eof => {
                if udp.stream_ended(&received) {
                    gost_eof = true;
                    failed = true;
                }
                if let (Ok(Some(read)), Some(buffer), Some(bound)) =
                    (received, gost_buf.as_ref(), gost_target.as_ref())
                {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(bound, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (masque.as_mut(), masque_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if masque.is_some() && !masque_eof => {
                if let Err(error) = &received {
                    udp.transport_error(error, UdpFlow::read_failed);
                    masque_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, masque_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (snell.as_mut(), snell_buf.as_mut()) {
                    (Some((_, association)), Some(buffer)) => association.recv(buffer.as_mut_slice()).await,
                    _ => std::future::pending().await,
                }
            }, if snell.is_some() && !snell_eof => {
                if let Err(error) = &received {
                    udp.transport_error(error, UdpFlow::read_failed);
                    snell_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer), Some(client_udp)) = (received, snell_buf.as_ref(), client_udp) {
                    udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                }
            }
            received = async {
                match (sudoku.as_mut(), sudoku_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if sudoku.is_some() && !sudoku_eof => {
                if let Err(error) = &received {
                    udp.transport_error(error, UdpFlow::read_failed);
                    sudoku_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, sudoku_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (trusttunnel.as_mut(), trusttunnel_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if trusttunnel.is_some() && !trusttunnel_eof => {
                if let Err(error) = &received {
                    udp.transport_error(error, UdpFlow::read_failed);
                    trusttunnel_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, trusttunnel_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (shadowquic.as_mut(), shadowquic_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if shadowquic.is_some() && !shadowquic_eof => {
                if udp.stream_ended(&received) {
                    shadowquic_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, shadowquic_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (hysteria.as_mut(), hysteria_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if hysteria.is_some() && !hysteria_eof => {
                if udp.stream_ended(&received) {
                    hysteria_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, hysteria_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (hysteria2.as_mut(), hysteria2_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if hysteria2.is_some() && !hysteria2_eof => {
                // The QUIC connection ending is the association ending; the
                // client keeps its UDP association and simply has no exit.
                if udp.stream_ended(&received) {
                    hysteria2_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, hysteria2_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (l3.as_ref(), l3_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await.map(Some)
                    }
                    _ => std::future::pending().await,
                }
            }, if l3.is_some() && !l3_eof => {
                if udp.stream_ended(&received) {
                    l3_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, l3_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        let target = outbound::Target {
                            host: from.ip().to_string(),
                            port: from.port(),
                        };
                        udp.send_reply(&target, &buffer[..read], client_udp, counters).await;
                    }
                }
            }
            received = async {
                match (tuic.as_mut(), tuic_buf.as_mut()) {
                    (Some(association), Some(buffer)) => {
                        association.recv(buffer.as_mut_slice()).await
                    }
                    _ => std::future::pending().await,
                }
            }, if tuic.is_some() && !tuic_eof => {
                if udp.stream_ended(&received) {
                    tuic_eof = true;
                    failed = true;
                }
                if let (Ok(Some((from, read))), Some(buffer)) = (received, tuic_buf.as_ref()) {
                    if let Some(client_udp) = client_udp {
                        udp.send_reply(&from, &buffer[..read], client_udp, counters).await;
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
        crate::proxies::Protocol::Sudoku(_) => "sudoku (udp: false)",
        crate::proxies::Protocol::Masque(_) => "masque (udp: false)",
        crate::proxies::Protocol::ShadowQuic(_) => "shadowquic",
        crate::proxies::Protocol::Wireguard(_) => "wireguard (udp: false)",
        crate::proxies::Protocol::OpenVpn(_) => "openvpn",
        crate::proxies::Protocol::Tailscale(_) => "tailscale (no UDP association)",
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
/// client is a real socket and uses `TcpStream::into_split` (owned, lock-free
/// halves): `tokio::io::split` around an accepted socket was observed on this
/// host to leave the first client-to-upstream read pending in rare runs of the
/// peer suite, while the same code path with owned halves never did.
/// Both directions run inside this one session future (a `select` over two
/// pinned copies), so no extra task has to be scheduled, a stop request drops
/// them with the session, and after the session ends nothing is left behind.
/// Each direction reads at most one chunk ahead of its writer.
async fn relay(
    client: TcpStream,
    upstream: Box<dyn outbound::Stream>,
    prefix: Vec<u8>,
    body_len: Option<u64>,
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
    let upload = async {
        if !prefix.is_empty() {
            if let Err(error) = upstream_w.write_all(&prefix).await {
                debug!("write of sniffed prefix failed: {error}");
                return true;
            }
            let written = prefix.len() as u64;
            up_bytes.fetch_add(written, Ordering::Relaxed);
            total_up.fetch_add(written, Ordering::Relaxed);
        }
        drop(prefix);
        // A forward request owns one outbound decision. Stop after its body
        // so extra requests on the same socket cannot reuse that decision.
        match body_len {
            Some(limit) => {
                // The HTTP body already has a known boundary. On a transport
                // such as AnyTLS, FIN would also close the response direction.
                let end = if supports_half_close { RelayEnd::Shutdown } else { RelayEnd::Flush };
                copy_half(client_r.take(limit), upstream_w, buffer_size, up_bytes.clone(), total_up, end).await
            }
            None => copy_half(client_r, upstream_w, buffer_size, up_bytes.clone(), total_up, RelayEnd::Shutdown).await,
        }
    };
    let download = copy_half(upstream_r, client_w, buffer_size, down_bytes.clone(), total_down, RelayEnd::Shutdown);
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

async fn finish_relay(
    mut transfer: std::pin::Pin<&mut impl Future<Output = bool>>,
    bytes: &AtomicU64,
    linger: Duration,
) -> bool {
    loop {
        let previous = bytes.load(Ordering::Relaxed);
        match tokio::time::timeout(linger, transfer.as_mut()).await {
            Ok(failed) => return failed,
            Err(_) if bytes.load(Ordering::Relaxed) == previous => return true,
            Err(_) => {}
        }
    }
}

/// Re-poll interval for a suspended read: 1 ms at first, backing off to 128 ms.
///
/// A read that should wake on new bytes has been observed to stay pending on
/// this host (darwin reactor) while the peer suite's extra processes run.
/// `AsyncRead::read` is cancel-safe, so re-polling cannot lose bytes; the
/// backoff keeps an idle tunnel at a few wake-ups per second.
#[cfg(target_os = "macos")]
async fn with_relay_read_retry<F: std::future::Future>(read: F) -> F::Output {
    const MIN: Duration = Duration::from_millis(1);
    const MAX: Duration = Duration::from_millis(128);
    let mut interval = MIN;
    tokio::pin!(read);
    loop {
        match tokio::time::timeout(interval, &mut read).await {
            Ok(result) => return result,
            Err(_) => interval = (interval * 2).min(MAX),
        }
    }
}

thread_local! {
    static RELAY_BUFFER: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct RelayTotals {
    counter: Arc<AtomicU64>,
    pending: u64,
}

impl RelayTotals {
    fn flush(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        if pending != 0 {
            self.counter.fetch_add(pending, Ordering::Relaxed);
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
    bytes: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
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

    let mut totals = RelayTotals { counter: total, pending: 0 };
    // The caller may already have written a buffered request header or prefix.
    let mut needs_flush = true;
    loop {
        let mut pending = Vec::new();
        // A pending read holds no flow buffer. Try the write in the same poll
        // and retain only the bytes that cannot be handed to it immediately.
        let transfer = poll_fn(|cx| {
            RELAY_BUFFER.with_borrow_mut(|scratch| {
                if scratch.len() < buffer_size {
                    scratch.resize(buffer_size, 0);
                }
                let mut read = ReadBuf::new(&mut scratch[..buffer_size]);
                let result = Pin::new(&mut reader).poll_read(cx, &mut read);
                if result.is_pending() {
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
                let written = match Pin::new(&mut writer).poll_write(cx, data) {
                    Poll::Pending => 0,
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(result) => result?,
                };
                pending.extend_from_slice(&data[written..]);
                Poll::Ready(Ok(data.len()))
            })
        });
        #[cfg(target_os = "macos")]
        let transfer = with_relay_read_retry(transfer);
        let n = match transfer.await {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) => {
                debug!("relay failed: {error}");
                return true;
            }
        };
        if !pending.is_empty() {
            totals.flush();
            if let Err(e) = writer.write_all(&pending).await {
                debug!("write failed: {e}");
                return true;
            }
        }
        needs_flush = true;
        bytes.fetch_add(n as u64, Ordering::Relaxed);
        // The per-flow counter stays live. Batch writes to the shared counter
        // while the socket is actively draining without waiting.
        totals.pending += n as u64;
        if totals.pending >= 64 * 1024 {
            totals.flush();
        }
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
#[tokio::test]
async fn tcp_relay_flushes_a_buffered_request_before_waiting_for_more() {
    use tokio::io::BufWriter;

    let (mut client, reader) = tokio::io::duplex(64);
    let (writer, mut origin) = tokio::io::duplex(64);
    let relay = tokio::spawn(copy_half(
        reader,
        BufWriter::with_capacity(64, writer),
        64,
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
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
