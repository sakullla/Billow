//! Proxy groups (T23): member expansion, selection, health checks and the
//! selection cache.
//!
//! Parsing lives in [`crate::config`]; this module owns the runtime:
//!
//! - members are expanded per the pinned `outboundgroup.Parser` rules: the
//!   inline `proxies` list first (the "compatible" provider), then every `use`
//!   provider snapshot, with `filter`/`exclude-filter`/`exclude-type` applied;
//! - `select`/`url-test`/`fallback`/`load-balance` choose a member per dial;
//!   nested groups recurse until a leaf outbound is reached;
//! - health state belongs to each adapter and tracks overall and per-URL
//!   probe histories. A fresh adapter is considered alive and
//!   `LastDelayForTestUrl` is `0xffff` until a probe succeeds;
//! - selections are persisted to a small YAML cache when
//!   `profile.store-selected` is true (pinned writes a bbolt `cache.db`; only
//!   the selected map semantics are shared).

mod smart;
mod lifecycle;
mod health;
pub(crate) use health::{ProbeHistory, ProbeSamples};
pub(crate) use lifecycle::SmartEvent;
pub use smart::{DialCandidate, DialPlan, SmartObservation, SmartReason, SmartToken};
use smart::{OptionRoute, RoutePreview, SmartState, UrlTestRecovery};

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fancy_regex::Regex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::config::{
    Action, Config, ConfigError, EmptyFallback, ExpectedStatus, FallbackOrigin, GroupKind, HashKey,
    LoadBalanceStrategy, ProxyGroup,
};
use crate::outbound::tls::ClientTls;
use crate::outbound::{self, Target as DialTarget};
use crate::proxies::{Protocol, Proxy, TlsSettings, VlessNetwork, VlessOutbound, VmessNetwork, VmessOutbound};
use crate::provider::RuleProviders;

/// `timeout` default (milliseconds) of a health check.
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
/// `max-failed-times` default.
pub const DEFAULT_MAX_FAILED_TIMES: usize = 5;
/// Pinned health checks run at most ten probes at a time (`errgroup.SetLimit(10)`).
const PROBE_LIMIT: usize = 10;
const RECENT_GROUP_USE: Duration = Duration::from_secs(30);
const RECOVERY_TASK_LIMIT: usize = 4;
/// `LastDelayForTestUrl` before any successful probe.
const UNKNOWN_DELAY: u16 = u16::MAX;
/// Pinned `URLTest.fastSingle` (`singledo.NewSingle(time.Second * 10)`): a
/// `now`/dial resolution within ten seconds of the last computation returns
/// that cached member unchanged, even after the health data changed. A fixed
/// selection or a dial-failure-triggered health check resets it; a periodic
/// probe does not.
pub const FAST_CACHE_WINDOW: Duration = Duration::from_secs(10);

/// Monotonic time source of the url-test computation cache. Production uses
/// [`Instant::now`]; tests move a shared offset to cross the pinned window
/// without sleeping ten seconds.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// An error while expanding or resolving a group.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupError {
    #[error("unknown proxy group '{0}'")]
    UnknownGroup(String),
    #[error("'{1}' not found in proxy group '{0}'")]
    UnknownMember(String, String),
    #[error("proxy group '{0}' has no member")]
    Empty(String),
    #[error("proxy group '{0}' resolves to '{1}', which cannot be dialed: {2}")]
    NotDialable(String, String, String),
    #[error("Smart group '{0}' belongs to a retired configuration")]
    SmartRetired(String),
    #[error("Smart group '{0}' is offline")]
    SmartOffline(String),
    #[error("outbound does not support UDP")]
    UdpDisabled,
    #[error("Smart group '{0}' has no eligible UDP exit")]
    SmartUdpDisabled(String),
}

/// A member of a group after name resolution.
#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub source: MemberSource,
    pub reference: MemberRef,
    /// Captured alongside the proxy from the same immutable provider snapshot.
    provider_generation: Option<u64>,
}

impl Member {
    fn unavailable(&self) -> bool {
        matches!(&self.reference, MemberRef::Proxy(proxy) if proxy.unavailable_reason().is_some())
    }
}

/// Where a member came from. Two providers may carry proxies with the same
/// name; health records are kept per source (pinned keeps one adapter per
/// provider entry).
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemberSource {
    Inline,
    Provider(String),
    Group,
    EmptyFallback,
}

#[derive(Debug, Clone)]
pub enum MemberRef {
    Proxy(Arc<Proxy>),
    Group(usize),
    Builtin(Builtin),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    Direct,
    Compatible,
    Reject,
    RejectDrop,
}

/// The leaf outbound a rule action resolved to.
#[derive(Debug, Clone)]
pub enum Selected {
    Direct,
    Reject,
    RejectDrop,
    Proxy {
        proxy: Arc<Proxy>,
        /// Group names traversed, outermost first (for logging and health).
        path: Vec<String>,
    },
}

impl Selected {
    pub(crate) fn proxy_protocol(&self) -> Option<&Protocol> {
        match self {
            Self::Proxy { proxy, .. } => Some(&proxy.protocol),
            _ => None,
        }
    }

    pub(crate) fn rematch(&self) -> Option<(&Arc<Proxy>, &crate::proxies::RematchOutbound)> {
        match self {
            Selected::Proxy { proxy, .. } => match &proxy.protocol {
                Protocol::Rematch(outbound) => Some((proxy, outbound)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Group path this selection went through (empty for a direct action).
    pub fn path(&self) -> &[String] {
        match self {
            Selected::Proxy { path, .. } => path,
            _ => &[],
        }
    }
}

/// One member's health as exposed to hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberHealth {
    pub name: String,
    pub alive: bool,
    /// Last successful delay in milliseconds; `None` when unknown.
    pub delay: Option<u16>,
}

/// Group status for the library/control entry (T25 builds its JSON from this).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupStatus {
    pub name: String,
    pub kind: &'static str,
    pub now: String,
    /// Member names in the pinned `all` order.
    pub all: Vec<String>,
    /// Explicitly fixed selection (`fixed` in the pinned JSON), if any.
    pub fixed: Option<String>,
    pub default_selected: Option<String>,
    pub test_url: String,
    pub expected_status: String,
    pub hidden: bool,
    pub icon: String,
    pub empty_fallback: String,
    pub members: Vec<MemberHealth>,
}

/// The `profile.store-selected` cache: a tiny YAML file mapping group name to
/// the selected member.
#[derive(Debug)]
pub struct SelectionCache {
    path: PathBuf,
    selected: Mutex<BTreeMap<String, String>>,
}

impl SelectionCache {
    /// Load `path` if it exists; a malformed cache starts empty (the pinned
    /// engine removes an invalid `cache.db` and continues).
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let selected = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_yaml::from_str::<serde_yaml::Value>(&text).ok())
            .and_then(|value| {
                let mapping = value.get("selected")?.as_mapping()?.clone();
                let mut out = BTreeMap::new();
                for (key, value) in mapping {
                    if let (Some(group), Some(member)) = (key.as_str(), value.as_str()) {
                        out.insert(group.to_string(), member.to_string());
                    }
                }
                Some(out)
            })
            .unwrap_or_default();
        SelectionCache {
            path,
            selected: Mutex::new(selected),
        }
    }

    pub fn get(&self, group: &str) -> Option<String> {
        self.selected
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(group)
            .cloned()
    }

    /// Store one selection and rewrite the file. A write failure is returned so
    /// hosts can log it; the in-memory selection is still applied.
    pub fn set(&self, group: &str, member: Option<&str>) -> std::io::Result<()> {
        // Keep the map and its on-disk replacement in the same write order.
        let mut map = self
            .selected
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match member {
            Some(member) => map.insert(group.to_string(), member.to_string()),
            None => map.remove(group),
        };
        let mut value = serde_yaml::Mapping::new();
        let mut entries = serde_yaml::Mapping::new();
        for (group, member) in map.iter() {
            entries.insert(
                serde_yaml::Value::String(group.clone()),
                serde_yaml::Value::String(member.clone()),
            );
        }
        value.insert(
            serde_yaml::Value::String("selected".to_string()),
            serde_yaml::Value::Mapping(entries),
        );
        let text = serde_yaml::to_string(&serde_yaml::Value::Mapping(value))
            .map_err(std::io::Error::other)?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let temporary = self.path.with_extension("tmp");
        std::fs::write(&temporary, text)?;
        std::fs::rename(&temporary, &self.path)?;
        Ok(())
    }
}

#[derive(Debug, Default)]
struct StickySessions {
    // Most groups never select a sticky member.
    pins: Option<Box<lru::LruCache<u64, (usize, Instant)>>>,
}

impl StickySessions {
    fn lookup(&self, key: u64, now: Instant) -> Option<usize> {
        let &(index, created) = self.pins.as_ref()?.peek(&key)?;
        (now.saturating_duration_since(created) < Duration::from_secs(600)).then_some(index)
    }

    fn set(&mut self, key: u64, index: usize, now: Instant) {
        self.pins.get_or_insert_with(|| {
            Box::new(lru::LruCache::sparse(NonZeroUsize::new(1000).unwrap()))
        }).put(key, (index, now));
    }

    fn remember(&mut self, key: u64, index: usize, now: Instant) {
        if self.lookup(key, now) == Some(index) {
            // Refresh LRU order while keeping the original expiry.
            if let Some(pins) = &mut self.pins {
                pins.promote(&key);
            }
        } else {
            self.set(key, index, now);
        }
    }
}

#[derive(Debug, Default)]
struct GroupState {
    /// Explicit selection (API or cache).
    selected: Option<String>,
    /// Cached url-test winner (`fastNode`).
    fast_node: Option<String>,
    /// Pinned `fastSingle`: the last computed winner within a member snapshot.
    fast_cache: Option<FastSelection>,
    awaiting_network_probe: bool,
    /// Round-robin cursor and sticky-sessions cache for load-balance.
    round_robin: usize,
    sticky: StickySessions,
    /// Failed dial accounting (`onDialFailed`).
    failed_times: usize,
    failed_since: Option<Instant>,
    testing: bool,
}

#[derive(Debug)]
struct FastSelection {
    membership: u64,
    index: usize,
    computed: Instant,
}

#[derive(Debug)]
struct MemberCache {
    revision: u64,
    versions: Vec<u64>,
    members: Arc<[Member]>,
}

struct GroupRuntime {
    /// Bound extra in-flight handshakes shared by all callers of this group.
    backup_slot: tokio::sync::Semaphore,
    def: ProxyGroup,
    filter: Vec<Regex>,
    exclude_filter: Vec<Regex>,
    members: RwLock<Option<MemberCache>>,
    state: Mutex<GroupState>,
    activity: Mutex<GroupActivity>,
    probe_history: ProbeHistory,
}

#[derive(Default)]
struct GroupActivity {
    touched: Option<Instant>,
    business: Option<Instant>,
}

impl GroupRuntime {
    fn new(def: ProxyGroup) -> Self {
        let compile = |patterns: &[String]| {
            patterns
                .iter()
                .map(|pattern| crate::config::compile_proxy_filter(pattern).expect("validated at load"))
                .collect::<Vec<_>>()
        };
        let filter = compile(&def.filter);
        let exclude_filter = compile(&def.exclude_filter);
        GroupRuntime {
            backup_slot: tokio::sync::Semaphore::new(1),
            def,
            filter,
            exclude_filter,
            members: RwLock::new(None),
            state: Mutex::new(GroupState::default()),
            activity: Mutex::new(GroupActivity::default()),
            probe_history: ProbeHistory::default(),
        }
    }
}

/// One URL check inside a [`HealthTask`]. A group task has exactly one; a
/// pinned provider `HealthCheck` runs its own URL plus every registered group
/// URL under one ticker, so its task carries several probes.
#[derive(Debug, Clone)]
struct HealthProbe {
    url: String,
    expected: ExpectedStatus,
    filter: Vec<Regex>,
}

/// A health task: the probes of one pinned `HealthCheck` (a group's compatible
/// provider or one provider's own health check).
struct HealthTask {
    label: String,
    probes: Vec<HealthProbe>,
    timeout: Duration,
    interval: Duration,
    lazy: bool,
    targets: HealthTarget,
    schedule: Mutex<HealthSchedule>,
    running: AtomicBool,
    /// Pinned `HealthCheck.process` starts with `go hc.check()` and
    /// `baseProvider.setProxies` checks again on every snapshot swap, both
    /// regardless of `lazy`. This flag marks such a forced run.
    initial: AtomicBool,
    /// Provider generation already probed by a `HealthTarget::Provider` task;
    /// a newer snapshot forces an immediate check.
    generation: AtomicU64,
}

struct HealthSchedule {
    /// Next scheduled probe (pinned uses one ticker per interval).
    due: Instant,
    recover: bool,
    recovery_epoch: u64,
}

enum HealthTarget {
    /// Inline members of one group (the pinned "compatible provider").
    Inline(usize),
    /// Every current snapshot proxy of one provider.
    Provider(String),
}

/// Provider interval/probe list while `build_tasks` replays the pinned
/// registration order (groups in configuration order).
struct ProviderTaskDraft {
    interval: u64,
    probes: Vec<HealthProbe>,
}

pub(crate) struct SmartDialer {
    pub primary: DialCandidate,
    pub backup: Option<DialCandidate>,
    pub(crate) network: crate::config::NetworkKind,
    prefix_len: usize,
}

/// Within a single resolution, shared subgroups form a DAG. Memoize
/// speculative child routes so a diamond of nested groups costs one preview
/// per group and transport, rather than one per path through the diamond.
#[derive(Default)]
struct Resolution<'a> {
    // Hold the learning lock from the first nested preview through commitment
    // of the actual path, so concurrent requests cannot claim the same trial.
    smart: Option<std::sync::MutexGuard<'a, SmartState>>,
    visiting: Vec<usize>,
    previews: BTreeMap<(usize, bool), Result<DialPlan, GroupError>>,
    probe: bool,
    peek: bool,
    smart_group: Option<usize>,
    data_plane: bool,
}

/// Search the names on the proxies themselves. The sorted indexes preserve
/// configuration order in the runtime list and keep the last duplicate.
fn find_inline_proxy(proxies: &[Arc<Proxy>], ordered: &[usize], name: &str) -> Option<usize> {
    let end = ordered.partition_point(|&index| proxies[index].name.as_str() <= name);
    let &index = ordered.get(end.checked_sub(1)?)?;
    (proxies[index].name == name).then_some(index)
}

/// The group runtime of one kernel instance.
pub struct GroupRegistry {
    base_dir: PathBuf,
    inline: Vec<Arc<Proxy>>,
    has_inline_rematch: bool,
    has_group_pass: bool,
    pass: OnceLock<Arc<Proxy>>,
    pass_rule: OnceLock<Arc<Proxy>>,
    inline_index: Vec<usize>,
    providers: Arc<RuleProviders>,
    tls: Arc<ClientTls>,
    dial_timeout: Duration,
    tcp_keepalive: Option<crate::config::TcpKeepalive>,
    pub(crate) egress: Arc<outbound::EgressDefaults>,
    pub(crate) ipv6: outbound::DialIpv6,
    unified_delay: AtomicBool,
    /// DNS runtime for proxy server names and DIRECT probe targets (T22);
    /// `None` keeps the OS resolver, like a DNS-disabled pinned engine.
    dns: Option<Arc<crate::dns::DnsService>>,
    hosts: Arc<crate::dns::HostsTable>,
    groups: Vec<GroupRuntime>,
    index: BTreeMap<String, usize>,
    builtin_history: [ProbeHistory; 4],
    /// Pinned provider `Touch()` timestamps (one `lastTouch` per provider
    /// health check). Only provider-targeted lazy tasks consult them.
    provider_touched: Mutex<BTreeMap<String, Instant>>,
    tasks: Vec<HealthTask>,
    reschedule: tokio::sync::Notify,
    // Retiring a configuration clears its generation permanently, even if
    // existing business connections still hold this registry alive.
    probe_epoch: watch::Sender<Option<u64>>,
    recovery_pending: AtomicBool,
    smart_probe_slots: tokio::sync::Semaphore,
    host_sleeping: AtomicBool,
    cache: Option<SelectionCache>,
    dials: AtomicU64,
    smart: Mutex<SmartState>,
    smart_retired: AtomicBool,
    smart_online: AtomicBool,
    smart_flow_generation: AtomicU64,
    smart_events: lifecycle::SmartEvents,
    /// Time source of the url-test computation cache (see [`FAST_CACHE_WINDOW`]).
    clock: RwLock<Clock>,
    /// The window [`FAST_CACHE_WINDOW`] unless a test shortens it.
    fast_cache_window: Mutex<Duration>,
}

impl std::fmt::Debug for GroupRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupRegistry")
            .field("groups", &self.groups.len())
            .field("tasks", &self.tasks.len())
            .field("cache", &self.cache.as_ref().map(|cache| cache.path.clone()))
            .finish()
    }
}

impl GroupRegistry {
    fn for_each_proxy(&self, mut visit: impl FnMut(&Proxy)) {
        for proxy in &self.inline {
            visit(proxy);
        }
        for name in self.providers.proxy_provider_names() {
            if let Some(slot) = self.providers.proxy_provider(name) {
                for proxy in &slot.snapshot().proxies {
                    visit(proxy);
                }
            }
        }
    }

    fn invalidate_idle_carrier(protocol: &Protocol) {
        match protocol {
            Protocol::Ssh(option) => option.pool.invalidate(),
            Protocol::Anytls(option) => option.session_pool.invalidate(),
            Protocol::Tailscale(option) => option.device.invalidate(),
            Protocol::Vmess(VmessOutbound { network: VmessNetwork::Mekya(settings), .. }) => {
                settings.pool.retire_cached();
            }
            Protocol::Snell(option) => {
                if let Some(config) = &option.v6 {
                    config.invalidate();
                }
            }
            _ => {}
        }
    }

    pub(crate) fn invalidate_idle_carriers(&self) {
        self.egress.invalidate_sudoku_carriers();
        self.for_each_proxy(|proxy| Self::invalidate_idle_carrier(&proxy.protocol));
    }

    pub(crate) fn retire_outbound_carriers(&self) {
        self.egress.retire_sudoku();
        self.for_each_proxy(|proxy| match &proxy.protocol {
            Protocol::Ssh(option) => option.pool.retire(),
            Protocol::Anytls(option) => option.session_pool.retire(),
            Protocol::Tailscale(option) => option.device.invalidate(),
            _ => {}
        });
    }

    pub(crate) fn invalidate_outbound_carriers(&self) {
        self.egress.invalidate_l3_stacks();
        self.egress.invalidate_sudoku_carriers();
        self.for_each_proxy(|proxy| match &proxy.protocol {
            Protocol::Tuic(option) => option.pool.invalidate(),
            Protocol::Hysteria(option) => option.pool.invalidate(),
            Protocol::Hysteria2(option) => option.pool.invalidate(),
            Protocol::ShadowQuic(option) => option.pool.invalidate(),
            Protocol::Vmess(VmessOutbound { network: VmessNetwork::Mekya(settings), .. }) => {
                settings.pool.invalidate();
            }
            Protocol::Vless(VlessOutbound { network: VlessNetwork::Xhttp(settings), .. }) => {
                settings.invalidate_pools()
            }
            protocol => {
                Self::invalidate_idle_carrier(protocol);
                if let Some(settings) = protocol.grpc() {
                    settings.pool.invalidate();
                }
            }
        });
    }

    pub(crate) async fn connect_provider(
        &self, selected: Selected, host: &str, port: u16,
    ) -> Result<outbound::BoxStream, String> {
        let destination = outbound::Target { host: host.to_owned(), port };
        let dial = async {
            let dialed = match selected {
                Selected::Direct => outbound::dial_direct(&destination, outbound::TcpDestination::Internal).await,
                Selected::Proxy { proxy, .. } => {
                    let chain = self.proxy_chain(&proxy, crate::config::NetworkKind::Tcp, true)
                        .map_err(|error| error.to_string())?;
                    let hops = chain.iter().map(Arc::as_ref).collect::<Vec<_>>();
                    outbound::dial_chain(&hops, &destination, self.dial_timeout, &self.tls).await
                }
                Selected::Reject | Selected::RejectDrop => return Err("provider request rejected by policy".to_owned()),
            };
            dialed.map(|dialed| dialed.stream).map_err(|error| error.to_string())
        };
        let dial = outbound::with_tcp_keepalive(self.tcp_keepalive,
            outbound::with_direct_hosts(self.hosts.clone(), dial));
        let dial = outbound::with_dial_ipv6(self.ipv6.clone(), dial);
        let dial = self.egress.scope(dial);
        match &self.dns {
            Some(dns) => outbound::with_proxy_dns(dns.clone(), dial).await,
            None => dial.await,
        }
    }

    /// Build the runtime for `config`. `cache_path` enables
    /// `profile.store-selected` (the caller decides the location; the kernel
    /// uses the configuration directory).
    pub fn new(
        config: &Config,
        providers: Arc<RuleProviders>,
        tls: Arc<ClientTls>,
        dial_timeout: Duration,
        base_dir: PathBuf,
        cache_path: Option<PathBuf>,
        dns: Option<Arc<crate::dns::DnsService>>,
    ) -> Result<Arc<Self>, ConfigError> {
        let hosts = Arc::new(crate::dns::HostsTable::build(
            &config.hosts,
            config.dns.enable && config.dns.use_system_hosts,
        )?);
        Self::new_with_hosts(config, providers, tls, dial_timeout, base_dir, cache_path, dns, hosts)
    }

    pub(crate) fn new_with_hosts(
        config: &Config,
        providers: Arc<RuleProviders>,
        tls: Arc<ClientTls>,
        dial_timeout: Duration,
        base_dir: PathBuf,
        cache_path: Option<PathBuf>,
        dns: Option<Arc<crate::dns::DnsService>>,
        hosts: Arc<crate::dns::HostsTable>,
    ) -> Result<Arc<Self>, ConfigError> {
        let inline = config.proxies.iter().cloned().map(Arc::new).collect::<Vec<_>>();
        let mut inline_index = (0..inline.len()).collect::<Vec<_>>();
        inline_index.sort_unstable_by_key(|&index| (&inline[index].name, index));
        let groups = config
            .proxy_groups
            .iter()
            .cloned()
            .map(GroupRuntime::new)
            .collect::<Vec<_>>();
        let mut index = BTreeMap::new();
        for (position, group) in groups.iter().enumerate() {
            index.insert(group.def.name.clone(), position);
        }
        // A provider can name one of the configured proxies or groups, or a
        // built-in outbound, as its dialer.
        for provider in &config.proxy_providers {
            let Some(slot) = providers.proxy_provider(&provider.name) else {
                continue;
            };
            for proxy in &slot.snapshot().proxies {
                let Some(target) = proxy.dialer_proxy() else {
                    continue;
                };
                if target.is_empty() || find_inline_proxy(&inline, &inline_index, target).is_some() || index.contains_key(target)
                    || matches!(target, "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE")
                {
                    continue;
                }
                return Err(ConfigError::Unsupported(format!(
                    "proxy-provider '{}' proxy '{}': dialer-proxy '{target}' not found",
                    provider.name, proxy.name
                )));
            }
        }
        let cache = if config.profile.store_selected {
            cache_path.map(SelectionCache::load)
        } else {
            None
        };

        let mut registry = GroupRegistry {
            base_dir,
            has_inline_rematch: inline.iter().any(|proxy| matches!(proxy.protocol, Protocol::Rematch(_))),
            has_group_pass: groups.iter().any(|group| {
                matches!(group.def.empty_fallback, EmptyFallback::Pass | EmptyFallback::PassRule)
                    || group.def.proxies.iter().any(|name| matches!(name.as_str(), "PASS" | "PASS-RULE"))
            }),
            pass: OnceLock::new(),
            pass_rule: OnceLock::new(),
            inline,
            inline_index,
            egress: providers.egress.clone(),
            providers,
            tls,
            dial_timeout,
            tcp_keepalive: config.tcp_keepalive,
            ipv6: dns.as_ref().map_or_else(|| outbound::DialIpv6::new(config.ipv6), |dns| dns.dial_ipv6().clone()),
            unified_delay: AtomicBool::new(config.unified_delay),
            dns,
            hosts,
            groups,
            index,
            builtin_history: Default::default(),
            provider_touched: Mutex::new(BTreeMap::new()),
            tasks: Vec::new(),
            reschedule: tokio::sync::Notify::new(),
            probe_epoch: watch::channel(Some(0)).0,
            recovery_pending: AtomicBool::new(false),
            smart_probe_slots: tokio::sync::Semaphore::new(PROBE_LIMIT),
            host_sleeping: AtomicBool::new(false),
            cache,
            dials: AtomicU64::new(0),
            smart: Mutex::new(SmartState::default()),
            smart_retired: AtomicBool::new(false),
            smart_online: AtomicBool::new(true),
            smart_flow_generation: AtomicU64::new(1),
            smart_events: Default::default(),
            clock: RwLock::new(Arc::new(Instant::now)),
            fast_cache_window: Mutex::new(FAST_CACHE_WINDOW),
        };

        registry.restore_selections();

        // Validate member references and build the initial caches so a broken
        // nested reference fails at start, not on the first packet.
        for position in 0..registry.groups.len() {
            registry.member_snapshot(position);
        }
        registry.tasks = registry.build_tasks()?;
        let registry = Arc::new(registry);
        if registry.has_smart() { registry.providers.watch_smart_members(&registry); }
        Ok(registry)
    }

    fn restore_selections(&self) {
        // The saved selection wins over the selector's configured default.
        for runtime in &self.groups {
            if runtime.def.kind == GroupKind::Smart {
                continue;
            }
            let cached = self.cache.as_ref().and_then(|cache| cache.get(&runtime.def.name));
            let mut state = runtime.state.lock().unwrap_or_else(|error| error.into_inner());
            state.selected = cached.or_else(|| {
                if runtime.def.kind == GroupKind::Select {
                    runtime.def.default_selected.clone()
                } else {
                    None
                }
            });
            state.fast_cache = None;
        }
    }

    /// Keep choices made while the replacement configuration was being built.
    pub(crate) fn inherit_selections(&self, current: &Self) {
        if let (Some(cache), Some(previous)) = (&self.cache, &current.cache) {
            let selected = previous.selected.lock().unwrap_or_else(|error| error.into_inner()).clone();
            *cache.selected.lock().unwrap_or_else(|error| error.into_inner()) = selected;
            self.restore_selections();
        }
    }

    pub fn group_defs(&self) -> Vec<&ProxyGroup> {
        self.groups.iter().map(|group| &group.def).collect()
    }

    pub fn group_names(&self) -> Vec<&str> {
        self.groups
            .iter()
            .map(|group| group.def.name.as_str())
            .collect()
    }

    pub fn group_index(&self, name: &str) -> Option<usize> {
        self.index.get(name).copied()
    }

    pub fn group(&self, name: &str) -> Option<&ProxyGroup> {
        self.index.get(name).map(|position| &self.groups[*position].def)
    }

    /// Replace the monotonic clock of the url-test computation cache.
    /// Test/diagnostic hook: production keeps [`Instant::now`].
    #[doc(hidden)]
    pub fn set_clock(&self, clock: Clock) {
        *self
            .clock
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = clock;
    }

    /// Shorten (or disable with [`Duration::ZERO`]) the pinned 10 s url-test
    /// computation cache. Test/diagnostic hook: production keeps
    /// [`FAST_CACHE_WINDOW`].
    #[doc(hidden)]
    pub fn set_fast_cache_window(&self, window: Duration) {
        *self
            .fast_cache_window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = window;
    }

    fn clock_now(&self) -> Instant {
        let clock = self
            .clock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        clock()
    }

    fn fast_cache_window(&self) -> Duration {
        *self
            .fast_cache_window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Members in pinned `all` order.
    pub fn members(&self, position: usize) -> Vec<Member> {
        self.member_snapshot(position).to_vec()
    }

    fn member_snapshot(&self, position: usize) -> Arc<[Member]> {
        self.versioned_member_snapshot(position).0
    }

    fn versioned_member_snapshot(&self, position: usize) -> (Arc<[Member]>, u64) {
        let runtime = &self.groups[position];
        let is_current = |cache: &MemberCache| {
            runtime.def.use_providers.iter()
                .map(|name| self.providers.proxy_provider(name).map_or(0, |slot| slot.membership_generation()))
                .eq(cache.versions.iter().copied())
        };
        {
            let cache = runtime.members.read().unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(current) = cache.as_ref().filter(|current| is_current(current)) {
                return (current.members.clone(), current.revision);
            }
        }

        // Serialize rebuilds for this group. The versions below are captured
        // from the same snapshots as the members they describe.
        let mut cache = runtime.members.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(current) = cache.as_ref().filter(|current| is_current(current)) {
            return (current.members.clone(), current.revision);
        }
        let revision = cache.as_ref().map_or(0, |current| current.revision.wrapping_add(1));
        let rebuilt = self.build_member_cache(position, revision);
        let members = rebuilt.members.clone();
        *cache = Some(rebuilt);
        (members, revision)
    }

    /// The group's inline (compatible-provider) members only. Pinned creates
    /// a group `HealthCheck` with the `proxies` list, never with the expanded
    /// `use` provider members.
    fn inline_members(&self, position: usize) -> Vec<Member> {
        self.groups[position]
            .def
            .proxies
            .iter()
            .map(|name| Member {
                name: name.clone(),
                provider_generation: None,
                source: MemberSource::Inline,
                reference: self.resolve_inline_name(name),
            })
            .collect()
    }

    pub(crate) fn pass_adapter(&self, name: &str) -> Option<&Arc<Proxy>> {
        let (slot, protocol) = match name {
            "PASS" => (&self.pass, Protocol::Pass),
            "PASS-RULE" => (&self.pass_rule, Protocol::PassRule),
            _ => return None,
        };
        Some(slot.get_or_init(|| Arc::new(Proxy::new(name.to_owned(), protocol, Default::default()))))
    }

    pub(crate) fn adapter_ref(&self, name: &str) -> Option<MemberRef> {
        match name {
            "DIRECT" => Some(MemberRef::Builtin(Builtin::Direct)),
            "COMPATIBLE" => Some(MemberRef::Builtin(Builtin::Compatible)),
            "REJECT" => Some(MemberRef::Builtin(Builtin::Reject)),
            "REJECT-DROP" => Some(MemberRef::Builtin(Builtin::RejectDrop)),
            "PASS" | "PASS-RULE" => self.pass_adapter(name).cloned().map(MemberRef::Proxy),
            other => self.inline_position(other)
                .map(|index| MemberRef::Proxy(self.inline[index].clone()))
                .or_else(|| self.group_index(other).map(MemberRef::Group)),
        }
    }

    fn inline_position(&self, name: &str) -> Option<usize> {
        find_inline_proxy(&self.inline, &self.inline_index, name)
    }

    fn resolve_inline_name(&self, name: &str) -> MemberRef {
        // Validated at load; an unknown name means the config was built by hand.
        self.adapter_ref(name).unwrap_or(MemberRef::Builtin(Builtin::Reject))
    }

    fn build_member_cache(&self, position: usize, revision: u64) -> MemberCache {
        let runtime = &self.groups[position];
        let def = &runtime.def;
        let mut versions = Vec::with_capacity(def.use_providers.len());
        let mut proxies = self.inline_members(position);
        let block_count = usize::from(!proxies.is_empty()) + def.use_providers.len();
        for provider_name in &def.use_providers {
            let Some(slot) = self.providers.proxy_provider(provider_name) else {
                versions.push(0);
                continue;
            };
            let snapshot = slot.snapshot();
            versions.push(snapshot.membership_generation);
            let to_member = |proxy: &Proxy| Member {
                name: proxy.name.clone(),
                source: MemberSource::Provider(provider_name.clone()),
                provider_generation: snapshot.smart_revision(&proxy.name),
                reference: MemberRef::Proxy(Arc::new(proxy.clone())),
            };
            if runtime.filter.is_empty() {
                proxies.extend(snapshot.proxies.iter().map(to_member));
            } else {
                let mut seen = BTreeSet::new();
                for regex in &runtime.filter {
                    for proxy in &snapshot.proxies {
                        if regex.is_match(&proxy.name).unwrap_or(false) && seen.insert(proxy.name.as_str()) {
                            proxies.push(to_member(proxy));
                        }
                    }
                }
            }
        }

        // Multiple providers and filters: order the combined list by filter,
        // then append the unmatched rest (pinned `GroupBase.GetProxies`).
        if block_count > 1 && runtime.filter.len() > 1 {
            let identity = |m: &Member| (
                (def.kind == GroupKind::Smart).then(|| m.source.clone()), m.name.clone()
            );
            let mut seen = BTreeSet::new();
            let mut reordered = Vec::new();
            for regex in &runtime.filter {
                for member in &proxies {
                    if regex.is_match(&member.name).unwrap_or(false) && seen.insert(identity(member)) {
                        reordered.push(member.clone());
                    }
                }
            }
            for member in &proxies {
                if seen.insert(identity(member)) {
                    reordered.push(member.clone());
                }
            }
            proxies = reordered;
        }

        if !runtime.exclude_filter.is_empty() {
            proxies.retain(|member| {
                !runtime
                    .exclude_filter
                    .iter()
                    .any(|regex| regex.is_match(&member.name).unwrap_or(true))
            });
        }
        if !def.exclude_type.is_empty() {
            proxies.retain(|member| {
                let kind = self.member_type_name(&member.reference);
                !def.exclude_type
                    .iter()
                    .any(|exclude| exclude.eq_ignore_ascii_case(kind))
            });
        }

        if proxies.is_empty() {
            proxies.extend(self.empty_fallback(&def.empty_fallback));
        }
        MemberCache { revision, versions, members: proxies.into() }
    }

    fn member_type_name(&self, reference: &MemberRef) -> &'static str {
        match reference {
            MemberRef::Proxy(proxy) => proxy.adapter_type_name(),
            MemberRef::Group(position) => match self.groups[*position].def.kind {
                GroupKind::Select => "Selector",
                GroupKind::UrlTest => "URLTest",
                GroupKind::Fallback => "Fallback",
                GroupKind::LoadBalance => "LoadBalance",
                GroupKind::Smart => "Smart",
            },
            MemberRef::Builtin(Builtin::Direct) => "Direct",
            MemberRef::Builtin(Builtin::Compatible) => "Compatible",
            MemberRef::Builtin(Builtin::Reject) => "Reject",
            MemberRef::Builtin(Builtin::RejectDrop) => "RejectDrop",
        }
    }

    fn empty_fallback(&self, fallback: &EmptyFallback) -> Option<Member> {
        Some(match fallback {
            EmptyFallback::Fail => return None,
            EmptyFallback::Compatible => Member {
                name: "COMPATIBLE".to_string(),
                provider_generation: None,
                source: MemberSource::EmptyFallback,
                reference: MemberRef::Builtin(Builtin::Compatible),
            },
            EmptyFallback::Direct => Member {
                name: "DIRECT".to_string(),
                provider_generation: None,
                source: MemberSource::EmptyFallback,
                reference: MemberRef::Builtin(Builtin::Direct),
            },
            EmptyFallback::Reject => Member {
                name: "REJECT".to_string(),
                provider_generation: None,
                source: MemberSource::EmptyFallback,
                reference: MemberRef::Builtin(Builtin::Reject),
            },
            EmptyFallback::RejectDrop => Member {
                name: "REJECT-DROP".to_string(),
                provider_generation: None,
                source: MemberSource::EmptyFallback,
                reference: MemberRef::Builtin(Builtin::RejectDrop),
            },
            EmptyFallback::Pass | EmptyFallback::PassRule => {
                let name = if *fallback == EmptyFallback::Pass { "PASS" } else { "PASS-RULE" };
                Member {
                    name: name.to_owned(),
                    provider_generation: None,
                    source: MemberSource::EmptyFallback,
                    reference: self.resolve_inline_name(name),
                }
            }
            EmptyFallback::Proxy(index) => {
                let proxy = self.inline[*index].clone();
                Member {
                    name: proxy.name.clone(),
                    provider_generation: None,
                    source: MemberSource::EmptyFallback,
                    reference: MemberRef::Proxy(proxy),
                }
            }
        })
    }

    pub(crate) fn builtin_probe_history(&self, name: &str) -> &ProbeHistory {
        &self.builtin_history[match name {
            "COMPATIBLE" => 1,
            "REJECT" => 2,
            "REJECT-DROP" => 3,
            _ => 0,
        }]
    }

    pub(crate) fn adapter_probe_history<'a>(
        &'a self,
        name: &str,
        reference: &'a MemberRef,
    ) -> &'a ProbeHistory {
        match reference {
            MemberRef::Proxy(proxy) => proxy.probe_history(),
            MemberRef::Group(position) => &self.groups[*position].probe_history,
            MemberRef::Builtin(_) => self.builtin_probe_history(name),
        }
    }

    pub(crate) fn probe_changes(&self) -> watch::Receiver<Option<u64>> {
        self.probe_epoch.subscribe()
    }

    pub(crate) fn record_probe(
        &self,
        epoch: u64,
        history: &ProbeHistory,
        url: &str,
        delay: u16,
        matched: bool,
        configured: bool,
    ) {
        let current = self.probe_epoch.borrow();
        if *current == Some(epoch) {
            history.record(url, delay, matched, configured);
        }
    }

    fn alive_for(&self, member: &Member, url: &str) -> bool {
        !member.unavailable() && self.adapter_probe_history(&member.name, &member.reference).status(url).0
    }

    fn last_delay_for(&self, member: &Member, url: &str) -> u16 {
        self.adapter_probe_history(&member.name, &member.reference).status(url).1.unwrap_or(UNKNOWN_DELAY)
    }

    fn status_member(&self, member: &Member, url: &str) -> MemberHealth {
        let (alive, delay) = self.adapter_probe_history(&member.name, &member.reference).status(url);
        MemberHealth {
            name: member.name.clone(),
            alive: !member.unavailable() && alive,
            delay,
        }
    }

    fn now(&self, position: usize, members: &[Member], membership: u64) -> Option<Member> {
        let runtime = &self.groups[position];
        match runtime.def.kind {
            GroupKind::Select => self.select_member(runtime, members),
            GroupKind::UrlTest => self.fast_member(position, members, membership).map(|(member, _)| member),
            GroupKind::Fallback => self.fallback_member(runtime, members),
            GroupKind::LoadBalance | GroupKind::Smart => None,
        }
    }

    fn select_member(&self, runtime: &GroupRuntime, members: &[Member]) -> Option<Member> {
        let state = runtime
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let wanted = state
            .selected
            .as_deref()
            .or(runtime.def.default_selected.as_deref());
        if let Some(wanted) = wanted {
            if let Some(member) = members.iter().find(|member| member.name == wanted) {
                return Some(member.clone());
            }
        }
        members.iter().find(|member| !member.unavailable()).or_else(|| members.first()).cloned()
    }

    fn fast_member(&self, position: usize, members: &[Member], membership: u64) -> Option<(Member, bool)> {
        let runtime = &self.groups[position];
        let def = &runtime.def;
        let mut state = runtime
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Pinned `URLTest.fastSingle` (`singledo.NewSingle(10s)`): a resolution
        // inside the window returns the cached computation unchanged, even
        // when the health data changed meanwhile, provided it still points at
        // the same member snapshot.
        let now = self.clock_now();
        if let Some(cached) = &state.fast_cache {
            if cached.membership == membership
                && now.saturating_duration_since(cached.computed) < self.fast_cache_window()
            {
                return Some((members[cached.index].clone(), false));
            }
        }
        // A fixed selection wins while it is alive.
        if let Some(selected) = &state.selected {
            if let Some(index) = members
                .iter()
                .position(|member| member.name == *selected && self.alive_for(member, &def.url))
            {
                self.cache_fast_member(&mut state, members, membership, index, &def.url, now);
                return Some((members[index].clone(), false));
            }
        }
        let first_index = members.iter().position(|member| !member.unavailable()).unwrap_or(0);
        let first = members.get(first_index)?;
        let mut fast = first;
        let mut min_delay = self.last_delay_for(first, &def.url);
        let mut fast_not_exist = state.fast_node.is_none();
        for member in &members[first_index + 1..] {
            if state
                .fast_node
                .as_deref()
                .is_some_and(|node| node == member.name)
            {
                fast_not_exist = false;
            }
            if !self.alive_for(member, &def.url) {
                continue;
            }
            let delay = self.last_delay_for(member, &def.url);
            if delay < min_delay {
                fast = member;
                min_delay = delay;
            }
        }
        let replace = match state.fast_node.as_deref() {
            None => true,
            Some(node) => {
                let previous = members.iter().find(|member| member.name == node);
                match previous {
                    None => true,
                    Some(previous) => {
                        fast_not_exist
                            || !self.alive_for(previous, &def.url)
                            || u32::from(self.last_delay_for(previous, &def.url))
                                > u32::from(self.last_delay_for(fast, &def.url))
                                    + u32::from(def.tolerance)
                    }
                }
            }
        };
        let node = if replace {
            &fast.name
        } else {
            state.fast_node.as_ref().unwrap_or(&fast.name)
        };
        let index = members
            .iter()
            .position(|member| &member.name == node)?;
        self.cache_fast_member(&mut state, members, membership, index, &def.url, now);
        Some((
            members[index].clone(),
            state.awaiting_network_probe && state.selected.is_none(),
        ))
    }

    fn cache_fast_member(
        &self,
        state: &mut GroupState,
        members: &[Member],
        membership: u64,
        index: usize,
        url: &str,
        now: Instant,
    ) {
        let member = &members[index];
        // Let a new path serve immediately while its first fresh probe is pending.
        if state.awaiting_network_probe && self.last_delay_for(member, url) == UNKNOWN_DELAY {
            return;
        }
        state.awaiting_network_probe = false;
        state.fast_node = Some(member.name.clone());
        state.fast_cache = Some(FastSelection { membership, index, computed: now });
    }

    fn fallback_member(&self, runtime: &GroupRuntime, members: &[Member]) -> Option<Member> {
        let def = &runtime.def;
        let mut state = runtime
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut selected = state.selected.clone();
        for member in members {
            match &selected {
                None => {
                    if self.alive_for(member, &def.url) {
                        return Some(member.clone());
                    }
                }
                Some(name) if *name == member.name => {
                    if self.alive_for(member, &def.url) {
                        return Some(member.clone());
                    }
                    // Pinned clears the fixed choice when it died and keeps
                    // scanning the remaining members.
                    state.selected = None;
                    selected = None;
                }
                Some(_) => {}
            }
        }
        members.first().cloned()
    }

    fn load_balance_member(
        &self,
        position: usize,
        members: &[Member],
        target: &crate::rules::Target,
        touch: bool,
    ) -> Option<Member> {
        let runtime = &self.groups[position];
        let def = &runtime.def;
        if members.is_empty() {
            return None;
        }
        let mut state = runtime
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match def.strategy {
            LoadBalanceStrategy::RoundRobin => {
                let length = members.len();
                let mut index = state.round_robin % length;
                for _ in 0..length {
                    let member = &members[index];
                    if self.alive_for(member, &def.url) {
                        if touch {
                            state.round_robin = (index + 1) % length;
                        }
                        return Some(member.clone());
                    }
                    index = (index + 1) % length;
                }
                members.first().cloned()
            }
            LoadBalanceStrategy::ConsistentHashing => {
                let key = balance_hash(target, def);
                let buckets = members.len() as i64;
                for retry in 0..5 {
                    let index = jump_hash(key.wrapping_add(retry), buckets) as usize;
                    let member = &members[index];
                    if self.alive_for(member, &def.url) {
                        return Some(member.clone());
                    }
                }
                for member in members {
                    if self.alive_for(member, &def.url) {
                        return Some(member.clone());
                    }
                }
                members.first().cloned()
            }
            LoadBalanceStrategy::StickySessions => {
                let key = balance_hash(target, def);
                let now = self.clock_now();
                let length = members.len();
                let pick = || {
                    let nanos = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64;
                    jump_hash(key.wrapping_add(nanos), length as i64) as usize
                };
                let mut index = state.sticky.lookup(key, now)
                    .filter(|&i| i < length)
                    .unwrap_or_else(pick);
                for _ in 1..5 {
                    let member = &members[index];
                    if self.alive_for(member, &def.url) {
                        if touch {
                            state.sticky.remember(key, index, now);
                        }
                        return Some(member.clone());
                    }
                    index = pick();
                }
                if touch {
                    state.sticky.set(key, 0, now);
                }
                members.first().cloned()
            }
        }
    }

    /// Resolve one rule action to a leaf outbound for a real dial. `touch`
    /// updates the health-check idle timer (pinned `GetProxies(true)`).
    pub fn resolve_action(
        &self,
        action: Action,
        target: &crate::rules::Target,
        touch: bool,
    ) -> Result<Selected, GroupError> {
        // Ordinary resolve_action historically leaves capability checking to
        // its caller. Smart must filter UDP even for forced-action callers.
        let plan = self.resolve_dial_plan(action, target, touch, false)?;
        Ok(plan.primary.selected)
    }

    /// Return a single ordinary route or a Smart primary plus one distinct
    /// backup. Call once per new flow and retain this decision through dial.
    pub fn resolve_dial_plan(
        &self,
        action: Action,
        target: &crate::rules::Target,
        touch: bool,
        require_udp: bool,
    ) -> Result<DialPlan, GroupError> {
        let (selected, name) = match action {
            Action::Direct | Action::Compatible => (Selected::Direct, action.as_str().to_owned()),
            Action::Reject => (Selected::Reject, "REJECT".to_owned()),
            Action::RejectDrop => (Selected::RejectDrop, "REJECT-DROP".to_owned()),
            Action::Pass | Action::PassRule => {
                let name = action.as_str();
                let proxy = self.pass_adapter(name).expect("PASS or PASS-RULE").clone();
                (Selected::Proxy { proxy, path: Vec::new() }, name.to_owned())
            }
            Action::Proxy(index) => {
                let proxy = self.inline.get(index).ok_or_else(|| {
                    GroupError::NotDialable(
                        "<rule>".into(),
                        format!("proxies[{index}]"),
                        "the configured proxy index is stale".into(),
                    )
                })?;
                if let Some(reason) = proxy.unavailable_reason() {
                    return Err(GroupError::NotDialable(
                        "<rule>".into(),
                        proxy.name.clone(),
                        reason.into(),
                    ));
                }
                if require_udp && !proxy.udp_enabled() {
                    return Err(GroupError::UdpDisabled);
                }
                (
                    Selected::Proxy {
                        proxy: proxy.clone(),
                        path: Vec::new(),
                    },
                    proxy.name.clone(),
                )
            }
            Action::Group(index) => {
                return self.resolve_group_dial_plan(index, target, touch, require_udp, false);
            }
        };
        Ok(DialPlan::one(DialCandidate::new(
            selected,
            name,
            MemberSource::Inline,
        )))
    }

    fn resolve_group_dial_plan(
        &self,
        index: usize,
        target: &crate::rules::Target,
        touch: bool,
        require_udp: bool,
        probe: bool,
    ) -> Result<DialPlan, GroupError> {
        let mut context = Resolution { data_plane: touch && !probe, probe, ..Default::default() };
        let result = self.group_plan(index, target, &mut context, touch, require_udp);
        if context.data_plane {
            if let (Some(group), Err(error)) = (context.smart_group, &result) {
                let reason = match error {
                    GroupError::SmartOffline(_) => "offline",
                    GroupError::SmartUdpDisabled(_) | GroupError::UdpDisabled => "udp_disabled",
                    _ => "exhausted",
                };
                self.record_smart_event(&self.groups[group].def.name, "", reason, "selection");
            } else if let Ok(plan) = &result {
                if plan.primary.rejected() {
                    if let Some(token) = plan.primary.smart.first() {
                        self.record_smart_event(&token.group, &plan.primary.leaf, "rejected", "selection");
                    }
                }
            }
            if !require_udp || result.is_ok() {
                self.dials.fetch_add(1, Ordering::Relaxed);
            }
        }
        result
    }

    pub(crate) fn resolve_rule_plan(
        &self, action: Action, target: &crate::rules::Target, require_udp: bool,
    ) -> Result<DialPlan, GroupError> {
        if matches!(action, Action::Group(_))
            && (self.has_group_pass || self.has_inline_rematch || self.providers.has_rematch())
        {
            if let Some(plan) = self.preview_rule_group(action, target).filter(|plan| {
                matches!(plan.primary.selected.proxy_protocol(), Some(Protocol::Pass | Protocol::Rematch(_)))
            }) {
                return Ok(plan);
            }
        }
        self.resolve_dial_plan(action, target, true, require_udp)
    }

    pub(crate) fn rule_group_selects_pass(&self, action: Action, target: &crate::rules::Target, marker: &Protocol) -> bool {
        self.has_group_pass && self.preview_rule_group(action, target)
            .is_some_and(|plan| plan.primary.selected.proxy_protocol() == Some(marker))
    }

    fn preview_rule_group(&self, action: Action, target: &crate::rules::Target) -> Option<DialPlan> {
        let Action::Group(index) = action else { return None };
        // Rule continuation ignores UDP restrictions and leaves group cursors alone.
        let mut preview = Resolution { peek: true, ..Default::default() };
        self.group_plan(index, target, &mut preview, false, false).ok()
    }

    fn group_plan<'a>(
        &'a self,
        position: usize,
        target: &crate::rules::Target,
        context: &mut Resolution<'a>,
        touch: bool,
        require_udp: bool,
    ) -> Result<DialPlan, GroupError> {
        if !touch {
            if let Some(plan) = context.previews.get(&(position, require_udp)) {
                return plan.clone();
            }
        }
        if context.visiting.contains(&position) {
            return Err(GroupError::UnknownGroup(format!(
                "circular proxy group reference at '{}'",
                self.groups[position].def.name
            )));
        }
        let runtime = &self.groups[position];
        if runtime.def.kind == GroupKind::Smart { context.smart_group.get_or_insert(position); }
        let udp = require_udp
            || (runtime.def.kind == GroupKind::Smart
                && target.network == Some(crate::config::NetworkKind::Udp));
        if udp && runtime.def.disable_udp && !context.peek {
            return Err(if runtime.def.kind == GroupKind::Smart {
                GroupError::SmartUdpDisabled(runtime.def.name.clone())
            } else {
                GroupError::UdpDisabled
            });
        }
        if touch && !udp {
            self.touch_group(position, context.data_plane);
        }
        context.visiting.push(position);
        let (members, membership) = self.versioned_member_snapshot(position);
        let result = if runtime.def.kind == GroupKind::Smart {
            let mut options = Vec::new();
            let mut last_error = GroupError::Empty(runtime.def.name.clone());
            for member in members.iter() {
                let preview = match &member.reference {
                    MemberRef::Group(_) => self.member_plan(position, member, target, context, false, udp)
                        .map(|plan| RoutePreview::Group(Box::new(plan))),
                    _ => self.select_leaf(position, member, context, udp).map(RoutePreview::Leaf),
                };
                match preview {
                    Ok(preview) => {
                        let (alive, delay) = self.adapter_probe_history(&member.name, &member.reference)
                            .status(&runtime.def.url);
                        options.push(OptionRoute {
                            member,
                            preview,
                            probe_alive: alive,
                            probe_delay: delay.unwrap_or(UNKNOWN_DELAY),
                        });
                    }
                    Err(error) => last_error = error,
                }
            }
            if options.is_empty() {
                Err(match last_error {
                    GroupError::UdpDisabled => GroupError::SmartUdpDisabled(runtime.def.name.clone()),
                    other => other,
                })
            } else {
                let now = self.clock_now();
                let smart = context.smart.get_or_insert_with(|| {
                    self.smart.lock().unwrap_or_else(|p| p.into_inner())
                });
                if self.smart_retired.load(Ordering::Acquire) {
                    return Err(GroupError::SmartRetired(runtime.def.name.clone()));
                }
                if !self.smart_network_online() {
                    return Err(GroupError::SmartOffline(runtime.def.name.clone()));
                }
                let mut plan = smart.choose(
                    &runtime.def.name,
                    target,
                    udp,
                    options,
                    touch && !context.probe,
                    context.data_plane,
                    now,
                );
                let generation = self.smart_flow_generation.load(Ordering::Acquire);
                plan.primary.flow_generation = generation;
                if let Some(backup) = &mut plan.backup { backup.flow_generation = generation; }
                if touch && !context.probe {
                    for token in plan.primary.smart.iter_mut().skip(1) {
                        smart.commit_preview(token, now);
                    }
                    if let Some(backup) = &mut plan.backup {
                        for token in &mut backup.smart { smart.prepare_backup(token); }
                    }
                }
                Ok(plan)
            }
        } else {
            let mut recovering = false;
            let member = match runtime.def.kind {
                GroupKind::Select => self.select_member(runtime, &members),
                GroupKind::UrlTest => self.fast_member(position, &members, membership).map(|(member, provisional)| {
                    recovering = provisional;
                    member
                }),
                GroupKind::Fallback => self.fallback_member(runtime, &members),
                GroupKind::LoadBalance => {
                    // Existing ordinary resolutions advance this strategy even
                    // when the caller does not touch health timers. Only an
                    // unchosen Smart preview must leave its cursor in place.
                    let speculative = context.visiting.iter().any(|i| self.groups[*i].def.kind == GroupKind::Smart);
                    self.load_balance_member(position, &members, target, !context.peek && (touch || !speculative))
                }
                GroupKind::Smart => unreachable!(),
            };
            match member {
                Some(member) => self.member_plan(
                    position, &member, target, context, touch,
                    udp && runtime.def.kind != GroupKind::LoadBalance,
                ).map(|mut plan| {
                    if recovering && context.data_plane && target.network.is_some()
                        && (!udp || context.visiting.iter().any(|&index| self.groups[index].def.kind == GroupKind::Smart))
                        && plan.backup.is_none()
                    {
                        plan.backup = self.url_test_recovery_backup(position, &members, &member, udp);
                    }
                    plan
                }),
                None => Err(GroupError::Empty(runtime.def.name.clone())),
            }
        };
        context.visiting.pop();
        let mut plan = match result {
            Ok(plan) => plan,
            Err(error) => {
                if !touch {
                    context
                        .previews
                        .insert((position, require_udp), Err(error.clone()));
                }
                return Err(error);
            }
        };
        if touch && runtime.def.kind == GroupKind::Smart {
            for (i, group) in plan.primary.path.iter().enumerate() {
                if let Some(&index) = self.index.get(group) {
                    self.touch_group(index, context.data_plane);
                    let child = &self.groups[index];
                    if child.def.kind == GroupKind::LoadBalance {
                        let selected = plan.primary.path.get(i + 1).unwrap_or(&plan.primary.leaf);
                        let members = self.member_snapshot(index);
                        if let Some(chosen) = members.iter().position(|m| &m.name == selected) {
                            let mut state = child.state.lock().unwrap_or_else(|p| p.into_inner());
                            match child.def.strategy {
                                LoadBalanceStrategy::RoundRobin => {
                                    state.round_robin = (chosen + 1) % members.len()
                                }
                                LoadBalanceStrategy::StickySessions => {
                                    state.sticky.remember(
                                        balance_hash(target, &child.def),
                                        chosen,
                                        self.clock_now(),
                                    );
                                }
                                LoadBalanceStrategy::ConsistentHashing => {}
                            }
                        }
                    }
                }
            }
        }
        if touch && udp {
            self.touch_group(position, context.data_plane);
        }
        if runtime.def.disable_udp
            && !context.peek
            && target.network == Some(crate::config::NetworkKind::Udp)
            && !plan.primary.smart.is_empty()
        {
            return Err(GroupError::SmartUdpDisabled(runtime.def.name.clone()));
        }
        plan.prepend_group(&runtime.def.name);
        if !touch {
            context
                .previews
                .insert((position, require_udp), Ok(plan.clone()));
        }
        Ok(plan)
    }

    fn url_test_recovery_backup(
        &self,
        position: usize,
        members: &[Member],
        primary: &Member,
        udp: bool,
    ) -> Option<DialCandidate> {
        let MemberRef::Proxy(current) = &primary.reference else { return None };
        if current.protocol.closes_stream() || matches!(current.protocol, Protocol::Direct | Protocol::Dns)
            || (udp && !crate::smart_udp::can_prepare_association(current))
        {
            return None;
        }
        let epoch = (*self.probe_epoch.borrow())?;
        if !self.health_probes_enabled() || self.configured_health_tasks(position).next().is_none() {
            return None;
        }
        let url = &self.groups[position].def.url;
        let (member, proxy) = members.iter().filter_map(|member| {
            let MemberRef::Proxy(proxy) = &member.reference else { return None };
            if member.unavailable()
                || proxy.protocol.closes_stream()
                || matches!(proxy.protocol, Protocol::Direct | Protocol::Dns)
                || (udp && !crate::smart_udp::can_prepare_association(proxy))
                || (proxy.protocol == current.protocol && proxy.dialer == current.dialer)
                || !self.alive_for(member, url)
            {
                return None;
            }
            Some((member, proxy))
        }).min_by_key(|(member, _)| self.last_delay_for(member, url))?;
        let mut backup = DialCandidate::for_member(
            Selected::Proxy { proxy: proxy.clone(), path: Vec::new() }, member,
        );
        backup.url_test_recovery = Some(Arc::new(UrlTestRecovery { group: position, epoch }));
        Some(backup)
    }

    fn member_plan<'a>(
        &'a self,
        position: usize,
        member: &Member,
        target: &crate::rules::Target,
        context: &mut Resolution<'a>,
        touch: bool,
        udp: bool,
    ) -> Result<DialPlan, GroupError> {
        if let MemberRef::Group(inner) = &member.reference {
            let plan = self.group_plan(*inner, target, context, touch, udp)?;
            // A nested load-balance group reports UDP support at group
            // level. Its selected leaf still must actually support UDP when
            // used as a candidate of a Smart group.
            if udp
                && self.groups[position].def.kind == GroupKind::Smart
                && !context.peek
                && (self.path_disables_udp(&plan.primary.path)
                    || matches!(&plan.primary.selected, Selected::Proxy {proxy, ..} if !proxy.udp_enabled()))
            {
                return Err(GroupError::UdpDisabled);
            }
            return Ok(plan);
        }
        let selected = self.select_leaf(position, member, context, udp)?;
        Ok(DialPlan::one(DialCandidate::for_member(selected, member)))
    }

    fn select_leaf(
        &self,
        position: usize,
        member: &Member,
        context: &Resolution<'_>,
        udp: bool,
    ) -> Result<Selected, GroupError> {
        let selected = match &member.reference {
            MemberRef::Group(_) => unreachable!("group members need recursive resolution"),
            MemberRef::Builtin(Builtin::Direct | Builtin::Compatible) => {
                let def = &self.groups[position].def;
                let implicit = match def.fallback_origin {
                    FallbackOrigin::Configured => false,
                    FallbackOrigin::Default => member.source == MemberSource::EmptyFallback,
                    FallbackOrigin::ExpandedDefault => true,
                };
                if implicit && context.visiting.iter().any(|i| self.groups[*i].def.kind == GroupKind::Smart) {
                    return Err(GroupError::Empty(def.name.clone()));
                }
                Selected::Direct
            }
            MemberRef::Builtin(Builtin::Reject) => Selected::Reject,
            MemberRef::Builtin(Builtin::RejectDrop) => Selected::RejectDrop,
            MemberRef::Proxy(proxy) => {
                if let Some(reason) = proxy.unavailable_reason() {
                    return Err(GroupError::NotDialable(
                        self.groups[position].def.name.clone(),
                        proxy.name.clone(),
                        reason.into(),
                    ));
                }
                if udp && !proxy.udp_enabled() {
                    return Err(GroupError::UdpDisabled);
                }
                Selected::Proxy {
                    proxy: proxy.clone(),
                    path: Vec::new(),
                }
            }
        };
        Ok(selected)
    }

    /// Submit a stage observed on the actual connection. Provider replacement
    /// during a dial must not assign the old result to the new membership.
    pub fn observe_smart(&self, candidate: &DialCandidate, observation: SmartObservation) {
        if candidate.smart.is_empty() || !self.current_candidate_source(candidate) {
            return;
        }
        let now = self.clock_now();
        let mut state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
        if self.smart_retired.load(Ordering::Acquire) || !self.smart_network_online() { return; }
        for token in &candidate.smart {
            state.observe(token, observation, now);
        }
    }

    fn current_candidate_source(&self, candidate: &DialCandidate) -> bool {
        match &candidate.source {
            MemberSource::Provider(name) => self.providers.proxy_provider(name)
                .and_then(|provider| provider.snapshot().smart_revision(&candidate.leaf)) == candidate.provider_generation,
            _ => true,
        }
    }

    pub(crate) fn current_smart_flow(&self, candidate: &DialCandidate) -> bool {
        !self.smart_retired.load(Ordering::Acquire) && self.smart_network_online()
            && self.current_candidate_source(candidate)
            && candidate.flow_generation == self.smart_flow_generation.load(Ordering::Acquire)
    }

    /// Do not queue a hedge: if any nested Smart group already has an extra
    /// handshake in flight, continue with the request's primary connection.
    pub(crate) fn try_smart_backup(
        &self,
        backup: &DialCandidate,
    ) -> Option<Vec<tokio::sync::SemaphorePermit<'_>>> {
        let recovery = backup.url_test_recovery.as_deref();
        if (backup.smart.is_empty() && recovery.is_none())
            || (!backup.smart.is_empty() && !self.current_smart_flow(backup))
        {
            return None;
        }
        let mut permits: Vec<_> = backup.smart.iter().map(|token| {
            let index = *self.index.get(token.group.as_ref())?;
            self.groups[index].backup_slot.try_acquire().ok()
        }).collect::<Option<_>>()?;
        if let Some(recovery) = recovery {
            let group = &self.groups[recovery.group];
            permits.push(group.backup_slot.try_acquire().ok()?);
            if !self.health_probes_enabled() || *self.probe_epoch.borrow() != Some(recovery.epoch) {
                return None;
            }
            let Selected::Proxy { proxy, .. } = &backup.selected else { return None };
            let members = self.member_snapshot(recovery.group);
            if !members.iter().any(|member| {
                matches!(&member.reference, MemberRef::Proxy(current) if Arc::ptr_eq(current, proxy))
            }) {
                return None;
            }
            let state = group.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.selected.is_some()
                || (!state.awaiting_network_probe && state.fast_node.as_deref() != Some(&backup.leaf))
            {
                return None;
            }
        }
        Some(permits)
    }

    pub fn reset_smart_history(&self) {
        self.smart_flow_generation.fetch_add(1, Ordering::AcqRel);
        let _ = self.clear_smart();
    }

    /// Pinned `GroupBase.Touch()`: touch every provider attached to the group.
    /// The inline block is the group's own compatible provider, so its
    /// `lastTouch` is the group timestamp; every `use` provider gets its own.
    fn touch_group(&self, position: usize, business: bool) {
        let now = Instant::now();
        let group = &self.groups[position];
        {
            let mut activity = group.activity.lock().unwrap_or_else(|p| p.into_inner());
            activity.touched = Some(now);
            if business && matches!(group.def.kind, GroupKind::UrlTest | GroupKind::Fallback | GroupKind::Smart) {
                activity.business = Some(now);
            }
        }
        let mut touched = self
            .provider_touched
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for provider in &group.def.use_providers {
            touched.insert(provider.clone(), now);
        }
    }

    /// Resolve a dialer group using the next proxy's server as the destination.
    /// The returned chain owns provider members so a provider refresh cannot
    /// change a connection's path while its handshakes are in progress.
    pub(crate) fn proxy_chain(
        &self,
        proxy: &Arc<Proxy>,
        network: crate::config::NetworkKind,
        probe: bool,
    ) -> Result<Vec<Arc<Proxy>>, outbound::DialError> {
        self.extend_proxy_chain(vec![proxy.clone()], network, probe, |plan, _, _| plan.primary.selected)
    }

    pub(crate) fn tcp_proxy_chain(
        &self,
        proxy: &Arc<Proxy>,
    ) -> Result<(Vec<Arc<Proxy>>, Option<Box<SmartDialer>>), outbound::DialError> {
        use crate::config::NetworkKind;
        self.smart_proxy_chain(proxy, NetworkKind::Tcp)
    }

    pub(crate) fn smart_proxy_chain(
        &self,
        proxy: &Arc<Proxy>,
        requested: crate::config::NetworkKind,
    ) -> Result<(Vec<Arc<Proxy>>, Option<Box<SmartDialer>>), outbound::DialError> {
        use crate::config::NetworkKind;
        let mut smart = None;
        let hops = self.extend_proxy_chain(vec![proxy.clone()], requested, false, |plan, prefix_len, network| {
            if (requested == NetworkKind::Tcp && network != requested) || plan.primary.smart.is_empty()
                || !matches!(plan.primary.selected, Selected::Proxy { .. })
            {
                return plan.primary.selected;
            }
            let selected = plan.primary.selected.clone();
            smart = Some(Box::new(SmartDialer { primary: plan.primary, backup: plan.backup, prefix_len, network }));
            selected
        })?;
        // Only the directly dialed hop owns a socket connect failure.
        let smart = smart.filter(|dialer| dialer.prefix_len + 1 == hops.len());
        Ok((hops, smart))
    }

    pub(crate) fn backup_proxy_chain(
        &self,
        hops: &[Arc<Proxy>],
        dialer: &SmartDialer,
        backup: &DialCandidate,
    ) -> Result<Vec<Arc<Proxy>>, outbound::DialError> {
        let mut prefix = hops[..dialer.prefix_len].to_vec();
        match &backup.selected {
            Selected::Direct => Ok(prefix),
            Selected::Proxy { proxy, path } => {
                if dialer.network == crate::config::NetworkKind::Udp && self.path_disables_udp(path) {
                    return Err(outbound::DialError::Chain("the Smart dialer backup disables UDP".into()));
                }
                Self::validate_dialer(&prefix, proxy, &proxy.name)?;
                prefix.push(proxy.clone());
                self.extend_proxy_chain(prefix, dialer.network, false, |plan, _, _| plan.primary.selected)
            }
            Selected::Reject | Selected::RejectDrop => {
                Err(outbound::DialError::Chain("the Smart dialer backup rejected the connection".into()))
            }
        }
    }

    fn extend_proxy_chain(
        &self,
        mut hops: Vec<Arc<Proxy>>,
        mut network: crate::config::NetworkKind,
        probe: bool,
        mut select: impl FnMut(DialPlan, usize, crate::config::NetworkKind) -> Selected,
    ) -> Result<Vec<Arc<Proxy>>, outbound::DialError> {
        while let Some(current) = hops.last() {
            // Tailscale's control plane and DERP transport both run over TCP/TLS,
            // even when carrying UDP datagrams inside the WireGuard overlay.
            network = if matches!(current.protocol, Protocol::Tailscale(_)) {
                crate::config::NetworkKind::Tcp
            } else {
                outbound::udp::dialer_network(&current.protocol, network)
            };
            if let Some(reason) = current.unavailable_reason() {
                return Err(outbound::DialError::Chain(format!("{}: {reason}", current.name)));
            }
            let Some(name) = current.dialer_proxy().filter(|name| !name.is_empty()) else { break };
            let next = if let Some(index) = self.inline_position(name) {
                self.inline[index].clone()
            } else if let Some(&position) = self.index.get(name) {
                let (host, port) = current.server();
                let mut target = crate::rules::Target::new(host, host.parse().ok())
                    .with_port(port)
                    .with_network(network);
                if network == crate::config::NetworkKind::Udp && self.groups[position].def.disable_udp {
                    return Err(outbound::DialError::Chain(format!("dialer group '{name}' disables UDP")));
                }
                if network == crate::config::NetworkKind::Udp {
                    target.udp_port_pool = current.port_pool_key();
                }
                let plan = self.resolve_group_dial_plan(position, &target, true, false, probe)
                    .map_err(|error| outbound::DialError::Chain(error.to_string()))?;
                match select(plan, hops.len(), network) {
                    Selected::Direct => break,
                    Selected::Proxy { proxy, path } => {
                        if network == crate::config::NetworkKind::Udp && self.path_disables_udp(&path) {
                            return Err(outbound::DialError::Chain(format!("dialer group '{name}' disables UDP")));
                        }
                        proxy
                    }
                    Selected::Reject | Selected::RejectDrop => {
                        return Err(outbound::DialError::Chain(format!("dialer group '{name}' selected REJECT")));
                    }
                }
            } else {
                match name {
                    "DIRECT" | "COMPATIBLE" => break,
                    "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" => return Err(outbound::DialError::Chain(format!("dialer '{name}' rejected the connection"))),
                    _ => return Err(outbound::DialError::Chain(format!("dialer-proxy '{name}' not found"))),
                }
            };
            Self::validate_dialer(&hops, &next, name)?;
            hops.push(next);
        }
        Ok(hops)
    }

    fn validate_dialer(hops: &[Arc<Proxy>], next: &Arc<Proxy>, via: &str) -> Result<(), outbound::DialError> {
        if matches!(next.protocol, Protocol::Reject | Protocol::Pass | Protocol::PassRule) {
            return Err(outbound::DialError::Chain(format!("dialer '{}' rejected the connection", next.name)));
        }
        if hops.iter().any(|hop| Arc::ptr_eq(hop, next) || hop == next) {
            return Err(outbound::DialError::Chain(format!("circular dialer-proxy dependency through '{via}'")));
        }
        Ok(())
    }

    /// Group status list for hosts (T25 builds `/proxies` from this).
    pub fn snapshot(&self) -> Vec<GroupStatus> {
        self.groups
            .iter()
            .enumerate()
            .map(|(position, runtime)| self.status(position, runtime))
            .collect()
    }

    pub(crate) fn group_definition(&self, name: &str) -> Option<&ProxyGroup> {
        Some(&self.groups[*self.index.get(name)?].def)
    }

    pub(crate) fn compatible_provider_group(&self, name: &str) -> Option<&ProxyGroup> {
        let def = self.group_definition(name)?;
        (!def.synthetic && !def.proxies.is_empty()).then_some(def)
    }

    pub fn group_status(&self, name: &str) -> Option<GroupStatus> {
        self.index
            .get(name)
            .map(|position| self.status(*position, &self.groups[*position]))
    }

    fn status(&self, position: usize, runtime: &GroupRuntime) -> GroupStatus {
        let (members, membership) = self.versioned_member_snapshot(position);
        let now = if runtime.def.kind == GroupKind::Smart {
            self.smart.lock().unwrap_or_else(|p| p.into_inner())
                .most_used(&runtime.def.name, &members, self.clock_now()).unwrap_or_default()
        } else {
            self.now(position, &members, membership).map(|member| member.name).unwrap_or_default()
        };
        let state = runtime
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fixed = state.selected.clone();
        GroupStatus {
            name: runtime.def.name.clone(),
            kind: runtime.def.kind.as_str(),
            now,
            all: members.iter().map(|member| member.name.clone()).collect(),
            fixed,
            default_selected: if runtime.def.kind == GroupKind::Select {
                runtime.def.default_selected.clone()
            } else {
                None
            },
            test_url: runtime.def.url.clone(),
            expected_status: runtime.def.expected_status.as_spec(),
            hidden: runtime.def.hidden,
            icon: runtime.def.icon.clone(),
            empty_fallback: match runtime.def.empty_fallback {
                EmptyFallback::Fail => String::new(),
                EmptyFallback::Compatible => "COMPATIBLE".to_string(),
                EmptyFallback::Direct => "DIRECT".to_string(),
                EmptyFallback::Reject => "REJECT".to_string(),
                EmptyFallback::RejectDrop => "REJECT-DROP".to_string(),
                EmptyFallback::Pass => "PASS".to_string(),
                EmptyFallback::PassRule => "PASS-RULE".to_string(),
                EmptyFallback::Proxy(index) => self.inline[index].name.clone(),
            },
            members: members
                .iter()
                .map(|member| self.status_member(member, &runtime.def.url))
                .collect(),
        }
    }

    /// Fix a group selection (pinned `Selector.Set`/`Fallback.Set`). `false`
    /// means the name is not a current member and nothing changed.
    pub fn select(&self, group: &str, member: &str) -> Result<bool, GroupError> {
        let position = *self
            .index
            .get(group)
            .ok_or_else(|| GroupError::UnknownGroup(group.to_string()))?;
        let runtime = &self.groups[position];
        if matches!(runtime.def.kind, GroupKind::LoadBalance | GroupKind::Smart) {
            return Err(GroupError::UnknownMember(
                group.to_string(),
                format!("{} groups have no selection", runtime.def.kind.as_str()),
            ));
        }
        let members = self.member_snapshot(position);
        if !members.iter().any(|entry| entry.name == member) {
            return Err(GroupError::UnknownMember(
                group.to_string(),
                member.to_string(),
            ));
        }
        let mut state = runtime
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.selected = Some(member.to_string());
        // Reset fastSingle while retaining the URLTest tolerance baseline.
        state.fast_cache = None;
        self.persist(group, Some(member));
        Ok(true)
    }

    /// Restore automatic selection and remove the persisted override.
    pub(crate) fn clear_fixed_selection(&self, position: usize) -> bool {
        let runtime = &self.groups[position];
        if !matches!(runtime.def.kind, GroupKind::UrlTest | GroupKind::Fallback) {
            return false;
        }
        let mut state = runtime
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.selected = None;
        state.fast_cache = None;
        self.persist(&runtime.def.name, None);
        true
    }

    fn persist(&self, group: &str, member: Option<&str>) {
        if let Some(cache) = &self.cache {
            if let Err(error) = cache.set(group, member) {
                tracing::warn!(
                    group,
                    path = %cache.path.display(),
                    "selection cache write failed: {error}"
                );
            }
        }
    }

    /// Record a dial failure and trigger a health check when the pinned
    /// `onDialFailed` thresholds are reached. Every group on the path is
    /// notified, like the nested adapter wrappers.
    pub fn note_dial_failure(self: &Arc<Self>, path: &[String], error: &str) {
        for name in path {
            let Some(position) = self.index.get(name).copied() else {
                continue;
            };
            // Smart has scoped real-flow feedback and scheduled probes. One
            // target refusing traffic must not start a group-wide probe burst.
            if self.groups[position].def.kind != GroupKind::Smart {
                self.note_group_failure(position, error);
            }
        }
    }

    fn note_group_failure(self: &Arc<Self>, position: usize, error: &str) {
        let runtime = &self.groups[position];
        let test_timeout = Duration::from_millis(if runtime.def.timeout == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            runtime.def.timeout
        });
        let max_failed = if runtime.def.max_failed_times == 0 {
            DEFAULT_MAX_FAILED_TIMES
        } else {
            runtime.def.max_failed_times
        };
        let trigger = {
            let mut state = runtime
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if error.contains("connection refused") {
                true
            } else {
                let now = Instant::now();
                state.failed_times += 1;
                if state.failed_times == 1 {
                    state.failed_since = Some(now);
                    false
                } else if state
                    .failed_since
                    .is_some_and(|since| now.duration_since(since) > test_timeout)
                {
                    state.failed_times = 0;
                    false
                } else {
                    state.failed_times >= max_failed
                }
            }
        };
        if trigger {
            self.trigger_health_check(position);
        }
    }

    /// Reset the failure count after a successful dial (`onDialSuccess`).
    pub fn note_dial_success(&self, path: &[String]) {
        for name in path {
            let Some(position) = self.index.get(name).copied() else {
                continue;
            };
            let mut state = self.groups[position]
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.failed_times = 0;
        }
    }

    fn trigger_health_check(self: &Arc<Self>, position: usize) {
        {
            let mut state = self.groups[position]
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.testing {
                return;
            }
            state.testing = true;
            // Pinned `URLTest.healthCheck` resets `fastSingle` before and after
            // `GroupBase.healthCheck`; the periodic probe leaves it alone.
            state.fast_cache = None;
        }
        let registry = self.clone();
        tokio::spawn(async move {
            let _ = registry.probe_group(position).await;
            let mut state = registry.groups[position]
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.testing = false;
            state.failed_times = 0;
            state.fast_cache = None;
        });
    }

    pub(crate) async fn probe_compatible_provider(self: &Arc<Self>, name: &str) {
        if let Some(&position) = self.index.get(name) {
            self.probe_group_members(position, self.inline_members(position).into()).await;
        }
    }

    /// Probe the resolved group at its configured URL once.
    pub async fn probe_group(self: &Arc<Self>, position: usize) -> Vec<MemberHealth> {
        self.probe_group_members(position, self.member_snapshot(position)).await
    }

    async fn probe_group_members(
        self: &Arc<Self>, position: usize, members: Arc<[Member]>,
    ) -> Vec<MemberHealth> {
        let runtime = &self.groups[position];
        let expected = runtime.def.expected_status.clone();
        let timeout = Duration::from_millis(if runtime.def.timeout == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            runtime.def.timeout
        });
        self.probe_members(members, runtime.def.url.clone(), expected, timeout, Vec::new(), None)
            .await
            .into_iter()
            .map(|(health, _)| health)
            .collect()
    }

    /// Probe one group by name (used by the CLI diagnostic and T25).
    pub async fn probe_group_named(self: &Arc<Self>, name: &str) -> Option<Vec<MemberHealth>> {
        let position = *self.index.get(name)?;
        Some(self.probe_group(position).await)
    }

    pub(crate) async fn test_group_url(
        self: &Arc<Self>,
        position: usize,
        url: String,
        expected: ExpectedStatus,
        timeout: Duration,
    ) -> BTreeMap<String, u16> {
        let deadline = tokio::time::Instant::now() + timeout;
        self.probe_members(
            self.member_snapshot(position),
            url,
            expected,
            timeout,
            Vec::new(),
            Some(deadline),
        )
        .await
        .into_iter()
        .filter_map(|(member, delay)| (delay != 0).then_some((member.name, delay)))
        .collect()
    }

    /// Probe one proxy provider's nodes once (`/providers/proxies/:name/healthcheck`).
    pub async fn probe_provider_named(self: &Arc<Self>, name: &str) -> Option<Vec<MemberHealth>> {
        if self.providers.proxy_provider(name).is_none() {
            return None;
        }
        Some(self.probe_provider_task(name).await)
    }

    /// Probe every group and every provider health task once.
    pub async fn probe_all(self: &Arc<Self>) -> usize {
        let mut probed = 0;
        for position in 0..self.groups.len() {
            probed += self.probe_group(position).await.len();
        }
        let provider_names = self.providers.proxy_provider_names();
        for name in provider_names {
            probed += self.probe_provider_task(&name).await.len();
        }
        probed
    }

    async fn probe_provider_task(self: &Arc<Self>, provider: &str) -> Vec<MemberHealth> {
        // Reuse the built provider task so this diagnostic sees the same URL
        // set as the scheduler (own URL plus registered group URLs).
        let Some(task) = self.tasks.iter().find(
            |task| matches!(&task.targets, HealthTarget::Provider(name) if name == provider),
        ) else {
            return Vec::new();
        };
        let Some(slot) = self.providers.proxy_provider(provider) else {
            return Vec::new();
        };
        let members: Arc<[Member]> = slot
            .snapshot()
            .proxies
            .iter()
            .map(|proxy| Member {
                name: proxy.name.clone(),
                source: MemberSource::Provider(provider.to_string()),
                provider_generation: None,
                reference: MemberRef::Proxy(Arc::new(proxy.clone())),
            })
            .collect::<Vec<_>>()
            .into();
        let mut results = Vec::new();
        for probe in &task.probes {
            results.extend(
                self.probe_members(
                    members.clone(),
                    probe.url.clone(),
                    probe.expected.clone(),
                    task.timeout,
                    probe.filter.clone(),
                    None,
                )
                .await
                .into_iter()
                .map(|(health, _)| health),
            );
        }
        // One row per member: the last probe's record wins, like a member read
        // after the whole pinned `check()` finished.
        let mut deduped: BTreeMap<String, MemberHealth> = BTreeMap::new();
        for member in results {
            deduped.insert(member.name.clone(), member);
        }
        deduped.into_values().collect()
    }

    async fn probe_members(
        self: &Arc<Self>,
        members: Arc<[Member]>,
        url: String,
        expected: ExpectedStatus,
        timeout: Duration,
        filter: Vec<Regex>,
        deadline: Option<tokio::time::Instant>,
    ) -> Vec<(MemberHealth, u16)> {
        let mut path = self.probe_changes();
        let Some(epoch) = *path.borrow_and_update() else { return Vec::new() };
        let configured = deadline.is_none();
        if !self.health_probes_enabled() { return Vec::new(); }
        let mut results = Vec::new();
        let mut iter = members
            .iter()
            .enumerate()
            .filter(|(_, member)| {
                filter.is_empty() || filter.iter().any(|regex| regex.is_match(&member.name).unwrap_or(false))
            });
        let mut set = tokio::task::JoinSet::new();
        loop {
            while set.len() < PROBE_LIMIT {
                if deadline.is_some_and(|deadline| deadline <= tokio::time::Instant::now()) {
                    break;
                }
                let Some((index, _)) = iter.next() else {
                    break;
                };
                let members = members.clone();
                let registry = self.clone();
                let url = url.clone();
                let expected = expected.clone();
                set.spawn(async move {
                    let timeout = deadline.map_or(timeout, |deadline| {
                        deadline.saturating_duration_since(tokio::time::Instant::now())
                    });
                    let outcome = registry
                        .probe_one(&members[index], &url, &expected, timeout, epoch, configured)
                        .await;
                    (index, outcome)
                });
            }
            let next = tokio::select! {
                biased;
                _ = path.changed() => return Vec::new(),
                next = set.join_next() => next,
            };
            match next {
                Some(Ok((index, (alive, elapsed)))) => {
                    results.push((
                        index,
                        MemberHealth {
                            name: members[index].name.clone(),
                            alive,
                            delay: (alive && elapsed != 0).then_some(elapsed),
                        },
                        elapsed,
                    ));
                }
                Some(Err(error)) => {
                    tracing::warn!("health probe task failed: {error}");
                }
                None => break,
            }
        }
        results.sort_by_key(|(index, _, _)| *index);
        results.into_iter().map(|(_, health, elapsed)| (health, elapsed)).collect()
    }

    /// One probe: dial through `member` to `url` and issue `HEAD`.
    async fn probe_one(
        &self,
        member: &Member,
        url: &str,
        expected: &ExpectedStatus,
        timeout: Duration,
        epoch: u64,
        configured: bool,
    ) -> (bool, u16) {
        let deadline = tokio::time::Instant::now() + timeout;
        // Each group already has a local worker limit. Cap the aggregate network
        // dials when a Smart profile schedules several overdue groups at once.
        let _slot = if self.has_smart() {
            match tokio::time::timeout_at(deadline, self.smart_probe_slots.acquire()).await {
                Ok(Ok(permit)) => Some(permit),
                _ => return (false, 0),
            }
        } else { None };
        if !self.health_probes_enabled() || *self.probe_epoch.borrow() != Some(epoch) {
            return (false, 0);
        }
        let history = self.adapter_probe_history(&member.name, &member.reference);
        let parsed = match ParsedUrl::parse(url) {
            Some(parsed) => parsed,
            None => {
                self.record_probe(epoch, history, url, 0, false, configured);
                return (false, 0);
            }
        };
        let dial_target = DialTarget {
            host: parsed.host.clone(),
            port: parsed.port,
        };
        let started = Instant::now();
        let probe = async {
            let target = crate::rules::Target::new(&parsed.host, parsed.host.parse().ok())
                .with_port(parsed.port)
                .with_network(crate::config::NetworkKind::Tcp);
            let selected = match &member.reference {
                MemberRef::Builtin(Builtin::Direct | Builtin::Compatible) => Selected::Direct,
                MemberRef::Builtin(_) => return Err("reject member".to_string()),
                // Pinned `Proxy.URLTest` on a nested group goes through that
                // group's own `DialContext` (`URLTest.DialContext` calls
                // `fast(true)`, `Selector`/`Fallback` use their `true` path),
                // so a probe touches every group it dials, exactly like a real
                // dial; the touched nested group's lazy tick then runs on its
                // own interval.
                MemberRef::Group(position) => self
                    .group_plan(*position, &target, &mut Resolution { probe: true, ..Default::default() }, true, false)
                    .map(|plan| plan.primary.selected)
                    .map_err(|error| error.to_string())?,
                MemberRef::Proxy(proxy) => Selected::Proxy {
                    proxy: proxy.clone(),
                    path: Vec::new(),
                },
            };
            let stream: outbound::BoxStream = match selected {
                Selected::Direct => outbound::dial_direct(&dial_target, outbound::TcpDestination::Internal).await.map_err(|e| e.to_string())?.stream,
                Selected::Proxy { proxy, .. } => {
                    // Pinned `Proxy.URLTest` dials through the same adapter,
                    // whose `DialContext` applies the full `dialer-proxy`
                    // chain. Use the engine's chain resolution rather than a
                    // single hop so a probe is not bypassed around the hop.
                    let chain = self.proxy_chain(&proxy, crate::config::NetworkKind::Tcp, true)
                        .map_err(|error| error.to_string())?;
                    let hops = chain.iter().map(|hop| hop.as_ref()).collect::<Vec<_>>();
                    let dialed = outbound::dial_chain(
                        &hops,
                        &dial_target,
                        self.dial_timeout,
                        &self.tls,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    dialed.stream
                }
                Selected::Reject | Selected::RejectDrop => {
                    return Err("reject member".to_string())
                }
            };
            let stream = if parsed.tls {
                let settings = TlsSettings {
                    sni: Some(parsed.host.clone()),
                    skip_cert_verify: false,
                    alpn: Vec::new(),
                    ..Default::default()
                };
                Box::new(crate::outbound::tls::wrap_stream(stream, &parsed.host, &settings, &self.tls)
                    .await.map_err(|error| error.to_string())?) as outbound::BoxStream
            } else {
                stream
            };
            let outcome = outbound::http_probe::measure(
                stream, &parsed.host, parsed.port, parsed.tls, &parsed.path,
                self.unified_delay(), started, timeout,
            ).await.map_err(|error| error.to_string())?;
            Ok::<_, String>(outcome)
        };
        let probe = outbound::with_tcp_keepalive(
            self.tcp_keepalive,
            outbound::with_direct_hosts(self.hosts.clone(), probe),
        );
        let probe = outbound::with_dial_ipv6(self.ipv6.clone(), probe);
        let probe = self.egress.scope(probe);
        let result = match &self.dns {
            Some(dns) => {
                tokio::time::timeout_at(deadline, outbound::with_proxy_dns(dns.clone(), probe)).await
            }
            None => tokio::time::timeout_at(deadline, probe).await,
        };
        let (alive, delay) = match result {
            Ok(Ok(result)) => (expected.check(result.status), result.delay),
            _ => (false, 0),
        };
        self.record_probe(epoch, history, url, delay, alive, configured);
        tracing::debug!(
            member = %member.name,
            url,
            alive,
            delay,
            "group health probe"
        );
        (alive, delay)
    }

    pub(crate) fn unified_delay(&self) -> bool {
        self.unified_delay.load(Ordering::Relaxed)
    }

    pub(crate) fn set_unified_delay(&self, enabled: bool) {
        self.unified_delay.store(enabled, Ordering::Relaxed);
    }

    fn build_tasks(&self) -> Result<Vec<HealthTask>, ConfigError> {
        let mut tasks = Vec::new();
        // Pinned registers a group's explicit URL on each `use` provider's own
        // `HealthCheck`, so every provider gets one ticker and one probe list
        // no matter how many groups register it.
        let mut drafts: BTreeMap<String, ProviderTaskDraft> = BTreeMap::new();
        for (position, runtime) in self.groups.iter().enumerate() {
            let def = &runtime.def;
            // The group's own health check covers its inline members only.
            if !def.proxies.is_empty() && def.interval > 0 {
                tasks.push(HealthTask {
                    label: format!("group:{}", def.name),
                    probes: vec![HealthProbe {
                        url: def.url.clone(),
                        expected: def.expected_status.clone(),
                        filter: Vec::new(),
                    }],
                    timeout: Duration::from_millis(if def.timeout == 0 {
                        DEFAULT_TIMEOUT_MS
                    } else {
                        def.timeout
                    }),
                    interval: Duration::from_secs(def.interval),
                    lazy: def.lazy,
                    targets: HealthTarget::Inline(position),
                    // Pinned `HealthCheck.process` starts with
                    // `go hc.check()` before its first interval tick.
                    schedule: Mutex::new(HealthSchedule { due: Instant::now(), recover: false, recovery_epoch: 0 }),
                    running: AtomicBool::new(false),
                    initial: AtomicBool::new(true),
                    generation: AtomicU64::new(0),
                });
            }
            // An explicit group URL registers an extra probe on `use`
            // providers (`addTestUrlToProviders` -> `registerHealthCheckTask`).
            if !def.url_explicit || def.use_providers.is_empty() {
                continue;
            }
            let group_url = def.url.trim();
            if group_url.is_empty() {
                continue;
            }
            for provider in &def.use_providers {
                let Some(slot) = self.providers.proxy_provider(provider) else {
                    continue;
                };
                let config = slot.config.health_check.clone();
                // Pinned returns before touching `hc.interval` when the URL is
                // empty or equals the provider's own `health-check.url`; the
                // provider task below already probes that default URL.
                let provider_url = config.url.clone().unwrap_or_default();
                if group_url == provider_url.trim() {
                    continue;
                }
                let draft = drafts
                    .entry(provider.clone())
                    .or_insert_with(|| ProviderTaskDraft {
                        // Pinned `provider/parser.go`: `enable: true` keeps
                        // its interval (300 when zero); `enable: false` starts
                        // at 0 and the first registration borrows the group
                        // interval. `NewHealthCheck` also zeroes it when `url`
                        // is empty (the loader rejects that for `enable`).
                        interval: if config.enable {
                            if config.interval == 0 {
                                300
                            } else {
                                config.interval
                            }
                        } else {
                            0
                        },
                        probes: Vec::new(),
                    });
                // Pinned `if hc.interval == 0 { hc.interval = interval }`: the
                // first registration on that provider wins.
                if draft.interval == 0 {
                    // `addTestUrlToProviders` runs before the parser applies
                    // the 300 s default to groups with inline members, so use
                    // the interval as written.
                    draft.interval = def.registration_interval;
                }
                match draft
                    .probes
                    .iter_mut()
                    .find(|probe| probe.url == group_url)
                {
                    Some(existing) => {
                        // Pinned dedupes by URL: the first expected-status is
                        // kept and later filters merge into the same probe.
                        for regex in &runtime.filter {
                            if existing
                                .filter
                                .iter()
                                .all(|kept| kept.as_str() != regex.as_str())
                            {
                                existing.filter.push(regex.clone());
                            }
                        }
                    }
                    None => draft.probes.push(HealthProbe {
                        url: group_url.to_string(),
                        expected: def.expected_status.clone(),
                        filter: runtime.filter.clone(),
                    }),
                }
            }
        }
        for provider in self.providers.proxy_provider_names() {
            let Some(slot) = self.providers.proxy_provider(provider) else {
                continue;
            };
            let config = slot.config.health_check.clone();
            let default_url = config.url.clone().unwrap_or_default();
            let mut interval = if config.enable {
                if config.interval == 0 {
                    300
                } else {
                    config.interval
                }
            } else {
                0
            };
            let mut probes = Vec::new();
            if let Some(draft) = drafts.remove(provider) {
                if interval == 0 {
                    interval = draft.interval;
                }
                probes = draft.probes;
            }
            if !default_url.trim().is_empty() {
                // Pinned `HealthCheck.check` executes the provider's own URL
                // first, with the provider's expected-status and no filter.
                let expected = ExpectedStatus::parse(&config.expected_status).map_err(|e| {
                    ConfigError::InvalidValue(format!("proxy-provider '{provider}': {e}"))
                })?;
                probes.insert(
                    0,
                    HealthProbe {
                        url: default_url,
                        expected,
                        filter: Vec::new(),
                    },
                );
            }
            // Pinned `Initial()` starts `process()` only when `auto()`
            // (interval != 0); `execute` skips an empty URL, so a registration
            // can still schedule a provider whose own URL is empty.
            if interval == 0 || probes.is_empty() {
                continue;
            }
            tasks.push(HealthTask {
                label: format!("provider:{provider}"),
                probes,
                // `HealthCheck.execute` reads the provider's
                // `health-check.timeout` (5000 default), never the group's.
                timeout: Duration::from_millis(if config.timeout == 0 {
                    DEFAULT_TIMEOUT_MS
                } else {
                    config.timeout
                }),
                interval: Duration::from_secs(interval),
                lazy: config.lazy,
                targets: HealthTarget::Provider(provider.to_string()),
                schedule: Mutex::new(HealthSchedule { due: Instant::now(), recover: false, recovery_epoch: 0 }),
                running: AtomicBool::new(false),
                initial: AtomicBool::new(true),
                generation: AtomicU64::new(slot.generation()),
            });
        }
        Ok(tasks)
    }

    /// Pinned `baseProvider.setProxies`: a snapshot swap triggers one check
    /// immediately, regardless of `lazy`.
    pub fn note_provider_update(&self, provider: &str) {
        // File/HTTP swaps already wake the scheduler through the generation
        // watch, including callers updating RuleProviders directly.
        if !self.providers.proxy_provider(provider)
            .is_some_and(|slot| matches!(slot.config.vehicle, crate::config::ProviderVehicle::Inline)) {
            return;
        }
        for task in &self.tasks {
            if matches!(&task.targets, HealthTarget::Provider(name) if name == provider) {
                task.initial.store(true, Ordering::SeqCst);
                self.reschedule.notify_one();
            }
        }
    }

    /// Start the interval-driven health loop on the current Tokio runtime. It
    /// stops with the kernel's `stop` watch channel.
    pub fn spawn_scheduler(self: &Arc<Self>, mut stop: watch::Receiver<bool>) {
        if self.tasks.is_empty() {
            return;
        }
        let registry = self.clone();
        tokio::spawn(async move {
            let mut changes = registry.providers.proxy_changes();
            loop {
                if *stop.borrow() { break; }
                if !registry.health_probes_enabled() {
                    tokio::select! {
                        _ = stop.changed() => break,
                        _ = registry.reschedule.notified() => continue,
                    }
                }
                registry.scheduler_tick().await;
                let now = Instant::now();
                let deadline = registry.tasks.iter().filter_map(|task| {
                    let schedule = task.schedule.lock().unwrap_or_else(|p| p.into_inner());
                    // A running task wakes the scheduler if it finishes after this deadline.
                    (!schedule.recover || !task.running.load(Ordering::Acquire) || schedule.due > now)
                        .then_some(schedule.due)
                }).min();
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = changes.changed() => {},
                    _ = registry.reschedule.notified() => {},
                    _ = async {
                        if let Some(deadline) = deadline {
                            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                        }
                    }, if deadline.is_some() => {},
                }
            }
        });
    }

    pub(crate) fn health_probes_enabled(&self) -> bool {
        self.smart_network_online() && !self.host_sleeping.load(Ordering::Acquire)
    }

    pub(crate) fn retire_health_probes(&self) {
        self.probe_epoch.send_if_modified(|epoch| epoch.take().is_some());
    }

    pub(crate) fn suspend_health_probes(&self) {
        self.host_sleeping.store(true, Ordering::Release);
        self.probe_epoch.send_modify(|epoch| {
            if let Some(epoch) = epoch {
                *epoch = epoch.wrapping_add(1);
            }
        });
        self.reschedule.notify_one();
    }

    fn configured_health_tasks(&self, position: usize) -> impl Iterator<Item = &HealthTask> {
        let providers = &self.groups[position].def.use_providers;
        self.tasks.iter().filter(move |task| match &task.targets {
            HealthTarget::Inline(index) => *index == position,
            HealthTarget::Provider(name) => providers.contains(name),
        })
    }

    pub(crate) fn refresh_url_test_after_change(&self, backup: &DialCandidate) {
        let Some(recovery) = &backup.url_test_recovery else { return };
        if !self.health_probes_enabled() {
            return;
        }
        let epoch = self.probe_epoch.borrow();
        if *epoch != Some(recovery.epoch) {
            return;
        }
        let now = Instant::now();
        let mut advanced = false;
        for (rank, task) in self.configured_health_tasks(recovery.group).take(RECOVERY_TASK_LIMIT).enumerate() {
            let mut schedule = task.schedule.lock().unwrap_or_else(|p| p.into_inner());
            if schedule.recovery_epoch == recovery.epoch {
                continue;
            }
            schedule.recovery_epoch = recovery.epoch;
            if !schedule.recover {
                schedule.recover = true;
                let due = now + Duration::from_millis(rank as u64 * 40);
                schedule.due = schedule.due.min(due);
                advanced = true;
            }
        }
        if advanced {
            self.reschedule.notify_one();
        }
    }

    pub(crate) fn wake_health_scheduler(&self, path_changed: bool) {
        // Publishing under the watch lock fences the last result of an old dial.
        self.probe_epoch.send_modify(|epoch| {
            let Some(epoch) = epoch else { return };
            *epoch = epoch.wrapping_add(1);
            for history in &self.builtin_history {
                history.clear();
            }
            for group in &self.groups {
                group.probe_history.clear();
            }
            for proxy in &self.inline {
                proxy.probe_history().clear();
            }
            for name in self.providers.proxy_provider_names() {
                if let Some(slot) = self.providers.proxy_provider(name) {
                    for proxy in &slot.snapshot().proxies {
                        proxy.probe_history().clear();
                    }
                }
            }
            if path_changed {
                for group in self.groups.iter().filter(|group| group.def.kind == GroupKind::UrlTest) {
                    let mut state = group.state.lock().unwrap_or_else(|p| p.into_inner());
                    state.fast_node = None;
                    state.fast_cache = None;
                    state.awaiting_network_probe = true;
                }
            }
        });
        if path_changed {
            self.recovery_pending.store(self.smart_network_online(), Ordering::Release);
        }
        if self.health_probes_enabled() {
            let Some(epoch) = *self.probe_epoch.borrow() else { return };
            let now = Instant::now();
            let smart = self.has_smart();
            let recovery = if self.recovery_pending.swap(false, Ordering::AcqRel) {
                self.take_recent_health_tasks(now)
            } else {
                Vec::new()
            };
            for (index, task) in self.tasks.iter().enumerate() {
                if let Some(rank) = recovery.iter().position(|&pending| pending == index) {
                    // Move one configured round forward, after the route settles.
                    let mut schedule = task.schedule.lock().unwrap_or_else(|p| p.into_inner());
                    schedule.due = now + Duration::from_millis(250 + rank as u64 * 40);
                    schedule.recover = true;
                    schedule.recovery_epoch = epoch;
                } else if smart {
                    let earliest = now + Duration::from_millis(250 + (index as u64 % 64) * 40);
                    let mut schedule = task.schedule.lock().unwrap_or_else(|p| p.into_inner());
                    if schedule.due < earliest {
                        schedule.due = earliest;
                        task.initial.store(false, Ordering::SeqCst);
                    }
                }
            }
        }
        self.reschedule.notify_one();
    }

    fn take_recent_health_tasks(&self, now: Instant) -> Vec<usize> {
        let mut providers = BTreeMap::new();
        let group_use: Vec<_> = self.groups.iter().map(|group| {
            let used = group.activity.lock().unwrap_or_else(|p| p.into_inner())
                .business.take().filter(|at| now.saturating_duration_since(*at) < RECENT_GROUP_USE);
            // A wrapper with a single member cannot use a new result to switch routes.
            if group.def.proxies.len() <= 1 && group.def.use_providers.is_empty() {
                return None;
            }
            // Further flaps cannot keep accelerating this group without new business.
            if let Some(at) = used {
                for provider in &group.def.use_providers {
                    providers.entry(provider.as_str()).and_modify(|previous: &mut Instant| {
                        *previous = (*previous).max(at);
                    }).or_insert(at);
                }
            }
            used
        }).collect();
        let mut recent: Vec<_> = self.tasks.iter().enumerate().filter_map(|(index, task)| {
            let used = match &task.targets {
                HealthTarget::Inline(position) => group_use[*position],
                HealthTarget::Provider(name) => providers.get(name.as_str()).copied(),
            };
            used.map(|at| (std::cmp::Reverse(at), index))
        }).collect();
        recent.sort_unstable();
        recent.into_iter().take(RECOVERY_TASK_LIMIT).map(|(_, index)| index).collect()
    }

    async fn scheduler_tick(self: &Arc<Self>) {
        let mut due = Vec::new();
        for (index, task) in self.tasks.iter().enumerate() {
            let now = Instant::now();
            // Pinned `setProxies` checks again on every provider snapshot
            // swap; a generation change is a forced (lazy-independent) run.
            if let HealthTarget::Provider(name) = &task.targets {
                let current = self
                    .providers
                    .proxy_provider(name)
                    .map(|slot| slot.generation())
                    .unwrap_or(0);
                if current != task.generation.load(Ordering::Relaxed) {
                    task.generation.store(current, Ordering::Relaxed);
                    task.initial.store(true, Ordering::SeqCst);
                }
            }
            let running = task.running.load(Ordering::Acquire);
            let forced = task.initial.load(Ordering::SeqCst);
            let ready = {
                let mut schedule = task
                    .schedule
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if (schedule.recover && running) || (!forced && now < schedule.due) {
                    false
                } else {
                    // Pinned creates one ticker per interval; a skipped lazy
                    // tick waits for the next interval boundary.
                    schedule.due = now + task.interval;
                    schedule.recover = false;
                    true
                }
            };
            if !ready || running {
                continue;
            }
            if forced {
                task.initial.store(false, Ordering::SeqCst);
            } else if task.lazy {
                // Pinned `HealthCheck.process` reads the task's own
                // `lastTouch`: the group timestamp for a compatible provider,
                // the provider timestamp for a provider health check.
                let touched = match &task.targets {
                    HealthTarget::Inline(position) => self.groups[*position]
                        .activity
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .touched,
                    HealthTarget::Provider(name) => self
                        .provider_touched
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .get(name)
                        .copied(),
                };
                let skip = match touched {
                    None => true,
                    Some(at) => now.duration_since(at) >= task.interval,
                };
                if skip {
                    continue;
                }
            }
            task.running.store(true, Ordering::Release);
            due.push(index);
        }
        // Pinned runs each `HealthCheck.check()` as its own goroutine and
        // `setProxies` starts one per swap; do not serialise slow probes or
        // stall the scheduler on a distant timeout.
        for index in due {
            let registry = self.clone();
            tokio::spawn(async move {
                registry.run_task(index).await;
            });
        }
    }

    async fn run_task(self: &Arc<Self>, index: usize) {
        let task = &self.tasks[index];
        let members: Arc<[Member]> = match &task.targets {
            HealthTarget::Inline(position) => self.inline_members(*position),
            HealthTarget::Provider(name) => match self.providers.proxy_provider(name) {
                Some(slot) => slot
                    .snapshot()
                    .proxies
                    .iter()
                    .map(|proxy| Member {
                        name: proxy.name.clone(),
                        source: MemberSource::Provider(name.clone()),
                        provider_generation: None,
                        reference: MemberRef::Proxy(Arc::new(proxy.clone())),
                    })
                    .collect(),
                None => Vec::new(),
            },
        }.into();
        tracing::debug!(
            task = %task.label,
            probes = task.probes.len(),
            members = members.len(),
            "group health check"
        );
        // Pinned `check()` runs the default URL and every extra URL through one
        // `errgroup`; run them concurrently so one slow URL does not delay the
        // others.
        let mut running = tokio::task::JoinSet::new();
        for probe in &task.probes {
            let registry = self.clone();
            let members = members.clone();
            let probe = probe.clone();
            let timeout = task.timeout;
            running.spawn(async move {
                registry
                    .probe_members(
                        members,
                        probe.url,
                        probe.expected,
                        timeout,
                        probe.filter,
                        None,
                    )
                    .await;
            });
        }
        while running.join_next().await.is_some() {}
        task.running.store(false, Ordering::Release);
        let schedule = task.schedule.lock().unwrap_or_else(|p| p.into_inner());
        if task.initial.load(Ordering::SeqCst) || (schedule.recover && schedule.due <= Instant::now()) {
            self.reschedule.notify_one();
        }
    }

    /// Whether any group on the selected dial path sets `disable-udp`.
    pub fn path_disables_udp(&self, path: &[String]) -> bool {
        path.iter().any(|name| {
            self.index
                .get(name)
                .map(|position| self.groups[*position].def.disable_udp)
                .unwrap_or(false)
        })
    }

    /// Selection cache path, for hosts that display it.
    pub fn cache_path(&self) -> Option<&Path> {
        self.cache.as_ref().map(|cache| cache.path.as_path())
    }

    /// Number of real outbound dials that resolved through a group.
    pub fn dial_count(&self) -> u64 {
        self.dials.load(Ordering::Relaxed)
    }

    /// Base directory of this instance (provider paths); kept for diagnostics.
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }
}

struct ParsedUrl {
    tls: bool,
    host: String,
    port: u16,
    path: String,
}

impl ParsedUrl {
    fn parse(url: &str) -> Option<ParsedUrl> {
        let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return None;
        };
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return None;
        }
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let end = stripped.find(']')?;
            let host = stripped[..end].to_string();
            let port = stripped[end + 1..]
                .strip_prefix(':')
                .and_then(|port| port.parse().ok())
                .unwrap_or(if tls { 443 } else { 80 });
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => {
                    (host.to_string(), port.parse().ok()?)
                }
                _ => (authority.to_string(), if tls { 443 } else { 80 }),
            }
        };
        Some(ParsedUrl {
            tls,
            host,
            port,
            path: path.to_string(),
        })
    }
}

fn balance_hash(target: &crate::rules::Target, def: &ProxyGroup) -> u64 {
    // Every load-balance group in this process shares the seed, as in Mihomo.
    static HASH: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    if def.hash_key == HashKey::InUser {
        if let Some(user) = target.in_user.as_deref().filter(|user| !user.is_empty()) {
            return HASH.hash_one(user);
        }
    }
    let dst = host_key(target);
    if def.strategy == LoadBalanceStrategy::StickySessions {
        let src = target.source_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "invalid IP".into());
        HASH.hash_one(format!("{src}{dst}"))
    } else {
        HASH.hash_one(dst)
    }
}

fn host_key(target: &crate::rules::Target) -> String {
    let host = target.host.as_str();
    if host.parse::<IpAddr>().is_ok() {
        return host.to_owned();
    }
    if !host.is_empty() && !host.split('.').any(str::is_empty) {
        if let Some(domain) = psl::domain_str(host) {
            return domain.to_owned();
        }
    }
    target.ip.map(|ip| ip.to_string()).unwrap_or_default()
}

/// Pinned `jumpHash` (used by consistent-hashing and sticky-sessions).
fn jump_hash(key: u64, buckets: i64) -> i64 {
    let mut key = key;
    let mut b: i64 = -1;
    let mut j: i64 = 0;
    while j < buckets {
        b = j;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        j = ((b + 1) as f64 * ((1u64 << 31) as f64 / ((key >> 33) + 1) as f64)) as i64;
    }
    b
}

#[cfg(test)]
mod load_balance_tests {
    use super::*;
    use crate::rules::Target;

    #[test]
    fn default_destination_key_uses_public_suffixes_or_destination_ip() {
        let ip = "192.0.2.18".parse().unwrap();
        for (name, expected) in [
            ("static.shop.example.co.uk", "example.co.uk"),
            ("static.tenant.github.io", "tenant.github.io"),
            ("192.0.2.18", "192.0.2.18"),
            ("co.uk", "192.0.2.18"),
            ("printer", "192.0.2.18"),
            ("host.example.org.", "192.0.2.18"),
            ("invalid..example.org", "192.0.2.18"),
        ] {
            assert_eq!(host_key(&Target::new(name, Some(ip))), expected);
        }
        assert_eq!(host_key(&Target::new("printer", None)), "");
    }

    #[test]
    fn sticky_reuse_preserves_expiry_and_promotes_only_committed_selections() {
        let mut pins = StickySessions::default();
        let start = Instant::now();
        for key in 0..1000 {
            pins.remember(key, 1, start);
        }
        let later = start + Duration::from_secs(590);
        pins.remember(0, 1, later);
        assert_eq!(pins.lookup(1, later), Some(1)); // speculative preview
        pins.remember(1000, 2, later);
        assert_eq!(pins.lookup(1, later), None);
        assert_eq!(pins.lookup(0, later), Some(1));
        pins.remember(2, 3, later); // replacement after the cached member failed
        let expired = start + Duration::from_secs(600);
        assert_eq!(pins.lookup(0, expired), None);
        assert_eq!(pins.lookup(2, expired), Some(3));
    }
}
