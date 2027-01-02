//! Rule and proxy providers: vehicles (`file`, `http`, `inline`), payload
//! formats (`yaml`, `text`, `mrs`), proxy filters and atomic generation swaps.
//!
//! The network-facing half lives here too because a provider is read once at
//! start and again on update. Fetching is deliberately synchronous (a plain
//! TCP/TLS HTTP/1.1 GET) so a host can load a configuration from any thread,
//! including inside an existing Tokio runtime. A failed update leaves the old
//! snapshot in place; a successful update swaps the `Arc`, so sessions that
//! already evaluated a rule keep the generation they used until they finish.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

mod bundle;
mod etag;
mod files;
mod http_body;
mod links;
mod refresh;
mod route;
mod subscription;
use files::Source;
use refresh::{Kind, Refresh, Stamp, Trigger};
pub(crate) use refresh::Transfer;
pub(crate) use route::Router;

use self::cache_io::{InstalledCaches, StagedCache, write_http_cache};

use crate::config::{
    Config, ConfigError, GeodataRequirements, ProviderVehicle,
    ProxyProviderConfig, ResourceHttp, RuleBehavior, RuleFormat, RuleProviderConfig,
};
use crate::domain_index::{self, IndexedDomains};
use crate::geodata::mrs::MrsMatcher;
use crate::geodata::{GeoIpSource, Geodata};
use crate::outbound::tls::{self, ClientTls};
use crate::proxies::{parse_proxy_entries, Protocol, Proxy};
use crate::rules::{compile_provider_payload, parse_provider_rule, CompiledRuleSet, RuleProviderSlot, RuleProviderSnapshot};

/// Provider payload before it is compiled into matchers.
#[derive(Debug, Clone)]
pub struct ProviderPayload {
    pub entries: Vec<String>,
    pub format: RuleFormat,
    pub vehicle: &'static str,
    pub(crate) indexed: Option<IndexedProvider>,
    pub(crate) mrs: Option<Arc<MrsMatcher>>,
}

#[derive(Debug, Clone)]
pub(crate) struct IndexedProvider {
    pub domains: Arc<IndexedDomains>,
    pub other_positions: Arc<[u64]>,
    pub count: usize,
}

#[derive(Debug, Clone)]
pub struct ProviderUpdate {
    pub name: String,
    pub generation: u64,
    pub entries: usize,
    pub vehicle: &'static str,
    pub updated_at: SystemTime,
}

/// A proxy provider snapshot. Group selection/latency belongs to T23; this
/// snapshot only carries the parsed proxies and their generation.
#[derive(Debug)]
pub struct ProxyProviderSnapshot {
    pub generation: u64,
    /// Last publication that changed the effective ordered proxy list.
    pub(crate) membership_generation: u64,
    // An unchanged refresh keeps every active Smart UDP socket. Allocate
    // per-member revisions only after the first actual membership change.
    smart_revisions: Option<Arc<BTreeMap<String, u64>>>,
    pub proxies: Vec<Proxy>,
    pub updated_at: SystemTime,
}

impl ProxyProviderSnapshot {
    pub(crate) fn smart_revision(&self, member: &str) -> Option<u64> {
        self.smart_revisions.as_ref().map_or(Some(1), |revisions| revisions.get(member).copied())
    }

    fn updated_revisions(&self, next: &[Proxy]) -> Arc<BTreeMap<String, u64>> {
        let old: BTreeMap<_, _> = self.proxies.iter().map(|proxy| (proxy.name.as_str(), proxy)).collect();
        Arc::new(next.iter().map(|proxy| {
            let revision = if old.get(proxy.name.as_str()).copied() == Some(proxy) {
                self.smart_revision(&proxy.name).unwrap_or(self.generation + 1)
            } else {
                self.generation + 1
            };
            (proxy.name.clone(), revision)
        }).collect())
    }
}

#[derive(Debug)]
pub struct ProxyProviderSlot {
    pub name: String,
    pub config: ProxyProviderConfig,
    state: RwLock<Arc<ProxyProviderSnapshot>>,
}

impl ProxyProviderSlot {
    fn new(name: String, config: ProxyProviderConfig, snapshot: ProxyProviderSnapshot) -> Arc<Self> {
        Arc::new(ProxyProviderSlot {
            name,
            config,
            state: RwLock::new(Arc::new(snapshot)),
        })
    }

    pub fn snapshot(&self) -> Arc<ProxyProviderSnapshot> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.state.read().unwrap_or_else(|poisoned| poisoned.into_inner()).generation
    }

    pub(crate) fn membership_generation(&self) -> u64 {
        self.state.read().unwrap_or_else(|poisoned| poisoned.into_inner()).membership_generation
    }

    /// Swaps in a new snapshot and returns the generation it was stamped with.
    /// The `+1` happens under the write lock: two concurrent updates must not
    /// both derive the same generation from the same old snapshot.
    fn replace_next(&self, mut snapshot: ProxyProviderSnapshot, membership_changed: bool) -> u64 {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let generation = state.generation + 1;
        snapshot.generation = generation;
        snapshot.membership_generation = if membership_changed { generation } else { state.membership_generation };
        *state = Arc::new(snapshot);
        generation
    }
}

/// The provider registry of one kernel instance.
#[derive(Debug)]
pub struct RuleProviders {
    pub(crate) geodata: Arc<crate::geodata::live::LiveGeodata>,
    pub(crate) egress: Arc<crate::outbound::EgressDefaults>,
    base_dir: PathBuf,
    tls: Arc<ClientTls>,
    http: ResourceHttp,
    slots: BTreeMap<String, Arc<RuleProviderSlot>>,
    commits: Mutex<ProviderCommits>,
    refreshes: BTreeMap<(Kind, String), Refresh>,
    proxy_slots: BTreeMap<String, Arc<ProxyProviderSlot>>,
    has_rematch: AtomicBool,
    proxy_changes: tokio::sync::watch::Sender<()>,
    smart_groups: Mutex<std::sync::Weak<crate::groups::GroupRegistry>>,
    router: OnceLock<route::Router>,
    geo_updater: OnceLock<Arc<crate::geodata::update::GeoUpdater>>,
}

#[derive(Debug, Default)]
pub(crate) struct ProviderCommits {
    pub(crate) revision: u64,
    pub(crate) retired: bool,
    references: BTreeMap<String, Vec<String>>,
}

impl ProviderCommits {
    fn check_active(&self) -> Result<(), ConfigError> {
        if self.retired {
            return Err(ConfigError::InvalidValue("provider generation changed while updating".into()));
        }
        Ok(())
    }
}

impl RuleProviders {
    pub(crate) fn attach_geo_updater(&self, updater: Arc<crate::geodata::update::GeoUpdater>) {
        let _ = self.geo_updater.set(updater);
    }

    pub(crate) fn attach_router(
        &self,
        runtime: &crate::engine::RuntimeSnapshot,
        handle: tokio::runtime::Handle,
        stop: tokio::sync::watch::Receiver<bool>,
    ) {
        if self.refreshes.values().any(|refresh| matches!(refresh.trigger, Trigger::Http(_))) {
            let _ = self.router.set(Router::new(runtime, handle, stop));
        }
    }

    pub(crate) fn lock_commits(&self) -> std::sync::MutexGuard<'_, ProviderCommits> {
        self.commits.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn watch_smart_members(&self, groups: &Arc<crate::groups::GroupRegistry>) {
        *self.smart_groups.lock().unwrap_or_else(|p| p.into_inner()) = Arc::downgrade(groups);
    }

    pub(crate) fn proxy_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.proxy_changes.subscribe()
    }

    pub fn geodata(&self) -> Arc<Geodata> {
        self.geodata.snapshot()
    }

    pub fn slots(&self) -> BTreeMap<String, Arc<RuleProviderSlot>> {
        self.slots.clone()
    }

    pub fn rule_provider_count(&self) -> usize {
        self.slots.len()
    }

    pub fn rule_provider(&self, name: &str) -> Option<&Arc<RuleProviderSlot>> {
        self.slots.get(name)
    }

    pub fn rule_provider_names(&self) -> Vec<&str> {
        self.slots.keys().map(String::as_str).collect()
    }

    pub fn proxy_provider(&self, name: &str) -> Option<&Arc<ProxyProviderSlot>> {
        self.proxy_slots.get(name)
    }

    pub(crate) fn has_rematch(&self) -> bool {
        self.has_rematch.load(Ordering::Acquire)
    }

    pub fn proxy_provider_names(&self) -> Vec<&str> {
        self.proxy_slots.keys().map(String::as_str).collect()
    }

    /// Re-read one rule provider and swap its snapshot. The old generation is
    /// dropped when the last `Arc` (a session evaluation) releases it.
    pub fn update_rule_provider(&self, name: &str) -> Result<ProviderUpdate, ConfigError> {
        self.update_provider(Kind::Rule, name)
    }

    fn update_rule_inner(
        &self, name: &str, preload: Option<Source>, transfer: Option<Arc<Transfer>>,
    ) -> Result<ProviderUpdate, ConfigError> {
        let slot = self.slots.get(name).ok_or_else(|| {
            ConfigError::InvalidValue(format!("unknown rule-provider '{name}'"))
        })?;
        if matches!(slot.config.vehicle, ProviderVehicle::Inline) {
            // Mihomo's inline provider `Update` only refreshes the timestamp.
            let current = slot.snapshot();
            return Ok(ProviderUpdate {
                name: name.to_string(),
                generation: current.generation,
                entries: current.compiled.count,
                vehicle: "inline",
                updated_at: SystemTime::now(),
            });
        }
        let downloaded = read_rule_payload(
            &slot.config,
            ProviderReader::new(&self.base_dir, &self.tls, &self.http),
            &mut Vec::new(),
            false,
            preload,
        )?;
        let refresh = self.refreshes.get(&(Kind::Rule, name.to_owned()));
        let stamp = refresh.and_then(|_| downloaded.pending_cache.as_ref().map(Stamp::from_payload));
        let mut missing_geo = false;
        let compiled = compile_provider_payload(
            name,
            slot.config.behavior,
            &downloaded.payload,
            |selector| self.geodata.bind(selector).inspect_err(|_| missing_geo = true),
            &self.slots,
        );
        let (compiled, pending_geo) = match compiled {
            Ok(compiled) => (compiled, None),
            Err(error) if missing_geo => {
                let Some(updater) = self.geo_updater.get() else { return Err(error); };
                use crate::geodata::live::Selector;
                let provider_names = self.slots.keys().cloned().collect();
                let mut selectors = std::collections::BTreeSet::new();
                for entry in &downloaded.payload.entries {
                    let rule = parse_provider_rule(name, entry, &provider_names)?;
                    Selector::visit(&rule.matcher, &mut |selector| { selectors.insert(selector); });
                }
                let (mut addition, caches, job) = updater.load_additions(
                    &self.geodata, &selectors, &self.tls, &self.http.user_agent, transfer,
                )?;
                let compiled = compile_provider_payload(
                    name, slot.config.behavior, &downloaded.payload, |selector| addition.bind(selector), &self.slots,
                )?;
                (compiled, Some((addition, caches, job)))
            }
            Err(error) => return Err(error),
        };
        let references = (slot.config.behavior == RuleBehavior::Classical).then(|| {
            let mut edges = Vec::new();
            for rule in &compiled.classical {
                collect_rule_set_names(&rule.source.matcher, &mut edges);
            }
            edges.sort_unstable();
            edges.dedup();
            edges
        });
        // Fetching and compiling may overlap. Cache replacement and snapshot
        // publication share the lock with configuration reload.
        let mut commit = self.lock_commits();
        commit.check_active()?;
        if let Some(edges) = &references {
            // Concurrent updates to two different rule providers can change
            // the reference graph. Validate against the installed generation.
            if !edges.is_empty() {
                let mut graph = commit.references.clone();
                graph.insert(name.to_owned(), edges.clone());
                verify_provider_references(&graph)?;
            }
        }
        let (payload, geo_job) = if let Some((addition, mut caches, job)) = pending_geo {
            job.active()?;
            if let Some(download) = downloaded.pending_cache {
                if let Some(stage) = download.stage(GeneratedCachePolicy::Required)
                    .map_err(|error| ConfigError::Unsupported(format!("rule-provider '{name}': {error}")))?
                {
                    caches.writes.push(stage);
                }
            }
            let installed = caches.install()?;
            addition.install()?;
            installed.commit();
            (downloaded.payload, Some(job))
        } else {
            (downloaded.save_cache(name, GeneratedCachePolicy::Required)?, None)
        };
        if let Some(edges) = references { commit.references.insert(name.to_owned(), edges); }
        let entries = if payload.mrs.is_some() {
            compiled.count
        } else {
            payload.indexed.as_ref().map_or(payload.entries.len(), |index| index.count)
        };
        let vehicle = payload.vehicle;
        let updated_at = SystemTime::now();
        let generation = slot.replace_next(RuleProviderSnapshot {
            generation: 0,
            payload,
            compiled: Arc::new(compiled),
            updated_at,
        });
        if let (Some(refresh), Some(stamp)) = (refresh, stamp) { refresh.record(stamp); }
        commit.revision += 1;
        if let Some(job) = geo_job { job.notify_requirements_changed(); }
        Ok(ProviderUpdate {
            name: name.to_string(),
            generation,
            entries,
            vehicle,
            updated_at,
        })
    }

    /// Re-read every non-inline rule provider. The first failure is returned
    /// after the providers before it have already swapped to the new bytes.
    pub fn update_all_rule_providers(&self) -> (Vec<ProviderUpdate>, Vec<ConfigError>) {
        let mut updates = Vec::new();
        let mut errors = Vec::new();
        for name in self.slots.keys() {
            match self.update_rule_provider(name) {
                Ok(update) => updates.push(update),
                Err(error) => errors.push(error),
            }
        }
        (updates, errors)
    }

    pub fn update_proxy_provider(&self, name: &str) -> Result<ProviderUpdate, ConfigError> {
        self.update_provider(Kind::Proxy, name)
    }

    fn update_proxy_inner(&self, name: &str, preload: Option<Source>, cache_policy: GeneratedCachePolicy) -> Result<ProviderUpdate, ConfigError> {
        let slot = self.proxy_slots.get(name).ok_or_else(|| {
            ConfigError::InvalidValue(format!("unknown proxy-provider '{name}'"))
        })?;
        if matches!(slot.config.vehicle, ProviderVehicle::Inline) {
            let current = slot.snapshot();
            return Ok(ProviderUpdate {
                name: name.to_string(),
                generation: current.generation,
                entries: current.proxies.len(),
                vehicle: "inline",
                updated_at: SystemTime::now(),
            });
        }
        let (proxies, download) =
            read_proxy_payload(&slot.config, ProviderReader::new(&self.base_dir, &self.tls, &self.http), false, &mut Vec::new(), preload)?;
        let refresh = self.refreshes.get(&(Kind::Proxy, name.to_owned()));
        let stamp = refresh.and_then(|_| download.as_ref().map(Stamp::from_payload));
        let info = download.as_ref().and_then(VehiclePayload::subscription_info);
        let mut commit = self.lock_commits();
        commit.check_active()?;
        if let Some(download) = download {
            download.save(cache_policy).map_err(|error| {
                ConfigError::Unsupported(format!("proxy-provider '{name}': {error}"))
            })?;
        }
        let groups = self.smart_groups.lock().unwrap_or_else(|p| p.into_inner()).upgrade();
        let previous = slot.snapshot();
        let unchanged = previous.proxies == proxies;
        let old_catalog = groups.as_ref().filter(|_| !unchanged)
            .map(|groups| groups.smart_membership());
        let smart_revisions = if old_catalog.is_some() {
            Some(previous.updated_revisions(&proxies))
        } else {
            previous.smart_revisions.clone()
        };
        let entries = proxies.len();
        if !self.has_rematch() && proxies.iter().any(|proxy| matches!(proxy.protocol, Protocol::Rematch(_))) {
            // Publish the hint before a reader can see a rematch adapter from the new snapshot.
            self.has_rematch.store(true, Ordering::Release);
        }
        let updated_at = SystemTime::now();
        let generation = slot.replace_next(ProxyProviderSnapshot {
            generation: 0,
            membership_generation: 0,
            smart_revisions,
            // A refresh of the same configuration keeps the adapter history.
            proxies: if unchanged { previous.proxies.clone() } else { proxies },
            updated_at,
        }, !unchanged);
        if !unchanged {
            for proxy in &previous.proxies {
                match &proxy.protocol {
                    Protocol::Tsubasa(option) => option.pool.invalidate(),
                    Protocol::Tsudoku(option) => option.pool.invalidate(),
                    Protocol::Naive(option) => option.pool.invalidate(),
                    Protocol::Anytls(option) => option.session_pool.retire(),
                    _ => {}
                }
            }
        }
        commit.revision += 1;
        if let (Some(refresh), Some(stamp)) = (refresh, stamp) { refresh.record_http(stamp, info); }
        if let (Some(groups), Some(before)) = (groups, old_catalog) { groups.smart_members_changed(before); }
        self.proxy_changes.send_replace(());
        Ok(ProviderUpdate {
            name: name.to_string(),
            generation,
            entries,
            vehicle: slot.config.vehicle.as_str(),
            updated_at,
        })
    }
}

/// Raw provider bytes plus the geodata references they add. The engine reads
/// every file/http provider first, loads the referenced geodata, and only then
/// compiles the matchers.
#[derive(Debug)]
pub struct PreparedProviders {
    pub(crate) egress: Arc<crate::outbound::EgressDefaults>,
    refreshes: BTreeMap<(Kind, String), Refresh>,
    pub rule: BTreeMap<String, ProviderPayload>,
    pub(crate) reused_compiled: BTreeMap<String, Arc<CompiledRuleSet>>,
    pub proxy: BTreeMap<String, Vec<Proxy>>,
    pub requirements: GeodataRequirements,
    pub warnings: Vec<String>,
}

/// Read the rule and proxy providers declared by `config`, without compiling
/// them or publishing their downloaded caches.
pub fn prepare(
    config: &Config,
    base_dir: &Path,
    tls: &Arc<ClientTls>,
) -> Result<PreparedProviders, ConfigError> {
    prepare_for(config, base_dir, tls, Preparation::Start, None, None).map(|(prepared, _)| prepared)
}

#[derive(Default)]
pub(crate) struct ReloadCaches {
    writes: Vec<StagedCache>,
    pub(crate) uses_cache: bool,
}

impl ReloadCaches {
    pub(crate) fn download_geo(&mut self, path: PathBuf, url: &str, tls: &Arc<ClientTls>, user_agent: &str,
        transfer: Option<&Transfer>) -> Result<(PathBuf, [u8; 32]), ConfigError> {
        self.download_geo_with_deadline(path, url, tls, user_agent, transfer, None)
    }

    pub(crate) fn download_geo_with_deadline(
        &mut self,
        path: PathBuf,
        url: &str,
        tls: &Arc<ClientTls>,
        user_agent: &str,
        transfer: Option<&Transfer>,
        deadline: Option<Instant>,
    ) -> Result<(PathBuf, [u8; 32]), ConfigError> {
        let (stage, source) = StagedCache::download_geo(path, url, tls, user_agent, transfer, deadline)
            .map_err(|e| ConfigError::Unsupported(format!("cannot prepare GEO database: {e}")))?;
        let hash = stage.digest;
        self.writes.push(stage);
        self.uses_cache = true;
        Ok((source, hash))
    }

    pub(crate) fn changes_files(&self) -> bool {
        self.writes.iter().any(|write| !write.uses_existing_file())
    }

    pub(crate) fn install(self) -> Result<InstalledCaches, ConfigError> {
        InstalledCaches::install(self.writes).map_err(ConfigError::Unsupported)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Preparation {
    Start,
    Reload,
    Check,
    /// Compile the cached and inline policy for requests before installation.
    Bootstrap,
}

pub(crate) type BootstrapRouter<'a> = dyn Fn() -> Result<&'a Router, String> + Sync + 'a;

#[derive(Clone, Copy)]
struct ProviderReader<'a, 'bundle> {
    base_dir: &'a Path,
    tls: &'a Arc<ClientTls>,
    http: &'a ResourceHttp,
    router: Option<&'a BootstrapRouter<'a>>,
    bundle: Option<&'bundle ProviderBundle<'a>>,
    previous: Option<&'a RuleProviders>,
}

impl<'a> ProviderReader<'a, '_> {
    fn new(base_dir: &'a Path, tls: &'a Arc<ClientTls>, http: &'a ResourceHttp) -> Self {
        Self { base_dir, tls, http, router: None, bundle: None, previous: None }
    }
}

#[derive(Default)]
struct ProviderBundle<'a> {
    names: std::collections::BTreeSet<&'a str>,
    archive: OnceLock<Result<bundle::Bundle, std::io::Error>>,
}

impl ProviderBundle<'_> {
    fn read(&self, base_dir: &Path, name: &str) -> Result<Vec<u8>, String> {
        self.archive.get_or_init(|| bundle::Bundle::open(base_dir, &self.names))
            .as_ref().map_err(ToString::to_string)?
            .read(name).map_err(|error| error.to_string())
    }
}

pub(crate) fn prepare_for<'a>(
    config: &'a Config,
    base_dir: &'a Path,
    tls: &'a Arc<ClientTls>,
    mode: Preparation,
    router: Option<&'a BootstrapRouter<'a>>,
    previous: Option<&'a RuleProviders>,
) -> Result<(PreparedProviders, ReloadCaches), ConfigError> {
    let mut prepared = PreparedProviders {
        egress: crate::outbound::EgressDefaults::new(config),
        refreshes: BTreeMap::new(),
        rule: BTreeMap::new(),
        reused_compiled: BTreeMap::new(),
        proxy: BTreeMap::new(),
        requirements: config.geodata_requirements(),
        warnings: Vec::new(),
    };
    let provider_names = config
        .rule_providers
        .iter()
        .map(|provider| provider.name.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let inputs: Vec<_> = config.rule_providers.iter().map(ProviderInput::Rule)
        .chain(config.proxy_providers.iter().map(ProviderInput::Proxy))
        .collect();
    for input in &inputs {
        if let Some(proxy) = input.route() {
            if config.outbound_name(proxy).is_none() {
                let (kind, name) = match input {
                    ProviderInput::Rule(p) => ("rule", &p.name),
                    ProviderInput::Proxy(p) => ("proxy", &p.name),
                };
                return Err(ConfigError::InvalidValue(format!("{kind}-provider '{name}': proxy or group '{proxy}' not found")));
            }
        }
    }
    let mut completed = BTreeMap::new();
    let mut caches = ReloadCaches::default();
    let egress = &prepared.egress;
    let bundle = ProviderBundle {
        names: config.rule_providers.iter().filter_map(|provider| provider.path_in_bundle.as_deref()).collect(),
        archive: OnceLock::new(),
    };
    let reader = ProviderReader {
        router,
        bundle: Some(&bundle),
        previous,
        ..ProviderReader::new(base_dir, tls, &config.resource_http)
    };
    let parallel: Vec<_> = inputs.iter().enumerate()
        .filter_map(|(index, input)| {
            (input.implicit_http() && !input.has_unchanged_previous(reader, mode)).then_some(index)
        })
        .collect();
    // Packet Tunnel has a separate memory budget. Bound simultaneous MRS
    // decompression and YAML parsing buffers during extension startup.
    if matches!(mode, Preparation::Start | Preparation::Reload) && parallel.len() > 1 {
        let concurrency = if cfg!(target_os = "ios") { 2 } else { 4 };
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..parallel.len().min(concurrency)).map(|_| {
                scope.spawn(|| {
                    let mut results = Vec::new();
                    while let Some(index) = parallel.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                        let result = egress.in_thread(|| inputs[*index].read(reader, mode));
                        results.push((*index, result));
                    }
                    results
                })
            }).collect();
            for worker in workers {
                completed.extend(worker.join().map_err(|_| ConfigError::Invalid(
                    "provider initialization worker stopped".into(),
                ))?);
            }
            Ok::<_, ConfigError>(())
        })?;
    }
    for (index, input) in inputs.into_iter().enumerate() {
        let LoadedProvider { data: payload, warnings, cache, refresh, reused_compiled } = completed.remove(&index)
            .unwrap_or_else(|| egress.in_thread(|| input.read(reader, mode)))?;
        if let Some((key, refresh)) = refresh {
            prepared.refreshes.insert(key, refresh);
        }
        if let Some(cache) = cache {
            caches.uses_cache |= cache.uses_existing_file();
            caches.writes.push(cache);
        }
        prepared.warnings.extend(warnings);
        match (input, payload) {
            (ProviderInput::Rule(provider), ProviderData::Rule(payload)) => {
                if provider.behavior == RuleBehavior::Classical {
                    for entry in &payload.entries {
                        if let Ok(rule) = crate::config::parse_rule_without_target_in(entry, &provider_names) {
                            prepared.requirements.merge(requirements_for_matcher(&rule.matcher));
                        }
                    }
                }
                if let Some(compiled) = reused_compiled {
                    prepared.reused_compiled.insert(provider.name.clone(), compiled);
                }
                prepared.rule.insert(provider.name.clone(), payload);
            }
            (ProviderInput::Proxy(provider), ProviderData::Proxy(proxies)) => {
                prepared.proxy.insert(provider.name.clone(), proxies);
            }
            _ => unreachable!("provider loader returned a different vehicle"),
        }
    }
    Ok((prepared, caches))
}

#[derive(Clone, Copy)]
enum ProviderInput<'a> {
    Rule(&'a RuleProviderConfig),
    Proxy(&'a ProxyProviderConfig),
}

enum ProviderData {
    Rule(ProviderPayload),
    Proxy(Vec<Proxy>),
}

struct LoadedProvider {
    data: ProviderData,
    warnings: Vec<String>,
    cache: Option<StagedCache>,
    refresh: Option<((Kind, String), Refresh)>,
    reused_compiled: Option<Arc<CompiledRuleSet>>,
}

impl<'a> ProviderInput<'a> {
    fn route(self) -> Option<&'a str> {
        match self {
            Self::Rule(p) => named_route(&p.vehicle, p.proxy.as_deref()),
            Self::Proxy(p) => named_route(&p.vehicle, p.proxy.as_deref()),
        }
    }

    fn implicit_http(self) -> bool {
        let vehicle = match self {
            Self::Rule(provider) => &provider.vehicle,
            Self::Proxy(provider) => &provider.vehicle,
        };
        matches!(vehicle, ProviderVehicle::Http { path: None, .. })
    }

    fn has_unchanged_previous(self, reader: ProviderReader<'_, '_>, mode: Preparation) -> bool {
        if mode != Preparation::Reload {
            return false;
        }
        let Some(prev) = reader.previous else {
            return false;
        };
        let is_http = match self {
            Self::Rule(cfg) => matches!(cfg.vehicle, ProviderVehicle::Http { .. }),
            Self::Proxy(cfg) => matches!(cfg.vehicle, ProviderVehicle::Http { .. }),
        };
        if is_http && prev.http != *reader.http {
            return false;
        }
        match self {
            Self::Rule(cfg) => prev.slots.get(&cfg.name).is_some_and(|slot| slot.config == *cfg),
            Self::Proxy(cfg) => prev.proxy_slots.get(&cfg.name).is_some_and(|slot| slot.config == *cfg),
        }
    }

    fn try_reuse_from_previous(
        self,
        reader: ProviderReader<'_, '_>,
        mode: Preparation,
    ) -> Result<Option<LoadedProvider>, ConfigError> {
        if mode != Preparation::Reload {
            return Ok(None);
        }
        let Some(prev) = reader.previous else {
            return Ok(None);
        };
        let base_dir = reader.base_dir;
        let (kind, name, vehicle, interval, headers, limit) = match self {
            Self::Rule(p) => (Kind::Rule, &p.name, &p.vehicle, p.interval, &p.header, p.size_limit),
            Self::Proxy(p) => (Kind::Proxy, &p.name, &p.vehicle, p.interval, &p.header, p.size_limit),
        };
        let unchanged_def = match self {
            Self::Rule(cfg) => prev.slots.get(name).is_some_and(|slot| slot.config == *cfg),
            Self::Proxy(cfg) => prev.proxy_slots.get(name).is_some_and(|slot| slot.config == *cfg),
        };
        if !unchanged_def {
            return Ok(None);
        }
        let clone_snapshot = || -> (ProviderData, Option<Arc<CompiledRuleSet>>) {
            match self {
                Self::Rule(cfg) => {
                    let snap = prev.slots[name].snapshot();
                    let reused_compiled = matches!(
                        cfg.behavior,
                        RuleBehavior::Domain | RuleBehavior::IpCidr
                    )
                    .then(|| snap.compiled.clone());
                    (ProviderData::Rule(snap.payload.clone()), reused_compiled)
                }
                Self::Proxy(_) => {
                    let snap = prev.proxy_slots[name].snapshot();
                    let mut proxies = snap.proxies.clone();
                    for proxy in &mut proxies {
                        proxy.isolate_runtime_state();
                    }
                    (ProviderData::Proxy(proxies), None)
                }
            }
        };
        match vehicle {
            ProviderVehicle::File { path } => {
                let resolved = resolve_provider_path(base_dir, path).map_err(|e| {
                    ConfigError::Unsupported(format!("{}-provider '{name}': {e}", kind.label()))
                })?;
                let Some(stamp) = prev.refreshes.get(&(kind, name.clone())).and_then(Refresh::stamp) else {
                    return Ok(None);
                };
                let Some(expected_file) = stamp.file else {
                    return Ok(None);
                };
                let Ok(meta) = std::fs::metadata(&resolved) else {
                    return Ok(None);
                };
                if !meta.is_file() || files::FileIdentity::of(&meta) != expected_file {
                    return Ok(None);
                }
                let (data, reused_compiled) = clone_snapshot();
                let refresh = Some((
                    (kind, name.clone()),
                    Refresh::new(Trigger::File(resolved), Some(stamp), None),
                ));
                Ok(Some(LoadedProvider {
                    data,
                    warnings: Vec::new(),
                    cache: None,
                    refresh,
                    reused_compiled,
                }))
            }
            ProviderVehicle::Http { url, path } => {
                if prev.http != *reader.http {
                    return Ok(None);
                }
                let cache = http_cache_path(base_dir, url, path.as_deref(), headers)
                    .map_err(ConfigError::Unsupported)?;
                let Some(mut stamp) = prev.refreshes.get(&(kind, name.clone())).and_then(Refresh::stamp) else {
                    return Ok(None);
                };
                let meta = std::fs::metadata(&cache).ok().filter(|m| m.is_file());
                let staged_cache = if let Some(meta) = meta {
                    let current_id = files::FileIdentity::of(&meta);
                    let matches = match stamp.file {
                        Some(expected) => expected == current_id,
                        None => read_cached(&cache, limit).is_some_and(|bytes| {
                            use sha2::{Digest, Sha256};
                            <[u8; 32]>::from(Sha256::digest(&bytes)) == stamp.digest
                        }),
                    };
                    if !matches {
                        return Ok(None);
                    }
                    stamp.file = Some(current_id);
                    Some(StagedCache::reused(cache.clone(), stamp.digest))
                } else if path.is_none() {
                    // Generated cache may not exist on a read-only filesystem;
                    // still reuse the verified in-memory snapshot.
                    None
                } else {
                    return Ok(None);
                };
                let interval = interval.filter(|ttl| !ttl.is_zero());
                let deferred = self.route().is_some();
                let interval = if deferred { Some(interval.unwrap_or_default()) } else { interval };
                let info = if kind == Kind::Proxy {
                    subscription::Cache::new(
                        base_dir, &cache, url, headers,
                        effective_user_agent(headers, &reader.http.user_agent), self.route(),
                    ).read()
                } else {
                    None
                };
                let (data, reused_compiled) = clone_snapshot();
                let refresh = Some((
                    (kind, name.clone()),
                    Refresh::new(Trigger::Http(interval), Some(stamp), info),
                ));
                Ok(Some(LoadedProvider {
                    data,
                    warnings: Vec::new(),
                    cache: staged_cache,
                    refresh,
                    reused_compiled,
                }))
            }
            ProviderVehicle::Inline => Ok(None),
        }
    }

    fn read(
        self,
        reader: ProviderReader<'_, '_>,
        mode: Preparation,
    ) -> Result<LoadedProvider, ConfigError> {
        if let Some(reused) = self.try_reuse_from_previous(reader, mode)? {
            return Ok(reused);
        }
        let base_dir = reader.base_dir;
        let (kind, name, vehicle, interval, headers, limit) = match self {
            Self::Rule(p) => (Kind::Rule, &p.name, &p.vehicle, p.interval, &p.header, p.size_limit),
            Self::Proxy(p) => (Kind::Proxy, &p.name, &p.vehicle, p.interval, &p.header, p.size_limit),
        };
        let interval = interval.filter(|ttl| !ttl.is_zero() && matches!(vehicle, ProviderVehicle::Http { .. }));
        let mut warnings = Vec::new();
        let read = |warnings: &mut Vec<String>, preload, fallback| match self {
            Self::Rule(p) => read_rule_payload(p, reader, warnings, fallback, preload)
                .map(|raw| (ProviderData::Rule(raw.payload), raw.pending_cache)),
            Self::Proxy(p) => read_proxy_payload(p, reader, fallback, warnings, preload)
                .map(|(nodes, download)| (ProviderData::Proxy(nodes), download)),
        };
        let bundle_entry = match self {
            Self::Rule(provider) => provider.path_in_bundle.as_deref().zip(reader.bundle),
            Self::Proxy(_) => None,
        };
        let from_bundle = |warnings: &mut Vec<String>, path: &Path, generated| {
            let (entry, bundle) = bundle_entry?;
            let result = bundle.read(base_dir, entry).map_err(ConfigError::InvalidValue).and_then(|bytes| {
                let mut body = VehiclePayload::saved(bytes);
                if matches!(mode, Preparation::Start | Preparation::Reload) {
                    body.cache = VehicleCache::Download { path: path.to_path_buf(), generated };
                }
                read(warnings, Some(Source::Body(body)), false)
            });
            match result {
                Ok(loaded) => Some(loaded),
                Err(error) => {
                    warnings.push(format!("rule-provider '{name}' could not load BundleMRS.7z entry '{entry}': {error}"));
                    None
                }
            }
        };
        // Use the configured standby data when the initial source could not
        // be decoded. Replacement policies still have to pass validation.
        let recover = mode != Preparation::Reload && match self {
            Self::Rule(p) => !p.payload.is_empty(),
            Self::Proxy(p) => !p.payload.is_empty(),
        };
        let with_payload = |warnings: &mut Vec<String>, loaded: Result<_, ConfigError>| {
            loaded.or_else(|error| {
                if recover {
                    read(warnings, Some(Source::Failed(error.to_string())), true)
                } else {
                    Err(error)
                }
            })
        };
        let (data, download, refresh) = if let ProviderVehicle::File { path } = vehicle {
            let path = resolve_provider_path(base_dir, path)
                .map_err(|e| ConfigError::Unsupported(format!("{}-provider '{name}': {e}", kind.label())))?;
            let (source, stamp) = match files::open(self, &path) {
                Ok(Some((source, stamp))) => (source, Some(stamp)),
                // A cold start can subscribe before a sync client creates the file.
                // A reload with no usable replacement must keep the active policy.
                Ok(None) if mode == Preparation::Reload => (Source::Failed(format!("provider file {} does not exist", path.display())), None),
                Ok(None) => (Source::Missing(path.clone()), None),
                Err(e) => (Source::Failed(e), None),
            };
            let loaded = match (bundle_entry, &stamp) {
                (Some(_), None) => match from_bundle(&mut warnings, &path, false) {
                    Some(loaded) => Ok(loaded),
                    None => read(&mut warnings, Some(source), true),
                },
                (Some(_), Some(_)) => read(&mut warnings, Some(source), false).or_else(|error| {
                    from_bundle(&mut warnings, &path, false).ok_or(error)
                }),
                (None, _) => read(&mut warnings, Some(source), true),
            };
            let (data, download) = with_payload(&mut warnings, loaded)?;
            (data, download, Some(Refresh::new(Trigger::File(path), stamp, None)))
        } else if mode == Preparation::Check && bundle_entry.is_none() && matches!(vehicle, ProviderVehicle::Http { .. }) {
            // A remote response and its mutable cache belong to a running
            // session. Compile the declared fallback and validate the same
            // path, filters and fetch options as a cold start.
            let deferred = Source::Failed("HTTP fetch deferred until start".into());
            let (data, _) = read(&mut warnings, Some(deferred), true)?;
            (data, None, None)
        } else if let ProviderVehicle::Http { url, path } = vehicle {
            // Named routes can depend on installed group members. The
            // temporary policy also reads only local data to avoid recursion.
            let deferred = matches!(mode, Preparation::Check | Preparation::Bootstrap) || self.route().is_some();
            // On reload, reuse local cache for unchanged definitions even when
            // `interval` is unset so saving rules or unrelated config never
            // stalls on synchronous remote fetches. Changed definitions still
            // validate the remote replacement unless a timer is configured.
            let cache = http_cache_path(base_dir, url, path.as_deref(), headers)
                .map_err(ConfigError::Unsupported)?;
            let reuse_local_cache = deferred
                || mode == Preparation::Start
                || interval.is_some()
                || bundle_entry.is_some()
                || self.has_unchanged_previous(reader, mode);
            let cached = if reuse_local_cache {
                read_cached(&cache, limit).map(|bytes| read(&mut warnings, Some(Source::Body(VehiclePayload::cached(bytes, cache.clone()))), false))
            } else {
                None
            };
            let loaded = match cached {
                Some(Ok(loaded)) => Ok(loaded),
                cached => match from_bundle(&mut warnings, &cache, path.is_none()) {
                    Some(loaded) => Ok(loaded),
                    None if deferred => read(&mut warnings, Some(Source::Failed("waiting for the configured provider route".into())), true),
                    None => read(&mut warnings, None, cached.is_none()),
                },
            };
            let (data, download) = with_payload(&mut warnings, loaded)?;
            let interval = if deferred { Some(interval.unwrap_or_default()) } else { interval };
            let stamp = download.as_ref().map(|payload| {
                let mut stamp = Stamp::from_payload(payload);
                if matches!(payload.cache, VehicleCache::Reused(_)) {
                    stamp.file = std::fs::metadata(&cache)
                        .ok()
                        .filter(|m| m.is_file())
                        .map(|m| files::FileIdentity::of(&m));
                }
                stamp
            });
            let info = if kind == Kind::Proxy {
                download.as_ref().and_then(|payload| payload.subscription_info().or_else(|| {
                    subscription::Cache::new(
                        base_dir, &cache, url, headers,
                        effective_user_agent(headers, &reader.http.user_agent), self.route(),
                    ).read()
                }))
            } else {
                None
            };
            (data, download, Some(Refresh::new(Trigger::Http(interval), stamp, info)))
        } else {
            let (data, download) = read(&mut warnings, None, true)?;
            (data, download, None)
        };
        let refresh = refresh.map(|value| ((kind, name.clone()), value));
        let cache = match download {
            Some(download) => download.stage(GeneratedCachePolicy::BestEffort),
            None => Ok(None),
        }.map_err(|error| ConfigError::Unsupported(format!("{}-provider '{name}': {error}", kind.label())))?;
        Ok(LoadedProvider { data, warnings, cache, refresh, reused_compiled: None })
    }
}

fn named_route<'a>(vehicle: &ProviderVehicle, proxy: Option<&'a str>) -> Option<&'a str> {
    if !matches!(vehicle, ProviderVehicle::Http { .. }) { return None; }
    proxy.filter(|proxy| !proxy.is_empty())
}

fn requirements_for_matcher(
    matcher: &crate::config::Matcher,
) -> GeodataRequirements {
    let mut requirements = GeodataRequirements::default();
    // `GeodataRequirements` owns the traversal; reuse it through a tiny rule.
    let rule = crate::config::Rule {
        matcher: matcher.clone(),
        action: crate::config::Action::Direct,
        no_resolve: false,
    };
    requirements.collect_rule(&rule);
    requirements
}

/// Compile the prepared payloads. Placeholder slots are created first so a
/// classical provider may reference another provider declared later; the
/// handle is stable and its snapshot is swapped in the second pass.
pub fn finish(
    config: &Config,
    mut prepared: PreparedProviders,
    geodata: Arc<Geodata>,
    base_dir: &Path,
    tls: Arc<ClientTls>,
) -> Result<Arc<RuleProviders>, ConfigError> {
    let geodata = crate::geodata::live::LiveGeodata::new(geodata);
    let names = prepared.rule.keys().cloned().collect();
    let references = config.rule_providers.iter()
        .filter(|provider| provider.behavior == RuleBehavior::Classical)
        .filter_map(|provider| prepared.rule.get(&provider.name)
            .map(|payload| (provider.name.clone(), provider_references(payload, &names))))
        .collect();
    verify_provider_references(&references)?;
    let mut slots: BTreeMap<String, Arc<RuleProviderSlot>> = BTreeMap::new();
    for provider in &config.rule_providers {
        let empty = CompiledRuleSet {
            behavior: provider.behavior,
            domain: Default::default(),
            cidr: Vec::new(),
            cidr_ranges: None,
            classical: Vec::new(),
            indexed: None,
            mrs: None,
            count: 0,
        };
        slots.insert(
            provider.name.clone(),
            RuleProviderSlot::new(
                provider.name.clone(),
                provider.clone(),
                RuleProviderSnapshot {
                    generation: 1,
                    payload: ProviderPayload {
                        entries: Vec::new(),
                        format: provider.format,
                        vehicle: provider.vehicle.as_str(),
                        indexed: None,
                        mrs: None,
                    },
                    compiled: Arc::new(empty),
                    updated_at: SystemTime::now(),
                },
            ),
        );
    }
    // Second pass: compile every real payload against the stable handles.
    for provider in &config.rule_providers {
        let payload = prepared
            .rule
            .remove(&provider.name)
            .unwrap_or(ProviderPayload {
                entries: Vec::new(),
                format: provider.format,
                vehicle: provider.vehicle.as_str(),
                indexed: None,
                mrs: None,
            });
        let compiled = if let Some(reused) = prepared.reused_compiled.remove(&provider.name) {
            reused
        } else {
            Arc::new(compile_provider_payload(
                &provider.name,
                provider.behavior,
                &payload,
                |selector| geodata.bind(selector),
                &slots,
            )?)
        };
        let slot = slots.get(&provider.name).expect("placed above");
        slot.replace(RuleProviderSnapshot {
            generation: 1,
            payload,
            compiled,
            updated_at: SystemTime::now(),
        });
    }
    let mut proxy_slots = BTreeMap::new();
    let mut has_rematch = false;
    for provider in &config.proxy_providers {
        let proxies = prepared
            .proxy
            .remove(&provider.name)
            .unwrap_or_default();
        has_rematch = has_rematch || proxies.iter().any(|proxy| matches!(proxy.protocol, Protocol::Rematch(_)));
        proxy_slots.insert(
            provider.name.clone(),
            ProxyProviderSlot::new(
                provider.name.clone(),
                provider.clone(),
                ProxyProviderSnapshot {
                    generation: 1,
                    membership_generation: 1,
                    smart_revisions: None,
                    proxies,
                    updated_at: SystemTime::now(),
                },
            ),
        );
    }
    Ok(Arc::new(RuleProviders {
        geodata,
        egress: prepared.egress,
        base_dir: base_dir.to_path_buf(),
        tls,
        http: config.resource_http.clone(),
        commits: Mutex::new(ProviderCommits { references, ..Default::default() }),
        refreshes: prepared.refreshes,
        slots,
        proxy_slots,
        has_rematch: AtomicBool::new(has_rematch),
        proxy_changes: tokio::sync::watch::channel(()).0,
        smart_groups: Mutex::default(),
        router: OnceLock::new(),
        geo_updater: OnceLock::new(),
    }))
}

fn provider_references(
    payload: &ProviderPayload,
    names: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    let mut edges = Vec::new();
    for entry in &payload.entries {
        if entry.as_bytes().windows(8).any(|bytes| bytes.eq_ignore_ascii_case(b"RULE-SET")) {
            if let Ok(rule) = crate::config::parse_rule_without_target_in(entry, names) {
                collect_rule_set_names(&rule.matcher, &mut edges);
            }
        }
    }
    edges.sort_unstable();
    edges.dedup();
    edges
}

fn verify_provider_references(graph: &BTreeMap<String, Vec<String>>) -> Result<(), ConfigError> {
    fn visit(
        name: &str,
        graph: &BTreeMap<String, Vec<String>>,
        stack: &mut Vec<String>,
    ) -> Result<(), ConfigError> {
        if stack.iter().any(|entry| entry == name) {
            return Err(ConfigError::InvalidValue(format!(
                "rule-providers contain a circular reference: {} -> {name}",
                stack.join(" -> ")
            )));
        }
        stack.push(name.to_string());
        if let Some(edges) = graph.get(name) {
            for edge in edges {
                visit(edge, graph, stack)?;
            }
        }
        stack.pop();
        Ok(())
    }
    for name in graph.keys() {
        visit(name, graph, &mut Vec::new())?;
    }
    Ok(())
}

fn collect_rule_set_names(
    matcher: &crate::config::Matcher,
    out: &mut Vec<String>,
) {
    use crate::config::Matcher;
    match matcher {
        Matcher::RuleSet { name, .. } => out.push(name.clone()),
        Matcher::And(rules) | Matcher::Or(rules) => {
            for rule in rules {
                collect_rule_set_names(&rule.matcher, out);
            }
        }
        Matcher::Not(rule) | Matcher::SubRule { gate: rule, .. } => {
            collect_rule_set_names(&rule.matcher, out);
        }
        _ => {}
    }
}

/// Which geodata files the prepared requirements need.
pub fn geodata_source(config: &Config) -> GeoIpSource {
    if config.geodata_mode {
        GeoIpSource::Dat
    } else {
        GeoIpSource::Mmdb
    }
}

// ---------------------------------------------------------------------------
// Provider vehicles and payload parsing
// ---------------------------------------------------------------------------

/// Lexically normalize an absolute path without touching the filesystem. A
/// `..` at the root stays at the root (as `filepath.Clean` does); callers only
/// use this for the pinned path-containment check.
fn normalize_absolute(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(Component::RootDir.as_os_str());
    }
    out
}

fn absolute_from(base_dir: &Path, path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    };
    absolute_from_cwd(&joined)
}

fn absolute_from_cwd(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    normalize_absolute(&absolute)
}

fn validate_vehicle_path(
    name: &str,
    kind: &str,
    vehicle: &ProviderVehicle,
    base_dir: &Path,
) -> Result<(), ConfigError> {
    let path = match vehicle {
        ProviderVehicle::Inline => return Ok(()),
        ProviderVehicle::File { path } => Some(path),
        ProviderVehicle::Http { path, .. } => path.as_ref(),
    };
    let Some(path) = path else {
        return Ok(());
    };
    resolve_provider_path(base_dir, path).map(|_| ()).map_err(|error| {
        ConfigError::Unsupported(format!("{kind} '{name}': {error}"))
    })
}

/// Provider paths follow the pinned `C.Path.IsSafePath` rule
/// (`constant/path.go`): a relative path is resolved against the
/// configuration directory (Mihomo's `homeDir`), then must stay under that
/// directory or one of the `SAFE_PATHS` entries. The check is lexical, like
/// `filepath.IsLocal(filepath.Rel(...))`; it rejects absolute paths outside the
/// roots and any `..` that escapes them.
fn resolve_provider_path(base_dir: &Path, path: &Path) -> Result<PathBuf, String> {
    resolve_profile_path(base_dir, path, "provider")
}

pub(crate) fn resolve_profile_path(base_dir: &Path, path: &Path, label: &str) -> Result<PathBuf, String> {
    let root = absolute_from(base_dir, Path::new(""));
    let candidate = absolute_from(&root, path);
    let mut allowed = vec![root.clone()];
    if let Ok(extra) = std::env::var("SAFE_PATHS") {
        for entry in std::env::split_paths(&extra) {
            if entry.as_os_str().is_empty() {
                continue;
            }
            allowed.push(absolute_from_cwd(&entry));
        }
    }
    if allowed
        .iter()
        .any(|allowed| candidate.strip_prefix(allowed).is_ok())
    {
        return Ok(candidate);
    }
    Err(format!(
        "{label} path {} is not a subpath of the {label} root {} or SAFE_PATHS (pinned Mihomo IsSafePath rule)",
        candidate.display(),
        root.display()
    ))
}

struct RulePayloadRead {
    payload: ProviderPayload,
    pending_cache: Option<VehiclePayload>,
}

impl RulePayloadRead {
    fn without_cache(payload: ProviderPayload) -> Self {
        Self { payload, pending_cache: None }
    }

    fn save_cache(
        self,
        name: &str,
        generated_policy: GeneratedCachePolicy,
    ) -> Result<ProviderPayload, ConfigError> {
        if let Some(download) = self.pending_cache {
            download.save(generated_policy).map_err(|error| {
                ConfigError::Unsupported(format!("rule-provider '{name}': {error}"))
            })?;
        }
        Ok(self.payload)
    }
}

fn read_rule_payload(
    provider: &RuleProviderConfig,
    reader: ProviderReader<'_, '_>,
    warnings: &mut Vec<String>,
    allow_fallback: bool,
    preload: Option<Source>,
) -> Result<RulePayloadRead, ConfigError> {
    if matches!(provider.vehicle, ProviderVehicle::Inline) {
        let payload = ProviderPayload {
            entries: provider.payload.clone(),
            format: provider.format,
            vehicle: "inline",
            indexed: None,
            mrs: None,
        };
        return Ok(RulePayloadRead::without_cache(payload));
    }
    // A path outside the root is a configuration error, not a reason to use
    // the payload fallback: pinned `ParseRuleProvider` rejects it up front.
    validate_vehicle_path(&provider.name, "rule-provider", &provider.vehicle, reader.base_dir)?;
    let preload = if let Some(Source::Indexable(mut file, identity)) = preload {
        if let Some(indexed) = domain_index::index_file(&mut file, provider.format).map_err(|error|
            ConfigError::Unsupported(format!("rule-provider '{}' could not build its domain index: {error}", provider.name)))? {
            identity.check(&file).map_err(ConfigError::Unsupported)?;
            return Ok(RulePayloadRead::without_cache(ProviderPayload {
                entries: indexed.other_rules,
                format: provider.format,
                vehicle: provider.vehicle.as_str(),
                indexed: Some(IndexedProvider {
                    domains: indexed.domains,
                    other_positions: indexed.other_positions.into(),
                    count: indexed.count,
                }),
                mrs: None,
            }));
        }
        Some(Source::Indexable(file, identity))
    } else {
        preload
    };
    let missing_file = matches!(preload, Some(Source::Missing(_)));
    let download = match preload.map_or_else(|| read_vehicle(
        &provider.vehicle,
        provider.header.as_slice(),
        provider.size_limit,
        reader,
        Fetch::for_load(allow_fallback, provider.interval),
        Kind::Rule,
    ), |source| source.bytes(provider.size_limit)) {
        Ok(bytes) => bytes,
        Err(error) => {
            if allow_fallback && !provider.payload.is_empty() {
                warnings.push(format!(
                    "rule-provider '{}' could not be read ({error}); using its payload fallback",
                    provider.name
                ));
                return Ok(RulePayloadRead::without_cache(ProviderPayload {
                    entries: provider.payload.clone(),
                    format: RuleFormat::Yaml,
                    vehicle: provider.vehicle.as_str(),
                    indexed: None,
                    mrs: None,
                }));
            }
            if allow_fallback && (missing_file || matches!(provider.vehicle, ProviderVehicle::Http { .. })) {
                // Mihomo keeps the provider registered when its initial fetch fails.
                warnings.push(format!(
                    "rule-provider '{}' could not be read ({error}); no rules are available yet",
                    provider.name
                ));
                return Ok(RulePayloadRead::without_cache(ProviderPayload {
                    entries: Vec::new(),
                    format: provider.format,
                    vehicle: provider.vehicle.as_str(),
                    indexed: None,
                    mrs: None,
                }));
            }
            return Err(ConfigError::Unsupported(format!(
                "rule-provider '{}': {error}",
                provider.name
            )));
        }
    };
    let invalid_payload = |e| ConfigError::Unsupported(format!(
            "rule-provider '{}' ({} {}): {e}",
            provider.name,
            provider.vehicle.as_str(),
            provider.format.as_str()
    ));
    let (entries, mrs) = if provider.format == RuleFormat::Mrs {
        let matcher = MrsMatcher::decode(&download.bytes, provider.behavior).map_err(invalid_payload)?;
        (Vec::new(), Some(Arc::new(matcher)))
    } else {
        (parse_rule_payload_bytes(provider.format, &download.bytes).map_err(invalid_payload)?, None)
    };
    Ok(RulePayloadRead {
        payload: ProviderPayload {
            entries,
            format: provider.format,
            vehicle: provider.vehicle.as_str(),
            indexed: None,
            mrs,
        },
        pending_cache: (!matches!(download.cache, VehicleCache::None)).then_some(download),
    })
}

fn parse_rule_payload_bytes(
    format: RuleFormat,
    bytes: &[u8],
) -> Result<Vec<String>, String> {
    match format {
        RuleFormat::Mrs => unreachable!("MRS payloads are matched directly"),
        RuleFormat::Text => {
            let text = std::str::from_utf8(bytes)
                .map_err(|e| format!("payload is not UTF-8: {e}"))?;
            Ok(text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
                .map(str::to_string)
                .collect())
        }
        RuleFormat::Yaml => {
            let text = std::str::from_utf8(bytes)
                .map_err(|e| format!("payload is not UTF-8: {e}"))?;
            let mut value: serde_yaml::Value = serde_yaml::from_str(text)
                .map_err(|e| format!("payload is not YAML: {e}"))?;
            value.apply_merge().map_err(|e| format!("invalid YAML merge: {e}"))?;
            let Some(mapping) = value.as_mapping_mut() else {
                return Err("YAML payload must be a mapping with payload or rules".to_string());
            };
            for key in ["payload", "rules"] {
                if let Some(entries) = mapping.get_mut(serde_yaml::Value::String(key.to_string())) {
                    let entries = entries
                        .as_sequence_mut()
                        .ok_or_else(|| format!("'{key}' must be a list"))?;
                    let entries = std::mem::take(entries);
                    drop(value);
                    return entries
                        .into_iter()
                        .map(|entry| match entry {
                            serde_yaml::Value::String(text) => Ok(text),
                            other => other
                                .as_str()
                                .map(str::to_string)
                                .ok_or_else(|| format!("'{key}' entries must be strings")),
                        })
                        .collect();
                }
            }
            Err("file must have a `payload` field".to_string())
        }
    }
}

fn read_proxy_payload(
    provider: &ProxyProviderConfig,
    reader: ProviderReader<'_, '_>,
    allow_fallback: bool,
    warnings: &mut Vec<String>,
    preload: Option<Source>,
) -> Result<(Vec<Proxy>, Option<VehiclePayload>), ConfigError> {
    let filter = compile_provider_filters(provider, provider.filter.as_deref(), "filter")?;
    let exclude_filter =
        compile_provider_filters(provider, provider.exclude_filter.as_deref(), "exclude-filter")?;
    let mut download = None;
    let (raw, share_links) = if matches!(provider.vehicle, ProviderVehicle::Inline) {
        (serde_yaml::Value::Sequence(provider.payload.clone()), false)
    } else {
        validate_vehicle_path(&provider.name, "proxy-provider", &provider.vehicle, reader.base_dir)?;
        let missing_file = matches!(preload, Some(Source::Missing(_)));
        match preload.map_or_else(|| read_vehicle(
            &provider.vehicle,
            &provider.header,
            provider.size_limit,
            reader,
            Fetch::for_load(allow_fallback, provider.interval),
            Kind::Proxy,
        ), |source| source.bytes(provider.size_limit)) {
            Ok(payload) => {
                let plaintext = crate::age_config::decrypt_armored(
                    &payload.bytes,
                    provider.age_identities.as_ref(),
                )
                .map_err(|error| ConfigError::InvalidValue(format!(
                    "proxy-provider '{}': {error}", provider.name
                )))?;
                let text = std::str::from_utf8(&plaintext).map_err(|e| {
                    ConfigError::Unsupported(format!(
                        "proxy-provider '{}': payload is not UTF-8: {e}",
                        provider.name
                    ))
                })?;
                let proxies = links::read_payload(text, &provider.name)?;
                drop(plaintext);
                download = (!matches!(payload.cache, VehicleCache::None)).then_some(payload);
                proxies
            }
            Err(error) if allow_fallback && !provider.payload.is_empty() => {
                warnings.push(format!(
                    "proxy-provider '{}' could not be read ({error}); using its payload fallback",
                    provider.name
                ));
                (serde_yaml::Value::Sequence(provider.payload.clone()), false)
            }
            Err(error) if allow_fallback && (missing_file || matches!(provider.vehicle, ProviderVehicle::Http { .. })) => {
                warnings.push(format!(
                    "proxy-provider '{}' could not be read ({error}); no proxies are available yet",
                    provider.name
                ));
                return Ok((Vec::new(), None));
            }
            Err(error) => {
                return Err(ConfigError::Unsupported(format!(
                    "proxy-provider '{}': {error}",
                    provider.name
                )))
            }
        }
    };
    let serde_yaml::Value::Sequence(entries) = raw else {
        return Err(ConfigError::InvalidValue(format!(
            "proxy-provider '{}': payload must be a list of proxy mappings", provider.name
        )));
    };
    // Mihomo emits each filter's matches in payload order before considering
    // the next filter. A node selected by multiple filters keeps its first place.
    let mut matches = (0..filter.len().max(1))
        .map(|_| Vec::new())
        .collect::<Vec<_>>();
    for (index, entry) in entries.into_iter().enumerate() {
        let serde_yaml::Value::Mapping(mapping) = entry else {
            return Err(ConfigError::InvalidValue(format!(
                "proxy-provider '{}': proxies[{index}] must be a mapping", provider.name
            )));
        };
        // The pinned parser filters on the source `type`/`name`, before any
        // override renames the proxy.
        let kind = mapping.get("type").and_then(serde_yaml::Value::as_str);
        let name = mapping.get("name").and_then(serde_yaml::Value::as_str);
        let (Some(kind), Some(name)) = (kind, name) else {
            // Pinned `NewProxiesParser` skips an entry without a string
            // type/name; it is not a rule that could silently go missing.
            continue;
        };
        if provider
            .exclude_type
            .iter()
            .any(|excluded| excluded.eq_ignore_ascii_case(kind))
        {
            continue;
        }
        if exclude_filter.iter().any(|regex| regex.is_match(name).unwrap_or(true)) {
            continue;
        }
        let priority = if filter.is_empty() {
            Some(0)
        } else {
            filter
                .iter()
                .position(|regex| regex.is_match(name).unwrap_or(false))
        };
        if let Some(priority) = priority {
            matches[priority].push(mapping);
        }
    }
    let rewrites = provider
        .overrides
        .proxy_name
        .iter()
        .map(|rewrite| {
            crate::config::compile_proxy_filter(&rewrite.pattern)
                .map(|regex| (regex, rewrite.target.as_str()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut kept = Vec::new();
    let mut seen = HashSet::new();
    for mut mapping in matches.into_iter().flatten() {
        let name = mapping
            .get("name")
            .and_then(serde_yaml::Value::as_str)
            .expect("filtered name");
        if seen.insert(name.to_owned()) {
            apply_proxy_override(&mut mapping, provider, &rewrites)?;
            kept.push(serde_yaml::Value::Mapping(mapping));
        }
    }
    drop(seen);
    if kept.is_empty() {
        let reason = if provider.filter.as_deref().is_some_and(|value| !value.is_empty()) {
            "doesn't match any proxy, please check your filter"
        } else {
            "file doesn't have any proxy"
        };
        return Err(ConfigError::Unsupported(format!(
            "proxy-provider '{}': {reason}",
            provider.name
        )));
    }
    let mut warnings = Vec::new();
    let mut proxies = parse_proxy_entries(&serde_yaml::Value::Sequence(kept), true, &mut warnings)?;
    for proxy in &mut proxies {
        if let Protocol::Tailscale(option) = &mut proxy.protocol {
            option.device.set_base(reader.base_dir);
        }
    }
    if share_links && proxies.iter().all(|proxy| matches!(proxy.protocol, Protocol::Unavailable(_))) {
        return Err(ConfigError::Unsupported(format!(
            "proxy-provider '{}': no usable nodes in the share links",
            provider.name
        )));
    }
    // Pinned applies the provider-level dialer first, then `override` may
    // replace it. Doing this after `parse_proxies` keeps the hop lookup at
    // evaluation time (the hop may be a top-level proxy, not in this provider).
    let dialer = provider
        .overrides
        .dialer_proxy
        .as_ref()
        .or_else(|| provider.dialer_proxy.as_ref().filter(|value| !value.is_empty()));
    if let Some(dialer) = dialer {
        let hop = (!dialer.is_empty()).then_some(dialer);
        for proxy in &mut proxies {
            if !proxy.set_dialer_proxy(hop.cloned()) && hop.is_some() {
                return Err(ConfigError::Unsupported(format!(
                    "proxy-provider '{}': dialer-proxy cannot be applied to {} proxy '{}'",
                    provider.name,
                    proxy.type_name(),
                    proxy.name
                )));
            }
        }
    }
    for warning in warnings {
        tracing::warn!(provider = %provider.name, "{warning}");
    }
    Ok((proxies, download))
}

fn compile_provider_filters(
    provider: &ProxyProviderConfig,
    patterns: Option<&str>,
    key: &str,
) -> Result<Vec<fancy_regex::Regex>, ConfigError> {
    let Some(patterns) = patterns.filter(|pattern| !pattern.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut compiled = Vec::new();
    for pattern in patterns.split('`') {
        compiled.push(crate::config::compile_proxy_filter(pattern).map_err(|e| {
            ConfigError::Unsupported(format!(
                "proxy-provider '{}' {key} {pattern:?}: {e}",
                provider.name
            ))
        })?);
    }
    Ok(compiled)
}

fn apply_proxy_override(
    mapping: &mut serde_yaml::Mapping,
    provider: &ProxyProviderConfig,
    rewrites: &[(fancy_regex::Regex, &str)],
) -> Result<(), ConfigError> {
    use serde_yaml::Value;

    let overrides = &provider.overrides;
    let mut insert = |key: &str, value: Value| {
        mapping.insert(Value::String(key.to_owned()), value);
    };
    for (key, value) in [
        ("tfo", overrides.tfo),
        ("mptcp", overrides.mptcp),
        ("udp", overrides.udp),
        ("udp-over-tcp", overrides.udp_over_tcp),
        ("skip-cert-verify", overrides.skip_cert_verify),
    ] {
        if let Some(value) = value {
            insert(key, Value::Bool(value));
        }
    }
    for (key, value) in [
        ("up", &overrides.up),
        ("down", &overrides.down),
        ("name-cert-verify", &overrides.name_cert_verify),
        ("interface-name", &overrides.interface_name),
        ("ip-version", &overrides.ip_version),
    ] {
        if let Some(value) = value {
            insert(key, Value::String(value.clone()));
        }
    }
    if let Some(mark) = overrides.routing_mark {
        insert("routing-mark", Value::from(mark));
    }
    if rewrites.is_empty() && overrides.additional_prefix.is_none() && overrides.additional_suffix.is_none() {
        return Ok(());
    }
    let mut name = mapping
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    for (regex, target) in rewrites {
        name = regex
            .try_replacen(&name, 0, *target)
            .map_err(|e| {
                ConfigError::Unsupported(format!(
                    "proxy-provider '{}': override.proxy-name {:?}: {e}",
                    provider.name, regex.as_str()
                ))
            })?
            .into_owned();
    }
    if let Some(prefix) = &overrides.additional_prefix {
        name = format!("{prefix}{name}");
    }
    if let Some(suffix) = &overrides.additional_suffix {
        name = format!("{name}{suffix}");
    }
    if !name.is_empty() {
        mapping.insert(Value::String("name".to_owned()), Value::String(name));
    }
    Ok(())
}

struct VehiclePayload {
    bytes: Vec<u8>,
    cache: VehicleCache,
    digest: std::cell::OnceCell<[u8; 32]>,
    metadata: CacheMetadata,
}

#[derive(Debug, Default)]
struct CacheMetadata {
    validator: Option<etag::Update>,
    subscription: Option<subscription::Update>,
}

impl CacheMetadata {
    fn commit(self) {
        if let Some(validator) = self.validator {
            validator.commit();
        }
        if let Some(subscription) = self.subscription {
            subscription.commit();
        }
    }
}

enum VehicleCache {
    None,
    Reused(PathBuf),
    Download { path: PathBuf, generated: bool },
}

enum GeneratedCachePolicy {
    BestEffort,
    Required,
}

impl VehiclePayload {
    fn saved(bytes: Vec<u8>) -> Self {
        Self { bytes, cache: VehicleCache::None, digest: Default::default(), metadata: Default::default() }
    }

    fn cached(bytes: Vec<u8>, path: PathBuf) -> Self {
        Self { cache: VehicleCache::Reused(path), ..Self::saved(bytes) }
    }

    fn digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        *self.digest.get_or_init(|| Sha256::digest(&self.bytes).into())
    }

    fn subscription_info(&self) -> Option<subscription::Info> {
        self.metadata.subscription.as_ref().map(subscription::Update::info)
    }

    fn commit_metadata(self) {
        self.metadata.commit();
    }

    fn save(self, generated_policy: GeneratedCachePolicy) -> Result<(), String> {
        if let VehicleCache::Download { path, generated } = &self.cache {
            if let Err(error) = write_http_cache(path, &self.bytes) {
                if !*generated || matches!(generated_policy, GeneratedCachePolicy::Required) {
                    return Err(format!("cannot write provider cache {}: {error}", path.display()));
                }
                tracing::debug!(%error, "could not save automatic provider cache");
                return Ok(());
            }
            self.commit_metadata();
        }
        Ok(())
    }

    fn stage(self, generated_policy: GeneratedCachePolicy) -> Result<Option<StagedCache>, String> {
        let digest = self.digest();
        match self.cache {
            VehicleCache::None => Ok(None),
            VehicleCache::Reused(path) => Ok(Some(StagedCache::reused(path, digest))),
            VehicleCache::Download { path, generated } => StagedCache::new(
                path.clone(), &self.bytes, digest, self.metadata,
                !generated || matches!(generated_policy, GeneratedCachePolicy::Required),
            )
                .map(Some)
                .map_err(|error| format!("cannot stage provider cache {}: {error}", path.display())),
        }
    }
}

fn http_cache_path(
    base_dir: &Path,
    url: &str,
    path: Option<&Path>,
    headers: &[(String, String)],
) -> Result<PathBuf, String> {
    if let Some(path) = path {
        return resolve_provider_path(base_dir, path);
    }
    let path = crate::provider_cache::default_http_cache(base_dir, url,
        headers.iter().map(|(key, value)| (key.as_str(), value.as_str())));
    Ok(absolute_from_cwd(&path))
}

fn read_cached(path: &Path, limit: Option<u64>) -> Option<Vec<u8>> {
    // Apply the configured limit before allocating a buffer for a cache file.
    if limit.is_some_and(|max| path.metadata().is_ok_and(|meta| meta.len() > max)) {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    check_limit(bytes.len(), limit).ok()?;
    Some(bytes)
}

#[derive(Clone, Copy)]
enum Fetch {
    Initial(Option<Duration>),
    Update,
}

impl Fetch {
    fn for_load(allow_fallback: bool, interval: Option<Duration>) -> Self {
        if allow_fallback { Self::Initial(interval) } else { Self::Update }
    }
}

fn read_vehicle(
    vehicle: &ProviderVehicle,
    headers: &[(String, String)],
    size_limit: Option<u64>,
    reader: ProviderReader<'_, '_>,
    fetch: Fetch,
    kind: Kind,
) -> Result<VehiclePayload, String> {
    let ProviderReader { base_dir, tls, http, router, .. } = reader;
    match vehicle {
        ProviderVehicle::Inline => Err("inline providers carry their payload in the YAML".to_string()),
        ProviderVehicle::File { path } => {
            let path = resolve_provider_path(base_dir, path)?;
            let bytes = std::fs::read(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            check_limit(bytes.len(), size_limit)?;
            Ok(VehiclePayload::saved(bytes))
        }
        ProviderVehicle::Http { url, path } => {
            // Validate before the fetch so an out-of-root cache path cannot be
            // created even when the server response is malformed.
            let cache = http_cache_path(base_dir, url, path.as_deref(), headers)?;
            if let Fetch::Initial(Some(ttl)) = fetch {
                let fresh = cache.metadata().and_then(|meta| meta.modified()).ok()
                    .is_some_and(|modified| modified.elapsed().unwrap_or_default() < ttl);
                if fresh {
                    if let Some(content) = read_cached(&cache, size_limit) {
                        return Ok(VehiclePayload::cached(content, cache));
                    }
                }
            }
            let download = || {
                tracing::info!(url = %url, "downloading remote provider");
                let route = router.map(|get| get().map(|route| (route, None))).transpose()?;
                let request = ResourceRequest {
                    headers, tls, size_limit, user_agent: &http.user_agent, transfer: None, route, force_full: false,
                };
                download_http(&request, url, &cache, path.is_none(), base_dir, http.etag, None, kind)
            };
            let result = if router.is_some() { route::blocking(download) } else { download() };
            match result {
                Ok(HttpDownload::Body(body)) => Ok(body),
                Ok(HttpDownload::NotModified(_)) => unreachable!("initial fetch does not send a validator"),
                Err(error) => {
                    if matches!(fetch, Fetch::Initial(_)) {
                        if let Some(content) = read_cached(&cache, size_limit) {
                            return Ok(VehiclePayload::cached(content, cache));
                        }
                    }
                    Err(error)
                }
            }
        }
    }
}

enum HttpDownload {
    Body(VehiclePayload),
    NotModified(Option<subscription::Update>),
}

fn download_http(
    request: &ResourceRequest<'_>, url: &str, cache: &Path, generated: bool,
    base_dir: &Path, etag_enabled: bool, accepted: Option<[u8; 32]>, kind: Kind,
) -> Result<HttpDownload, String> {
    // Mihomo's HTTPVehicle uses this deadline for the complete request.
    let deadline = Some(Instant::now() + Duration::from_secs(20));
    let user_agent = effective_user_agent(request.headers, request.user_agent);
    let proxy = request.route.and_then(|(_, name)| name);
    let validator_cache = etag_enabled.then(|| etag::Cache::new(
        base_dir, cache, url, request.headers, user_agent, proxy,
    ));
    let validator = validator_cache.as_ref().zip(accepted)
        .and_then(|(metadata, digest)| metadata.read(&digest));
    let subscription_update = |info: Option<subscription::Info>| {
        info.filter(|_| kind == Kind::Proxy).map(|info| {
            subscription::Cache::new(base_dir, cache, url, request.headers, user_agent, proxy).update(info)
        })
    };
    let mut bytes = Vec::new();
    let (entity, info) = match request.get(url, validator.as_ref(), deadline, &mut bytes)? {
        HttpResponse::Body { entity, subscription } => (entity, subscription),
        HttpResponse::NotModified(info) => return Ok(HttpDownload::NotModified(subscription_update(info))),
    };
    let mut payload = VehiclePayload {
        cache: VehicleCache::Download { path: cache.to_path_buf(), generated },
        ..VehiclePayload::saved(bytes)
    };
    payload.metadata = CacheMetadata {
        validator: validator_cache.map(|metadata| metadata.update(entity, payload.digest())),
        subscription: subscription_update(info),
    };
    Ok(HttpDownload::Body(payload))
}

fn check_limit(len: usize, limit: Option<u64>) -> Result<(), String> {
    if let Some(limit) = limit {
        if len as u64 > limit {
            return Err(format!("payload is {len} bytes, above size-limit {limit}"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A bounded HTTP/1.1 GET
// ---------------------------------------------------------------------------

struct Url(url::Url);

impl Url {
    fn from_parsed(mut parsed: url::Url) -> Result<Self, String> {
        if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
            return Err("provider URL must use HTTP or HTTPS and name a host".into());
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("provider URL user info is unsupported; use the Authorization header".into());
        }
        parsed.set_fragment(None);
        Ok(Self(parsed))
    }

    fn host(&self) -> &str {
        self.0.host_str().expect("validated provider host").trim_matches(['[', ']'])
    }

    fn port(&self) -> u16 {
        self.0.port_or_known_default().expect("validated HTTP scheme")
    }

    fn https(&self) -> bool {
        self.0.scheme() == "https"
    }

    fn authority(&self) -> &str {
        &self.0[url::Position::BeforeHost..url::Position::AfterPort]
    }

    fn target(&self) -> &str {
        &self.0[url::Position::BeforePath..]
    }

    fn accepts_origin_headers(&self, original: &Self) -> bool {
        self.host() == original.host()
            || matches!(self.0.host(), Some(url::Host::Domain(_)))
                && matches!(original.0.host(), Some(url::Host::Domain(_)))
                && self.host().strip_suffix(original.host()).is_some_and(|prefix| prefix.ends_with('.'))
    }
}

fn parse_url(input: &str) -> Result<Url, String> {
    let parsed = url::Url::parse(input).map_err(|error| format!("invalid provider URL: {error}"))?;
    Url::from_parsed(parsed)
}

pub(crate) fn validate_http_url(url: &str) -> Result<(), String> {
    parse_url(url).map(drop)
}

#[cfg(test)]
fn http_get(
    url: &str,
    headers: &[(String, String)],
    tls: &Arc<ClientTls>,
    size_limit: Option<u64>,
    user_agent: &str,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    ResourceRequest { headers, tls, size_limit, user_agent, transfer: None, route: None, force_full: false }
        .get(url, None, None, &mut body)?;
    Ok(body)
}

pub(crate) fn routed_http_get(
    url: &str,
    runtime: &crate::engine::RuntimeSnapshot,
    handle: tokio::runtime::Handle,
    stop: tokio::sync::watch::Receiver<bool>,
    size_limit: u64,
    timeout: Duration,
    destination: &mut dyn Write,
) -> Result<(), String> {
    let router = Router::new(runtime, handle, stop);
    let request = ResourceRequest {
        headers: &[],
        tls: &runtime.tls,
        size_limit: Some(size_limit),
        user_agent: &runtime.config.resource_http.user_agent,
        transfer: None,
        route: Some((&router, None)),
        force_full: false,
    };
    request.get(url, None, Some(Instant::now() + timeout), destination).map(drop)
}

fn http_get_into(
    url: &str,
    headers: &[(String, String)],
    tls: &Arc<ClientTls>,
    size_limit: Option<u64>,
    user_agent: &str,
    transfer: Option<&Transfer>,
    deadline: Option<Instant>,
    destination: &mut dyn Write,
) -> Result<(), String> {
    ResourceRequest { headers, tls, size_limit, user_agent, transfer, route: None, force_full: false }
        .get(url, None, deadline, destination).map(drop)
}

enum HttpResponse {
    Body {
        entity: Option<([u8; 32], String)>,
        subscription: Option<subscription::Info>,
    },
    NotModified(Option<subscription::Info>),
}

struct ResourceRequest<'a> {
    headers: &'a [(String, String)],
    tls: &'a Arc<ClientTls>,
    size_limit: Option<u64>,
    user_agent: &'a str,
    transfer: Option<&'a Transfer>,
    route: Option<(&'a route::Router, Option<&'a str>)>,
    force_full: bool,
}

impl ResourceRequest<'_> {
    fn get(
        &self, url: &str, conditional: Option<&etag::Record>, deadline: Option<Instant>,
        destination: &mut dyn Write,
    ) -> Result<HttpResponse, String> {
        let Self { tls, transfer, route, .. } = *self;
        let original = parse_url(url)?;
        let mut current = Url(original.0.clone());
        let mut forward_credentials = true;
        for _ in 0..10 {
            let parsed = &current;
            let current_url = parsed.0.as_str();
            if let Some(transfer) = transfer { transfer.active()?; }
            let stream = match route {
                Some((router, proxy)) => Conn::Routed(router.connect(proxy, parsed, tls, transfer, deadline)?),
                None => direct_http_stream(parsed, tls, transfer, deadline)?,
            };
            let validator = conditional.and_then(|record| record.for_target(current_url));
            let (status, response_headers) = http_request(parsed, self, validator, forward_credentials, stream, destination)?;
            remaining_time(deadline).map_err(|error| format!("{current_url}: {error}"))?;
            let subscription = || response_headers.iter()
                .find(|(name, _)| name == "subscription-userinfo")
                .and_then(|(_, header)| subscription::Info::from_header(header));
            if status == 304 {
                return if validator.is_some() {
                    Ok(HttpResponse::NotModified(subscription()))
                } else {
                    Err(format!("provider url {current_url} returned HTTP 304 without a matching validator"))
                };
            }
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let location = response_headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("location"))
                    .map(|(_, value)| value.as_str())
                    .ok_or_else(|| format!("provider url {current_url} returned {status} without Location"))?;
                current = Url::from_parsed(parsed.0.join(location)
                    .map_err(|error| format!("provider redirect location: {error}"))?)?;
                forward_credentials &= current.accepts_origin_headers(&original);
                continue;
            }
            if status != 200 {
                return Err(format!("provider url {current_url} returned HTTP {status}"));
            }
            let subscription = subscription();
            let entity = response_headers.into_iter().find(|(name, _)| name == "etag").map(|(_, tag)| {
                use sha2::{Digest, Sha256};
                (Sha256::digest(current_url.as_bytes()).into(), tag)
            });
            return Ok(HttpResponse::Body { entity, subscription });
        }
        Err(format!("provider url {url} stopped after 10 redirects"))
    }
}

fn direct_http_stream(
    url: &Url,
    tls: &Arc<ClientTls>,
    transfer: Option<&Transfer>,
    deadline: Option<Instant>,
) -> Result<Conn, String> {
    let addr = url.authority();
    remaining_time(deadline).map_err(|e| format!("{addr}: {e}"))?;
    let socket: SocketAddr = (url.host(), url.port())
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("resolve {addr}: no address"))?;
    let connect = remaining_time(deadline).map_err(|e| format!("{addr}: {e}"))?
        .unwrap_or(Duration::from_secs(15)).min(Duration::from_secs(15));
    let tcp = crate::outbound::tcp_stream_std_blocking(socket, connect)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    if let Some(transfer) = transfer { transfer.attach(&tcp)?; }
    if deadline.is_none() {
        tcp.set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| format!("{addr}: {e}"))?;
        tcp.set_write_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| format!("{addr}: {e}"))?;
    }
    let tcp = HttpSocket { tcp, deadline };
    if url.https() {
        let settings = crate::proxies::TlsSettings::default();
        let config = tls::client_config(&settings, tls)
            .map_err(|e| format!("TLS config for {addr}: {e}"))?;
        let name = rustls::pki_types::ServerName::try_from(url.host().to_owned())
            .map_err(|e| format!("TLS name {}: {e}", url.host()))?;
        let session = rustls::ClientConnection::new(config, name)
            .map_err(|e| format!("TLS handshake setup for {addr}: {e}"))?;
        Ok(Conn::Tls(Box::new(rustls::StreamOwned::new(session, tcp))))
    } else {
        Ok(Conn::Plain(tcp))
    }
}

fn effective_user_agent<'a>(headers: &'a [(String, String)], fallback: &'a str) -> &'a str {
    headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        .map(|(_, value)| value.as_str()).filter(|value| !value.is_empty()).unwrap_or(fallback)
}

fn http_request(
    url: &Url, settings: &ResourceRequest<'_>, validator: Option<&str>,
    forward_credentials: bool, mut stream: Conn, destination: &mut dyn Write,
) -> Result<(u16, Vec<(String, String)>), String> {
    use http_body::DEFAULT_BODY_BUDGET;
    let ResourceRequest { headers, user_agent, size_limit, force_full, .. } = *settings;
    let addr = url.authority();
    let request_header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value.as_str())
    };
    // Preserve the caller's negotiation. The response's Content-Encoding
    // determines how to decode a complete body, even for explicit gzip.
    let offer_gzip = request_header("accept-encoding").is_empty()
        && request_header("range").is_empty();
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nConnection: close\r\n",
        url.target(), url.authority()
    );
    let user_agent = effective_user_agent(headers, user_agent);
    if !user_agent.is_empty() { request.push_str(&format!("User-Agent: {user_agent}\r\n")); }
    if let Some(validator) = validator { request.push_str(&format!("If-None-Match: {validator}\r\n")); }
    const CREDENTIAL_HEADERS: [&str; 6] = [
        "authorization", "www-authenticate", "cookie", "cookie2",
        "proxy-authorization", "proxy-authenticate",
    ];
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("user-agent")
            || !forward_credentials && CREDENTIAL_HEADERS.iter().any(|header| name.eq_ignore_ascii_case(header))
            || (validator.is_some() || force_full) && name.eq_ignore_ascii_case("if-none-match")
        {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if offer_gzip {
        request.push_str("Accept-Encoding: gzip\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())
        .map_err(|e| format!("write request {addr}: {e}"))?;
    stream.flush().map_err(|e| format!("flush request {addr}: {e}"))?;
    let mut conn = BufReader::new(stream);

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 64 * 1024 {
            return Err(format!("{addr}: response headers are too large"));
        }
        let read = conn
            .read(&mut byte)
            .map_err(|e| format!("read response {addr}: {e}"))?;
        if read == 0 {
            return Err(format!("{addr}: connection closed before response headers"));
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| format!("{addr}: empty response"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("{addr}: bad status line {status_line:?}"))?;
    let mut response_headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            response_headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    if status != 200 {
        return Ok((status, response_headers));
    }
    let header = |name: &str| {
        response_headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    let gzip = match header("content-encoding").as_deref() {
        None => false,
        Some(value) if value.eq_ignore_ascii_case("identity") => false,
        Some(value) if value.eq_ignore_ascii_case("gzip") => true,
        Some(value) => return Err(format!("{addr}: unsupported provider content-encoding {value:?}")),
    };
    // Bound the compressed transfer independently of the provider's decoded size.
    let wire_limit = if gzip {
        Some(DEFAULT_BODY_BUDGET)
    } else {
        size_limit
    };
    let chunked = header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    let length = header("content-length");
    let mut write_body = |destination: &mut dyn Write| {
        http_body::copy(&mut conn, destination, &addr, chunked, length.as_deref(), wire_limit, gzip)
    };
    if gzip {
        let mut gzip = http_body::gzip_writer(destination, size_limit.unwrap_or(DEFAULT_BODY_BUDGET));
        write_body(&mut gzip).map_err(|e| format!("{addr}: decode provider gzip body: {e}"))?;
        gzip.finish().map_err(|e| format!("{addr}: decode provider gzip body: {e}"))?;
    } else {
        write_body(destination)?;
    }
    Ok((status, response_headers))
}

fn read_line(conn: &mut impl Read, addr: &str) -> Result<String, String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\r\n") {
        if line.len() > 8 * 1024 {
            return Err(format!("{addr}: response line is too long"));
        }
        let read = conn
            .read(&mut byte)
            .map_err(|e| format!("{addr}: read line: {e}"))?;
        if read == 0 {
            return Err(format!("{addr}: connection closed in a line"));
        }
        line.push(byte[0]);
    }
    line.truncate(line.len() - 2);
    Ok(String::from_utf8_lossy(&line).to_string())
}

fn transfer_timed_out() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "provider transfer timed out")
}

fn remaining_time(deadline: Option<Instant>) -> std::io::Result<Option<Duration>> {
    deadline.map(|deadline| {
        deadline.checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(transfer_timed_out)
    }).transpose()
}

/// Keep the deadline on socket I/O so even a partial TLS record cannot
/// renew the time available to complete the request.
struct HttpSocket {
    tcp: TcpStream,
    deadline: Option<Instant>,
}

impl HttpSocket {
    fn result<T>(&self, result: std::io::Result<T>) -> std::io::Result<T> {
        result.map_err(|error| {
            if self.deadline.is_some() && matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
                transfer_timed_out()
            } else {
                error
            }
        })
    }
}

impl Read for HttpSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(remaining) = remaining_time(self.deadline)? {
            self.tcp.set_read_timeout(Some(remaining))?;
        }
        let result = self.tcp.read(buf);
        self.result(result)
    }
}

impl Write for HttpSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(remaining) = remaining_time(self.deadline)? {
            self.tcp.set_write_timeout(Some(remaining))?;
        }
        let result = self.tcp.write(buf);
        self.result(result)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

enum Conn {
    Plain(HttpSocket),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, HttpSocket>>),
    Routed(route::RoutedStream),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(stream) => stream.read(buf),
            Conn::Tls(stream) => stream.read(buf),
            Conn::Routed(stream) => stream.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(stream) => stream.write(buf),
            Conn::Tls(stream) => stream.write(buf),
            Conn::Routed(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(stream) => stream.flush(),
            Conn::Tls(stream) => stream.flush(),
            Conn::Routed(stream) => stream.flush(),
        }
    }
}

#[cfg(test)]
mod http_cache_tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    fn fetch_test_response(
        headers: &[(String, String)],
        response: Vec<u8>,
        limit: Option<u64>,
    ) -> (Result<Vec<u8>, String>, String) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/provider", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut request).unwrap() > 0);
            }
            let _ = stream.write_all(&response);
            request
        });
        let body = http_get(&url, headers, &Arc::new(ClientTls::new(&[])), limit, &ResourceHttp::default().user_agent);
        (body, server.join().unwrap())
    }

    #[test]
    fn http_provider_gzip_negotiation_respects_explicit_encoding_and_range() {
        let data = b"payload:\n  - +.gzip.example\n";
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        let compressed = encoder.finish().unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Encoding: GZIP\r\n\r\n",
            compressed.len()
        );
        let response = [response.as_bytes(), &compressed].concat();
        for (headers, expected_encoding) in [
            (vec![], vec!["gzip"]),
            (vec![("Accept-Encoding".into(), String::new())], vec!["", "gzip"]),
            (vec![("aCcEpT-EnCoDiNg".into(), "gzip".into())], vec!["gzip"]),
            (vec![("Accept-Encoding".into(), "identity".into())], vec!["identity"]),
            (vec![("Range".into(), "bytes=0-".into())], vec![]),
        ] {
            let (body, request) = fetch_test_response(&headers, response.clone(), None);
            assert_eq!(body.unwrap(), data);
            let encoding = request.lines().filter_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("accept-encoding").then(|| value.trim())
            }).collect::<Vec<_>>();
            assert_eq!(encoding, expected_encoding);
        }
    }

    #[test]
    fn http_provider_gzip_decodes_across_chunk_boundaries_and_rejects_truncated_transport() {
        let data = b"payload:\n  - +.gzip.example\n";
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() > data.len());
        let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
        for chunk in compressed.chunks(11) {
            write!(response, "{:x}\r\n", chunk.len()).unwrap();
            response.extend(chunk);
            response.extend(b"\r\n");
        }
        response.extend(b"0\r\n\r\n");
        let limit = Some(data.len() as u64);
        assert_eq!(fetch_test_response(&[], response, limit).0.unwrap(), data);

        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\n\r\n", compressed.len());
        let response = [head.as_bytes(), &compressed[..compressed.len() - 1]].concat();
        assert!(fetch_test_response(&[], response, limit).0.unwrap_err().contains(": body:"));
    }

    #[test]
    fn http_provider_gzip_keeps_the_transfer_limit_with_explicit_negotiation() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\nContent-Encoding: gzip\r\n\r\n";
        let error = fetch_test_response(&[], response.to_vec(), Some(100)).0.unwrap_err();
        assert!(error.contains("gzip transfer exceeds 67108864 bytes"), "{error}");

        let headers = [("Accept-Encoding".into(), "gzip".into())];
        let error = fetch_test_response(&headers, response.to_vec(), Some(27)).0.unwrap_err();
        assert!(error.contains("gzip transfer exceeds 67108864 bytes"), "{error}");
    }

    #[test]
    fn http_provider_keeps_one_deadline_across_redirect_and_trickling_gzip() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/rules", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(b"payload: [suffix.example]\n").unwrap();
            let body = encoder.finish().unwrap();
            for path in ["/rules", "/rules?encoding=gzip"] {
                let accept_deadline = Instant::now() + Duration::from_secs(2);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < accept_deadline => std::thread::sleep(Duration::from_millis(5)),
                        Err(error) => panic!("accept {path}: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut request = String::new();
                let mut reader = BufReader::new(&mut stream);
                while !request.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut request).unwrap() > 0);
                }
                assert!(request.starts_with(&format!("GET {path} ")));
                if path == "/rules" {
                    std::thread::sleep(Duration::from_millis(350));
                    stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: ?encoding=gzip#client\r\n\r\n").unwrap();
                } else {
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
                    for (index, chunk) in body.chunks(body.len().div_ceil(3)).enumerate() {
                        if index != 0 {
                            std::thread::sleep(Duration::from_millis(250));
                        }
                        if stream.write_all(chunk).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let tls = Arc::new(ClientTls::new(&[]));
        let headers = [("Accept-Encoding".into(), "gzip".into())];
        let request = ResourceRequest {
            headers: &headers, tls: &tls, size_limit: None, user_agent: "fixture",
            transfer: None, route: None, force_full: false,
        };
        let deadline = Some(Instant::now() + Duration::from_millis(650));
        let result = request.get(&url, None, deadline, &mut Vec::new());
        server.join().unwrap();
        assert!(matches!(result, Err(error) if error.contains("provider transfer timed out")));
    }

    #[test]
    fn unnamed_provider_cache_survives_restart_and_manual_update_still_fetches() {
        let directory = std::env::temp_dir().join(format!("billow-provider-{}", uuid::Uuid::new_v4()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/provider", listener.local_addr().unwrap());
        let vehicle = ProviderVehicle::Http { url, path: None };
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut request = [0; 2048];
            assert!(stream.read(&mut request).unwrap() > 0);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ncache").unwrap();
        });
        let tls = Arc::new(ClientTls::new(&[]));
        let interval = Some(Duration::from_secs(60));
        let http = ResourceHttp::default();
        let reader = ProviderReader::new(&directory, &tls, &http);
        let payload = || read_vehicle(&vehicle, &[], None, reader, Fetch::Initial(interval), Kind::Rule);
        let first = payload().unwrap();
        assert_eq!(first.bytes, b"cache");
        first.save(GeneratedCachePolicy::BestEffort).unwrap();
        server.join().unwrap();
        assert_eq!(payload().unwrap().bytes, b"cache");
        assert!(read_vehicle(&vehicle, &[], None, reader, Fetch::Update, Kind::Rule).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn invalid_mrs_download_preserves_the_last_good_cache() {
        let directory = std::env::temp_dir().join(format!("billow-provider-{}", uuid::Uuid::new_v4()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mrs = include_bytes!("../../../../src-tauri/testdata/domain.mrs");
            for body in [mrs.as_slice(), b"invalid database".as_slice()] {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut request = [0; 2048];
                assert!(stream.read(&mut request).unwrap() > 0);
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
                stream.write_all(body).unwrap();
            }
        });
        let yaml = format!("rule-providers:\n  test: {{type: http, url: 'http://{addr}/fixture', behavior: domain, format: mrs, interval: 60}}\n");
        let config = crate::config::load_config(&yaml, "test").unwrap().config;
        let tls = Arc::new(ClientTls::new(&[]));
        let read = |allow_cache| {
            read_rule_payload(&config.rule_providers[0], ProviderReader::new(&directory, &tls, &config.resource_http), &mut Vec::new(), allow_cache, None)?
                .save_cache("test", GeneratedCachePolicy::BestEffort)
        };
        let original = read(false).unwrap();
        assert!(original.mrs.as_ref().unwrap().matches_domain("example.org"));
        assert!(read(false).is_err());
        server.join().unwrap();
        assert_eq!(read(true).unwrap().entries, original.entries);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn proxy_refresh_retires_replaced_anytls_pools() {
        let directory = std::env::temp_dir().join(format!("billow-provider-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let nodes = directory.join("nodes.yaml");
        std::fs::write(&nodes, "proxies: [{name: exit, type: anytls, server: localhost, port: 443, password: fixture}]").unwrap();
        let yaml = "mixed-port: 0\nproxy-providers: {test: {type: file, path: nodes.yaml}}";
        let loaded = crate::load_config(yaml, "test").unwrap();
        let (kernel, _) = crate::Kernel::start_with_dir(&loaded, None, directory.clone(), crate::Limits::default()).unwrap();
        let providers = kernel.providers();
        let slot = providers.proxy_provider("test").unwrap();
        let original = slot.snapshot();
        let Protocol::Anytls(option) = &original.proxies[0].protocol else {
            panic!("expected AnyTLS outbound");
        };

        providers.update_proxy_provider("test").unwrap();
        assert!(!option.session_pool.is_retired());
        std::fs::write(&nodes, "proxies: invalid").unwrap();
        assert!(providers.update_proxy_provider("test").is_err());
        assert!(!option.session_pool.is_retired());
        std::fs::write(&nodes, "proxies: [{name: local, type: direct}]").unwrap();
        providers.update_proxy_provider("test").unwrap();
        assert_eq!(slot.snapshot().proxies[0].name, "local");
        assert!(option.session_pool.is_retired());
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(feature = "device-vpn")]
pub(crate) use cache_io::{copy_provider_file, seed_resource_cache};

// The host also compiles provider_cache.rs for cache path lookup.
mod cache_io {
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};

    use sha2::{Digest, Sha256};

    #[derive(Debug)]
    struct TemporaryCache(PathBuf);

    impl TemporaryCache {
        fn beside(path: &Path) -> Self {
            Self(path.with_extension(uuid::Uuid::new_v4().to_string()))
        }

        fn create(path: &Path) -> io::Result<(Self, fs::File)> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let temporary = Self::beside(path);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = match options.open(&temporary.0) {
                Ok(file) => file,
                Err(error) => {
                    // No file was created by us.
                    temporary.keep();
                    return Err(error);
                }
            };
            Ok((temporary, file))
        }

        fn write(path: &Path, bytes: &[u8]) -> io::Result<Self> {
            let (temporary, mut file) = Self::create(path)?;
            file.write_all(bytes)?;
            Ok(temporary)
        }

        fn backup(path: &Path) -> io::Result<Option<Self>> {
            let metadata = match fs::symlink_metadata(path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            let backup = Self::beside(path);
            let kind = metadata.file_type();
            if kind.is_symlink() {
                let link = fs::read_link(path)?;
                #[cfg(unix)]
                std::os::unix::fs::symlink(link, &backup.0)?;
                #[cfg(windows)]
                {
                    use std::os::windows::fs::FileTypeExt;
                    if kind.is_symlink_dir() {
                        std::os::windows::fs::symlink_dir(link, &backup.0)?;
                    } else {
                        std::os::windows::fs::symlink_file(link, &backup.0)?;
                    }
                }
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = link;
                    return Err(io::Error::other("cannot back up a symbolic link on this platform"));
                }
            } else if !kind.is_file() {
                return Err(io::Error::other("cache destination is not a regular file"));
            } else if fs::hard_link(path, &backup.0).is_err() {
                fs::copy(path, &backup.0)?;
            }
            Ok(Some(backup))
        }

        fn keep(mut self) {
            self.0.clear();
        }
    }

    impl Drop for TemporaryCache {
        fn drop(&mut self) {
            if self.0.as_os_str().is_empty() || fs::remove_file(&self.0).is_ok() {
                return;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::FileTypeExt;
                if fs::symlink_metadata(&self.0)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink_dir())
                {
                    let _ = fs::remove_dir(&self.0);
                }
            }
        }
    }

    pub(crate) fn write_http_cache(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let temporary = TemporaryCache::write(path, bytes)?;
        fs::rename(&temporary.0, path)
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn copy_provider_file(source: &Path, destination: &Path) -> io::Result<()> {
        let temporary = stage_provider_copy(source, destination)?;
        fs::rename(&temporary.0, destination)
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn seed_resource_cache(source: &Path, destination: &Path) -> io::Result<()> {
        if destination.is_file() {
            return Ok(());
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        // std::fs::copy can clone APFS files without copying their blocks.
        // Publish from a private copy so a competing download keeps its data.
        let clone = TemporaryCache::beside(destination);
        let temporary = match fs::copy(source, &clone.0) {
            Ok(_) => clone,
            Err(_) => {
                drop(clone);
                stage_provider_copy(source, destination)?
            }
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary.0, fs::Permissions::from_mode(0o600))?;
        }
        let modified = fs::metadata(source)?.modified()?;
        if fs::metadata(&temporary.0)?.modified()? != modified {
            OpenOptions::new().write(true).open(&temporary.0)?.set_modified(modified)?;
        }
        match fs::hard_link(&temporary.0, destination) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && destination.is_file() => Ok(()),
            result => result,
        }
    }

    #[cfg(feature = "device-vpn")]
    fn stage_provider_copy(source: &Path, destination: &Path) -> io::Result<TemporaryCache> {
        let mut source = fs::File::open(source)?;
        let (temporary, mut output) = TemporaryCache::create(destination)?;
        io::copy(&mut source, &mut output)?;
        Ok(temporary)
    }

    /// Downloaded bytes staged beside their destination. Rejected candidates can
    /// discard these files without changing any cache that a restart might read.
    #[derive(Debug)]
    pub(crate) struct StagedCache {
        path: PathBuf,
        replacement: Option<io::Result<TemporaryCache>>,
        pub(super) digest: [u8; 32],
        required: bool,
        metadata: super::CacheMetadata,
    }

    impl StagedCache {
        pub(super) fn download_geo(
            path: PathBuf,
            url: &str,
            tls: &std::sync::Arc<super::ClientTls>,
            user_agent: &str,
            transfer: Option<&super::Transfer>,
            deadline: Option<std::time::Instant>,
        ) -> io::Result<(Self, PathBuf)> {
            let (temporary, mut file) = TemporaryCache::create(&path)?;
            super::http_get_into(url, &[], tls, Some(128 * 1024 * 1024), user_agent, transfer, deadline, &mut file)
                .map_err(io::Error::other)?;
            drop(file);
            let mut hash = Sha256::new();
            io::copy(&mut fs::File::open(&temporary.0)?, &mut hash)?;
            let digest = hash.finalize().into();
            if transfer.is_some() && fs::File::open(&path).and_then(|mut old| {
                let mut hash = Sha256::new();
                io::copy(&mut old, &mut hash)?;
                Ok(<[u8; 32]>::from(hash.finalize()) == digest)
            }).unwrap_or(false) {
                let source = path.clone();
                return Ok((Self { path, replacement: None, digest, required: true, metadata: Default::default() }, source));
            }
            let location = temporary.0.clone();
            Ok((Self { path, replacement: Some(Ok(temporary)), digest, required: true, metadata: Default::default() }, location))
        }

        pub(super) fn new(path: PathBuf, bytes: &[u8], digest: [u8; 32], metadata: super::CacheMetadata, required: bool) -> io::Result<Self> {
            let replacement = match TemporaryCache::write(&path, bytes) {
                Err(error) if required => return Err(error),
                result => result,
            };
            Ok(Self {
                path,
                replacement: Some(replacement),
                digest,
                required,
                metadata,
            })
        }

        pub(super) fn reused(path: PathBuf, digest: [u8; 32]) -> Self {
            Self { path, replacement: None, digest, required: false, metadata: Default::default() }
        }

        pub(crate) fn uses_existing_file(&self) -> bool {
            self.replacement.is_none()
        }
    }

    fn may_have_previous_cache(path: &Path) -> bool {
        match fs::symlink_metadata(path) {
            Ok(metadata) => !metadata.file_type().is_dir(),
            Err(error) => !matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory),
        }
    }

    fn destination_identity(path: &Path) -> PathBuf {
        // Replacement operates on the directory entry. Resolve aliases of its
        // parent, including Windows junctions, without dereferencing the entry.
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            if let Ok(parent) = fs::canonicalize(parent) {
                return parent.join(name);
            }
        }
        path.to_path_buf()
    }

    struct InstalledCache {
        path: PathBuf,
        previous: Option<TemporaryCache>,
    }

    /// Rolls back successful replacements in reverse order unless the owning
    /// runtime has installed the matching configuration.
    #[derive(Default)]
    pub(crate) struct InstalledCaches {
        entries: Vec<InstalledCache>,
        metadata: Vec<super::CacheMetadata>,
    }

    impl InstalledCaches {
        pub(crate) fn install(staged: Vec<StagedCache>) -> Result<Self, String> {
            let mut destinations = std::collections::BTreeMap::new();
            for cache in &staged {
                let identity = destination_identity(&cache.path);
                #[cfg(windows)]
                let key = identity.to_string_lossy().to_lowercase();
                #[cfg(not(windows))]
                let key = identity;
                if destinations.insert(key, cache.digest).is_some_and(|digest| digest != cache.digest) {
                    return Err(format!(
                        "providers use the same cache path with different payloads: {}",
                        cache.path.display()
                    ));
                }
            }
            drop(destinations);
            let mut installed = Self::default();
            for StagedCache { path, replacement, required, metadata, .. } in staged {
                let Some(replacement) = replacement else { continue };
                let replace = || {
                    let replacement = replacement?;
                    let previous = TemporaryCache::backup(&path)?;
                    fs::rename(&replacement.0, &path)?;
                    Ok::<_, io::Error>(previous)
                };
                match replace() {
                    Ok(previous) => {
                        installed.entries.push(InstalledCache { path, previous });
                        installed.metadata.push(metadata);
                    }
                    // Optional generated caches may be unavailable on first use.
                    // Once one exists, its old bytes must not survive a successful
                    // reload publishing different in-memory rules or nodes.
                    Err(error) if required || may_have_previous_cache(&path) => {
                        return Err(format!("cannot write provider cache {}: {error}", path.display()));
                    }
                    Err(error) => tracing::debug!(%error, path = %path.display(), "could not save automatic provider cache"),
                }
            }
            Ok(installed)
        }

        pub(crate) fn commit(mut self) {
            self.entries.clear();
            for metadata in self.metadata.drain(..) { metadata.commit(); }
        }
    }

    impl Drop for InstalledCaches {
        fn drop(&mut self) {
            for InstalledCache { path, previous } in self.entries.drain(..).rev() {
                if let Some(backup) = previous {
                    if let Err(error) = fs::rename(&backup.0, &path) {
                        tracing::error!(%error, path = %path.display(), backup = %backup.0.display(), "could not restore provider cache after rejected reload");
                        backup.keep();
                    }
                } else if let Err(error) = fs::remove_file(&path) {
                    if error.kind() != io::ErrorKind::NotFound {
                        tracing::error!(%error, path = %path.display(), "could not remove provider cache after rejected reload");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod reload_reuse_tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn reload_reuses_unchanged_file_and_http_providers_without_interval_and_reloads_when_changed() {
        let hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn({
            let hits = hits.clone();
            let stop = stop.clone();
            move || {
                while !stop.load(Ordering::Relaxed) {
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
                            let body = if req.starts_with("GET /rules-v2 ") {
                                "payload:\n  - '+.v2.example'\n"
                            } else if req.starts_with("GET /rules ") {
                                "payload:\n  - '+.v1.example'\n"
                            } else {
                                "proxies:\n  - {name: hp-1, type: socks5, server: 127.0.0.1, port: 1}\n"
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("billow-provider-reuse-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file_rules = dir.join("local-rules.yaml");
        std::fs::write(&file_rules, "payload:\n  - '+.local-a.example'\n").unwrap();
        let file_proxies = dir.join("local-proxies.yaml");
        std::fs::write(
            &file_proxies,
            "proxies:\n  - {name: fp-1, type: socks5, server: 127.0.0.1, port: 2}\n",
        )
        .unwrap();

        let make_cfg = |http_rule_path: &str| {
            let yaml = format!(
                r#"mixed-port: 0
rule-providers:
  file_dom:
    type: file
    behavior: domain
    format: yaml
    path: local-rules.yaml
  http_dom:
    type: http
    behavior: domain
    format: yaml
    url: http://{addr}{http_rule_path}
    path: cache/http-rules.yaml
proxy-providers:
  file_pp:
    type: file
    path: local-proxies.yaml
  http_pp:
    type: http
    url: http://{addr}/proxies
    path: cache/http-proxies.yaml
rules:
  - RULE-SET,file_dom,DIRECT
  - RULE-SET,http_dom,DIRECT
  - MATCH,DIRECT
"#
            );
            crate::config::load_profile_config_in(&yaml, "test.yaml", &dir)
                .unwrap()
                .config
        };

        let tls = Arc::new(ClientTls::new(&[]));
        let cfg1 = make_cfg("/rules");
        let (prep1, caches1) = prepare_for(&cfg1, &dir, &tls, Preparation::Start, None, None).unwrap();
        let installed1 = caches1.install().unwrap();
        installed1.commit();
        let prov1 = finish(&cfg1, prep1, Arc::new(Geodata::default()), &dir, tls.clone()).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2, "start fetches both HTTP providers");

        // Reload with identical definitions and untouched file stamps: zero HTTP hits & reused compiled DomainSet!
        let (prep2, caches2) = prepare_for(&cfg1, &dir, &tls, Preparation::Reload, None, Some(&prov1)).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2, "reload with unchanged HTTP providers must not hit network");
        assert!(caches2.uses_cache);
        assert!(!caches2.changes_files(), "reused caches must not rewrite files");
        let prev_file_compiled = prov1.rule_provider("file_dom").unwrap().snapshot().compiled.clone();
        let prev_http_compiled = prov1.rule_provider("http_dom").unwrap().snapshot().compiled.clone();
        let prov2 = finish(&cfg1, prep2, Arc::new(Geodata::default()), &dir, tls.clone()).unwrap();
        assert!(
            Arc::ptr_eq(&prev_file_compiled, &prov2.rule_provider("file_dom").unwrap().snapshot().compiled),
            "unchanged file domain provider must reuse compiled matcher"
        );
        assert!(
            Arc::ptr_eq(&prev_http_compiled, &prov2.rule_provider("http_dom").unwrap().snapshot().compiled),
            "unchanged HTTP domain provider must reuse compiled matcher"
        );

        // Modify the local file (different length -> FileIdentity changes) and change http_dom URL -> both reload!
        std::fs::write(&file_rules, "payload:\n  - '+.local-a.example'\n  - '+.local-b.example'\n").unwrap();
        let cfg3 = make_cfg("/rules-v2");
        let (prep3, caches3) = prepare_for(&cfg3, &dir, &tls, Preparation::Reload, None, Some(&prov2)).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 3, "only the changed http_dom provider should fetch");
        let installed3 = caches3.install().unwrap();
        installed3.commit();
        let prov3 = finish(&cfg3, prep3, Arc::new(Geodata::default()), &dir, tls.clone()).unwrap();
        assert_eq!(prov3.rule_provider("file_dom").unwrap().snapshot().compiled.count, 2);
        assert_eq!(
            prov3.rule_provider("http_dom").unwrap().snapshot().payload.entries,
            vec!["+.v2.example".to_string()]
        );

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_fetches_new_or_renamed_http_provider_without_interval_even_when_path_exists_on_disk() {
        let hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn({
            let hits = hits.clone();
            let stop = stop.clone();
            move || {
                while !stop.load(Ordering::Relaxed) {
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
                            let body = if req.starts_with("GET /rules-v2 ") {
                                "payload:\n  - '+.renamed-v2.example'\n"
                            } else if req.starts_with("GET /rules-v1 ") {
                                "payload:\n  - '+.old-v1.example'\n"
                            } else if req.starts_with("GET /proxies-v2 ") {
                                "proxies:\n  - {name: hp-v2, type: socks5, server: 127.0.0.1, port: 22}\n"
                            } else {
                                "proxies:\n  - {name: hp-v1, type: socks5, server: 127.0.0.1, port: 11}\n"
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("billow-provider-rename-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let tls = Arc::new(ClientTls::new(&[]));

        let yaml_v1 = format!(
            r#"mixed-port: 0
rule-providers:
  old_rp:
    type: http
    behavior: domain
    format: yaml
    url: http://{addr}/rules-v1
    path: cache/shared-rules.yaml
proxy-providers:
  old_pp:
    type: http
    url: http://{addr}/proxies-v1
    path: cache/shared-proxies.yaml
rules:
  - RULE-SET,old_rp,DIRECT
  - MATCH,DIRECT
"#
        );
        let cfg1 = crate::config::load_profile_config_in(&yaml_v1, "v1.yaml", &dir)
            .unwrap()
            .config;
        let (prep1, caches1) = prepare_for(&cfg1, &dir, &tls, Preparation::Start, None, None).unwrap();
        caches1.install().unwrap().commit();
        let prov1 = finish(&cfg1, prep1, Arc::new(Geodata::default()), &dir, tls.clone()).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(dir.join("cache/shared-rules.yaml").is_file());
        assert!(dir.join("cache/shared-proxies.yaml").is_file());

        // Rename both providers and point them to new URLs while keeping the
        // exact same on-disk cache paths (without `interval`). Neither exists
        // in `prov1`, so reload MUST fetch from remote rather than reusing
        // stale local files.
        let yaml_v2 = format!(
            r#"mixed-port: 0
rule-providers:
  renamed_rp:
    type: http
    behavior: domain
    format: yaml
    url: http://{addr}/rules-v2
    path: cache/shared-rules.yaml
proxy-providers:
  renamed_pp:
    type: http
    url: http://{addr}/proxies-v2
    path: cache/shared-proxies.yaml
rules:
  - RULE-SET,renamed_rp,DIRECT
  - MATCH,DIRECT
"#
        );
        let cfg2 = crate::config::load_profile_config_in(&yaml_v2, "v2.yaml", &dir)
            .unwrap()
            .config;
        let (prep2, caches2) = prepare_for(&cfg2, &dir, &tls, Preparation::Reload, None, Some(&prov1)).unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            4,
            "new/renamed HTTP providers without interval must fetch remote URLs instead of reusing stale files at same path"
        );
        caches2.install().unwrap().commit();
        let prov2 = finish(&cfg2, prep2, Arc::new(Geodata::default()), &dir, tls.clone()).unwrap();
        assert_eq!(
            prov2.rule_provider("renamed_rp").unwrap().snapshot().payload.entries,
            vec!["+.renamed-v2.example".to_string()]
        );
        let proxy_names: Vec<_> = prov2
            .proxy_provider("renamed_pp")
            .unwrap()
            .snapshot()
            .proxies
            .iter()
            .map(|p| p.name.clone())
            .collect();
        assert_eq!(proxy_names, vec!["hp-v2".to_string()]);

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
