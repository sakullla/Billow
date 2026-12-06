//! Target-specific routing evidence. Only the data plane submits observations.
//! A probe is at most a cold-start hint; it cannot undo a real site failure.
mod history;
mod profile_cache;

use std::cmp::Ordering as CmpOrdering;
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use lru::LruCache;
use sha2::{Digest, Sha256};

use super::{Member, MemberRef, MemberSource, Selected};
use super::lifecycle::{digest, Fact, Membership};
use crate::{proxies::Proxy, rules::Target};

static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

const HISTORY_TTL: Duration = Duration::from_secs(3600);
const MIN_SAMPLES: u32 = 2;
// Spend at most four real requests on cold comparisons at one site. Space
// trials with successful incumbent responses; never split the initial burst.
const MAX_WARMUP_TRIALS: u32 = 4;
const WARMUP_SPACING: u32 = 4;
const PATH_CHANGE_MARGIN_MS: f64 = 15.0;
const MAX_HOST_ENTRIES: usize = 4096;
const MAX_AFFINITIES: usize = 1024;
const MAX_NODE_ENTRIES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartReason {
    ColdStart,
    Affinity,
    Explore,
    Degraded,
    Recovery,
    Backup,
}

impl SmartReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ColdStart => "cold-start",
            Self::Affinity => "affinity",
            Self::Explore => "explore",
            Self::Degraded => "degraded",
            Self::Recovery => "recovery",
            Self::Backup => "backup",
        }
    }
}

/// The caller submits `FirstResponse` at most once per actual flow. One-way
/// sends, unused preconnects, ordinary cancellation and unknown outcomes
/// intentionally have no observation.
#[derive(Clone, Copy, Debug)]
pub enum SmartObservation {
    DialReady(Duration),
    FirstResponse(Duration),
    /// Time to receive a like-sized sample of actual downstream bytes.
    Transfer {
        bytes: usize,
        elapsed: Duration,
    },
    /// A protocol-correlated request passed its response budget. Two separate
    /// silence windows on this target are required to affect future routes.
    UdpSilence(Duration),
    /// Continued bidirectional use after the first measured response.
    UdpProgress,
    /// A lower TCP dialer carried real replies, without a per-hop latency sample.
    ProxyReachable,
    TargetFailure,
    ProxyFailure,
    BackupWon,
}

#[derive(Clone, Debug)]
pub struct DialCandidate {
    pub selected: Selected,
    /// Includes the outer and nested groups even for DIRECT and REJECT.
    pub path: Vec<String>,
    pub leaf: String,
    pub source: MemberSource,
    /// Outer Smart group first. An ordinary route carries no tokens.
    pub smart: Vec<SmartToken>,
    pub(super) provider_generation: Option<u64>,
    pub(super) flow_generation: u64,
    pub(super) url_test_recovery: Option<Arc<UrlTestRecovery>>,
}

#[derive(Debug)]
pub(super) struct UrlTestRecovery {
    pub group: usize,
    pub epoch: u64,
}

impl DialCandidate {
    pub(super) fn new(selected: Selected, leaf: String, source: MemberSource) -> Self {
        Self {
            selected,
            path: Vec::new(),
            leaf,
            source,
            smart: Vec::new(),
            provider_generation: None,
            flow_generation: 0,
            url_test_recovery: None,
        }
    }

    pub(super) fn for_member(selected: Selected, member: &Member) -> Self {
        let mut candidate = Self::new(selected, member.name.clone(), member.source.clone());
        candidate.provider_generation = member.provider_generation;
        candidate
    }

    pub(super) fn prepend_group(&mut self, name: &str) {
        self.path.insert(0, name.to_owned());
        if let Selected::Proxy { path, .. } = &mut self.selected {
            path.insert(0, name.to_owned());
        }
    }

    pub(super) fn rejected(&self) -> bool {
        self.selected.rejected()
    }

    pub(crate) fn recovers_url_test(&self) -> bool {
        self.url_test_recovery.is_some()
    }
}

impl Selected {
    fn rejected(&self) -> bool {
        matches!(self, Selected::Reject | Selected::RejectDrop)
            || matches!(self.proxy_protocol(), Some(crate::proxies::Protocol::Reject
                | crate::proxies::Protocol::Pass | crate::proxies::Protocol::PassRule))
    }

    fn same_leaf(&self, other: &Self) -> bool {
        match (self, other) {
            (Selected::Proxy { proxy: a, .. }, Selected::Proxy { proxy: b, .. }) => {
                a.protocol == b.protocol && a.dialer == b.dialer
            }
            (Selected::Direct, Selected::Direct)
            | (Selected::Reject, Selected::Reject)
            | (Selected::RejectDrop, Selected::RejectDrop) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DialPlan {
    pub primary: DialCandidate,
    pub backup: Option<DialCandidate>,
}

impl DialPlan {
    pub(super) fn one(primary: DialCandidate) -> Self {
        Self {
            primary,
            backup: None,
        }
    }

    pub(super) fn prepend_group(&mut self, name: &str) {
        self.primary.prepend_group(name);
        if let Some(backup) = &mut self.backup {
            backup.prepend_group(name);
        }
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct Scope {
    group: Arc<str>,
    udp: bool,
    udp_port: u16,
    udp_port_pool: u64,
}

#[derive(Debug, Clone)]
pub struct SmartToken {
    pub group: Arc<str>,
    pub member: Arc<str>,
    pub reason: SmartReason,
    shared_slow: bool,
    /// A reliable local baseline for the coordinator; absent during warm-up.
    pub dial_baseline: Option<Duration>,
    pub(crate) cooldown_remaining: Duration,
    pub(crate) response_baseline: Option<Duration>,
    scope: Scope,
    destinations: Destinations,
    route: RouteId,
    epoch: u64,
    revision: u64,
    conditional: bool,
}

impl SmartToken {
    /// Describe observed common slowness without assigning a cause to the
    /// destination, access network or exit provider.
    pub fn decision_reason(&self) -> &'static str {
        if self.reason == SmartReason::Affinity && self.shared_slow {
            "shared_slow"
        } else {
            self.reason.as_str()
        }
    }
}

#[derive(Clone, Debug)]
struct Destinations {
    host: Arc<str>,
    site: Arc<str>,
}

impl Destinations {
    fn new(target: &Target) -> Self {
        let domain = target.rule_host();
        let (host, site): (Arc<str>, Arc<str>) = if domain.is_empty() {
            let ip: Arc<str> = target
                .ip
                .map(|ip| ip.to_string())
                .unwrap_or_default()
                .into();
            (ip.clone(), ip)
        } else {
            let raw = domain.trim_end_matches('.');
            let canonical = idna::domain_to_ascii(raw).unwrap_or_else(|_| raw.to_ascii_lowercase());
            let site = psl::domain(canonical.as_bytes())
                .filter(|domain| domain.suffix().is_known())
                .and_then(|domain| std::str::from_utf8(domain.as_bytes()).ok())
                .unwrap_or(&canonical);
            (Arc::from(canonical.as_str()), Arc::from(site))
        };
        Self { host, site }
    }
}

/// A new provider snapshot fences in-flight observations. Endpoint, protocol and
/// route path distinguish same-named members in stable history.
#[derive(Debug, Hash, PartialEq, Eq, Clone)]
struct RouteId {
    member: Arc<str>,
    source: MemberSource,
    leaf: Arc<str>,
    path: Vec<String>,
    endpoint: Arc<str>,
    port: u16,
    protocol: &'static str,
    via: Option<Arc<str>>,
    fingerprint: Option<[u8; 32]>,
}

fn usage_identity(name: &str, source: &MemberSource, fingerprint: Option<&[u8; 32]>) -> Fact {
    digest(format_args!("{name:?} {source:?} {fingerprint:?}"))
}

impl RouteId {
    fn usage_identity(&self) -> Fact {
        if self.path.is_empty() {
            usage_identity(&self.member, &self.source, self.fingerprint.as_ref())
        } else {
            usage_identity(&self.member, &MemberSource::Group, None)
        }
    }

    fn new(
        member: &str,
        source: &MemberSource,
        leaf: &str,
        path: &[String],
        selected: &Selected,
        identities: &mut IdentityCache,
    ) -> Self {
        let (endpoint, port, protocol, via, fingerprint) = if let Selected::Proxy { proxy, .. } = selected {
            let (server, port) = proxy.server();
            (server, port, proxy.type_name(), proxy.dialer_proxy().map(Arc::from), Some(identities.get(proxy)))
        } else {
            ("", 0, "builtin", None, None)
        };
        let member: Arc<str> = member.into();
        let leaf = if leaf == member.as_ref() { member.clone() } else { leaf.into() };
        Self {
            member,
            source: source.clone(),
            leaf,
            path: path.to_vec(),
            endpoint: endpoint.into(),
            port,
            protocol,
            via,
            fingerprint,
        }
    }
}

/// Keep route identities stable for unchanged members across provider refreshes.
/// Full proxy comparison includes transport options and authentication. Only
/// the digest is retained, and the weak cache does not keep evicted nodes alive.
#[derive(Debug)]
struct IdentityCache(LruCache<usize, (Weak<Proxy>, [u8; 32])>);
impl IdentityCache {
    fn get(&mut self, proxy: &Arc<Proxy>) -> [u8; 32] {
        let key = Arc::as_ptr(proxy) as usize;
        if let Some((entry, digest)) = self.0.get(&key) {
            if std::ptr::eq(entry.as_ptr(), Arc::as_ptr(proxy)) {
                return *digest;
            }
        }
        struct HashWriter(Sha256);
        impl std::fmt::Write for HashWriter {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                self.0.update(s.as_bytes());
                Ok(())
            }
        }
        use std::fmt::Write;
        let mut writer = HashWriter(Sha256::new());
        write!(&mut writer, "{proxy:?}").expect("hash writer is infallible");
        let digest = writer.0.finalize().into();
        self.0.put(key, (Arc::downgrade(proxy), digest));
        digest
    }
}

#[derive(Clone, Debug, Default)]
struct Timing {
    samples: u32,
    updated: Option<Instant>,
    mean: f64,
    best: f64,
    recent: [f64; 3],
    order: u64,
    previous_order: u64,
    slow_since: Option<u64>,
}

impl Timing {
    fn record(&mut self, elapsed: Duration, now: Instant) {
        let age = self
            .updated
            .map(|t| now.saturating_duration_since(t))
            .unwrap_or_default();
        if age >= HISTORY_TTL {
            *self = Self::default();
        }
        self.updated = Some(now);
        let ms = (elapsed.as_secs_f64() * 1000.0).max(1.0);
        self.recent.rotate_right(1);
        self.recent[0] = ms;
        // Two of the last three comparable observations must agree before a
        // spike can move the estimate used to change a live site's exit.
        let ms = match self.samples {
            0 => ms,
            1 => ms.min(self.recent[1]),
            _ => self.recent_median(),
        };
        if self.samples < MIN_SAMPLES {
            self.mean = ms;
            self.best = ms;
        } else {
            let history_weight = 0.5_f64.powf(1.0 + age.as_secs_f64() / 1800.0);
            self.mean = ms + history_weight * (self.mean - ms);
            self.best = (self.best
                + (self.mean - self.best).max(0.0) * (1.0 - 2.0 * history_weight))
                .min(ms);
        }
        self.samples = self.samples.saturating_add(1);
    }

    fn recent_median(&self) -> f64 {
        let mut window = self.recent;
        window.sort_unstable_by(f64::total_cmp);
        window[1]
    }

    fn fresh(&self, now: Instant) -> bool {
        self.updated
            .is_some_and(|t| now.saturating_duration_since(t) < HISTORY_TTL)
    }

    fn known(&self, now: Instant) -> Option<f64> {
        (self.samples >= MIN_SAMPLES && self.fresh(now)).then_some(self.mean)
    }

    // Both the recent observations and their history must support a switch:
    // a route that just slowed can still have a fast historical mean.
    // With only two samples, require both to support promoting the challenger.
    fn confirmed(&self, now: Instant) -> Option<f64> {
        self.known(now).map(|mean| {
            if self.samples == 2 {
                self.recent[0].max(self.recent[1])
            } else {
                mean.max(self.recent_median())
            }
        })
    }

    fn record_business(
        &mut self,
        elapsed: Duration,
        now: Instant,
        order: u64,
        margin_ms: f64,
        comparison_since: Option<u64>,
    ) {
        self.record(elapsed, now);
        self.previous_order = self.order;
        self.order = order;
        // These two observations tested the same stage after the incumbent
        // deteriorated. Keep their conservative estimate when this route
        // becomes the incumbent and when history is saved and restored.
        if comparison_since.is_some_and(|since| self.previous_order >= since) {
            self.mean = self.recent[0].max(self.recent[1]);
        }
        if self.known(now).is_some_and(|ms| ms > self.best * 2.0 + margin_ms) {
            self.slow_since.get_or_insert(order);
        } else {
            self.slow_since = None;
        }
    }
}

#[derive(Clone, Debug)]
struct Quality {
    updated: Instant,
    dial: Timing,
    response: Timing,
    transfer: Timing,
    // Set by an actual exploratory connection. Further bulk comparisons need
    // comparable downstream bytes observed after this point, on any exit.
    last_trial: u64,
    failures: u32,
    last_failure: Option<Instant>,
    last_silence: Option<Instant>,
    uses: f64,
    last_use: Option<Instant>,
}

impl Quality {
    fn new(now: Instant) -> Self {
        Self {
            updated: now,
            dial: Default::default(),
            response: Default::default(),
            last_trial: 0,
            transfer: Default::default(),
            failures: 0,
            last_failure: None,
            last_silence: None,
            uses: 0.0,
            last_use: None,
        }
    }

    fn update(&mut self, observation: SmartObservation, now: Instant, order: u64, comparison_since: Option<u64>) {
        if now.saturating_duration_since(self.updated) >= HISTORY_TTL {
            *self = Self::new(now);
        }
        self.updated = now;
        match observation {
            SmartObservation::FirstResponse(d) => {
                self.uses = self.recent_uses(now) + 1.0;
                self.last_use = Some(now);
                self.response.record_business(d, now, order, 20.0, comparison_since);
                self.failures = 0;
                self.last_failure = None;
                self.last_silence = None;
            }
            SmartObservation::UdpProgress | SmartObservation::ProxyReachable => {
                self.failures = 0;
                self.last_failure = None;
                self.last_silence = None;
            }
            SmartObservation::UdpSilence(elapsed) => {
                match self.last_silence.map(|at| now.saturating_duration_since(at)) {
                    // Several concurrent flows missing their responses during
                    // one outage are still only a single observation window.
                    Some(age) if age < elapsed => {}
                    Some(age) if age < Duration::from_secs(60) => {
                        self.failures = self.failures.saturating_add(1);
                        self.last_failure = Some(now);
                        self.last_silence = Some(now);
                    }
                    _ => self.last_silence = Some(now),
                }
            }
            SmartObservation::Transfer { bytes, elapsed } if bytes >= 1024 * 1024 => {
                let per_mib = elapsed.mul_f64((1024.0 * 1024.0) / bytes as f64);
                self.transfer.record_business(per_mib, now, order, 50.0, comparison_since);
            }
            SmartObservation::DialReady(d) => self.dial.record(d, now),
            SmartObservation::TargetFailure | SmartObservation::ProxyFailure => {
                self.failures = self.failures.saturating_add(1);
                self.last_failure = Some(now);
            }
            _ => {}
        }
    }

    fn recent_uses(&self, now: Instant) -> f64 {
        self.last_use.map_or(0.0, |t| {
            let age = now.saturating_duration_since(t);
            if age >= HISTORY_TTL {
                0.0
            } else {
                self.uses * 0.5_f64.powf(age.as_secs_f64() / 300.0)
            }
        })
    }

    fn cooldown_remaining(&self, now: Instant) -> Duration {
        self.last_failure.map_or(Duration::ZERO, |at| {
            let backoff = Duration::from_secs(2u64.pow(self.failures.min(8)));
            backoff.saturating_sub(now.saturating_duration_since(at))
        })
    }
}

#[derive(Clone, Debug)]
struct Affinity {
    chosen: RouteId,
    promoted_from: Option<u64>,
    exploration_trials: u32,
    /// One trial per site while the incumbent continues serving concurrent flows.
    trial: Option<(RouteId, Instant)>,
    updated: Instant,
    revision: u64,
}

pub(super) struct OptionRoute<'a> {
    pub member: &'a Member,
    pub preview: RoutePreview,
    pub probe_alive: bool,
    pub probe_delay: u16,
}

pub(super) enum RoutePreview {
    Leaf(Selected),
    Group(Box<DialPlan>),
}

impl OptionRoute<'_> {
    fn selected(&self) -> &Selected {
        match &self.preview {
            RoutePreview::Leaf(selected) => selected,
            RoutePreview::Group(plan) => &plan.primary.selected,
        }
    }

    fn identity(&self, identities: &mut IdentityCache) -> RouteId {
        let name = &self.member.name;
        let (source, leaf, path) = match &self.preview {
            RoutePreview::Leaf(_) => (&self.member.source, name.as_str(), &[][..]),
            RoutePreview::Group(plan) => (&plan.primary.source, plan.primary.leaf.as_str(), plan.primary.path.as_slice()),
        };
        RouteId::new(name, source, leaf, path, self.selected(), identities)
    }

    fn into_plan(self) -> DialPlan {
        match self.preview {
            RoutePreview::Leaf(selected) => DialPlan::one(DialCandidate::for_member(selected, self.member)),
            RoutePreview::Group(plan) => *plan,
        }
    }
}

#[derive(Default)]
struct StageEvidence {
    known: Option<f64>,
    confirmed: Option<f64>,
    recent_upper: f64,
    latest: Option<f64>,
    samples: u32,
    order: u64,
    previous_order: u64,
    slow_since: Option<u64>,
}

impl StageEvidence {
    fn new(timing: Option<&Timing>, now: Instant) -> Self {
        let Some(t) = timing.filter(|t| t.fresh(now)) else {
            return Self::default();
        };
        Self {
            known: t.known(now),
            confirmed: t.confirmed(now),
            recent_upper: t.recent[0].max(t.recent[1]),
            latest: Some(t.recent[0]),
            samples: t.samples,
            order: t.order,
            previous_order: t.previous_order,
            slow_since: t.slow_since,
        }
    }

    fn confirmed_against(&self, incumbent: &Self) -> Option<f64> {
        // Two comparable outcomes after the onset supersede measurements from
        // before the path changed. Both must support promotion.
        if incumbent.slow_since.is_some_and(|since| self.previous_order >= since) {
            Some(self.recent_upper)
        } else {
            self.confirmed
        }
    }

    fn needs_trial(&self, incumbent: &Self, warmup: bool, degraded: bool, budget: bool) -> bool {
        // A deterioration invalidates comparisons taken before its onset,
        // whether the challenger previously had one sample or a hundred.
        if incumbent.slow_since.is_some_and(|since| {
            self.order < since
                || (self.previous_order < since && improves(self.latest, incumbent.known))
        }) {
            return true;
        }
        if self.known.is_some() {
            return false;
        }
        match self.latest {
            Some(_) => (budget || degraded) && improves(self.latest, incumbent.known),
            None => warmup || degraded,
        }
    }
}

struct Rated {
    index: usize,
    id: RouteId,
    cooldown_remaining: Duration,
    retry: bool,
    response: StageEvidence,
    transfer: StageEvidence,
    response_degraded: bool,
    transfer_degraded: bool,
    last_trial: u64,
    prior: f64,
    dial_baseline: Option<Duration>,
}

impl Rated {
    fn cooling(&self) -> bool {
        !self.cooldown_remaining.is_zero()
    }

    fn preference(&self, other: &Self) -> CmpOrdering {
        self.cooling()
            .cmp(&other.cooling())
            .then_with(|| self.prior.total_cmp(&other.prior))
            .then_with(|| self.index.cmp(&other.index))
    }
}

struct HistoryTarget {
    root: PathBuf,
    profile: String,
    members: [u8; 32],
    generation: Option<history::Generation>,
    // Only facts continuously valid since the first uncommitted change can
    // retain old rows. This stays bounded even across repeated offline edits.
    pending_catalog: Option<Arc<Membership>>,
    pending_clear: Option<bool>,
}

impl std::fmt::Debug for HistoryTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("profile-local Smart history")
    }
}

#[derive(Debug)]
pub(super) struct SmartState {
    epoch: u64,
    serial: u64,
    identities: IdentityCache,
    history: Option<history::History>,
    history_target: Option<HistoryTarget>,
    catalog: Option<Arc<Membership>>,
    fact_keys: LruCache<(Arc<str>, RouteId), Vec<String>>,
    route_keys: LruCache<RouteId, String>,
    affinity: LruCache<(Scope, Arc<str>), Affinity>,
    hosts: LruCache<(Scope, Arc<str>, RouteId), Quality>,
    nodes: LruCache<(Scope, RouteId), Quality>,
}

impl Default for SmartState {
    fn default() -> Self {
        Self {
            epoch: NEXT_EPOCH.fetch_add(1, Ordering::Relaxed),
            serial: 0,
            history: None,
            history_target: None,
            catalog: None,
            fact_keys: LruCache::sparse(NonZeroUsize::new(MAX_NODE_ENTRIES).unwrap()),
            route_keys: LruCache::sparse(NonZeroUsize::new(MAX_NODE_ENTRIES).unwrap()),
            identities: IdentityCache(LruCache::sparse(
                NonZeroUsize::new(MAX_HOST_ENTRIES).unwrap(),
            )),
            affinity: LruCache::sparse(NonZeroUsize::new(MAX_AFFINITIES).unwrap()),
            hosts: LruCache::sparse(NonZeroUsize::new(MAX_HOST_ENTRIES).unwrap()),
            nodes: LruCache::sparse(NonZeroUsize::new(MAX_NODE_ENTRIES).unwrap()),
        }
    }
}

impl SmartState {
    pub(super) fn current_epoch(&self, candidate: &DialCandidate) -> bool {
        !self.history.as_ref().is_some_and(history::History::changed)
            && candidate
                .smart
                .iter()
                .all(|token| token.epoch == self.epoch)
    }

    pub(super) fn most_used(
        &mut self,
        group: &str,
        members: &[Member],
        now: Instant,
    ) -> Option<String> {
        if self.history.as_ref().is_some_and(history::History::changed) {
            return None;
        }
        if self.nodes.is_empty()
            && !self
                .history
                .as_ref()
                .is_some_and(history::History::has_restored)
        {
            return None;
        }
        let restored = self
            .history
            .as_ref()
            .is_some_and(history::History::has_restored);
        let live: std::collections::BTreeSet<_> = self
            .nodes
            .iter()
            .filter(|((s, _), q)| s.group.as_ref() == group && q.recent_uses(now) > 0.0)
            .map(|((_, r), _)| r.member.clone())
            .collect();
        let mut active = std::collections::BTreeMap::new();
        for m in members {
            if !restored && !live.contains(m.name.as_str()) {
                continue;
            }
            let fingerprint = match &m.reference {
                MemberRef::Proxy(p) => Some(self.identities.get(p)),
                _ => None,
            };
            let source = if matches!(m.reference, MemberRef::Group(_)) {
                &MemberSource::Group
            } else {
                &m.source
            };
            active.insert(
                usage_identity(&m.name, source, fingerprint.as_ref()),
                m.name.as_str(),
            );
        }
        let mut uses = std::collections::BTreeMap::new();
        if let Some(h) = &self.history {
            h.add_restored_uses(group, &active, now, &mut uses);
        }
        for ((scope, id), q) in self.nodes.iter() {
            if scope.group.as_ref() != group {
                continue;
            }
            let weight = q.recent_uses(now);
            if weight > 0.0 {
                if let Some(name) = active.get(&id.usage_identity()) {
                    *uses.entry(*name).or_default() += weight;
                }
            }
        }
        uses.into_iter()
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(name, _)| name.into())
    }

    pub(super) fn fence_tokens(&mut self) {
        self.epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        for (_, affinity) in self.affinity.iter_mut() {
            affinity.trial = None;
            affinity.promoted_from = None;
        }
    }

    pub(super) fn attach_catalog(
        &mut self,
        root: &Path,
        profile: &str,
        catalog: Arc<Membership>,
    ) -> io::Result<()> {
        let signature = catalog.signature();
        let retired = self.detach_history();
        self.catalog = Some(catalog);
        self.start_history(root, profile, signature).and(retired)
    }

    pub(super) fn replace_catalog(
        &mut self,
        before: &Membership,
        after: Arc<Membership>,
    ) -> io::Result<()> {
        // In-memory keys retain source and route, so validate against the
        // exact edges in both registries even on memory-only installations.
        let eligible = |s: &Scope, r: &RouteId| {
            let old = before.route(&s.group, &r.path, &r.leaf, &r.source);
            old.is_some() && old == after.route(&s.group, &r.path, &r.leaf, &r.source)
        };
        self.affinity.retain(|(s, _), a| eligible(s, &a.chosen));
        self.hosts.retain(|(s, _, r), _| eligible(s, r));
        self.nodes.retain(|(s, r), _| eligible(s, r));
        self.fact_keys.clear();
        self.fence_tokens();
        let sig = after.signature();
        self.catalog = Some(after.clone());
        if let Some(target) = self.history_target.as_mut() {
            target.members = sig;
            if let Some(valid) = target.pending_catalog.as_mut() {
                Arc::make_mut(valid).retain_matching(&after);
            } else {
                target.pending_catalog = Some(after);
            }
        }
        self.reconcile_history().map(|_| ())
    }

    /// The caller has compared both provider snapshots. Adding a member
    /// leaves valid evidence in place. Destructive changes invalidate it.
    #[cfg(test)]
    pub(super) fn replace_membership(
        &mut self,
        members: [u8; 32],
        removed: bool,
    ) -> io::Result<()> {
        if let Some(target) = &mut self.history_target {
            target.members = members;
        }
        if removed {
            self.reset();
        } else {
            self.fence_tokens();
        }
        self.history
            .as_mut()
            .map_or(Ok(()), |h| h.change_catalog(members, None, removed))
    }

    pub(super) fn reset(&mut self) {
        self.epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        self.fact_keys.clear();
        self.route_keys.clear();
        self.affinity.clear();
        self.hosts.clear();
        self.nodes.clear();
    }

    #[cfg(test)]
    pub(super) fn attach_history(
        &mut self,
        root: &Path,
        profile: &str,
        members: [u8; 32],
    ) -> io::Result<()> {
        self.detach_history()?;
        self.start_history(root, profile, members)
    }

    fn start_history(&mut self, root: &Path, profile: &str, members: [u8; 32]) -> io::Result<()> {
        self.history_target = Some(HistoryTarget {
            root: root.to_owned(),
            profile: profile.to_owned(),
            members,
            generation: history::Generation::observe(&profile_cache::path(root, profile)),
            pending_catalog: None,
            pending_clear: None,
        });
        if self.reconcile_history()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "damaged Smart history was reset",
            ));
        }
        Ok(())
    }

    pub(super) fn discard_inactive_history(root: &Path, profile: &str) -> io::Result<()> {
        if profile_cache::path(root, profile).try_exists()? {
            let _ = history::History::open_catalog(root, profile, [0; 32], None)?;
        }
        Ok(())
    }

    /// Only lifecycle/control operations reopen storage. A dial, feedback
    /// callback or status read never waits for an unavailable filesystem.
    pub(super) fn reconcile_history(&mut self) -> io::Result<bool> {
        let Some(target) = &mut self.history_target else {
            return Ok(false);
        };
        if self.history.as_ref().is_some_and(history::History::disabled) {
            self.history.take();
        }
        let mut damaged = false;
        if self.history.is_none() {
            let (history, repaired) = history::History::open_catalog(
                &target.root,
                &target.profile,
                target.members,
                target.pending_catalog.as_deref().or(self.catalog.as_deref()),
            )?;
            // The original cache directory may have been evicted or replaced.
            // Do not reuse keys sealed under a previous directory's salt.
            self.fact_keys.clear();
            self.route_keys.clear();
            target.generation = Some(history.generation());
            self.history = Some(history);
            damaged = repaired;
        }
        let history = self.history.as_mut().expect("opened above");
        if let Some(valid) = &target.pending_catalog {
            // Even when the on-disk owner already matches after a rollback,
            // fence delayed writers which observed the pre-change generation.
            history.change_catalog(target.members, Some(valid), true)?;
            target.generation = Some(history.generation());
            target.pending_catalog = None;
        }
        if let Some(explicit) = target.pending_clear {
            history.clear(explicit)?;
            target.generation = Some(history.generation());
            target.pending_clear = None;
        }
        Ok(damaged)
    }

    pub(super) fn clear_history(&mut self) -> io::Result<()> {
        self.clear_persisted_history(true)
    }

    pub(super) fn reset_network_history(&mut self) -> io::Result<()> {
        self.clear_persisted_history(false)
    }

    fn clear_persisted_history(&mut self, explicit: bool) -> io::Result<()> {
        self.reset();
        if let Some(target) = &mut self.history_target {
            // An implicit network reset cannot downgrade a user's outstanding
            // request to clear all persisted samples for this profile.
            target.pending_clear = Some(explicit || target.pending_clear == Some(true));
        }
        self.reconcile_history().map(|_| ())
    }

    pub(super) fn flush_history(&mut self) -> io::Result<()> {
        self.history
            .as_ref()
            .map_or(Ok(()), history::History::flush)
    }

    pub(super) fn checkpoint_history(&mut self) -> io::Result<()> {
        let flush = self.flush_history();
        let Some(target) = &mut self.history_target else { return flush };
        if self.history.is_some() && target.pending_catalog.is_none() && target.pending_clear.is_none() {
            return flush;
        }
        let generation = target.generation.ok_or_else(|| {
            io::Error::other("could not identify the original Smart history on retirement")
        })?;
        history::History::finish_pending(
            &target.root, &target.profile, target.members,
            target.pending_catalog.as_deref().or(self.catalog.as_deref()),
            generation, target.pending_catalog.is_some(), target.pending_clear.is_some(),
        )?;
        target.pending_catalog = None;
        target.pending_clear = None;
        flush
    }

    pub(super) fn detach_history(&mut self) -> io::Result<()> {
        let outcome = self.checkpoint_history();
        self.history.take();
        self.history_target = None;
        self.reset();
        outcome
    }

    pub(super) fn storage_unavailable(&self) -> bool {
        self.history_target.as_ref().is_some_and(|target| {
            target.pending_catalog.is_some()
                || target.pending_clear.is_some()
                || self.history.as_ref().is_none_or(history::History::failed)
        })
    }

    fn synchronize_history(&mut self) {
        if let Some(h) = self.history.as_mut().filter(|h| h.changed()) {
            h.adopt();
            self.reset();
        }
    }

    fn restore_route(&mut self, scope: &Scope, dest: &Destinations, id: &RouteId, now: Instant) {
        let Some(history) = &mut self.history else {
            return;
        };
        let route = self
            .route_keys
            .get_or_insert_mut(id.clone(), || history.route_key(id))
            .clone();
        // Match persisted evidence exclusively against the current, fully
        // resolved leaf. An obsolete member cannot be selected by cache data.
        let host_key = (scope.clone(), dest.host.clone(), id.clone());
        if !self.hosts.contains(&host_key) {
            if let Some(q) =
                history.quality(&history.scope_key(b"host", scope, &dest.host, &route), now)
            {
                self.hosts.put(host_key, q);
            }
        }
        let node_key = (scope.clone(), id.clone());
        if !self.nodes.contains(&node_key) {
            if let Some(q) = history.quality(&history.scope_key(b"node", scope, "", &route), now) {
                self.nodes.put(node_key, q);
            }
        }
        let site_key = (scope.clone(), dest.site.clone());
        if !self.affinity.contains(&site_key) {
            let key = history.scope_key(b"site", scope, &dest.site, "");
            if let Some((chosen, trials, updated)) = history.affinity(&key, now) {
                if chosen == route {
                    history.take_restored(&key);
                    let revision = self.next_revision();
                    self.affinity.put(
                        site_key,
                        Affinity {
                            chosen: id.clone(),
                            promoted_from: None,
                            exploration_trials: trials,
                            trial: None,
                            updated,
                            revision,
                        },
                    );
                }
            }
        }
    }

    fn persist_observation(&mut self, token: &SmartToken, now: Instant) {
        let Some(h) = &self.history else { return };
        let get_facts = |cache: &mut LruCache<(Arc<str>, RouteId), Vec<String>>,
                         id: &RouteId|
         -> Option<Vec<String>> {
            let group = &token.scope.group;
            let key = (group.clone(), id.clone());
            if let Some(saved) = cache.get(&key) {
                return Some(saved.clone());
            }
            let tags = match self.catalog.as_ref() {
                Some(c) => h.seal_route(c, &group, id)?,
                None => Vec::new(),
            };
            cache.put(key, tags.clone());
            Some(tags)
        };
        let Some(facts) = get_facts(&mut self.fact_keys, &token.route) else {
            return;
        };
        let route = self
            .route_keys
            .get_or_insert_mut(token.route.clone(), || h.route_key(&token.route))
            .clone();
        if let Some(q) = self.hosts.peek(&(
            token.scope.clone(),
            token.destinations.host.clone(),
            token.route.clone(),
        )) {
            h.put_quality(
                h.scope_key(b"host", &token.scope, &token.destinations.host, &route),
                q,
                now,
                None,
                facts.clone(),
            );
        }
        if let Some(q) = self.nodes.peek(&(token.scope.clone(), token.route.clone())) {
            h.put_quality(
                h.scope_key(b"node", &token.scope, "", &route),
                q,
                now,
                Some(h.usage_key(&token.scope.group, &token.route.usage_identity())),
                facts.clone(),
            );
        }
        if let Some(a) = self
            .affinity
            .peek(&(token.scope.clone(), token.destinations.site.clone()))
        {
            let chosen = self
                .route_keys
                .get_or_insert_mut(a.chosen.clone(), || h.route_key(&a.chosen))
                .clone();
            let Some(tags) = get_facts(&mut self.fact_keys, &a.chosen) else {
                return;
            };
            h.put_affinity(
                h.scope_key(b"site", &token.scope, &token.destinations.site, ""),
                chosen,
                a,
                now,
                tags,
            );
        }
    }

    fn next_revision(&mut self) -> u64 {
        self.serial = self.serial.wrapping_add(1);
        self.serial
    }

    pub(super) fn choose(
        &mut self,
        group: &str,
        target: &Target,
        udp: bool,
        mut options: Vec<OptionRoute<'_>>,
        touch: bool,
        restore: bool,
        now: Instant,
    ) -> DialPlan {
        self.synchronize_history();
        let scope = Scope {
            group: group.into(),
            udp,
            udp_port: if udp { target.port } else { 0 },
            udp_port_pool: if udp { target.udp_port_pool } else { 0 },
        };
        let dest = Destinations::new(target);
        let touch = touch && !dest.host.is_empty();
        let site_key = (scope.clone(), dest.site.clone());
        let fresh = |q: &&Quality| now.saturating_duration_since(q.updated) < HISTORY_TTL;
        let mut rated = Vec::with_capacity(options.len());
        for (index, opt) in options.iter().enumerate() {
            let id = opt.identity(&mut self.identities);
            if restore
                && !dest.host.is_empty()
                && self
                    .history
                    .as_ref()
                    .is_some_and(history::History::has_restored)
            {
                self.restore_route(&scope, &dest, &id, now);
            }
            let host = self
                .hosts
                .peek(&(scope.clone(), dest.host.clone(), id.clone()))
                .filter(fresh);
            let node = self.nodes.peek(&(scope.clone(), id.clone())).filter(fresh);
            let response = StageEvidence::new(host.map(|q| &q.response), now);
            let transfer = StageEvidence::new(host.map(|q| &q.transfer), now);
            let transfer_degraded = host.is_some_and(|q| {
                transfer.known.is_some_and(|ms| ms > (q.transfer.best * 2.0 + 50.0).min(1000.0))
            });
            let response_degraded = host.is_some_and(|q| {
                let reference = node.map(|n| n.response.best).unwrap_or(q.response.best);
                response.known.is_some_and(|ms| ms > (reference * 2.0 + 20.0).min(400.0))
            });
            let cooldown_remaining = host
                .into_iter()
                .chain(node)
                .map(|quality| quality.cooldown_remaining(now))
                .max()
                .unwrap_or_default();
            let retry = cooldown_remaining.is_zero()
                && (host.is_some_and(|q| q.failures > 0) || node.is_some_and(|q| q.failures > 0));
            let prior = node
                .and_then(|q| q.response.known(now))
                .unwrap_or(f64::from(opt.probe_delay));
            rated.push(Rated {
                index,
                id,
                cooldown_remaining,
                retry,
                response,
                transfer,
                response_degraded,
                transfer_degraded,
                last_trial: host.map_or(0, |q| q.last_trial),
                prior: if opt.probe_alive {
                    prior
                } else {
                    prior + 100_000.0
                },
                dial_baseline: node
                    .and_then(|q| q.dial.known(now))
                    .map(|ms| Duration::from_secs_f64(ms / 1000.0)),
            });
        }
        // Each decision needs only its preferred eligible route. Ties keep
        // configuration order, including when both routes are cooling down.
        let preferred = |a: &&Rated, b: &&Rated| a.preference(b);
        let old = self
            .affinity
            .peek(&site_key)
            .filter(|a| now.saturating_duration_since(a.updated) < HISTORY_TTL);
        let exploration_trials = old.map_or(0, |a| a.exploration_trials);
        let incumbent = old.and_then(|a| rated.iter().find(|opt| opt.id == a.chosen));
        let first = || rated.iter().min_by(preferred).expect("Smart options are non-empty");
        let mut best;
        let mut reason = SmartReason::ColdStart;
        if let Some(current) = incumbent {
            best = current;
            reason = SmartReason::Affinity;
            if current.cooling() {
                best = first();
                reason = SmartReason::Degraded;
            } else if let Some(probe) = rated
                .iter()
                .filter(|r| r.retry && r.index != current.index)
                .min_by(preferred)
            {
                best = probe;
                reason = SmartReason::Recovery;
            } else {
                // Compare mature measurements before spending a trial on an
                // unknown path. The warm-up budget belongs to the whole site.
                let better = rated
                    .iter()
                    .filter(|r| !r.cooling() && r.index != current.index)
                    .filter(|r| materially_faster(r, current))
                    .min_by(|a, b| {
                        measured_cost(a)
                            .total_cmp(&measured_cost(b))
                            .then_with(|| preferred(a, b))
                    });
                if let Some(candidate) = better {
                    best = candidate;
                    reason = SmartReason::Degraded;
                } else {
                    // Near-instant responses cannot improve by the switching margin.
                    // Many short responses also say nothing about bulk throughput.
                    let budget = exploration_trials < MAX_WARMUP_TRIALS;
                    let compare_response = budget
                        && current.response.known.is_some_and(|ms| ms >= PATH_CHANGE_MARGIN_MS)
                        && current.response.samples >= WARMUP_SPACING * (exploration_trials + 1)
                        && current.response.samples <= WARMUP_SPACING * (MAX_WARMUP_TRIALS + 1);
                    let compare_transfer = budget
                        && current.transfer.known.is_some_and(|ms| ms >= PATH_CHANGE_MARGIN_MS);
                    // The next request's size is unknown. A completed short
                    // flow cannot renew a bulk trial; only new bulk evidence can.
                    let last_trial = rated.iter().map(|r| r.last_trial).max().unwrap_or(0);
                    let latest_bulk = rated.iter().map(|r| r.transfer.order).max().unwrap_or(0);
                    let bulk_available = last_trial == 0 || latest_bulk > last_trial;
                    if let Some(candidate) = rated.iter().filter(|r| {
                        if r.cooling() || r.index == current.index
                            || options[r.index].selected().rejected()
                        {
                            return false;
                        }
                        let confirm_shared_bulk = current.transfer_degraded
                            && r.transfer.samples == 1
                            && !improves(r.transfer.latest, current.transfer.known)
                            && !improves(current.transfer.known, r.transfer.latest);
                        (bulk_available && (confirm_shared_bulk || r.transfer.needs_trial(
                            &current.transfer, compare_transfer, current.transfer_degraded, budget,
                        ))) || (!improves(current.transfer.known, r.transfer.confirmed_against(&current.transfer))
                            && r.response.needs_trial(
                                &current.response, compare_response, current.response_degraded, budget,
                            ))
                    }).min_by(preferred) {
                        best = candidate;
                        reason = SmartReason::Explore;
                    }
                }
            }
        } else {
            best = first();
        }
        let trial_in_flight = old
            .and_then(|a| a.trial.as_ref())
            .filter(|(_, at)| now.saturating_duration_since(*at) < Duration::from_secs(10))
            .cloned();
        let mut trial = trial_in_flight.clone();
        if matches!(reason, SmartReason::Explore | SmartReason::Recovery) {
            if trial_in_flight.is_some() {
                best = incumbent.expect("only incumbents trigger an exploration");
                reason = SmartReason::Affinity;
            } else {
                trial = Some((best.id.clone(), now));
            }
        }
        let speculative = matches!(reason, SmartReason::Explore | SmartReason::Recovery);
        let best_index = best.index;
        let chosen_id = if speculative {
            incumbent.unwrap().id.clone()
        } else {
            best.id.clone()
        };
        let same = old.filter(|a| a.chosen == chosen_id).map(|a| a.revision);
        let promoted_from = old
            .filter(|a| a.chosen == chosen_id)
            .and_then(|a| a.promoted_from);
        let revision = if touch {
            same.unwrap_or_else(|| self.next_revision())
        } else {
            same.unwrap_or(0)
        };
        if touch {
            self.affinity.put(
                site_key,
                Affinity {
                    chosen: chosen_id,
                    updated: now,
                    revision,
                    promoted_from,
                    exploration_trials: exploration_trials
                        .saturating_add(u32::from(reason == SmartReason::Explore)),
                    trial,
                },
            );
        }
        let shared_slow = rated.len() > 1 && rated.iter().all(|r| (r.response_degraded || r.transfer_degraded) && !r.cooling());
        let mk_token = |r: &Rated, reason| SmartToken {
            shared_slow,
            group: scope.group.clone(),
            member: r.id.member.clone(),
            reason,
            dial_baseline: r.dial_baseline,
            cooldown_remaining: r.cooldown_remaining,
            response_baseline: r.response.known.map(|ms| Duration::from_secs_f64(ms / 1000.0)),
            scope: scope.clone(),
            destinations: dest.clone(),
            route: r.id.clone(),
            epoch: self.epoch,
            revision,
            conditional: false,
        };
        let primary = options[best_index].selected();
        let mut alternate = None;
        if !primary.rejected() {
            for route in &rated {
                if route.index == best_index
                    || alternate.is_some_and(|other| route.preference(other).is_ge())
                {
                    continue;
                }
                let candidate = options[route.index].selected();
                if !candidate.rejected() && !candidate.same_leaf(primary) {
                    alternate = Some(route);
                }
            }
        }
        let primary = options.swap_remove(best_index);
        let name = &primary.member.name;
        let mut result = primary.into_plan();
        result.primary.smart.insert(0, mk_token(best, reason));
        if result.primary.rejected() {
            result.backup = None;
        } else if let Some(alt) = alternate {
            // Removing the primary moved the last option into its slot.
            let index = if alt.index == options.len() {
                best_index
            } else {
                alt.index
            };
            let mut backup = options.swap_remove(index).into_plan().primary;
            backup.smart.insert(0, mk_token(alt, SmartReason::Backup));
            result.backup = Some(backup);
        } else if let Some(backup) = &mut result.backup {
            // The nested group supplied both leaves of the same outer member.
            let mut token = mk_token(best, SmartReason::Backup);
            token.route = RouteId::new(name, &backup.source, &backup.leaf, &backup.path, &backup.selected, &mut self.identities);
            token.cooldown_remaining = self.hosts
                .peek(&(scope.clone(), dest.host.clone(), token.route.clone()))
                .into_iter()
                .chain(self.nodes.peek(&(scope.clone(), token.route.clone())))
                .filter(fresh)
                .map(|quality| quality.cooldown_remaining(now))
                .max()
                .unwrap_or_default();
            backup.smart.insert(0, token);
        }
        result
    }

    pub(super) fn commit_preview(&mut self, token: &mut SmartToken, now: Instant) {
        if token.destinations.host.is_empty() {
            return;
        }
        let key = (token.scope.clone(), token.destinations.site.clone());
        if token.revision != 0 {
            if let Some(live) = self.affinity.get_mut(&key) {
                live.updated = now;
                if matches!(token.reason, SmartReason::Explore | SmartReason::Recovery) {
                    live.trial = Some((token.route.clone(), now));
                    live.exploration_trials = live
                        .exploration_trials
                        .saturating_add(u32::from(token.reason == SmartReason::Explore));
                }
            }
            return;
        }
        let exploration_trials = self
            .affinity
            .peek(&key)
            .filter(|a| now.saturating_duration_since(a.updated) < HISTORY_TTL)
            .map_or(0, |a| a.exploration_trials);
        let revision = self.next_revision();
        self.affinity.put(
            key,
            Affinity {
                chosen: token.route.clone(),
                updated: now,
                revision,
                promoted_from: None,
                exploration_trials,
                trial: None,
            },
        );
        token.revision = revision;
    }

    // Capture a revision for a nested group's speculative backup without
    // changing its live affinity. Only an actual winner may initialize it.
    pub(super) fn prepare_backup(&mut self, token: &mut SmartToken) {
        if token.revision != 0 || token.destinations.host.is_empty() {
            return;
        }
        let key = (token.scope.clone(), token.destinations.site.clone());
        if let Some(live) = self.affinity.peek(&key) {
            token.revision = live.revision;
        } else {
            token.revision = self.next_revision();
            token.conditional = true;
        }
    }

    pub(super) fn observe(
        &mut self,
        token: &SmartToken,
        observation: SmartObservation,
        now: Instant,
    ) {
        self.synchronize_history();
        if token.epoch != self.epoch || token.revision == 0 {
            return;
        }
        let sk = (token.scope.clone(), token.destinations.site.clone());
        let Some(affinity) = self.affinity.peek(&sk) else {
            if token.conditional && matches!(observation, SmartObservation::BackupWon) {
                self.affinity.put(
                    sk,
                    Affinity {
                        chosen: token.route.clone(),
                        updated: now,
                        revision: token.revision,
                        promoted_from: None,
                        exploration_trials: 0,
                        trial: None,
                    },
                );
                self.persist_observation(token, now);
            }
            return;
        };
        if affinity.revision != token.revision
            && !(affinity.promoted_from == Some(token.revision) && affinity.chosen == token.route)
        {
            return;
        }
        if matches!(observation, SmartObservation::BackupWon) {
            // Invalidate late results from the losing primary, including a
            // concurrent switch to a different winner.
            if affinity.revision == token.revision && affinity.chosen != token.route {
                let exploration_trials = affinity.exploration_trials;
                let revision = self.next_revision();
                self.affinity.put(
                    sk,
                    Affinity {
                        chosen: token.route.clone(),
                        revision,
                        updated: now,
                        promoted_from: Some(token.revision),
                        exploration_trials,
                        trial: None,
                    },
                );
                self.persist_observation(token, now);
            }
            return;
        }
        let comparison_since = if affinity.chosen != token.route {
            self.hosts
                .peek(&(token.scope.clone(), token.destinations.host.clone(), affinity.chosen.clone()))
                .and_then(|incumbent| match observation {
                    SmartObservation::FirstResponse(_) => incumbent.response.slow_since,
                    SmartObservation::Transfer { .. } => incumbent.transfer.slow_since,
                    _ => None,
                })
        } else {
            None
        };
        if matches!(
            observation,
            SmartObservation::FirstResponse(_)
                | SmartObservation::UdpSilence(_)
                | SmartObservation::ProxyReachable
                | SmartObservation::TargetFailure
                | SmartObservation::ProxyFailure
        ) && affinity
            .trial
            .as_ref()
            .is_some_and(|(id, _)| *id == token.route)
        {
            if let Some(current) = self.affinity.get_mut(&sk) {
                current.trial = None;
            }
        }
        let order = match observation {
            SmartObservation::FirstResponse(_) | SmartObservation::Transfer { .. } => self.next_revision(),
            SmartObservation::DialReady(_) if token.reason == SmartReason::Explore => self.next_revision(),
            _ => 0,
        };
        let host = self.hosts.get_or_insert_mut(
            (
                token.scope.clone(),
                token.destinations.host.clone(),
                token.route.clone(),
            ),
            || Quality::new(now),
        );
        host.update(observation, now, order, comparison_since);
        if token.reason == SmartReason::Explore
            && matches!(observation, SmartObservation::DialReady(_) | SmartObservation::FirstResponse(_))
        {
            host.last_trial = order;
        }
        if !matches!(observation, SmartObservation::TargetFailure | SmartObservation::UdpSilence(_)) {
            let node = self
                .nodes
                .get_or_insert_mut((token.scope.clone(), token.route.clone()), || {
                    Quality::new(now)
                });
            node.update(observation, now, order, None);
        }
        if !matches!(observation, SmartObservation::UdpProgress) {
            self.persist_observation(token, now);
        }
    }
}

fn improves(other: Option<f64>, base: Option<f64>) -> bool {
    matches!((other, base), (Some(o), Some(b)) if o * 1.3 + PATH_CHANGE_MARGIN_MS < b)
}

fn materially_faster(candidate: &Rated, current: &Rated) -> bool {
    // A faster handshake alone must not pull a known slow-transfer path back.
    let transfer = candidate.transfer.confirmed_against(&current.transfer);
    let response = candidate.response.confirmed_against(&current.response);
    !improves(current.transfer.known, transfer)
        && !improves(current.response.known, response)
        && (improves(transfer, current.transfer.known) || improves(response, current.response.known))
}

fn measured_cost(r: &Rated) -> f64 {
    r.transfer.known.unwrap_or(0.0) + r.response.known.unwrap_or(r.prior)
}
