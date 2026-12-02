//! Target-specific routing evidence. Only the data plane submits observations.
//! A probe is at most a cold-start hint; it cannot undo a real site failure.
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use lru::LruCache;
use sha2::{Digest, Sha256};

use super::{Member, MemberSource, Selected};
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
        }
    }

    pub(super) fn prepend_group(&mut self, name: &str) {
        self.path.insert(0, name.to_owned());
        if let Selected::Proxy { path, .. } = &mut self.selected {
            path.insert(0, name.to_owned());
        }
    }

    pub(super) fn rejected(&self) -> bool {
        matches!(self.selected, Selected::Reject | Selected::RejectDrop)
    }

    pub(super) fn same_leaf(&self, other: &Self) -> bool {
        match (&self.selected, &other.selected) {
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
}

#[derive(Debug, Clone)]
pub struct SmartToken {
    pub group: Arc<str>,
    pub member: Arc<str>,
    pub reason: SmartReason,
    /// A reliable local baseline for the coordinator; absent during warm-up.
    pub dial_baseline: Option<Duration>,
    pub(crate) response_baseline: Option<Duration>,
    scope: Scope,
    destinations: Destinations,
    route: RouteId,
    epoch: u64,
    revision: u64,
    conditional: bool,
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

impl RouteId {
    fn new(member: &str, candidate: &DialCandidate, identities: &mut IdentityCache) -> Self {
        let mut id = Self {
            member: member.into(),
            source: candidate.source.clone(),
            leaf: candidate.leaf.as_str().into(),
            path: candidate.path.clone(),
            endpoint: "".into(),
            port: 0,
            protocol: "builtin",
            via: None,
            fingerprint: None,
        };
        if let Selected::Proxy { proxy, .. } = &candidate.selected {
            let (server, port) = proxy.server();
            id.endpoint = server.into();
            id.port = port;
            id.protocol = proxy.type_name();
            id.fingerprint = Some(identities.get(proxy));
            id.via = proxy.dialer_proxy().map(Arc::from);
        }
        id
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
            if entry.ptr_eq(&Arc::downgrade(proxy)) {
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
            _ => {
                let mut window = self.recent;
                window.sort_unstable_by(f64::total_cmp);
                window[1]
            }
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

    fn known(&self, now: Instant) -> Option<f64> {
        (self.samples >= MIN_SAMPLES
            && self
                .updated
                .is_some_and(|t| now.saturating_duration_since(t) < HISTORY_TTL))
        .then_some(self.mean)
    }
}

#[derive(Clone, Debug)]
struct Quality {
    updated: Instant,
    dial: Timing,
    response: Timing,
    transfer: Timing,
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
            transfer: Default::default(),
            failures: 0,
            last_failure: None,
            last_silence: None,
            uses: 0.0,
            last_use: None,
        }
    }

    fn update(&mut self, observation: SmartObservation, now: Instant) {
        if now.saturating_duration_since(self.updated) >= HISTORY_TTL {
            *self = Self::new(now);
        }
        self.updated = now;
        match observation {
            SmartObservation::FirstResponse(d) => {
                self.uses = self.recent_uses(now) + 1.0;
                self.last_use = Some(now);
                self.response.record(d, now);
                self.failures = 0;
                self.last_failure = None;
                self.last_silence = None;
            }
            SmartObservation::UdpProgress => {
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
                self.transfer
                    .record(elapsed.mul_f64((1024.0 * 1024.0) / bytes as f64), now);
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

    fn cooling(&self, now: Instant) -> bool {
        let backoff = Duration::from_secs(2u64.pow(self.failures.min(8)));
        self.last_failure
            .is_some_and(|t| now.saturating_duration_since(t) < backoff)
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

pub(super) struct OptionRoute {
    pub name: String,
    pub plan: DialPlan,
    pub probe_alive: bool,
    pub probe_delay: u16,
}

struct Rated {
    index: usize,
    id: RouteId,
    cooling: bool,
    retry: bool,
    response: Option<f64>,
    response_samples: u32,
    transfer: Option<f64>,
    degraded: bool,
    prior: f64,
    dial_baseline: Option<Duration>,
}

#[derive(Debug)]
pub(super) struct SmartState {
    epoch: u64,
    serial: u64,
    identities: IdentityCache,
    affinity: LruCache<(Scope, Arc<str>), Affinity>,
    hosts: LruCache<(Scope, Arc<str>, RouteId), Quality>,
    nodes: LruCache<(Scope, RouteId), Quality>,
}

impl Default for SmartState {
    fn default() -> Self {
        Self {
            epoch: NEXT_EPOCH.fetch_add(1, Ordering::Relaxed),
            serial: 0,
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
        candidate.smart.iter().all(|token| token.epoch == self.epoch)
    }

    pub(super) fn most_used(
        &self,
        group: &str,
        members: &[Member],
        now: Instant,
    ) -> Option<String> {
        let mut uses = std::collections::BTreeMap::<&str, f64>::new();
        for ((scope, id), q) in self.nodes.iter() {
            if scope.group.as_ref() == group && q.recent_uses(now) > 0.0 {
                *uses.entry(&id.member).or_default() += q.recent_uses(now);
            }
        }
        uses.into_iter()
            .filter(|(name, _)| members.iter().any(|m| m.name == *name))
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(name, _)| name.to_owned())
    }

    pub(super) fn reset(&mut self) {
        self.epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        self.affinity.clear();
        self.hosts.clear();
        self.nodes.clear();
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
        options: Vec<OptionRoute>,
        touch: bool,
        now: Instant,
    ) -> DialPlan {
        let scope = Scope {
            group: group.into(),
            udp,
            udp_port: if udp { target.port } else { 0 },
        };
        let dest = Destinations::new(target);
        let touch = touch && !dest.host.is_empty();
        let site_key = (scope.clone(), dest.site.clone());
        let fresh = |q: &&Quality| now.saturating_duration_since(q.updated) < HISTORY_TTL;
        let mut rated = Vec::with_capacity(options.len());
        for (index, opt) in options.iter().enumerate() {
            let id = RouteId::new(&opt.name, &opt.plan.primary, &mut self.identities);
            let host = self
                .hosts
                .peek(&(scope.clone(), dest.host.clone(), id.clone()))
                .filter(fresh);
            let node = self.nodes.peek(&(scope.clone(), id.clone())).filter(fresh);
            let response = host.and_then(|q| q.response.known(now));
            let transfer = host.and_then(|q| q.transfer.known(now));
            let degraded = host.is_some_and(|q| {
                // Compare like measurements against the member's observed best
                // across sites. A cold, consistently slow first route may have
                // no comparison yet, so use a conservative exploration trigger.
                let reference = node.map(|n| n.response.best).unwrap_or(q.response.best);
                response.is_some_and(|ms| ms > (reference * 2.0 + 20.0).min(400.0))
                    || transfer.is_some_and(|ms| ms > (q.transfer.best * 2.0 + 50.0).min(1000.0))
            });
            let cooling =
                host.is_some_and(|q| q.cooling(now)) || node.is_some_and(|q| q.cooling(now));
            let retry = !cooling
                && (host.is_some_and(|q| q.failures > 0) || node.is_some_and(|q| q.failures > 0));
            let prior = node
                .and_then(|q| q.response.known(now))
                .unwrap_or(f64::from(opt.probe_delay));
            rated.push(Rated {
                index,
                id,
                cooling,
                retry,
                response,
                response_samples: host
                    .filter(|_| response.is_some())
                    .map_or(0, |q| q.response.samples),
                transfer,
                degraded,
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
        // Stable ordering preserves configuration order for equal cold priors.
        rated.sort_by(|a, b| {
            a.cooling
                .cmp(&b.cooling)
                .then_with(|| a.prior.total_cmp(&b.prior))
        });
        let old = self
            .affinity
            .peek(&site_key)
            .filter(|a| now.saturating_duration_since(a.updated) < HISTORY_TTL);
        let exploration_trials = old.map_or(0, |a| a.exploration_trials);
        let incumbent = old.and_then(|a| rated.iter().find(|opt| opt.id == a.chosen));
        let mut best = &rated[0];
        let mut reason = SmartReason::ColdStart;
        if let Some(current) = incumbent {
            best = current;
            reason = SmartReason::Affinity;
            if current.cooling {
                best = &rated[0];
                reason = SmartReason::Degraded;
            } else if let Some(probe) = rated.iter().find(|r| r.retry && r.index != current.index) {
                best = probe;
                reason = SmartReason::Recovery;
            } else {
                // Compare mature measurements before spending a trial on an
                // unknown path. The warm-up budget belongs to the whole site.
                let better = rated
                    .iter()
                    .filter(|r| !r.cooling && r.index != current.index)
                    .filter(|r| materially_faster(r, current))
                    .min_by(|a, b| measured_cost(a).total_cmp(&measured_cost(b)));
                if let Some(candidate) = better {
                    best = candidate;
                    reason = SmartReason::Degraded;
                } else {
                    // Near-instant responses cannot improve by the switching margin.
                    // Many short responses also say nothing about bulk throughput.
                    let budget = exploration_trials < MAX_WARMUP_TRIALS;
                    let compare_response = budget
                        && current.response.is_some_and(|ms| ms >= PATH_CHANGE_MARGIN_MS)
                        && current.response_samples >= WARMUP_SPACING * (exploration_trials + 1)
                        && current.response_samples <= WARMUP_SPACING * (MAX_WARMUP_TRIALS + 1);
                    let compare_transfer = budget
                        && current.transfer.is_some_and(|ms| ms >= PATH_CHANGE_MARGIN_MS);
                    if current.degraded || compare_response || compare_transfer {
                        if let Some(candidate) = rated.iter().find(|r| {
                            !r.cooling
                                && r.index != current.index
                                && !options[r.index].plan.primary.rejected()
                                && if compare_transfer || (current.degraded && current.transfer.is_some()) {
                                    r.transfer.is_none()
                                } else {
                                    r.response.is_none()
                                }
                        }) {
                            best = candidate;
                            reason = SmartReason::Explore;
                        }
                    }
                }
            }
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
        let mk_token = |r: &Rated, reason| SmartToken {
            group: scope.group.clone(),
            member: r.id.member.clone(),
            reason,
            dial_baseline: r.dial_baseline,
            response_baseline: r.response.map(|ms| Duration::from_secs_f64(ms / 1000.0)),
            scope: scope.clone(),
            destinations: dest.clone(),
            route: r.id.clone(),
            epoch: self.epoch,
            revision,
            conditional: false,
        };
        let mut result = options[best_index].plan.clone();
        result.primary.smart.insert(0, mk_token(best, reason));
        if result.primary.rejected() {
            result.backup = None;
        } else if let Some(alt) = rated.iter().find(|r| {
            let candidate = &options[r.index].plan.primary;
            !candidate.rejected() && !candidate.same_leaf(&result.primary)
        }) {
            let mut backup = options[alt.index].plan.primary.clone();
            backup.smart.insert(0, mk_token(alt, SmartReason::Backup));
            result.backup = Some(backup);
        } else if let Some(backup) = &mut result.backup {
            // Nested Smart supplied both leaves of the same outer member.
            let mut token = mk_token(best, SmartReason::Backup);
            token.route = RouteId::new(&options[best_index].name, backup, &mut self.identities);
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
            }
            return;
        }
        if matches!(
            observation,
            SmartObservation::FirstResponse(_)
                | SmartObservation::UdpSilence(_)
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
        let host = self.hosts.get_or_insert_mut(
            (
                token.scope.clone(),
                token.destinations.host.clone(),
                token.route.clone(),
            ),
            || Quality::new(now),
        );
        host.update(observation, now);
        if !matches!(observation, SmartObservation::TargetFailure | SmartObservation::UdpSilence(_)) {
            let node = self
                .nodes
                .get_or_insert_mut((token.scope.clone(), token.route.clone()), || {
                    Quality::new(now)
                });
            node.update(observation, now);
        }
    }
}

fn materially_faster(candidate: &Rated, current: &Rated) -> bool {
    let improves = |other: Option<f64>, base: Option<f64>| matches!((other,base), (Some(o),Some(b)) if o * 1.3 + PATH_CHANGE_MARGIN_MS < b);
    // A faster handshake alone must not pull a known slow-transfer path back.
    !improves(current.transfer, candidate.transfer)
        && !improves(current.response, candidate.response)
        && (improves(candidate.transfer, current.transfer)
            || improves(candidate.response, current.response))
}

fn measured_cost(r: &Rated) -> f64 {
    r.transfer.unwrap_or(0.0) + r.response.unwrap_or(r.prior)
}
