//! Immutable rule set shared through `Arc` and released when the last session drops it.
//!
//! The declarative [`crate::config::Rule`] list is compiled into matchers that
//! own their regular expressions, loaded geosite/geoip data and rule-provider
//! snapshots. Evaluation keeps Mihomo's first-match order: a matching rule's
//! target is the outbound, `SUB-RULE` lets the named list choose it, and a
//! configuration without `MATCH` falls through to DIRECT.

use std::collections::{hash_map::Entry, BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{
    Action, Config, ConfigError, InType, Matcher, NetworkKind, PortKind, PortRange, ProcessKind,
    Rule, RuleBehavior, RuleRegex,
};
use crate::geodata::{DomainPattern, DomainSet, live::{GeoMatch, LiveGeodata, Selector}};
use crate::provider::{IndexedProvider, ProviderPayload, RuleProviders};
use crate::groups::GroupRegistry;
use crate::proxies::{Protocol, RematchOutbound};
use crate::sniff::Filters as SnifferFilters;

/// Destination and connection metadata available before dialling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Lowercased destination host; empty when the destination was a literal IP
    /// (Mihomo's `Metadata.Host` is empty in that case).
    pub host: String,
    pub(crate) sniffed_host: Option<String>,
    pub ip: Option<IpAddr>,
    pub port: u16,
    pub(crate) udp_port_pool: u64,
    pub network: Option<NetworkKind>,
    pub source_ip: Option<IpAddr>,
    pub source_port: u16,
    pub in_port: u16,
    pub in_type: Option<InType>,
    pub(crate) in_name: Option<Arc<str>>,
    pub(crate) in_user: Option<String>,
    pub(crate) special_rules: Option<Arc<str>>,
    pub(crate) rematch_name: Option<Arc<str>>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub uid: Option<u32>,
    pub dscp: u8,
    pub(crate) process_checked: bool,
    pub(crate) process_peer: Option<std::net::SocketAddr>,
}

impl Target {
    pub fn new(host: &str, ip: Option<IpAddr>) -> Self {
        let parsed = host.parse::<IpAddr>().ok();
        Target {
            host: if parsed.is_some() {
                String::new()
            } else {
                host.to_ascii_lowercase()
            },
            sniffed_host: None,
            ip: ip.or(parsed),
            port: 0,
            udp_port_pool: 0,
            network: None,
            source_ip: None,
            source_port: 0,
            in_port: 0,
            in_type: None,
            in_name: None,
            in_user: None,
            special_rules: None,
            rematch_name: None,
            process_name: None,
            process_path: None,
            uid: None,
            dscp: 0,
            process_checked: false,
            process_peer: None,
        }
    }

    /// A sniffed name may drive domain matching while `host` still drives DNS.
    pub(crate) fn rule_host(&self) -> &str {
        self.sniffed_host.as_deref().unwrap_or(&self.host)
    }

    pub(crate) fn apply_rematch(&mut self, outbound: &RematchOutbound) {
        if let Some(name) = &outbound.name {
            self.rematch_name = Some(name.clone());
        }
        if let Some(sub_rule) = &outbound.sub_rule {
            self.special_rules = Some(sub_rule.clone());
        }
    }

    pub(crate) fn apply_sniffed_host(&mut self, host: String, rewrite: bool) {
        if rewrite {
            self.host.clone_from(&host);
            self.ip = None;
        }
        self.sniffed_host = Some(host);
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    pub fn with_network(mut self, network: NetworkKind) -> Self {
        self.network = Some(network);
        self
    }

    pub fn with_source(mut self, ip: IpAddr, port: u16) -> Self {
        self.source_ip = Some(ip);
        self.source_port = port;
        self
    }

    pub fn with_inbound(mut self, port: u16, in_type: InType) -> Self {
        self.in_port = port;
        self.in_type = Some(in_type);
        self
    }

    pub fn with_process(mut self, name: Option<&str>, path: Option<&str>) -> Self {
        self.process_name = name.map(str::to_string);
        self.process_path = path.map(str::to_string);
        self.process_checked = true;
        self
    }

    pub(crate) fn inbound_name(&self) -> &str {
        self.in_name.as_deref().unwrap_or(match self.in_type {
            Some(InType::Tun) => "DEFAULT-TUN",
            Some(InType::Socks5) if self.network == Some(NetworkKind::Udp) => "DEFAULT-SOCKS",
            Some(InType::Socks4 | InType::Socks5 | InType::Http | InType::Https) => "DEFAULT-MIXED",
            _ => "",
        })
    }

    pub(crate) fn with_process_peer(mut self, peer: Option<std::net::SocketAddr>) -> Self {
        self.process_peer = peer;
        self
    }
}

/// Why a rule fired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule: Rule,
    pub index: usize,
    /// The outbound that won; `SUB-RULE` may differ from `rule.action`.
    pub action: Action,
}

impl RuleMatch {
    pub(crate) fn matched_rule(&self) -> bool {
        self.index != usize::MAX
    }

    /// `DOMAIN-SUFFIX,x -> s1`; proxy names are resolved through the config.
    pub fn label(&self, config: &Config) -> String {
        format!(
            "{} -> {}",
            self.rule.matcher,
            config.action_name(self.action)
        )
    }
}

impl std::fmt::Display for RuleMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} -> {}", self.rule.matcher, self.action.as_str())
    }
}

/// State carried between rule evaluations when an IP-based rule needs the
/// destination resolved. The engine first evaluates with
/// [`MatchInput::default`], resolves the host when [`MatchStep::NeedResolve`]
/// comes back, and then re-evaluates with `resolved: true` and the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MatchInput {
    /// Address learned by a previous resolution pass.
    pub ip: Option<IpAddr>,
    /// `true` after a resolution attempt (a `None` IP then means "resolution
    /// failed", and no rule asks again).
    pub resolved: bool,
}

/// One step of the lazy IP resolution used by the pinned `RuleMatchHelper`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchStep {
    /// The first matching rule (and the outbound it selects).
    Matched(RuleMatch),
    /// An IP-based rule with `no-resolve` unset needs the host resolved; the
    /// engine resolves it, then calls [`RuleSet::evaluate_step`] again with the
    /// same start index.
    NeedResolve,
    /// The matching process rule requires the OS socket owner.
    NeedProcess,
    /// No rule matched; the built-in DIRECT fallthrough applies.
    Fallthrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Yes,
    No,
    /// An IP-based rule needs the destination resolved first.
    Resolve,
    Process,
}

/// Per-pass resolution state: the address learned earlier (or supplied by the
/// caller) and whether a resolution attempt already failed.
struct ResolveState<'a> {
    groups: Option<&'a GroupRegistry>,
    ip: Option<IpAddr>,
    resolved: bool,
    find_process: bool,
    /// `SUB-RULE`'s selected action from the rule that just matched.
    selected: Option<Action>,
}

/// One compiled rule and the declarative source used for labels.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub source: Rule,
    pub matcher: CompiledMatcher,
}

/// Matchers that own compiled regexes and geodata references.
#[derive(Debug, Clone)]
pub enum CompiledMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(RuleRegex),
    DomainWildcard(String),
    GeoSite(GeoMatch),
    GeoIp { matcher: GeoMatch, source: bool },
    IpAsn {
        asn: String,
        source: bool,
        db: GeoMatch,
    },
    IpCidr { net: crate::config::ipnet_like::IpNet, source: bool },
    IpSuffix { net: crate::config::ipnet_like::IpNet, source: bool },
    Port { kind: PortKind, ranges: Vec<PortRange> },
    Dscp(u64),
    Uid(Vec<(u32, u32)>),
    Network(NetworkKind),
    InType(Vec<InType>),
    InName(Vec<String>),
    InUser(Vec<String>),
    RematchName(Vec<String>),
    Process { kind: ProcessKind, pattern: ProcessPattern },
    ProcessWildcard { kind: ProcessKind, pattern: String },
    RuleSet { name: String, source: bool },
    SubRule { gate: Box<CompiledRule>, name: String },
    And(Vec<CompiledRule>),
    Or(Vec<CompiledRule>),
    Not(Box<CompiledRule>),
    Match,
}

/// A process name or path matcher.
#[derive(Debug, Clone)]
pub enum ProcessPattern {
    Exact(String),
    Regex(RuleRegex),
}

/// A provider snapshot compiled into a matcher, replaced atomically on update.
#[derive(Debug)]
pub struct CompiledRuleSet {
    pub behavior: crate::config::RuleBehavior,
    pub domain: DomainSet,
    pub cidr: Vec<crate::config::ipnet_like::IpNet>,
    pub classical: Vec<CompiledRule>,
    pub(crate) indexed: Option<IndexedProvider>,
    pub(crate) mrs: Option<Arc<crate::geodata::mrs::MrsMatcher>>,
    /// Number of entries as reported by the provider payload.
    pub count: usize,
}

impl CompiledRuleSet {
    fn matches_domain(&self, host: &str) -> bool {
        match &self.mrs {
            Some(mrs) => mrs.matches_domain(host),
            None => self.domain.matches(host),
        }
    }

    fn matches_ip(&self, ip: IpAddr) -> bool {
        match &self.mrs {
            Some(mrs) => mrs.matches_ip(ip),
            None => self.cidr.iter().any(|net| net.contains(ip)),
        }
    }

    fn matches_state(
        &self,
        target: &Target,
        state: &mut ResolveState,
        set: &RuleSet,
        allow_resolve: bool,
        source: bool,
    ) -> Outcome {
        match self.behavior {
            crate::config::RuleBehavior::Domain => flag(self.matches_domain(target.rule_host())),
            crate::config::RuleBehavior::IpCidr => {
                let ip = match resolve_ip(target, state, source, allow_resolve) {
                    Ok(ip) => ip,
                    Err(()) => return Outcome::Resolve,
                };
                flag(ip.is_some_and(|ip| self.matches_ip(ip)))
            }
            crate::config::RuleBehavior::Classical => {
                let first_domain = self.indexed.as_ref().and_then(|index| {
                    index.domains.first_match(target.rule_host()).unwrap_or_else(|error| {
                        tracing::error!(%error, "cannot read the rule-provider domain index");
                        None
                    })
                });
                for (position, rule) in self.classical.iter().enumerate() {
                    if let (Some(domain), Some(index)) = (first_domain, &self.indexed) {
                        if domain < index.other_positions[position] {
                            return Outcome::Yes;
                        }
                    }
                    match rule.matches_state(target, state, set, allow_resolve) {
                        Outcome::Yes => return Outcome::Yes,
                        pending @ (Outcome::Resolve | Outcome::Process) => return pending,
                        Outcome::No => {}
                    }
                }
                flag(first_domain.is_some())
            }
        }
    }
}

/// Lock-free hit counters paired 1:1 with top-level compiled rules (16 bytes/rule).
#[derive(Debug, Default)]
struct RuleHitStat {
    hits: AtomicU64,
    last_hit_ms: AtomicU64,
}

/// Point-in-time snapshot of one top-level rule's hit statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuleHitSnapshot {
    pub hit_count: u64,
    pub last_hit_ms: u64,
}

/// Compiled top-level rules plus the provider registry and sub-rule lists.
#[derive(Debug)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
    hit_stats: Vec<RuleHitStat>,
    domains: Option<DomainRuleIndex>,
    sub_rules: BTreeMap<String, Vec<CompiledRule>>,
    pub providers: Arc<RuleProviders>,
    pub(crate) sniffer_filters: SnifferFilters,
}

/// Skip unrelated DOMAIN and DOMAIN-SUFFIX entries without reordering a
/// complex rule that might match or require DNS before the first domain hit.
#[derive(Debug, Default)]
struct DomainRuleIndex {
    exact: HashMap<Box<str>, usize>,
    suffix: HashMap<Box<str>, usize>,
    /// Only duplicate names need a list. Its key is the first rule position.
    repeats: HashMap<usize, Vec<usize>>,
    other: Vec<usize>,
}

impl DomainRuleIndex {
    fn build(rules: &[CompiledRule]) -> Option<Self> {
        const MIN_INDEXED_RULES: usize = 64;
        if rules.iter().filter(|rule| matches!(
            rule.matcher, CompiledMatcher::Domain(_) | CompiledMatcher::DomainSuffix(_)
        )).take(MIN_INDEXED_RULES).count() < MIN_INDEXED_RULES {
            return None;
        }
        let mut index = Self::default();
        for (position, rule) in rules.iter().enumerate() {
            let (map, name) = match &rule.matcher {
                CompiledMatcher::Domain(name) => (&mut index.exact, name),
                CompiledMatcher::DomainSuffix(name) => (&mut index.suffix, name),
                _ => {
                    index.other.push(position);
                    continue;
                }
            };
            match map.entry(name.as_str().into()) {
                Entry::Vacant(entry) => {
                    entry.insert(position);
                }
                Entry::Occupied(entry) => index.repeats.entry(*entry.get()).or_default().push(position),
            }
        }
        Some(index)
    }

    fn first_match(&self, host: &str, start: usize) -> Option<usize> {
        let next = |&first: &usize| {
            if first >= start {
                return Some(first);
            }
            let positions = self.repeats.get(&first)?;
            positions.get(positions.partition_point(|position| *position < start)).copied()
        };
        let exact = self.exact.get(host).and_then(next);
        let suffixes = std::iter::once(host)
            .chain(host.match_indices('.').map(|(dot, _)| &host[dot + 1..]));
        exact.into_iter()
            .chain(suffixes.filter_map(|suffix| self.suffix.get(suffix).and_then(next)))
            .min()
    }
}

impl RuleSet {
    /// Compile `config` against already-prepared providers.
    pub fn compile(config: &Config, providers: Arc<RuleProviders>) -> Result<Arc<Self>, ConfigError> {
        let sniffer_filters = config.sniffer.compile_filters(&providers)?;
        Self::compile_with_filters(&config.rules, &config.sub_rules, providers, sniffer_filters)
    }

    pub(crate) fn compile_rules(
        source: &[Rule],
        sub: &BTreeMap<String, Vec<Rule>>,
        providers: Arc<RuleProviders>,
    ) -> Result<Arc<Self>, ConfigError> {
        Self::compile_with_filters(source, sub, providers, SnifferFilters::default())
    }

    fn compile_with_filters(
        source: &[Rule],
        sub: &BTreeMap<String, Vec<Rule>>,
        providers: Arc<RuleProviders>,
        sniffer_filters: SnifferFilters,
    ) -> Result<Arc<Self>, ConfigError> {
        let geodata = &providers.geodata;
        let slots = providers.slots();
        let mut sub_rules = BTreeMap::new();
        for (name, rules) in sub {
            let mut compiled = Vec::with_capacity(rules.len());
            for rule in rules {
                compiled.push(compile_rule(rule, geodata, &slots)?);
            }
            sub_rules.insert(name.clone(), compiled);
        }
        let mut rules = Vec::with_capacity(source.len());
        for rule in source {
            rules.push(compile_rule(rule, geodata, &slots)?);
        }
        let hit_stats = (0..rules.len()).map(|_| RuleHitStat::default()).collect();
        Ok(Arc::new(RuleSet {
            domains: DomainRuleIndex::build(&rules),
            rules,
            hit_stats,
            sub_rules,
            providers,
            sniffer_filters,
        }))
    }

    pub(crate) fn matches_provider_domain(&self, slot: &RuleProviderSlot, host: &str) -> bool {
        let snapshot = slot.snapshot();
        match snapshot.compiled.behavior {
            RuleBehavior::Domain => snapshot.compiled.matches_domain(host),
            RuleBehavior::IpCidr => false,
            RuleBehavior::Classical => self.matches_classical_filter(&snapshot.compiled, host, None),
        }
    }

    pub(crate) fn matches_provider_ip(&self, slot: &RuleProviderSlot, ip: IpAddr) -> bool {
        let snapshot = slot.snapshot();
        match snapshot.compiled.behavior {
            RuleBehavior::Domain => false,
            RuleBehavior::IpCidr => snapshot.compiled.matches_ip(ip),
            RuleBehavior::Classical => self.matches_classical_filter(&snapshot.compiled, "", Some(ip)),
        }
    }

    fn matches_classical_filter(&self, compiled: &CompiledRuleSet, host: &str, ip: Option<IpAddr>) -> bool {
        // MatchDomain and MatchIp supply one field. Mihomo's other metadata
        // defaults are TCP/HTTP, with no DNS or process lookup helper.
        static EMPTY_INBOUND: std::sync::OnceLock<Arc<str>> = std::sync::OnceLock::new();
        let mut target = Target::new("", ip)
            .with_network(NetworkKind::Tcp)
            .with_inbound(0, InType::Http);
        target.host = host.to_ascii_lowercase();
        target.in_name = Some(EMPTY_INBOUND.get_or_init(|| "".into()).clone());
        let mut state = ResolveState {
            groups: None,
            ip: None,
            resolved: true,
            find_process: false,
            selected: None,
        };
        matches!(compiled.matches_state(&target, &mut state, self, false, false), Outcome::Yes)
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Record one live hit for the top-level rule at `index`. Out-of-bounds
    /// indices (including `usize::MAX` fallthrough) are ignored.
    pub fn record_hit(&self, index: usize) {
        let Some(stat) = self.hit_stats.get(index) else {
            return;
        };
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
        stat.last_hit_ms.store(now_ms, Ordering::Relaxed);
        stat.hits.fetch_add(1, Ordering::Release);
    }

    /// Read the current lock-free hit count and last hit timestamp (epoch ms)
    /// for the top-level rule at `index`.
    pub fn hit_stat(&self, index: usize) -> RuleHitSnapshot {
        let Some(stat) = self.hit_stats.get(index) else {
            return RuleHitSnapshot::default();
        };
        let hit_count = stat.hits.load(Ordering::Acquire);
        if hit_count == 0 {
            return RuleHitSnapshot::default();
        }
        let last_hit_ms = stat.last_hit_ms.load(Ordering::Relaxed);
        RuleHitSnapshot {
            hit_count,
            last_hit_ms,
        }
    }

    pub fn provider_count(&self) -> usize {
        self.providers.rule_provider_count()
    }

    /// The built-in fallthrough used when no rule matches: DIRECT.
    pub fn fallthrough_match() -> RuleMatch {
        RuleMatch {
            rule: Rule {
                matcher: Matcher::Match,
                action: Action::Direct,
                no_resolve: false,
            },
            index: usize::MAX,
            action: Action::Direct,
        }
    }

    /// First matching rule wins; without `MATCH`, built-in DIRECT. This entry
    /// never resolves a name (the caller provides `target.ip` when known), so
    /// diagnostics and tests keep the pre-DNS behaviour.
    pub fn evaluate(&self, target: &Target) -> RuleMatch {
        self.evaluate_preview(target, None)
    }

    pub(crate) fn evaluate_preview(&self, target: &Target, groups: Option<&GroupRegistry>) -> RuleMatch {
        let input = MatchInput { ip: target.ip, resolved: true };
        let mut start = 0;
        while let MatchStep::Matched(found) = self.evaluate_with_process(target, input, start, false, groups) {
            if !groups.is_some_and(|groups| groups.rule_group_selects_pass(found.action, target, &Protocol::Pass)) {
                return found;
            }
            start = found.index + 1;
        }
        Self::fallthrough_match()
    }

    /// Evaluate from `start`. An IP-based rule whose `no-resolve` flag is unset
    /// stops the pass with [`MatchStep::NeedResolve`] when the destination is a
    /// name and no address is known yet; the caller resolves and calls again
    /// with the same `start` and `resolved: true`.
    pub fn evaluate_step(&self, target: &Target, input: MatchInput, start: usize) -> MatchStep {
        self.evaluate_with_process(target, input, start, false, None)
    }

    pub(crate) fn evaluate_with_process(
        &self, target: &Target, input: MatchInput, mut start: usize,
        find_process: bool, groups: Option<&GroupRegistry>,
    ) -> MatchStep {
        loop {
            match self.scan_rules(target, input, start, find_process, groups) {
                MatchStep::Matched(found) if found.action == Action::Pass => start = found.index + 1,
                step => return step,
            }
        }
    }

    fn scan_rules(
        &self, target: &Target, input: MatchInput, start: usize,
        find_process: bool, groups: Option<&GroupRegistry>,
    ) -> MatchStep {
        let mut state = ResolveState {
            groups,
            ip: input.ip,
            resolved: input.resolved,
            find_process,
            selected: None,
        };
        let special_rules = target
            .special_rules
            .as_deref()
            .and_then(|name| self.sub_rules.get(name));
        let rules = special_rules.unwrap_or(&self.rules);
        let (domain_match, mut other) = match self.domains.as_ref().filter(|_| special_rules.is_none()) {
            Some(index) => (
                index.first_match(target.rule_host(), start),
                Some(index.other[index.other.partition_point(|position| *position < start)..].iter().copied()),
            ),
            None => (None, None),
        };
        let mut sequential = start..rules.len();
        let candidates = std::iter::from_fn(|| match &mut other {
            Some(other) => other.next(),
            None => sequential.next(),
        })
        .take_while(|position| domain_match.is_none_or(|domain| *position < domain))
        .chain(domain_match);
        for index in candidates {
            let rule = &rules[index];
            match rule.matches_state(target, &mut state, self, true) {
                Outcome::Resolve => return MatchStep::NeedResolve,
                Outcome::Process => return MatchStep::NeedProcess,
                Outcome::Yes => {
                    // `SUB-RULE` may choose a different outbound than its own
                    // action; the matching pass records it in the state.
                    let action = state.selected.take().unwrap_or(rule.source.action);
                    let mut source = rule.source.clone();
                    source.action = action;
                    return MatchStep::Matched(RuleMatch {
                        rule: source,
                        index,
                        action,
                    });
                }
                Outcome::No => {}
            }
        }
        MatchStep::Fallthrough
    }

    fn match_sub_rules(
        &self,
        name: &str,
        target: &Target,
        state: &mut ResolveState,
        depth: usize,
    ) -> Result<Option<Action>, Outcome> {
        if depth > 32 {
            // The loader rejects cycles; the bound only protects a bug.
            return Ok(None);
        }
        let Some(rules) = self.sub_rules.get(name) else {
            return Ok(None);
        };
        for rule in rules {
            match rule.matches_state(target, state, self, true) {
                pending @ (Outcome::Resolve | Outcome::Process) => return Err(pending),
                Outcome::Yes => {
                    let action = state.selected.take().unwrap_or(rule.source.action);
                    if action != Action::PassRule && !state.groups.is_some_and(|groups| {
                        groups.rule_group_selects_pass(action, target, &Protocol::PassRule)
                    }) {
                        return Ok(Some(action));
                    }
                }
                Outcome::No => {}
            }
        }
        Ok(None)
    }
}

impl CompiledRule {
    fn matches_state(
        &self,
        target: &Target,
        state: &mut ResolveState,
        set: &RuleSet,
        outer_allow: bool,
    ) -> Outcome {
        let allow = outer_allow && !self.source.no_resolve;
        match &self.matcher {
            CompiledMatcher::SubRule { gate, name } => {
                match gate.matches_state(target, state, set, allow) {
                    Outcome::No => Outcome::No,
                    pending @ (Outcome::Resolve | Outcome::Process) => pending,
                    Outcome::Yes => match set.match_sub_rules(name, target, state, 0) {
                        Ok(Some(action)) => {
                            state.selected = Some(action);
                            Outcome::Yes
                        }
                        Ok(None) => Outcome::No,
                        Err(pending) => pending,
                    },
                }
            }
            matcher => matcher.matches_state(target, state, set, allow),
        }
    }
}

/// `true`/`false` as an [`Outcome`] without a resolution request.
fn flag(value: bool) -> Outcome {
    if value {
        Outcome::Yes
    } else {
        Outcome::No
    }
}

fn resolve_ip(
    target: &Target,
    state: &mut ResolveState,
    source: bool,
    allow: bool,
) -> Result<Option<IpAddr>, ()> {
    if source {
        return Ok(target.source_ip);
    }
    if let Some(ip) = target.ip {
        return Ok(Some(ip));
    }
    if let Some(ip) = state.ip {
        return Ok(Some(ip));
    }
    if state.resolved {
        return Ok(None);
    }
    if !allow || target.host.is_empty() {
        return Ok(None);
    }
    // The engine resolves and re-evaluates; `state` is rebuilt from the
    // returned `MatchInput`, so a failed resolution is remembered there.
    Err(())
}

impl CompiledMatcher {
    fn matches_state(
        &self,
        target: &Target,
        state: &mut ResolveState,
        set: &RuleSet,
        allow_resolve: bool,
    ) -> Outcome {
        let hit = match self {
            CompiledMatcher::Domain(value) => target.rule_host() == value,
            CompiledMatcher::DomainSuffix(value) => {
                let host = target.rule_host();
                host == value || host.strip_suffix(value).is_some_and(|prefix| prefix.ends_with('.'))
            }
            CompiledMatcher::DomainKeyword(value) => target.rule_host().contains(value),
            CompiledMatcher::DomainRegex(regex) => regex.is_match(target.rule_host()),
            CompiledMatcher::DomainWildcard(pattern) => wildcard_match(pattern, target.rule_host()),
            CompiledMatcher::GeoSite(matcher) => matcher.domain(target.rule_host()),
            CompiledMatcher::GeoIp { matcher, source } => {
                let ip = match resolve_ip(target, state, *source, allow_resolve) {
                    Ok(ip) => ip,
                    Err(()) => return Outcome::Resolve,
                };
                ip.is_some_and(|ip| matcher.matches(ip))
            }
            CompiledMatcher::IpAsn {
                asn,
                source,
                db,
            } => {
                let ip = match resolve_ip(target, state, *source, allow_resolve) {
                    Ok(ip) => ip,
                    Err(()) => return Outcome::Resolve,
                };
                let Some(ip) = ip else {
                    return Outcome::No;
                };
                db.matches_asn(ip, asn)
            }
            CompiledMatcher::IpCidr { net, source } => {
                let ip = match resolve_ip(target, state, *source, allow_resolve) {
                    Ok(ip) => ip,
                    Err(()) => return Outcome::Resolve,
                };
                ip.is_some_and(|ip| net.contains(ip))
            }
            CompiledMatcher::IpSuffix { net, source } => {
                let ip = match resolve_ip(target, state, *source, allow_resolve) {
                    Ok(ip) => ip,
                    Err(()) => return Outcome::Resolve,
                };
                ip.is_some_and(|ip| ip_suffix_matches(net, ip))
            }
            CompiledMatcher::Port { kind, ranges } => {
                let port = match kind {
                    PortKind::Dst => target.port,
                    PortKind::Src => target.source_port,
                    PortKind::In => target.in_port,
                };
                ranges.is_empty()
                    || ranges
                        .iter()
                        .any(|(start, end)| (*start..=*end).contains(&port))
            }
            CompiledMatcher::Dscp(mask) => *mask & (1 << target.dscp.min(63)) != 0,
            CompiledMatcher::Uid(ranges) => {
                if state.find_process {
                    return Outcome::Process;
                }
                target.uid.is_some_and(|uid| {
                    uid != 0 && ranges.iter().any(|&(start, end)| (start..=end).contains(&uid))
                })
            }
            CompiledMatcher::Network(network) => target.network == Some(*network),
            CompiledMatcher::InType(types) => target
                .in_type
                .is_some_and(|kind| types.contains(&kind)
                    || (matches!(kind, InType::Socks4 | InType::Socks5) && types.contains(&InType::Socks))),
            CompiledMatcher::InName(names) => names.iter().any(|name| name == target.inbound_name()),
            CompiledMatcher::InUser(users) => target.in_user.as_ref()
                .is_some_and(|user| users.contains(user)),
            CompiledMatcher::RematchName(names) => target.rematch_name.as_deref()
                .is_some_and(|name| names.iter().any(|candidate| candidate == name)),
            CompiledMatcher::Process {
                kind,
                pattern,
            } => {
                if state.find_process { return Outcome::Process; }
                let value = match kind {
                    ProcessKind::Name => target.process_name.as_deref(),
                    ProcessKind::Path => target.process_path.as_deref(),
                }.unwrap_or_default();
                match pattern {
                    ProcessPattern::Exact(pattern) => value.eq_ignore_ascii_case(pattern),
                    ProcessPattern::Regex(regex) => regex.is_match(value),
                }
            }
            CompiledMatcher::ProcessWildcard { kind, pattern } => {
                if state.find_process { return Outcome::Process; }
                let value = match kind {
                    ProcessKind::Name => target.process_name.as_deref(),
                    ProcessKind::Path => target.process_path.as_deref(),
                }.unwrap_or_default();
                // Pinned `rules/common/process.go` lowercases both sides and
                // uses `component/wildcard`.
                wildcard_match(
                    &pattern.to_ascii_lowercase(),
                    &value.to_ascii_lowercase(),
                )
            }
            CompiledMatcher::RuleSet { name, source } => {
                let Some(slot) = set.providers.rule_provider(name) else {
                    return Outcome::No;
                };
                let snapshot = slot.snapshot();
                if *source {
                    // Mihomo swaps source and destination for `src` rule sets
                    // and disables resolution (helper.ResolveIP = nil); the
                    // rule host is unchanged.
                    let swapped = Target {
                        ip: target.source_ip,
                        port: target.source_port,
                        source_ip: target.ip,
                        source_port: target.port,
                        ..target.clone()
                    };
                    return snapshot.compiled.matches_state(
                        &swapped,
                        state,
                        set,
                        false,
                        false,
                    );
                }
                return snapshot.compiled.matches_state(
                    target,
                    state,
                    set,
                    allow_resolve,
                    false,
                );
            }
            CompiledMatcher::And(rules) => {
                for rule in rules {
                    match rule.matches_state(target, state, set, allow_resolve) {
                        Outcome::Yes => {}
                        Outcome::No => return Outcome::No,
                        pending @ (Outcome::Resolve | Outcome::Process) => return pending,
                    }
                }
                return Outcome::Yes;
            }
            CompiledMatcher::Or(rules) => {
                for rule in rules {
                    match rule.matches_state(target, state, set, allow_resolve) {
                        Outcome::Yes => return Outcome::Yes,
                        Outcome::No => {}
                        pending @ (Outcome::Resolve | Outcome::Process) => return pending,
                    }
                }
                return Outcome::No;
            }
            CompiledMatcher::Not(rule) => {
                return match rule.matches_state(target, state, set, allow_resolve) {
                    Outcome::Yes => Outcome::No,
                    Outcome::No => Outcome::Yes,
                    pending @ (Outcome::Resolve | Outcome::Process) => pending,
                };
            }
            CompiledMatcher::Match => true,
            // SUB-RULE is resolved by `CompiledRule::matches_state`.
            CompiledMatcher::SubRule { .. } => false,
        };
        flag(hit)
    }
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    // Same semantics as the pinned `component/wildcard`: `*` is any run
    // (including empty), `?` exactly one byte, everything else literal.
    let pattern = pattern.as_bytes();
    let value = value.as_bytes();
    let (mut p, mut v) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            mark = v;
            p += 1;
        } else if let Some(star) = star {
            p = star + 1;
            mark += 1;
            v = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

/// IP-SUFFIX compares the trailing bits of the pattern with the address.
fn ip_suffix_matches(net: &crate::config::ipnet_like::IpNet, ip: IpAddr) -> bool {
    let (pattern, value, width) = match (net.network(), ip) {
        (IpAddr::V4(pattern), IpAddr::V4(value)) => (
            u128::from(u32::from(pattern)),
            u128::from(u32::from(value)),
            32u32,
        ),
        (IpAddr::V6(pattern), IpAddr::V6(value)) => (u128::from(pattern), u128::from(value), 128u32),
        _ => return false,
    };
    let bits = u32::from(net.prefix());
    if bits == 0 {
        return true;
    }
    let mask = if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    (pattern & mask) == (value & mask) && width >= bits
}

fn compile_rule(
    rule: &Rule,
    geodata: &Arc<LiveGeodata>,
    slots: &BTreeMap<String, Arc<RuleProviderSlot>>,
) -> Result<CompiledRule, ConfigError> {
    compile_rule_with_geo(rule, &mut |selector| geodata.bind(selector), slots)
}

fn compile_rule_with_geo(
    rule: &Rule,
    bind: &mut impl FnMut(Selector) -> Result<GeoMatch, ConfigError>,
    slots: &BTreeMap<String, Arc<RuleProviderSlot>>,
) -> Result<CompiledRule, ConfigError> {
    Ok(CompiledRule {
        source: rule.clone(),
        matcher: compile_matcher(&rule.matcher, bind, slots)?,
    })
}

fn compile_matcher(
    matcher: &Matcher,
    bind: &mut impl FnMut(Selector) -> Result<GeoMatch, ConfigError>,
    slots: &BTreeMap<String, Arc<RuleProviderSlot>>,
) -> Result<CompiledMatcher, ConfigError> {
    Ok(match matcher {
        Matcher::Domain(value) => CompiledMatcher::Domain(value.clone()),
        Matcher::DomainSuffix(value) => CompiledMatcher::DomainSuffix(value.clone()),
        Matcher::DomainKeyword(value) => CompiledMatcher::DomainKeyword(value.clone()),
        Matcher::DomainRegex(pattern) => CompiledMatcher::DomainRegex(RuleRegex::compile(pattern)?),
        Matcher::DomainWildcard(pattern) => CompiledMatcher::DomainWildcard(pattern.clone()),
        Matcher::GeoSite(value) => CompiledMatcher::GeoSite(bind(Selector::Site(value.clone()))?),
        Matcher::GeoIp { country, source, .. } => CompiledMatcher::GeoIp {
            matcher: bind(Selector::Country(country.clone()))?,
            source: *source,
        },
        Matcher::IpAsn { asn, source, .. } => {
            let db = bind(Selector::Asn)?;
            CompiledMatcher::IpAsn {
                asn: asn.clone(),
                source: *source,
                db,
            }
        }
        Matcher::IpCidr { net, source, .. } => CompiledMatcher::IpCidr {
            net: *net,
            source: *source,
        },
        Matcher::IpSuffix { net, source, .. } => CompiledMatcher::IpSuffix {
            net: *net,
            source: *source,
        },
        Matcher::Port { kind, ranges } => CompiledMatcher::Port {
            kind: *kind,
            ranges: ranges.clone(),
        },
        Matcher::Dscp { ranges, .. } => {
            let mut mask = if ranges.is_empty() { u64::MAX } else { 0 };
            for &(start, end) in ranges {
                for value in start..=end {
                    mask |= 1 << value;
                }
            }
            CompiledMatcher::Dscp(mask)
        }
        Matcher::Uid { ranges, .. } => CompiledMatcher::Uid(ranges.clone()),
        Matcher::Network(network) => CompiledMatcher::Network(*network),
        Matcher::InType(types) => CompiledMatcher::InType(types.clone()),
        Matcher::InName(payload) => CompiledMatcher::InName(payload.split('/').map(|value| value.trim().to_owned()).collect()),
        Matcher::InUser(payload) => CompiledMatcher::InUser(payload.split('/').map(|value| value.trim().to_owned()).collect()),
        Matcher::RematchName(payload) => CompiledMatcher::RematchName(payload.split('/').map(|value| value.trim().to_owned()).collect()),
        Matcher::Process {
            kind,
            pattern,
            regex,
        } => CompiledMatcher::Process {
            kind: *kind,
            pattern: if *regex {
                ProcessPattern::Regex(RuleRegex::compile(pattern)?)
            } else {
                ProcessPattern::Exact(pattern.clone())
            },
        },
        Matcher::ProcessWildcard { kind, pattern } => CompiledMatcher::ProcessWildcard {
            kind: *kind,
            pattern: pattern.clone(),
        },
        Matcher::RuleSet { name, source, .. } => {
            if !slots.contains_key(name) {
                return Err(ConfigError::ConfigFailed(format!(
                    "RULE-SET references undefined rule-provider '{name}'"
                )));
            }
            CompiledMatcher::RuleSet {
                name: name.clone(),
                source: *source,
            }
        }
        Matcher::SubRule { gate, name } => CompiledMatcher::SubRule {
            gate: Box::new(compile_rule_with_geo(gate, bind, slots)?),
            name: name.clone(),
        },
        Matcher::And(rules) => CompiledMatcher::And(
            rules
                .iter()
                .map(|rule| compile_rule_with_geo(rule, bind, slots))
                .collect::<Result<_, _>>()?,
        ),
        Matcher::Or(rules) => CompiledMatcher::Or(
            rules
                .iter()
                .map(|rule| compile_rule_with_geo(rule, bind, slots))
                .collect::<Result<_, _>>()?,
        ),
        Matcher::Not(rule) => {
            CompiledMatcher::Not(Box::new(compile_rule_with_geo(rule, bind, slots)?))
        }
        Matcher::Match => CompiledMatcher::Match,
    })
}

/// Compile a rule-provider payload into its matcher. Domain/IP payloads are
/// inserted directly; classical payloads are parsed as target-less rules.
pub(crate) fn compile_provider_payload(
    name: &str,
    behavior: crate::config::RuleBehavior,
    payload: &ProviderPayload,
    mut bind: impl FnMut(Selector) -> Result<GeoMatch, ConfigError>,
    slots: &BTreeMap<String, Arc<RuleProviderSlot>>,
) -> Result<CompiledRuleSet, ConfigError> {
    let mut domain = DomainSet::default();
    let mut cidr = Vec::new();
    let mut classical = Vec::new();
    match behavior {
        crate::config::RuleBehavior::Domain => {
            for entry in &payload.entries {
                if entry.contains('/') {
                    // Mihomo skips an invalid domain in a domain provider with
                    // a warning; a slash is never a valid domain label.
                    continue;
                }
                domain.insert(DomainPattern::parse(entry));
            }
        }
        crate::config::RuleBehavior::IpCidr => {
            for entry in &payload.entries {
                if let Ok(net) = entry.parse::<crate::config::ipnet_like::IpNet>() {
                    cidr.push(net);
                }
            }
        }
        crate::config::RuleBehavior::Classical => {
            classical.reserve_exact(payload.entries.len());
            let names = slots.keys().cloned().collect::<std::collections::BTreeSet<_>>();
            for entry in &payload.entries {
                let rule = parse_provider_rule(name, entry, &names)?;
                classical.push(compile_rule_with_geo(&rule, &mut bind, slots)?);
            }
        }
    }
    let count = match behavior {
        crate::config::RuleBehavior::Domain => domain.len(),
        crate::config::RuleBehavior::IpCidr => cidr.len(),
        crate::config::RuleBehavior::Classical => {
            payload.indexed.as_ref().map_or(classical.len(), |index| index.count)
        }
    };
    Ok(CompiledRuleSet {
        behavior,
        domain,
        count: payload.mrs.as_ref().map_or(count, |mrs| mrs.count),
        cidr,
        classical,
        indexed: payload.indexed.clone(),
        mrs: payload.mrs.clone(),
    })
}

pub(crate) fn parse_provider_rule(
    name: &str,
    entry: &str,
    providers: &std::collections::BTreeSet<String>,
) -> Result<Rule, ConfigError> {
    let rule = crate::config::parse_rule_without_target_in(entry, providers).map_err(|error| {
        ConfigError::Unsupported(format!("rule-provider '{name}' entry {entry:?}: {error}"))
    })?;
    if matches!(rule.matcher, Matcher::Match) {
        return Err(ConfigError::Unsupported(format!(
            "rule-provider '{name}' entry {entry:?}: MATCH is not allowed in a classical rule-provider"
        )));
    }
    Ok(rule)
}

/// Provider state held behind an `RwLock`; an update swaps the `Arc` and the
/// previous snapshot stays alive until every session holding it drops.
#[derive(Debug)]
pub struct RuleProviderSnapshot {
    pub generation: u64,
    pub payload: ProviderPayload,
    pub compiled: Arc<CompiledRuleSet>,
    /// When this generation was read (pinned `Provider.UpdatedAt`).
    pub updated_at: std::time::SystemTime,
}

/// One rule provider slot addressed by `RULE-SET`.
#[derive(Debug)]
pub struct RuleProviderSlot {
    pub name: String,
    pub config: crate::config::RuleProviderConfig,
    state: RwLock<Arc<RuleProviderSnapshot>>,
}

impl RuleProviderSlot {
    pub(crate) fn new(
        name: String,
        config: crate::config::RuleProviderConfig,
        snapshot: RuleProviderSnapshot,
    ) -> Arc<Self> {
        Arc::new(RuleProviderSlot {
            name,
            config,
            state: RwLock::new(Arc::new(snapshot)),
        })
    }

    pub fn snapshot(&self) -> Arc<RuleProviderSnapshot> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn replace(&self, snapshot: RuleProviderSnapshot) -> Arc<RuleProviderSnapshot> {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let old = std::mem::replace(&mut *state, Arc::new(snapshot));
        old
    }

    /// Swaps in a new snapshot and returns the generation it was stamped with.
    /// The `+1` happens under the write lock so two concurrent updates of the
    /// same provider cannot both derive the same generation.
    pub(crate) fn replace_next(&self, mut snapshot: RuleProviderSnapshot) -> u64 {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let generation = state.generation + 1;
        snapshot.generation = generation;
        *state = Arc::new(snapshot);
        generation
    }
}

#[cfg(test)]
mod hit_stat_tests {
    use super::*;
    use crate::config::load_config;

    fn compile_sample(yaml: &str) -> Arc<RuleSet> {
        let loaded = load_config(yaml, "hit-stat-test.yaml").unwrap();
        let dir = std::env::temp_dir();
        let tls = Arc::new(crate::outbound::tls::ClientTls::new(&[]));
        let prepared = crate::provider::prepare(&loaded.config, &dir, &tls).unwrap();
        let providers = crate::provider::finish(
            &loaded.config,
            prepared,
            Arc::new(crate::geodata::Geodata::default()),
            &dir,
            tls,
        )
        .unwrap();
        RuleSet::compile(&loaded.config, providers).unwrap()
    }

    #[test]
    fn hit_stat_layout_is_compact_and_zero_initialized() {
        assert_eq!(std::mem::size_of::<RuleHitStat>(), 16);
        let rules = compile_sample(
            "rules:\n  - DOMAIN,a.example,DIRECT\n  - DOMAIN,b.example,REJECT\n  - MATCH,DIRECT\n",
        );
        assert_eq!(rules.rule_count(), 3);
        for index in 0..rules.rule_count() {
            assert_eq!(rules.hit_stat(index), RuleHitSnapshot::default());
        }
        // Out-of-bounds and fallthrough sentinel must not panic or mutate valid rules.
        rules.record_hit(usize::MAX);
        rules.record_hit(99);
        assert_eq!(rules.hit_stat(usize::MAX), RuleHitSnapshot::default());
        assert_eq!(rules.hit_stat(0), RuleHitSnapshot::default());
    }

    #[test]
    fn preview_evaluation_does_not_increment_hit_stats() {
        let rules = compile_sample(
            "rules:\n  - DOMAIN,a.example,DIRECT\n  - MATCH,DIRECT\n",
        );
        let target = Target::new("a.example", None);
        let found = rules.evaluate(&target);
        assert_eq!(found.index, 0);
        let step = rules.evaluate_step(&target, MatchInput::default(), 0);
        assert!(matches!(step, MatchStep::Matched(m) if m.index == 0));
        assert_eq!(rules.hit_stat(0), RuleHitSnapshot::default());
        assert_eq!(rules.hit_stat(1), RuleHitSnapshot::default());
    }

    #[test]
    fn concurrent_record_hit_is_exact_and_sets_timestamp() {
        let rules = compile_sample(
            "rules:\n  - DOMAIN,a.example,DIRECT\n  - DOMAIN,b.example,REJECT\n",
        );
        let threads = 8usize;
        let per_thread = 2_000u64;
        std::thread::scope(|scope| {
            for t in 0..threads {
                let rules = Arc::clone(&rules);
                scope.spawn(move || {
                    for i in 0..per_thread {
                        rules.record_hit(0);
                        if (i as usize + t) % 2 == 0 {
                            rules.record_hit(1);
                        }
                    }
                });
            }
        });
        let first = rules.hit_stat(0);
        let second = rules.hit_stat(1);
        assert_eq!(first.hit_count, threads as u64 * per_thread);
        assert!(first.last_hit_ms > 0);
        assert_eq!(second.hit_count, threads as u64 * per_thread / 2);
        assert!(second.last_hit_ms > 0);
    }
}
