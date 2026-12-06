//! Configuration/network fences and bounded diagnostics for attempts which
//! ended before there was an open connection. No destination or error payload
//! is retained here.
use super::*;
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_EVENTS: usize = 48;

// Each row is bound to the actual edges used for a route. Stable labels
// identify a configuration slot; its fact includes its current semantics.
pub(super) type Fact = [u8; 16];
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub(crate) struct Membership(BTreeMap<Fact, Fact>);

pub(super) fn digest(parts: std::fmt::Arguments<'_>) -> Fact {
    use sha2::{Digest, Sha256};
    use std::fmt::{self, Write};
    struct Sink(Sha256);
    impl Write for Sink {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.0.update(s.as_bytes());
            Ok(())
        }
    }
    let mut writer = Sink(Sha256::new());
    writer.write_fmt(parts).unwrap();
    writer.0.finalize()[..16].try_into().unwrap()
}

impl Membership {
    fn add(&mut self, slot: Fact, details: std::fmt::Arguments<'_>) {
        self.0
            .insert(slot, digest(format_args!("{slot:?} {details}")));
    }
    pub(super) fn retain_matching(&mut self, next: &Self) {
        self.0.retain(|slot, fact| next.0.get(slot) == Some(fact));
    }
    pub(super) fn facts(&self) -> impl Iterator<Item = &Fact> {
        self.0.values()
    }
    pub(super) fn signature(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        for fact in self.0.values() {
            hash.update(fact);
        }
        hash.finalize().into()
    }
    pub(super) fn route(
        &self,
        group: &str,
        path: &[String],
        leaf: &str,
        source: &MemberSource,
    ) -> Option<Vec<Fact>> {
        let mut group = group;
        let mut facts = Vec::new();
        for next in path {
            facts.push(*self.0.get(&digest(format_args!("group {group:?}")))?);
            facts.push(
                *self
                    .0
                    .get(&digest(format_args!("edge {group:?} {next:?}")))?,
            );
            group = next;
        }
        facts.push(*self.0.get(&digest(format_args!("group {group:?}")))?);
        facts.push(
            *self
                .0
                .get(&digest(format_args!("leaf {group:?} {source:?} {leaf:?}")))?,
        );
        Some(facts)
    }
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SmartEvent {
    group: String,
    member: String,
    reason: &'static str,
    phase: &'static str,
    time_ms: u64,
    count: u32,
}

#[derive(Default)]
pub(super) struct SmartEvents(Mutex<VecDeque<SmartEvent>>);

fn label(name: &str) -> String {
    if name.contains("://") || name.contains('@') {
        return "…".into();
    }
    name.chars().filter(|c| !c.is_control()).take(128).collect()
}

impl GroupRegistry {
    pub(crate) fn record_smart_event(
        &self,
        group: &str,
        member: &str,
        reason: &'static str,
        phase: &'static str,
    ) {
        if self.smart_retired.load(Ordering::Acquire) {
            return;
        }
        let mut events = self
            .smart_events
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let group = label(group);
        let member = label(member);
        let time_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if let Some(last) = events.back_mut() {
            if last.group == group
                && last.member == member
                && last.reason == reason
                && last.phase == phase
            {
                last.time_ms = time_ms;
                last.count = last.count.saturating_add(1);
                return;
            }
        }
        if events.len() == MAX_EVENTS {
            events.pop_front();
        }
        events.push_back(SmartEvent {
            group,
            member,
            reason,
            phase,
            time_ms,
            count: 1,
        });
    }

    pub(crate) fn smart_events(&self) -> Vec<SmartEvent> {
        let unavailable = self
            .smart
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .storage_unavailable();
        let mut events: Vec<_> = self
            .smart_events
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .rev()
            .cloned()
            .collect();
        if unavailable
            && !events
                .iter()
                .any(|event| event.reason == "history_unavailable")
        {
            events.truncate(MAX_EVENTS - 1);
            events.push(SmartEvent {
                group: String::new(),
                member: String::new(),
                reason: "history_unavailable",
                phase: "storage",
                time_ms: 0,
                count: 1,
            });
        }
        events
    }

    pub(crate) fn record_candidate_event(
        &self,
        route: &DialCandidate,
        reason: &'static str,
        phase: &'static str,
    ) {
        if let Some(token) = route.smart.first() {
            let state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
            if self.current_smart_flow(route) && state.current_epoch(route) {
                self.record_smart_event(&token.group, &route.leaf, reason, phase);
            }
        }
    }

    pub(crate) fn has_smart(&self) -> bool {
        self.groups.iter().any(|g| g.def.kind == GroupKind::Smart)
    }

    pub(crate) fn attach_smart_history(&self, dir: &std::path::Path, profile: &str) {
        let result = if self.has_smart() {
            let members = Arc::new(self.smart_membership());
            self.smart
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .attach_catalog(dir, profile, members)
        } else {
            SmartState::discard_inactive_history(dir, profile)
        };
        if result.is_err() {
            self.record_smart_event("", "", "history_unavailable", "storage");
        }
    }

    /// Old sessions may keep the registry alive indefinitely after reload.
    /// Retire it under the same lock used to issue and validate feedback.
    pub(crate) fn retire_smart(&self) {
        let mut state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
        if self.smart_retired.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut retired = std::mem::take(&mut *state);
        drop(state);
        if let Err(error) = retired.detach_history() {
            tracing::warn!(%error, "could not persist Smart history on retirement");
        }
    }

    pub(crate) fn transfer_smart_to(&self, next: &Self) {
        let mut state = {
            let mut old = self.smart.lock().unwrap_or_else(|p| p.into_inner());
            self.smart_retired.store(true, Ordering::Release);
            std::mem::take(&mut *old)
        };
        // Retired feedback can now finish without waiting for storage recovery
        // in the replacement registry, which is still private to reload.
        let before = self.smart_membership();
        let after = next.smart_membership();
        let persisted = if before != after {
            state.replace_catalog(&before, Arc::new(after))
        } else {
            state.reconcile_history().map(|_| ())
        };
        if persisted.is_err() {
            next.record_smart_event("", "", "history_unavailable", "storage");
        }
        state.fence_tokens();
        *next.smart.lock().unwrap_or_else(|p| p.into_inner()) = state;
    }

    pub(crate) fn checkpoint_smart(&self) -> std::io::Result<()> {
        let mut state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
        let result = state.checkpoint_history();
        if result.is_err() {
            self.record_smart_event("", "", "history_unavailable", "storage");
        }
        result
    }

    pub(crate) fn clear_smart(&self) -> std::io::Result<()> {
        let mut state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
        let result = state.clear_history();
        self.smart_events
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        if result.is_err() {
            self.record_smart_event("", "", "history_unavailable", "storage");
        }
        result
    }

    pub(crate) fn smart_network_online(&self) -> bool {
        self.smart_online.load(Ordering::Acquire)
    }

    pub(crate) fn resume_smart_network(&self) {
        self.host_sleeping.store(false, Ordering::Release);
        // A wake on the same path can preserve an existing UDP call. Bound
        // observation age without assigning another socket to its flow.
        let mut state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
        state.fence_tokens();
        drop(state);
        if self.smart_network_online() {
            self.wake_health_scheduler(false);
        }
    }

    pub(crate) fn set_smart_network(&self, online: bool) {
        {
            let mut state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
            if self.smart_retired.load(Ordering::Acquire) {
                return;
            }
            self.smart_online.store(online, Ordering::Release);
            self.smart_flow_generation.fetch_add(1, Ordering::AcqRel);
            if state.reset_network_history().is_err() {
                self.record_smart_event("", "", "history_unavailable", "storage");
            }
        }
        self.wake_health_scheduler(true);
    }

    pub(crate) fn inherit_smart_network(&self, previous: &Self) {
        self.host_sleeping.store(
            previous.host_sleeping.load(Ordering::Acquire),
            Ordering::Release,
        );
        self.smart_online
            .store(previous.smart_network_online(), Ordering::Release);
    }

    /// Only slow lifecycle paths compute this digest. Include the actual
    /// eligible leaves and recursive dialer identities, but no live probes,
    /// controller reads or transient generation numbers.
    pub(crate) fn smart_membership(&self) -> Membership {
        let mut pending: BTreeSet<_> = self
            .groups
            .iter()
            .enumerate()
            .filter(|(_, g)| g.def.kind == GroupKind::Smart)
            .map(|(i, _)| i)
            .collect();
        let mut seen = BTreeSet::new();
        let mut dialers = BTreeMap::new();
        let mut catalog = Membership::default();
        while let Some(pos) = pending.pop_first() {
            if !seen.insert(pos) {
                continue;
            }
            let def = &self.groups[pos].def;
            let name = &def.name;
            catalog.add(
                digest(format_args!("group {name:?}")),
                format_args!("{:?} {}", def.kind, def.disable_udp),
            );
            for m in self.member_snapshot(pos).iter() {
                let slot = digest(format_args!("leaf {name:?} {:?} {:?}", m.source, m.name));
                let origin = match &m.source {
                    MemberSource::Provider(source) => self
                        .providers
                        .proxy_provider(source)
                        .map(|slot| &slot.config.vehicle),
                    _ => None,
                };
                match &m.reference {
                    MemberRef::Builtin(b) => catalog.add(slot, format_args!("{b:?}")),
                    MemberRef::Group(i) => {
                        catalog.add(
                            digest(format_args!("edge {name:?} {:?}", m.name)),
                            format_args!("nested"),
                        );
                        pending.insert(*i);
                    }
                    MemberRef::Proxy(p) => {
                        let via = p.dialer_proxy().map(|v| {
                            *dialers
                                .entry(v.to_owned())
                                .or_insert_with(|| self.dialer_signature(v))
                        });
                        catalog.add(slot, format_args!("{origin:?} {p:?} {via:?}"));
                    }
                }
            }
        }
        catalog
    }

    /// A proxy can name a changing group as its dialer. That choice is made
    /// below Smart, so all eligible legs of that specific dialer matter. A
    /// separate dialer (or a sibling exit) does not change this identity.
    fn dialer_signature(&self, root: &str) -> Fact {
        let mut pending = vec![root.to_owned()];
        let mut seen = BTreeSet::new();
        let mut facts = BTreeSet::new();
        while let Some(name) = pending.pop() {
            if !seen.insert(name.clone()) {
                continue;
            }
            if let Some(i) = self.inline_position(&name) {
                let p = &self.inline[i];
                facts.insert(digest(format_args!("inline {name:?} {p:?}")));
                if let Some(v) = p.dialer_proxy() {
                    pending.push(v.to_owned());
                }
            } else if let Some(&i) = self.index.get(&name) {
                let def = &self.groups[i].def;
                facts.insert(digest(format_args!(
                    "group {name:?} {:?} {}",
                    def.kind, def.disable_udp
                )));
                for m in self.member_snapshot(i).iter() {
                    let origin = match &m.source {
                        MemberSource::Provider(src) => self
                            .providers
                            .proxy_provider(src)
                            .map(|s| &s.config.vehicle),
                        _ => None,
                    };
                    match &m.reference {
                        MemberRef::Builtin(b) => {
                            facts.insert(digest(format_args!(
                                "builtin {name:?} {:?} {b:?}",
                                m.name
                            )));
                        }
                        MemberRef::Group(j) => {
                            facts.insert(digest(format_args!("edge {name:?} {:?}", m.name)));
                            pending.push(self.groups[*j].def.name.clone());
                        }
                        MemberRef::Proxy(p) => {
                            facts.insert(digest(format_args!(
                                "leaf {name:?} {:?} {origin:?} {p:?}",
                                m.source
                            )));
                            if let Some(v) = p.dialer_proxy() {
                                pending.push(v.to_owned());
                            }
                        }
                    }
                }
            }
        }
        digest(format_args!("{facts:?}"))
    }

    pub(crate) fn smart_members_changed(&self, before: Membership) {
        let after = self.smart_membership();
        if before == after {
            return;
        }
        let mut state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
        if !self.smart_retired.load(Ordering::Acquire)
            && state.replace_catalog(&before, Arc::new(after)).is_err()
        {
            self.record_smart_event("", "", "history_unavailable", "storage");
        }
    }
}
