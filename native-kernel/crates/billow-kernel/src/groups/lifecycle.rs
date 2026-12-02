//! Configuration/network fences and bounded diagnostics for attempts which
//! ended before there was an open connection. No destination or error payload
//! is retained here.
use super::*;
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_EVENTS: usize = 48;

pub(crate) struct Membership(BTreeSet<[u8; 32]>);

impl Membership {
    fn add(&mut self, identity: std::fmt::Arguments<'_>) {
        use sha2::{Digest, Sha256};
        use std::fmt::{self, Write};
        struct Writer(Sha256);
        impl Write for Writer {
            fn write_str(&mut self, value: &str) -> fmt::Result {
                self.0.update(value.as_bytes());
                Ok(())
            }
        }
        let mut digest = Writer(Sha256::new());
        digest.write_fmt(identity).unwrap();
        self.0.insert(digest.0.finalize().into());
    }

    fn signature(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        for part in &self.0 {
            hash.update(part);
        }
        hash.finalize().into()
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
            let members = self.smart_membership().signature();
            self.smart
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .attach_history(dir, profile, members)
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
        if state.detach_history().is_err() {
            tracing::warn!("could not flush Smart history on retirement");
        }
    }

    pub(crate) fn transfer_smart_to(&self, next: &Self) {
        let mut state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
        self.smart_retired.store(true, Ordering::Release);
        let before = self.smart_membership();
        let after = next.smart_membership();
        if before.0 != after.0
            && state
                .replace_membership(after.signature(), !before.0.is_subset(&after.0))
                .is_err()
        {
            next.record_smart_event("", "", "history_unavailable", "storage");
        }
        state.fence_tokens();
        *next.smart.lock().unwrap_or_else(|p| p.into_inner()) = std::mem::take(&mut *state);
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
            self.wake_health_scheduler();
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
        self.wake_health_scheduler();
    }

    pub(crate) fn inherit_smart_network(&self, previous: &Self) {
        self.host_sleeping.store(previous.host_sleeping.load(Ordering::Acquire), Ordering::Release);
        self.smart_online
            .store(previous.smart_network_online(), Ordering::Release);
    }

    /// Only slow lifecycle paths compute this digest. Include the actual
    /// eligible leaves and recursive dialer identities, but no live probes,
    /// controller reads or transient generation numbers.
    pub(crate) fn smart_membership(&self) -> Membership {
        let mut group_names = BTreeSet::new();
        let mut proxies = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for g in &self.groups {
            if g.def.kind == GroupKind::Smart {
                group_names.insert(g.def.name.as_str());
            }
        }
        let mut catalog = Membership(BTreeSet::new());
        while let Some(name) = group_names.pop_first() {
            if !seen.insert(name) {
                continue;
            }
            let pos = self.index[name];
            let def = &self.groups[pos].def;
            catalog.add(format_args!(
                "group {name:?} {:?} {}",
                def.kind, def.disable_udp
            ));
            for m in self.members(pos) {
                let origin = match &m.source {
                    MemberSource::Provider(source) => self
                        .providers
                        .proxy_provider(source)
                        .map(|slot| &slot.config.vehicle),
                    _ => None,
                };
                match m.reference {
                    MemberRef::Builtin(b) => catalog.add(format_args!(
                        "builtin {name:?} {:?} {:?} {b:?}",
                        m.source, m.name
                    )),
                    MemberRef::Group(i) => {
                        catalog.add(format_args!("nested {name:?} {:?}", m.name));
                        group_names.insert(&self.groups[i].def.name);
                    }
                    MemberRef::Proxy(p) => {
                        catalog.add(format_args!(
                            "leaf {name:?} {:?} {origin:?} {p:?}",
                            m.source
                        ));
                        let mut via = p.dialer_proxy();
                        while let Some(via_name) = via {
                            if let Some(&i) = self.inline_index.get(via_name) {
                                if !proxies.insert(i) {
                                    break;
                                }
                                let hop = &self.inline[i];
                                catalog.add(format_args!("dialer {hop:?}"));
                                via = hop.dialer_proxy();
                            } else {
                                if let Some(&i) = self.index.get(via_name) {
                                    group_names.insert(&self.groups[i].def.name);
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        catalog
    }

    pub(crate) fn smart_members_changed(&self, before: Membership) {
        let after = self.smart_membership();
        if before.0 == after.0 {
            return;
        }
        let mut state = self.smart.lock().unwrap_or_else(|p| p.into_inner());
        if !self.smart_retired.load(Ordering::Acquire)
            && state
                .replace_membership(after.signature(), !before.0.is_subset(&after.0))
                .is_err()
        {
            self.record_smart_event("", "", "history_unavailable", "storage");
        }
    }
}
