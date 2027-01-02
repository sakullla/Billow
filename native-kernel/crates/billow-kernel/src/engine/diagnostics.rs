//! Bounded 512-entry connection diagnostic ring buffer and Exit Guard
//! circuit-breaker registry (R9, R10).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::process::{LineageNode, MatchOrigin};
use crate::rules::Target;

use super::OpenConnection;

/// Fixed upper bound on retained connection diagnostic events (R10).
pub const MAX_DIAGNOSTIC_EVENTS: usize = 512;
/// Automatically expire diagnostic events older than 5 minutes so stale
/// anomalies from already-closed connections never accumulate forever.
pub const DIAGNOSTIC_EVENT_TTL_MS: u64 = 5 * 60 * 1000;

/// Structured diagnostic attribution codes emitted by the kernel (R10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCode {
    QuicFallback,
    UdpUnsupported,
    Ipv6Blocked,
    DnsFailClosed,
    KillSwitchBlocked,
    KernelOffline,
    ExitGuardBlocked,
    TargetMissing,
    UnmatchedDirect,
    RuleBlocked,
}

impl DiagnosticCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QuicFallback => "quic_fallback",
            Self::UdpUnsupported => "udp_unsupported",
            Self::Ipv6Blocked => "ipv6_blocked",
            Self::DnsFailClosed => "dns_fail_closed",
            Self::KillSwitchBlocked => "kill_switch_blocked",
            Self::KernelOffline => "kernel_offline",
            Self::ExitGuardBlocked => "exit_guard_blocked",
            Self::TargetMissing => "target_missing",
            Self::UnmatchedDirect => "unmatched_direct",
            Self::RuleBlocked => "rule_blocked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "quic_fallback" => Some(Self::QuicFallback),
            "udp_unsupported" => Some(Self::UdpUnsupported),
            "ipv6_blocked" => Some(Self::Ipv6Blocked),
            "dns_fail_closed" => Some(Self::DnsFailClosed),
            "kill_switch_blocked" => Some(Self::KillSwitchBlocked),
            "kernel_offline" => Some(Self::KernelOffline),
            "exit_guard_blocked" => Some(Self::ExitGuardBlocked),
            "target_missing" => Some(Self::TargetMissing),
            "unmatched_direct" => Some(Self::UnmatchedDirect),
            "rule_blocked" => Some(Self::RuleBlocked),
            _ => None,
        }
    }
}

/// One structured connection anomaly / fallback / block event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDiagnosticEvent {
    pub id: u64,
    pub timestamp_ms: u64,
    pub diagnostic_code: DiagnosticCode,
    pub network: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sniff_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_ip: Option<String>,
    pub destination_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    pub source_port: u16,
    pub inbound_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split_lane_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub rule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_origin: Option<MatchOrigin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lineage_chain: Vec<LineageNode>,
    pub detail: String,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Thread-safe bounded ring buffer retaining up to [`MAX_DIAGNOSTIC_EVENTS`]
/// recent diagnostic events.
pub struct DiagnosticsBuffer {
    next_id: AtomicU64,
    events: Mutex<VecDeque<ConnectionDiagnosticEvent>>,
}

impl Default for DiagnosticsBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl DiagnosticsBuffer {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            events: Mutex::new(VecDeque::with_capacity(MAX_DIAGNOSTIC_EVENTS)),
        }
    }

    fn prune_expired_locked(guard: &mut VecDeque<ConnectionDiagnosticEvent>, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(DIAGNOSTIC_EVENT_TTL_MS);
        guard.retain(|ev| ev.timestamp_ms >= cutoff);
    }

    fn same_dedup_key(a: &ConnectionDiagnosticEvent, b: &ConnectionDiagnosticEvent) -> bool {
        a.diagnostic_code == b.diagnostic_code
            && a.network == b.network
            && a.destination_port == b.destination_port
            && a.host.eq_ignore_ascii_case(&b.host)
            && a.destination_ip == b.destination_ip
            && a.inbound_name == b.inbound_name
            && a.process_name == b.process_name
    }

    pub fn push(&self, mut event: ConnectionDiagnosticEvent) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        event.id = id;
        let now = now_unix_ms();
        if event.timestamp_ms == 0 {
            event.timestamp_ms = now;
        }
        let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut guard, now.max(event.timestamp_ms));
        if let Some(pos) = guard.iter().position(|existing| Self::same_dedup_key(existing, &event)) {
            guard.remove(pos);
        }
        if guard.len() >= MAX_DIAGNOSTIC_EVENTS {
            guard.pop_front();
        }
        guard.push_back(event);
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_target(
        &self,
        code: DiagnosticCode,
        target: &Target,
        rule: impl Into<String>,
        target_name: Option<String>,
        detail: impl Into<String>,
    ) -> u64 {
        let (session_id, lineage_chain) = match &target.process_lineage {
            Some(lineage) => (lineage.session_id.clone(), lineage.chain.clone()),
            None => (None, Vec::new()),
        };
        let event = ConnectionDiagnosticEvent {
            id: 0,
            timestamp_ms: now_unix_ms(),
            diagnostic_code: code,
            network: target
                .network
                .map(|n| n.as_str().to_string())
                .unwrap_or_else(|| "tcp".to_string()),
            host: target.host.clone(),
            sniff_host: target.sniffed_host.clone(),
            destination_ip: target.ip.map(|ip| ip.to_string()),
            destination_port: target.port,
            source_ip: target.source_ip.map(|ip| ip.to_string()),
            source_port: target.source_port,
            inbound_name: target.inbound_name().to_string(),
            process_name: target.process_name.clone(),
            process_path: target.process_path.clone(),
            pid: target.process_pid,
            rule_id: target.app_rule_id.clone(),
            split_lane_id: target.app_split_lane_id.clone(),
            session_id,
            rule: rule.into(),
            target: target_name,
            match_origin: target.app_match_origin,
            lineage_chain,
            detail: detail.into(),
        };
        self.push(event)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_packet(
        &self,
        code: DiagnosticCode,
        network: &str,
        source: std::net::SocketAddr,
        destination: std::net::SocketAddr,
        inbound_name: &str,
        detail: impl Into<String>,
    ) -> u64 {
        let event = ConnectionDiagnosticEvent {
            id: 0,
            timestamp_ms: now_unix_ms(),
            diagnostic_code: code,
            network: network.to_string(),
            host: String::new(),
            sniff_host: None,
            destination_ip: Some(destination.ip().to_string()),
            destination_port: destination.port(),
            source_ip: Some(source.ip().to_string()),
            source_port: source.port(),
            inbound_name: inbound_name.to_string(),
            process_name: None,
            process_path: None,
            pid: None,
            rule_id: None,
            split_lane_id: None,
            session_id: None,
            rule: String::new(),
            target: None,
            match_origin: None,
            lineage_chain: Vec::new(),
            detail: detail.into(),
        };
        self.push(event)
    }

    /// Snapshot events (newest first), optionally filtered by diagnostic code,
    /// process name substring, or inbound name.
    pub fn snapshot(
        &self,
        limit: Option<usize>,
        code_filter: Option<DiagnosticCode>,
        process_filter: Option<&str>,
        inbound_filter: Option<&str>,
    ) -> Vec<ConnectionDiagnosticEvent> {
        let limit = limit.unwrap_or(MAX_DIAGNOSTIC_EVENTS).min(MAX_DIAGNOSTIC_EVENTS);
        let proc_lower = process_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let inbound_trimmed = inbound_filter.map(str::trim).filter(|s| !s.is_empty());

        let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut guard, now_unix_ms());
        guard
            .iter()
            .rev()
            .filter(|ev| {
                if let Some(code) = code_filter {
                    if ev.diagnostic_code != code {
                        return false;
                    }
                }
                if let Some(proc_q) = proc_lower.as_deref() {
                    let matched = ev
                        .process_name
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(proc_q))
                        || ev
                            .process_path
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(proc_q));
                    if !matched {
                        return false;
                    }
                }
                if let Some(in_q) = inbound_trimmed {
                    if !ev.inbound_name.eq_ignore_ascii_case(in_q) {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut guard, now_unix_ms());
        guard.len()
    }

    pub fn clear(&self) {
        self.events.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

// ---------------------------------------------------------------------------
// Exit Guard Circuit Breaker Registry (POST/DELETE /billow/circuit-break)
// ---------------------------------------------------------------------------

/// One active kernel-level circuit breaker installed via `POST /billow/circuit-break`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CircuitBreakerEntry {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(
        default,
        alias = "rule_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub rule_id: Option<String>,
    #[serde(
        default,
        alias = "inbound_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub inbound_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default = "now_unix_ms")]
    pub created_at_ms: u64,
}

impl CircuitBreakerEntry {
    pub fn derived_id(
        group: Option<&str>,
        rule_id: Option<&str>,
        inbound_name: Option<&str>,
    ) -> String {
        let mut parts = Vec::with_capacity(3);
        if let Some(g) = group {
            parts.push(format!("group:{g}"));
        }
        if let Some(r) = rule_id {
            parts.push(format!("rule:{r}"));
        }
        if let Some(i) = inbound_name {
            parts.push(format!("inbound:{i}"));
        }
        parts.join("|")
    }

    /// Check whether this breaker blocks a flow with the given attributes.
    /// Every non-None dimension on the breaker must match (allowing scoped
    /// breakers like "rule X on group Y" as well as single-dimension breakers).
    pub fn matches_flow(
        &self,
        inbound_name: &str,
        rule_id: Option<&str>,
        chains: &[String],
    ) -> bool {
        if self.group.is_none() && self.rule_id.is_none() && self.inbound_name.is_none() {
            return false;
        }
        if let Some(expected_in) = self.inbound_name.as_deref() {
            if !inbound_name.eq_ignore_ascii_case(expected_in) {
                return false;
            }
        }
        if let Some(expected_rule) = self.rule_id.as_deref() {
            if rule_id != Some(expected_rule) {
                return false;
            }
        }
        if let Some(expected_group) = self.group.as_deref() {
            if !chains.iter().any(|c| c == expected_group) {
                return false;
            }
        }
        true
    }

    pub(crate) fn matches_connection(&self, conn: &OpenConnection) -> bool {
        self.matches_flow(&conn.inbound_name, conn.app_rule_id.as_deref(), &conn.chains)
    }
}

/// Thread-safe registry of active Exit Guard circuit breakers.
#[derive(Default)]
pub struct CircuitBreakerRegistry {
    entries: Mutex<BTreeMap<String, CircuitBreakerEntry>>,
}

impl CircuitBreakerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trip(&self, entry: CircuitBreakerEntry) -> CircuitBreakerEntry {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(entry.id.clone(), entry.clone());
        entry
    }

    pub fn remove_by_id(&self, id: &str) -> Option<CircuitBreakerEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
    }

    /// Clear breakers matching the provided optional filters. If all filters are
    /// `None`, clears all active breakers.
    pub fn clear_matching(
        &self,
        id: Option<&str>,
        group: Option<&str>,
        rule_id: Option<&str>,
        inbound_name: Option<&str>,
    ) -> usize {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if id.is_none() && group.is_none() && rule_id.is_none() && inbound_name.is_none() {
            let n = guard.len();
            guard.clear();
            return n;
        }
        let before = guard.len();
        guard.retain(|_, entry| {
            let match_id = id.is_none_or(|v| entry.id == v);
            let match_group = group.is_none_or(|v| entry.group.as_deref() == Some(v));
            let match_rule = rule_id.is_none_or(|v| entry.rule_id.as_deref() == Some(v));
            let match_inbound = inbound_name
                .is_none_or(|v| entry.inbound_name.as_deref().is_some_and(|i| i.eq_ignore_ascii_case(v)));
            !(match_id && match_group && match_rule && match_inbound)
        });
        before - guard.len()
    }

    pub fn list(&self) -> Vec<CircuitBreakerEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Find the first active circuit breaker blocking this flow.
    pub fn matching_breaker(
        &self,
        inbound_name: &str,
        rule_id: Option<&str>,
        chains: &[String],
    ) -> Option<CircuitBreakerEntry> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return None;
        }
        guard
            .values()
            .find(|entry| entry.matches_flow(inbound_name, rule_id, chains))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_ring_buffer_caps_at_512_and_filters() {
        let buf = DiagnosticsBuffer::new();
        for i in 0..600u64 {
            let mut target = Target::new(&format!("h{i}.example.com"), None).with_port(443);
            target.process_name = Some(if i % 2 == 0 { "cursor.exe" } else { "curl.exe" }.into());
            target.in_name = Some(if i % 3 == 0 { "WSL 代理" } else { "DEFAULT-TUN" }.into());
            let code = if i % 2 == 0 {
                DiagnosticCode::QuicFallback
            } else {
                DiagnosticCode::Ipv6Blocked
            };
            buf.record_target(code, &target, "test", None, format!("event-{i}"));
        }
        assert_eq!(buf.len(), MAX_DIAGNOSTIC_EVENTS);
        let all = buf.snapshot(None, None, None, None);
        assert_eq!(all.len(), 512);
        // Newest event first (id 600 -> 89).
        assert_eq!(all.first().unwrap().id, 600);
        assert_eq!(all.last().unwrap().id, 89);

        let quic_wsl = buf.snapshot(
            Some(10),
            Some(DiagnosticCode::QuicFallback),
            Some("cursor"),
            Some("WSL 代理"),
        );
        assert_eq!(quic_wsl.len(), 10);
        assert!(quic_wsl.iter().all(|e| {
            e.diagnostic_code == DiagnosticCode::QuicFallback
                && e.inbound_name == "WSL 代理"
                && e.process_name.as_deref() == Some("cursor.exe")
        }));
    }

    #[test]
    fn diagnostics_buffer_deduplicates_repeats_and_prunes_expired_events() {
        let buf = DiagnosticsBuffer::new();
        let target = Target::new("dup.example.com", None).with_port(443);
        for i in 0..5 {
            buf.record_target(
                DiagnosticCode::UdpUnsupported,
                &target,
                "MATCH",
                Some("Proxy".into()),
                format!("attempt-{i}"),
            );
        }
        let snap = buf.snapshot(None, None, None, None);
        assert_eq!(snap.len(), 1, "repeated anomalies for the same target must collapse");
        assert_eq!(snap[0].detail, "attempt-4");

        // Push an already-expired historical event and verify snapshot prunes it.
        let stale_ts = now_unix_ms().saturating_sub(DIAGNOSTIC_EVENT_TTL_MS + 10_000);
        buf.push(ConnectionDiagnosticEvent {
            id: 0,
            timestamp_ms: stale_ts,
            diagnostic_code: DiagnosticCode::DnsFailClosed,
            network: "udp".into(),
            host: "stale.example.com".into(),
            sniff_host: None,
            destination_ip: None,
            destination_port: 53,
            source_ip: None,
            source_port: 0,
            inbound_name: "DEFAULT-TUN".into(),
            process_name: None,
            process_path: None,
            pid: None,
            rule_id: None,
            split_lane_id: None,
            session_id: None,
            rule: String::new(),
            target: None,
            match_origin: None,
            lineage_chain: Vec::new(),
            detail: "expired".into(),
        });
        let after = buf.snapshot(None, None, None, None);
        assert!(
            after.iter().all(|e| e.host != "stale.example.com"),
            "expired diagnostic events must be pruned automatically"
        );
    }

    #[test]
    fn circuit_breaker_trips_matches_and_clears_by_scope() {
        let reg = CircuitBreakerRegistry::new();
        let entry = reg.trip(CircuitBreakerEntry {
            id: CircuitBreakerEntry::derived_id(Some("JP"), None, None),
            group: Some("JP".into()),
            rule_id: None,
            inbound_name: None,
            reason: Some("country_mismatch".into()),
            created_at_ms: 1,
        });
        assert_eq!(entry.id, "group:JP");
        assert!(reg
            .matching_breaker("DEFAULT-TUN", None, &["jp-1".into(), "JP".into()])
            .is_some());
        assert!(reg
            .matching_breaker("DEFAULT-TUN", None, &["us-1".into(), "US".into()])
            .is_none());

        reg.trip(CircuitBreakerEntry {
            id: "rule:cursor".into(),
            group: None,
            rule_id: Some("cursor".into()),
            inbound_name: None,
            reason: None,
            created_at_ms: 2,
        });
        assert!(reg
            .matching_breaker("DEFAULT-TUN", Some("cursor"), &[])
            .is_some());
        assert_eq!(reg.clear_matching(None, Some("JP"), None, None), 1);
        assert_eq!(reg.list().len(), 1);
        assert_eq!(reg.clear_matching(None, None, None, None), 1);
        assert!(reg.is_empty());
    }
}
