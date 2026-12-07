//! Establish a single upstream TCP stream for either inbound, before either
//! caller receives or writes any application bytes. Candidate attempts own
//! only transport state and are dropped on cancellation or when a peer wins.
use std::io;
use std::net::IpAddr;
#[cfg(feature = "device-vpn")]
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::engine::{direct_stream, SessionContext};
use crate::groups::{DialCandidate, DialPlan, GroupRegistry, Selected, SmartObservation};
use crate::outbound::{self, BoxStream, DialError, DialSetup, LocalHopStage, LocalHopTrace};

const MAX_COOLING_BACKUP_WAIT: Duration = Duration::from_millis(500);
const COLD_BACKUP_WAIT: Duration = Duration::from_millis(750);
const URL_TEST_RECOVERY_WAIT: Duration = Duration::from_millis(250);

/// The snapshot clone and the stream share only a phase byte. Both the winner
/// and the reason are immutable for the lifetime of this application flow.
#[derive(Clone, Debug)]
pub(crate) struct FlowDecision {
    group: Arc<str>,
    member: Arc<str>,
    reason: &'static str,
    phase: Arc<AtomicU8>,
}

impl FlowDecision {
    pub(crate) fn for_candidate(candidate: &DialCandidate, backup: bool) -> Option<Self> {
        let token = candidate.smart.first()?;
        Some(Self {
            group: token.group.clone(),
            member: Arc::from(candidate.leaf.as_str()),
            reason: if backup {
                "backup"
            } else {
                token.decision_reason()
            },
            phase: Arc::new(AtomicU8::new(0)),
        })
    }

    pub(crate) fn first_response(&self) {
        self.phase.store(1, Ordering::Relaxed);
    }

    pub(crate) fn udp_sent(&self) {
        self.phase.store(6, Ordering::Relaxed);
    }

    pub(crate) fn udp_progress(&self) {
        self.phase.store(3, Ordering::Relaxed);
    }

    pub(crate) fn udp_silence(&self) {
        self.phase.store(4, Ordering::Relaxed);
    }

    pub(crate) fn udp_failed(&self) {
        self.phase.store(5, Ordering::Relaxed);
    }

    fn transfer(&self) {
        self.phase.store(2, Ordering::Relaxed);
    }
}

impl Serialize for FlowDecision {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut obj = serializer.serialize_struct("SmartDecision", 4)?;
        obj.serialize_field("group", self.group.as_ref())?;
        obj.serialize_field("member", self.member.as_ref())?;
        obj.serialize_field("reason", self.reason)?;
        let phase = match self.phase.load(Ordering::Relaxed) {
            0 => "ready",
            1 => "first_downstream",
            3 => "bidirectional",
            4 => "unanswered",
            5 => "transport_failed",
            6 => "sent",
            _ => "transfer",
        };
        obj.serialize_field("phase", phase)?;
        obj.end()
    }
}

pub(crate) struct OpenedTcp {
    pub stream: BoxStream,
    pub supports_half_close: bool,
    pub chains: Vec<String>,
    pub outbound: String,
    pub smart_decision: Option<FlowDecision>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum TcpDialFailure {
    #[error("{label}: {source}")]
    Direct { label: String, source: DialError },
    #[error("{label}: {source}")]
    Proxy { label: String, source: DialError },
    #[error("{0}")]
    Other(String),
}

impl TcpDialFailure {
    fn phase(&self) -> &'static str {
        match self {
            Self::Proxy { source, .. } | Self::Direct { source, .. } => match source {
                DialError::Resolve { .. } | DialError::DirectResolveTimeout(_) => "dns_failed",
                DialError::Handshake { .. } => "handshake_failed",
                _ => "transport_failed",
            },
            Self::Other(_) => "dial",
        }
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn is_lan_echo_refusal(&self, dst: SocketAddr) -> bool {
        let local = match dst.ip().to_canonical() {
            IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        };
        dst.port() == 7
            && local
            && matches!(
                self, Self::Direct { source: DialError::Connect { addr, source }, .. }
                    if source.kind() == io::ErrorKind::ConnectionRefused
                        && addr.parse::<SocketAddr>().ok().as_ref() == Some(&dst)
            )
    }
}

struct Connection {
    stream: BoxStream,
    supports_half_close: bool,
    setup: DialSetup,
    outbound: String,
    dialer: Option<Box<ObservedDialer>>,
}

struct ObservedDialer {
    candidate: DialCandidate,
    promote: bool,
}

pub(crate) fn dialer_endpoint_failure(error: &DialError, proxy: &crate::proxies::Proxy, stage: LocalHopStage) -> Option<SmartObservation> {
    if matches!(stage, LocalHopStage::Ready(_)) {
        return None;
    }
    let (server, port) = proxy.server();
    match error {
        DialError::Connect { .. } if matches!(proxy.protocol, crate::proxies::Protocol::Direct) => {
            Some(SmartObservation::TargetFailure)
        }
        DialError::Connect { addr, .. }
            if addr.parse::<std::net::SocketAddr>().is_ok_and(|addr| {
                port == addr.port() && server.parse::<IpAddr>()
                    .map_or(true, |ip| ip.to_canonical() == addr.ip().to_canonical())
            }) => Some(SmartObservation::ProxyFailure),
        DialError::Resolve { host, .. } if host.eq_ignore_ascii_case(server) => {
            Some(SmartObservation::TargetFailure)
        }
        DialError::Handshake { .. } if matches!(stage, LocalHopStage::Failed) => {
            Some(SmartObservation::TargetFailure)
        }
        _ => None,
    }
}

async fn dial_proxy_hops(
    session: &SessionContext,
    hops: &[Arc<crate::proxies::Proxy>],
    target: &outbound::Target,
    deadline: Instant,
    trace: Option<&Arc<LocalHopTrace>>,
) -> Result<outbound::Dialed, DialError> {
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return Err(DialError::Timeout(timeout));
    }
    let chain: Vec<_> = hops.iter().map(Arc::as_ref).collect();
    let dial = outbound::dial_chain_for(&chain, target, timeout, &session.runtime.tls, outbound::TcpDestination::Client);
    let dial = outbound::with_dial_timeout(timeout, async {
        if matches!(chain[0].protocol, crate::proxies::Protocol::Dns) {
            return Ok(outbound::dial_dns(session.dns_provider()));
        }
        match &session.runtime.dns {
            Some(dns) => outbound::with_proxy_dns(dns.clone(), dial).await,
            None => dial.await,
        }
    });
    match trace {
        Some(trace) => outbound::LOCAL_HOP_TRACE.scope(trace.clone(), dial).await?,
        None => dial.await?,
    }
}

type HopResult = Result<outbound::Dialed, DialError>;

async fn dial_smart_hop(
    session: &SessionContext,
    hops: &[Arc<crate::proxies::Proxy>],
    target: &outbound::Target,
    deadline: Instant,
    route: &DialCandidate,
    trace: Option<&Arc<LocalHopTrace>>,
) -> (HopResult, bool) {
    let result = dial_proxy_hops(session, hops, target, deadline, trace).await;
    let Some(trace) = trace else { return (result, false) };
    let stage = trace.stage();
    let groups = &session.runtime.groups;
    if let LocalHopStage::Ready(Some(elapsed)) = stage {
        groups.observe_smart(route, SmartObservation::DialReady(elapsed));
    }
    let observation = result.as_ref().err().and_then(|error| {
        dialer_endpoint_failure(error, hops.last()?, stage)
    });
    if let Some(observation) = observation {
        groups.observe_smart(route, observation);
    }
    (result, observation.is_some())
}

fn hedge_wake(primary: &DialCandidate, backup: &DialCandidate, started: Instant, deadline: Instant) -> Instant {
    if backup.recovers_url_test() {
        return (started + URL_TEST_RECOVERY_WAIT).min(deadline);
    }
    let half_budget = deadline.saturating_duration_since(started) / 2;
    let cooldown = backup.smart.iter()
        .map(|token| token.cooldown_remaining)
        .max()
        .unwrap_or_default()
        .min(MAX_COOLING_BACKUP_WAIT.min(half_budget));
    // On a cold path give the primary time for a multi-round-trip handshake
    // and leave part of the original deadline for one spare if it stalls.
    let wait = primary.smart.iter()
        .filter_map(|token| token.dial_baseline)
        .max()
        .map_or(COLD_BACKUP_WAIT.min(half_budget), |baseline| {
            baseline.saturating_mul(2).max(Duration::from_millis(50))
        });
    (started + wait.max(cooldown)).min(deadline)
}

async fn dial_via_smart_hop(
    session: &SessionContext,
    hops: &[Arc<crate::proxies::Proxy>],
    selection: &crate::groups::SmartDialer,
    target: &outbound::Target,
    deadline: Instant,
    allow_backup: bool,
) -> (HopResult, Option<Vec<Arc<crate::proxies::Proxy>>>) {
    let trace = LocalHopTrace::new(hops.last().expect("Smart hop is the last hop"));
    let primary = dial_smart_hop(session, hops, target, deadline, &selection.primary, Some(&trace));
    let Some(backup) = selection.backup.as_ref().filter(|_| allow_backup) else {
        return (primary.await.0, None);
    };
    tokio::pin!(primary);
    let hedge = async {
        let started = trace.wait_for_start().await;
        tokio::time::sleep_until(hedge_wake(&selection.primary, backup, started, deadline)).await;
    };
    let failure = tokio::select! {
        biased;
        (result, failed_hop) = &mut primary => {
            if !failed_hop { return (result, None); }
            Some(result)
        }
        _ = hedge => {
            // The last hop may already be ready while an upper hop waits.
            if !matches!(trace.stage(), LocalHopStage::Dialing) {
                return (primary.await.0, None);
            }
            None
        }
    };
    let groups = &session.runtime.groups;
    let spare = (Instant::now() < deadline).then(|| {
        let permits = groups.try_smart_backup(backup)?;
        let chain = groups.backup_proxy_chain(hops, selection, backup).ok()?;
        Some((chain, permits))
    }).flatten();
    let Some((alternate, _permits)) = spare else {
        return (match failure { Some(result) => result, None => primary.await.0 }, None);
    };
    let alternate_trace = match &backup.selected {
        Selected::Proxy { proxy, .. } if alternate.last().is_some_and(|hop| Arc::ptr_eq(hop, proxy)) => {
            Some(LocalHopTrace::new(proxy))
        }
        _ => None,
    };
    let (result, used_alternate) = {
        let alternate_dial = dial_smart_hop(session, &alternate, target, deadline, backup, alternate_trace.as_ref());
        if failure.is_some() {
            (alternate_dial.await.0, true)
        } else {
            tokio::pin!(alternate_dial);
            tokio::select! {
                biased;
                (result, _) = &mut primary => match result {
                    Ok(_) => (result, false),
                    Err(_) => (alternate_dial.await.0, true),
                },
                (result, _) = &mut alternate_dial => match result {
                    Ok(_) => (result, true),
                    Err(_) => (primary.await.0, false),
                },
            }
        }
    };
    (result, used_alternate.then_some(alternate))
}

async fn open(
    session: &SessionContext,
    route: &DialCandidate,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
    deadline: Instant,
    allow_dialer_backup: bool,
) -> Result<Connection, TcpDialFailure> {
    let start = Instant::now();
    let timeout = deadline.saturating_duration_since(start);
    if timeout.is_zero() {
        return Err(TcpDialFailure::Other("dial deadline exceeded".into()));
    }
    let groups = &session.runtime.groups;
    let target = outbound::Target {
        host: if host.is_empty() {
            ip.map(|a| a.to_string()).unwrap_or_default()
        } else {
            host.to_owned()
        },
        port,
    };
    let result = match &route.selected {
        Selected::Direct => {
            match outbound::with_dial_timeout(timeout, direct_stream(session, host, ip, port)).await
            {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    let peer = tcp
                        .peer_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|_| "?".into());
                    Ok(Connection {
                        stream: Box::new(tcp),
                        supports_half_close: true,
                        setup: DialSetup::Fresh,
                        outbound: format!("DIRECT {peer}"),
                        dialer: None,
                    })
                }
                Ok(Err(error)) | Err(error) => Err(TcpDialFailure::Direct {
                    label: format!("DIRECT {}", target.authority()),
                    source: error,
                }),
            }
        }
        Selected::Proxy { proxy, .. } => {
            let (mut hops, mut dialer) = groups.tcp_proxy_chain(proxy).map_err(|e| {
                groups.note_dial_failure(&route.path, &e.to_string());
                TcpDialFailure::Other(e.to_string())
            })?;
            let (result, alternate) = if let Some(selection) = dialer.as_ref() {
                // Ordinary routes do not carry two layered dial futures.
                Box::pin(dial_via_smart_hop(
                    session, &hops, selection, &target, deadline, allow_dialer_backup,
                )).await
            } else {
                (dial_proxy_hops(session, &hops, &target, deadline, None).await, None)
            };
            let promoted_dialer = alternate.is_some();
            if let Some(alternate) = alternate {
                hops = alternate;
                let selection = dialer.as_mut().expect("alternate selected by Smart dialer");
                selection.primary = selection.backup.take().expect("resolved backup chain");
            }
            match result {
                Ok(dialed) => {
                    let chain = hops
                        .iter()
                        .map(|p| p.name.as_str())
                        .collect::<Vec<_>>()
                        .join("->");
                    Ok(Connection {
                        stream: dialed.stream,
                        supports_half_close: outbound::chain_supports_half_close(&hops),
                        setup: dialed.setup,
                        outbound: format!(
                            "proxy={} type={} server={} chain={chain} setup={:?}",
                            proxy.name,
                            proxy.type_name(),
                            dialed.server,
                            dialed.setup
                        ),
                        dialer: dialer.map(|selection| Box::new(ObservedDialer {
                            candidate: selection.primary,
                            promote: promoted_dialer,
                        })),
                    })
                }
                Err(error) => {
                    if !route.smart.is_empty() {
                        // A TCP refusal connecting to the proxy server is node
                        // evidence. Its own rejection of a CONNECT target is not.
                        let node_failure = hops.len() == 1
                            && matches!(&error, DialError::Connect { .. })
                            && !matches!(proxy.protocol, crate::proxies::Protocol::Direct);
                        groups.observe_smart(
                            route,
                            if node_failure {
                                SmartObservation::ProxyFailure
                            } else {
                                SmartObservation::TargetFailure
                            },
                        );
                    }
                    if matches!(proxy.protocol, crate::proxies::Protocol::Direct) {
                        Err(TcpDialFailure::Direct {
                            label: proxy.name.clone(),
                            source: error,
                        })
                    } else {
                        Err(TcpDialFailure::Proxy { label: proxy.name.clone(), source: error })
                    }
                }
            }
        }
        Selected::Reject | Selected::RejectDrop => {
            return Err(TcpDialFailure::Other(
                "rejected by selected group member".into(),
            ))
        }
    };
    match &result {
        Ok(connection) => {
            groups.note_dial_success(&route.path);
            observe_setup(groups, route, connection.setup, start.elapsed());
        }
        Err(error) => {
            if matches!(route.selected, Selected::Direct) {
                groups.observe_smart(route, SmartObservation::TargetFailure);
            }
            groups.note_dial_failure(&route.path, &error.to_string());
        }
    }
    result
}

// A reused carrier only measured the cost of opening another logical stream.
// Unknown (e.g. a chain) may mix both cases, so neither warms a cold dial timer.
fn observe_setup(
    groups: &GroupRegistry,
    route: &DialCandidate,
    setup: DialSetup,
    elapsed: Duration,
) {
    if setup == DialSetup::Fresh {
        groups.observe_smart(route, SmartObservation::DialReady(elapsed));
    }
}

/// A port-reachable proxy can require the first real write before it verifies
/// the remote service. Returning its stream commits the winner; read/write
/// errors after this point are never handed back to the dial coordinator.
pub(crate) fn dial<'a>(
    session: &'a SessionContext,
    plan: &'a DialPlan,
    host: &'a str,
    ip: Option<IpAddr>,
    port: u16,
    deadline: Instant,
) -> impl std::future::Future<Output = Result<OpenedTcp, TcpDialFailure>> + 'a {
    // Construct before polling. A client may already have closed when the
    // inbound's biased select first polls, without starting either dial.
    struct Pending<'a> {
        groups: &'a GroupRegistry,
        route: &'a DialCandidate,
        finished: bool,
    }
    impl Drop for Pending<'_> {
        fn drop(&mut self) {
            if !self.finished {
                self.groups.record_candidate_event(self.route, "cancelled", "dial");
            }
        }
    }
    let pending = Pending { groups: &session.runtime.groups, route: &plan.primary, finished: false };
    async move {
        let mut pending = pending;
        let result = dial_candidates(session, plan, host, ip, port, deadline).await;
        pending.finished = true;
        result.map_err(|(route, error)| {
            session.runtime.groups.record_candidate_event(route, "exhausted", error.phase());
            error
        })
    }
}

pub(crate) fn backups_enabled() -> bool {
    std::env::var_os("BILLOW_SMART_DISABLE_BACKUP").as_deref() != Some(std::ffi::OsStr::new("1"))
}

async fn dial_candidates<'a>(
    session: &SessionContext,
    plan: &'a DialPlan,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
    deadline: Instant,
) -> Result<OpenedTcp, (&'a DialCandidate, TcpDialFailure)> {
    let groups = &session.runtime.groups;
    let DialPlan { primary, backup } = plan;
    let has_dialer = matches!(&primary.selected, Selected::Proxy { proxy, .. } if proxy.dialer_proxy().is_some());
    let backups_enabled = (backup.is_some() || has_dialer) && backups_enabled();
    let allow_dialer_backup = backups_enabled && backup.is_none();
    let attempt = |route: &'a DialCandidate| async move {
        open(session, route, host, ip, port, deadline, allow_dialer_backup)
            .await
            .map_err(|error| (route, error))
    };
    let primary_dial = attempt(primary);
    tokio::pin!(primary_dial);
    let backup = backup.as_ref().filter(|_| backups_enabled);
    let (connection, chosen, used_backup) = if let Some(alt) = backup {
        groups.refresh_url_test_after_change(alt);
        // Give a cooling alternate more time before a hedge. If it is the
        // only spare, preserve time to try it when the primary really stalls.
        let wake = hedge_wake(primary, alt, Instant::now(), deadline);
        let first = tokio::select! {
            biased;
            result = &mut primary_dial => Some(result),
            _ = tokio::time::sleep_until(wake) => None,
        };
        match first {
            Some(Ok(conn)) => (conn, primary, false),
            Some(Err(error)) => {
                let Some(_slots) = groups.try_smart_backup(alt) else {
                    return Err(error);
                };
                (attempt(alt).await?, alt, true)
            }
            None => {
                if let Some(_slots) = (Instant::now() < deadline)
                    .then(|| groups.try_smart_backup(alt))
                    .flatten()
                {
                    let alternate_dial = attempt(alt);
                    tokio::pin!(alternate_dial);
                    tokio::select! {
                        biased;
                        result = &mut primary_dial => match result {
                            Ok(conn) => (conn, primary, false),
                            Err(_) => (alternate_dial.await?, alt, true),
                        },
                        result = &mut alternate_dial => match result {
                            Ok(conn) => (conn, alt, true),
                            Err(_) => (primary_dial.await?, primary, false),
                        },
                    }
                } else {
                    (primary_dial.await?, primary, false)
                }
            }
        }
    } else {
        (primary_dial.await?, primary, false)
    };
    let mut chains = vec![chosen.leaf.clone()];
    chains.extend(chosen.path.iter().rev().cloned());
    let protocol = chosen.selected.proxy_protocol();
    let decision = if protocol.is_some_and(crate::proxies::Protocol::closes_stream) {
        None
    } else {
        FlowDecision::for_candidate(chosen, used_backup).or_else(|| {
            let dialer = connection.dialer.as_ref()?;
            FlowDecision::for_candidate(&dialer.candidate, dialer.promote)
        })
    };
    let stream = if let Some(decision) = decision.as_ref() {
        Box::new(ObservedStream {
            stream: connection.stream,
            groups: groups.clone(),
            candidate: chosen.clone(),
            dialer: connection.dialer,
            decision: decision.clone(),
            pending_write: None,
            response_sampled: false,
            transfer: Default::default(),
            failure_reported: false,
            promote_backup: used_backup,
        }) as BoxStream
    } else {
        connection.stream
    };
    Ok(OpenedTcp {
        stream,
        supports_half_close: connection.supports_half_close,
        chains,
        outbound: connection.outbound,
        smart_decision: decision,
    })
}

const TRANSFER_SAMPLE: usize = 1024 * 1024;

// A gap this long without downstream activity could be an idle connection or
// a paused consumer. Begin a new comparable sample after it.
const MAX_TRANSFER_GAP: Duration = Duration::from_secs(1);

#[derive(Default)]
struct TransferWindow {
    bytes: usize,
    downstream_credit: usize,
    // First pending read and the portion of its wait attributable to upstream.
    waiting: Option<(Instant, Instant)>,
    waited: Duration,
    sampled: bool,
}

impl TransferWindow {
    fn restart(&mut self) {
        self.bytes = 0;
        self.downstream_credit = 0;
        self.waited = Duration::ZERO;
        self.waiting = None;
    }

    fn sent(&mut self, bytes: usize, now: Instant) {
        if self.sampled || self.bytes == 0 {
            return;
        }
        // Keep eight bytes of downstream progress for each byte of interleaved
        // upstream traffic. A short final read from a fragmented TCP segment
        // must not erase the progress already made by the same download.
        if bytes > self.downstream_credit / 8
            || self.waiting.is_some_and(|(started, _)| {
                now.saturating_duration_since(started) >= MAX_TRANSFER_GAP
            })
        {
            self.restart();
            return;
        }
        self.downstream_credit -= bytes * 8;
        if let Some((_, count_from)) = &mut self.waiting {
            // Earlier silence might have been the client's decision time.
            // Only the upstream wait after this write remains attributable.
            *count_from = now;
        }
    }

    fn pending(&mut self, now: Instant) {
        if self.bytes != 0 && !self.sampled {
            self.waiting.get_or_insert((now, now));
        }
    }

    fn received(&mut self, bytes: usize, now: Instant) -> Option<SmartObservation> {
        if self.sampled {
            return None;
        }
        if let Some((started, count_from)) = self.waiting.take() {
            if now.saturating_duration_since(started) >= MAX_TRANSFER_GAP {
                self.restart();
            } else {
                self.waited += now.saturating_duration_since(count_from);
            }
        }
        // Only count time that a relay was actually waiting for upstream
        // bytes. Waiting for a downstream socket to accept data is local.
        self.downstream_credit = self.downstream_credit.saturating_add(bytes);
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes < TRANSFER_SAMPLE {
            return None;
        }
        self.sampled = true;
        Some(SmartObservation::Transfer {
            bytes: self.bytes,
            elapsed: self.waited,
        })
    }
}

struct ObservedStream {
    stream: BoxStream,
    groups: Arc<GroupRegistry>,
    candidate: DialCandidate,
    dialer: Option<Box<ObservedDialer>>,
    decision: FlowDecision,
    pending_write: Option<Instant>,
    response_sampled: bool,
    transfer: TransferWindow,
    failure_reported: bool,
    promote_backup: bool,
}

impl ObservedStream {
    fn confirm_winner(&mut self) {
        // A dial may finish just as its client abandons the inbound. Commit
        // affinity when the relay actually uses the winning stream.
        if std::mem::take(&mut self.promote_backup) {
            self.groups
                .observe_smart(&self.candidate, SmartObservation::BackupWon);
        }
        if let Some(dialer) = self.dialer.as_mut() {
            if std::mem::take(&mut dialer.promote) {
                self.groups.observe_smart(&dialer.candidate, SmartObservation::BackupWon);
            }
        }
    }

    fn payload_failure(&mut self, error: &io::Error) {
        if !self.failure_reported
            && matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::InvalidData
                    | io::ErrorKind::WriteZero
            )
        {
            self.failure_reported = true;
            self.groups
                .observe_smart(&self.candidate, SmartObservation::TargetFailure);
        }
    }
}

impl AsyncRead for ObservedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.stream).poll_read(cx, buf);
        match &poll {
            Poll::Pending => self.transfer.pending(Instant::now()),
            Poll::Ready(Ok(())) if buf.filled().len() > before => {
                let now = Instant::now();
                self.confirm_winner();
                if let Some(dialer) = self.dialer.take() {
                    self.groups.observe_smart(&dialer.candidate, SmartObservation::ProxyReachable);
                }
                let sent = self.pending_write.take();
                if !self.response_sampled {
                    self.decision.first_response();
                    // A server can send settings or a greeting before the
                    // request. Keep the first request-associated sample open.
                    if let Some(sent) = sent {
                        self.response_sampled = true;
                        self.groups.observe_smart(
                            &self.candidate,
                            SmartObservation::FirstResponse(now.saturating_duration_since(sent)),
                        );
                    }
                }
                if self.transfer.bytes != 0 || sent.is_some() {
                    if let Some(sample) = self.transfer.received(buf.filled().len() - before, now) {
                        self.groups.observe_smart(&self.candidate, sample);
                        self.decision.transfer();
                    }
                }
            }
            Poll::Ready(Err(error))
                if self.pending_write.is_some()
                    || (self.transfer.bytes > 0
                        && matches!(
                            error.kind(),
                            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                        )) =>
            {
                self.payload_failure(error)
            }
            _ => {}
        }
        poll
    }
}

impl AsyncWrite for ObservedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write(cx, buf);
        match &poll {
            Poll::Ready(Ok(n)) if *n > 0 => {
                self.confirm_winner();
                let now = Instant::now();
                self.pending_write = Some(now);
                self.transfer.sent(*n, now);
            }
            Poll::Ready(Err(error)) if !buf.is_empty() => self.payload_failure(error),
            Poll::Ready(Ok(0)) if !buf.is_empty() => {
                self.payload_failure(&io::ErrorKind::WriteZero.into())
            }
            _ => {}
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.stream).poll_flush(cx);
        if let Poll::Ready(Err(error)) = &poll {
            if self.pending_write.is_some() {
                self.payload_failure(error);
            }
        }
        poll
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(feature = "device-vpn")]
    #[test]
    fn echo_refusal_matches_only_a_direct_lan_echo_connection_reset_by_the_target() {
        let failure = |dst: SocketAddr, kind| TcpDialFailure::Direct {
            label: format!("DIRECT {dst}"),
            source: DialError::Connect {
                addr: dst.to_string(),
                source: io::Error::from(kind),
            },
        };
        let local = "192.168.0.1:7".parse().unwrap();
        for dst in [local, "[fd00::1]:7".parse().unwrap()] {
            let refused = failure(dst, io::ErrorKind::ConnectionRefused);
            assert!(refused.is_lan_echo_refusal(dst));
            assert!(refused.to_string().starts_with(&format!("DIRECT {dst}:")));
        }
        for dst in ["192.168.0.1:443", "203.0.113.1:7"] {
            let dst = dst.parse().unwrap();
            let refused = failure(dst, io::ErrorKind::ConnectionRefused);
            assert!(!refused.is_lan_echo_refusal(dst));
            assert!(!refused.is_lan_echo_refusal(local));
        }
        assert!(!failure(local, io::ErrorKind::TimedOut).is_lan_echo_refusal(local));
        assert!(
            !TcpDialFailure::Other("proxy connection refused".into()).is_lan_echo_refusal(local)
        );
    }

    #[test]
    fn transfer_uses_one_active_response_and_excludes_user_and_receiver_idle() {
        let now = Instant::now();
        let mut window = TransferWindow::default();
        assert!(window.received(1, now).is_none());
        window.pending(now);
        // The client asks for a second object after thinking for a long time.
        let next = now + Duration::from_secs(3);
        window.sent(1, next);
        assert!(window.received(TRANSFER_SAMPLE / 2, next).is_none());
        // The receiver takes time consuming the first half before polling.
        window.pending(next + Duration::from_secs(2));
        let end = next + Duration::from_millis(2070);
        assert!(matches!(window.received(TRANSFER_SAMPLE / 2, end),
            Some(SmartObservation::Transfer { bytes: TRANSFER_SAMPLE, elapsed }) if elapsed == Duration::from_millis(70)));
        // Without a client request, discontinuous reads still cannot combine.
        let mut idle = TransferWindow::default();
        assert!(idle.received(TRANSFER_SAMPLE / 2, now).is_none());
        idle.pending(now);
        assert!(idle.received(TRANSFER_SAMPLE / 2, next).is_none());
    }

    #[test]
    fn sustained_download_survives_interleaved_upstream_and_excludes_ambiguous_waits() {
        let mut window = TransferWindow::default();
        let mut now = Instant::now();
        let mut sample = None;
        for _ in 0..32 {
            assert!(window.received(32 * 1024 - 1, now).is_none());
            window.pending(now);
            now += Duration::from_millis(3);
            window.sent(13, now);
            // TCP can split one download chunk between two control writes.
            sample = window.received(1, now);
            window.pending(now);
            window.sent(20, now);
            now += Duration::from_millis(12);
        }
        assert!(
            matches!(sample, Some(SmartObservation::Transfer { bytes: TRANSFER_SAMPLE, elapsed })
            if elapsed == Duration::from_millis(31 * 12))
        );

        let mut upload = TransferWindow::default();
        assert!(upload.received(64 * 1024, now).is_none());
        upload.sent(32 * 1024, now);
        assert_eq!(
            upload.bytes, 0,
            "a bulk upload separates downstream samples"
        );

        // Small upstream keepalives cannot hide a long wait with no download progress.
        let mut stalled = TransferWindow::default();
        assert!(stalled.received(TRANSFER_SAMPLE / 2, now).is_none());
        stalled.pending(now);
        stalled.sent(1, now + Duration::from_millis(800));
        assert!(stalled
            .received(TRANSFER_SAMPLE / 2, now + Duration::from_millis(1200))
            .is_none());
    }

    #[tokio::test]
    async fn nested_budget_and_real_downstream_stages_follow_only_the_opened_stream() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let yaml = format!("mixed-port: {port}\nproxies:\n  - {{name: A, type: socks5, server: 127.0.0.1, port: 10001}}\n  - {{name: B, type: socks5, server: 127.0.0.1, port: 10002}}\nproxy-groups:\n  - {{name: Inner, type: smart, proxies: [A, B]}}\n  - {{name: Outer, type: smart, proxies: [Inner]}}\nrules: ['MATCH,Outer']\n");
        let (mut kernel, _) =
            crate::Kernel::start_from_yaml(&yaml, None, Default::default()).unwrap();
        let groups = kernel.groups();
        let plan = |group| {
            groups
                .resolve_dial_plan(
                    crate::Action::Group(groups.group_index(group).unwrap()),
                    &crate::rules::Target::new("account.example.org", None),
                    true,
                    false,
                )
                .unwrap()
        };
        let outer = plan("Outer");
        let inner = plan("Inner");
        let alt = outer.backup.as_ref().unwrap();
        let held = groups.try_smart_backup(alt).unwrap();
        assert!(groups
            .try_smart_backup(inner.backup.as_ref().unwrap())
            .is_none());
        drop(held);
        assert!(groups.try_smart_backup(alt).is_some());

        let baseline = || plan("Inner").primary.smart[0].dial_baseline;
        let millis = Duration::from_millis;
        observe_setup(&groups, &inner.primary, DialSetup::Fresh, millis(180));
        for setup in [DialSetup::Reused, DialSetup::Reused, DialSetup::Unknown] {
            observe_setup(&groups, &inner.primary, setup, millis(2));
        }
        assert!(
            baseline().is_none(),
            "reused opens cannot establish a learned baseline"
        );
        observe_setup(&groups, &inner.primary, DialSetup::Fresh, millis(160));
        assert!(baseline().unwrap() >= millis(160));

        let candidate = inner.primary;
        let make_stream = || {
            let (upstream, peer) = tokio::io::duplex(16 * 1024);
            let decision = FlowDecision::for_candidate(&candidate, false).unwrap();
            (
                ObservedStream {
                    stream: Box::new(upstream),
                    groups: groups.clone(),
                    candidate: candidate.clone(),
                    dialer: None,
                    decision: decision.clone(),
                    pending_write: None,
                    response_sampled: false,
                    transfer: Default::default(),
                    failure_reported: false,
                    promote_backup: false,
                },
                peer,
                decision,
            )
        };
        let (mut idle, peer, decision) = make_stream();
        drop(peer);
        assert_eq!(idle.read(&mut [0u8]).await.unwrap(), 0);
        assert_eq!(serde_json::to_value(decision).unwrap()["phase"], "ready");
        assert!(groups.group_status("Inner").unwrap().now.is_empty());

        let (mut stream, mut peer, decision) = make_stream();
        peer.write_all(b"settings").await.unwrap();
        stream.read_exact(&mut [0; 8]).await.unwrap();
        assert!(!stream.response_sampled);
        assert!(groups.group_status("Inner").unwrap().now.is_empty());
        stream.write_all(b"POST").await.unwrap();
        let mut payload = [0; 4];
        peer.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"POST");
        peer.write_all(b"H").await.unwrap();
        stream.read_exact(&mut [0]).await.unwrap();
        assert_eq!(
            serde_json::to_value(&decision).unwrap()["phase"],
            "first_downstream"
        );
        assert_eq!(groups.group_status("Inner").unwrap().now, candidate.leaf);
        // A later request on this same stream must start a new bulk window.
        assert_eq!(stream.transfer.bytes, 1);
        stream.write_all(b"GET").await.unwrap();
        assert_eq!(stream.transfer.bytes, 0);
        let chunk = [1; 4096];
        let mut received = [0; 4096];
        for _ in 0..TRANSFER_SAMPLE / chunk.len() {
            peer.write_all(&chunk).await.unwrap();
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, chunk);
        }
        assert_eq!(
            serde_json::to_value(&decision).unwrap()["phase"],
            "transfer"
        );
        let (mut broken, peer, _) = make_stream();
        drop(peer);
        assert_eq!(
            broken.write(b"submit").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(broken.failure_reported);
        let (mut buffered, peer, _) = make_stream();
        buffered.stream = Box::new(tokio::io::BufStream::new(buffered.stream));
        drop(peer);
        buffered.write_all(b"buffered upload").await.unwrap();
        assert!(!buffered.failure_reported);
        assert_eq!(
            buffered.flush().await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(buffered.failure_reported);
        assert_ne!(
            plan("Inner").primary.leaf,
            candidate.leaf,
            "future requests avoid the failed write"
        );
        kernel.stop().unwrap();
    }
}
