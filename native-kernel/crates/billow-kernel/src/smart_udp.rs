//! Observe the datagrams the application actually sends along one pinned route.
//! The transport owns the flow key and validates the peer before reporting a reply.
use std::collections::{hash_map::RandomState, VecDeque};
use std::hash::{BuildHasher, Hash, Hasher};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, Weak};
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::config::NetworkKind;
use crate::dns::BoxFuture;
use crate::engine::SessionContext;
use crate::groups::{DialCandidate, DialPlan, GroupRegistry, Selected, SmartObservation, SmartReason};
use crate::outbound::socks5::Socks5Udp;
use crate::outbound::udp::{self, TrojanUdp, UotReader, UotWriter};
use crate::outbound::{self, DialError, LocalHopStage, LocalHopTrace, Target, LOCAL_HOP_TRACE};
use crate::proxies::{Protocol as OutboundProtocol, Proxy};
use crate::smart_tcp::{backups_enabled, dialer_endpoint_failure, FlowDecision};
use crate::sniff::quic_header::{negotiated_versions, LongHeader};

mod tftp;
pub(crate) use tftp::TftpRequest;

static CORRELATION_HASH: LazyLock<RandomState> = LazyLock::new(RandomState::new);
const MAX_PENDING: usize = 8;
const PROGRESS_INTERVAL: Duration = Duration::from_secs(2);
const HANDOVER_ASSOCIATE_GRACE: Duration = Duration::from_millis(250);

pub(crate) enum PreparedAssociation {
    Socks5(Socks5Udp),
    Trojan(TrojanUdp),
    Anytls(UotReader, UotWriter),
}

pub(crate) fn can_prepare_association(proxy: &Proxy) -> bool {
    proxy.dialer_proxy().is_none() && match &proxy.protocol {
        OutboundProtocol::Socks5(option) => option.udp,
        OutboundProtocol::Trojan(option) => option.udp,
        OutboundProtocol::Anytls(option) => option.udp,
        _ => false,
    }
}

pub(crate) fn association_backup(plan: &DialPlan) -> Option<&DialCandidate> {
    let backup = plan.backup.as_ref()?;
    (backups_enabled() && [&plan.primary, backup].into_iter().all(|candidate| {
        matches!(&candidate.selected, Selected::Proxy { proxy, .. } if can_prepare_association(proxy))
    })).then_some(backup)
}

/// Prepare the relay before committing a flow or releasing a client datagram.
/// The alternate never receives application data during association setup.
pub(crate) async fn prepare_association(
    session: &SessionContext,
    plan: &DialPlan,
    backup: &DialCandidate,
    target: &Target,
) -> Result<(DialCandidate, Box<PreparedAssociation>), DialError> {
    let groups = &session.runtime.groups;
    groups.refresh_url_test_after_change(backup);
    let start = Instant::now();
    let deadline = start + session.limits.dial_timeout;
    let primary = open_association(session, &plan.primary, target, deadline);
    tokio::pin!(primary);
    let result = if backup.recovers_url_test() {
        tokio::select! {
            biased;
            result = &mut primary => Some(result),
            _ = tokio::time::sleep_until((start + HANDOVER_ASSOCIATE_GRACE).min(deadline)) => None,
        }
    } else {
        Some((&mut primary).await)
    };
    let failure = match result {
        Some(Ok(association)) => return Ok((plan.primary.clone(), association)),
        Some(Err(error)) => Some(error),
        None => None,
    };
    let permit = (Instant::now() < deadline && !groups.path_disables_udp(&backup.path))
        .then(|| groups.try_smart_backup(backup))
        .flatten();
    let Some(_permit) = permit else {
        return match failure {
            Some(error) => Err(error),
            None => primary.await.map(|association| (plan.primary.clone(), association)),
        };
    };
    let alternate = open_association(session, backup, target, deadline);
    let (candidate, association) = if failure.is_some() {
        (backup, alternate.await?)
    } else {
        tokio::pin!(alternate);
        tokio::select! {
            biased;
            result = &mut primary => match result {
                Ok(association) => (&plan.primary, association),
                Err(_) => (backup, alternate.await?),
            },
            result = &mut alternate => match result {
                Ok(association) => (backup, association),
                Err(_) => (&plan.primary, primary.await?),
            },
        }
    };
    if std::ptr::eq(candidate, backup) {
        groups.record_candidate_event(candidate, "backup", "ready");
    }
    Ok((candidate.clone(), association))
}

async fn open_association(
    session: &SessionContext,
    candidate: &DialCandidate,
    target: &Target,
    deadline: Instant,
) -> Result<Box<PreparedAssociation>, DialError> {
    let Selected::Proxy { proxy, .. } = &candidate.selected else {
        unreachable!("association recovery requires a proxy");
    };
    let groups = &session.runtime.groups;
    let timeout = deadline.saturating_duration_since(Instant::now());
    let tls = &session.runtime.tls;
    // Keep the carrier setup out of the forwarding future's stack frame.
    let connect = Box::pin(async {
        let association = match &proxy.protocol {
            OutboundProtocol::Socks5(option) => PreparedAssociation::Socks5(
                Socks5Udp::connect(option, timeout, tls).await?,
            ),
            OutboundProtocol::Trojan(option) => PreparedAssociation::Trojan(
                TrojanUdp::connect(option, &[proxy.as_ref()], timeout, tls).await?,
            ),
            OutboundProtocol::Anytls(_) => {
                let (reader, writer) =
                    udp::connect_addressed_uot(proxy, target, &[proxy.as_ref()], timeout, tls).await?;
                PreparedAssociation::Anytls(reader, writer)
            }
            _ => unreachable!("association recovery requires an eligible proxy"),
        };
        Ok(Box::new(association))
    });
    let connect = outbound::with_dialer(proxy.dialer.clone(), connect);
    let connect = outbound::with_tcp_keepalive(session.runtime.config.tcp_keepalive, connect);
    let connect = outbound::with_dial_ipv6(groups.ipv6.clone(), connect);
    let connect = outbound::with_direct_hosts(session.runtime.hosts.clone(), connect);
    let connect = groups.egress.scope(connect);
    let attempt = async {
        match &session.runtime.dns {
            Some(dns) => outbound::with_proxy_dns(dns.clone(), connect).await,
            None => connect.await,
        }
    };
    let result = tokio::time::timeout_at(deadline, attempt).await.unwrap_or(Err(DialError::Timeout(timeout)));
    if result.is_err() && groups.current_smart_flow(candidate) {
        // Association setup uses the proxy endpoint before the first payload.
        groups.observe_smart(candidate, SmartObservation::ProxyFailure);
        groups.record_candidate_event(candidate, "failed", "transport_failed");
    }
    result
}

pub(crate) struct DialerFeedback {
    groups: Weak<GroupRegistry>,
    candidate: DialCandidate,
    proxy: u64,
    may_fallback: bool,
    handshake: Mutex<Option<Arc<QuicHandshake>>>,
}

impl DialerFeedback {
    pub(crate) fn matches(&self, proxy: &Proxy) -> bool {
        self.proxy == proxy.instance_id()
    }

    pub(crate) fn may_fallback(&self) -> bool {
        self.may_fallback
    }

    pub(crate) fn active_close(&self) {
        if let Some(groups) = self
            .groups
            .upgrade()
            .filter(|groups| groups.current_smart_flow(&self.candidate))
        {
            groups.observe_smart(&self.candidate, SmartObservation::TargetFailure);
            groups.record_candidate_event(&self.candidate, "failed", "transport_failed");
        }
    }

    pub(crate) fn quic_handshake(&self) -> Weak<QuicHandshake> {
        let mut handshake = self.handshake.lock().unwrap_or_else(|error| error.into_inner());
        Arc::downgrade(handshake.get_or_insert_with(|| Arc::new(QuicHandshake::default())))
    }

    fn finish_attempt(&self, timed_out: bool) {
        let handshake = self.handshake.lock().unwrap_or_else(|error| error.into_inner()).take();
        if !timed_out {
            return;
        }
        let Some(elapsed) = handshake.and_then(|handshake| handshake.unanswered_for()) else {
            return;
        };
        if elapsed < response_budget(&self.candidate) {
            return;
        }
        if let Some(groups) = self
            .groups
            .upgrade()
            .filter(|groups| groups.current_smart_flow(&self.candidate))
        {
            groups.observe_smart(&self.candidate, SmartObservation::UdpSilence(elapsed));
            groups.record_candidate_event(&self.candidate, "unknown", "unanswered");
        }
    }
}

tokio::task_local! {
    pub(crate) static DIALER_FEEDBACK: Arc<DialerFeedback>;
}

async fn open_hop<T>(
    groups: &Arc<GroupRegistry>,
    candidate: &DialCandidate,
    proxy: &Proxy,
    network: NetworkKind,
    trace: Arc<LocalHopTrace>,
    deadline: Instant,
    may_fallback: bool,
    attempt: BoxFuture<'_, Result<T, DialError>>,
) -> Result<T, DialError> {
    let attempt = LOCAL_HOP_TRACE.scope(trace, attempt);
    let feedback = (network == NetworkKind::Udp && matches!(proxy.protocol, crate::proxies::Protocol::Socks5(_)))
        .then(|| Arc::new(DialerFeedback {
            groups: Arc::downgrade(groups),
            candidate: candidate.clone(),
            proxy: proxy.instance_id(),
            may_fallback,
            handshake: Mutex::new(None),
        }));
    let timeout = deadline.saturating_duration_since(Instant::now());
    let result = tokio::time::timeout_at(deadline, async {
        match &feedback {
            Some(feedback) => DIALER_FEEDBACK.scope(feedback.clone(), attempt).await,
            None => attempt.await,
        }
    }).await.unwrap_or_else(|_| Err(DialError::Timeout(timeout)));
    if let Some(feedback) = feedback {
        feedback.finish_attempt(matches!(&result, Err(DialError::Timeout(_))));
    }
    result
}

fn record_hop_failure(
    groups: &GroupRegistry,
    candidate: &DialCandidate,
    hop: &Proxy,
    stage: LocalHopStage,
    error: &DialError,
) -> bool {
    if let DialError::UnresponsiveQuicCarrier { report } = error {
        if !groups.current_smart_flow(candidate) {
            return false;
        }
        if *report {
            groups.observe_smart(candidate, SmartObservation::TargetFailure);
            groups.record_candidate_event(candidate, "failed", "carrier_unresponsive");
        }
        return true;
    }
    if !matches!(stage, LocalHopStage::Failed) {
        return false;
    }
    let Some(observation) = dialer_endpoint_failure(error, hop, stage) else {
        return false;
    };
    groups.observe_smart(candidate, observation);
    groups.record_candidate_event(candidate, "failed", "transport_failed");
    true
}

/// Recover a failed lower-hop association before the caller sends any payload.
/// A ready association belongs to the flow for its remaining lifetime.
/// Keep the protocol future boxed so nested relay handshakes fit on the
/// normal kernel worker stack.
pub(crate) async fn connect_chain<'a, T>(
    groups: &Arc<GroupRegistry>,
    proxy: &Arc<Proxy>,
    timeout: Duration,
    open: impl Fn(Vec<Arc<Proxy>>, Duration) -> BoxFuture<'a, Result<T, DialError>>,
) -> Result<T, DialError> {
    let (chain, selection) = groups.smart_proxy_chain(proxy, NetworkKind::Udp)?;
    let Some(selection) = selection else {
        return open(chain, timeout).await;
    };
    let deadline = Instant::now() + timeout;
    let backup = selection.backup.as_ref().filter(|_| backups_enabled());
    let primary = chain.last().expect("Smart dialer has a lower hop");
    let trace = LocalHopTrace::new(primary);
    let result = open_hop(
        groups,
        &selection.primary,
        primary,
        selection.network,
        trace.clone(),
        deadline,
        backup.is_some(),
        open(chain.clone(), timeout),
    ).await;
    let error = match result {
        Ok(association) => return Ok(association),
        Err(error) => error,
    };
    if !record_hop_failure(groups, &selection.primary, primary, trace.stage(), &error) {
        return Err(error);
    }
    let attributed = || DialError::Chain(format!("{}: {error}", primary.name));
    let Some(backup) = backup else {
        return Err(attributed());
    };
    let Some(_permit) = groups.try_smart_backup(backup) else {
        return Err(attributed());
    };
    let alternate = groups.backup_proxy_chain(&chain, &selection, backup)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(attributed());
    }
    let backup_hop = match &backup.selected {
        Selected::Proxy { proxy, .. } if alternate.last().is_some_and(|hop| Arc::ptr_eq(hop, proxy)) => {
            Some(proxy)
        }
        _ => None,
    };
    let alternative = async {
        let attempt = open(alternate, remaining);
        let Some(hop) = backup_hop else {
            return tokio::time::timeout_at(deadline, attempt)
                .await
                .map_err(|_| DialError::Timeout(remaining))?;
        };
        let trace = LocalHopTrace::new(hop);
        let result = open_hop(groups, backup, hop, selection.network, trace.clone(), deadline, false, attempt).await;
        if let Err(error) = &result {
            if record_hop_failure(groups, backup, hop, trace.stage(), error) {
                return Err(DialError::Chain(format!("{}: {error}", hop.name)));
            }
        }
        result
    };
    let result = alternative.await;
    if result.is_ok() {
        groups.record_candidate_event(backup, "backup", "ready");
    }
    result
}

/// Keep short-lived correlation keys, never DNS names, bodies or raw packets.
#[derive(PartialEq, Eq)]
enum Exchange {
    Dns(u64),
    Quic(QuicIds),
}

#[derive(PartialEq, Eq)]
struct QuicIds {
    version: u32,
    client: Vec<u8>,
    server: Vec<u8>,
}

impl QuicIds {
    fn server_header(&self, header: &LongHeader<'_>) -> bool {
        self.version == header.version && self.client == header.dcid
    }

    fn short_header(&self, wire: &[u8]) -> bool {
        // The peer can grease the fixed bit. The short header carries no CID
        // length; use the non-empty client CID learned from this exchange.
        wire.first().is_some_and(|flags| flags & 0x80 == 0)
            && wire[1..].starts_with(&self.client)
            && wire.len() > 1 + self.client.len()
    }
}

#[derive(Default)]
enum QuicHandshakeState {
    #[default]
    Unsent,
    Queued(QuicIds),
    Waiting { since: Instant, ids: QuicIds },
    Finished,
}

/// Observe one locally initiated QUIC handshake. The UDP relay keeps only a
/// weak reference so completion or cancellation drops the evidence.
#[derive(Default)]
pub(crate) struct QuicHandshake(Mutex<QuicHandshakeState>);

impl QuicHandshake {
    pub(crate) fn queue_initial(&self, packet: &[u8]) -> bool {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        match &*state {
            QuicHandshakeState::Unsent => {
                let Some(ids) = quic_initial(packet, None) else { return false };
                *state = QuicHandshakeState::Queued(ids);
                true
            }
            QuicHandshakeState::Queued(ids) => quic_initial(packet, None).as_ref() == Some(ids),
            QuicHandshakeState::Waiting { .. } | QuicHandshakeState::Finished => false,
        }
    }

    pub(crate) fn confirm_initial_sent(&self) {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        *state = match std::mem::take(&mut *state) {
            QuicHandshakeState::Queued(ids) => QuicHandshakeState::Waiting { since: Instant::now(), ids },
            state => state,
        };
    }

    pub(crate) fn received(&self, packet: &[u8]) {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let QuicHandshakeState::Waiting { ids, .. } = &*state else { return };
        let matched = if let Some(header) = LongHeader::parse_observed(packet) {
            (header.initial || header.handshake || header.retry)
                && header.end - header.number_start >= 16
                && ids.server_header(&header)
                && (!header.retry || header.valid_retry(packet, &ids.server))
        } else {
            negotiated_versions(packet).is_some_and(|(dcid, scid, versions)| {
                ids.client == dcid && ids.server == scid
                    && !versions.chunks_exact(4).any(|version| version == ids.version.to_be_bytes())
            })
        };
        if matched {
            *state = QuicHandshakeState::Finished;
        }
    }

    pub(crate) fn finish(&self) {
        *self.0.lock().unwrap_or_else(|error| error.into_inner()) = QuicHandshakeState::Finished;
    }

    fn unanswered_for(&self) -> Option<Duration> {
        match *self.0.lock().unwrap_or_else(|error| error.into_inner()) {
            QuicHandshakeState::Waiting { since, .. } => Some(since.elapsed()),
            _ => None,
        }
    }
}

fn response_budget(candidate: &DialCandidate) -> Duration {
    let baseline = candidate
        .smart
        .iter()
        .filter_map(|token| token.response_baseline)
        .max();
    // Measured paths get RTT slack. Cold paths use a conservative budget
    // even when unrelated members have low probe latency.
    baseline.map_or(Duration::from_secs(3), |rtt| {
        rtt.saturating_mul(6)
            .saturating_add(Duration::from_millis(40))
            .max(Duration::from_millis(150))
    })
}

struct Pending {
    key: Exchange,
    sent: Instant,
    watch: bool,
}

#[derive(Clone, Copy)]
enum Protocol {
    Undecided,
    Datagram,
    Dns,
    Quic,
}

struct State {
    protocol: Protocol,
    first_send: Option<Instant>,
    remote_peer: Option<SocketAddr>,
    confirmed_quic: Option<QuicIds>,
    retry_quic: Option<QuicIds>,
    rotated_quic: Option<(u64, u64, Instant)>,
    last_send: Option<Instant>,
    sends: u64,
    last_response: Option<Instant>,
    last_progress: Option<Instant>,
    sent_since_response: bool,
    transport_failed: bool,
    pending: VecDeque<Pending>,
    timer: Option<(Instant, JoinHandle<()>)>,
    closed: bool,
}

impl State {
    fn pending_quic(&self, matches: impl Fn(&QuicIds) -> bool) -> Option<usize> {
        self.pending
            .iter()
            .position(|p| matches!(&p.key, Exchange::Quic(ids) if matches(ids)))
    }

    /// NEW_CONNECTION_ID is encrypted. An unfamiliar short header cannot
    /// identify an endpoint, complete a handshake, cancel a silence window,
    /// or contribute a timed sample. Repeated exchanges with the *already
    /// verified* endpoint can still show that the pinned flow is bidirectional.
    fn rotated_quic_progress(&mut self, wire: &[u8], budget: Duration) -> bool {
        let now = Instant::now();
        let Some(ids) = &self.confirmed_quic else {
            return false;
        };
        if !self.pending.is_empty()
            || !self.sent_since_response
            || self
                .last_send
                .is_none_or(|sent| now.duration_since(sent) > budget)
            || wire.first().is_none_or(|flags| flags & 0x80 != 0)
            || wire.len() < 1 + ids.client.len() + 1 + 16
        {
            return false;
        }
        // Its length can also rotate. Retain only a keyed fingerprint of
        // this bounded prefix; encrypted packet bytes never enter history.
        let prefix = CORRELATION_HASH.hash_one(&wire[1..1 + ids.client.len()]);
        let sample = self.rotated_quic.replace((prefix, self.sends, now));
        sample.is_some_and(|(prior, previous_send, at)| {
            prior == prefix
                && previous_send != self.sends
                && now.duration_since(at) <= Duration::from_secs(30)
        })
    }

    fn quic_response(&mut self, packet: &[u8], verified: bool) -> Option<Instant> {
        if let Some(header) = LongHeader::parse_observed(packet) {
            if !(header.initial || header.retry || header.handshake)
                || header.end - header.number_start < 16
            {
                return None;
            }
            if let Some(index) = self.pending_quic(|ids| {
                ids.server_header(&header)
                    && (!header.retry
                        || (!self
                            .retry_quic
                            .as_ref()
                            .is_some_and(|prior| prior.server_header(&header))
                            && header.valid_retry(packet, &ids.server)))
            }) {
                let pending = self.pending.remove(index)?;
                if let Exchange::Quic(mut ids) = pending.key {
                    ids.server = header.scid.to_vec();
                    if header.retry {
                        self.retry_quic = Some(ids);
                    } else {
                        self.retry_quic = None;
                        self.confirmed_quic = Some(ids);
                        self.rotated_quic = None;
                    }
                }
                return Some(pending.sent);
            }
            let known = self.confirmed_quic.as_ref()?;
            if header.retry || !known.server_header(&header) || known.server != header.scid {
                return None;
            }
        } else if let Some((dcid, scid, versions)) = negotiated_versions(packet) {
            let index = self.pending_quic(|ids| {
                ids.client == dcid
                    && ids.server == scid
                    && !versions
                        .chunks_exact(4)
                        .any(|v| v == ids.version.to_be_bytes())
            })?;
            return self.pending.remove(index).map(|p| p.sent);
        } else if !self.confirmed_quic.as_ref()?.short_header(packet) {
            return None;
        }
        // A matching VN or Retry proves a round trip but cannot authorize
        // uncorrelated data or suppress monitoring the next client Initial.
        if verified && self.sent_since_response {
            self.first_send
        } else {
            None
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some((_, timer)) = self.timer.take() {
            timer.abort();
        }
    }
}

struct Inner {
    groups: Arc<GroupRegistry>,
    candidate: DialCandidate,
    decision: FlowDecision,
    budget: Duration,
    state: Mutex<State>,
}

#[derive(Clone)]
pub(crate) struct UdpFlow(Arc<Inner>);

impl UdpFlow {
    pub(crate) fn new(
        groups: Arc<GroupRegistry>,
        candidate: DialCandidate,
        target_port: u16,
    ) -> Option<Self> {
        let decision = FlowDecision::for_candidate(&candidate, false)?;
        let budget = response_budget(&candidate);
        Some(Self(Arc::new(Inner {
            groups,
            candidate,
            decision,
            budget,
            state: Mutex::new(State {
                protocol: if target_port == 53 {
                    Protocol::Dns
                } else {
                    Protocol::Undecided
                },
                first_send: None,
                remote_peer: None,
                confirmed_quic: None,
                retry_quic: None,
                rotated_quic: None,
                last_send: None,
                sends: 0,
                last_response: None,
                last_progress: None,
                sent_since_response: false,
                transport_failed: false,
                pending: VecDeque::new(),
                timer: None,
                closed: false,
            }),
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn candidate(&self) -> &DialCandidate {
        &self.0.candidate
    }

    pub(crate) fn decision(&self) -> FlowDecision {
        self.0.decision.clone()
    }

    pub(crate) fn is_current(&self) -> bool {
        !self.state().closed && self.0.groups.current_smart_flow(self.candidate())
    }

    pub(crate) fn sent(&self, payload: &[u8]) {
        let mut state = self.state();
        if state.closed {
            return;
        }
        let now = Instant::now();
        if state.first_send.is_none() {
            state.first_send = Some(now);
            self.0.decision.udp_sent();
        }
        state.sent_since_response = true;
        state.sends = state.sends.wrapping_add(1);
        state.last_send = Some(now);
        let key = match state.protocol {
            Protocol::Dns => dns_exchange(payload, false),
            Protocol::Datagram => None,
            Protocol::Quic | Protocol::Undecided => {
                let key = quic_initial(payload, state.retry_quic.as_ref())
                    .filter(|new| {
                        // An Initial on an already confirmed connection can contain
                        // ACKs only. No negative inference is safe for its silence.
                        !state.confirmed_quic.as_ref().is_some_and(|current| {
                            current.version == new.version && current.client == new.client
                        })
                    })
                    .map(Exchange::Quic);
                if matches!(state.protocol, Protocol::Undecided) {
                    state.protocol = if key.is_some() {
                        Protocol::Quic
                    } else {
                        Protocol::Datagram
                    };
                }
                key
            }
        };
        let Some(key) = key else {
            return;
        };
        if state.pending.iter().any(|p| p.key == key) {
            return;
        }
        if state.pending.len() == MAX_PENDING {
            let Some(pos) = state.pending.iter().position(|p| !p.watch) else {
                return;
            };
            state.pending.remove(pos);
        }
        let watch = !state.transport_failed;
        state.pending.push_back(Pending {
            key,
            sent: now,
            watch,
        });
        self.arm(&mut state);
    }

    /// The caller has verified the remote endpoint on this pinned transport.
    pub(crate) fn received(&self, payload: &[u8]) {
        self.receive(payload, None);
    }

    /// Only a matching DNS question or QUIC exchange can establish the numeric
    /// peer chosen by a remote resolver. Its binding dies with this flow.
    pub(crate) fn received_from_proxy(&self, payload: &[u8], source: SocketAddr) {
        self.receive(payload, Some(source));
    }

    fn receive(&self, payload: &[u8], proxy_source: Option<SocketAddr>) {
        let mut state = self.state();
        if state.closed {
            return;
        }
        let Some(first) = state.first_send else {
            return;
        };
        if let (Some(bound), Some(source)) = (state.remote_peer, proxy_source) {
            if bound != source {
                return;
            }
        }
        let verified = proxy_source.is_none() || proxy_source == state.remote_peer;
        let sent = match state.protocol {
            Protocol::Dns => {
                let Some(key) = dns_exchange(payload, true) else {
                    return;
                };
                let Some(index) = state.pending.iter().position(|p| p.key == key) else {
                    return;
                };
                state
                    .pending
                    .remove(index)
                    .expect("matched DNS question")
                    .sent
            }
            Protocol::Quic => {
                let Some(sent) = state.quic_response(payload, verified) else {
                    if verified
                        && state.rotated_quic_progress(
                            payload,
                            self.0.budget.max(Duration::from_secs(2)),
                        )
                    {
                        self.0.decision.udp_progress();
                    }
                    return;
                };
                sent
            }
            _ if verified && state.sent_since_response => first,
            _ => return,
        };
        if let Some(source) = proxy_source {
            state.remote_peer.get_or_insert(source);
        }
        let now = Instant::now();
        if !matches!(state.protocol, Protocol::Quic) {
            // A matching DNS reply proves reachability for overlapping queries.
            for pending in &mut state.pending {
                pending.watch = false;
            }
        }
        // A UDP tuple can carry several QUIC connection IDs. A late packet
        // on an established connection cannot answer a new client's Initial.
        self.arm(&mut state);
        let first_response = state.last_response.replace(now).is_none();
        state.sent_since_response = false;
        state.transport_failed = false;
        if first_response {
            if self.candidate().smart.first().is_some_and(|token| token.reason == SmartReason::Backup) {
                self.observe(SmartObservation::BackupWon);
            }
            self.0.decision.first_response();
            self.observe(SmartObservation::FirstResponse(
                now.saturating_duration_since(sent),
            ));
        } else {
            self.0.decision.udp_progress();
            if state
                .last_progress
                .is_some_and(|at| now.duration_since(at) < PROGRESS_INTERVAL)
            {
                return;
            }
            self.observe(SmartObservation::UdpProgress);
        }
        state.last_progress = Some(now);
    }

    fn observe(&self, observation: SmartObservation) {
        self.0.groups.observe_smart(self.candidate(), observation);
    }

    fn expire(&self, state: &mut State) {
        let now = Instant::now();
        if let Some(sent) = state
            .pending
            .iter()
            .rev()
            .find(|p| p.watch && now.duration_since(p.sent) >= self.0.budget)
            .map(|p| p.sent)
        {
            // Account for due requests together. A later Initial may still be
            // awaiting another QUIC connection on the same tuple.
            for pending in &mut state.pending {
                if !matches!(state.protocol, Protocol::Quic)
                    || now.duration_since(pending.sent) >= self.0.budget
                {
                    pending.watch = false;
                }
            }
            self.0.decision.udp_silence();
            self.observe(SmartObservation::UdpSilence(now.duration_since(sent)));
            state.last_progress = None;
        }
    }

    fn arm(&self, state: &mut State) {
        let next = state
            .pending
            .iter()
            .find(|p| p.watch)
            .map(|p| p.sent + self.0.budget);
        if state.timer.as_ref().map(|(at, _)| *at) == next {
            return;
        }
        if let Some((_, old)) = state.timer.take() {
            old.abort();
        }
        let Some(deadline) = next else {
            return;
        };
        let weak = Arc::downgrade(&self.0);
        let timer = tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(inner) = weak.upgrade() {
                let flow = UdpFlow(inner);
                let mut state = flow.state();
                // An aborted callback can already be waiting for the lock.
                if !state.closed && state.timer.as_ref().is_some_and(|(at, _)| *at == deadline) {
                    state.timer.take();
                    flow.expire(&mut state);
                    flow.arm(&mut state);
                }
            }
        });
        state.timer = Some((deadline, timer));
    }

    /// EOF on an idle UDP-over-stream association is ordinary proxy cleanup.
    /// Even when the application is sending, one-way traffic expects no reply.
    pub(crate) fn read_failed(&self) {
        let mut state = self.state();
        if state.sent_since_response && state.pending.iter().any(|p| p.watch) {
            self.record_failure(&mut state);
        }
    }

    pub(crate) fn discard_pending(&self) {
        let mut state = self.state();
        state.pending.clear();
        state.sent_since_response = false;
        self.arm(&mut state);
    }

    pub(crate) fn failed(&self) {
        self.record_failure(&mut self.state());
    }

    fn record_failure(&self, state: &mut State) {
        if state.closed || state.transport_failed {
            return;
        }
        state.transport_failed = true;
        state.last_progress = None;
        for pending in &mut state.pending {
            pending.watch = false;
        }
        if let Some((_, timer)) = state.timer.take() {
            timer.abort();
        }
        self.observe(SmartObservation::TargetFailure);
        self.0.decision.udp_failed();
        self.0.groups.record_candidate_event(self.candidate(), "failed", "transport_failed");
    }

    pub(crate) fn end(&self) {
        let mut state = self.state();
        if !state.closed {
            self.expire(&mut state);
        }
        Self::close(&mut state);
    }

    pub(crate) fn cancel(&self) {
        Self::close(&mut self.state());
    }

    fn close(state: &mut State) {
        state.closed = true;
        state.pending.clear();
        if let Some((_, timer)) = state.timer.take() {
            timer.abort();
        }
    }
}

fn quic_initial(wire: &[u8], retry: Option<&QuicIds>) -> Option<QuicIds> {
    if wire.len() < 1200 {
        return None;
    }
    let header = LongHeader::parse_observed(wire)?;
    let retry_target = retry.is_some_and(|ids| {
        ids.version == header.version && ids.client == header.scid && ids.server == header.dcid
    });
    (header.initial && (header.dcid.len() >= 8 || retry_target) && !header.scid.is_empty()).then(
        || QuicIds {
            version: header.version,
            client: header.scid.to_vec(),
            server: header.dcid.to_vec(),
        },
    )
}

fn dns_exchange(wire: &[u8], response: bool) -> Option<Exchange> {
    let header = wire.get(..12)?;
    // A standard question with the matching QR bit; skip uncommon formats.
    if header[2] & 0xf8 != if response { 0x80 } else { 0 } || header[4..6] != [0, 1] {
        return None;
    }
    let mut hash = CORRELATION_HASH.build_hasher();
    header[..2].hash(&mut hash);
    let mut pos = 12;
    loop {
        let len = usize::from(*wire.get(pos)?);
        pos += 1;
        if len > 63 || pos + len - 12 > 255 {
            return None;
        }
        hash.write_u8(len as u8);
        if len == 0 {
            break;
        }
        for byte in wire.get(pos..pos + len)? {
            hash.write_u8(byte.to_ascii_lowercase());
        }
        pos += len;
    }
    wire.get(pos..pos + 4)?.hash(&mut hash); // QTYPE and QCLASS
    pos += 4;
    // Validate the boundaries of advertised records without allocating RDATA.
    let records: usize = header[6..12]
        .chunks_exact(2)
        .map(|n| usize::from(u16::from_be_bytes([n[0], n[1]])))
        .sum();
    for _ in 0..records {
        let start = pos;
        loop {
            let len = *wire.get(pos)?;
            pos += 1;
            if len == 0 {
                break;
            }
            if len & 0xc0 == 0xc0 {
                let dest = (usize::from(len & 0x3f) << 8) + usize::from(*wire.get(pos)?);
                if dest < 12 || dest >= pos - 1 {
                    return None;
                }
                pos += 1;
                break;
            }
            if len > 63 || pos + usize::from(len) - start > 255 {
                return None;
            }
            pos += usize::from(len);
        }
        let fixed = wire.get(pos..pos + 10)?;
        pos += 10 + usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
    }
    (pos == wire.len()).then(|| Exchange::Dns(hash.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Action, NetworkKind};
    use crate::geodata::Geodata;
    use crate::outbound::tls::ClientTls;
    use crate::rules::Target;

    fn registry() -> Arc<GroupRegistry> {
        let config = crate::load_config(
            "proxies:\n  - {name: A, type: socks5, server: 127.0.0.1, port: 3001, udp: true}\n  - {name: B, type: socks5, server: 127.0.0.1, port: 3002, udp: true}\nproxy-groups:\n  - {name: Smart, type: smart, proxies: [A, B]}\nrules: ['MATCH,Smart']\n", "test"
        ).unwrap().config;
        let dir = std::path::Path::new(".");
        let tls = Arc::new(ClientTls::new(&[]));
        let providers = crate::provider::finish(
            &config,
            crate::provider::prepare(&config, dir, &tls).unwrap(),
            Arc::new(Geodata::default()),
            dir,
            tls.clone(),
        )
        .unwrap();
        let groups = GroupRegistry::new(
            &config,
            providers,
            tls,
            Duration::from_secs(1),
            dir.into(),
            None,
            None,
        )
        .unwrap();
        groups.set_clock(Arc::new(|| Instant::now().into_std()));
        groups
    }

    fn pick(groups: &Arc<GroupRegistry>, port: u16) -> UdpFlow {
        let target = Target::new("192.0.2.1", None)
            .with_network(NetworkKind::Udp)
            .with_port(port);
        let action = Action::Group(groups.group_index("Smart").unwrap());
        let plan = groups
            .resolve_dial_plan(action, &target, true, true)
            .unwrap();
        UdpFlow::new(groups.clone(), plan.primary, port).unwrap()
    }

    fn phase(flow: &UdpFlow) -> String {
        serde_json::to_value(flow.decision()).unwrap()["phase"]
            .as_str()
            .unwrap()
            .into()
    }

    fn dns(letter: u8, reply: bool) -> Vec<u8> {
        vec![
            9,
            9,
            if reply { 0x81 } else { 1 },
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            letter,
            0,
            0,
            1,
            0,
            1,
        ]
    }

    async fn elapse(duration: Duration) {
        tokio::time::advance(duration).await;
        tokio::task::yield_now().await;
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_correlates_dns_and_expires_only_verified_windows() {
        let groups = registry();
        let flow = pick(&groups, 53);
        let request = dns(b'x', false);
        flow.received(&dns(b'x', true));
        assert_eq!(phase(&flow), "ready");
        flow.sent(&request);
        flow.received(&dns(b'y', true));
        flow.received(&request);
        let mut damaged = dns(b'x', true);
        damaged[7] = 1; // Advertised answer is missing.
        flow.received(&damaged);
        assert_eq!(phase(&flow), "sent");
        elapse(Duration::from_secs(4)).await;
        assert_eq!(phase(&flow), "unanswered");
        flow.sent(&request); // A duplicate transaction is not a second window.
        elapse(Duration::from_secs(4)).await;
        assert_eq!(pick(&groups, 53).candidate().leaf, "A");
        flow.sent(&dns(b'y', false));
        elapse(Duration::from_secs(4)).await;
        assert_eq!(pick(&groups, 53).candidate().leaf, "B");
        assert_eq!(pick(&groups, 5000).candidate().leaf, "A");
        assert_eq!(flow.candidate().leaf, "A");
        assert!(flow.is_current());
        flow.received(&dns(b'X', true));
        assert_eq!(phase(&flow), "first_downstream");
        groups.reset_smart_history();
        assert!(!flow.is_current());
        flow.end();
        flow.sent(&request);
        flow.received(&dns(b'y', true));
        assert_eq!(phase(&flow), "first_downstream");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_keeps_one_way_unknown_and_cancels_unfinished_observations() {
        let groups = registry();
        for _ in 0..3 {
            let flow = pick(&groups, 5000);
            flow.sent(b"telemetry");
            elapse(Duration::from_secs(8)).await;
            flow.end();
            assert_eq!(phase(&flow), "sent");
            assert_eq!(flow.candidate().leaf, "A");
            let early = pick(&groups, 53);
            early.sent(&dns(b'x', false));
            early.end();
            let cancelled = pick(&groups, 53);
            cancelled.sent(&dns(b'y', false));
            cancelled.cancel();
            let upper = pick(&groups, 53);
            upper.sent(&dns(b'z', false));
            upper.discard_pending();
            elapse(Duration::from_secs(4)).await;
            cancelled.received(&dns(b'y', true));
            assert_eq!(phase(&cancelled), "sent");
            assert_eq!(phase(&upper), "sent");
            upper.sent(&dns(b'z', false));
            upper.received(&dns(b'z', true));
            assert_eq!(phase(&upper), "first_downstream");
            assert_eq!(pick(&groups, 53).candidate().leaf, "A");
        }
        let flow = pick(&groups, 5000);
        flow.sent(b"ping");
        flow.received_from_proxy(b"pong", "192.0.2.4:5000".parse().unwrap());
        assert_eq!(phase(&flow), "sent");
        flow.received(b"pong");
        flow.sent(b"ping");
        flow.received(b"pong");
        assert_eq!(phase(&flow), "bidirectional");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_transport_failure_keeps_the_existing_leaf_and_a_reply_can_recover() {
        let groups = registry();
        let flow = pick(&groups, 5000);
        flow.sent(b"ping");
        flow.failed();
        flow.failed();
        assert_eq!(phase(&flow), "transport_failed");
        assert!(flow.is_current());
        assert_eq!(pick(&groups, 5000).candidate().leaf, "B");
        flow.received(b"pong");
        assert_eq!(phase(&flow), "first_downstream");
        assert_eq!(flow.candidate().leaf, "A");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_simultaneous_missing_queries_count_as_one_silence_window() {
        let groups = registry();
        let a = pick(&groups, 53);
        let b = pick(&groups, 53);
        a.sent(&dns(b'a', false));
        b.sent(&dns(b'b', false));
        elapse(Duration::from_secs(4)).await;
        assert_eq!(phase(&a), "unanswered");
        assert_eq!(phase(&b), "unanswered");
        assert_eq!(pick(&groups, 53).candidate().leaf, "A");
        b.sent(&dns(b'c', false));
        elapse(Duration::from_secs(4)).await;
        assert_eq!(pick(&groups, 53).candidate().leaf, "B");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_correlates_quic_ids_even_with_a_greased_server_fixed_bit() {
        let groups = registry();
        let flow = pick(&groups, 443);
        let mut initial = vec![
            0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 2, 0xab, 0xcd, 0, 20,
        ];
        initial.resize(1200, 0);
        let handshake = QuicHandshake::default();
        assert!(handshake.unanswered_for().is_none());
        assert!(handshake.queue_initial(&initial));
        assert!(handshake.unanswered_for().is_none());
        handshake.confirm_initial_sent();
        flow.sent(&initial);
        // Protected long header, greased fixed bit, wrong destination CID.
        let mut reply = vec![0x84, 0, 0, 0, 1, 2, 0xab, 0xee, 1, 7, 0, 20];
        reply.resize(reply.len() + 20, 0);
        handshake.received(&reply);
        assert!(handshake.unanswered_for().is_some());
        flow.received_from_proxy(&reply, "192.0.2.4:443".parse().unwrap());
        assert_eq!(phase(&flow), "sent");
        reply[7] = 0xcd;
        handshake.received(&reply);
        assert!(handshake.unanswered_for().is_none());
        flow.received_from_proxy(&reply, "192.0.2.4:443".parse().unwrap());
        assert_eq!(phase(&flow), "first_downstream");
        let flow = pick(&groups, 443);
        flow.sent(&initial);
        let mut negotiation = vec![
            0x81, 0, 0, 0, 0, 2, 0xab, 0xcd, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1,
        ];
        flow.received_from_proxy(&negotiation, "192.0.2.4:443".parse().unwrap()); // Offered version is invalid in VN.
        assert_eq!(phase(&flow), "sent");
        negotiation[20] = 2;
        flow.received_from_proxy(&negotiation, "192.0.2.4:443".parse().unwrap());
        assert_eq!(phase(&flow), "first_downstream");
    }

    /// A cleartext header fixture for passive correlation. Encrypted application
    /// data is exercised by the SOCKS and TUN Quinn integration tests.
    fn initial(version: u32, dcid: &[u8], token: &[u8], client: &[u8]) -> Vec<u8> {
        let mut out = vec![if version == 1 { 0xc0 } else { 0xd0 }];
        out.extend_from_slice(&version.to_be_bytes());
        out.push(dcid.len() as u8);
        out.extend_from_slice(dcid);
        out.push(client.len() as u8);
        out.extend_from_slice(client);
        out.push(token.len() as u8);
        out.extend_from_slice(token);
        out.push(20);
        out.resize(1200, 0);
        out
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_binds_remote_quic_peer_and_fences_cid_rotation_evidence() {
        let flow = pick(&registry(), 443);
        let actual = "192.0.2.4:443".parse().unwrap();
        let foreign = "192.0.2.5:443".parse().unwrap();
        let wrong_port = "192.0.2.4:5555".parse().unwrap();
        let ids = [0xab, 0xcd];
        let orig = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut resumed = initial(1, &orig, &[], &ids);
        resumed[0] &= !0x40; // Cached QUIC fixed-bit greasing on a resumed Initial.
        flow.sent(&resumed);
        let mut first = initial(1, &ids, &[], &orig);
        first[6] ^= 1;
        flow.received_from_proxy(&first, foreign);
        assert_eq!(phase(&flow), "sent");
        first[6] ^= 1;
        flow.received_from_proxy(&first, actual);
        let mut rotated = vec![0x40, 0xef, 0xab];
        rotated.resize(40, 9);
        flow.sent(b"app frame");
        flow.received_from_proxy(&rotated, foreign);
        flow.received_from_proxy(&rotated, wrong_port);
        flow.received_from_proxy(&rotated, actual);
        flow.received_from_proxy(&rotated, actual);
        assert_eq!(phase(&flow), "first_downstream");
        flow.sent(b"another app frame");
        elapse(Duration::from_secs(4)).await;
        flow.received_from_proxy(&rotated, actual);
        assert_eq!(phase(&flow), "first_downstream");
        flow.sent(b"third frame");
        flow.received_from_proxy(&rotated, foreign);
        assert_eq!(phase(&flow), "first_downstream");
        flow.received_from_proxy(&rotated, actual);
        assert_eq!(phase(&flow), "bidirectional");
        flow.sent(b"encrypted one-way frame");
        elapse(Duration::from_secs(5)).await;
        assert_eq!(phase(&flow), "bidirectional");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_version_negotiation_and_retry_keep_the_next_initial_observable() {
        let actual = "192.0.2.4:443".parse().unwrap();
        let other = "192.0.2.6:443".parse().unwrap();
        let client = [0xab, 0xcd];
        let orig = [1, 2, 3, 4, 5, 6, 7, 8];
        let offered = initial(1, &orig, &[], &client);
        let groups = registry();
        let negotiated = pick(&groups, 443);
        negotiated.sent(&offered);
        let vn = hex::decode("810000000002abcd0801020304050607086b3343cf").unwrap();
        negotiated.received_from_proxy(&vn, actual);
        assert_eq!(phase(&negotiated), "first_downstream");
        negotiated.sent(&initial(0x6b3343cf, &orig, &[], &client));
        negotiated.received_from_proxy(&initial(1, &client, &[], &orig), actual);
        let accepted = initial(0x6b3343cf, &client, &[], &orig);
        negotiated.received_from_proxy(&accepted, other);
        elapse(Duration::from_secs(4)).await;
        assert_eq!(phase(&negotiated), "unanswered");
        negotiated.received_from_proxy(&accepted, actual);
        assert_eq!(phase(&negotiated), "bidirectional");

        let retried = pick(&groups, 443);
        retried.sent(&offered);
        // Independently tagged with Node AES-128-GCM, using the RFC 9001 key,
        // nonce, and the original 8-byte DCID above.
        let mut retry =
            hex::decode("f00000000102abcd02efad746f6b656e0891b9d301a0359a34ca93ba7353db4d")
                .unwrap();
        retry[15] ^= 1;
        retried.received_from_proxy(&retry, other);
        assert_eq!(phase(&retried), "sent");
        retry[15] ^= 1;
        retried.received_from_proxy(&retry, actual);
        assert_eq!(phase(&retried), "first_downstream");
        retried.sent(&initial(1, &[0xef, 0xad], b"token", &client));
        elapse(Duration::from_secs(4)).await;
        assert_eq!(phase(&retried), "unanswered");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_an_existing_quic_connection_cannot_answer_a_different_initial() {
        let flow = pick(&registry(), 443);
        let actual = "192.0.2.4:443".parse().unwrap();
        let server = [1, 2, 3, 4, 5, 6, 7, 8];
        let first = [1, 2];
        let second = [3, 4];
        flow.sent(&initial(1, &server, &[], &first));
        flow.received_from_proxy(&initial(1, &first, &[], &server), actual);
        flow.sent(&initial(1, &server, &[], &second));
        flow.received_from_proxy(&[0x40, 1, 2, 42], actual);
        elapse(Duration::from_secs(4)).await;
        assert_eq!(phase(&flow), "unanswered");
        flow.received_from_proxy(&initial(1, &second, &[], &server), actual);
        assert_eq!(phase(&flow), "bidirectional");
    }

    #[cfg(feature = "device-vpn")]
    #[tokio::test(start_paused = true)]
    async fn smart_udp_uses_the_trusted_rule_name_for_sites_sharing_an_ip() {
        let groups = registry();
        let pick_site = |host: &str| {
            let mut target = Target::new("192.0.2.1", None)
                .with_network(NetworkKind::Udp)
                .with_port(443);
            target.apply_sniffed_host(host.to_owned(), false);
            let action = Action::Group(groups.group_index("Smart").unwrap());
            groups
                .resolve_dial_plan(action, &target, true, true)
                .unwrap()
                .primary
        };
        let one = pick_site("conference.example.org");
        groups.observe_smart(&one, SmartObservation::TargetFailure);
        assert_eq!(pick_site("conference.example.org").leaf, "B");
        assert_eq!(pick_site("streaming.example.net").leaf, "A");
        assert_eq!(pick(&groups, 443).candidate().leaf, "A");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_passive_close_does_not_penalize_idle_or_one_way_flows() {
        let groups = registry();
        let telemetry = pick(&groups, 6000);
        telemetry.sent(b"one-way");
        telemetry.read_failed();
        assert_eq!(pick(&groups, 6000).candidate().leaf, "A");
        let dns_flow = pick(&groups, 53);
        dns_flow.sent(&dns(1, false));
        dns_flow.received(&dns(1, true));
        dns_flow.read_failed();
        assert_eq!(pick(&groups, 53).candidate().leaf, "A");
        dns_flow.sent(&dns(2, false));
        dns_flow.read_failed();
        assert_eq!(pick(&groups, 53).candidate().leaf, "B");
        assert_eq!(dns_flow.candidate().leaf, "A");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_udp_retains_a_slow_targets_response_budget() {
        let groups = registry();
        for n in 0..2 {
            let flow = pick(&groups, 53);
            flow.sent(&dns(n, false));
            elapse(Duration::from_millis(600)).await;
            flow.received(&dns(n, true));
            flow.end();
        }
        let slow = pick(&groups, 53);
        slow.sent(&dns(3, false));
        elapse(Duration::from_secs(2)).await;
        assert_eq!(phase(&slow), "sent");
        slow.received(&dns(3, true));
        assert_eq!(phase(&slow), "first_downstream");
    }
}
