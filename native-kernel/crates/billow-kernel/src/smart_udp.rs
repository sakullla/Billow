//! Observe the datagrams the application actually sends along one pinned route.
//! The transport owns the flow key and validates the peer before reporting a reply.
use std::collections::{hash_map::RandomState, VecDeque};
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::groups::{DialCandidate, GroupRegistry, SmartObservation};
use crate::smart_tcp::FlowDecision;
use crate::sniff::quic_header::{negotiated_versions, LongHeader};

const MAX_PENDING: usize = 8;
const PROGRESS_INTERVAL: Duration = Duration::from_secs(2);

/// Keep short-lived correlation keys, never DNS names, bodies or raw packets.
#[derive(PartialEq, Eq)]
enum Exchange {
    Dns(u64),
    Quic {
        version: u32,
        client: Vec<u8>,
        original: Vec<u8>,
    },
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
    last_response: Option<Instant>,
    last_progress: Option<Instant>,
    sent_since_response: bool,
    transport_failed: bool,
    pending: VecDeque<Pending>,
    timer: Option<JoinHandle<()>>,
    closed: bool,
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.take() {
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
        let baseline = candidate
            .smart
            .iter()
            .filter_map(|token| token.response_baseline)
            .max();
        // Measured paths get several RTTs of slack. A cold path uses a
        // conservative budget even if unrelated nodes have low probe latency.
        let budget = baseline.map_or(Duration::from_secs(3), |rtt| {
            rtt.saturating_mul(6)
                .saturating_add(Duration::from_millis(40))
                .max(Duration::from_millis(150))
        });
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
        let key = match state.protocol {
            Protocol::Dns => dns_exchange(payload, false),
            Protocol::Datagram => None,
            Protocol::Quic | Protocol::Undecided => {
                let key = quic_initial(payload);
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
        self.receive(payload, true);
    }

    /// A proxy resolved the original hostname and returned an unverified IP.
    /// Credit only a request-specific reply carried by this transport.
    pub(crate) fn received_correlated(&self, payload: &[u8]) {
        self.receive(payload, false);
    }

    fn receive(&self, payload: &[u8], verified_peer: bool) {
        let mut state = self.state();
        if state.closed {
            return;
        }
        let Some(first) = state.first_send else {
            return;
        };
        let index = match state.protocol {
            Protocol::Dns => {
                let Some(key) = dns_exchange(payload, true) else {
                    return;
                };
                let Some(index) = state.pending.iter().position(|p| p.key == key) else {
                    return;
                };
                Some(index)
            }
            Protocol::Quic => {
                let index = if let Some(header) = LongHeader::parse_response(payload) {
                    // All protected server long headers include an AEAD tag.
                    if header.end - header.number_start < 16 {
                        return;
                    }
                    state.pending.iter().position(|p| matches!(&p.key,
                        Exchange::Quic { version, client, .. } if *version == header.version && client == header.dcid))
                } else if let Some((dcid, scid, versions)) = negotiated_versions(payload) {
                    state.pending.iter().position(|p| matches!(&p.key,
                        Exchange::Quic { version, client, original } if client == dcid && original == scid
                            && !versions.chunks_exact(4).any(|v| v == version.to_be_bytes())))
                } else {
                    None
                };
                let Some(index) = index else {
                    return;
                };
                Some(index)
            }
            _ if verified_peer => None,
            _ => return,
        };
        let sent = if let Some(index) = index {
            state
                .pending
                .remove(index)
                .expect("matched pending exchange")
                .sent
        } else {
            if !state.sent_since_response {
                return;
            }
            first
        };
        let now = Instant::now();
        // Any valid reply disproves a complete blackhole for overlapping sends.
        for pending in &mut state.pending {
            pending.watch = false;
        }
        if let Some(timer) = state.timer.take() {
            timer.abort();
        }
        let first_response = state.last_response.replace(now).is_none();
        state.sent_since_response = false;
        state.transport_failed = false;
        if matches!(state.protocol, Protocol::Quic) {
            // Later encrypted ACKs and application datagrams do not reliably
            // require individual responses.
            state.protocol = Protocol::Datagram;
            state.pending.clear();
        }
        if first_response {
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
            // Overlapping unanswered requests constitute one silence window.
            for pending in &mut state.pending {
                pending.watch = false;
            }
            self.0.decision.udp_silence();
            self.observe(SmartObservation::UdpSilence(now.duration_since(sent)));
            state.last_progress = None;
        }
    }

    fn arm(&self, state: &mut State) {
        if state.timer.is_some() {
            return;
        }
        let Some(pending) = state.pending.iter().find(|p| p.watch) else {
            return;
        };
        let deadline = pending.sent + self.0.budget;
        let weak = Arc::downgrade(&self.0);
        state.timer = Some(tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(inner) = weak.upgrade() {
                let flow = UdpFlow(inner);
                let mut state = flow.state();
                if !state.closed {
                    // An aborted callback might already be waiting for the lock.
                    // Only retire the active timer when its own deadline is due.
                    if state
                        .pending
                        .iter()
                        .any(|p| p.watch && p.sent + flow.0.budget <= Instant::now())
                    {
                        flow.expire(&mut state);
                        state.timer.take();
                    }
                }
            }
        }));
    }

    /// EOF on an idle UDP-over-stream association is ordinary proxy cleanup.
    /// Even when the application is sending, one-way traffic expects no reply.
    pub(crate) fn read_failed(&self) {
        let mut state = self.state();
        if state.sent_since_response && state.pending.iter().any(|p| p.watch) {
            self.record_failure(&mut state);
        }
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
        if let Some(timer) = state.timer.take() {
            timer.abort();
        }
        self.observe(SmartObservation::TargetFailure);
        self.0.decision.udp_failed();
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
        if let Some(timer) = state.timer.take() {
            timer.abort();
        }
    }
}

fn quic_initial(wire: &[u8]) -> Option<Exchange> {
    if wire.len() < 1200 {
        return None;
    }
    let header = LongHeader::parse(wire)?;
    (header.initial && header.dcid.len() >= 8 && !header.scid.is_empty()).then(|| Exchange::Quic {
        version: header.version,
        client: header.scid.to_vec(),
        original: header.dcid.to_vec(),
    })
}

fn dns_exchange(wire: &[u8], response: bool) -> Option<Exchange> {
    let header = wire.get(..12)?;
    // A standard question with the matching QR bit; skip uncommon formats.
    if header[2] & 0xf8 != if response { 0x80 } else { 0 } || header[4..6] != [0, 1] {
        return None;
    }
    static HASH: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    let mut hash = HASH.build_hasher();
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
            elapse(Duration::from_secs(4)).await;
            cancelled.received(&dns(b'y', true));
            assert_eq!(phase(&cancelled), "sent");
            assert_eq!(pick(&groups, 53).candidate().leaf, "A");
        }
        let flow = pick(&groups, 5000);
        flow.sent(b"ping");
        flow.received_correlated(b"pong");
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
        flow.sent(&initial);
        // Protected long header, greased fixed bit, wrong destination CID.
        let mut reply = vec![0x84, 0, 0, 0, 1, 2, 0xab, 0xee, 1, 7, 0, 20];
        reply.resize(reply.len() + 20, 0);
        flow.received_correlated(&reply);
        assert_eq!(phase(&flow), "sent");
        reply[7] = 0xcd;
        flow.received_correlated(&reply);
        assert_eq!(phase(&flow), "first_downstream");
        let flow = pick(&groups, 443);
        flow.sent(&initial);
        let mut negotiation = vec![
            0x81, 0, 0, 0, 0, 2, 0xab, 0xcd, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1,
        ];
        flow.received_correlated(&negotiation); // Offered version is invalid in VN.
        assert_eq!(phase(&flow), "sent");
        negotiation[20] = 2;
        flow.received_correlated(&negotiation);
        assert_eq!(phase(&flow), "first_downstream");
    }

    #[cfg(feature = "device-vpn")]
    #[tokio::test(start_paused = true)]
    async fn smart_udp_uses_the_trusted_rule_name_for_sites_sharing_an_ip() {
        let groups = registry();
        let pick_site = |host: &str| {
            let mut target = Target::new("192.0.2.1", None)
                .with_network(NetworkKind::Udp)
                .with_port(443);
            target.set_sniffed_host(host.to_owned());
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
