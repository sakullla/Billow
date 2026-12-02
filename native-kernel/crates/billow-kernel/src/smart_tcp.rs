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

use crate::config::NetworkKind;
use crate::engine::{direct_stream, SessionContext};
use crate::groups::{DialCandidate, DialPlan, GroupRegistry, Selected, SmartObservation};
use crate::outbound::{self, BoxStream, DialError};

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
                token.reason.as_str()
            },
            phase: Arc::new(AtomicU8::new(0)),
        })
    }

    pub(crate) fn first_response(&self) {
        self.phase.store(1, Ordering::Relaxed);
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
            _ => "transfer",
        };
        obj.serialize_field("phase", phase)?;
        obj.end()
    }
}

pub(crate) struct OpenedTcp {
    pub stream: BoxStream,
    pub chains: Vec<String>,
    pub outbound: String,
    pub smart_decision: Option<FlowDecision>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum TcpDialFailure {
    #[error("{label}: {source}")]
    Direct { label: String, source: DialError },
    #[error("{0}")]
    Other(String),
}

impl TcpDialFailure {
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
    outbound: String,
}

async fn open(
    session: &SessionContext,
    route: &DialCandidate,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
    deadline: Instant,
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
                        outbound: format!("DIRECT {peer}"),
                    })
                }
                Ok(Err(error)) | Err(error) => Err(TcpDialFailure::Direct {
                    label: format!("DIRECT {}", target.authority()),
                    source: error,
                }),
            }
        }
        Selected::Proxy { proxy, .. } => {
            let hops = groups.proxy_chain(proxy, NetworkKind::Tcp).map_err(|e| {
                groups.note_dial_failure(&route.path, &e.to_string());
                TcpDialFailure::Other(e.to_string())
            })?;
            let hops: Vec<_> = hops.iter().map(Arc::as_ref).collect();
            let dial = outbound::dial_chain(&hops, &target, timeout, &session.runtime.tls);
            let result = outbound::with_dial_timeout(timeout, async {
                match &session.runtime.dns {
                    Some(dns) => outbound::with_proxy_dns(dns.clone(), dial).await,
                    None => dial.await,
                }
            })
            .await;
            match result {
                Ok(Ok(dialed)) => {
                    let chain = hops
                        .iter()
                        .map(|p| p.name.as_str())
                        .collect::<Vec<_>>()
                        .join("->");
                    Ok(Connection {
                        stream: dialed.stream,
                        outbound: format!(
                            "proxy={} type={} server={} chain={chain}",
                            proxy.name,
                            proxy.type_name(),
                            dialed.server
                        ),
                    })
                }
                Ok(Err(error)) | Err(error) => {
                    if !route.smart.is_empty() {
                        // A TCP refusal connecting to the proxy server is node
                        // evidence. Its own rejection of a CONNECT target is not.
                        let node_failure = matches!(&error, DialError::Connect { .. })
                            && hops.last().is_some_and(|p| {
                                !matches!(p.protocol, crate::proxies::Protocol::Direct)
                            });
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
                        Err(TcpDialFailure::Other(format!("{}: {error}", proxy.name)))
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
        Ok(_) => {
            groups.note_dial_success(&route.path);
            groups.observe_smart(route, SmartObservation::DialReady(start.elapsed()));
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

/// A port-reachable proxy can require the first real write before it verifies
/// the remote service. Returning its stream commits the winner; read/write
/// errors after this point are never handed back to the dial coordinator.
pub(crate) async fn dial(
    session: &SessionContext,
    plan: DialPlan,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
    deadline: Instant,
) -> Result<OpenedTcp, TcpDialFailure> {
    let groups = &session.runtime.groups;
    let DialPlan { primary, backup } = plan;
    let primary_dial = open(session, &primary, host, ip, port, deadline);
    tokio::pin!(primary_dial);
    let backup = backup.as_ref().filter(|_| {
        std::env::var_os("BILLOW_SMART_DISABLE_BACKUP").as_deref()
            != Some(std::ffi::OsStr::new("1"))
    });
    let (connection, chosen, used_backup) = if let Some(alt) = backup {
        // Without history, only an explicit primary failure enables a second
        // attempt. With history, allow normal local jitter before hedging.
        let baseline = primary
            .smart
            .iter()
            .filter_map(|token| token.dial_baseline)
            .max();
        let wake = baseline
            .map(|d| {
                (Instant::now() + d.saturating_mul(2).max(Duration::from_millis(50))).min(deadline)
            })
            .unwrap_or(deadline);
        let first = tokio::select! {
            biased;
            result = &mut primary_dial => Some(result),
            _ = tokio::time::sleep_until(wake) => None,
        };
        match first {
            Some(Ok(conn)) => (conn, &primary, false),
            Some(Err(error)) => {
                let Some(_slots) = groups.try_smart_backup(alt) else {
                    return Err(error);
                };
                (
                    open(session, alt, host, ip, port, deadline).await?,
                    alt,
                    true,
                )
            }
            None => {
                if let Some(_slots) = (Instant::now() < deadline)
                    .then(|| groups.try_smart_backup(alt))
                    .flatten()
                {
                    let alternate_dial = open(session, alt, host, ip, port, deadline);
                    tokio::pin!(alternate_dial);
                    tokio::select! {
                        biased;
                        result = &mut primary_dial => match result {
                            Ok(conn) => (conn, &primary, false),
                            Err(_) => (alternate_dial.await?, alt, true),
                        },
                        result = &mut alternate_dial => match result {
                            Ok(conn) => (conn, alt, true),
                            Err(_) => (primary_dial.await?, &primary, false),
                        },
                    }
                } else {
                    (primary_dial.await?, &primary, false)
                }
            }
        }
    } else {
        (primary_dial.await?, &primary, false)
    };
    let mut chains = vec![chosen.leaf.clone()];
    chains.extend(chosen.path.iter().rev().cloned());
    let decision = FlowDecision::for_candidate(chosen, used_backup);
    let stream = if let Some(decision) = decision.as_ref() {
        if used_backup {
            groups.observe_smart(chosen, SmartObservation::BackupWon);
        }
        Box::new(ObservedStream {
            stream: connection.stream,
            groups: groups.clone(),
            candidate: chosen.clone(),
            decision: decision.clone(),
            last_write: None,
            first_downstream: None,
            bytes: 0,
            read_failed: false,
        }) as BoxStream
    } else {
        connection.stream
    };
    Ok(OpenedTcp {
        stream,
        chains,
        outbound: connection.outbound,
        smart_decision: decision,
    })
}

const TRANSFER_SAMPLE: usize = 1024 * 1024;

struct ObservedStream {
    stream: BoxStream,
    groups: Arc<GroupRegistry>,
    candidate: DialCandidate,
    decision: FlowDecision,
    last_write: Option<Instant>,
    first_downstream: Option<Instant>,
    bytes: usize,
    read_failed: bool,
}

impl AsyncRead for ObservedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.stream).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let n = buf.filled().len() - before;
            if n > 0 {
                let now = Instant::now();
                if self.first_downstream.is_none() {
                    self.first_downstream = Some(now);
                    self.decision.first_response();
                    // Idle browser preconnects and user think time before the
                    // first write have no request/response latency sample.
                    if let Some(sent) = self.last_write {
                        self.groups.observe_smart(
                            &self.candidate,
                            SmartObservation::FirstResponse(now.saturating_duration_since(sent)),
                        );
                    }
                }
                if self.bytes < TRANSFER_SAMPLE {
                    self.bytes = self.bytes.saturating_add(n);
                    if self.bytes >= TRANSFER_SAMPLE {
                        let elapsed =
                            now.saturating_duration_since(self.first_downstream.unwrap_or(now));
                        if self.last_write.is_some() {
                            self.groups.observe_smart(
                                &self.candidate,
                                SmartObservation::Transfer {
                                    bytes: self.bytes,
                                    elapsed,
                                },
                            );
                        }
                        self.decision.transfer();
                    }
                }
            }
        } else if let Poll::Ready(Err(error)) = &poll {
            if !self.read_failed
                && self.last_write.is_some()
                && self.first_downstream.is_none()
                && matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::InvalidData
                )
            {
                self.read_failed = true;
                self.groups
                    .observe_smart(&self.candidate, SmartObservation::TargetFailure);
            }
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
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) && self.first_downstream.is_none() {
            self.last_write = Some(Instant::now());
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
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

        let candidate = inner.primary;
        let make_stream = || {
            let (upstream, peer) = tokio::io::duplex(16 * 1024);
            let decision = FlowDecision::for_candidate(&candidate, false).unwrap();
            (
                ObservedStream {
                    stream: Box::new(upstream),
                    groups: groups.clone(),
                    candidate: candidate.clone(),
                    decision: decision.clone(),
                    last_write: None,
                    first_downstream: None,
                    bytes: 0,
                    read_failed: false,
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
        kernel.stop().unwrap();
    }
}
