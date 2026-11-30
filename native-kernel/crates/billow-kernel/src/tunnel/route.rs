//! Routing for the packet tunnel (feature `ios-vpn`).
//!
//! The iOS Packet Tunnel is a second entry point into the same engine the
//! mixed listener uses: a device flow is turned into a [`crate::rules::Target`]
//! and evaluated against the *current generation's* rules, proxy groups and
//! DNS, then dialled through the selected outbound. The decision code mirrors
//! `engine::serve_request`/`engine::serve_udp_associate` (rule -> group ->
//! direct/proxy) so a configuration behaves the same whether the connection
//! arrives through the listener or through the tunnel.
//!
//! Everything here is `pub(crate)`: only [`crate::tunnel::Tunnel`] uses it.

use std::net::{IpAddr, SocketAddr};

use crate::config::{Action, InType, NetworkKind};
use crate::engine::{
    direct_stream, pre_handle_destination, rule_decision, rule_payload_text,
    rule_type_name, SessionContext,
};
use crate::groups::Selected;
use crate::outbound::{self, BoxStream, DialError};
use crate::rules::{RuleMatch, Target};

/// Where a device flow goes.
pub(crate) enum Route {
    /// Dial locally (pinned `DIRECT`).
    Direct,
    /// Dial through the leaf outbound of the rule; `path` is the group chain
    /// outward.
    Proxy {
        proxy: std::sync::Arc<crate::proxies::Proxy>,
        path: Vec<String>,
    },
}

/// One routed TCP flow, ready to relay bytes.
pub(crate) struct RoutedTcp {
    pub stream: BoxStream,
    pub rule: String,
    pub rule_payload: String,
    pub rule_kind: String,
    /// `DIRECT` or `proxy=<name> type=<type> server=<addr> chain=<a->b>`.
    pub outbound: String,
    /// Pinned `chains` for `/connections`.
    pub chains: Vec<String>,
    pub host: String,
    pub ip: Option<IpAddr>,
}

/// A refused flow with the reason the extension logs and reports.
pub(crate) struct RouteFailure {
    pub reason: String,
}

/// The destination a device flow asks for: the packet address, mapped back
/// through fake-ip/hosts exactly like an inbound request (`preHandleMetadata`).
pub(crate) async fn destination(
    session: &SessionContext,
    addr: IpAddr,
    port: u16,
    network: NetworkKind,
    source: std::net::SocketAddr,
    dscp: u8,
) -> Result<Target, String> {
    let (host, ip) = pre_handle_destination(session, "", Some(addr)).await?;
    Ok(device_target(
        session,
        SocketAddr::new(addr, port),
        source,
        network,
        dscp,
        &host,
        ip,
    ))
}

pub(crate) fn device_target(
    session: &SessionContext,
    device_destination: SocketAddr,
    source: SocketAddr,
    network: NetworkKind,
    dscp: u8,
    host: &str,
    ip: Option<IpAddr>,
) -> Target {
    let mut target = Target::new(host, ip)
        .with_port(device_destination.port())
        .with_network(network)
        .with_source(source.ip(), source.port())
        .with_process_peer(Some(device_destination))
        .with_inbound(session.listen_port(), InType::Tun);
    target.dscp = dscp;
    target
}

/// Rule decision plus group resolution for `target`.
pub(crate) async fn decide(
    session: &SessionContext,
    target: &mut Target,
) -> Result<(Route, RuleMatch), RouteFailure> {
    let (decision, selected) = rule_decision(session, target).await;
    let rule = decision.to_string();
    match decision.action {
        Action::Reject | Action::RejectDrop => {
            return Err(RouteFailure {
                reason: format!("{rule} (rule)"),
            })
        }
        _ => {}
    }
    let selected = match selected {
        Ok(selected) => selected,
        Err(error) => {
            return Err(RouteFailure {
                reason: format!("group resolution for {rule}: {error}"),
            })
        }
    };
    let route = match selected {
        Selected::Direct => Route::Direct,
        Selected::Reject => {
            return Err(RouteFailure {
                reason: format!("{rule} (group member: REJECT)"),
            })
        }
        Selected::RejectDrop => {
            return Err(RouteFailure {
                reason: format!("{rule} (group member: REJECT-DROP)"),
            })
        }
        Selected::Proxy { proxy, path } => {
            if target.network == Some(NetworkKind::Udp) && session.runtime.groups.path_disables_udp(&path) {
                return Err(RouteFailure {
                    reason: format!("{rule} (group {} sets disable-udp)", path.join("->")),
                });
            }
            Route::Proxy { proxy, path }
        }
    };
    Ok((route, decision))
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum TcpDialFailure {
    #[error("{label}: {source}")]
    Direct { label: String, source: DialError },
    #[error("{0}")]
    Other(String),
}

impl TcpDialFailure {
    fn direct(host: String, ip: Option<IpAddr>, port: u16, source: DialError) -> Self {
        let label = if host.is_empty() {
            ip.map(|ip| format!("DIRECT {}", SocketAddr::new(ip, port)))
                .unwrap_or_else(|| "DIRECT".to_string())
        } else {
            format!("DIRECT {}", outbound::Target { host, port }.authority())
        };
        Self::Direct { label, source }
    }

    /// Android's reachability check can probe a LAN host's TCP Echo port.
    /// A reset from the target answers that probe even without an Echo service.
    pub(crate) fn is_lan_echo_refusal(&self, dst: SocketAddr) -> bool {
        let local = match dst.ip().to_canonical() {
            IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        };
        dst.port() == 7 && local && matches!(
            self, Self::Direct { source: DialError::Connect { addr, source }, .. }
                if source.kind() == std::io::ErrorKind::ConnectionRefused
                    && addr.parse::<SocketAddr>().is_ok_and(|peer| peer == dst)
        )
    }
}

/// Dial one TCP flow through the decided route (same selection the mixed
/// listener performs; only the reply/relay part differs).
pub(crate) async fn dial_tcp(
    session: &SessionContext,
    route: Route,
    decision: &RuleMatch,
    target: &Target,
    host: String,
    ip: Option<IpAddr>,
    timeout: std::time::Duration,
) -> Result<RoutedTcp, TcpDialFailure> {
    let rule = decision.to_string();
    let rule_kind = rule_type_name(&decision.rule.matcher);
    let rule_payload = rule_payload_text(&decision.rule.matcher);
    let port = target.port;
    let (stream, outbound, chains): (BoxStream, String, Vec<String>) = match route {
        Route::Direct => {
            let stream = match outbound::with_dial_timeout(
                timeout,
                direct_stream(session, &host, ip, port),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) | Err(error) => {
                    return Err(TcpDialFailure::direct(host, ip, port, error));
                }
            };
            let _ = stream.set_nodelay(true);
            let peer = stream
                .peer_addr()
                .map(|addr| addr.to_string())
                .unwrap_or_else(|_| "?".to_string());
            (
                Box::new(stream) as BoxStream,
                format!("DIRECT {peer}"),
                vec!["DIRECT".to_string()],
            )
        }
        Route::Proxy { proxy, path } => {
            let chain = session.runtime.groups.proxy_chain(&proxy, NetworkKind::Tcp)
                .map_err(|error| {
                    let reason = error.to_string();
                    session.runtime.groups.note_dial_failure(&path, &reason);
                    TcpDialFailure::Other(reason)
                })?;
            let hops: Vec<_> = chain.iter().map(std::sync::Arc::as_ref).collect();
            let dial_host = if host.is_empty() {
                ip.map(|ip| ip.to_string()).unwrap_or_default()
            } else {
                host.clone()
            };
            let dial_target = outbound::Target {
                host: dial_host,
                port,
            };
            let dial = async {
                match &session.runtime.dns {
                    Some(dns) => {
                        outbound::with_proxy_dns(
                            dns.clone(),
                            outbound::dial_chain(
                                &hops,
                                &dial_target,
                                timeout,
                                &session.runtime.tls,
                            ),
                        )
                        .await
                    }
                    None => {
                        outbound::dial_chain(&hops, &dial_target, timeout, &session.runtime.tls)
                            .await
                    }
                }
            };
            match outbound::with_dial_timeout(timeout, dial).await {
                Err(DialError::Timeout(_)) => {
                    session.runtime.groups.note_dial_failure(&path, "timeout");
                    return Err(TcpDialFailure::Other(format!("{}: dial timed out after {timeout:?}", proxy.name)));
                }
                Ok(Err(error)) | Err(error) => {
                    session
                        .runtime
                        .groups
                        .note_dial_failure(&path, &error.to_string());
                    if matches!(proxy.protocol, crate::proxies::Protocol::Direct) {
                        return Err(TcpDialFailure::Direct { label: proxy.name.clone(), source: error });
                    }
                    return Err(TcpDialFailure::Other(format!("{}: {error}", proxy.name)));
                }
                Ok(Ok(dialed)) => {
                    session.runtime.groups.note_dial_success(&path);
                    let label = hops
                        .iter()
                        .map(|hop| hop.name.as_str())
                        .collect::<Vec<_>>()
                        .join("->");
                    let mut names = vec![proxy.name.clone()];
                    names.extend(path.iter().rev().cloned());
                    (
                        dialed.stream,
                        format!(
                            "proxy={} type={} server={} chain={label}",
                            proxy.name,
                            proxy.type_name(),
                            dialed.server
                        ),
                        names,
                    )
                }
            }
        }
    };
    Ok(RoutedTcp {
        stream,
        rule,
        rule_payload,
        rule_kind,
        outbound,
        chains,
        host,
        ip,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_refusal_matches_only_a_direct_lan_echo_connection_reset_by_the_target() {
        let failure = |dst: SocketAddr, kind| {
            TcpDialFailure::direct(String::new(), Some(dst.ip()), dst.port(), DialError::Connect {
                addr: dst.to_string(),
                source: std::io::Error::from(kind),
            })
        };
        let local = "192.168.0.1:7".parse().unwrap();
        for dst in [local, "[fd00::1]:7".parse().unwrap()] {
            let refused = failure(dst, std::io::ErrorKind::ConnectionRefused);
            assert!(refused.is_lan_echo_refusal(dst));
            assert!(refused.to_string().starts_with(&format!("DIRECT {dst}:")));
        }
        for dst in ["192.168.0.1:443", "203.0.113.1:7"] {
            let dst = dst.parse().unwrap();
            let refused = failure(dst, std::io::ErrorKind::ConnectionRefused);
            assert!(!refused.is_lan_echo_refusal(dst));
            assert!(!refused.is_lan_echo_refusal(local));
        }
        assert!(!failure(local, std::io::ErrorKind::TimedOut).is_lan_echo_refusal(local));
        assert!(!TcpDialFailure::Other("proxy connection refused".into()).is_lan_echo_refusal(local));
    }
}
