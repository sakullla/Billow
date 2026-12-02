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
    pre_handle_destination, rule_decision, rule_dial_plan, rule_payload_text,
    rule_type_name, SessionContext,
};
use crate::groups::Selected;
use crate::outbound::BoxStream;
use crate::smart_tcp::{self, FlowDecision, TcpDialFailure};
use crate::rules::{RuleMatch, Target};

/// Where a device flow goes.
pub(crate) enum Route {
    /// Dial locally (pinned `DIRECT`).
    Direct,
    /// Relay through the selected leaf outbound.
    Proxy {
        proxy: std::sync::Arc<crate::proxies::Proxy>,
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
    pub smart_decision: Option<FlowDecision>,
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
            Route::Proxy { proxy }
        }
    };
    Ok((route, decision))
}

/// Distinguishes rule/selection refusals from errors on an allowed route.
pub(crate) enum TcpRouteFailure {
    Refused(String),
    Dial(TcpDialFailure),
}

/// Resolve once, then let the same coordinator as the mixed listener commit
/// to one upstream. Rule-time IP lookups must not pin the actual dial.
pub(crate) async fn dial_tcp(
    session: &SessionContext,
    target: &mut Target,
    deadline: tokio::time::Instant,
) -> Result<RoutedTcp, TcpRouteFailure> {
    let ip = target.ip;
    let (decision, plan) = tokio::time::timeout_at(deadline, rule_dial_plan(session, target))
        .await
        .map_err(|_| TcpRouteFailure::Refused("rule resolution timed out".into()))?;
    if matches!(decision.action, Action::Reject | Action::RejectDrop) {
        return Err(TcpRouteFailure::Refused(format!("{decision} (rule)")));
    }
    let plan = plan.map_err(|error| {
        TcpRouteFailure::Refused(format!("group resolution for {decision}: {error}"))
    })?;
    match plan.primary.selected {
        Selected::Reject => {
            return Err(TcpRouteFailure::Refused(format!(
                "{decision} (group member: REJECT)"
            )))
        }
        Selected::RejectDrop => {
            return Err(TcpRouteFailure::Refused(format!(
                "{decision} (group member: REJECT-DROP)"
            )))
        }
        _ => {}
    }
    let opened = smart_tcp::dial(session, plan, &target.host, ip, target.port, deadline)
        .await
        .map_err(TcpRouteFailure::Dial)?;
    Ok(RoutedTcp {
        stream: opened.stream,
        rule: decision.to_string(),
        rule_kind: rule_type_name(&decision.rule.matcher),
        rule_payload: rule_payload_text(&decision.rule.matcher),
        outbound: opened.outbound,
        chains: opened.chains,
        smart_decision: opened.smart_decision,
        host: target.host.clone(),
        ip,
    })
}
