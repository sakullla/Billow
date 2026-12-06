use crate::engine::ControlCore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkEvent {
    Offline,
    Changed,
    Resume,
    Sleep,
    Dns,
}

impl NetworkEvent {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "offline" => Some(Self::Offline),
            "changed" => Some(Self::Changed),
            "resume" => Some(Self::Resume),
            "sleep" => Some(Self::Sleep),
            "dns" => Some(Self::Dns),
            _ => None,
        }
    }
}

impl ControlCore {
    /// Serialize the host acknowledgement with its effect. Retrying an HTTP
    /// request whose response was lost must not close a newly recovered call.
    pub(crate) fn deliver_network_event(&self, event: NetworkEvent, id: u64) {
        let lane = match event {
            NetworkEvent::Offline | NetworkEvent::Changed => 0,
            NetworkEvent::Sleep | NetworkEvent::Resume => 1,
            NetworkEvent::Dns => 2,
        };
        let mut delivered = self.delivered_network_events.lock().unwrap_or_else(|p| p.into_inner());
        if id > delivered[lane] {
            self.network_event(event);
            delivered[lane] = id;
        }
    }

    pub(crate) fn network_event(&self, event: NetworkEvent) {
        self.apply_network_event(event, true);
    }

    fn apply_network_event(&self, event: NetworkEvent, reset_client_flows: bool) {
        self.update_runtime(|runtime| {
            if event == NetworkEvent::Sleep {
                return runtime.groups.suspend_health_probes();
            }
            if let Some(dns) = &runtime.dns {
                match event {
                    NetworkEvent::Changed => dns.change_network_path(true),
                    NetworkEvent::Offline => dns.change_network_path(false),
                    NetworkEvent::Dns | NetworkEvent::Resume => dns.change_resolvers(),
                    NetworkEvent::Sleep => {}
                }
            }
            match event {
                NetworkEvent::Changed | NetworkEvent::Offline => {
                    runtime.reset_tcp_sniff_failures();
                    runtime.groups.invalidate_outbound_carriers();
                    if !reset_client_flows {
                        return runtime.groups.wake_health_scheduler(true);
                    }
                    self.connections.reset_network();
                    #[cfg(feature = "device-vpn")]
                    if let Some(tunnel) = self
                        .device_tunnel
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .upgrade()
                    {
                        tunnel.clear_flows();
                    }
                    runtime.groups.set_smart_network(event == NetworkEvent::Changed);
                }
                // A wake on the same path can preserve a live call.
                NetworkEvent::Resume => runtime.groups.resume_smart_network(),
                NetworkEvent::Dns | NetworkEvent::Sleep => {}
            }
        });
    }
}

#[cfg(test)]
mod carrier_tests {
    use super::*;
    use crate::engine::{Kernel, Limits};
    use crate::outbound::l3::{Stack, StackAttempt, StackConfig, StackError};
    use crate::outbound::wireguard::{connect_stack, derive_public_key, encode_key};
    use crate::proxies::Protocol;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn network_handover_retries_sniffing_and_discards_late_failures() {
        let yaml = "mixed-port: 0\nsniffer: {enable: true, sniff: {HTTP: {ports: [80]}}}\n";
        let (kernel, _) = Kernel::start_from_yaml(yaml, None, Limits::default()).unwrap();
        let control = kernel.control();
        let runtime = control.runtime.snapshot();
        let source = "192.0.2.2".parse().unwrap();
        let destination = "192.0.2.10".parse().unwrap();
        let begin = || runtime.begin_tcp_sniff("", source, Some(destination), 80, false);
        let late_failure = begin().unwrap();
        let late_success = begin().unwrap();
        for _ in 0..6 {
            begin().unwrap().finish(&crate::sniff::Inspection::NoHost);
        }
        assert!(begin().is_none());
        control.deliver_network_event(NetworkEvent::Dns, 1);
        control.deliver_network_event(NetworkEvent::Resume, 1);
        assert!(begin().is_none());

        control.deliver_network_event(NetworkEvent::Changed, 1);
        late_failure.finish(&crate::sniff::Inspection::NoHost);
        for _ in 0..5 {
            begin().unwrap().finish(&crate::sniff::Inspection::NoHost);
        }
        begin().unwrap().finish(&crate::sniff::Inspection::NoHost);
        assert!(begin().is_none());
        late_success.finish(&crate::sniff::Inspection::Host("old-network.test".into(), true));
        assert!(begin().is_none());
        control.deliver_network_event(NetworkEvent::Changed, 1);
        assert!(begin().is_none());
        control.deliver_network_event(NetworkEvent::Offline, 2);
        assert!(begin().is_some());
    }

    #[test]
    fn changed_network_retires_only_its_wireguard_carrier() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let yaml = format!(
            "mixed-port: 0\nproxies: [{{name: wg, type: wireguard, server: 127.0.0.1, port: 51820, ip: 10.19.20.2, private-key: '{}', public-key: '{}'}}]\nrules: ['MATCH,wg']\n",
            encode_key(&[91; 32]), encode_key(&derive_public_key(&[92; 32])),
        );
        let (kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
        let (other, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
        let connect = |kernel: &Kernel| {
            let snapshot = kernel.control().runtime.snapshot();
            let Protocol::Wireguard(option) = &snapshot.config.proxies[0].protocol else {
                panic!("WireGuard fixture");
            };
            runtime
                .block_on(snapshot.groups.egress.scope(connect_stack(option, Duration::from_secs(1))))
                .unwrap()
        };
        let initial = connect(&kernel);
        kernel.control().network_event(NetworkEvent::Dns);
        kernel.control().network_event(NetworkEvent::Resume);
        assert!(Arc::ptr_eq(&initial, &connect(&kernel)));

        let independent = connect(&other);
        let egress = kernel.control().runtime.snapshot().groups.egress.clone();
        let stale = runtime.block_on(egress.scope(async {
            StackAttempt::new(initial.fingerprint().to_owned())
        }));
        kernel.control().network_event(NetworkEvent::Changed);
        assert!(initial.fatal_error().is_some(), "the old network still owns a live carrier");
        let replacement = connect(&kernel);
        assert!(!Arc::ptr_eq(&initial, &replacement));
        assert!(matches!(stale.lookup(), Err(StackError::NetworkChanged)));
        let unregistered = runtime.block_on(async {
            Stack::new(StackConfig::new(initial.ipv4(), initial.ipv6(), initial.mtu(), initial.fingerprint())).unwrap()
        });
        assert_eq!(stale.publish(&unregistered), Err(StackError::NetworkChanged));

        kernel.control().network_event(NetworkEvent::Offline);
        assert!(replacement.fatal_error().is_some());
        assert!(independent.fatal_error().is_none());
        assert!(Arc::ptr_eq(&independent, &connect(&other)));
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod route_notifications;

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod desktop {
    use super::route_notifications::RouteNotifications;
    use super::NetworkEvent;
    use crate::engine::Kernel;
    use std::io;
    use std::net::{IpAddr, SocketAddr, UdpSocket};
    use std::time::{Duration, SystemTime};

    #[derive(Debug, PartialEq, Eq)]
    enum Path {
        Reachable(Vec<IpAddr>),
        NoDefaultRoute,
        Unknown,
    }

    fn default_addresses() -> Path {
        // connect() performs only a local route lookup for UDP. Never send a probe
        // packet or use a DNS answer to infer the host is offline.
        let destinations: [SocketAddr; 2] = [
            "192.0.2.1:9".parse().unwrap(),
            "[2001:db8::1]:9".parse().unwrap(),
        ];
        let mut addresses = Vec::new();
        let mut unreachable = 0;
        for dest in destinations {
            let bind = if dest.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let local = UdpSocket::bind(bind).and_then(|socket| {
                socket.connect(dest)?;
                socket.local_addr()
            });
            match local {
                Ok(local) => addresses.push(local.ip()),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable
                    ) =>
                {
                    unreachable += 1
                }
                _ => {}
            }
        }
        if !addresses.is_empty() {
            Path::Reachable(addresses)
        } else if unreachable == 2 {
            Path::NoDefaultRoute
        } else {
            Path::Unknown
        }
    }

    #[derive(Default)]
    struct SystemDnsChanges(Option<Vec<SocketAddr>>);

    impl SystemDnsChanges {
        fn observe(&mut self, mut next: Vec<SocketAddr>) -> bool {
            next.retain(crate::dns::system::usable_uplink);
            // System DNS races all usable endpoints. Enumeration order has no routing meaning.
            next.sort_unstable();
            next.dedup();
            let changed = self.0.as_ref().is_some_and(|old| old != &next);
            self.0 = Some(next);
            changed
        }
    }

    #[derive(Default)]
    struct DesktopPath {
        previous: Option<Path>,
    }

    impl DesktopPath {
        fn observe(&mut self, next: Path, woke: bool) -> Option<NetworkEvent> {
            if next == Path::Unknown {
                return None;
            }
            let event = match (&self.previous, &next) {
                // LAN, loopback and policy routes can still work without an internet default.
                (_, Path::NoDefaultRoute) => None,
                (Some(old), new) if old != new => Some(NetworkEvent::Changed),
                (_, Path::Reachable(_)) if woke => Some(NetworkEvent::Resume),
                _ => None,
            };
            self.previous = Some(next);
            event
        }
    }

    #[cfg(feature = "desktop-tun")]
    #[derive(Default)]
    struct PhysicalPath(Option<(String, crate::desktop_tun::DefaultRoute)>);

    #[cfg(feature = "desktop-tun")]
    impl PhysicalPath {
        async fn refresh(
            &mut self,
            core: &crate::engine::ControlCore,
            snapshot: &std::sync::Arc<crate::engine::RuntimeSnapshot>,
            check: bool,
        ) -> bool {
            if !check {
                return false;
            }
            let (device, bound, can_bind) = match core.desktop_tun_uplink() {
                Some(uplink) => uplink,
                None if !snapshot.config.tun.enable => (String::new(), None, false),
                None => {
                    self.0 = None;
                    return false;
                }
            };
            let query_device = device.clone();
            let route = tokio::task::spawn_blocking(move || {
                let platform = crate::desktop_tun::Platform::current()?;
                crate::desktop_tun::detect_default_route_for_device(platform, &query_device)
            })
            .await
            .ok()
            .flatten();
            let Some(route) = route.filter(|r| r.interface != device) else {
                return false;
            };
            let changed = self
                .0
                .as_ref()
                .is_some_and(|(name, old)| name == &device && old != &route);
            let updated = if can_bind {
                (changed || bound.as_deref() != Some(&route.interface))
                    && core.refresh_auto_tun_interface(snapshot, &device, &route.interface)
            } else {
                changed && std::sync::Arc::ptr_eq(snapshot, &core.runtime.snapshot())
            };
            self.0 = Some((device, route));
            updated
        }
    }

    impl Kernel {
        /// Watch the path for desktop proxies, TUN and network-dependent DNS upstreams.
        /// The timer also detects wake and resolver changes without a route signal.
        pub async fn monitor_desktop_smart_network(&self) {
            let core = self.control();
            let mut state = DesktopPath::default();
            let mut system = SystemDnsChanges::default();
            let mut previous = SystemTime::now();
            let mut reloads = core.controller_updates.subscribe();
            let mut signals = None;
            let mut native_signal = true;
            #[cfg(feature = "desktop-tun")]
            let mut physical = PhysicalPath::default();
            loop {
                let now = SystemTime::now();
                let elapsed = now.duration_since(previous).unwrap_or_default();
                previous = now;
                reloads.borrow_and_update();
                let snapshot = core.runtime.snapshot();
                let smart = snapshot.groups.has_smart();
                let proxies = !snapshot.config.proxies.is_empty()
                    || !snapshot.config.proxy_providers.is_empty();
                let dns = snapshot.dns.is_some();
                let tcp_sniffing = snapshot.config.sniffer.tcp_enabled();
                let system_dns = snapshot.config.dns.uses_system();
                let dhcp_dns = snapshot.config.dns.dhcp_interfaces().next().is_some();
                let tun = &snapshot.config.tun;
                let tun_uplink = cfg!(feature = "desktop-tun")
                    && tun.enable
                    && (tun.auto_route || tun.auto_detect_interface);
                if !system_dns {
                    system = SystemDnsChanges::default();
                }
                let reset_client_flows = smart || tun_uplink;
                if !proxies && !dns && !tcp_sniffing && !reset_client_flows {
                    drop(snapshot);
                    signals = None;
                    #[cfg(feature = "desktop-tun")]
                    {
                        physical = PhysicalPath::default();
                    }
                    state = DesktopPath::default();
                    if reloads.changed().await.is_err() {
                        return;
                    }
                    native_signal = true;
                    previous = SystemTime::now();
                    continue;
                }
                if signals.is_none() {
                    signals = RouteNotifications::open().ok();
                }
                let event = state.observe(default_addresses(), elapsed > Duration::from_secs(38));
                #[cfg(feature = "desktop-tun")]
                let event = if physical
                    .refresh(
                        &core,
                        &snapshot,
                        native_signal || event.is_some() || signals.is_none(),
                    )
                    .await
                {
                    Some(NetworkEvent::Changed)
                } else {
                    event
                };
                #[cfg(not(feature = "desktop-tun"))]
                let _ = native_signal;
                let dns_changed = system_dns && system.observe(crate::dns::system::discover_now().await);
                let dhcp_changed = dhcp_dns && snapshot.dns.as_ref()
                    .is_some_and(|dns| dns.dhcp_links_changed(snapshot.config.dns.dhcp_interfaces()));
                if std::sync::Arc::ptr_eq(&snapshot, &core.runtime.snapshot()) {
                    if let Some(event) = event {
                        // A regular proxy profile can still have live LAN or
                        // direct sessions when its default route changes.
                        let event = if reset_client_flows || ((proxies || tcp_sniffing) && event == NetworkEvent::Changed) {
                            event
                        } else {
                            NetworkEvent::Dns
                        };
                        core.apply_network_event(event, reset_client_flows);
                    } else if dns_changed || dhcp_changed {
                        core.network_event(NetworkEvent::Dns);
                    }
                }
                drop(snapshot);
                // A sniff-only profile can use native route events directly.
                let poll_for_path = proxies || dns || reset_client_flows || signals.is_none();
                let changed = async {
                    match signals.as_ref() {
                        Some(notifier) => notifier.changed().await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    r = reloads.changed() => {
                        if r.is_err() { return; }
                        native_signal = true;
                    }
                    r = changed => {
                        if r.is_err() { signals = None; }
                        // A roam normally emits several route/link/address signals.
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        native_signal = true;
                    }
                    _ = tokio::time::sleep(Duration::from_secs(30)), if poll_for_path => {
                        native_signal = false;
                    }
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn system_dns_monitor_includes_bootstrap_and_policy_only_configurations() {
            for section in ["nameserver", "default-nameserver", "direct-nameserver", "proxy-server-nameserver", "fallback"] {
                let yaml = format!("dns: {{enable: true, {section}: [system]}}");
                assert!(crate::load_config(&yaml, "test").unwrap().config.dns.uses_system(), "{section}");
            }
            for section in ["nameserver-policy", "proxy-server-nameserver-policy"] {
                let yaml = format!("dns: {{enable: true, proxy-server-nameserver: [192.0.2.53], {section}: {{example.org: [system]}}}}");
                assert!(crate::load_config(&yaml, "test").unwrap().config.dns.uses_system(), "{section}");
            }
            for yaml in ["dns: {enable: false, nameserver: [system]}", "dns: {enable: true, nameserver: [192.0.2.53]}"] {
                assert!(!crate::load_config(yaml, "test").unwrap().config.dns.uses_system());
            }
        }

        #[test]
        fn system_dns_changes_ignore_order_and_detect_loss_and_recovery() {
            let mut system = SystemDnsChanges::default();
            let a = "192.0.2.1:53".parse().unwrap();
            let b = "192.0.2.2:53".parse().unwrap();
            assert!(!system.observe(vec![a, b]));
            assert!(!system.observe(vec![b, a, a]));
            assert!(system.observe(vec![b]));
            assert!(system.observe(vec![]));
            assert!(!system.observe(vec![]));
            let first_stub = "127.0.0.53:53".parse().unwrap();
            let next_stub = "127.0.0.54:53".parse().unwrap();
            assert_eq!(system.observe(vec![first_stub]), cfg!(target_os = "linux"));
            assert_eq!(system.observe(vec![next_stub]), cfg!(target_os = "linux"));
            assert!(system.observe(vec![a]));
        }

        #[test]
        fn desktop_preserves_flows_on_wake_and_never_turns_unknown_into_outage() {
            let mut state = DesktopPath::default();
            let v4 = || Path::Reachable(vec!["192.0.2.4".parse().unwrap()]);
            let v6 = || Path::Reachable(vec!["2001:db8::4".parse().unwrap()]);
            assert_eq!(state.observe(v4(), false), None);
            assert_eq!(state.observe(Path::Unknown, false), None);
            assert_eq!(state.observe(v4(), true), Some(NetworkEvent::Resume));
            assert_eq!(state.observe(v6(), false), Some(NetworkEvent::Changed));
            assert_eq!(state.observe(Path::NoDefaultRoute, false), None);
            assert_eq!(state.observe(Path::NoDefaultRoute, false), None);
            assert_eq!(state.observe(v4(), false), Some(NetworkEvent::Changed));
        }
    }
}
