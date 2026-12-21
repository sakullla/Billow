//! Opportunistic LAN path for an existing WireGuard peer. A map endpoint is
//! only a candidate. A matching authenticated Disco pong proves reachability.
//! Keep DERP available for setup and failover, including on UDP send errors.
use super::{
    box_open, box_seal,
    control::{public, Key},
    network::Network,
};
use crate::outbound::{self, ipstack::IpPrefix};
use futures_util::FutureExt;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time::Instant,
};
use tokio_util::task::AbortOnDropHandle;

const MAGIC: &[u8] = "TS💬".as_bytes();
type Routes = Arc<RwLock<Network>>;

pub(crate) struct Direct {
    path: watch::Receiver<Option<Arc<UdpSocket>>>,
    task: AbortOnDropHandle<()>,
    active: Arc<tokio::sync::Notify>,
}

fn candidate(addr: SocketAddr, lan: &[IpPrefix], fixture: bool) -> bool {
    let ip = addr.ip();
    if ip.is_loopback() {
        return fixture;
    }
    let private = match ip {
        IpAddr::V4(v) => v.is_private(),
        IpAddr::V6(v) => {
            v.is_unique_local() && !v.segments().starts_with(&[0xfd7a, 0x115c, 0xa1e0])
        }
    };
    private
        && !lan.iter().any(|p| p.addr == ip)
        && lan.iter().any(|prefix| {
            if !prefix.contains(ip) {
                return false;
            }
            if let IpAddr::V4(v4) = ip {
                if prefix.bits < 31 {
                    let host = u32::MAX >> prefix.bits;
                    let suffix = u32::from(v4) & host;
                    return suffix != 0 && suffix != host;
                }
            }
            true
        })
}

struct Discovery {
    private: Key,
    sender: Key,
    remote: Key,
    node: Key,
    peer: Key,
}

impl Discovery {
    fn seal(&self, message: &[u8]) -> Vec<u8> {
        [
            MAGIC,
            &self.sender,
            &box_seal(&self.private, &self.remote, message),
        ]
        .concat()
    }

    fn open(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let sealed = packet
            .strip_prefix(MAGIC)?
            .strip_prefix(self.remote.as_slice())?;
        box_open(&self.private, &self.remote, sealed)
    }

    // One connected UDP socket per candidate. Unrelated sources cannot
    // establish a path. Never dial the reflected address in a pong.
    async fn exchange(
        &self,
        socket: &UdpSocket,
        addr: SocketAddr,
        inbound: &mpsc::Sender<Vec<u8>>,
        established: bool,
    ) -> bool {
        let tx: [u8; 12] = rand::random();
        let ping = self.seal(&[&[1, 0][..], &tx, &self.node].concat());
        if socket.send(&ping).await.is_err() {
            return false;
        }
        let mut buf = [0; 2048];
        let mut confirmed = false;
        let deadline = Instant::now()
            + if established {
                Duration::from_secs(3)
            } else {
                Duration::from_millis(180)
            };
        loop {
            let n = match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Err(_) => return confirmed,
                Ok(Err(_)) => return false,
                Ok(Ok(n)) => n,
            };
            let packet = &buf[..n];
            if established && packet.starts_with(&[4, 0, 0, 0]) {
                let _ = inbound.try_send(packet.to_vec());
                continue;
            }
            let Some(msg) = self.open(packet) else {
                continue;
            };
            if msg.len() >= 32 && msg.starts_with(&[2, 0]) && msg[2..14] == tx {
                if !established {
                    return true;
                }
                confirmed = true;
            } else if msg.len() >= 46 && msg.starts_with(&[1, 0]) && msg[14..46] == self.peer {
                let ip = match addr.ip() {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                    IpAddr::V6(ip) => ip,
                };
                let reply = self.seal(
                    &[
                        &[2, 0][..],
                        &msg[2..14],
                        &ip.octets(),
                        &addr.port().to_be_bytes(),
                    ]
                    .concat(),
                );
                let _ = socket.try_send(&reply);
            }
        }
    }
}

impl Direct {
    pub(super) fn start(
        private: Key,
        node: Key,
        routes: Routes,
        target: IpAddr,
        lan: &[IpPrefix],
        fixture: bool,
        inbound: mpsc::Sender<Vec<u8>>,
    ) -> Option<Self> {
        let (remote, peer, addresses) = {
            let net = routes.read().unwrap();
            let peer = net.route(target)?;
            let addrs = peer
                .endpoints
                .iter()
                .copied()
                .filter(|a| candidate(*a, lan, fixture))
                .take(4)
                .collect::<Vec<_>>();
            (peer.disco?, peer.key, addrs)
        };
        if addresses.is_empty() {
            return None;
        }
        let local = x25519_dalek::StaticSecret::from(private);
        if !local.diffie_hellman(&remote.into()).was_contributory() {
            return None;
        }
        let disco = Discovery {
            private,
            sender: public(private),
            remote,
            node,
            peer,
        };
        let options = outbound::current_dialer_options();
        let (ready, path) = watch::channel(None);
        let active = Arc::new(tokio::sync::Notify::new());
        let used = active.clone();
        let probe = async move {
            let allowed = |addr| {
                routes.read().unwrap().route(target).is_some_and(|p| {
                    p.key == peer && p.disco == Some(remote) && p.endpoints.contains(&addr)
                })
            };
            loop {
                for &addr in &addresses {
                    if !allowed(addr) {
                        continue;
                    }
                    let Ok(raw) = outbound::peer_udp_socket(addr, &options) else {
                        continue;
                    };
                    let Ok(socket) = UdpSocket::from_std(raw) else {
                        continue;
                    };
                    if socket.connect(addr).await.is_err()
                        || !disco.exchange(&socket, addr, &inbound, false).await
                    {
                        continue;
                    }
                    if !allowed(addr) {
                        continue;
                    }
                    let socket = Arc::new(socket);
                    ready.send_replace(Some(socket.clone()));
                    while allowed(addr) && disco.exchange(&socket, addr, &inbound, true).await {
                        // Stop probing idle peers, leaving DERP ready for the next flow.
                        if used.notified().now_or_never().is_none() {
                            break;
                        }
                    }
                    ready.send_replace(None);
                    break;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                used.notified().await;
            }
        };
        let task = AbortOnDropHandle::new(tokio::spawn(outbound::inherit_egress(probe)));
        Some(Self { path, task, active })
    }

    pub(crate) fn try_send(&self, packet: &[u8]) -> bool {
        self.active.notify_one();
        !self.task.is_finished()
            && self
                .path
                .borrow()
                .as_ref()
                .is_some_and(|socket| socket.try_send(packet).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disco_candidates_are_on_link_private_unicast_addresses_only() {
        let lan = [
            IpPrefix::parse("192.168.1.4/24").unwrap(),
            IpPrefix::parse("fd11::4/64").unwrap(),
            IpPrefix::parse("fd7a:115c:a1e0::4/48").unwrap(),
        ];
        for ip in ["192.168.1.5", "fd11::5"] {
            assert!(candidate(
                SocketAddr::new(ip.parse().unwrap(), 41641),
                &lan,
                false
            ));
        }
        for ip in [
            "192.168.1.4",
            "192.168.1.0",
            "192.168.1.255",
            "192.168.2.5",
            "127.0.0.1",
            "203.0.113.2",
            "100.64.0.1",
            "::1",
            "fd7a:115c:a1e0::5",
        ] {
            assert!(!candidate(
                SocketAddr::new(ip.parse().unwrap(), 41641),
                &lan,
                false
            ));
        }
    }
}
