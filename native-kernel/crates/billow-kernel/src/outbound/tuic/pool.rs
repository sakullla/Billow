use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use bytes::Bytes;
use rustls::RootCertStore;
use tokio::sync::mpsc;
use tokio::time::{self, Instant};

use super::super::{DialError, DialSetup, tls::ClientTls};
use super::{COMMAND_PACKET, MAX_UDP_PAYLOAD, VERSION_V4, connect_carrier, wire_version};
use crate::proxies::{DialerOptions, Proxy, TuicOutbound, TuicRelayMode};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(crate) struct TuicPool {
    streams: OnceLock<Arc<Lane>>,
    packets: OnceLock<Arc<Lane>>,
}

impl std::fmt::Debug for TuicPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicPool").finish_non_exhaustive()
    }
}

// The pool is runtime state, so it does not participate in config equality.
impl PartialEq for TuicPool {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for TuicPool {}

impl TuicPool {
    pub(super) async fn stream(
        &self,
        option: &TuicOutbound,
        hops: &[&Proxy],
        tls: &ClientTls,
        timeout: Duration,
    ) -> Result<(Lease, DialSetup), DialError> {
        self.streams
            .get_or_init(Arc::default)
            .acquire(option, hops, tls, timeout, false)
            .await
    }

    pub(super) async fn packets(
        &self,
        option: &TuicOutbound,
        hops: &[&Proxy],
        tls: &ClientTls,
        timeout: Duration,
    ) -> Result<Lease, DialError> {
        let (lease, _) = self
            .packets
            .get_or_init(Arc::default)
            .acquire(option, hops, tls, timeout, true)
            .await?;
        Ok(lease)
    }

    #[cfg(feature = "device-vpn")]
    pub(crate) fn invalidate(&self) {
        for lane in [self.streams.get(), self.packets.get()]
            .into_iter()
            .flatten()
        {
            let mut state = lane.state.lock().expect("TUIC pool");
            state.generation += 1;
            for entry in state.entries.drain(..) {
                entry
                    .carrier
                    .connection
                    .close(0u32.into(), b"network changed");
            }
        }
    }
}

struct DialRoute {
    dialer: DialerOptions,
    default_interface: Option<String>,
    ipv6: bool,
    hops: Vec<u64>,
    roots: Arc<RootCertStore>,
}

impl DialRoute {
    fn current(hops: &[&Proxy], tls: &ClientTls) -> Self {
        use super::super::{PROXY_DNS, current_dialer, default_interface, dial_ipv6};

        let dialer = current_dialer().unwrap_or_default();
        let default_interface = dialer
            .interface_name
            .is_none()
            .then(default_interface)
            .flatten();
        let ipv6 = PROXY_DNS
            .try_with(|dns| dial_ipv6(Some(dns)))
            .unwrap_or_else(|_| dial_ipv6(None));
        Self {
            dialer,
            default_interface,
            ipv6,
            hops: hops.iter().map(|proxy| proxy.instance_id()).collect(),
            roots: Arc::clone(tls.trust_store()),
        }
    }

    fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.roots, &other.roots)
            && self.dialer == other.dialer
            && self.default_interface == other.default_interface
            && self.ipv6 == other.ipv6
            && self.hops == other.hops
    }
}

#[derive(Default)]
struct Lane {
    // Serialize only new handshakes. Cancellation releases this guard without
    // publishing an unauthed connection or leaving a reserved slot.
    connecting: tokio::sync::Mutex<()>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    generation: u64,
    sweeping: bool,
    entries: Vec<Entry>,
}

struct Entry {
    route: DialRoute,
    carrier: Arc<Carrier>,
    active: usize,
    idle_since: Instant,
    next_id: u64,
}

pub(super) struct Carrier {
    pub(super) connection: quinn::Connection,
    pub(super) endpoint: quinn::Endpoint,
    inboxes: Mutex<HashMap<u32, mpsc::Sender<Bytes>>>,
    dissociate: Option<mpsc::Sender<u32>>,
    draining: AtomicBool,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"TUIC carrier released");
    }
}

pub(super) struct Lease {
    pub(super) carrier: Arc<Carrier>,
    pub(super) assoc_id: u32,
    lane: Weak<Lane>,
}

impl Entry {
    fn lease(&mut self, lane: &Arc<Lane>, last_id: Option<u64>) -> Lease {
        let assoc_id = if let Some(last_id) = last_id {
            let assoc_id = self.next_id as u32;
            self.next_id += 1;
            if self.next_id > last_id {
                // Never give a new association the ID of a delayed reply on
                // this connection, even when the old association has closed.
                self.carrier.draining.store(true, Ordering::Relaxed);
            }
            assoc_id
        } else {
            0
        };
        self.active += 1;
        Lease {
            carrier: Arc::clone(&self.carrier),
            assoc_id,
            lane: Arc::downgrade(lane),
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(lane) = self.lane.upgrade() else {
            return;
        };
        let mut state = lane.state.lock().expect("TUIC pool");
        let Some(index) = state
            .entries
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.carrier, &self.carrier))
        else {
            return;
        };
        let entry = &mut state.entries[index];
        entry.active -= 1;
        if entry.active == 0 {
            entry.idle_since = Instant::now();
            let remove =
                entry.carrier.draining.load(Ordering::Relaxed)
                    || entry.carrier.connection.close_reason().is_some()
                    || state.entries.iter().enumerate().any(|(i, entry)| {
                        i != index && entry.active == 0 && entry.carrier.usable()
                    });
            if remove {
                state.entries.swap_remove(index);
            }
        }
    }
}

impl State {
    fn check_generation(&self, generation: u64) -> Result<(), DialError> {
        if generation != self.generation {
            return Err(DialError::Handshake {
                protocol: "tuic",
                source: io::Error::new(
                    io::ErrorKind::Interrupted,
                    "network changed during TUIC dial",
                ),
            });
        }
        Ok(())
    }

    fn sweep(&mut self) {
        let now = Instant::now();
        self.entries.retain(|entry| {
            entry.carrier.connection.close_reason().is_none()
                && (entry.active != 0
                    || (!entry.carrier.draining.load(Ordering::Relaxed)
                        && now.duration_since(entry.idle_since) < IDLE_TIMEOUT))
        });
    }
}

impl Lane {
    async fn acquire(
        self: &Arc<Self>,
        option: &TuicOutbound,
        hops: &[&Proxy],
        tls: &ClientTls,
        timeout: Duration,
        udp: bool,
    ) -> Result<(Lease, DialSetup), DialError> {
        let route = DialRoute::current(hops, tls);
        let version = wire_version(option);
        let last_id = udp.then_some(if version == VERSION_V4 {
            u64::from(u32::MAX)
        } else {
            u64::from(u16::MAX)
        });
        let reuse = |state: &mut State| {
            state.sweep();
            let entry = state
                .entries
                .iter_mut()
                .filter(|entry| {
                    entry.active < option.max_open_streams
                        && entry.route.matches(&route)
                        && entry.carrier.usable()
                })
                .min_by_key(|entry| entry.active)?;
            Some((entry.lease(self, last_id), DialSetup::Reused))
        };
        let generation = {
            let mut state = self.state.lock().expect("TUIC pool");
            if let Some(reused) = reuse(&mut state) {
                return Ok(reused);
            }
            state.generation
        };
        let _connect = time::timeout(timeout, self.connecting.lock())
            .await
            .map_err(|_| DialError::Timeout(timeout))?;
        {
            let mut state = self.state.lock().expect("TUIC pool");
            state.check_generation(generation)?;
            if let Some(reused) = reuse(&mut state) {
                return Ok(reused);
            }
        }

        let (connection, endpoint) = connect_carrier(option, hops, tls, timeout).await?;
        let mut entry = Entry {
            route,
            carrier: Carrier::new(connection, endpoint, option, udp),
            active: 0,
            idle_since: Instant::now(),
            next_id: 1,
        };
        let mut state = self.state.lock().expect("TUIC pool");
        state.check_generation(generation)?;
        let lease = entry.lease(self, last_id);
        state.entries.push(entry);
        if !state.sweeping {
            state.sweeping = true;
            let lane = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    time::sleep(SWEEP_INTERVAL).await;
                    let Some(lane) = lane.upgrade() else { return };
                    let mut state = lane.state.lock().expect("TUIC pool");
                    state.sweep();
                    if state.entries.is_empty() {
                        state.sweeping = false;
                        return;
                    }
                }
            });
        }
        Ok((lease, DialSetup::Fresh))
    }
}

impl Carrier {
    fn new(
        connection: quinn::Connection,
        endpoint: quinn::Endpoint,
        option: &TuicOutbound,
        udp: bool,
    ) -> Arc<Self> {
        let (dissociate, cleanup) = if udp {
            let (tx, rx) = mpsc::channel(64);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let carrier = Arc::new(Self {
            connection,
            endpoint,
            inboxes: Mutex::default(),
            dissociate,
            draining: AtomicBool::new(false),
        });
        if let Some(cleanup) = cleanup {
            let receiver = Arc::downgrade(&carrier);
            let connection = carrier.connection.clone();
            let version = wire_version(option);
            let mode = option.udp_relay_mode;
            let timeout = Duration::from_millis(option.request_timeout.max(1));
            tokio::spawn(async move {
                tokio::select! {
                    () = receive_packets(&receiver, &connection, version, mode, timeout) => {}
                    () = send_dissociations(&receiver, &connection, version, cleanup, timeout) => {}
                }
                if let Some(carrier) = receiver.upgrade() {
                    carrier.inboxes.lock().expect("TUIC UDP inboxes").clear();
                }
            });
        }
        carrier
    }

    fn usable(&self) -> bool {
        !self.draining.load(Ordering::Relaxed) && self.connection.close_reason().is_none()
    }

    pub(super) fn register(&self, assoc_id: u32) -> Result<mpsc::Receiver<Bytes>, DialError> {
        let (sender, receiver) = mpsc::channel(32);
        let mut inboxes = self.inboxes.lock().expect("TUIC UDP inboxes");
        if let Some(source) = self.connection.close_reason() {
            return Err(DialError::Handshake {
                protocol: "tuic",
                source: io::Error::other(source),
            });
        }
        inboxes.insert(assoc_id, sender);
        Ok(receiver)
    }

    pub(super) fn unregister(&self, assoc_id: u32, sent: bool) {
        self.inboxes
            .lock()
            .expect("TUIC UDP inboxes")
            .remove(&assoc_id);
        if sent
            && self
                .dissociate
                .as_ref()
                .expect("TUIC packet carrier")
                .try_send(assoc_id)
                .is_err()
        {
            // Let active associations finish. Closing the carrier then also
            // releases any peer associations that missed their Dissociate.
            self.draining.store(true, Ordering::Relaxed);
        }
    }

    fn dispatch(&self, version: u8, frame: Bytes) {
        let Some(id) = packet_assoc_id(version, &frame) else {
            return;
        };
        if let Some(sender) = self.inboxes.lock().expect("TUIC UDP inboxes").get(&id) {
            let _ = sender.try_send(frame);
        }
    }
}

fn packet_assoc_id(version: u8, frame: &[u8]) -> Option<u32> {
    let [wire, COMMAND_PACKET, fields @ ..] = frame else {
        return None;
    };
    if *wire != version {
        return None;
    }
    if version == VERSION_V4 {
        Some(u32::from_be_bytes(fields.first_chunk().copied()?))
    } else {
        Some(u32::from(u16::from_be_bytes(
            fields.first_chunk().copied()?,
        )))
    }
}

async fn receive_packets(
    receiver: &Weak<Carrier>,
    connection: &quinn::Connection,
    version: u8,
    mode: TuicRelayMode,
    timeout: Duration,
) {
    let dispatch = |frame| {
        if let Some(carrier) = receiver.upgrade() {
            carrier.dispatch(version, frame);
        }
    };
    if mode == TuicRelayMode::Native {
        while let Ok(frame) = connection.read_datagram().await {
            dispatch(frame);
        }
        return;
    }

    // A slow or segmented UDP response cannot stall other associations. Bound
    // the pending streams and the memory a single stream is allowed to use.
    const MAX_FRAME: usize = MAX_UDP_PAYLOAD + 10 + 1 + 1 + 255 + 2;
    let mut pending = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = connection.closed() => return,
            stream = connection.accept_uni(), if pending.len() < 16 => {
                let Ok(mut stream) = stream else { return };
                pending.spawn(async move {
                    time::timeout(timeout, stream.read_to_end(MAX_FRAME)).await.ok()?.ok()
                });
            }
            Some(result) = pending.join_next(), if !pending.is_empty() => {
                if let Ok(Some(frame)) = result {
                    dispatch(Bytes::from(frame));
                }
            }
        }
    }
}

async fn send_dissociations(
    receiver: &Weak<Carrier>,
    connection: &quinn::Connection,
    version: u8,
    mut cleanup: mpsc::Receiver<u32>,
    timeout: Duration,
) {
    while let Some(assoc_id) = cleanup.recv().await {
        let result = time::timeout(timeout, async {
            let mut stream = connection.open_uni().await.map_err(io::Error::other)?;
            let id = assoc_id.to_be_bytes();
            let mut frame = [version, 0x03, id[0], id[1], id[2], id[3]];
            let len = if version == VERSION_V4 {
                6
            } else {
                frame.copy_within(4..6, 2);
                4
            };
            stream
                .write_all(&frame[..len])
                .await
                .map_err(io::Error::other)?;
            stream.finish().map_err(io::Error::other)
        })
        .await;
        if !matches!(result, Ok(Ok(()))) {
            if let Some(carrier) = receiver.upgrade() {
                carrier.draining.store(true, Ordering::Relaxed);
            }
        }
    }
}
