use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use quinn::RecvStream;
use tokio::io::AsyncReadExt;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use super::super::{Target, quic_pool::Carrier};

const PENDING_BYTES: usize = 64 * 1024;
const PENDING_PACKETS: usize = 128;
const PENDING_PER_ID: usize = 32;
const MAPPING_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) type Packet = (Target, Bytes);

#[derive(Default)]
pub(crate) struct Router {
    routes: Mutex<Routes>,
    mapped: Arc<Notify>,
}

#[derive(Default)]
struct Routes {
    next_id: u16,
    active_ids: HashSet<u16>,
    incoming: HashMap<u16, Arc<Destination>>,
    pending: HashMap<u16, Vec<Bytes>>,
    pending_bytes: usize,
    pending_packets: usize,
}

pub(super) struct SendId {
    pub(super) id: u16,
    carrier: Arc<Carrier<Router>>,
}

impl Drop for SendId {
    fn drop(&mut self) {
        self.carrier
            .state
            .routes
            .lock()
            .unwrap()
            .active_ids
            .remove(&self.id);
    }
}

pub(super) struct Association {
    pub(super) closed: CancellationToken,
    inbox: mpsc::Sender<Packet>,
    peer_ids: Mutex<Vec<u16>>,
}

impl Association {
    pub(super) fn new() -> (Arc<Self>, mpsc::Receiver<Packet>) {
        let (inbox, packets) = mpsc::channel(32);
        (
            Arc::new(Self {
                closed: CancellationToken::new(),
                inbox,
                peer_ids: Mutex::default(),
            }),
            packets,
        )
    }
}

struct Destination {
    target: Target,
    association: Arc<Association>,
}

impl Destination {
    fn deliver(&self, payload: Bytes) {
        if !self.association.closed.is_cancelled() {
            let _ = self
                .association
                .inbox
                .try_send((self.target.clone(), payload));
        }
    }
}

impl Router {
    pub(super) fn allocate(carrier: &Arc<Carrier<Self>>) -> io::Result<SendId> {
        let mut routes = carrier.state.routes.lock().unwrap();
        let start = routes.next_id;
        loop {
            let id = routes.next_id;
            routes.next_id = id.wrapping_add(1);
            if routes.active_ids.insert(id) {
                return Ok(SendId {
                    id,
                    carrier: Arc::clone(carrier),
                });
            }
            if routes.next_id == start {
                return Err(io::Error::other("shadowquic: too many UDP destinations"));
            }
        }
    }

    pub(super) fn map(&self, id: u16, target: Target, association: &Arc<Association>) -> bool {
        let mut routes = self.routes.lock().unwrap();
        if association.closed.is_cancelled() {
            return false;
        }
        if let Some(existing) = routes.incoming.get(&id) {
            // One receive ID identifies a single target across every association.
            return Arc::ptr_eq(&existing.association, association) && existing.target == target;
        }
        let destination = Arc::new(Destination {
            target,
            association: Arc::clone(association),
        });
        association.peer_ids.lock().unwrap().push(id);
        routes.incoming.insert(id, Arc::clone(&destination));
        if let Some(pending) = routes.pending.remove(&id) {
            routes.pending_packets -= pending.len();
            for packet in pending {
                routes.pending_bytes -= packet.len();
                destination.deliver(packet);
            }
        }
        self.mapped.notify_waiters();
        true
    }

    pub(super) fn close(&self, association: &Arc<Association>) {
        association.closed.cancel();
        let mut routes = self.routes.lock().unwrap();
        for id in association.peer_ids.lock().unwrap().drain(..) {
            routes.incoming.remove(&id);
        }
    }

    fn datagram(&self, id: u16, payload: Bytes) {
        let mut routes = self.routes.lock().unwrap();
        if let Some(destination) = routes.incoming.get(&id).cloned() {
            drop(routes);
            destination.deliver(payload);
            return;
        }
        if routes.pending_packets >= PENDING_PACKETS
            || routes.pending_bytes + payload.len() > PENDING_BYTES
        {
            return;
        }
        let entry = routes.pending.entry(id).or_default();
        if entry.len() < PENDING_PER_ID {
            let len = payload.len();
            entry.push(payload);
            routes.pending_packets += 1;
            routes.pending_bytes += len;
        }
    }

    pub(super) fn start(carrier: &Arc<Carrier<Self>>, over_stream: bool) {
        let weak = Arc::downgrade(carrier);
        let connection = carrier.connection.clone();
        if over_stream {
            tokio::spawn(async move {
                while let Ok(stream) = connection.accept_uni().await {
                    tokio::spawn(read_packets(stream, weak.clone()));
                }
            });
        } else {
            tokio::spawn(async move {
                while let Ok(packet) = connection.read_datagram().await {
                    let Some(id) = packet.first_chunk().copied().map(u16::from_be_bytes) else {
                        continue;
                    };
                    let Some(carrier) = weak.upgrade() else { break };
                    carrier.state.datagram(id, packet.slice(2..));
                }
            });
        }
    }
}

async fn wait_for_mapping(
    weak: &Weak<Carrier<Router>>,
    signal: Arc<Notify>,
    id: u16,
) -> Option<Arc<Destination>> {
    loop {
        let mapped = signal.notified();
        // notified() observes notify_waiters even if it has yet to be polled.
        {
            let carrier = weak.upgrade()?;
            if let Some(destination) = carrier
                .state
                .routes
                .lock()
                .unwrap()
                .incoming
                .get(&id)
                .cloned()
            {
                return Some(destination);
            };
        }
        mapped.await;
    }
}

async fn read_packets(mut stream: RecvStream, weak: Weak<Carrier<Router>>) -> io::Result<()> {
    let id = tokio::time::timeout(MAPPING_TIMEOUT, stream.read_u16()).await??;
    let Some(carrier) = weak.upgrade() else {
        return Ok(());
    };
    let signal = Arc::clone(&carrier.state.mapped);
    let connection = carrier.connection.clone();
    drop(carrier);
    let destination = tokio::select! {
        _ = connection.closed() => return Ok(()),
        mapping = tokio::time::timeout(MAPPING_TIMEOUT, wait_for_mapping(&weak, signal, id)) => mapping?,
    };
    let Some(destination) = destination else {
        return Ok(());
    };
    let read = async {
        loop {
            let length = usize::from(stream.read_u16().await?);
            let payload = read_payload(&mut stream, length).await?;
            destination.deliver(payload);
        }
    };
    tokio::select! {
        _ = destination.association.closed.cancelled() => Ok(()),
        result = read => result,
    }
}

async fn read_payload(stream: &mut RecvStream, length: usize) -> io::Result<Bytes> {
    if length == 0 {
        return Ok(Bytes::new());
    }
    let first = stream
        .read_chunk(length, true)
        .await
        .map_err(io::Error::other)?
        .ok_or(io::ErrorKind::UnexpectedEof)?
        .bytes;
    if first.len() == length {
        return Ok(first);
    }
    // Grow only as data arrives, so a stalled stream cannot reserve 64 KiB
    // by advertising a length. Most packets fit in the first chunk.
    let mut packet = BytesMut::from(first.as_ref());
    while packet.len() < length {
        let chunk = stream
            .read_chunk(length - packet.len(), true)
            .await
            .map_err(io::Error::other)?
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        packet.extend_from_slice(&chunk.bytes);
    }
    Ok(packet.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_packets_are_bounded_and_mapped_to_their_own_association() {
        let router = Router::default();
        let (first, mut first_inbox) = Association::new();
        let (second, mut second_inbox) = Association::new();
        let target = Target {
            host: "127.0.0.1".to_string(),
            port: 53,
        };

        router.datagram(10, Bytes::from_static(b"first"));
        router.datagram(11, Bytes::from_static(b"second"));
        for id in 12..1000 {
            router.datagram(id, Bytes::new());
        }
        assert_eq!(
            router.routes.lock().unwrap().pending_packets,
            PENDING_PACKETS
        );

        assert!(router.map(11, target.clone(), &second));
        assert!(router.map(10, target.clone(), &first));
        assert!(!router.map(10, target.clone(), &second));
        assert_eq!(
            first_inbox.try_recv().unwrap(),
            (target.clone(), Bytes::from_static(b"first"))
        );
        assert_eq!(
            second_inbox.try_recv().unwrap(),
            (target.clone(), Bytes::from_static(b"second"))
        );
        router.close(&first);

        router.datagram(11, Bytes::from_static(b"alive"));
        assert!(first_inbox.try_recv().is_err());
        assert_eq!(
            second_inbox.try_recv().unwrap(),
            (target, Bytes::from_static(b"alive"))
        );
    }
}
