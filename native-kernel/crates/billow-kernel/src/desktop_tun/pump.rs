//! Bidirectional IP packet pump between a TUN device and the userspace stack.
//!
//! A reader thread polls the device, hands each IP packet to
//! [`Tunnel::ingest`] and counts what it dropped. A writer thread drains a
//! **bounded** queue fed by [`PacketSink::emit`], so a slow device drops
//! packets (counted) instead of growing memory (R3/R4). This is the same shape
//! Android's inherited-fd pump uses; both entries share it.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use super::device::{TunDevice, MAX_PACKET};
use crate::tunnel::{PacketSink, Tunnel};

/// Polling period for custom devices without a readiness event.
pub const POLL_TIMEOUT: Duration = Duration::from_millis(200);

/// Device-side counters in addition to the tunnel counters.
#[derive(Debug, Default)]
pub struct PumpCounters {
    reads: AtomicU64,
    written: AtomicU64,
    dropped: AtomicU64,
    read_errors: AtomicU64,
    write_errors: AtomicU64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PumpStats {
    pub reads: u64,
    pub written: u64,
    pub dropped: u64,
    pub read_errors: u64,
    pub write_errors: u64,
}

struct DeviceSink {
    tx: SyncSender<Vec<u8>>,
    counters: Arc<PumpCounters>,
    queued: Arc<AtomicUsize>,
    data_limit: usize,
    space_available: Arc<tokio::sync::Notify>,
}

fn egress_watermarks(capacity: usize) -> (usize, usize) {
    let capacity = capacity.max(1);
    let data_limit = if capacity <= 1 {
        1
    } else {
        capacity.saturating_sub((capacity / 8).clamp(1, 64)).max(1)
    };
    let low_water = data_limit / 2;
    (data_limit, low_water)
}

impl PacketSink for DeviceSink {
    fn emit(&self, packet: &[u8]) -> bool {
        self.emit_owned(packet.to_vec())
    }

    fn emit_owned(&self, packet: Vec<u8>) -> bool {
        if packet.is_empty() {
            return false;
        }
        self.queued.fetch_add(1, Ordering::AcqRel);
        match self.tx.try_send(packet) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                let prev = self.queued.fetch_sub(1, Ordering::AcqRel);
                if prev == self.data_limit {
                    self.space_available.notify_waiters();
                }
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    fn available_data_slots(&self) -> usize {
        self.data_limit.saturating_sub(self.queued.load(Ordering::Acquire))
    }

    fn capacity_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
        Some(self.space_available.clone())
    }
}

/// A running reader/writer pair.
pub struct Pump {
    stop: Option<Arc<Shutdown>>,
    counters: Arc<PumpCounters>,
    reader: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<()>>,
}

struct Shutdown {
    requested: AtomicBool,
    wake_writer: SyncSender<Vec<u8>>,
    space_available: Arc<tokio::sync::Notify>,
    device: Arc<dyn TunDevice>,
    on_failure: Option<Arc<tokio::sync::Notify>>,
}

impl Shutdown {
    fn requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    fn request(&self) {
        self.signal(false);
    }

    fn signal(&self, failed: bool) {
        if !self.requested.swap(true, Ordering::AcqRel) {
            // An empty packet only wakes a blocked writer. If the queue is
            // full, its existing packets already make the writer runnable.
            let _ = self.wake_writer.try_send(Vec::new());
            self.space_available.notify_waiters();
            self.device.interrupt_read();
            if failed {
                if let Some(notify) = &self.on_failure {
                    notify.notify_one();
                }
            }
        }
    }
}

impl Pump {
    /// Start the pump around `tunnel`. The device must stay alive for the
    /// returned pump (the caller owns the `Arc`).
    pub fn start(
        tunnel: Arc<Tunnel>,
        device: Arc<dyn TunDevice>,
        egress_queue: usize,
    ) -> Result<Pump, String> {
        Self::start_with_notification(tunnel, device, egress_queue, None)
    }

    pub(super) fn start_with_notification(
        tunnel: Arc<Tunnel>,
        device: Arc<dyn TunDevice>,
        egress_queue: usize,
        on_failure: Option<Arc<tokio::sync::Notify>>,
    ) -> Result<Pump, String> {
        let counters = Arc::new(PumpCounters::default());
        let capacity = egress_queue.max(1);
        let (data_limit, low_water) = egress_watermarks(capacity);
        let queued = Arc::new(AtomicUsize::new(0));
        let space_available = Arc::new(tokio::sync::Notify::new());
        let (tx, rx) = sync_channel::<Vec<u8>>(capacity);
        let stop = Arc::new(Shutdown {
            requested: AtomicBool::new(false),
            wake_writer: tx.clone(),
            space_available: space_available.clone(),
            device,
            on_failure,
        });
        let (start_reader, ready) = sync_channel(0);

        let reader = {
            let stop = stop.clone();
            let counters = counters.clone();
            let tunnel = tunnel.clone();
            std::thread::Builder::new()
                .name("billow-tun-read".to_string())
                .spawn(move || {
                    if ready.recv().is_ok() {
                        reader_loop(stop, counters, tunnel);
                    }
                })
        };
        let reader = match reader {
            Ok(handle) => handle,
            Err(error) => return Err(format!("desktop-tun: reader thread: {error}")),
        };
        let writer = {
            let stop = stop.clone();
            let counters = counters.clone();
            let queued = queued.clone();
            let space_available = space_available.clone();
            std::thread::Builder::new()
                .name("billow-tun-write".to_string())
                .spawn(move || {
                    writer_loop(stop, counters, rx, queued, data_limit, low_water, space_available)
                })
        };
        let writer = match writer {
            Ok(handle) => handle,
            Err(error) => {
                drop(start_reader);
                let _ = reader.join();
                return Err(format!("desktop-tun: writer thread: {error}"));
            }
        };
        tunnel.set_sink(Arc::new(DeviceSink {
            tx,
            counters: counters.clone(),
            queued,
            data_limit,
            space_available,
        }));
        let _ = start_reader.send(());
        Ok(Pump {
            stop: Some(stop),
            counters,
            reader: Some(reader),
            writer: Some(writer),
        })
    }

    pub fn stats(&self) -> PumpStats {
        let counters = &self.counters;
        PumpStats {
            reads: counters.reads.load(Ordering::Relaxed),
            written: counters.written.load(Ordering::Relaxed),
            dropped: counters.dropped.load(Ordering::Relaxed),
            read_errors: counters.read_errors.load(Ordering::Relaxed),
            write_errors: counters.write_errors.load(Ordering::Relaxed),
        }
    }

    /// False when a device read/write failed and the pump stopped itself.
    pub fn running(&self) -> bool {
        self.stop.as_ref().is_some_and(|stop| !stop.requested())
    }

    /// Join both threads. Idempotent; `Drop` calls it.
    pub fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.request();
        }
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.writer.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.stop();
    }
}

fn reader_loop(
    stop: Arc<Shutdown>,
    counters: Arc<PumpCounters>,
    tunnel: Arc<Tunnel>,
) {
    // Room for the utun header even on raw devices.
    let mut buffer = vec![0u8; MAX_PACKET + super::framing::UTUN_HEADER];
    while !stop.requested() {
        let ready = match stop.device.read_packet(&mut buffer) {
            Ok(Some(read)) => {
                counters.reads.fetch_add(1, Ordering::Relaxed);
                let _ = tunnel.ingest(&buffer[..read]);
                continue;
            }
            Ok(None) => stop.device.wait_readable(POLL_TIMEOUT),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                stop.device.wait_readable(POLL_TIMEOUT)
            }
            Err(error) => Err(error),
        };
        if let Err(error) = ready {
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            counters.read_errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%error, "desktop TUN read failed; stopping the pump");
            break;
        }
    }
    // A hard read error means the device is gone; the writer must not keep
    // draining packets into it.
    stop.signal(true);
}

fn writer_loop(
    stop: Arc<Shutdown>,
    counters: Arc<PumpCounters>,
    rx: Receiver<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    data_limit: usize,
    low_water: usize,
    space_available: Arc<tokio::sync::Notify>,
) {
    while let Ok(packet) = rx.recv() {
        if !packet.is_empty() {
            let prev = queued.fetch_sub(1, Ordering::AcqRel);
            if prev == data_limit || prev == low_water + 1 {
                space_available.notify_waiters();
            }
        }
        if stop.requested() {
            break;
        }
        match stop.device.write_packet(&packet) {
            Ok(()) => {
                counters.written.fetch_add(1, Ordering::Relaxed);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                // A full device ring is a counted drop, not a dead device.
                counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                counters.write_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%error, "desktop TUN write failed; stopping the pump");
                stop.signal(true);
                break;
            }
        }
    }
}
