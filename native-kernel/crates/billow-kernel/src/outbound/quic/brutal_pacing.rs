use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller};

const SEGMENT_BYTES: usize = 1500;
const BURST_PACKETS: usize = 10;
const BURST_MILLIS: u64 = 4;
const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// Per-carrier rate selected after authentication and adjusted for loss by Brutal.
#[derive(Debug, Default)]
pub(in crate::outbound) struct BrutalSendRate {
    negotiated: AtomicU64,
    pacing: AtomicU64,
    bbr: AtomicBool,
}

impl BrutalSendRate {
    pub(in crate::outbound) fn select(&self, bytes_per_second: u64) {
        self.pacing.store(bytes_per_second, Ordering::Relaxed);
        self.negotiated.store(bytes_per_second, Ordering::Release);
    }

    pub(in crate::outbound) fn select_bbr(&self) {
        self.bbr.store(true, Ordering::Release);
    }

    pub(super) fn selects_bbr(&self) -> bool {
        self.bbr.load(Ordering::Acquire)
    }

    pub(super) fn negotiated(&self) -> u64 {
        self.negotiated.load(Ordering::Acquire)
    }

    pub(super) fn account_for_loss(&self, ack_rate: f64) {
        let rate = self.negotiated() as f64 / ack_rate;
        self.pacing.store(rate as u64, Ordering::Relaxed);
    }

    fn pacing(&self) -> u64 {
        self.pacing.load(Ordering::Relaxed)
    }
}

fn max_burst_bytes(rate: u64) -> u64 {
    (rate / (1000 / BURST_MILLIS)).max((BURST_PACKETS * SEGMENT_BYTES) as u64)
}

/// Byte-nanoseconds retain the fractional credit between UDP sends.
#[derive(Debug, Default)]
struct SendBudget {
    credit: u128,
    updated: Option<Instant>,
    blocked_until: Option<Instant>,
}

impl SendBudget {
    fn may_send(&mut self, now: Instant, rate: u64, bytes: usize) -> bool {
        // One segmented transmit must fit in the bucket even if the path MTU
        // changed after quinn selected its batch size.
        let needed = bytes as u128 * NANOS_PER_SECOND;
        let capacity = (u128::from(max_burst_bytes(rate)) * NANOS_PER_SECOND).max(needed);
        self.credit = match self.updated.replace(now) {
            None => capacity,
            Some(updated) => {
                let elapsed = now.saturating_duration_since(updated).as_nanos();
                self.credit
                    .saturating_add(elapsed.saturating_mul(u128::from(rate)))
                    .min(capacity)
            }
        };
        if self.credit >= needed {
            self.blocked_until = None;
            return true;
        }
        let wait_ns = (needed - self.credit).div_ceil(u128::from(rate));
        let wait = Duration::from_nanos(wait_ns as u64).max(Duration::from_millis(1));
        self.blocked_until = Some(now + wait);
        false
    }

    fn sent(&mut self, bytes: usize) {
        self.credit -= bytes as u128 * NANOS_PER_SECOND;
    }
}

/// Paces the QUIC sends independently of Quinn's congestion window. This
/// socket owns no send queue. The connection driver keeps a blocked transmit.
#[derive(Debug)]
pub(super) struct BrutalPacedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    runtime: Arc<dyn Runtime>,
    rate: Arc<BrutalSendRate>,
    budget: Mutex<SendBudget>,
}

impl BrutalPacedSocket {
    pub(super) fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
        rate: Arc<BrutalSendRate>,
    ) -> Self {
        Self {
            inner,
            runtime,
            rate,
            budget: Mutex::default(),
        }
    }
}

impl AsyncUdpSocket for BrutalPacedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = Arc::clone(&self.inner).create_io_poller();
        let timer = Mutex::new(self.runtime.new_timer(self.runtime.now()));
        Box::pin(PacedPoller {
            socket: self,
            inner,
            timer,
            armed_for: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let rate = self.rate.pacing();
        if rate == 0 {
            return self.inner.try_send(transmit);
        }
        let mut budget = self.budget.lock().expect("Brutal send budget");
        let bytes = transmit.contents.len();
        if !budget.may_send(self.runtime.now(), rate, bytes) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send(transmit)?;
        budget.sent(bytes);
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        let limit = self.inner.max_transmit_segments();
        let rate = self.rate.pacing();
        if rate == 0 {
            return limit;
        }
        let batch = max_burst_bytes(rate) / SEGMENT_BYTES as u64;
        limit.min(usize::try_from(batch).unwrap_or(usize::MAX))
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[derive(Debug)]
struct PacedPoller {
    socket: Arc<BrutalPacedSocket>,
    inner: Pin<Box<dyn UdpPoller>>,
    // AsyncTimer needs Send while UdpPoller also requires Sync. Polling this
    // timer uses an exclusive reference to the poller.
    timer: Mutex<Pin<Box<dyn AsyncTimer>>>,
    armed_for: Option<Instant>,
}

impl UdpPoller for PacedPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.socket.rate.pacing() != 0 {
            let deadline = this
                .socket
                .budget
                .lock()
                .expect("Brutal send budget")
                .blocked_until;
            if let Some(deadline) =
                deadline.filter(|deadline| *deadline > this.socket.runtime.now())
            {
                let mut timer = this.timer.get_mut().expect("Brutal pacing timer").as_mut();
                if this.armed_for != Some(deadline) {
                    timer.as_mut().reset(deadline);
                    this.armed_for = Some(deadline);
                }
                ready!(timer.poll(cx));
            }
        }
        this.armed_for = None;
        this.inner.as_mut().poll_writable(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_refills_at_the_negotiated_rate_without_charging_blocked_sends() {
        let mut budget = SendBudget::default();
        let now = Instant::now();
        let rate = 1_000_000;
        for _ in 0..BURST_PACKETS {
            assert!(budget.may_send(now, rate, SEGMENT_BYTES));
            budget.sent(SEGMENT_BYTES);
        }
        let next = now + Duration::from_micros(1500);
        assert!(!budget.may_send(now, rate, SEGMENT_BYTES));
        assert_eq!(budget.blocked_until, Some(next));
        assert!(!budget.may_send(now + Duration::from_millis(1), rate, SEGMENT_BYTES));
        assert!(budget.may_send(next, rate, SEGMENT_BYTES));
        budget.sent(SEGMENT_BYTES);
        assert!(!budget.may_send(next, rate, SEGMENT_BYTES));
    }
}
