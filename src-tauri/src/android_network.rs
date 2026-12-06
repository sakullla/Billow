//! Latest Android route and power notifications waiting for a kernel acknowledgement.
use crate::diagnostics::AndroidRecovery;
use std::time::{Duration, Instant};

const RETRY_MS: [u64; 4] = [120, 400, 1000, 3000];

#[derive(Clone, Copy, Debug)]
pub(crate) struct Event {
    pub change: AndroidRecovery,
    pub id: u64,
}

#[derive(Clone, Copy)]
struct Pending {
    event: Event,
    failures: usize,
    due: Option<Instant>,
}

pub(crate) enum Work {
    Send(Event),
    Wait(Duration),
    Idle,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct KernelNetworkState {
    pub offline: bool,
    pub sleeping: bool,
}

#[derive(Default)]
pub(crate) struct Queue {
    slots: [Option<Pending>; 3],
    newest: [u64; 3],
    state: KernelNetworkState,
    pub running: bool,
}

impl Queue {
    fn lane(change: AndroidRecovery) -> usize {
        match change {
            AndroidRecovery::Offline | AndroidRecovery::Route => 0,
            AndroidRecovery::Sleep | AndroidRecovery::Resume => 1,
            AndroidRecovery::Dns => 2,
            AndroidRecovery::Check => unreachable!("a liveness check has no state to deliver"),
        }
    }

    pub fn submit(&mut self, change: AndroidRecovery, id: u64, now: Instant) -> bool {
        let lane = Self::lane(change);
        if id <= self.newest[lane] {
            return false;
        }
        self.newest[lane] = id;
        match change {
            AndroidRecovery::Offline | AndroidRecovery::Route => {
                self.state.offline = change == AndroidRecovery::Offline;
            }
            AndroidRecovery::Sleep | AndroidRecovery::Resume => {
                let sleeping = change == AndroidRecovery::Sleep;
                if self.state.sleeping == sleeping {
                    return false;
                }
                self.state.sleeping = sleeping;
            }
            _ => {}
        }
        self.slots[lane] = Some(Pending {
            event: Event { change, id },
            failures: 0,
            due: Some(now),
        });
        true
    }

    /// The initial replay from a newly registered Android callback can prove the
    /// network is up without constituting a route change. Fence callbacks from
    /// the previous registration without resetting a healthy tunnel.
    pub fn online_baseline(&mut self, id: u64, now: Instant) {
        if self.state.offline {
            self.submit(AndroidRecovery::Route, id, now);
        } else {
            self.newest[0] = self.newest[0].max(id);
        }
    }

    pub fn kernel_state(&self) -> KernelNetworkState {
        self.state
    }

    /// A foreground health check or a newly reachable controller reopens a
    /// finite retry window. No background timer runs for a parked event.
    pub fn rearm(&mut self, now: Instant) {
        for p in self.slots.iter_mut().flatten() {
            if p.due.is_none() {
                p.failures = 0;
                p.due = Some(now);
            }
        }
    }

    pub fn next(&self, now: Instant) -> Work {
        let candidate = self
            .slots
            .iter()
            .flatten()
            .filter_map(|pending| pending.due.map(|due| (due, pending.event)))
            .min_by_key(|(due, event)| (*due, event.id));
        match candidate {
            Some((due, event)) if due <= now => Work::Send(event),
            Some((due, _)) => Work::Wait(due - now),
            None => Work::Idle,
        }
    }

    pub fn finish(&mut self, event: Event, acknowledged: bool, now: Instant) {
        let slot = &mut self.slots[Self::lane(event.change)];
        let Some(pending) = slot.as_mut().filter(|p| p.event.id == event.id) else {
            // A newer OS notification superseded this in-flight request.
            return;
        };
        if acknowledged {
            *slot = None;
            self.rearm(now);
        } else {
            pending.due = RETRY_MS
                .get(pending.failures)
                .map(|ms| now + Duration::from_millis(*ms));
            pending.failures += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AndroidRecovery::*;

    #[test]
    fn android_retries_are_bounded_and_only_the_latest_state_can_be_acknowledged() {
        let start = Instant::now();
        let mut queue = Queue::default();
        queue.online_baseline(9, start);
        assert!(!queue.submit(Offline, 8, start));
        assert!(queue.submit(Offline, 10, start));
        let Work::Send(offline) = queue.next(start) else {
            panic!()
        };
        assert!(queue.submit(Route, 11, start));
        assert!(!queue.submit(Offline, 10, start));
        assert!(queue.submit(Sleep, 12, start));
        queue.finish(offline, true, start);
        let Work::Send(route) = queue.next(start) else {
            panic!()
        };
        assert_eq!((route.change, route.id), (Route, 11));
        queue.finish(route, false, start);
        let Work::Send(sleep) = queue.next(start) else {
            panic!()
        };
        assert_eq!(sleep.change, Sleep);
        queue.finish(sleep, true, start);
        let mut at = start;
        for ms in RETRY_MS {
            let Work::Wait(delay) = queue.next(at) else {
                panic!()
            };
            assert_eq!(delay, Duration::from_millis(ms));
            at += delay;
            let Work::Send(retry) = queue.next(at) else {
                panic!()
            };
            assert_eq!(retry.id, route.id);
            queue.finish(retry, false, at);
        }
        assert!(matches!(
            queue.next(at + Duration::from_secs(86400)),
            Work::Idle
        ));
        queue.rearm(at);
        let Work::Send(retry) = queue.next(at) else {
            panic!()
        };
        assert_eq!(retry.id, route.id);
        queue.finish(retry, true, at);
        queue.rearm(at);
        assert!(matches!(queue.next(at), Work::Idle));
    }

    #[test]
    fn replacement_inherits_power_state_and_duplicate_idle_reports_only_fence_older_events() {
        let start = Instant::now();
        let mut queue = Queue::default();
        assert!(!queue.submit(Resume, 1, start));
        assert!(queue.submit(Sleep, 2, start));
        let Work::Send(sleep) = queue.next(start) else { panic!() };
        assert!(!queue.submit(Sleep, 4, start));
        assert!(!queue.submit(Resume, 3, start));
        queue.finish(sleep, true, start);
        assert!(matches!(queue.next(start), Work::Idle));
        assert!(queue.kernel_state().sleeping);

        assert!(queue.submit(Offline, 5, start));
        queue.online_baseline(6, start);
        let Work::Send(online) = queue.next(start) else { panic!() };
        assert_eq!(online.change, Route);
        queue.finish(online, true, start);
        assert!(queue.kernel_state().sleeping);
        assert!(!queue.kernel_state().offline);

        assert!(queue.submit(Resume, 7, start));
        let Work::Send(wake) = queue.next(start) else { panic!() };
        queue.finish(wake, true, start);
        assert!(!queue.kernel_state().sleeping);
    }
}
