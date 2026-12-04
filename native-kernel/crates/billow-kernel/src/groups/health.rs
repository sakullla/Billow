use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::SystemTime;

use lru::LruCache;

const HISTORY_LEN: usize = 10;
const MANUAL_URLS: usize = 32;

#[derive(Clone, Copy)]
pub(crate) struct ProbeSample {
    pub time: SystemTime,
    pub delay: u16,
}

#[derive(Clone, Default)]
pub(crate) struct ProbeSamples {
    pub history: VecDeque<ProbeSample>,
}

impl ProbeSamples {
    pub fn alive(&self) -> bool {
        self.history.back().is_none_or(|sample| sample.delay != 0)
    }

    fn push(&mut self, sample: ProbeSample) {
        if self.history.len() == HISTORY_LEN {
            self.history.pop_front();
        }
        self.history.push_back(sample);
    }
}

pub(crate) struct ProbeSnapshot {
    pub latest: ProbeSamples,
    pub urls: BTreeMap<String, ProbeSamples>,
}

#[derive(Default)]
pub(crate) struct ProbeHistory(Mutex<Option<Box<History>>>);

struct History {
    latest: ProbeSamples,
    scheduled: BTreeMap<String, ProbeSamples>,
    manual: LruCache<String, ProbeSamples>,
}

impl Default for History {
    fn default() -> Self {
        Self {
            latest: ProbeSamples::default(),
            scheduled: BTreeMap::new(),
            manual: LruCache::sparse(NonZeroUsize::new(MANUAL_URLS).unwrap()),
        }
    }
}

impl ProbeHistory {
    pub fn clear(&self) {
        *self.0.lock().unwrap_or_else(|error| error.into_inner()) = None;
    }

    pub fn record(&self, url: &str, delay: u16, expected: bool, configured: bool) {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let state = state.get_or_insert_with(Box::default);
        let time = SystemTime::now();
        state.latest.push(ProbeSample { time, delay });
        let samples = if let Some(samples) = state.scheduled.get_mut(url) {
            samples
        } else if configured {
            let samples = state.manual.pop(url).unwrap_or_default();
            state.scheduled.entry(url.to_owned()).or_insert(samples)
        } else {
            state
                .manual
                .get_or_insert_mut(url.to_owned(), ProbeSamples::default)
        };
        samples.push(ProbeSample {
            time,
            delay: if expected { delay } else { 0 },
        });
    }

    pub fn status(&self, url: &str) -> (bool, Option<u16>) {
        let state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let Some(state) = state.as_ref() else {
            return (true, None);
        };
        let samples = state.scheduled.get(url).or_else(|| state.manual.peek(url));
        match samples.and_then(|samples| samples.history.back()) {
            Some(sample) if sample.delay != 0 => (true, Some(sample.delay)),
            Some(_) => (false, None),
            None => (state.latest.alive(), None),
        }
    }

    pub fn snapshot(&self) -> ProbeSnapshot {
        let state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        match state.as_ref() {
            Some(state) => ProbeSnapshot {
                latest: state.latest.clone(),
                urls: state
                    .scheduled
                    .iter()
                    .chain(state.manual.iter())
                    .map(|(url, samples)| (url.clone(), samples.clone()))
                    .collect(),
            },
            None => ProbeSnapshot {
                latest: ProbeSamples::default(),
                urls: BTreeMap::new(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_history_is_bounded_and_scheduled_urls_keep_their_samples() {
        let history = ProbeHistory::default();
        let scheduled = "https://example.test/scheduled";
        history.record(scheduled, 12, true, false);
        history.record(scheduled, 13, true, true);
        for revision in 0..MANUAL_URLS + 2 {
            let url = format!("https://example.test/measure/{revision}");
            history.record(&url, 15, true, false);
        }
        let snapshot = history.snapshot();
        assert_eq!(snapshot.latest.history.len(), HISTORY_LEN);
        assert_eq!(snapshot.urls.len(), MANUAL_URLS + 1);
        assert!(!snapshot.urls.contains_key("https://example.test/measure/0"));
        assert_eq!(snapshot.urls[scheduled].history.len(), 2);

        history.record(scheduled, 10, false, false);
        assert_eq!(history.status(scheduled), (false, None));
        assert!(history.snapshot().latest.alive());
        history.record(scheduled, 0, false, false);
        assert_eq!(history.status("https://example.test/new"), (false, None));
        history.clear();
        assert!(history.snapshot().urls.is_empty());
        assert_eq!(history.status(scheduled), (true, None));
    }
}
