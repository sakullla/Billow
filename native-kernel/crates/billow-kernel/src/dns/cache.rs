mod adaptive;

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lru::LruCache;
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::{DnsError, Message, ResolverState, DEFAULT_CACHE_SIZE, SERVER_FAILURE_TTL};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Resolver {
    Main,
    Direct,
    Proxy,
    Bootstrap,
}

pub(super) type Key = (String, u16, Resolver);

struct Entry {
    message: Arc<Message>,
    expires: SystemTime,
}

type Answer = Result<Arc<Message>, DnsError>;
type Waiting = watch::Receiver<Option<Answer>>;
type FlightKey = (Key, u64);

struct Flight {
    waiting: Waiting,
    shared: bool,
}

type Flights = Arc<Mutex<HashMap<FlightKey, Flight>>>;

/// Own the workers separately from the resolver state they use. Dropping the
/// DNS generation aborts pending work even when all client futures have gone.
#[derive(Default)]
pub(super) struct QueryGroup {
    flights: Flights,
    workers: Mutex<JoinSet<()>>,
}

impl QueryGroup {
    pub(super) fn subscribe(
        &self,
        key: &Key,
        epoch: u64,
        resolver: Arc<ResolverState>,
        path: Vec<Key>,
    ) -> Option<Waiting> {
        const MAX_ACTIVE_KEYS: usize = 4096;
        let key = (key.clone(), epoch);
        let mut flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flight) = flights.get_mut(&key) {
            flight.shared = true;
            return Some(flight.waiting.clone());
        }
        if flights.len() >= MAX_ACTIVE_KEYS {
            return None;
        }
        let (first, waiting) = watch::channel(None);
        flights.insert(
            key.clone(),
            Flight {
                waiting: waiting.clone(),
                shared: false,
            },
        );
        let mut owner = Registration {
            flights: self.flights.clone(),
            key,
            registered: true,
        };
        drop(flights);
        let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        while workers.try_join_next().is_some() {}
        workers.spawn(async move {
            let answer = resolver
                .resolve_once(&owner.key.0, epoch, path.clone())
                .await;
            if let Some(retry) = owner.finish(first, answer, true) {
                let answer = resolver.resolve_once(&owner.key.0, epoch, path).await;
                owner.finish(retry, answer, false);
            }
        });
        Some(waiting)
    }
}

struct Registration {
    flights: Flights,
    key: FlightKey,
    registered: bool,
}

impl Registration {
    // Install the background flight before waking clients of the failed
    // attempt. A subsequent client can join it without issuing a third query.
    fn finish(
        &mut self,
        sender: watch::Sender<Option<Answer>>,
        answer: Answer,
        retry: bool,
    ) -> Option<watch::Sender<Option<Answer>>> {
        let mut flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
        let next = if retry && answer.is_err() && flights.get(&self.key).is_some_and(|f| !f.shared)
        {
            let (sender, waiting) = watch::channel(None);
            flights.insert(
                self.key.clone(),
                Flight {
                    waiting,
                    shared: false,
                },
            );
            Some(sender)
        } else {
            flights.remove(&self.key);
            self.registered = false;
            None
        };
        drop(flights);
        sender.send_replace(Some(answer));
        next
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if self.registered {
            self.flights
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.key);
        }
    }
}

pub(super) struct CachedAnswer {
    pub message: Message,
    pub stale: bool,
}

pub(super) struct ResolverCaches {
    main: Cache,
    pub(super) bootstrap: Cache,
    direct: Option<Cache>,
    proxy: Option<Cache>,
}

impl ResolverCaches {
    pub fn new(config: &super::DnsConfig) -> Self {
        let new = || Cache::new(config.cache_max_size, &config.cache_algorithm);
        Self {
            main: new(),
            bootstrap: new(),
            direct: (!config.direct_nameserver.is_empty()).then(new),
            proxy: (!config.proxy_server_nameserver.is_empty()).then(new),
        }
    }

    pub fn select(&self, resolver: Resolver) -> (Resolver, &Cache) {
        let cache = match resolver {
            Resolver::Main => Some(&self.main),
            Resolver::Bootstrap => Some(&self.bootstrap),
            Resolver::Direct => self.direct.as_ref(),
            Resolver::Proxy => self.proxy.as_ref(),
        };
        match cache {
            Some(cache) => (resolver, cache),
            None => (Resolver::Main, &self.main),
        }
    }

    pub fn client_caches(&self) -> impl Iterator<Item = &Cache> {
        std::iter::once(&self.main)
            .chain(&self.direct)
            .chain(&self.proxy)
    }
}

pub(super) struct Cache {
    state: Mutex<CacheState>,
}

struct CacheState {
    entries: Entries,
    epoch: u64,
}

enum Entries {
    Lru(LruCache<Key, Entry>),
    Adaptive(Box<adaptive::AdaptiveCache>),
}

impl Cache {
    fn new(capacity: usize, algorithm: &str) -> Self {
        let capacity =
            NonZeroUsize::new(capacity).unwrap_or(NonZeroUsize::new(DEFAULT_CACHE_SIZE).unwrap());
        Self {
            state: Mutex::new(CacheState {
                entries: if algorithm == "arc" {
                    Entries::Adaptive(Box::new(adaptive::AdaptiveCache::new(capacity)))
                } else {
                    Entries::Lru(LruCache::sparse(capacity))
                },
                epoch: 0,
            }),
        }
    }

    pub fn lookup(&self, key: &Key, allow_stale: bool) -> (Option<CachedAnswer>, u64) {
        let now = SystemTime::now();
        let (message, remaining, epoch) = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let epoch = state.epoch;
            // Only an actual client access changes admission/eviction order.
            // The worker recheck does not count as another use of the name.
            let entry = match &mut state.entries {
                Entries::Adaptive(cache) if allow_stale => cache.get(key),
                Entries::Adaptive(cache) => cache.peek(key),
                Entries::Lru(cache) if allow_stale => cache.get(key),
                Entries::Lru(cache) => cache.peek(key),
            };
            let Some(entry) = entry else {
                return (None, epoch);
            };
            let remaining = entry.expires.duration_since(now).ok();
            if remaining.is_none() && !allow_stale {
                return (None, epoch);
            }
            (entry.message.clone(), remaining, epoch)
        };
        let mut message = (*message).clone();
        for records in [&mut message.answers, &mut message.authority, &mut message.additional] {
            if let Some(remaining) = remaining {
                let min = records.iter().map(|rr| rr.ttl).min().unwrap_or(0);
                let elapsed = min.saturating_sub(remaining.as_secs().min(u32::MAX as u64) as u32);
                for rr in records {
                    rr.ttl = rr.ttl.saturating_sub(elapsed).max(1).min(rr.ttl);
                }
            } else {
                for rr in records {
                    rr.ttl = 1;
                }
            }
        }
        (
            Some(CachedAnswer {
                message,
                stale: remaining.is_none(),
            }),
            epoch,
        )
    }

    pub fn put(&self, key: Key, epoch: u64, message: Arc<Message>) {
        // RFC 8555 DNS challenges can change between consecutive TXT queries.
        if key.1 == 16 && key.0.starts_with("_acme-challenge.") {
            return;
        }
        let ttl = if message.rcode == 2 {
            SERVER_FAILURE_TTL
        } else {
            message
                .answers
                .iter()
                .chain(&message.authority)
                .chain(&message.additional)
                .map(|record| record.ttl)
                .min()
                .unwrap_or_default()
        };
        if ttl > 0 && !message.truncated {
            let entry = Entry {
                message,
                // Both pinned cache implementations store Unix seconds.
                expires: UNIX_EPOCH
                    + Duration::from_secs(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                            + u64::from(ttl),
                    ),
            };
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if state.epoch == epoch {
                match &mut state.entries {
                    Entries::Lru(cache) => {
                        cache.put(key, entry);
                    }
                    Entries::Adaptive(cache) => cache.put(key, entry),
                }
            }
        }
    }

    pub fn reclaim_expired(&self) {
        let now = SystemTime::now();
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        match &mut state.entries {
            Entries::Lru(cache) => cache.retain(|_, entry| entry.expires > now),
            Entries::Adaptive(cache) => cache.reclaim_expired(now),
        }
    }

    pub fn clear(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.epoch = state.epoch.wrapping_add(1);
        match &mut state.entries {
            Entries::Lru(cache) => cache.clear(),
            Entries::Adaptive(cache) => cache.clear(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Question, Record, RrData, TYPE_A};

    #[test]
    fn cached_ttls_age_together_and_pressure_reclaims_expired_answers() {
        let cache = Cache::new(2, "lru");
        let key = ("ttl.test".to_string(), TYPE_A, Resolver::Main);
        let question = Question {
            name: key.0.clone(),
            qtype: TYPE_A,
        };
        let mut message = Message::empty_answer(0, &question);
        let record = |ttl| Record {
            name: key.0.clone(),
            rtype: TYPE_A,
            class: super::super::CLASS_IN,
            ttl,
            data: RrData::A(std::net::Ipv4Addr::LOCALHOST),
        };
        message.answers = vec![record(60), record(90)];
        message.authority = vec![record(40), record(45)];
        cache.put(key.clone(), 0, Arc::new(message));
        let fresh = cache.lookup(&key, true).0.unwrap();
        assert!(!fresh.stale);
        assert_eq!(
            fresh.message.answers[1].ttl - fresh.message.answers[0].ttl,
            30
        );
        assert_eq!(
            fresh.message.authority[1].ttl - fresh.message.authority[0].ttl,
            5
        );
        assert_eq!(fresh.message.answers[0].ttl, fresh.message.authority[0].ttl);
        {
            let mut state = cache.state.lock().unwrap();
            let Entries::Lru(entries) = &mut state.entries else {
                unreachable!()
            };
            entries.get_mut(&key).unwrap().expires = UNIX_EPOCH;
        }
        assert!(cache.lookup(&key, false).0.is_none());
        let stale = cache.lookup(&key, true).0.unwrap();
        assert!(stale.stale);
        assert!(stale
            .message
            .answers
            .iter()
            .chain(&stale.message.authority)
            .all(|rr| rr.ttl == 1));
        cache.reclaim_expired();
        assert!(cache.lookup(&key, true).0.is_none());
    }
}
