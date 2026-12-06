mod adaptive;

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::future::{AbortHandle, Abortable};
use lru::LruCache;
use tokio::sync::watch;

use super::{DnsError, EdnsQuery, Message, Record, ResolverState, DEFAULT_CACHE_SIZE, SERVER_FAILURE_TTL};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Resolver {
    Main,
    Direct,
    Proxy,
    Bootstrap,
}

pub(super) type Key = (String, u16, Resolver);

// Cache hits can borrow the normalized name. The owned tuple remains the
// key for stored answers, active queries and recursive route detection.
pub(super) trait LookupKey {
    fn parts(&self) -> (&str, u16, Resolver);
}

impl<S: AsRef<str>> LookupKey for (S, u16, Resolver) {
    fn parts(&self) -> (&str, u16, Resolver) {
        (self.0.as_ref(), self.1, self.2)
    }
}

impl<'a> Borrow<dyn LookupKey + 'a> for Key {
    fn borrow(&self) -> &(dyn LookupKey + 'a) {
        self
    }
}

impl Hash for dyn LookupKey + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Match the stored tuple's hash, including the query type and resolver.
        self.parts().hash(state);
    }
}

impl PartialEq for dyn LookupKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn LookupKey + '_ {}

struct Entry {
    message: Arc<Message>,
    expires: SystemTime,
}

type LookupResult = Result<Answer, DnsError>;
type Waiting = watch::Receiver<Option<LookupResult>>;
type FlightKey = (Key, QueryGeneration);
const MAX_ACTIVE_KEYS: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct QueryGeneration {
    pub cache: u64,
    pub network: u64,
}

struct Flight {
    waiting: Waiting,
    shared: bool,
    abort: AbortHandle,
}

type Flights = Arc<Mutex<HashMap<FlightKey, Flight>>>;

/// Own the workers separately from the resolver state they use. Dropping the
/// DNS generation aborts pending work even when all client futures have gone.
#[derive(Default)]
pub(super) struct QueryGroup {
    flights: Flights,
}

impl QueryGroup {
    pub(super) fn subscribe(
        &self,
        key: &Key,
        generation: QueryGeneration,
        resolver: Arc<ResolverState>,
        path: Vec<Key>,
        edns: Option<&EdnsQuery>,
    ) -> Option<Waiting> {
        let key = (key.clone(), generation);
        let mut flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flight) = flights.get_mut(&key) {
            flight.shared = true;
            return Some(flight.waiting.clone());
        }
        if flights.len() >= MAX_ACTIVE_KEYS {
            return None;
        }
        let (first, waiting) = watch::channel(None);
        let (abort, cancellation) = AbortHandle::new_pair();
        flights.insert(
            key.clone(),
            Flight {
                waiting: waiting.clone(),
                shared: false,
                abort,
            },
        );
        let mut owner = Registration {
            flights: self.flights.clone(),
            key,
            registered: true,
        };
        drop(flights);
        let edns = edns.cloned();
        // Only active flights retain cancellation handles.
        let resolve = async move {
            let answer = resolver
                .resolve_once(&owner.key.0, generation, path.clone(), edns.as_ref())
                .await;
            if let Some(retry) = owner.finish(first, answer, true) {
                let answer = resolver.resolve_once(&owner.key.0, generation, path, edns.as_ref()).await;
                owner.finish(retry, answer, false);
            }
        };
        tokio::spawn(Abortable::new(resolve, cancellation));
        Some(waiting)
    }
}

impl Drop for QueryGroup {
    fn drop(&mut self) {
        let flights = std::mem::take(&mut *self.flights.lock().unwrap_or_else(|e| e.into_inner()));
        for flight in flights.into_values() {
            flight.abort.abort();
        }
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
        sender: watch::Sender<Option<LookupResult>>,
        answer: LookupResult,
        retry: bool,
    ) -> Option<watch::Sender<Option<LookupResult>>> {
        let mut flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
        let retry = retry
            && matches!(&answer, Err(error) if !matches!(error, DnsError::NetworkChanged | DnsError::Offline));
        let next = match flights.get_mut(&self.key) {
            Some(flight) if retry && !flight.shared => {
                let (sender, waiting) = watch::channel(None);
                flight.waiting = waiting;
                Some(sender)
            }
            _ => {
                flights.remove(&self.key);
                self.registered = false;
                None
            }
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

#[derive(Clone)]
pub(super) struct Answer {
    pub message: Arc<Message>,
    pub ttl: AnswerTtl,
}

impl Answer {
    pub fn into_message(self) -> Message {
        let mut message = Arc::unwrap_or_clone(self.message);
        if matches!(self.ttl, AnswerTtl::Original) {
            return message;
        }
        for records in [&mut message.answers, &mut message.authority, &mut message.additional] {
            let elapsed = self.ttl.section_elapsed(records);
            for record in records {
                record.ttl = effective_ttl(record.ttl, elapsed);
            }
        }
        message
    }
}

#[derive(Clone, Copy)]
pub(super) enum AnswerTtl {
    Original,
    Remaining(u32),
    Stale,
}

impl AnswerTtl {
    pub fn section_elapsed(self, records: &[Record]) -> Option<u32> {
        match self {
            Self::Original => Some(0),
            Self::Remaining(remaining) => {
                let min = records.iter().map(|rr| rr.ttl).min().unwrap_or(0);
                Some(min.saturating_sub(remaining))
            }
            Self::Stale => None,
        }
    }
}

pub(super) fn effective_ttl(original: u32, elapsed: Option<u32>) -> u32 {
    elapsed.map_or(1, |elapsed| original.saturating_sub(elapsed).max(1).min(original))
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

    pub fn lookup(&self, key: &dyn LookupKey, allow_stale: bool) -> (Option<Answer>, u64) {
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
        let ttl = remaining.map_or(AnswerTtl::Stale, |remaining| {
            AnswerTtl::Remaining(remaining.as_secs().min(u32::MAX as u64) as u32)
        });
        (Some(Answer { message, ttl }), epoch)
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
        if ttl > 0 && !message.truncated() {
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

    #[tokio::test]
    async fn saturated_resolver_serves_cache_and_existing_flights_without_starting_new_work() {
        let yaml = "mixed-port: 0\nipv6: false\ndns:\n  enable: true\n  nameserver: [rcode://success]\n";
        let (mut kernel, _) =
            crate::Kernel::start_from_yaml(yaml, None, crate::Limits::default()).unwrap();
        let dns = kernel.dns().unwrap();
        let resolver = &dns.resolver;
        let resolve = |name| resolver.exchange_cached(name, TYPE_A, Resolver::Main, None);
        let mut cached = resolve("cached.test").await.unwrap();
        Arc::make_mut(&mut cached.message).answers.push(Record {
            name: "cached.test".into(),
            rtype: TYPE_A,
            class: super::super::CLASS_IN,
            ttl: 60,
            data: RrData::A(std::net::Ipv4Addr::LOCALHOST),
        });
        let (_, cache) = resolver.caches.select(Resolver::Main);
        cache.put(("cached.test".into(), TYPE_A, Resolver::Main), 0, cached.message.clone());
        let generation = QueryGeneration { cache: 0, network: 0 };
        {
            let (sender, waiting) = watch::channel(Some(Ok(cached.clone())));
            let (abort, _) = AbortHandle::new_pair();
            let mut flights = dns._workers.flights.lock().unwrap();
            for index in 0..MAX_ACTIVE_KEYS {
                flights.insert(
                    ((format!("held{index}.test"), TYPE_A, Resolver::Main), generation),
                    Flight { waiting: waiting.clone(), shared: false, abort: abort.clone() },
                );
            }
            drop(sender);
        }

        assert!(Arc::ptr_eq(&resolve("cached.test").await.unwrap().message, &cached.message));
        assert!(Arc::ptr_eq(&resolve("held0.test").await.unwrap().message, &cached.message));
        assert!(matches!(resolve("new.test").await, Err(DnsError::Query { reason, .. }) if reason.contains("capacity")));

        dns._workers.flights.lock().unwrap().remove(&(
            ("held0.test".into(), TYPE_A, Resolver::Main),
            generation,
        ));
        assert_eq!(resolve("new.test").await.unwrap().message.rcode, 0);
        kernel.stop().unwrap();
    }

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
        let original = Arc::new(message);
        cache.put(key.clone(), 0, original.clone());
        assert!(cache.lookup(&("ttl.test", super::super::TYPE_AAAA, Resolver::Main), true).0.is_none());
        assert!(cache.lookup(&("ttl.test", TYPE_A, Resolver::Direct), true).0.is_none());
        let fresh = cache.lookup(&("ttl.test", TYPE_A, Resolver::Main), true).0.unwrap();
        assert!(matches!(fresh.ttl, AnswerTtl::Remaining(_)));
        assert!(Arc::ptr_eq(&fresh.message, &original));
        let wire = |answer: &Answer, id| {
            super::super::parse_message(&super::super::encode_message_with_ttl(
                &answer.message, &question, id, 0, super::super::DNS_MAX_MESSAGE, answer.ttl, None,
            )).unwrap()
        };
        let fresh = wire(&fresh, 123);
        assert_eq!(fresh.id, 123);
        assert_eq!(
            fresh.answers[1].ttl - fresh.answers[0].ttl,
            30
        );
        assert_eq!(
            fresh.authority[1].ttl - fresh.authority[0].ttl,
            5
        );
        assert_eq!(fresh.answers[0].ttl, fresh.authority[0].ttl);
        assert_eq!(original.answers[0].ttl, 60);
        {
            let mut state = cache.state.lock().unwrap();
            let Entries::Lru(entries) = &mut state.entries else {
                unreachable!()
            };
            entries.get_mut(&key).unwrap().expires = UNIX_EPOCH;
        }
        assert!(cache.lookup(&key, false).0.is_none());
        let stale = cache.lookup(&key, true).0.unwrap();
        assert!(matches!(stale.ttl, AnswerTtl::Stale));
        assert!(Arc::ptr_eq(&stale.message, &original));
        let encoded = wire(&stale, 456);
        let stale = stale.into_message();
        assert_eq!(encoded.id, 456);
        assert_eq!(encoded.answers, stale.answers);
        assert_eq!(encoded.authority, stale.authority);
        assert!(stale
            .answers
            .iter()
            .chain(&stale.authority)
            .all(|rr| rr.ttl == 1));
        cache.reclaim_expired();
        assert!(cache.lookup(&key, true).0.is_none());
    }
}
