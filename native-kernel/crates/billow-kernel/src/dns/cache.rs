use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use lru::LruCache;
use tokio::sync::OnceCell;

use super::{DnsError, Message, DEFAULT_CACHE_SIZE, SERVER_FAILURE_TTL};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Resolver {
    Main,
    Direct,
    Proxy,
}

pub(super) type Key = (String, u16, Resolver);

struct Entry {
    message: Arc<Message>,
    expires: Instant,
}

type ActiveQueries = Mutex<HashMap<Key, Weak<Query>>>;

pub(super) struct Query {
    key: Key,
    active: Weak<ActiveQueries>,
    pub result: OnceCell<Result<Message, DnsError>>,
}

impl Drop for Query {
    fn drop(&mut self) {
        if let Some(active) = self.active.upgrade() {
            let mut queries = active.lock().unwrap_or_else(|error| error.into_inner());
            if queries
                .get(&self.key)
                .is_some_and(|query| std::ptr::eq(query.as_ptr(), self))
            {
                queries.remove(&self.key);
            }
        }
    }
}

pub(super) struct Cache {
    entries: Mutex<LruCache<Key, Entry>>,
    active: Arc<ActiveQueries>,
}

impl Cache {
    pub fn new(capacity: usize) -> Self {
        let capacity =
            NonZeroUsize::new(capacity).unwrap_or(NonZeroUsize::new(DEFAULT_CACHE_SIZE).unwrap());
        Self {
            entries: Mutex::new(LruCache::sparse(capacity)),
            active: Arc::default(),
        }
    }

    pub fn get(&self, key: &Key) -> Option<Message> {
        let now = Instant::now();
        let (message, remaining) = {
            let mut cache = self
                .entries
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let entry = cache.get(key)?;
            if entry.expires <= now {
                cache.pop(key);
                return None;
            }
            (
                entry.message.clone(),
                entry.expires.duration_since(now).as_secs().max(1) as u32,
            )
        };
        let mut message = (*message).clone();
        for record in message.answers.iter_mut().chain(&mut message.authority) {
            record.ttl = record.ttl.min(remaining);
        }
        Some(message)
    }

    pub fn put(&self, key: Key, message: &Message) {
        let ttl = if message.rcode == 2 {
            SERVER_FAILURE_TTL
        } else {
            message
                .answers
                .iter()
                .chain(&message.authority)
                .map(|record| record.ttl)
                .min()
                .unwrap_or_default()
        };
        if ttl > 0 && !message.truncated {
            let entry = Entry {
                message: Arc::new(message.clone()),
                expires: Instant::now() + Duration::from_secs(u64::from(ttl)),
            };
            self.entries
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .put(key, entry);
        }
    }

    /// A cancelled initializer leaves the next waiter free to start the query.
    pub fn active_query(&self, key: &Key) -> Arc<Query> {
        const MAX_ACTIVE_KEYS: usize = 4096;
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(query) = active.get(key).and_then(Weak::upgrade) {
            return query;
        }
        let query = Arc::new(Query {
            key: key.clone(),
            active: Arc::downgrade(&self.active),
            result: OnceCell::new(),
        });
        if active.len() < MAX_ACTIVE_KEYS {
            active.insert(key.clone(), Arc::downgrade(&query));
        }
        query
    }

    pub fn reclaim_expired(&self) {
        let now = Instant::now();
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|_, entry| entry.expires > now);
    }

    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }
}
