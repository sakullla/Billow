//! Adaptive replacement for a single resolver. Evicted answers release their
//! message immediately. Only their keys move into the two history lists.

use std::num::NonZeroUsize;
use std::time::SystemTime;

use lru::LruCache;

use super::{Entry, Key, LookupKey};

pub(super) struct AdaptiveCache {
    capacity: usize,
    recent_target: usize,
    recent: LruCache<Key, Entry>,
    // A history hit reserves a frequent slot before the upstream answers.
    frequent: LruCache<Key, Option<Entry>>,
    recent_history: LruCache<Key, ()>,
    frequent_history: LruCache<Key, ()>,
}

impl AdaptiveCache {
    pub(super) fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity: capacity.get(),
            recent_target: 0,
            recent: LruCache::sparse(capacity),
            frequent: LruCache::sparse(capacity),
            recent_history: LruCache::sparse(capacity),
            frequent_history: LruCache::sparse(capacity),
        }
    }

    pub(super) fn peek(&self, key: &dyn LookupKey) -> Option<&Entry> {
        self.recent
            .peek(key)
            .or_else(|| self.frequent.peek(key)?.as_ref())
    }

    pub(super) fn get(&mut self, key: &dyn LookupKey) -> Option<&Entry> {
        if self.frequent.promote(key) {
            return self.frequent.peek(key)?.as_ref();
        }
        if let Some((stored, answer)) = self.recent.pop_entry(key) {
            self.frequent.put(stored, Some(answer));
            return self.frequent.peek(key)?.as_ref();
        }
        if let Some(stored) = self.promote_history(key) {
            self.frequent.put(stored, None);
        }
        None
    }

    pub(super) fn put(&mut self, key: Key, answer: Entry) {
        if let Some(slot) = self.frequent.get_mut(&key) {
            *slot = Some(answer);
            return;
        }
        if self.recent.pop(&key).is_some() || self.promote_history(&key).is_some() {
            self.frequent.put(key, Some(answer));
            return;
        }
        let recent_len = self.recent.len() + self.recent_history.len();
        if recent_len == self.capacity {
            if self.recent.len() == self.capacity {
                self.recent.pop_lru();
            } else {
                self.recent_history.pop_lru();
                self.replace(false);
            }
        } else {
            let total = recent_len + self.frequent.len() + self.frequent_history.len();
            if total >= self.capacity {
                if total == self.capacity.saturating_mul(2) {
                    self.frequent_history.pop_lru();
                }
                self.replace(false);
            }
        }
        self.recent.put(key, answer);
    }

    fn promote_history(&mut self, key: &dyn LookupKey) -> Option<Key> {
        let recent = self.recent_history.len();
        let frequent = self.frequent_history.len();
        if let Some((stored, ())) = self.recent_history.pop_entry(key) {
            let delta = (frequent / recent).max(1);
            self.recent_target = self.recent_target.saturating_add(delta).min(self.capacity);
            self.replace(false);
            Some(stored)
        } else if let Some((stored, ())) = self.frequent_history.pop_entry(key) {
            let delta = (recent / frequent).max(1);
            self.recent_target = self.recent_target.saturating_sub(delta);
            self.replace(true);
            Some(stored)
        } else {
            None
        }
    }

    fn replace(&mut self, frequent_history_hit: bool) {
        let recent = self.recent.len();
        if recent > self.recent_target
            || (recent > 0 && recent == self.recent_target && frequent_history_hit)
        {
            if let Some((key, _)) = self.recent.pop_lru() {
                self.recent_history.put(key, ());
            }
        } else if let Some((key, _)) = self.frequent.pop_lru() {
            self.frequent_history.put(key, ());
        }
    }

    pub(super) fn reclaim_expired(&mut self, now: SystemTime) {
        self.recent_history.clear();
        self.frequent_history.clear();
        self.recent.retain(|_, entry| entry.expires > now);
        self.frequent
            .retain(|_, entry| entry.as_ref().is_some_and(|v| v.expires > now));
        self.recent_target = self.recent_target.min(self.recent.len());
    }

    pub(super) fn clear(&mut self) {
        self.recent.clear();
        self.frequent.clear();
        self.recent_history.clear();
        self.frequent_history.clear();
        self.recent_target = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{cache::Resolver, Message, Question, TYPE_A};
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    fn key(n: usize) -> Key {
        (format!("name-{n}.test"), TYPE_A, Resolver::Main)
    }

    fn answer(key: &Key, expires: SystemTime) -> Entry {
        let question = Question {
            name: key.0.clone(),
            qtype: TYPE_A,
        };
        Entry {
            message: Arc::new(Message::empty_answer(0, &question)),
            expires,
        }
    }

    #[test]
    fn eviction_and_pressure_release_messages_and_clear_discards_history() {
        let mut cache = AdaptiveCache::new(NonZeroUsize::new(2).unwrap());
        let now = SystemTime::now();
        let future = now + Duration::from_secs(60);
        let hot = key(0);
        let old = key(1);
        let cold = key(2);
        let old_entry = answer(&old, future);
        let evicted = Arc::downgrade(&old_entry.message);
        cache.put(hot.clone(), answer(&hot, future));
        assert!(cache.get(&(hot.0.as_str(), hot.1, hot.2)).is_some());
        cache.put(old.clone(), old_entry);
        cache.put(cold.clone(), answer(&cold, UNIX_EPOCH));
        assert!(evicted.upgrade().is_none());
        assert!(cache.recent_history.contains(&old));
        assert!(cache.get(&old).is_none());
        assert!(cache.frequent.contains(&old));
        cache.reclaim_expired(now);
        assert_eq!(cache.recent.len() + cache.frequent.len(), 0);
        assert_eq!(cache.recent_history.len() + cache.frequent_history.len(), 0);
        cache.put(old.clone(), answer(&old, future));
        cache.clear();
        assert!(cache.get(&old).is_none());
        assert_eq!(cache.recent_target, 0);
    }

    #[test]
    fn failed_admissions_and_refills_keep_cache_and_history_bounded() {
        for capacity in [1, 2, 7, 31] {
            let mut cache = AdaptiveCache::new(NonZeroUsize::new(capacity).unwrap());
            let mut random = 71u32;
            for step in 0..4000 {
                random = random.wrapping_mul(1664525).wrapping_add(1013904223);
                let k = key((random as usize >> 8) % (capacity * 4));
                let hit = cache.get(&k).is_some();
                if step % 5 != 0 && (!hit || step % 7 == 0) {
                    cache.put(k.clone(), answer(&k, UNIX_EPOCH));
                }
                if step % 313 == 0 {
                    cache.reclaim_expired(SystemTime::now());
                }
                let resident = cache.recent.len() + cache.frequent.len();
                let history = cache.recent_history.len() + cache.frequent_history.len();
                assert!(resident <= capacity && resident + history <= capacity * 2);
                assert!(cache.recent.len() + cache.recent_history.len() <= capacity);
                assert!(cache.recent_target <= capacity);
                let keys: HashSet<_> = cache
                    .recent
                    .iter()
                    .map(|(k, _)| k)
                    .chain(cache.frequent.iter().map(|(k, _)| k))
                    .chain(cache.recent_history.iter().map(|(k, _)| k))
                    .chain(cache.frequent_history.iter().map(|(k, _)| k))
                    .collect();
                assert_eq!(keys.len(), resident + history);
            }
        }
    }
}
