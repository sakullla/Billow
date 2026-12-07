//! All GEO consumers in one configuration share one set of compiled selectors.
//! Only currently referenced selectors have to survive a database replacement.
use super::{GeoIpMatcher, GeoIpSource, GeoSiteMatcher, Geodata, Mmdb};
use crate::config::{ConfigError, GeodataRequirements, Matcher};
use crate::provider::ReloadCaches;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock, Weak};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Selector {
    Site(String),
    Country(String),
    AddressCountry(String),
    DnsCountry(String),
    Asn,
}

#[derive(Debug)]
enum Value {
    Domains(GeoSiteMatcher, bool),
    Ips(GeoIpMatcher),
    Asn(Arc<Mmdb>),
}

impl Selector {
    pub(crate) fn is_available(&self, db: &Geodata) -> bool {
        self.compile(db).is_ok()
    }

    pub(super) fn add_requirements(&self, result: &mut GeodataRequirements) {
        match self {
            Self::Site(site) => { result.geosite_keys.insert(site.clone()); }
            Self::Country(code) | Self::DnsCountry(code) => result.add_geoip(code),
            Self::AddressCountry(code) => result.add_geoip_list(code.strip_prefix('!').unwrap_or(code)),
            Self::Asn => result.asn = true,
        }
    }

    pub(crate) fn visit(matcher: &Matcher, visit: &mut impl FnMut(Self)) {
        match matcher {
            Matcher::GeoSite(value) => visit(Self::Site(value.clone())),
            Matcher::GeoIp { country, .. } => visit(Self::Country(country.clone())),
            Matcher::IpAsn { .. } => visit(Self::Asn),
            Matcher::And(children) | Matcher::Or(children) => {
                for rule in children {
                    Self::visit(&rule.matcher, visit);
                }
            }
            Matcher::Not(rule) | Matcher::SubRule { gate: rule, .. } => {
                Self::visit(&rule.matcher, visit)
            }
            _ => {}
        }
    }

    fn compile(&self, db: &Geodata) -> Result<Value, ConfigError> {
        match self {
            Self::Site(key) => {
                let (set, negate) = db.geosite.compile_matcher(key)?;
                Ok(Value::Domains(set, negate))
            }
            Self::DnsCountry(code)
                if db.mode == Some(GeoIpSource::Mmdb)
                    && !code.eq_ignore_ascii_case("lan")
                    && db.mmdb.is_some() =>
            {
                // The DNS filter compares MMDB codes literally, including '!'.
                Ok(Value::Ips(GeoIpMatcher::Mmdb {
                    code: code.to_ascii_lowercase(),
                    negate: false,
                    db: db.mmdb.clone().expect("checked above"),
                }))
            }
            Self::Country(code) | Self::DnsCountry(code) => Ok(Value::Ips(db.geoip_matcher(code)?)),
            Self::AddressCountry(code) => Ok(Value::Ips(db.geoip_address_matcher(code)?)),
            Self::Asn => db.asn_db().map(Value::Asn).ok_or_else(|| {
                ConfigError::Unsupported("IP-ASN needs ASN.mmdb in the geodata directory".into())
            }),
        }
    }
}

#[derive(Debug)]
struct Entry {
    key: Weak<Binding>,
    value: Value,
}

#[derive(Debug)]
struct State {
    db: Arc<Geodata>,
    entries: BTreeMap<Selector, Entry>,
}

#[derive(Debug)]
pub(crate) struct LiveGeodata(RwLock<State>);

#[derive(Debug, Clone)]
pub struct GeoMatch(Arc<Binding>);

#[derive(Debug)]
struct Binding {
    key: Selector,
    store: Arc<LiveGeodata>,
}

impl Drop for Binding {
    fn drop(&mut self) {
        let mut state = self.store.0.write().unwrap_or_else(|e| e.into_inner());
        if state
            .entries
            .get(&self.key)
            .is_some_and(|entry| std::ptr::eq(entry.key.as_ptr(), self))
        {
            state.entries.remove(&self.key);
        }
    }
}

impl GeoMatch {
    pub(crate) fn domain(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        let guard = self.0.store.0.read().unwrap_or_else(|e| e.into_inner());
        let Value::Domains(set, negate) = &guard.entries[&self.0.key].value else {
            unreachable!()
        };
        set.matches(host) != *negate
    }

    pub(crate) fn matches(&self, ip: IpAddr) -> bool {
        let guard = self.0.store.0.read().unwrap_or_else(|e| e.into_inner());
        let Value::Ips(matcher) = &guard.entries[&self.0.key].value else {
            unreachable!()
        };
        matcher.matches(ip)
    }

    pub(crate) fn matches_asn(&self, ip: IpAddr, asn: &str) -> bool {
        let guard = self.0.store.0.read().unwrap_or_else(|e| e.into_inner());
        let Value::Asn(db) = &guard.entries[&self.0.key].value else {
            unreachable!()
        };
        db.asn(ip).0 == asn
    }
}

impl LiveGeodata {
    pub(crate) fn new(db: Arc<Geodata>) -> Arc<Self> {
        Arc::new(Self(RwLock::new(State {
            db,
            entries: BTreeMap::new(),
        })))
    }

    pub(crate) fn snapshot(&self) -> Arc<Geodata> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).db.clone()
    }

    pub(crate) fn bind(self: &Arc<Self>, key: Selector) -> Result<GeoMatch, ConfigError> {
        let mut state = self.0.write().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = state
            .entries
            .get(&key)
            .and_then(|entry| entry.key.upgrade())
        {
            return Ok(GeoMatch(key));
        }
        let value = key.compile(&state.db)?;
        let binding = Arc::new(Binding {
            key: key.clone(),
            store: self.clone(),
        });
        state.entries.insert(
            key,
            Entry {
                key: Arc::downgrade(&binding),
                value,
            },
        );
        Ok(GeoMatch(binding))
    }

    pub(crate) fn requirements(&self) -> GeodataRequirements {
        let mut result = GeodataRequirements::default();
        let state = self.0.read().unwrap_or_else(|e| e.into_inner());
        for (key, entry) in &state.entries {
            if entry.key.strong_count() != 0 {
                key.add_requirements(&mut result);
            }
        }
        result
    }

    pub(crate) fn active_selectors(&self) -> Vec<Selector> {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .iter()
            .filter(|(_, entry)| entry.key.strong_count() > 0)
            .map(|(selector, _)| selector.clone())
            .collect()
    }

    pub(crate) fn prepare(&self, db: Geodata) -> Result<Replacement, ConfigError> {
        let keys: Vec<_> = self
            .0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .iter()
            .filter(|(_, entry)| entry.key.strong_count() > 0)
            .map(|(key, _)| key.clone())
            .collect();
        let mut values = BTreeMap::new();
        for key in keys {
            let value = key.compile(&db)?;
            values.insert(key, value);
        }
        Ok(Replacement {
            db: Arc::new(db),
            values,
        })
    }

    pub(crate) fn addition(self: &Arc<Self>, base: Arc<Geodata>, db: Geodata) -> Addition {
        Addition {
            live: self.clone(),
            base,
            db: Arc::new(db),
            pending: BTreeMap::new(),
        }
    }

    pub(crate) fn install(
        &self,
        mut next: Replacement,
        caches: ReloadCaches,
    ) -> Result<(), ConfigError> {
        let mut state = self.0.write().unwrap_or_else(|e| e.into_inner());
        state
            .entries
            .retain(|_, entry| entry.key.strong_count() > 0);
        if state
            .entries
            .keys()
            .any(|key| !next.values.contains_key(key))
        {
            return Err(ConfigError::InvalidValue(
                "GEO selectors changed during update".into(),
            ));
        }
        let installed = caches.install()?;
        for (key, entry) in &mut state.entries {
            entry.value = next.values.remove(key).expect("validated above");
        }
        state.db = next.db;
        installed.commit();
        Ok(())
    }
}

/// Bind new provider rules to the live catalog without exposing their GEO
/// entries until both the rules and the staged files have passed validation.
pub(crate) struct Addition {
    live: Arc<LiveGeodata>,
    base: Arc<Geodata>,
    db: Arc<Geodata>,
    pending: BTreeMap<Selector, Entry>,
}

impl Addition {
    pub(crate) fn bind(&mut self, key: Selector) -> Result<GeoMatch, ConfigError> {
        if let Some(binding) = self.pending.get(&key).and_then(|entry| entry.key.upgrade()) {
            return Ok(GeoMatch(binding));
        }
        if let Ok(bound) = self.live.bind(key.clone()) {
            return Ok(bound);
        }
        let value = key.compile(&self.db)?;
        let binding = Arc::new(Binding {
            key: key.clone(),
            store: self.live.clone(),
        });
        self.pending.insert(
            key,
            Entry {
                key: Arc::downgrade(&binding),
                value,
            },
        );
        Ok(GeoMatch(binding))
    }

    pub(crate) fn install(self) -> Result<(), ConfigError> {
        let mut state = self.live.0.write().unwrap_or_else(|e| e.into_inner());
        if !Arc::ptr_eq(&self.base, &state.db)
            || self.pending.keys().any(|key| {
                state
                    .entries
                    .get(key)
                    .is_some_and(|entry| entry.key.strong_count() > 0)
            })
        {
            return Err(ConfigError::InvalidValue(
                "GEO data changed during provider update".into(),
            ));
        }
        state.entries.extend(self.pending);
        state.db = self.db;
        Ok(())
    }
}

pub(crate) struct Replacement {
    db: Arc<Geodata>,
    values: BTreeMap<Selector, Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_replacements_release_old_databases_and_unused_selectors() {
        let live = LiveGeodata::new(Arc::default());
        let permanent = live.bind(Selector::Country("LAN".into())).unwrap();
        for round in 0..128 {
            let old = Arc::downgrade(&live.snapshot());
            let database = Geodata::default();
            let prepared = live.prepare(database).unwrap();
            live.install(prepared, ReloadCaches::default()).unwrap();
            assert!(old.upgrade().is_none());
            let transient = live.bind(Selector::Country("!LAN".into())).unwrap();
            let duplicate = live.bind(Selector::Country("!LAN".into())).unwrap();
            assert!(Arc::ptr_eq(&transient.0, &duplicate.0));
            drop((transient, duplicate));
            assert_eq!(live.0.read().unwrap().entries.len(), 1, "round {round}");
            assert!(permanent.matches("127.0.0.1".parse().unwrap()));
        }
        drop(permanent);
        assert!(live.0.read().unwrap().entries.is_empty());
    }
}
