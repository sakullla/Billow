//! Domain matchers shared by Mihomo DNS filters and the sniffer.
use std::sync::Arc;

use crate::config::{ConfigError, RuleBehavior};
use crate::geodata::{DomainPattern, DomainSet};
use crate::provider::RuleProviders;
use crate::rules::{RuleProviderSlot, RuleSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DomainFilter {
    Plain(String),
    GeoSite { index: usize, key: String },
    RuleSet { index: usize, name: String },
}

#[derive(Debug, Clone)]
pub(crate) enum CompiledDomainFilter {
    Plain(DomainPattern),
    GeoSite(DomainSet, bool),
    RuleSet(Arc<RuleProviderSlot>),
}

impl CompiledDomainFilter {
    pub(crate) fn geosite(key: &str, providers: &RuleProviders) -> Result<Self, ConfigError> {
        let (domains, negate) = providers.geodata().geosite_matcher(key)?;
        Ok(Self::GeoSite(domains, negate))
    }

    pub(crate) fn matches(&self, host: &str, rules: &RuleSet) -> bool {
        match self {
            Self::Plain(pattern) => !host.is_empty() && pattern.matches(host),
            Self::GeoSite(domains, negate) => !host.is_empty() && domains.matches(host) != *negate,
            Self::RuleSet(slot) => rules.matches_provider_domain(slot, host),
        }
    }
}

pub(crate) fn reference_names<'a>(
    entry: &'a str,
    prefix: &str,
) -> Option<std::str::Split<'a, char>> {
    let (kind, names) = entry.split_once(':')?;
    kind.eq_ignore_ascii_case(prefix)
        .then(|| names.split(':').next().unwrap_or_default().split(','))
}

pub(crate) fn normalize_geosite_key(key: &str) -> String {
    let (name, attributes) = key.trim().split_once('@').unwrap_or((key, ""));
    let mut key = name.trim().to_ascii_lowercase();
    if !attributes.is_empty() {
        key.push('@');
        key.push_str(&attributes.replace('@', ","));
    }
    key
}

pub(crate) fn parse(items: &[String], field: &str) -> Result<Vec<DomainFilter>, ConfigError> {
    let mut filters = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if let Some(names) = reference_names(item, "geosite") {
            for key in names {
                let key = normalize_geosite_key(key);
                let list = key
                    .trim_start_matches('!')
                    .split('@')
                    .next()
                    .unwrap_or_default();
                if list.trim().is_empty() {
                    return Err(ConfigError::InvalidValue(format!(
                        "{field}[{index}]: GEOSITE list name is empty"
                    )));
                }
                filters.push(DomainFilter::GeoSite { index, key });
            }
        } else if let Some(names) = reference_names(item, "rule-set") {
            filters.extend(names.map(|name| DomainFilter::RuleSet {
                index,
                name: name.to_string(),
            }));
        } else {
            crate::dns::valid_and_split_domain(item).map_err(|error| {
                ConfigError::InvalidValue(format!("{field}[{index}] '{item}': {error}"))
            })?;
            filters.push(DomainFilter::Plain(item.clone()));
        }
    }
    Ok(filters)
}

pub(crate) fn compile(
    field: &str,
    filters: &[DomainFilter],
    providers: &RuleProviders,
) -> Result<Vec<CompiledDomainFilter>, ConfigError> {
    filters
        .iter()
        .map(|filter| filter.compile(field, providers))
        .collect()
}

impl DomainFilter {
    pub(crate) fn compile(
        &self,
        field: &str,
        providers: &RuleProviders,
    ) -> Result<CompiledDomainFilter, ConfigError> {
        match self {
            DomainFilter::Plain(pattern) => {
                Ok(CompiledDomainFilter::Plain(DomainPattern::parse(pattern)))
            }
            DomainFilter::GeoSite { index, key } => CompiledDomainFilter::geosite(key, providers)
                .map_err(|error| {
                    ConfigError::InvalidValue(format!("{field}[{index}] 'geosite:{key}': {error}"))
                }),
            DomainFilter::RuleSet { index, name } => {
                let slot = providers
                    .rule_provider(name)
                    .ok_or_else(|| missing_rule_set(field, *index, name))?;
                if slot.config.behavior == RuleBehavior::IpCidr {
                    return Err(ConfigError::InvalidValue(format!(
                        "{field}[{index}]: rule-set '{name}' expects domain behavior, found ipcidr"
                    )));
                }
                Ok(CompiledDomainFilter::RuleSet(slot.clone()))
            }
        }
    }
}

pub(crate) fn missing_rule_set(field: &str, index: usize, name: &str) -> ConfigError {
    ConfigError::InvalidValue(format!("{field}[{index}]: rule-set '{name}' was not found"))
}
