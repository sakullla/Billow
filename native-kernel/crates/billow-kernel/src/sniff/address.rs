use std::net::IpAddr;
use std::sync::Arc;

use crate::config::ipnet_like::IpNet;
use crate::config::{ConfigError, RuleBehavior};
use crate::domain_filter::{missing_rule_set, reference_names};
use crate::geodata::live::{GeoMatch, Selector};
use crate::provider::RuleProviders;
use crate::rules::{RuleProviderSlot, RuleSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum AddressFilter {
    Prefix(IpNet),
    GeoIp { index: usize, code: String },
    RuleSet { index: usize, name: String },
}

#[derive(Debug)]
pub(super) enum CompiledAddressFilter {
    Prefix(IpNet),
    Lan,
    GeoIp(GeoMatch),
    RuleSet(Arc<RuleProviderSlot>),
}

pub(super) fn parse(items: &[String], field: &str) -> Result<Vec<AddressFilter>, ConfigError> {
    let mut filters = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if let Some(codes) = reference_names(item, "geoip") {
            for code in codes {
                let code = code.to_ascii_lowercase();
                if code.trim_start_matches('!').is_empty() {
                    return Err(ConfigError::InvalidValue(format!(
                        "{field}[{index}]: GEOIP country code is empty"
                    )));
                }
                filters.push(AddressFilter::GeoIp { index, code });
            }
        } else if let Some(names) = reference_names(item, "rule-set") {
            filters.extend(names.map(|name| AddressFilter::RuleSet {
                index,
                name: name.to_owned(),
            }));
        } else {
            let prefix = item.parse().map_err(|error| {
                ConfigError::InvalidValue(format!("{field}[{index}] CIDR '{item}': {error}"))
            })?;
            filters.push(AddressFilter::Prefix(prefix));
        }
    }
    Ok(filters)
}

pub(super) fn compile(
    field: &str,
    filters: &[AddressFilter],
    providers: &RuleProviders,
) -> Result<Vec<CompiledAddressFilter>, ConfigError> {
    filters
        .iter()
        .map(|filter| match filter {
            AddressFilter::Prefix(prefix) => Ok(CompiledAddressFilter::Prefix(*prefix)),
            AddressFilter::GeoIp { code, .. } if code == "lan" => Ok(CompiledAddressFilter::Lan),
            AddressFilter::GeoIp { index, code } => {
                // Plain country codes share the same live matcher as GEOIP rules.
                let selector = if code.starts_with('!') || code.trim() != code {
                    Selector::AddressCountry(code.clone())
                } else {
                    Selector::Country(code.clone())
                };
                providers
                    .geodata
                    .bind(selector)
                    .map(CompiledAddressFilter::GeoIp)
                    .map_err(|error| {
                        ConfigError::InvalidValue(format!(
                            "{field}[{index}] 'geoip:{code}': {error}"
                        ))
                    })
            }
            AddressFilter::RuleSet { index, name } => {
                let slot = providers
                    .rule_provider(name)
                    .ok_or_else(|| missing_rule_set(field, *index, name))?;
                if slot.config.behavior == RuleBehavior::Domain {
                    return Err(ConfigError::InvalidValue(format!(
                        "{field}[{index}]: rule-set '{name}' expects ipcidr behavior, found domain"
                    )));
                }
                Ok(CompiledAddressFilter::RuleSet(slot.clone()))
            }
        })
        .collect()
}

impl CompiledAddressFilter {
    pub(super) fn matches(&self, ip: IpAddr, rules: &RuleSet) -> bool {
        match self {
            Self::Prefix(prefix) => prefix.contains(ip),
            Self::Lan => match ip.to_canonical() {
                IpAddr::V4(ip) if ip.is_unspecified() || ip.is_multicast() => true,
                ip => crate::geodata::is_lan(ip),
            },
            Self::GeoIp(matcher) => matcher.matches(ip),
            Self::RuleSet(slot) => rules.matches_provider_ip(slot, ip),
        }
    }
}
