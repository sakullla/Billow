use std::collections::HashMap;

use serde_yaml::Value;

use crate::config::ConfigError;
use crate::share_links::{parse_uri, set_str, try_decode_base64_text};

pub(super) fn read_payload(text: &str, provider: &str) -> Result<(Value, bool), ConfigError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if starts_with_link(text) {
        return convert(text, provider).map(|nodes| (nodes, true));
    }

    let yaml = match serde_yaml::from_str::<Value>(text) {
        Ok(mut value) if value.is_mapping() => {
            value.apply_merge().map_err(|error| {
                ConfigError::Invalid(format!(
                    "proxy-provider '{provider}': invalid YAML merge: {error}"
                ))
            })?;
            return value
                .as_mapping_mut()
                .and_then(|mapping| mapping.remove("proxies"))
                .map(|nodes| (nodes, false))
                .ok_or_else(|| {
                    ConfigError::Unsupported(format!(
                        "proxy-provider '{provider}': file must have a `proxies` field"
                    ))
                });
        }
        otherwise => otherwise,
    };
    if let Some(decoded) = try_decode_base64_text(text) {
        let decoded = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded);
        if starts_with_link(decoded) {
            return convert(decoded, provider).map(|nodes| (nodes, true));
        }
    }
    let reason = match yaml {
        Ok(_) => "file must have a `proxies` field or contain a list of node links".to_owned(),
        Err(error) => format!(
            "invalid YAML payload at line {}",
            error.location().map_or(1, |loc| loc.line())
        ),
    };
    Err(ConfigError::Unsupported(format!(
        "proxy-provider '{provider}': {reason}"
    )))
}

fn starts_with_link(text: &str) -> bool {
    let first = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'));
    first
        .and_then(|line| line.split_once("://"))
        .is_some_and(|(scheme, _)| {
            !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        })
}

fn convert(text: &str, provider: &str) -> Result<Value, ConfigError> {
    let mut names = HashMap::<String, usize>::new();
    let mut proxies = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Ok(mut mapping) = parse_uri(line) else {
            continue;
        };
        let Some(name) = mapping.get("name").and_then(Value::as_str) else {
            continue;
        };
        if let Some(mut next) = names.get(name).copied() {
            let unique = loop {
                next += 1;
                let candidate = format!("{name}-{next:02}");
                if !names.contains_key(&candidate) {
                    break candidate;
                }
            };
            names.insert(name.to_owned(), next);
            names.insert(unique.clone(), 0);
            set_str(&mut mapping, "name", &unique);
        } else {
            names.insert(name.to_owned(), 0);
        }
        proxies.push(Value::Mapping(mapping));
    }
    if proxies.is_empty() {
        return Err(ConfigError::Unsupported(format!(
            "proxy-provider '{provider}': no supported node links in the payload"
        )));
    }
    Ok(Value::Sequence(proxies))
}
