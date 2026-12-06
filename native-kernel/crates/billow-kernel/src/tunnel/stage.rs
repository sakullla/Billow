//! Prepares a host `config.yaml` for a device tunnel.
//!
//! Both device entries (the iOS Packet Tunnel and the Android VpnService
//! process) receive the file the launcher wrote and need a Rust-specific view
//! of it:
//!
//! * a `tun` block with `enable: true` is removed. On iOS the Packet Tunnel
//!   owns the device route; on Android the host hands the established TUN fd
//!   to [`crate::android_vpn`] and passes it as a launch argument, never as a
//!   configuration key. The shared file keeps the block for Mihomo;
//! * `rule-providers.*.path` / `proxy-providers.*.path` files referenced
//!   inside the version directory retain their relative paths. Existing
//!   external files are copied into a directory specific to their source;
//! * the result is written to `config.rust.yaml` beside the shared file.

use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::config::{packet::PacketDocument, parse_config_document, PACKET_CONFIG_JSON};

mod legacy_yaml;

/// One Rust-specific view of the shared `config.yaml`.
#[derive(Debug)]
pub struct Staged {
    pub yaml: String,
    pub path: PathBuf,
}

/// Stages `yaml` into `home/config.rust.yaml` and returns both the in-memory
/// text and the file path the tunnel reloads from.
pub fn stage_config(home: &Path, yaml: &str, is_apple_tunnel: bool) -> Result<Staged, String> {
    let invalid = |error| format!("device-staging: config.yaml is not YAML: {error}");
    let compact = PacketDocument::parse(yaml.as_bytes()).map_err(|error| invalid(error.to_string()))?
        .or_else(|| {
            if is_apple_tunnel && !yaml.starts_with(PACKET_CONFIG_JSON) && yaml.contains("proxies") {
                legacy_yaml::compact(yaml)
            } else {
                None
            }
        });
    let write_json = compact.is_some() || yaml.starts_with(PACKET_CONFIG_JSON);
    let mut document = match compact {
        Some(document) => document,
        None => {
            let value = parse_config_document(yaml.as_bytes()).map_err(invalid)?;
            let serde_yaml::Value::Mapping(fields) = value else {
                return Err("device-staging: config.yaml top level must be a mapping".to_string());
            };
            PacketDocument { fields, proxies: None }
        }
    };
    let mapping = &mut document.fields;
    if block_enabled(mapping.get(serde_yaml::Value::String("tun".into()))) {
        mapping.remove(serde_yaml::Value::String("tun".into()));
        tracing::warn!(
            "tun.enable was removed for the Rust engine: the device tunnel owns the TUN"
        );
    }
    if is_apple_tunnel && mapping.get("dns").is_some_and(|dns| {
        dns.get("enable").and_then(serde_yaml::Value::as_bool) == Some(true)
            && dns.get("enhanced-mode").and_then(serde_yaml::Value::as_str) == Some("fake-ip")
    }) {
        let profile = mapping.entry(serde_yaml::Value::String("profile".into()))
            .or_insert_with(|| serde_yaml::Value::Mapping(serde_yaml::Mapping::new()));
        if profile.is_null() {
            *profile = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
        }
        if let Some(profile) = profile.as_mapping_mut() {
            profile.entry(serde_yaml::Value::String("store-fake-ip".into()))
                .or_insert(serde_yaml::Value::Bool(true));
        }
    }
    let canonical_home = home.canonicalize().ok();
    for group in ["rule-providers", "proxy-providers"] {
        let Some(providers) = mapping
            .get_mut(serde_yaml::Value::String(group.into()))
            .and_then(serde_yaml::Value::as_mapping_mut)
        else {
            continue;
        };
        for (_, provider) in providers.iter_mut() {
            let Some(entry) = provider.as_mapping_mut() else {
                continue;
            };
            let key = serde_yaml::Value::String("path".into());
            let Some(raw) = entry.get(&key).and_then(serde_yaml::Value::as_str) else {
                continue;
            };
            let source = home.join(raw);
            let Ok(file) = source.canonicalize() else {
                continue;
            };
            if !file.is_file() {
                continue;
            }
            let relative = if let Some(local) = canonical_home.as_ref().and_then(|root| file.strip_prefix(root).ok()) {
                // The original name can determine a provider's format even
                // when the in-directory source is a symbolic link.
                let relative = source.strip_prefix(home).ok()
                    .filter(|path| path.components().all(|component| matches!(component, Component::Normal(_))))
                    .unwrap_or(local);
                // Packet Tunnel validates the host's files again on restart.
                // Downloads must update a writable cache beside those files.
                let kind = entry.get("type").and_then(serde_yaml::Value::as_str);
                let bundled_file = group == "rule-providers" && kind == Some("file")
                    && entry.get("path-in-bundle").and_then(serde_yaml::Value::as_str).is_some_and(|path| !path.is_empty());
                if is_apple_tunnel && (kind == Some("http") || bundled_file) {
                    let Some(name) = relative.file_name() else { continue };
                    let cache_id = Sha256::digest(relative.as_os_str().as_encoded_bytes());
                    let cache_dir = if bundled_file { ".billow-file-provider-caches" } else { ".billow-http-provider-caches" };
                    let cache = PathBuf::from(cache_dir).join(format!("{cache_id:x}")).join(name);
                    crate::provider::seed_resource_cache(&file, &home.join(&cache))
                        .map_err(|error| format!("device-staging: seed {}: {error}", source.display()))?;
                    cache
                } else {
                    relative.to_path_buf()
                }
            } else {
                let Some(name) = source.file_name() else { continue };
                let source_id = Sha256::digest(file.as_os_str().as_encoded_bytes());
                let relative = PathBuf::from(".billow-staged-providers").join(format!("{source_id:x}")).join(name);
                crate::provider::copy_provider_file(&file, &home.join(&relative))
                    .map_err(|error| format!("device-staging: copy {}: {error}", source.display()))?;
                relative
            };
            if let Some(relative) = relative.to_str() {
                entry.insert(key, serde_yaml::Value::String(relative.to_owned()));
            }
        }
    }
    let yaml = if write_json {
        let mut output = Vec::with_capacity(yaml.len());
        output.extend_from_slice(PACKET_CONFIG_JSON.as_bytes());
        serde_json::to_writer(&mut output, &document)
            .map_err(|error| format!("device-staging: serialize config: {error}"))?;
        output.push(b'\n');
        String::from_utf8(output)
            .map_err(|error| format!("device-staging: serialize config: {error}"))?
    } else {
        serde_yaml::to_string(&document.fields)
            .map_err(|error| format!("device-staging: serialize config: {error}"))?
    };
    let path = home.join("config.rust.yaml");
    std::fs::write(&path, &yaml)
        .map_err(|error| format!("device-staging: write {}: {error}", path.display()))?;
    Ok(Staged { yaml, path })
}

fn block_enabled(block: Option<&serde_yaml::Value>) -> bool {
    match block {
        Some(serde_yaml::Value::Bool(value)) => *value,
        Some(serde_yaml::Value::Mapping(mapping)) => mapping
            .get(serde_yaml::Value::String("enable".into()))
            .and_then(serde_yaml::Value::as_bool)
            .unwrap_or(false),
        _ => false,
    }
}
