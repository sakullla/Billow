#![allow(dead_code)]

use std::collections::{HashMap, HashSet};

#[cfg(test)]
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

#[path = "../../native-kernel/crates/billow-kernel/src/share_links.rs"]
mod share_links;
use share_links::{set_bool, set_str, set_u64, try_decode_base64_text};

pub const CUSTOM_PROFILE_ID: &str = "__custom__";
pub const CUSTOM_PROFILE_NAME: &str = "纯自建节点";
pub const LANDING_GROUP_NAME: &str = "自建落地";
pub const CHAIN_RELAY_GROUP_NAME: &str = "链式前置";
pub const STANDALONE_SELECT_GROUP: &str = "节点选择";
pub const STANDALONE_AUTO_GROUP: &str = "自动选择";
pub const COLLISION_SUFFIX: &str = " · 自建";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LandingPresetInfo {
    pub id: &'static str,
    pub label: &'static str,
    pub domains: &'static [&'static str],
}

pub const LANDING_PRESETS: &[LandingPresetInfo] = &[
    LandingPresetInfo {
        id: "ai",
        label: "AI 服务（ChatGPT / Claude / Gemini）",
        domains: &[
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "anthropic.com",
            "claude.ai",
            "claude.com",
            "gemini.google.com",
            "generativelanguage.googleapis.com",
            "aistudio.google.com",
            "deepmind.com",
            "perplexity.ai",
            "x.ai",
            "grok.com",
            "copilot.microsoft.com",
            "githubcopilot.com",
            "poe.com",
            "cursor.sh",
            "cursor.com",
            "mistral.ai",
            "cohere.com",
        ],
    },
    LandingPresetInfo {
        id: "streaming",
        label: "流媒体（Netflix / Disney+ / Spotify）",
        domains: &[
            "netflix.com",
            "nflxvideo.net",
            "nflximg.net",
            "disneyplus.com",
            "disney-plus.net",
            "hulu.com",
            "spotify.com",
            "tiktok.com",
            "tiktokv.com",
        ],
    },
];

pub fn find_preset(id: &str) -> Option<&'static LandingPresetInfo> {
    LANDING_PRESETS.iter().find(|preset| preset.id == id)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DialerTarget {
    #[default]
    Direct,
    ProfileGroup {
        #[serde(default)]
        group: Option<String>,
    },
    FixedProxy {
        name: String,
    },
    CustomNode {
        id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CustomNode {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub note: String,
    pub protocol: String,
    pub raw_yaml: String,
    pub dialer: DialerTarget,
}

impl Default for CustomNode {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            note: String::new(),
            protocol: String::new(),
            raw_yaml: String::new(),
            dialer: DialerTarget::Direct,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LandingRuleKind {
    Preset { id: String },
    Domain { pattern: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LandingRuleTarget {
    #[default]
    CustomGroup,
    CustomNode {
        id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LandingRule {
    pub id: String,
    pub enabled: bool,
    pub rule: LandingRuleKind,
    pub target: LandingRuleTarget,
}

impl Default for LandingRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            rule: LandingRuleKind::Preset {
                id: "ai".to_string(),
            },
            target: LandingRuleTarget::CustomGroup,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CustomNodesState {
    pub overlay_enabled: bool,
    pub rules_enabled: bool,
    pub next_node_id: u64,
    pub next_rule_id: u64,
    pub nodes: Vec<CustomNode>,
    pub rules: Vec<LandingRule>,
}

impl Default for CustomNodesState {
    fn default() -> Self {
        Self {
            overlay_enabled: true,
            rules_enabled: true,
            next_node_id: 1,
            next_rule_id: 1,
            nodes: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl CustomNodesState {
    pub fn alloc_node_id(&mut self) -> String {
        let id = format!("cn{}", self.next_node_id);
        self.next_node_id = self.next_node_id.saturating_add(1);
        id
    }

    pub fn alloc_rule_id(&mut self) -> String {
        let id = format!("lr{}", self.next_rule_id);
        self.next_rule_id = self.next_rule_id.saturating_add(1);
        id
    }

    pub fn has_enabled_nodes(&self) -> bool {
        self.nodes.iter().any(|node| node.enabled)
    }

    pub fn reorder_nodes(&mut self, ids: &[String]) -> Result<(), String> {
        let mut seen = HashSet::new();
        for raw in ids {
            let id = raw.trim();
            if !seen.insert(id.to_string()) {
                return Err("自建节点排序列表包含重复节点".to_string());
            }
            if !self.nodes.iter().any(|node| node.id == id) {
                return Err(format!("自建节点排序列表包含未知节点：{id}"));
            }
        }
        let existing_order: Vec<String> = self.nodes.iter().map(|node| node.id.clone()).collect();
        let mut by_id: HashMap<String, CustomNode> = std::mem::take(&mut self.nodes)
            .into_iter()
            .map(|node| (node.id.clone(), node))
            .collect();
        let mut reordered = Vec::with_capacity(by_id.len());
        for raw in ids {
            if let Some(node) = by_id.remove(raw.trim()) {
                reordered.push(node);
            }
        }
        for id in existing_order {
            if let Some(node) = by_id.remove(&id) {
                reordered.push(node);
            }
        }
        self.nodes = reordered;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomNodeWarning {
    pub code: String,
    pub node_id: Option<String>,
    pub rule_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedCustomNode {
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub raw_yaml: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParseItemError {
    pub index: usize,
    pub source: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ParseNodesResult {
    pub parsed: Vec<ParsedCustomNode>,
    pub errors: Vec<ParseItemError>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimpleProxyForm {
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub udp: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DialerContext {
    pub primary_group: Option<String>,
    pub available_targets: HashSet<String>,
    pub is_standalone: bool,
    pub has_proxy_providers: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialerValidationReport {
    pub cycles: Vec<Vec<String>>,
    pub missing_dialers: Vec<CustomNodeWarning>,
    pub valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayResult {
    pub yaml: String,
    pub warnings: Vec<CustomNodeWarning>,
    pub injected_count: usize,
    pub injected_rule_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandaloneResult {
    pub yaml: String,
    pub warnings: Vec<CustomNodeWarning>,
    pub node_count: usize,
    pub rule_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomNodeShare {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub uri: Option<String>,
    pub reason: Option<String>,
    pub yaml: String,
    #[serde(default)]
    pub has_secret: bool,
}

fn is_auth_key_field(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "auth-key" | "auth_key")
}

/// Redacts Tailscale/Headscale registration keys (`auth-key` / `auth_key` / `tskey-...`)
/// inside arbitrary text such as YAML parse errors or unparsed snippets.
pub(crate) fn redact_auth_key_text(input: &str) -> String {
    let mut text = input.to_string();
    // 1. Redact explicit `tskey-...` tokens (case-insensitive prefix).
    loop {
        let lower = text.to_ascii_lowercase();
        let Some(pos) = lower.find("tskey-") else {
            break;
        };
        let end = text[pos..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .map(|rel| pos + rel)
            .unwrap_or(text.len());
        text.replace_range(pos..end, "••••");
    }
    // 2. Redact any `auth-key` / `auth_key` value following an optional closing
    // quote (`"`, `'`, `\"`, `\'`) and `:` or `=`.
    for needle in ["auth-key", "auth_key"] {
        let mut search_from = 0usize;
        while search_from < text.len() {
            let lower = text[search_from..].to_ascii_lowercase();
            let Some(rel) = lower.find(needle) else {
                break;
            };
            let key_end = search_from + rel + needle.len();
            let rest = &text[key_end..];
            let mut offset = rest.len() - rest.trim_start_matches([' ', '\t']).len();
            if rest[offset..].starts_with("\\\"") || rest[offset..].starts_with("\\'") {
                offset += 2;
            } else if rest[offset..].starts_with(['"', '\'']) {
                offset += 1;
            }
            let after_quote = &rest[offset..];
            offset += after_quote.len() - after_quote.trim_start_matches([' ', '\t']).len();
            let after_ws = &rest[offset..];
            let Some(sep) = after_ws.chars().next().filter(|&c| c == ':' || c == '=') else {
                search_from = key_end;
                continue;
            };
            let after_sep_idx = key_end + offset + sep.len_utf8();
            let after_sep = &text[after_sep_idx..];
            let val_ws = after_sep.len() - after_sep.trim_start_matches([' ', '\t']).len();
            let val_start = after_sep_idx + val_ws;
            if val_start >= text.len() {
                break;
            }
            let val_slice = &text[val_start..];
            if val_slice.starts_with("••••") {
                search_from = val_start + "••••".len();
                continue;
            }
            let val_end = if val_slice.starts_with("\\\"") || val_slice.starts_with("\\'") {
                let delim = &val_slice[..2];
                val_slice[2..]
                    .find(delim)
                    .map(|idx| val_start + 2 + idx + 2)
                    .unwrap_or_else(|| {
                        val_slice
                            .find(['\n', '\r'])
                            .map(|idx| val_start + idx)
                            .unwrap_or(text.len())
                    })
            } else {
                match val_slice.chars().next() {
                    Some(quote @ ('"' | '\'')) => {
                        let mut close = None;
                        let mut chars = val_slice[1..].char_indices();
                        while let Some((idx, ch)) = chars.next() {
                            if quote == '"' && ch == '\\' {
                                chars.next();
                                continue;
                            }
                            if ch == quote {
                                close = Some(val_start + 1 + idx + 1);
                                break;
                            }
                            if ch == '\n' || ch == '\r' {
                                break;
                            }
                        }
                        close.unwrap_or_else(|| {
                            val_slice
                                .find(['\n', '\r'])
                                .map(|idx| val_start + idx)
                                .unwrap_or(text.len())
                        })
                    }
                    Some('\n' | '\r') => val_start,
                    Some(_) => val_slice
                        .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | ';'))
                        .map(|idx| val_start + idx)
                        .unwrap_or(text.len()),
                    None => val_start,
                }
            };
            if val_end > val_start {
                let raw_val = &text[val_start..val_end];
                let unquoted = raw_val
                    .strip_prefix("\\\"")
                    .and_then(|s| s.strip_suffix("\\\""))
                    .or_else(|| {
                        raw_val
                            .strip_prefix("\\'")
                            .and_then(|s| s.strip_suffix("\\'"))
                    })
                    .or_else(|| raw_val.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                    .or_else(|| {
                        raw_val
                            .strip_prefix('\'')
                            .and_then(|s| s.strip_suffix('\''))
                    })
                    .unwrap_or(raw_val)
                    .trim();
                if unquoted.is_empty()
                    || unquoted == "••••"
                    || matches!(unquoted.to_ascii_lowercase().as_str(), "null" | "~")
                {
                    search_from = val_end;
                    continue;
                }
                text.replace_range(val_start..val_end, "••••");
                search_from = val_start + "••••".len();
            } else {
                search_from = val_start;
            }
        }
    }
    text
}

/// Recursively redacts `auth-key` / `auth_key` fields (and any literal `tskey-`
/// strings) inside a YAML [`Value`], returning `true` if any secret was redacted.
pub(crate) fn redact_auth_key_in_value(value: &mut Value) -> bool {
    let mut redacted = false;
    match value {
        Value::Mapping(map) => {
            for (k, v) in map.iter_mut() {
                if k.as_str().is_some_and(is_auth_key_field) {
                    if !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()) {
                        *v = Value::String("••••".to_string());
                        redacted = true;
                    }
                } else if redact_auth_key_in_value(v) {
                    redacted = true;
                }
            }
        }
        Value::Sequence(items) => {
            for item in items {
                if redact_auth_key_in_value(item) {
                    redacted = true;
                }
            }
        }
        Value::String(text) => {
            let sanitized = redact_auth_key_text(text);
            if sanitized != *text {
                *text = sanitized;
                redacted = true;
            }
        }
        _ => {}
    }
    redacted
}

/// Export a custom node as a standard share URI when losslessly representable,
/// or return a clear fallback reason alongside the node YAML (R7).
/// Tailscale `auth-key` credentials are always redacted before returning.
pub fn export_node_share(node: &CustomNode) -> CustomNodeShare {
    let parsed = serde_yaml::from_str::<Value>(&node.raw_yaml)
        .ok()
        .and_then(|value| value.as_mapping().cloned());
    let Some(mut map) = parsed else {
        let redacted_yaml = redact_auth_key_text(&node.raw_yaml);
        let has_secret = redacted_yaml != node.raw_yaml;
        return CustomNodeShare {
            id: node.id.clone(),
            name: node.name.clone(),
            protocol: node.protocol.clone(),
            uri: None,
            reason: Some("节点 YAML 无法解析，请直接复制 YAML 分享".to_string()),
            yaml: redacted_yaml,
            has_secret,
        };
    };
    if !node.name.trim().is_empty() {
        set_str(&mut map, "name", node.name.trim());
    }
    // Strip dialer-proxy from the exported YAML mapping (chaining is local to the user's profile).
    map.remove(Value::String("dialer-proxy".to_string()));
    let mut share_value = Value::Mapping(map.clone());
    let ast_redacted = redact_auth_key_in_value(&mut share_value);
    let raw_redacted = redact_auth_key_text(&node.raw_yaml) != node.raw_yaml;
    let has_secret = ast_redacted || raw_redacted;
    let yaml = serde_yaml::to_string(&share_value)
        .map(|text| redact_auth_key_text(text.trim()))
        .unwrap_or_else(|_| redact_auth_key_text(&node.raw_yaml));
    match share_links::serialize_node_to_uri(&map) {
        Ok(uri) => CustomNodeShare {
            id: node.id.clone(),
            name: node.name.clone(),
            protocol: node.protocol.clone(),
            uri: Some(uri),
            reason: None,
            yaml,
            has_secret,
        },
        Err(reason) => CustomNodeShare {
            id: node.id.clone(),
            name: node.name.clone(),
            protocol: node.protocol.clone(),
            uri: None,
            reason: Some(reason),
            yaml,
            has_secret,
        },
    }
}

// ============================================================================
// Simple SOCKS5 / HTTP Form Helpers
// ============================================================================

pub fn build_simple_proxy_yaml(form: &SimpleProxyForm) -> Result<ParsedCustomNode, String> {
    let protocol = match form.protocol.trim().to_ascii_lowercase().as_str() {
        "socks5" | "socks" => "socks5",
        "http" | "https" => "http",
        other => {
            return Err(format!(
                "快捷表单仅支持 SOCKS5 或 HTTP 协议，当前为：{other}"
            ))
        }
    };
    let server = form.server.trim();
    if server.is_empty() {
        return Err("服务器地址不能为空".to_string());
    }
    if form.port == 0 {
        return Err("端口必须在 1 到 65535 之间".to_string());
    }
    let name = if form.name.trim().is_empty() {
        format!("{server}:{}", form.port)
    } else {
        form.name.trim().to_string()
    };

    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", protocol);
    set_str(&mut map, "server", server);
    set_u64(&mut map, "port", u64::from(form.port));
    if !form.username.is_empty() {
        set_str(&mut map, "username", &form.username);
    }
    if !form.password.is_empty() {
        set_str(&mut map, "password", &form.password);
    }
    if form.tls {
        set_bool(&mut map, "tls", true);
        if form.skip_cert_verify {
            set_bool(&mut map, "skip-cert-verify", true);
        }
    }
    if protocol == "socks5" {
        set_bool(&mut map, "udp", form.udp);
    }

    finalize_proxy_mapping(map, String::new())
}

pub fn extract_simple_proxy(raw_yaml: &str) -> Option<SimpleProxyForm> {
    let value: Value = serde_yaml::from_str(raw_yaml).ok()?;
    let map = value.as_mapping()?;
    let protocol = map_str(map, "type")?.to_ascii_lowercase();
    if protocol != "socks5" && protocol != "http" {
        return None;
    }
    let server = map_str(map, "server")?.to_string();
    let port = map_u16(map, "port")?;
    let name = map_str(map, "name").unwrap_or("").to_string();
    let username = map_str(map, "username").unwrap_or("").to_string();
    let password = map_str(map, "password").unwrap_or("").to_string();
    let tls = map_bool(map, "tls").unwrap_or(false);
    let skip_cert_verify = map_bool(map, "skip-cert-verify").unwrap_or(false);
    let udp = map_bool(map, "udp").unwrap_or(protocol == "socks5");
    Some(SimpleProxyForm {
        name,
        protocol,
        server,
        port,
        username,
        password,
        tls,
        skip_cert_verify,
        udp,
    })
}

pub fn validate_raw_node_yaml(
    raw_yaml: &str,
    name_override: Option<&str>,
) -> Result<ParsedCustomNode, String> {
    let value: Value = serde_yaml::from_str(raw_yaml)
        .map_err(|err| format!("节点 YAML 语法错误：{}", redact_auth_key_text(&err.to_string())))?;
    let mut map = value
        .as_mapping()
        .cloned()
        .ok_or_else(|| "节点 YAML 必须是一个键值映射对象".to_string())?;
    if let Some(name) = name_override.map(str::trim).filter(|s| !s.is_empty()) {
        set_str(&mut map, "name", name);
    }
    finalize_proxy_mapping(map, String::new())
}

// ============================================================================
// Multi-Protocol URI / Base64 / YAML Parser
// ============================================================================

fn looks_like_tailscale_yaml(raw: &str) -> bool {
    raw.contains("type:") && raw.to_ascii_lowercase().contains("tailscale")
}

pub fn looks_like_nodes_input(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    for scheme in [
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "hysteria://",
        "hysteria2://",
        "hy2://",
        "tuic://",
        "anytls://",
        "naive+https://",
        "naive+quic://",
        "naive+http://",
        "naive://",
        "socks5://",
        "socks5h://",
        "socks://",
    ] {
        if lower.contains(scheme) {
            return true;
        }
    }
    if (trimmed.contains("proxies:") || (trimmed.contains("type:") && trimmed.contains("server:")) || looks_like_tailscale_yaml(trimmed))
        && !lower.starts_with("http://")
        && !lower.starts_with("https://")
    {
        return true;
    }
    if !trimmed.contains("://") {
        if let Some(decoded) = try_decode_base64_text(trimmed) {
            return looks_like_nodes_input(&decoded);
        }
    }
    false
}

pub fn parse_nodes_input(raw: &str, existing_names: &[String]) -> ParseNodesResult {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParseNodesResult {
            parsed: Vec::new(),
            errors: vec![ParseItemError {
                index: 1,
                source: String::new(),
                reason: "请输入节点链接、Base64 列表或节点 YAML".to_string(),
            }],
        };
    }

    let mut result = parse_nodes_input_inner(trimmed);
    deduplicate_parsed_names(&mut result.parsed, existing_names);
    result
}

fn parse_nodes_input_inner(trimmed: &str) -> ParseNodesResult {
    // 1. Try YAML mapping / `proxies:` / sequence of mappings.
    if looks_like_yaml_nodes(trimmed) {
        match serde_yaml::from_str::<Value>(trimmed) {
            Ok(value) => {
                if let Some(yaml_result) = parse_yaml_nodes_value(value) {
                    return yaml_result;
                }
            }
            Err(err) => {
                return ParseNodesResult {
                    parsed: Vec::new(),
                    errors: vec![ParseItemError {
                        index: 1,
                        source: truncate_source(trimmed),
                        reason: format!("YAML 语法错误：{}", redact_auth_key_text(&err.to_string())),
                    }],
                };
            }
        }
    }

    // 2. Try Base64 subscription/list payload if there is no explicit URI scheme.
    if !trimmed.contains("://") {
        if let Some(decoded) = try_decode_base64_text(trimmed) {
            let decoded_trimmed = decoded.trim();
            if decoded_trimmed.contains("://") || looks_like_yaml_nodes(decoded_trimmed) {
                return parse_nodes_input_inner(decoded_trimmed);
            }
        }
    }

    // 3. Parse line-by-line URIs.
    let mut parsed = Vec::new();
    let mut errors = Vec::new();
    let mut item_index = 0usize;

    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        item_index += 1;
        let node = share_links::parse_uri(line).and_then(|map| finalize_proxy_mapping(map, String::new()));
        match node {
            Ok(node) => parsed.push(node),
            Err(reason) => errors.push(ParseItemError {
                index: item_index,
                source: truncate_source(line),
                reason,
            }),
        }
    }

    if parsed.is_empty() && errors.is_empty() {
        errors.push(ParseItemError {
            index: 1,
            source: truncate_source(trimmed),
            reason: "未识别到有效的节点内容".to_string(),
        });
    }

    ParseNodesResult { parsed, errors }
}

fn looks_like_yaml_nodes(trimmed: &str) -> bool {
    if looks_like_tailscale_yaml(trimmed)
        || trimmed.starts_with("proxies:")
        || trimmed.contains("\nproxies:")
        || trimmed.starts_with("- name:")
        || trimmed.starts_with("- type:")
        || trimmed.starts_with("- {")
    {
        return true;
    }
    if !trimmed.contains("://") && trimmed.contains("type:") && trimmed.contains("server:") {
        return true;
    }
    false
}

fn parse_yaml_nodes_value(value: Value) -> Option<ParseNodesResult> {
    let items: Vec<Value> = match value {
        Value::Mapping(map) => {
            if let Some(Value::Sequence(seq)) = map.get(Value::String("proxies".to_string())) {
                seq.clone()
            } else if map.contains_key(Value::String("type".to_string()))
                || map.contains_key(Value::String("server".to_string()))
            {
                vec![Value::Mapping(map)]
            } else {
                return None;
            }
        }
        Value::Sequence(seq) => seq,
        _ => return None,
    };

    let mut parsed = Vec::new();
    let mut errors = Vec::new();
    for (idx, item) in items.into_iter().enumerate() {
        let index = idx + 1;
        match item {
            Value::Mapping(map) => {
                let source_label = map_str(&map, "name")
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("YAML 节点 #{index}"));
                match finalize_proxy_mapping(map, String::new()) {
                    Ok(node) => parsed.push(node),
                    Err(reason) => errors.push(ParseItemError {
                        index,
                        source: source_label,
                        reason,
                    }),
                }
            }
            _ => errors.push(ParseItemError {
                index,
                source: format!("YAML 节点 #{index}"),
                reason: "节点项必须是键值映射对象".to_string(),
            }),
        }
    }

    Some(ParseNodesResult { parsed, errors })
}

fn deduplicate_parsed_names(parsed: &mut [ParsedCustomNode], existing_names: &[String]) {
    let mut used: HashSet<String> = existing_names.iter().cloned().collect();
    for node in parsed.iter_mut() {
        let base = node.name.clone();
        let unique = make_unique_name(&base, &used);
        used.insert(unique.clone());
        if unique != node.name {
            node.name = unique.clone();
            if let Ok(Value::Mapping(mut map)) = serde_yaml::from_str::<Value>(&node.raw_yaml) {
                set_str(&mut map, "name", &unique);
                if let Ok(serialized) = serde_yaml::to_string(&Value::Mapping(map)) {
                    node.raw_yaml = serialized.trim().to_string();
                }
            }
        }
    }
}

fn make_unique_name(base: &str, used: &HashSet<String>) -> String {
    if !used.contains(base) {
        return base.to_string();
    }
    let mut counter = 2usize;
    loop {
        let candidate = format!("{base} ({counter})");
        if !used.contains(&candidate) {
            return candidate;
        }
        counter += 1;
    }
}

fn finalize_proxy_mapping(mut map: Mapping, note: String) -> Result<ParsedCustomNode, String> {
    // Strip dialer-proxy so chaining is always managed cleanly by DialerTarget.
    map.remove(Value::String("dialer-proxy".to_string()));

    let protocol = map_str(&map, "type")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "节点缺少必填字段：type".to_string())?
        .to_string();
    // Tailscale registers with its control plane and has no fixed server:port.
    if protocol.eq_ignore_ascii_case("tailscale") {
        let name = map_str(&map, "name").map(str::trim).filter(|s| !s.is_empty())
            .unwrap_or("Tailscale").to_string();
        set_str(&mut map, "name", &name);
        set_str(&mut map, "type", "tailscale");
        let raw_yaml = serde_yaml::to_string(&Value::Mapping(map))
            .map_err(|err| format!("节点序列化失败：{err}"))?;
        return Ok(ParsedCustomNode {
            name,
            protocol: "tailscale".into(),
            server: String::new(),
            port: 0,
            raw_yaml: raw_yaml.trim().to_string(),
            note,
        });
    }
    let server = map_str(&map, "server")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "节点缺少必填字段：server".to_string())?
        .to_string();
    let port = map_u16(&map, "port")
        .ok_or_else(|| "节点缺少有效端口字段：port（需为 1~65535）".to_string())?;
    let name = map_str(&map, "name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{server}:{port}"));

    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", &protocol);
    set_str(&mut map, "server", &server);
    set_u64(&mut map, "port", u64::from(port));

    let raw_yaml = serde_yaml::to_string(&Value::Mapping(map))
        .map_err(|err| format!("节点序列化失败：{err}"))?
        .trim()
        .to_string();

    Ok(ParsedCustomNode {
        name,
        protocol,
        server,
        port,
        raw_yaml,
        note,
    })
}

// ============================================================================
// Dialer Graph Cycle & Reachability Validation
// ============================================================================

pub fn validate_dialer_cycles(nodes: &[CustomNode]) -> Result<(), String> {
    let cycles = detect_dialer_cycles(nodes);
    if let Some(cycle) = cycles.first() {
        return Err(format!("链式代理存在循环引用：{}", cycle.join(" -> ")));
    }
    Ok(())
}

fn detect_dialer_cycles(nodes: &[CustomNode]) -> Vec<Vec<String>> {
    let enabled_by_id: HashMap<&str, &CustomNode> = nodes
        .iter()
        .filter(|n| n.enabled)
        .map(|n| (n.id.as_str(), n))
        .collect();

    let mut state: HashMap<&str, u8> = HashMap::new(); // 0=unvisited, 1=visiting, 2=done
    let mut cycles = Vec::new();

    for node in nodes.iter().filter(|n| n.enabled) {
        let id = node.id.as_str();
        if state.get(id).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut path_ids: Vec<&str> = Vec::new();
        let mut curr = id;
        loop {
            match state.get(curr).copied().unwrap_or(0) {
                2 => break,
                1 => {
                    if let Some(pos) = path_ids.iter().position(|&p| p == curr) {
                        let mut cycle_names: Vec<String> = path_ids[pos..]
                            .iter()
                            .filter_map(|pid| enabled_by_id.get(pid).map(|n| n.name.clone()))
                            .collect();
                        if let Some(start_node) = enabled_by_id.get(curr) {
                            cycle_names.push(start_node.name.clone());
                        }
                        cycles.push(cycle_names);
                    }
                    break;
                }
                _ => {
                    state.insert(curr, 1);
                    path_ids.push(curr);
                    let next = enabled_by_id.get(curr).and_then(|n| match &n.dialer {
                        DialerTarget::CustomNode { id: target_id } => {
                            if enabled_by_id.contains_key(target_id.as_str()) {
                                Some(target_id.as_str())
                            } else {
                                None
                            }
                        }
                        _ => None,
                    });
                    match next {
                        Some(next_id) => curr = next_id,
                        None => break,
                    }
                }
            }
        }
        for visited in path_ids {
            state.insert(visited, 2);
        }
    }

    cycles
}

pub fn validate_dialer_graph(
    nodes: &[CustomNode],
    context: &DialerContext,
) -> DialerValidationReport {
    let cycles = detect_dialer_cycles(nodes);
    let (_, missing_dialers) = resolve_enabled_nodes_dialers(nodes, context);
    let valid = cycles.is_empty() && missing_dialers.is_empty();
    DialerValidationReport {
        cycles,
        missing_dialers,
        valid,
    }
}

/// Resolves enabled custom nodes against `context`.
/// Returns `(valid_node_ids_in_order, warnings)`.
/// Nodes with missing/unreachable dialers (and nodes transitively depending on them)
/// are excluded rather than silently degraded to direct.
fn resolve_enabled_nodes_dialers(
    nodes: &[CustomNode],
    context: &DialerContext,
) -> (Vec<String>, Vec<CustomNodeWarning>) {
    let enabled_by_id: HashMap<&str, &CustomNode> = nodes
        .iter()
        .filter(|n| n.enabled)
        .map(|n| (n.id.as_str(), n))
        .collect();
    let all_by_id: HashMap<&str, &CustomNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let mut invalid_reason: HashMap<String, String> = HashMap::new();

    // First pass: direct reachability checks.
    for node in nodes.iter().filter(|n| n.enabled) {
        match &node.dialer {
            DialerTarget::Direct => {}
            DialerTarget::ProfileGroup { group } => {
                if context.is_standalone {
                    invalid_reason.insert(
                        node.id.clone(),
                        format!(
                            "节点「{}」配置了通过订阅策略组中转，但当前为纯自建模式，已跳过（未降级为直连）",
                            node.name
                        ),
                    );
                } else if let Some(group_name) = group.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    if !context.available_targets.contains(group_name) {
                        invalid_reason.insert(
                            node.id.clone(),
                            format!(
                                "节点「{}」指定的订阅策略组「{}」不存在，已跳过（未降级为直连）",
                                node.name, group_name
                            ),
                        );
                    }
                } else if context.primary_group.is_none() {
                    invalid_reason.insert(
                        node.id.clone(),
                        format!(
                            "节点「{}」无法找到当前订阅的默认策略组，已跳过（未降级为直连）",
                            node.name
                        ),
                    );
                }
            }
            DialerTarget::FixedProxy { name } => {
                let target = name.trim();
                let available = context.available_targets.contains(target)
                    || (!context.is_standalone && context.has_proxy_providers);
                if target.is_empty() || context.is_standalone || !available {
                    invalid_reason.insert(
                        node.id.clone(),
                        format!(
                            "节点「{}」指定的订阅中转节点「{}」不存在，已跳过（未降级为直连）",
                            node.name, target
                        ),
                    );
                }
            }
            DialerTarget::CustomNode { id: target_id } => {
                if target_id == &node.id {
                    invalid_reason.insert(
                        node.id.clone(),
                        format!("节点「{}」不能将自己设为中转节点", node.name),
                    );
                } else if !enabled_by_id.contains_key(target_id.as_str()) {
                    let target_label = all_by_id
                        .get(target_id.as_str())
                        .map(|n| format!("「{}」（已停用）", n.name))
                        .unwrap_or_else(|| format!("「{target_id}」（已删除）"));
                    invalid_reason.insert(
                        node.id.clone(),
                        format!(
                            "节点「{}」依赖的自建中转节点{}不可用，已跳过（未降级为直连）",
                            node.name, target_label
                        ),
                    );
                }
            }
        }
    }

    // Second pass: propagate transitive breakage along CustomNode chains.
    loop {
        let mut changed = false;
        for node in nodes.iter().filter(|n| n.enabled) {
            if invalid_reason.contains_key(&node.id) {
                continue;
            }
            if let DialerTarget::CustomNode { id: target_id } = &node.dialer {
                if invalid_reason.contains_key(target_id) {
                    let target_name = enabled_by_id
                        .get(target_id.as_str())
                        .map(|n| n.name.as_str())
                        .unwrap_or(target_id.as_str());
                    invalid_reason.insert(
                        node.id.clone(),
                        format!(
                            "节点「{}」依赖的上游中转节点「{}」不可用，已跳过（未降级为直连）",
                            node.name, target_name
                        ),
                    );
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut valid_ids = Vec::new();
    let mut warnings = Vec::new();
    for node in nodes.iter().filter(|n| n.enabled) {
        if let Some(message) = invalid_reason.get(&node.id) {
            warnings.push(CustomNodeWarning {
                code: "missing_dialer".to_string(),
                node_id: Some(node.id.clone()),
                rule_id: None,
                message: message.clone(),
            });
        } else {
            valid_ids.push(node.id.clone());
        }
    }

    (valid_ids, warnings)
}

// ============================================================================
// Landing Rules Normalization & Compilation
// ============================================================================

pub fn normalize_domain_pattern(raw: &str) -> Result<(bool, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("域名不能为空".to_string());
    }
    let (is_exact, rest) = if let Some(stripped) = trimmed.strip_prefix('=') {
        (true, stripped.trim())
    } else {
        (false, trimmed)
    };

    let rest = strip_scheme_prefix(rest);
    let rest = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let rest = match rest.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => rest,
    };

    let cleaned = if is_exact {
        rest.trim_start_matches('.').to_ascii_lowercase()
    } else {
        rest.trim_start_matches("*.")
            .trim_start_matches('.')
            .to_ascii_lowercase()
    };

    if cleaned.is_empty() || !cleaned.contains('.') || cleaned.len() > 253 {
        return Err(format!("域名格式无效：「{raw}」，请输入如 openai.com 或 .example.com"));
    }

    for label in cleaned.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!(
                "域名格式无效：「{raw}」，仅支持字母、数字、连字符和点号"
            ));
        }
    }

    Ok((is_exact, cleaned))
}

fn strip_scheme_prefix(s: &str) -> &str {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") {
        &s[8..]
    } else if lower.starts_with("http://") {
        &s[7..]
    } else {
        s
    }
}

fn compile_landing_rules(
    rules: &[LandingRule],
    default_group: &str,
    node_name_map: &HashMap<String, String>,
) -> (Vec<String>, Vec<CustomNodeWarning>) {
    let mut compiled = Vec::new();
    let mut seen = HashSet::new();
    let mut warnings = Vec::new();

    for rule in rules.iter().filter(|r| r.enabled) {
        let target = match &rule.target {
            LandingRuleTarget::CustomGroup => default_group.to_string(),
            LandingRuleTarget::CustomNode { id } => match node_name_map.get(id) {
                Some(name) => name.clone(),
                None => {
                    warnings.push(CustomNodeWarning {
                        code: "missing_rule_target".to_string(),
                        node_id: Some(id.clone()),
                        rule_id: Some(rule.id.clone()),
                        message: format!("分流规则目标节点「{id}」已停用、删除或不可用，规则已跳过"),
                    });
                    continue;
                }
            },
        };

        match &rule.rule {
            LandingRuleKind::Preset { id } => match find_preset(id) {
                Some(preset) => {
                    for domain in preset.domains {
                        let line = format!("DOMAIN-SUFFIX,{domain},{target}");
                        if seen.insert(line.clone()) {
                            compiled.push(line);
                        }
                    }
                }
                None => {
                    warnings.push(CustomNodeWarning {
                        code: "unknown_preset".to_string(),
                        node_id: None,
                        rule_id: Some(rule.id.clone()),
                        message: format!("未知的分流预设「{id}」，已跳过"),
                    });
                }
            },
            LandingRuleKind::Domain { pattern } => match normalize_domain_pattern(pattern) {
                Ok((is_exact, domain)) => {
                    let rule_type = if is_exact { "DOMAIN" } else { "DOMAIN-SUFFIX" };
                    let line = format!("{rule_type},{domain},{target}");
                    if seen.insert(line.clone()) {
                        compiled.push(line);
                    }
                }
                Err(reason) => {
                    warnings.push(CustomNodeWarning {
                        code: "invalid_domain".to_string(),
                        node_id: None,
                        rule_id: Some(rule.id.clone()),
                        message: reason,
                    });
                }
            },
        }
    }

    (compiled, warnings)
}

fn is_leading_private_rule(rule: &str) -> bool {
    let upper = rule.trim().to_ascii_uppercase();
    if !upper.contains(",DIRECT") {
        return false;
    }
    upper.starts_with("GEOIP,PRIVATE,")
        || upper.starts_with("GEOSITE,PRIVATE,")
        || upper.starts_with("RULE-SET,PRIVATE,")
        || upper.starts_with("RULE-SET,LAN,")
        || upper.starts_with("DOMAIN-SUFFIX,LOCAL,")
        || upper.starts_with("DOMAIN-SUFFIX,LAN,")
        || upper.starts_with("DOMAIN,LOCALHOST,")
        || upper.starts_with("IP-CIDR,127.0.0.0/")
        || upper.starts_with("IP-CIDR,10.0.0.0/")
        || upper.starts_with("IP-CIDR,172.16.0.0/")
        || upper.starts_with("IP-CIDR,192.168.0.0/")
        || upper.starts_with("IP-CIDR6,FC00::/")
        || upper.starts_with("IP-CIDR6,FE80::/")
}

// ============================================================================
// Subscription Overlay Injection (R4, R3, R6)
// ============================================================================

struct OverlayNameAllocation<'a> {
    primary_group: Option<String>,
    landing_group_name: String,
    dialer_group_rewrites: HashMap<String, String>,
    node_name_map: HashMap<String, String>,
    ordered_valid_nodes: Vec<&'a CustomNode>,
    warnings: Vec<CustomNodeWarning>,
}

fn allocate_overlay_node_names<'a>(
    root_map: &Mapping,
    state: &'a CustomNodesState,
) -> OverlayNameAllocation<'a> {
    let (existing_names, primary_group, has_proxy_providers) =
        inspect_subscription_targets(root_map);
    let context = DialerContext {
        primary_group: primary_group.clone(),
        available_targets: existing_names.clone(),
        is_standalone: false,
        has_proxy_providers,
    };

    let (valid_ids, warnings) = resolve_enabled_nodes_dialers(&state.nodes, &context);
    let valid_set: HashSet<&str> = valid_ids.iter().map(String::as_str).collect();
    let mut reserved_names = existing_names;
    for builtin in ["DIRECT", "REJECT", "COMPATIBLE", "PASS"] {
        reserved_names.insert(builtin.to_string());
    }

    let mut node_name_map: HashMap<String, String> = HashMap::new();
    let mut ordered_valid_nodes: Vec<&CustomNode> = Vec::new();
    for node in &state.nodes {
        if !valid_set.contains(node.id.as_str()) {
            continue;
        }
        let final_name = resolve_collision_name(&node.name, &reserved_names);
        reserved_names.insert(final_name.clone());
        node_name_map.insert(node.id.clone(), final_name);
        ordered_valid_nodes.push(node);
    }

    let landing_group_name = resolve_collision_name(LANDING_GROUP_NAME, &reserved_names);
    reserved_names.insert(landing_group_name.clone());

    // Find all subscription groups that can transitively reach `primary_group` (including
    // `primary_group` itself). Since `primary_group` will expose `自建落地`, any custom
    // node whose `dialer-proxy` targets such a group would form a runtime loop unless
    // routed through a cycle-free relay group.
    let mut dialer_group_rewrites = HashMap::new();
    if let Some(primary) = primary_group.as_deref() {
        let targets = ordered_valid_nodes.iter().filter_map(|node| match &node.dialer {
            DialerTarget::ProfileGroup { group } => Some(
                group.as_deref().map(str::trim).filter(|g| !g.is_empty()).unwrap_or(primary),
            ),
            DialerTarget::FixedProxy { name } => Some(name.trim()),
            _ => None,
        });
        for group in relay_path_groups(root_map, primary, targets) {
            let base = if group == primary {
                CHAIN_RELAY_GROUP_NAME.to_string()
            } else {
                format!("{group} · 前置")
            };
            let name = resolve_collision_name(&base, &reserved_names);
            reserved_names.insert(name.clone());
            dialer_group_rewrites.insert(group, name);
        }
    }

    OverlayNameAllocation {
        primary_group,
        landing_group_name,
        dialer_group_rewrites,
        node_name_map,
        ordered_valid_nodes,
        warnings,
    }
}

/// The visual editors run before injection. Use the exact names the overlay
/// will add, without serializing the nodes' credentials into preview YAML.
pub fn overlay_rule_targets(doc: &Value, state: &CustomNodesState) -> Vec<String> {
    if !state.overlay_enabled || !state.has_enabled_nodes() {
        return Vec::new();
    }
    let Some(root) = doc.as_mapping() else { return Vec::new() };
    let names = allocate_overlay_node_names(root, state);
    if names.ordered_valid_nodes.is_empty() {
        return Vec::new();
    }
    names.node_name_map.into_values()
        .chain([names.landing_group_name])
        .chain(names.dialer_group_rewrites.into_values())
        .collect()
}

/// Deterministically computes the injected runtime proxy name (`CustomNode.id -> runtime_name`)
/// for subscription overlay mode using the exact same collision logic as [`inject_overlay`].
pub fn resolve_overlay_runtime_names(
    base_yaml: &str,
    state: &CustomNodesState,
) -> Result<HashMap<String, String>, String> {
    if !state.overlay_enabled || !state.has_enabled_nodes() {
        return Ok(HashMap::new());
    }
    validate_dialer_cycles(&state.nodes)?;
    let root: Value = serde_yaml::from_str(base_yaml)
        .map_err(|err| format!("订阅配置 YAML 解析失败：{err}"))?;
    let root_map = root
        .as_mapping()
        .ok_or_else(|| "订阅配置根节点必须是 YAML 映射对象".to_string())?;
    Ok(allocate_overlay_node_names(root_map, state).node_name_map)
}

pub fn inject_overlay(base_yaml: &str, state: &CustomNodesState) -> Result<OverlayResult, String> {
    // Strict no-op when overlay is disabled or no custom nodes are enabled.
    if !state.overlay_enabled || !state.has_enabled_nodes() {
        return Ok(OverlayResult {
            yaml: base_yaml.to_string(),
            warnings: Vec::new(),
            injected_count: 0,
            injected_rule_count: 0,
        });
    }

    validate_dialer_cycles(&state.nodes)?;

    let mut root: Value = serde_yaml::from_str(base_yaml)
        .map_err(|err| format!("订阅配置 YAML 解析失败：{err}"))?;
    let root_map = root
        .as_mapping_mut()
        .ok_or_else(|| "订阅配置根节点必须是 YAML 映射对象".to_string())?;

    let OverlayNameAllocation {
        primary_group,
        landing_group_name,
        dialer_group_rewrites,
        node_name_map,
        ordered_valid_nodes,
        mut warnings,
    } = allocate_overlay_node_names(root_map, state);
    if ordered_valid_nodes.is_empty() {
        return Ok(OverlayResult {
            yaml: base_yaml.to_string(),
            warnings,
            injected_count: 0,
            injected_rule_count: 0,
        });
    }

    // Build an exact-match RE2 exclusion regex for all injected custom node names so
    // subscription groups using `include-all` or `include-all-proxies` (e.g. 自动选择,
    // 香港节点, or 链式前置 itself) never pull our injected nodes into themselves and
    // create Mihomo dialer-proxy loops.
    let all_compiled_names: Vec<String> = ordered_valid_nodes
        .iter()
        .map(|node| node_name_map[&node.id].clone())
        .collect();
    let custom_exclude_regex = build_exclude_filter_regex(&all_compiled_names);

    // Compile custom node mappings with resolved dialer-proxy.
    let mut compiled_proxies: Vec<Value> = Vec::new();
    let mut compiled_names: Vec<String> = Vec::new();
    for node in ordered_valid_nodes {
        let final_name = node_name_map[&node.id].clone();
        let proxy_val = compile_custom_node_value(
            node,
            &final_name,
            primary_group.as_deref(),
            &dialer_group_rewrites,
            &node_name_map,
        )?;
        compiled_proxies.push(proxy_val);
        compiled_names.push(final_name);
    }

    // Inject into `proxies`.
    let proxies_key = Value::String("proxies".to_string());
    let proxies_entry = root_map
        .entry(proxies_key)
        .or_insert_with(|| Value::Sequence(Vec::new()));
    if !proxies_entry.is_sequence() {
        *proxies_entry = Value::Sequence(Vec::new());
    }
    if let Some(seq) = proxies_entry.as_sequence_mut() {
        seq.extend(compiled_proxies);
    }

    // Inject landing `select` group (and optional cycle-free relay groups) and expose
    // landing group in the primary select group.
    let mut landing_group = Mapping::new();
    set_str(&mut landing_group, "name", &landing_group_name);
    set_str(&mut landing_group, "type", "select");
    landing_group.insert(
        Value::String("proxies".to_string()),
        Value::Sequence(
            compiled_names
                .iter()
                .map(|n| Value::String(n.clone()))
                .collect(),
        ),
    );

    let groups_key = Value::String("proxy-groups".to_string());
    let groups_entry = root_map
        .entry(groups_key)
        .or_insert_with(|| Value::Sequence(Vec::new()));
    if !groups_entry.is_sequence() {
        *groups_entry = Value::Sequence(Vec::new());
    }
    if let Some(groups_seq) = groups_entry.as_sequence_mut() {
        let mut extra_relay_groups: Vec<Mapping> = Vec::new();
        let primary_name = primary_group.as_deref();

        // First, build cycle-free relay clones BEFORE mutating `primary_group` and
        // guard every existing `include-all` / `include-all-proxies` group against
        // accidentally pulling in our injected custom nodes.
        for group_val in groups_seq.iter_mut() {
            let Some(gmap) = group_val.as_mapping_mut() else {
                continue;
            };
            let Some(gname) = map_str(gmap, "name").map(str::to_string) else {
                continue;
            };
            if let Some(ref exclude_re) = custom_exclude_regex {
                append_exclude_filter_if_include_all(gmap, exclude_re);
            }
            if let Some(relay_name) = dialer_group_rewrites.get(&gname) {
                let relay_clone = build_chain_relay_group(
                    gmap,
                    relay_name,
                    &dialer_group_rewrites,
                );
                extra_relay_groups.push(relay_clone);
            }
            if primary_name == Some(gname.as_str()) {
                let members_entry = gmap
                    .entry(Value::String("proxies".to_string()))
                    .or_insert_with(|| Value::Sequence(Vec::new()));
                if let Some(members) = members_entry.as_sequence_mut() {
                    let already = members
                        .iter()
                        .any(|v| v.as_str() == Some(landing_group_name.as_str()));
                    if !already {
                        members.push(Value::String(landing_group_name.clone()));
                    }
                }
            }
        }
        groups_seq.push(Value::Mapping(landing_group));
        for relay in extra_relay_groups {
            groups_seq.push(Value::Mapping(relay));
        }
    }

    // Insert lightweight landing rules right after leading private/LAN rules.
    let mut injected_rule_count = 0usize;
    if state.rules_enabled && !state.rules.is_empty() {
        let (compiled_rules, rule_warnings) =
            compile_landing_rules(&state.rules, &landing_group_name, &node_name_map);
        warnings.extend(rule_warnings);
        if !compiled_rules.is_empty() {
            let rules_key = Value::String("rules".to_string());
            let rules_entry = root_map
                .entry(rules_key)
                .or_insert_with(|| Value::Sequence(Vec::new()));
            if !rules_entry.is_sequence() {
                *rules_entry = Value::Sequence(Vec::new());
            }
            if let Some(rules_seq) = rules_entry.as_sequence_mut() {
                let existing_rule_set: HashSet<String> = rules_seq
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                let insert_pos = rules_seq
                    .iter()
                    .take_while(|v| v.as_str().map(is_leading_private_rule).unwrap_or(false))
                    .count();
                let new_rules: Vec<Value> = compiled_rules
                    .into_iter()
                    .filter(|r| !existing_rule_set.contains(r))
                    .map(Value::String)
                    .collect();
                injected_rule_count = new_rules.len();
                rules_seq.splice(insert_pos..insert_pos, new_rules);
            }
        }
    }

    let yaml = serde_yaml::to_string(&root)
        .map_err(|err| format!("叠加自建节点后序列化配置失败：{err}"))?;

    Ok(OverlayResult {
        yaml,
        warnings,
        injected_count: compiled_names.len(),
        injected_rule_count,
    })
}

fn inspect_subscription_targets(root_map: &Mapping) -> (HashSet<String>, Option<String>, bool) {
    let mut names = HashSet::new();
    if let Some(Value::Sequence(proxies)) = root_map.get(Value::String("proxies".to_string())) {
        for item in proxies {
            if let Some(name) = item.as_mapping().and_then(|m| map_str(m, "name")) {
                names.insert(name.to_string());
            }
        }
    }

    let has_proxy_providers = root_map
        .get(Value::String("proxy-providers".to_string()))
        .and_then(Value::as_mapping)
        .is_some_and(|m| !m.is_empty());

    let mut first_visible_select: Option<String> = None;
    let mut first_select: Option<String> = None;
    let mut first_any: Option<String> = None;

    if let Some(Value::Sequence(groups)) = root_map.get(Value::String("proxy-groups".to_string())) {
        for item in groups {
            let Some(gmap) = item.as_mapping() else {
                continue;
            };
            let Some(name) = map_str(gmap, "name") else {
                continue;
            };
            names.insert(name.to_string());
            if name.eq_ignore_ascii_case("GLOBAL") {
                continue;
            }
            if first_any.is_none() {
                first_any = Some(name.to_string());
            }
            let gtype = map_str(gmap, "type").unwrap_or("");
            let hidden = map_bool(gmap, "hidden").unwrap_or(false);
            if gtype.eq_ignore_ascii_case("select") {
                if first_select.is_none() {
                    first_select = Some(name.to_string());
                }
                if !hidden && first_visible_select.is_none() {
                    first_visible_select = Some(name.to_string());
                }
            }
        }
    }

    let primary = first_visible_select.or(first_select).or(first_any);
    (names, primary, has_proxy_providers)
}

fn escape_re2_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn build_exclude_filter_regex(names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    let parts: Vec<String> = names.iter().map(|n| escape_re2_literal(n)).collect();
    Some(format!("^(?:{})$", parts.join("|")))
}

fn group_includes_all_proxies(group_map: &Mapping) -> bool {
    map_bool(group_map, "include-all") == Some(true)
        || map_bool(group_map, "include-all-proxies") == Some(true)
}

fn append_exclude_filter_if_include_all(group_map: &mut Mapping, extra: &str) {
    if !group_includes_all_proxies(group_map) || extra.is_empty() {
        return;
    }
    let merged = match map_str(group_map, "exclude-filter").map(str::trim) {
        Some(existing) if !existing.is_empty() => format!("({existing})|({extra})"),
        _ => extra.to_string(),
    };
    set_str(group_map, "exclude-filter", &merged);
}

/// Clone only groups on a path from a chosen dialer to the primary group.
fn relay_path_groups<'a>(
    root: &'a Mapping,
    primary: &'a str,
    targets: impl Iterator<Item = &'a str>,
) -> Vec<String> {
    let mut parents: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
    let Some(groups) = root.get("proxy-groups").and_then(Value::as_sequence) else {
        return Vec::new();
    };
    for group in groups {
        let Some(name) = group.get("name").and_then(Value::as_str) else { continue };
        if let Some(members) = group.get("proxies").and_then(Value::as_sequence) {
            for member in members.iter().filter_map(Value::as_str) {
                parents.entry(member).or_default().push(name);
                children.entry(name).or_default().push(member);
            }
        }
    }
    let mut upstream = HashSet::new();
    let mut pending = vec![primary];
    while let Some(name) = pending.pop() {
        if upstream.insert(name) {
            pending.extend(parents.get(name).into_iter().flatten().copied());
        }
    }
    let mut needed = HashSet::new();
    pending.extend(targets);
    while let Some(name) = pending.pop() {
        if upstream.contains(name) && needed.insert(name) && name != primary {
            pending.extend(children.get(name).into_iter().flatten().copied());
        }
    }
    groups.iter().filter_map(|g| g.get("name")?.as_str())
        .filter(|name| needed.contains(name)).map(str::to_owned).collect()
}

fn resolve_collision_name(base: &str, reserved: &HashSet<String>) -> String {
    if !reserved.contains(base) {
        return base.to_string();
    }
    let suffixed = format!("{base}{COLLISION_SUFFIX}");
    if !reserved.contains(&suffixed) {
        return suffixed;
    }
    let mut counter = 2usize;
    loop {
        let candidate = format!("{base}{COLLISION_SUFFIX} ({counter})");
        if !reserved.contains(&candidate) {
            return candidate;
        }
        counter += 1;
    }
}

fn build_chain_relay_group(
    source: &Mapping,
    name: &str,
    rewrites: &HashMap<String, String>,
) -> Mapping {
    // The source already excludes injected exits and has not gained the landing group yet.
    let mut relay = source.clone();
    set_str(&mut relay, "name", name);
    if let Some(members) = relay.get_mut("proxies").and_then(Value::as_sequence_mut) {
        for member in members {
            if let Some(replacement) = member.as_str().and_then(|n| rewrites.get(n)) {
                *member = Value::String(replacement.clone());
            }
        }
    }
    relay
}

fn compile_custom_node_value(
    node: &CustomNode,
    final_name: &str,
    primary_group: Option<&str>,
    dialer_group_rewrites: &HashMap<String, String>,
    node_name_map: &HashMap<String, String>,
) -> Result<Value, String> {
    let value: Value = serde_yaml::from_str(&node.raw_yaml)
        .map_err(|err| format!("自建节点「{}」配置无效：{err}", node.name))?;
    let mut map = value
        .as_mapping()
        .cloned()
        .ok_or_else(|| format!("自建节点「{}」配置格式错误", node.name))?;
    set_str(&mut map, "name", final_name);
    map.remove(Value::String("dialer-proxy".to_string()));

    match &node.dialer {
        DialerTarget::Direct => {}
        DialerTarget::ProfileGroup { group } => {
            let resolved = group
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(primary_group)
                .ok_or_else(|| format!("节点「{}」无法解析订阅策略组", node.name))?;
            let target = dialer_group_rewrites
                .get(resolved)
                .map(String::as_str)
                .unwrap_or(resolved);
            set_str(&mut map, "dialer-proxy", target);
        }
        DialerTarget::FixedProxy { name } => {
            let resolved = name.trim();
            let target = dialer_group_rewrites
                .get(resolved)
                .map(String::as_str)
                .unwrap_or(resolved);
            set_str(&mut map, "dialer-proxy", target);
        }
        DialerTarget::CustomNode { id } => {
            let target = node_name_map
                .get(id)
                .ok_or_else(|| format!("节点「{}」的中转节点「{id}」不可用", node.name))?;
            set_str(&mut map, "dialer-proxy", target);
        }
    }

    Ok(Value::Mapping(map))
}

// ============================================================================
// Standalone Zero-YAML Generator (R5)
// ============================================================================

struct StandaloneNameAllocation<'a> {
    node_name_map: HashMap<String, String>,
    ordered_nodes: Vec<&'a CustomNode>,
    warnings: Vec<CustomNodeWarning>,
}

fn allocate_standalone_node_names<'a>(
    state: &'a CustomNodesState,
) -> Result<StandaloneNameAllocation<'a>, String> {
    if !state.has_enabled_nodes() {
        return Err("还没有启用的自建节点，请先导入或启用至少一个节点".to_string());
    }

    validate_dialer_cycles(&state.nodes)?;

    let context = DialerContext {
        primary_group: None,
        available_targets: HashSet::new(),
        is_standalone: true,
        has_proxy_providers: false,
    };

    let (valid_ids, warnings) = resolve_enabled_nodes_dialers(&state.nodes, &context);
    if valid_ids.is_empty() {
        let detail = warnings
            .first()
            .map(|w| w.message.clone())
            .unwrap_or_else(|| "所有已启用节点的中转配置均不可用".to_string());
        return Err(format!("无法生成纯自建配置：{detail}"));
    }

    let valid_set: HashSet<&str> = valid_ids.iter().map(String::as_str).collect();
    let mut reserved: HashSet<String> = [
        "DIRECT",
        "REJECT",
        "COMPATIBLE",
        "PASS",
        STANDALONE_SELECT_GROUP,
        STANDALONE_AUTO_GROUP,
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    let mut node_name_map: HashMap<String, String> = HashMap::new();
    let mut ordered_nodes: Vec<&CustomNode> = Vec::new();
    for node in &state.nodes {
        if !valid_set.contains(node.id.as_str()) {
            continue;
        }
        let final_name = make_unique_name(&node.name, &reserved);
        reserved.insert(final_name.clone());
        node_name_map.insert(node.id.clone(), final_name);
        ordered_nodes.push(node);
    }

    Ok(StandaloneNameAllocation {
        node_name_map,
        ordered_nodes,
        warnings,
    })
}

/// Deterministically computes the runtime proxy name (`CustomNode.id -> runtime_name`)
/// for standalone custom-profile mode using the exact same logic as [`generate_standalone_yaml`].
pub fn resolve_standalone_runtime_names(
    state: &CustomNodesState,
) -> Result<HashMap<String, String>, String> {
    if !state.has_enabled_nodes() {
        return Ok(HashMap::new());
    }
    Ok(allocate_standalone_node_names(state)?.node_name_map)
}

pub fn generate_standalone_yaml(state: &CustomNodesState) -> Result<StandaloneResult, String> {
    let StandaloneNameAllocation {
        node_name_map,
        ordered_nodes,
        mut warnings,
    } = allocate_standalone_node_names(state)?;

    let mut proxies_seq = Vec::new();
    let mut proxy_names = Vec::new();
    let empty_rewrites = HashMap::new();
    for node in ordered_nodes {
        let final_name = node_name_map[&node.id].clone();
        let val = compile_custom_node_value(node, &final_name, None, &empty_rewrites, &node_name_map)?;
        proxies_seq.push(val);
        proxy_names.push(final_name);
    }

    let mut select_members = vec![Value::String(STANDALONE_AUTO_GROUP.to_string())];
    select_members.extend(proxy_names.iter().map(|n| Value::String(n.clone())));
    select_members.push(Value::String("DIRECT".to_string()));

    let mut select_group = Mapping::new();
    set_str(&mut select_group, "name", STANDALONE_SELECT_GROUP);
    set_str(&mut select_group, "type", "select");
    select_group.insert(
        Value::String("proxies".to_string()),
        Value::Sequence(select_members),
    );

    let mut auto_group = Mapping::new();
    set_str(&mut auto_group, "name", STANDALONE_AUTO_GROUP);
    set_str(&mut auto_group, "type", "url-test");
    auto_group.insert(
        Value::String("proxies".to_string()),
        Value::Sequence(proxy_names.iter().map(|n| Value::String(n.clone())).collect()),
    );
    set_str(&mut auto_group, "url", "http://www.gstatic.com/generate_204");
    set_u64(&mut auto_group, "interval", 300);
    set_u64(&mut auto_group, "tolerance", 50);

    let mut dns_map = Mapping::new();
    set_bool(&mut dns_map, "enable", true);
    set_bool(&mut dns_map, "ipv6", true);
    set_str(&mut dns_map, "enhanced-mode", "fake-ip");
    set_str(&mut dns_map, "fake-ip-range", "198.18.0.1/16");
    dns_map.insert(
        Value::String("default-nameserver".to_string()),
        str_seq(&["223.5.5.5", "119.29.29.29"]),
    );
    dns_map.insert(
        Value::String("nameserver".to_string()),
        str_seq(&[
            "https://dns.alidns.com/dns-query",
            "https://doh.pub/dns-query",
        ]),
    );
    dns_map.insert(
        Value::String("fallback".to_string()),
        str_seq(&[
            "https://1.1.1.1/dns-query",
            "https://dns.google/dns-query",
        ]),
    );
    let mut fallback_filter = Mapping::new();
    set_bool(&mut fallback_filter, "geoip", true);
    set_str(&mut fallback_filter, "geoip-code", "CN");
    fallback_filter.insert(
        Value::String("ipcidr".to_string()),
        str_seq(&["240.0.0.0/4"]),
    );
    dns_map.insert(
        Value::String("fallback-filter".to_string()),
        Value::Mapping(fallback_filter),
    );

    let mut rules_vec: Vec<String> = vec!["GEOIP,private,DIRECT,no-resolve".to_string()];
    let mut custom_rule_count = 0usize;
    if state.rules_enabled && !state.rules.is_empty() {
        let (compiled_rules, rule_warnings) =
            compile_landing_rules(&state.rules, STANDALONE_SELECT_GROUP, &node_name_map);
        warnings.extend(rule_warnings);
        custom_rule_count = compiled_rules.len();
        rules_vec.extend(compiled_rules);
    }
    rules_vec.push("GEOSITE,cn,DIRECT".to_string());
    rules_vec.push("GEOIP,cn,DIRECT,no-resolve".to_string());
    rules_vec.push(format!("MATCH,{STANDALONE_SELECT_GROUP}"));

    let mut root = Mapping::new();
    set_u64(&mut root, "mixed-port", 7890);
    set_bool(&mut root, "allow-lan", false);
    set_str(&mut root, "mode", "rule");
    set_str(&mut root, "log-level", "info");
    set_bool(&mut root, "ipv6", true);
    set_bool(&mut root, "unified-delay", true);
    set_bool(&mut root, "tcp-concurrent", true);
    root.insert(Value::String("dns".to_string()), Value::Mapping(dns_map));
    root.insert(
        Value::String("proxies".to_string()),
        Value::Sequence(proxies_seq),
    );
    root.insert(
        Value::String("proxy-groups".to_string()),
        Value::Sequence(vec![
            Value::Mapping(select_group),
            Value::Mapping(auto_group),
        ]),
    );
    root.insert(
        Value::String("rules".to_string()),
        Value::Sequence(rules_vec.into_iter().map(Value::String).collect()),
    );

    let yaml = serde_yaml::to_string(&Value::Mapping(root))
        .map_err(|err| format!("生成纯自建配置失败：{err}"))?;

    Ok(StandaloneResult {
        yaml,
        warnings,
        node_count: proxy_names.len(),
        rule_count: custom_rule_count,
    })
}

// ============================================================================
// Low-level Helpers
// ============================================================================

fn str_seq(items: &[&str]) -> Value {
    Value::Sequence(items.iter().map(|s| Value::String((*s).to_string())).collect())
}

fn map_str<'a>(map: &'a Mapping, key: &str) -> Option<&'a str> {
    map.get(Value::String(key.to_string()))
        .and_then(Value::as_str)
}

fn map_bool(map: &Mapping, key: &str) -> Option<bool> {
    map.get(Value::String(key.to_string()))
        .and_then(Value::as_bool)
}

fn map_u16(map: &Mapping, key: &str) -> Option<u16> {
    let val = map.get(Value::String(key.to_string()))?;
    if let Some(n) = val.as_u64() {
        return u16::try_from(n).ok().filter(|&p| p > 0);
    }
    if let Some(s) = val.as_str() {
        return s.trim().parse::<u16>().ok().filter(|&p| p > 0);
    }
    None
}

fn truncate_source(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    if lower.contains("tskey-") || lower.contains("auth-key") || lower.contains("auth_key") {
        return "••••".into();
    }
    let mut chars = s.chars();
    let prefix: String = chars.by_ref().take(60).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_subscription_yaml() -> &'static str {
        r#"mixed-port: 7890
mode: rule
proxies:
  - name: 香港 01
    type: ss
    server: hk1.example.com
    port: 443
    cipher: aes-128-gcm
    password: secret
  - name: 美国落地
    type: trojan
    server: us-sub.example.com
    port: 443
    password: subpw
proxy-groups:
  - name: 节点选择
    type: select
    proxies:
      - 自动选择
      - 香港 01
      - 美国落地
  - name: 自动选择
    type: url-test
    proxies:
      - 香港 01
rules:
  - GEOIP,private,DIRECT,no-resolve
  - DOMAIN-SUFFIX,local,DIRECT
  - GEOSITE,cn,DIRECT
  - GEOIP,cn,DIRECT,no-resolve
  - MATCH,节点选择
"#
    }

    fn make_node(id: &str, name: &str, server: &str, dialer: DialerTarget) -> CustomNode {
        let form = SimpleProxyForm {
            name: name.to_string(),
            protocol: "socks5".to_string(),
            server: server.to_string(),
            port: 1080,
            username: "u".to_string(),
            password: "p".to_string(),
            tls: false,
            skip_cert_verify: false,
            udp: true,
        };
        let parsed = build_simple_proxy_yaml(&form).unwrap();
        CustomNode {
            id: id.to_string(),
            name: name.to_string(),
            enabled: true,
            note: String::new(),
            protocol: parsed.protocol,
            raw_yaml: parsed.raw_yaml,
            dialer,
        }
    }

    #[test]
    fn parses_all_supported_uri_protocols_including_anytls() {
        let vmess_json = r#"{"v":"2","ps":"VMess JP","add":"vmess.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"ws","host":"ws.example.com","path":"/vm","tls":"tls","sni":"ws.example.com"}"#;
        let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json);
        let ss_cred = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:sspass");

        let input = format!(
            "\
vless://22222222-2222-2222-2222-222222222222@vless.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY123&sid=abcd&flow=xtls-rprx-vision&support-x25519mlkem768=T#VLESS%20Reality
vmess://{vmess_b64}
trojan://trpass@trojan.example.com:443?sni=trojan.example.com&alpn=h2,http/1.1#Trojan%20SG
ss://{ss_cred}@ss.example.com:8388#SS%20HK
hysteria2://hy2pass@hy2.example.com:8443?sni=hy2.example.com&obfs=salamander&obfs-password=obfspw&insecure=1#Hy2%20US
hy2://hy2short@hy2b.example.com:443#Hy2%20Short
tuic://33333333-3333-3333-3333-333333333333:tuicpw@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3#TUIC%20UK
anytls://user:any%3Apass@any.example.com:443?sni=any.example.com&fp=chrome&hpkp=sha256pin&alpn=h2&insecure=1&idle-session-check-interval=30&idle-session-timeout=60&min-idle-session=2&disable-reuse=true&client-metadata=Fixture%20Client#AnyTLS%20JP
socks5://alice:bob@1.2.3.4:1080#Socks%20Resi
socks://5.6.7.8:1081#Socks%20Plain
http://u1:p1@9.10.11.12:8080#HTTP%20Proxy
https://u2:p2@proxy.example.com:8443?sni=proxy.example.com#HTTPS%20Proxy
vmess://11111111-1111-1111-1111-111111111111@reality.example.com:443?security=reality&sni=cover.test&pbk=PUBKEY123&support-x25519mlkem768=False&encryption=chacha20-poly1305#VMess%20Reality
"
        );

        let res = parse_nodes_input(&input, &[]);
        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(res.parsed.len(), 13);

        let protocols: Vec<&str> = res.parsed.iter().map(|n| n.protocol.as_str()).collect();
        assert_eq!(
            protocols,
            vec![
                "vless",
                "vmess",
                "trojan",
                "ss",
                "hysteria2",
                "hysteria2",
                "tuic",
                "anytls",
                "socks5",
                "socks5",
                "http",
                "http",
                "vmess"
            ]
        );

        // Verify AnyTLS fields in compiled YAML.
        let anytls = &res.parsed[7];
        assert_eq!(anytls.name, "AnyTLS JP");
        let any_val: Value = serde_yaml::from_str(&anytls.raw_yaml).unwrap();
        let any_map = any_val.as_mapping().unwrap();
        assert_eq!(map_str(any_map, "type"), Some("anytls"));
        assert_eq!(map_str(any_map, "password"), Some("any:pass"));
        assert_eq!(map_str(any_map, "fingerprint"), Some("sha256pin"));
        assert_eq!(map_str(any_map, "sni"), Some("any.example.com"));
        assert_eq!(map_str(any_map, "client-fingerprint"), Some("chrome"));
        assert_eq!(map_bool(any_map, "skip-cert-verify"), Some(true));
        assert_eq!(map_bool(any_map, "disable-reuse"), Some(true));
        assert_eq!(map_str(any_map, "client-metadata"), Some("Fixture Client"));
        assert_eq!(
            any_map
                .get(Value::String("min-idle-session".to_string()))
                .and_then(Value::as_u64),
            Some(2)
        );

        let vless: Value = serde_yaml::from_str(&res.parsed[0].raw_yaml).unwrap();
        assert_eq!(vless["reality-opts"]["support-x25519mlkem768"].as_bool(), Some(true));
        let vmess: Value = serde_yaml::from_str(&res.parsed[12].raw_yaml).unwrap();
        assert_eq!(vmess["reality-opts"]["support-x25519mlkem768"].as_bool(), Some(false));
        assert_eq!(vmess["alterId"].as_u64(), Some(0));
        assert_eq!(vmess["cipher"].as_str(), Some("chacha20-poly1305"));
        for options in ["pbk=PUBKEY123&support-x25519mlkem768=yes", "pbk=PUBKEY123&support-x25519mlkem768="] {
            let link = format!("vless://22222222-2222-2222-2222-222222222222@vless.example.com:443?security=reality&{options}");
            let result = parse_nodes_input(&link, &[]);
            let yaml: Value = serde_yaml::from_str(&result.parsed[0].raw_yaml).unwrap();
            assert_eq!(yaml["reality-opts"]["public-key"].as_str(), Some("PUBKEY123"));
            assert!(yaml["reality-opts"]["support-x25519mlkem768"].is_null());
        }

        let mut reality_links = String::new();
        for scheme in ["vless", "vmess", "trojan"] {
            reality_links.push_str(&format!(
                "{scheme}://22222222-2222-2222-2222-222222222222@reality.example.com:443?security=reality&pbk=PUBKEY123&pqv=verify-key\n"
            ));
        }
        reality_links.push_str(concat!(
            "vless://22222222-2222-2222-2222-222222222222@reality.example.com:443?security=reality&pbk=PUBKEY123&pqv=\n",
            "anytls://fixture@any.example.com:443?security=reality&insecure=1\n",
            "trojan://fixture@reality.example.com:443?security=reality&sni=cover.test&pbk=PUBKEY123&sid=0012&support-x25519mlkem768=True\n",
            "vless://22222222-2222-2222-2222-222222222222@reality.example.com:443?security=reality&support-x25519mlkem768=true\n",
        ));
        let result = parse_nodes_input(&reality_links, &[]);
        assert_eq!(result.parsed.len(), 2);
        assert_eq!(result.errors.len(), 5);
        assert!(result.errors[..3].iter().all(|error| error.reason.contains("ML-DSA-65")));
        assert!(result.errors[3].reason.contains("AnyTLS 链接要求 REALITY"));
        assert!(result.errors[4].reason.contains("缺少公钥"));
        let trojan: Value = serde_yaml::from_str(&result.parsed[1].raw_yaml).unwrap();
        assert_eq!(trojan["reality-opts"]["public-key"].as_str(), Some("PUBKEY123"));
        assert_eq!(trojan["reality-opts"]["short-id"].as_str(), Some("0012"));
        assert_eq!(trojan["reality-opts"]["support-x25519mlkem768"].as_bool(), Some(true));
    }

    #[test]
    fn parses_substore_parity_params_ws_ed_xhttp_httpupgrade_vless_enc_hy2_and_ss_plugin() {
        let ss_cred = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:sspass");
        let input = format!(
            "\
vless://11111111-1111-1111-1111-111111111111@ws.example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws%3Fed%3D2048&packetEncoding=xudp&encryption=mlkem768x25519plus.native.0rtt.abc#VLESS-WS-ED
vless://22222222-2222-2222-2222-222222222222@xhttp.example.com:443?security=reality&sni=www.apple.com&pbk=PUB&sid=01&type=xhttp&path=%2Fxh&host=xh.example.com&mode=packet-up&encryption=none#VLESS-XHTTP
trojan://trpw@hu.example.com:443?sni=hu.example.com&type=httpupgrade&path=%2Fup&host=hu.example.com#Trojan-HTTPUpgrade
hysteria2://hy2pw@hy2.example.com:443?mport=20000-30000&hop-interval=30&up=100&down=500Mbps#Hy2-Hop
ss://{ss_cred}@ss.example.com:443?plugin=v2ray-plugin%3Btls%3Bmux%3Dfalse%3Bmode%3Dwebsocket%3Bhost%3Dss.example.com%3Bpath%3D%2Fss#SS-V2Ray
anytls://anypw@any.example.com:443?sni=any.example.com&fingerprint=sha256pin#AnyTLS-Pin
"
        );

        let res = parse_nodes_input(&input, &[]);
        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(res.parsed.len(), 6);

        // 1. VLESS WS ?ed=2048 + encryption + packet-encoding
        let vless_ws: Value = serde_yaml::from_str(&res.parsed[0].raw_yaml).unwrap();
        let m0 = vless_ws.as_mapping().unwrap();
        assert_eq!(map_str(m0, "encryption"), Some("mlkem768x25519plus.native.0rtt.abc"));
        assert_eq!(map_str(m0, "packet-encoding"), Some("xudp"));
        let ws_opts = m0.get(Value::String("ws-opts".into())).unwrap().as_mapping().unwrap();
        assert_eq!(map_str(ws_opts, "path"), Some("/ws"));
        assert_eq!(
            ws_opts.get(Value::String("max-early-data".into())).and_then(Value::as_u64),
            Some(2048)
        );
        assert_eq!(
            map_str(ws_opts, "early-data-header-name"),
            Some("Sec-WebSocket-Protocol")
        );

        // 2. VLESS XHTTP + encryption=none omitted
        let vless_xh: Value = serde_yaml::from_str(&res.parsed[1].raw_yaml).unwrap();
        let m1 = vless_xh.as_mapping().unwrap();
        assert!(m1.get(Value::String("encryption".into())).is_none());
        assert_eq!(map_str(m1, "network"), Some("xhttp"));
        let xh_opts = m1.get(Value::String("xhttp-opts".into())).unwrap().as_mapping().unwrap();
        assert_eq!(map_str(xh_opts, "path"), Some("/xh"));
        assert_eq!(map_str(xh_opts, "host"), Some("xh.example.com"));
        assert_eq!(map_str(xh_opts, "mode"), Some("packet-up"));

        // 3. Trojan httpupgrade -> network: ws + v2ray-http-upgrade: true
        let tr_hu: Value = serde_yaml::from_str(&res.parsed[2].raw_yaml).unwrap();
        let m2 = tr_hu.as_mapping().unwrap();
        assert_eq!(map_str(m2, "network"), Some("ws"));
        let hu_opts = m2.get(Value::String("ws-opts".into())).unwrap().as_mapping().unwrap();
        assert_eq!(map_bool(hu_opts, "v2ray-http-upgrade"), Some(true));
        assert_eq!(map_str(hu_opts, "path"), Some("/up"));

        // 4. Hysteria2 hop-interval + bandwidth unit normalization
        let hy2: Value = serde_yaml::from_str(&res.parsed[3].raw_yaml).unwrap();
        let m3 = hy2.as_mapping().unwrap();
        assert_eq!(map_str(m3, "ports"), Some("20000-30000"));
        assert_eq!(
            m3.get(Value::String("hop-interval".into())).and_then(Value::as_u64),
            Some(30)
        );
        assert_eq!(map_str(m3, "up"), Some("100 Mbps"));
        assert_eq!(map_str(m3, "down"), Some("500Mbps"));

        // 5. SS v2ray-plugin bare `tls` and boolean `mux=false`
        let ss: Value = serde_yaml::from_str(&res.parsed[4].raw_yaml).unwrap();
        let m4 = ss.as_mapping().unwrap();
        assert_eq!(map_str(m4, "plugin"), Some("v2ray-plugin"));
        let popts = m4.get(Value::String("plugin-opts".into())).unwrap().as_mapping().unwrap();
        assert_eq!(map_bool(popts, "tls"), Some(true));
        assert_eq!(map_bool(popts, "mux"), Some(false));
        assert_eq!(map_str(popts, "mode"), Some("websocket"));

        // 6. AnyTLS certificate fingerprint
        let any: Value = serde_yaml::from_str(&res.parsed[5].raw_yaml).unwrap();
        let m5 = any.as_mapping().unwrap();
        assert_eq!(map_str(m5, "fingerprint"), Some("sha256pin"));
    }

    #[test]
    fn parses_base64_list_and_isolates_errors_and_deduplicates_names() {
        let raw_list = "\
anytls://pw1@a.example.com:443#DupNode
invalid://broken
socks5://u:p@b.example.com:1080#DupNode
";
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw_list);
        let res = parse_nodes_input(&b64, &["DupNode".to_string()]);
        assert_eq!(res.parsed.len(), 2);
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].index, 2);
        assert_eq!(res.parsed[0].name, "DupNode (2)");
        assert_eq!(res.parsed[1].name, "DupNode (3)");
        assert!(res.parsed[0].raw_yaml.contains("DupNode (2)"));
    }

    #[test]
    fn tailscale_import_preserves_control_settings_without_inventing_an_endpoint() {
        let raw = "type: tailscale\ncontrol-url: https://control.example.org\nauth-key: tskey-auth-demo\nexit-node: 100.64.0.8";
        assert!(looks_like_nodes_input(raw));
        let preview = parse_nodes_input(raw, &[]);
        assert!(preview.errors.is_empty());
        let node = &preview.parsed[0];
        assert_eq!(node.name, "Tailscale");
        assert_eq!(node.port, 0);
        assert!(!node.raw_yaml.contains("server:"));
        assert!(!node.raw_yaml.contains("port:"));
        assert!(node.raw_yaml.contains("exit-node: 100.64.0.8"));
        assert_eq!(validate_raw_node_yaml(&node.raw_yaml, None).unwrap(), *node);
        assert!(validate_raw_node_yaml("type: socks5", None).is_err());
        assert!(!truncate_source(raw).contains("tskey-"));
    }

    #[test]
    fn parses_single_node_yaml_and_strips_dialer_proxy() {
        let snippet = r#"
name: WG Home
type: wireguard
server: wg.example.com
port: 51820
dialer-proxy: 旧中转
private-key: abc
"#;
        let res = parse_nodes_input(snippet, &[]);
        assert!(res.errors.is_empty());
        assert_eq!(res.parsed.len(), 1);
        assert_eq!(res.parsed[0].protocol, "wireguard");
        assert!(!res.parsed[0].raw_yaml.contains("dialer-proxy"));
    }

    #[test]
    fn simple_proxy_form_roundtrips_socks5_and_http() {
        let form = SimpleProxyForm {
            name: "家宽住宅".to_string(),
            protocol: "socks5".to_string(),
            server: "198.51.100.10".to_string(),
            port: 10808,
            username: "resi".to_string(),
            password: "pwd".to_string(),
            tls: false,
            skip_cert_verify: false,
            udp: true,
        };
        let parsed = build_simple_proxy_yaml(&form).unwrap();
        let extracted = extract_simple_proxy(&parsed.raw_yaml).unwrap();
        assert_eq!(extracted, form);
    }

    #[test]
    fn detects_self_and_multihop_cycles_and_missing_dialers() {
        let self_cycle = vec![make_node(
            "cn1",
            "节点A",
            "1.1.1.1",
            DialerTarget::CustomNode {
                id: "cn1".to_string(),
            },
        )];
        let err = validate_dialer_cycles(&self_cycle).unwrap_err();
        assert!(err.contains("节点A"));

        let multi_cycle = vec![
            make_node(
                "cn1",
                "节点A",
                "1.1.1.1",
                DialerTarget::CustomNode {
                    id: "cn2".to_string(),
                },
            ),
            make_node(
                "cn2",
                "节点B",
                "2.2.2.2",
                DialerTarget::CustomNode {
                    id: "cn3".to_string(),
                },
            ),
            make_node(
                "cn3",
                "节点C",
                "3.3.3.3",
                DialerTarget::CustomNode {
                    id: "cn1".to_string(),
                },
            ),
        ];
        let err = validate_dialer_cycles(&multi_cycle).unwrap_err();
        assert!(err.contains("节点A") && err.contains("节点B") && err.contains("节点C"));

        // Missing fixed dialer & disabled custom dialer must be flagged, never degraded to direct.
        let mut disabled_mid = make_node("cn1", "中转1", "1.1.1.1", DialerTarget::Direct);
        disabled_mid.enabled = false;
        let nodes = vec![
            disabled_mid,
            make_node(
                "cn2",
                "落地A",
                "2.2.2.2",
                DialerTarget::CustomNode {
                    id: "cn1".to_string(),
                },
            ),
            make_node(
                "cn3",
                "落地B",
                "3.3.3.3",
                DialerTarget::FixedProxy {
                    name: "不存在的机场节点".to_string(),
                },
            ),
        ];
        let ctx = DialerContext {
            primary_group: Some("节点选择".to_string()),
            available_targets: ["香港 01".to_string(), "节点选择".to_string()]
                .into_iter()
                .collect(),
            is_standalone: false,
            has_proxy_providers: false,
        };
        let report = validate_dialer_graph(&nodes, &ctx);
        assert!(!report.valid);
        assert_eq!(report.missing_dialers.len(), 2);
        assert!(report.missing_dialers[0].message.contains("未降级为直连"));
    }

    #[test]
    fn overlay_is_strict_noop_when_disabled_or_no_enabled_nodes() {
        let base = sample_subscription_yaml();
        let mut state = CustomNodesState::default();
        state.overlay_enabled = false;
        state
            .nodes
            .push(make_node("cn1", "美国落地", "8.8.8.8", DialerTarget::Direct));

        let res = inject_overlay(base, &state).unwrap();
        assert_eq!(res.yaml, base);
        assert_eq!(res.injected_count, 0);

        state.overlay_enabled = true;
        state.nodes[0].enabled = false;
        let res2 = inject_overlay(base, &state).unwrap();
        assert_eq!(res2.yaml, base);
        assert_eq!(res2.injected_count, 0);
    }

    #[test]
    fn overlay_injects_collision_safe_nodes_chains_and_priority_landing_rules() {
        let base = sample_subscription_yaml();
        let mut state = CustomNodesState::default();
        // Name "美国落地" collides with subscription proxy "美国落地".
        state.nodes.push(make_node(
            "cn1",
            "美国落地",
            "8.8.4.4",
            DialerTarget::ProfileGroup { group: None },
        ));
        // Second node chains through cn1 (must rewrite dialer-proxy to renamed "美国落地 · 自建").
        state.nodes.push(make_node(
            "cn2",
            "二跳家宽",
            "9.9.9.9",
            DialerTarget::CustomNode {
                id: "cn1".to_string(),
            },
        ));
        state.rules.push(LandingRule {
            id: "lr1".to_string(),
            enabled: true,
            rule: LandingRuleKind::Preset {
                id: "ai".to_string(),
            },
            target: LandingRuleTarget::CustomGroup,
        });
        state.rules.push(LandingRule {
            id: "lr2".to_string(),
            enabled: true,
            rule: LandingRuleKind::Domain {
                pattern: "https://sub.MyCorp.com/login".to_string(),
            },
            target: LandingRuleTarget::CustomNode {
                id: "cn2".to_string(),
            },
        });
        state.rules.push(LandingRule {
            id: "lr3".to_string(),
            enabled: true,
            rule: LandingRuleKind::Domain {
                pattern: "=exact.example.org".to_string(),
            },
            target: LandingRuleTarget::CustomGroup,
        });

        let res = inject_overlay(base, &state).unwrap();
        assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
        assert_eq!(res.injected_count, 2);
        assert!(res.injected_rule_count >= 22);

        let doc: Value = serde_yaml::from_str(&res.yaml).unwrap();
        let root = doc.as_mapping().unwrap();

        // Check proxies & rewritten dialer-proxy.
        let proxies = root
            .get(Value::String("proxies".to_string()))
            .unwrap()
            .as_sequence()
            .unwrap();
        let cn1 = proxies
            .iter()
            .find(|p| p.as_mapping().and_then(|m| map_str(m, "name")) == Some("美国落地 · 自建"))
            .unwrap()
            .as_mapping()
            .unwrap();
        assert_eq!(map_str(cn1, "dialer-proxy"), Some(CHAIN_RELAY_GROUP_NAME));

        let cn2 = proxies
            .iter()
            .find(|p| p.as_mapping().and_then(|m| map_str(m, "name")) == Some("二跳家宽"))
            .unwrap()
            .as_mapping()
            .unwrap();
        assert_eq!(map_str(cn2, "dialer-proxy"), Some("美国落地 · 自建"));

        // Check landing group is created and exposed in primary select group, while
        // dedicated `链式前置` group clones original members WITHOUT `自建落地` (cycle-free).
        let groups = root
            .get(Value::String("proxy-groups".to_string()))
            .unwrap()
            .as_sequence()
            .unwrap();
        let primary = groups
            .iter()
            .find(|g| g.as_mapping().and_then(|m| map_str(m, "name")) == Some("节点选择"))
            .unwrap()
            .as_mapping()
            .unwrap();
        let primary_members: Vec<&str> = primary
            .get(Value::String("proxies".to_string()))
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(primary_members.contains(&LANDING_GROUP_NAME));

        let relay = groups
            .iter()
            .find(|g| g.as_mapping().and_then(|m| map_str(m, "name")) == Some(CHAIN_RELAY_GROUP_NAME))
            .unwrap()
            .as_mapping()
            .unwrap();
        let relay_members: Vec<&str> = relay
            .get(Value::String("proxies".to_string()))
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(relay_members, vec!["自动选择", "香港 01", "美国落地"]);
        assert!(!relay_members.contains(&LANDING_GROUP_NAME));

        // Check rule priority ordering: private/LAN first -> landing rules -> CN -> MATCH.
        let rules: Vec<&str> = root
            .get(Value::String("rules".to_string()))
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(rules[0], "GEOIP,private,DIRECT,no-resolve");
        assert_eq!(rules[1], "DOMAIN-SUFFIX,local,DIRECT");
        assert_eq!(rules[2], "DOMAIN-SUFFIX,openai.com,自建落地");
        let corp_pos = rules
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,sub.mycorp.com,二跳家宽")
            .unwrap();
        let exact_pos = rules
            .iter()
            .position(|r| *r == "DOMAIN,exact.example.org,自建落地")
            .unwrap();
        let cn_pos = rules
            .iter()
            .position(|r| *r == "GEOSITE,cn,DIRECT")
            .unwrap();
        assert!(corp_pos > 1 && corp_pos < cn_pos);
        assert!(exact_pos > 1 && exact_pos < cn_pos);
    }

    #[test]
    fn standalone_generator_refuses_empty_and_builds_complete_config() {
        let empty_state = CustomNodesState::default();
        let err = generate_standalone_yaml(&empty_state).unwrap_err();
        assert!(err.contains("还没有启用的自建节点"));

        let mut state = CustomNodesState::default();
        state
            .nodes
            .push(make_node("cn1", "日本直连", "1.1.1.1", DialerTarget::Direct));
        state.nodes.push(make_node(
            "cn2",
            "美国落地",
            "2.2.2.2",
            DialerTarget::CustomNode {
                id: "cn1".to_string(),
            },
        ));
        state.rules.push(LandingRule {
            id: "lr1".to_string(),
            enabled: true,
            rule: LandingRuleKind::Preset {
                id: "ai".to_string(),
            },
            target: LandingRuleTarget::CustomNode {
                id: "cn2".to_string(),
            },
        });

        let res = generate_standalone_yaml(&state).unwrap();
        assert!(res.warnings.is_empty());
        assert_eq!(res.node_count, 2);
        assert!(res.rule_count >= 20);

        let doc: Value = serde_yaml::from_str(&res.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        assert_eq!(map_u16(root, "mixed-port"), Some(7890));
        assert!(root.contains_key(Value::String("dns".to_string())));

        let rules: Vec<&str> = root
            .get(Value::String("rules".to_string()))
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(rules.first().copied(), Some("GEOIP,private,DIRECT,no-resolve"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,openai.com,美国落地"));
        assert!(rules.contains(&"GEOSITE,cn,DIRECT"));
        assert!(rules.contains(&"GEOIP,cn,DIRECT,no-resolve"));
        assert_eq!(rules.last().copied(), Some("MATCH,节点选择"));
    }

    #[test]
    fn domain_normalization_rejects_invalid_tokens() {
        assert_eq!(
            normalize_domain_pattern(" .OpenAI.com ").unwrap(),
            (false, "openai.com".to_string())
        );
        assert_eq!(
            normalize_domain_pattern("=api.openai.com").unwrap(),
            (true, "api.openai.com".to_string())
        );
        assert!(normalize_domain_pattern("not a domain").is_err());
        assert!(normalize_domain_pattern("localhost").is_err());
    }

    #[test]
    fn overlay_and_standalone_never_degrade_missing_dialer_to_direct() {
        let base = sample_subscription_yaml();
        let mut state = CustomNodesState::default();
        state.nodes.push(make_node(
            "cn1",
            "孤立落地",
            "4.4.4.4",
            DialerTarget::FixedProxy {
                name: "不存在的节点".to_string(),
            },
        ));

        let overlay = inject_overlay(base, &state).unwrap();
        assert_eq!(overlay.injected_count, 0);
        assert_eq!(overlay.yaml, base);
        assert_eq!(overlay.warnings.len(), 1);
        assert_eq!(overlay.warnings[0].code, "missing_dialer");

        // Standalone mode rejects ProfileGroup dialer rather than degrading to direct.
        let mut standalone_state = CustomNodesState::default();
        standalone_state.nodes.push(make_node(
            "cn1",
            "仅订阅中转",
            "5.5.5.5",
            DialerTarget::ProfileGroup { group: None },
        ));
        let err = generate_standalone_yaml(&standalone_state).unwrap_err();
        assert!(err.contains("纯自建模式"));
    }

    #[test]
    fn overlay_rejects_cycles_and_warns_on_missing_rule_target() {
        let base = sample_subscription_yaml();
        let mut cycle_state = CustomNodesState::default();
        cycle_state.nodes.push(make_node(
            "cn1",
            "环A",
            "1.1.1.1",
            DialerTarget::CustomNode {
                id: "cn2".to_string(),
            },
        ));
        cycle_state.nodes.push(make_node(
            "cn2",
            "环B",
            "2.2.2.2",
            DialerTarget::CustomNode {
                id: "cn1".to_string(),
            },
        ));
        let err = inject_overlay(base, &cycle_state).unwrap_err();
        assert!(err.contains("循环引用"));

        let mut rule_state = CustomNodesState::default();
        rule_state
            .nodes
            .push(make_node("cn1", "正常落地", "3.3.3.3", DialerTarget::Direct));
        rule_state.rules.push(LandingRule {
            id: "lr1".to_string(),
            enabled: true,
            rule: LandingRuleKind::Domain {
                pattern: "example.com".to_string(),
            },
            target: LandingRuleTarget::CustomNode {
                id: "cn999".to_string(),
            },
        });
        let res = inject_overlay(base, &rule_state).unwrap();
        assert_eq!(res.injected_count, 1);
        assert_eq!(res.injected_rule_count, 0);
        assert_eq!(res.warnings.len(), 1);
        assert_eq!(res.warnings[0].code, "missing_rule_target");
    }

    #[test]
    fn detects_nodes_input_vs_subscription_url_and_validates_raw_yaml() {
        assert!(!looks_like_nodes_input("https://sub.example.com/clash?token=abc"));
        assert!(looks_like_nodes_input("anytls://pw@host.example.com:443#Node"));
        assert!(looks_like_nodes_input("type: wireguard\nserver: 1.2.3.4\nport: 51820"));

        let validated = validate_raw_node_yaml(
            "type: anytls\nserver: a.example.com\nport: 443\npassword: pw\ndialer-proxy: old",
            Some("重命名节点"),
        )
        .unwrap();
        assert_eq!(validated.name, "重命名节点");
        assert!(!validated.raw_yaml.contains("dialer-proxy"));

        let mut st = CustomNodesState::default();
        assert_eq!(st.alloc_node_id(), "cn1");
        assert_eq!(st.alloc_rule_id(), "lr1");
        assert_eq!(CUSTOM_PROFILE_ID, "__custom__");
    }

    #[test]
    fn invalid_yaml_snippet_returns_yaml_syntax_error_instead_of_uri_fallback() {
        let broken_yaml = "name: broken\ntype: anytls\nserver: [unclosed\nport: 443";
        let res = parse_nodes_input(broken_yaml, &[]);
        assert!(res.parsed.is_empty());
        assert_eq!(res.errors.len(), 1);
        assert!(
            res.errors[0].reason.contains("YAML 语法错误"),
            "unexpected reason: {}",
            res.errors[0].reason
        );
    }

    #[test]
    fn ss_parser_preserves_slash_in_standard_base64_credentials() {
        // Choose a password whose standard Base64 encoding contains '/'.
        // "aes-256-gcm:???" -> "YWVzLTI1Ni1nY206Pz8/" (contains '/')
        let sip002_cred = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:???");
        assert!(sip002_cred.contains('/'));
        let sip002_uri = format!("ss://{sip002_cred}@ss-slash.example.com:8388/#Slash%20SIP002");

        let legacy_payload =
            base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:???@ss-legacy.example.com:8389");
        assert!(legacy_payload.contains('/'));
        let legacy_uri = format!("ss://{legacy_payload}#Slash%20Legacy");

        let res = parse_nodes_input(&format!("{sip002_uri}\n{legacy_uri}"), &[]);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        assert_eq!(res.parsed.len(), 2);
        assert_eq!(res.parsed[0].name, "Slash SIP002");
        assert_eq!(res.parsed[0].server, "ss-slash.example.com");
        assert_eq!(res.parsed[0].port, 8388);
        assert_eq!(res.parsed[1].name, "Slash Legacy");
        assert_eq!(res.parsed[1].server, "ss-legacy.example.com");
        assert_eq!(res.parsed[1].port, 8389);
    }

    #[test]
    fn fixed_proxy_does_not_match_skipped_custom_node_in_standalone() {
        let mut state = CustomNodesState::default();
        // Node A is skipped in standalone mode because it uses ProfileGroup.
        state.nodes.push(make_node(
            "cn1",
            "节点A",
            "1.1.1.1",
            DialerTarget::ProfileGroup { group: None },
        ));
        // Node B tries to reference "节点A" via FixedProxy — must also be flagged, never emitted dangling.
        state.nodes.push(make_node(
            "cn2",
            "节点B",
            "2.2.2.2",
            DialerTarget::FixedProxy {
                name: "节点A".to_string(),
            },
        ));
        let err = generate_standalone_yaml(&state).unwrap_err();
        assert!(err.contains("无法生成纯自建配置"));
    }

    #[test]
    fn socks5_simple_form_preserves_udp_false_on_roundtrip() {
        let form = SimpleProxyForm {
            name: "无UDP住宅".to_string(),
            protocol: "socks5".to_string(),
            server: "198.51.100.20".to_string(),
            port: 1080,
            username: "u".to_string(),
            password: "p".to_string(),
            tls: false,
            skip_cert_verify: false,
            udp: false,
        };
        let parsed = build_simple_proxy_yaml(&form).unwrap();
        let extracted = extract_simple_proxy(&parsed.raw_yaml).unwrap();
        assert_eq!(extracted, form);
        assert!(!extracted.udp);
    }

    #[test]
    fn anytls_chain_overlay_excludes_custom_nodes_from_include_all_and_prevents_transitive_loops() {
        let uri = "anytls://example-password@192.0.2.10:8443?security=tls&sni=relay.example.invalid&insecure=1&type=tcp#🇭🇰香港-Example";
        let parsed = parse_nodes_input(uri, &[]);
        assert!(parsed.errors.is_empty(), "errors: {:?}", parsed.errors);
        assert_eq!(parsed.parsed.len(), 1);
        let item = &parsed.parsed[0];
        assert_eq!(item.name, "🇭🇰香港-Example");
        assert_eq!(item.protocol, "anytls");
        assert_eq!(item.server, "192.0.2.10");
        assert_eq!(item.port, 8443);

        let base = r#"
mixed-port: 7890
mode: rule
proxies:
  - { name: 机场香港 01, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: pw }
proxy-groups:
  - name: 节点选择
    type: select
    include-all: true
    proxies: [自动选择, 香港节点]
  - name: 自动选择
    type: url-test
    include-all: true
    url: http://www.gstatic.com/generate_204
    interval: 300
  - name: 香港节点
    type: url-test
    include-all-proxies: true
    filter: 香港|HK
    exclude-filter: 剩余流量
    url: http://www.gstatic.com/generate_204
    interval: 300
  - name: 中间分流
    type: select
    proxies: [节点选择, DIRECT]
  - name: 兜底分流
    type: select
    proxies: [中间分流, DIRECT]
rules:
  - MATCH,节点选择
"#;

        let mut state = CustomNodesState::default();
        state.nodes.push(CustomNode {
            id: "cn1".to_string(),
            name: item.name.clone(),
            enabled: true,
            note: String::new(),
            protocol: item.protocol.clone(),
            raw_yaml: item.raw_yaml.clone(),
            dialer: DialerTarget::ProfileGroup { group: None },
        });
        state.nodes.push(CustomNode {
            id: "cn2".to_string(),
            name: "二次链式".to_string(),
            enabled: true,
            note: String::new(),
            protocol: item.protocol.clone(),
            raw_yaml: item.raw_yaml.clone(),
            dialer: DialerTarget::ProfileGroup {
                group: Some("兜底分流".to_string()),
            },
        });

        let res = inject_overlay(base, &state).unwrap();
        assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
        assert_eq!(res.injected_count, 2);

        let doc: Value = serde_yaml::from_str(&res.yaml).unwrap();
        let root = doc.as_mapping().unwrap();
        let proxies = root
            .get(Value::String("proxies".into()))
            .unwrap()
            .as_sequence()
            .unwrap();
        let anytls_proxy = proxies
            .iter()
            .find(|p| p.as_mapping().and_then(|m| map_str(m, "name")) == Some("🇭🇰香港-Example"))
            .unwrap()
            .as_mapping()
            .unwrap();
        assert_eq!(map_str(anytls_proxy, "type"), Some("anytls"));
        assert_eq!(map_str(anytls_proxy, "sni"), Some("relay.example.invalid"));
        assert_eq!(map_bool(anytls_proxy, "skip-cert-verify"), Some(true));
        assert_eq!(map_str(anytls_proxy, "dialer-proxy"), Some(CHAIN_RELAY_GROUP_NAME));

        let groups = root
            .get(Value::String("proxy-groups".into()))
            .unwrap()
            .as_sequence()
            .unwrap();
        for gname in ["节点选择", "自动选择", "香港节点", CHAIN_RELAY_GROUP_NAME] {
            let gmap = groups
                .iter()
                .find(|g| g.as_mapping().and_then(|m| map_str(m, "name")) == Some(gname))
                .unwrap_or_else(|| panic!("missing group {gname}"))
                .as_mapping()
                .unwrap();
            let ef = map_str(gmap, "exclude-filter").unwrap_or("");
            assert!(
                ef.contains("🇭🇰香港-Example"),
                "group {gname} should exclude injected custom node, got exclude-filter={ef:?}"
            );
            if gname == "香港节点" {
                assert!(ef.contains("剩余流量"), "must preserve existing exclude-filter");
            }
        }

        // Transitive cycle group `兜底分流` must be cloned with `节点选择` rewritten to `链式前置`.
        let cn2_proxy = proxies
            .iter()
            .find(|p| p.as_mapping().and_then(|m| map_str(m, "name")) == Some("二次链式"))
            .unwrap()
            .as_mapping()
            .unwrap();
        let cn2_dialer = map_str(cn2_proxy, "dialer-proxy").unwrap();
        assert_ne!(cn2_dialer, "兜底分流");
        let fallback_relay = groups
            .iter()
            .find(|g| g.as_mapping().and_then(|m| map_str(m, "name")) == Some(cn2_dialer))
            .unwrap()
            .as_mapping()
            .unwrap();
        let members: Vec<&str> = fallback_relay
            .get(Value::String("proxies".into()))
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(members, ["中间分流 · 前置", "DIRECT"]);
        let middle = groups.iter().find(|g| g["name"].as_str() == Some("中间分流 · 前置")).unwrap();
        assert_eq!(middle["proxies"][0].as_str(), Some(CHAIN_RELAY_GROUP_NAME));
        assert_eq!(middle["proxies"][1].as_str(), Some("DIRECT"));
    }

    #[test]
    fn runtime_name_resolvers_match_overlay_and_standalone_yaml_and_export_share() {
        let parsed = parse_nodes_input(
            "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?security=tls&sni=vless.example.com#香港 01\n\
             socks5://user:pass@socks.example.com:1080#节点选择",
            &[],
        );
        assert_eq!(parsed.parsed.len(), 2);

        let mut state = CustomNodesState::default();
        let id1 = state.alloc_node_id();
        let id2 = state.alloc_node_id();
        let id3 = state.alloc_node_id();
        state.nodes.push(CustomNode {
            id: id1.clone(),
            name: parsed.parsed[0].name.clone(),
            enabled: true,
            protocol: parsed.parsed[0].protocol.clone(),
            raw_yaml: parsed.parsed[0].raw_yaml.clone(),
            ..Default::default()
        });
        state.nodes.push(CustomNode {
            id: id2.clone(),
            name: parsed.parsed[1].name.clone(),
            enabled: true,
            protocol: parsed.parsed[1].protocol.clone(),
            raw_yaml: parsed.parsed[1].raw_yaml.clone(),
            ..Default::default()
        });
        state.nodes.push(CustomNode {
            id: id3.clone(),
            name: "WG".to_string(),
            enabled: false,
            protocol: "wireguard".to_string(),
            raw_yaml: "name: WG\ntype: wireguard\nserver: wg.example.com\nport: 51820\n".to_string(),
            ..Default::default()
        });

        // Overlay mode: collisions with subscription node `香港 01` and group `节点选择` get ` · 自建`.
        let overlay_names = resolve_overlay_runtime_names(sample_subscription_yaml(), &state).unwrap();
        let overlay = inject_overlay(sample_subscription_yaml(), &state).unwrap();
        let overlay_doc: Value = serde_yaml::from_str(&overlay.yaml).unwrap();
        let overlay_proxy_names: Vec<String> = overlay_doc["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|p| p["name"].as_str().map(str::to_string))
            .collect();
        assert_eq!(overlay_names.get(&id1).map(String::as_str), Some("香港 01 · 自建"));
        assert_eq!(overlay_names.get(&id2).map(String::as_str), Some("节点选择 · 自建"));
        assert!(!overlay_names.contains_key(&id3));
        assert!(overlay_proxy_names.contains(&overlay_names[&id1]));
        assert!(overlay_proxy_names.contains(&overlay_names[&id2]));

        // Standalone mode: `节点选择` collides with STANDALONE_SELECT_GROUP -> `节点选择 (2)`.
        let standalone_names = resolve_standalone_runtime_names(&state).unwrap();
        let standalone = generate_standalone_yaml(&state).unwrap();
        let standalone_doc: Value = serde_yaml::from_str(&standalone.yaml).unwrap();
        let standalone_proxy_names: Vec<String> = standalone_doc["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|p| p["name"].as_str().map(str::to_string))
            .collect();
        assert_eq!(standalone_names.get(&id1).map(String::as_str), Some("香港 01"));
        assert_eq!(standalone_names.get(&id2).map(String::as_str), Some("节点选择 (2)"));
        assert!(standalone_proxy_names.contains(&standalone_names[&id1]));
        assert!(standalone_proxy_names.contains(&standalone_names[&id2]));

        // Export share: supported protocol round-trips, unsupported wireguard degrades cleanly.
        let vless_share = export_node_share(&state.nodes[0]);
        assert!(vless_share.reason.is_none());
        let uri = vless_share.uri.expect("vless should produce URI");
        assert!(uri.starts_with("vless://"));
        let reparsed = parse_nodes_input(&uri, &[]);
        assert_eq!(reparsed.parsed.len(), 1);
        assert_eq!(reparsed.parsed[0].server, "vless.example.com");

        let wg_share = export_node_share(&state.nodes[2]);
        assert!(wg_share.uri.is_none());
        assert!(wg_share.reason.is_some());
        assert!(wg_share.yaml.contains("wireguard"));
        assert!(!wg_share.has_secret);
    }

    #[test]
    fn tailscale_share_and_parse_errors_never_leak_auth_key() {
        let ts_node = CustomNode {
            id: "cn-ts".into(),
            name: "Office".into(),
            protocol: "tailscale".into(),
            raw_yaml: "name: Office\ntype: tailscale\ncontrol-url: https://hs.example.com\nauth-key: tskey-auth-kSecret999-xyz\naccept-routes: true".into(),
            enabled: true,
            note: String::new(),
            dialer: DialerTarget::Direct,
        };
        let share = export_node_share(&ts_node);
        assert!(share.has_secret);
        assert!(share.uri.is_none());
        assert!(!share.yaml.contains("tskey-auth-kSecret999-xyz"), "{}", share.yaml);
        assert!(share.yaml.contains("••••"), "{}", share.yaml);
        assert!(share.yaml.contains("https://hs.example.com"), "{}", share.yaml);

        let headscale_node = CustomNode {
            id: "cn-hs".into(),
            name: "Headscale".into(),
            protocol: "tailscale".into(),
            raw_yaml: "name: Headscale\ntype: tailscale\nauth_key: preauth-headscale-secret-42".into(),
            enabled: true,
            note: String::new(),
            dialer: DialerTarget::Direct,
        };
        let hs_share = export_node_share(&headscale_node);
        assert!(hs_share.has_secret);
        assert!(!hs_share.yaml.contains("preauth-headscale-secret-42"), "{}", hs_share.yaml);
        assert!(hs_share.yaml.contains("••••"), "{}", hs_share.yaml);

        let no_key_node = CustomNode {
            id: "cn-ts-browser".into(),
            name: "Browser".into(),
            protocol: "tailscale".into(),
            raw_yaml: "name: Browser\ntype: tailscale\nhostname: laptop".into(),
            enabled: true,
            note: String::new(),
            dialer: DialerTarget::Direct,
        };
        let no_key_share = export_node_share(&no_key_node);
        assert!(!no_key_share.has_secret);

        let broken_yaml_node = CustomNode {
            id: "cn-ts-broken".into(),
            name: "Broken".into(),
            protocol: "tailscale".into(),
            raw_yaml: "type: tailscale\nauth-key: tskey-auth-broken-123\n  bad: [unclosed".into(),
            enabled: true,
            note: String::new(),
            dialer: DialerTarget::Direct,
        };
        let broken_share = export_node_share(&broken_yaml_node);
        assert!(broken_share.has_secret);
        assert!(!broken_share.yaml.contains("tskey-auth-broken-123"), "{}", broken_share.yaml);

        // Malformed YAML parse errors must redact both tskey- and auth-key values.
        let bad_import = "type: tailscale\nauth-key: tskey-auth-leaktest-777\n\t: [unclosed";
        let res = parse_nodes_input(bad_import, &[]);
        assert!(res.parsed.is_empty());
        assert!(!res.errors.is_empty());
        for err in &res.errors {
            assert!(!err.source.contains("tskey-auth-leaktest-777"), "{}", err.source);
            assert!(!err.reason.contains("tskey-auth-leaktest-777"), "{}", err.reason);
        }
        let err = validate_raw_node_yaml(
            "type: tailscale\nauth_key: my-secret-preauth\n  broken: [",
            None,
        )
        .unwrap_err();
        assert!(!err.contains("my-secret-preauth"), "{err}");

        // Quoted JSON/YAML keys with non-`tskey-` Headscale preauth keys must also be redacted.
        let json_like = r#"{"type": "tailscale", "auth-key": "preauth-headscale-quoted-99"}"#;
        let redacted_json = redact_auth_key_text(json_like);
        assert!(!redacted_json.contains("preauth-headscale-quoted-99"), "{redacted_json}");
        assert!(redacted_json.contains("••••"), "{redacted_json}");

        let single_quoted = "type: tailscale\n'auth_key': 'headscale-single-quoted-secret'";
        let redacted_sq = redact_auth_key_text(single_quoted);
        assert!(!redacted_sq.contains("headscale-single-quoted-secret"), "{redacted_sq}");
        assert!(redacted_sq.contains("••••"), "{redacted_sq}");

        let escaped_quoted = r#"bad payload \"auth-key\": \"escaped-preauth-secret\" failed"#;
        let redacted_esc = redact_auth_key_text(escaped_quoted);
        assert!(!redacted_esc.contains("escaped-preauth-secret"), "{redacted_esc}");
        assert!(redacted_esc.contains("••••"), "{redacted_esc}");

        let broken_quoted_node = CustomNode {
            id: "cn-ts-broken-quoted".into(),
            name: "BrokenQuoted".into(),
            protocol: "tailscale".into(),
            raw_yaml: "type: tailscale\n\"auth-key\": \"preauth-broken-quoted-secret\"\n  bad: [unclosed".into(),
            enabled: true,
            note: String::new(),
            dialer: DialerTarget::Direct,
        };
        let broken_quoted_share = export_node_share(&broken_quoted_node);
        assert!(broken_quoted_share.has_secret);
        assert!(!broken_quoted_share.yaml.contains("preauth-broken-quoted-secret"), "{}", broken_quoted_share.yaml);
        assert!(broken_quoted_share.yaml.contains("••••"), "{}", broken_quoted_share.yaml);

        let quoted_err = validate_raw_node_yaml(
            "type: tailscale\n\"auth-key\": \"preauth-err-secret\"\n  broken: [",
            None,
        )
        .unwrap_err();
        assert!(!quoted_err.contains("preauth-err-secret"), "{quoted_err}");

        // Valid YAML with commented secrets must never leak comments during share export.
        let commented_secret_node = CustomNode {
            id: "cn-ts-comment".into(),
            name: "CommentSecret".into(),
            protocol: "tailscale".into(),
            raw_yaml: "# auth-key: tskey-auth-comment-leak-123\n# \"auth_key\": \"preauth-comment-456\"\nname: CommentSecret\ntype: tailscale\nhostname: laptop".into(),
            enabled: true,
            note: String::new(),
            dialer: DialerTarget::Direct,
        };
        let commented_share = export_node_share(&commented_secret_node);
        assert!(commented_share.has_secret);
        assert!(!commented_share.yaml.contains("tskey-auth-comment-leak-123"), "{}", commented_share.yaml);
        assert!(!commented_share.yaml.contains("preauth-comment-456"), "{}", commented_share.yaml);

        // Empty or null auth-key fields are not falsely flagged as secrets.
        let empty_key_node = CustomNode {
            id: "cn-ts-empty".into(),
            name: "EmptyKey".into(),
            protocol: "tailscale".into(),
            raw_yaml: "name: EmptyKey\ntype: tailscale\nauth-key: \"\"".into(),
            enabled: true,
            note: String::new(),
            dialer: DialerTarget::Direct,
        };
        let empty_share = export_node_share(&empty_key_node);
        assert!(!empty_share.has_secret);
    }

    #[test]
    fn reorder_nodes_reorders_preserves_unmentioned_and_rejects_invalid() {
        let mut state = CustomNodesState::default();
        for name in ["A", "B", "C"] {
            let id = state.alloc_node_id();
            state.nodes.push(CustomNode {
                id,
                name: name.to_string(),
                ..Default::default()
            });
        }
        state.reorder_nodes(&["cn3".into(), "cn1".into()]).unwrap();
        let ids: Vec<&str> = state.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, ["cn3", "cn1", "cn2"]);

        assert!(state.reorder_nodes(&["cn1".into(), "cn1".into()]).is_err());
        assert!(state.reorder_nodes(&["cn999".into()]).is_err());
    }
}
