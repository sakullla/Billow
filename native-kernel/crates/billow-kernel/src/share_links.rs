//! Convert proxy share links into node mappings for the kernel and UI.

use std::collections::BTreeMap;

use base64::Engine;
use serde_yaml::{Mapping, Value};

#[path = "share_links/xhttp.rs"]
mod xhttp;

pub(crate) fn parse_uri(uri: &str) -> Result<Mapping, String> {
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or_else(|| "缺少协议头（如 vless://、anytls://、socks5://）".to_string())?;
    let scheme = scheme.trim().to_ascii_lowercase();
    match scheme.as_str() {
        "vless" => parse_vless(rest),
        "vmess" => parse_vmess(rest),
        "trojan" => parse_trojan(rest),
        "ss" => parse_ss(rest),
        "hysteria" => parse_hysteria(rest),
        "hysteria2" | "hy2" => parse_hysteria2(rest),
        "tuic" => parse_tuic(rest),
        "anytls" => parse_anytls(rest),
        "socks5" | "socks5h" | "socks" => parse_socks5(rest),
        "http" => parse_http(rest, false),
        "https" => parse_http(rest, true),
        other => Err(format!("暂不支持的节点协议：{other}://")),
    }
}

struct UriParts {
    userinfo: Option<String>,
    host: String,
    port: u16,
    query: BTreeMap<String, String>,
    fragment: Option<String>,
}

fn split_standard_uri(rest: &str, default_port: Option<u16>) -> Result<UriParts, String> {
    let (before_frag, fragment) = match rest.split_once('#') {
        Some((left, frag)) => (left, Some(percent_decode(frag))),
        None => (rest, None),
    };
    let (authority_and_path, query_str) = match before_frag.split_once('?') {
        Some((left, q)) => (left, Some(q)),
        None => (before_frag, None),
    };
    let authority = authority_and_path
        .split_once('/')
        .map(|(auth, _)| auth)
        .unwrap_or(authority_and_path);

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u.to_string()), hp),
        None => (None, authority),
    };

    let (host, port) = parse_host_port(hostport, default_port)?;
    let query = query_str.map(parse_query_params).unwrap_or_default();

    Ok(UriParts {
        userinfo,
        host,
        port,
        query,
        fragment,
    })
}

fn parse_host_port(hostport: &str, default_port: Option<u16>) -> Result<(String, u16), String> {
    let hostport = hostport.trim();
    if hostport.is_empty() {
        return Err("缺少服务器地址".to_string());
    }
    if let Some(stripped) = hostport.strip_prefix('[') {
        let (host, after) = stripped
            .split_once(']')
            .ok_or_else(|| "IPv6 地址缺少右括号".to_string())?;
        let port = if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str)?
        } else if let Some(dp) = default_port {
            dp
        } else {
            return Err("缺少端口号".to_string());
        };
        if host.trim().is_empty() {
            return Err("服务器地址不能为空".to_string());
        }
        return Ok((host.trim().to_string(), port));
    }

    match hostport.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            let host = host.trim();
            if host.is_empty() {
                return Err("服务器地址不能为空".to_string());
            }
            let port = parse_port(port_str)?;
            Ok((host.to_string(), port))
        }
        _ => {
            if let Some(dp) = default_port {
                Ok((hostport.to_string(), dp))
            } else {
                Err("缺少端口号或格式错误".to_string())
            }
        }
    }
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| format!("端口号无效：{raw}"))?;
    if port == 0 {
        return Err("端口号不能为 0".to_string());
    }
    Ok(port)
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        if !key.is_empty() {
            map.insert(key, value);
        }
    }
    map
}

fn query_get<'a>(query: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(val) = query.get(*key) {
            if !val.trim().is_empty() {
                return Some(val.trim());
            }
        }
    }
    None
}

fn query_bool(query: &BTreeMap<String, String>, keys: &[&str]) -> Option<bool> {
    query_get(query, keys).and_then(|v| match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    })
}

fn parse_alpn_list(raw: &str) -> Vec<Value> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .collect()
}

fn default_node_name(fragment: Option<String>, host: &str, port: u16) -> String {
    fragment
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"))
}

fn parse_vless(rest: &str) -> Result<Mapping, String> {
    parse_v_share_link(rest, "vless")
}

fn reality_link_options(query: &BTreeMap<String, String>) -> Result<Option<Mapping>, String> {
    if query_get(query, &["pqv", "mldsa65Verify", "mldsa65-verify"]).is_some() {
        return Err("REALITY 链接要求 ML-DSA-65 签名验证（pqv），当前内核暂不支持".into());
    }
    let Some(public_key) = query_get(query, &["pbk", "public-key"]) else {
        if query_get(query, &["security"]).is_some_and(|value| value.eq_ignore_ascii_case("reality")) {
            return Err("REALITY 链接缺少公钥（pbk）".into());
        }
        return Ok(None);
    };
    let mut reality = Mapping::new();
    set_str(&mut reality, "public-key", public_key);
    if let Some(short_id) = query_get(query, &["sid", "short-id"]) {
        set_str(&mut reality, "short-id", short_id);
    }
    // Match Mihomo's strconv.ParseBool without trimming or folding case.
    let hybrid = match query.get("support-x25519mlkem768").map(String::as_str) {
        Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Some(true),
        Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Some(false),
        _ => None,
    };
    if let Some(enabled) = hybrid {
        set_bool(&mut reality, "support-x25519mlkem768", enabled);
    }
    Ok(Some(reality))
}

fn parse_v_share_link(rest: &str, protocol: &str) -> Result<Mapping, String> {
    let parts = split_standard_uri(rest, None)?;
    let reality = reality_link_options(&parts.query)?;
    let uuid = parts
        .userinfo
        .as_deref()
        .map(|info| percent_decode(info.split_once(':').map_or(info, |(username, _)| username)))
        .filter(|u| !u.is_empty())
        .ok_or_else(|| format!("{} 链接缺少 UUID", protocol.to_ascii_uppercase()))?;
    let name = default_node_name(parts.fragment, &parts.host, parts.port);

    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", protocol);
    set_str(&mut map, "server", &parts.host);
    set_u64(&mut map, "port", u64::from(parts.port));
    set_str(&mut map, "uuid", &uuid);
    set_bool(
        &mut map,
        "udp",
        query_bool(&parts.query, &["udp"]).unwrap_or(true),
    );

    let encryption = query_get(&parts.query, &["encryption"]);
    let packet_encoding = query_get(&parts.query, &["packetEncoding", "packet-encoding"]);
    if protocol == "vless" {
        if let Some(flow) = query_get(&parts.query, &["flow"]) {
            set_str(&mut map, "flow", flow);
        }
        if let Some(encryption) = encryption.filter(|value| !value.eq_ignore_ascii_case("none")) {
            set_str(&mut map, "encryption", encryption);
        }
        if let Some(packet_encoding) = packet_encoding {
            set_str(&mut map, "packet-encoding", packet_encoding);
        }
    } else {
        set_u64(&mut map, "alterId", 0);
        set_str(&mut map, "cipher", encryption.unwrap_or("auto"));
        match packet_encoding {
            Some("none") => {}
            Some("packet" | "packetaddr") => set_bool(&mut map, "packet-addr", true),
            _ => set_bool(&mut map, "xudp", true),
        }
    }

    let security = query_get(&parts.query, &["security"])
        .unwrap_or("")
        .to_ascii_lowercase();
    let has_reality = reality.is_some();
    if security.ends_with("tls") || has_reality {
        set_bool(&mut map, "tls", true);
    }
    if let Some(sni) = query_get(&parts.query, &["sni", "servername"]) {
        set_str(&mut map, "servername", sni);
    }
    if let Some(fp) = query_get(&parts.query, &["fp", "client-fingerprint"]) {
        set_str(&mut map, "client-fingerprint", fp);
    } else if has_reality || (protocol == "vmess" && security.ends_with("tls")) {
        set_str(&mut map, "client-fingerprint", "chrome");
    }
    if let Some(pin) = query_get(&parts.query, &["pcs", "fingerprint", "pinSHA256"]) {
        set_str(&mut map, "fingerprint", pin);
    }
    if query_bool(
        &parts.query,
        &["allowInsecure", "insecure", "skip-cert-verify"],
    ) == Some(true)
    {
        set_bool(&mut map, "skip-cert-verify", true);
    }
    if let Some(alpn) = query_get(&parts.query, &["alpn"]) {
        let list = parse_alpn_list(alpn);
        if !list.is_empty() {
            map.insert(Value::String("alpn".to_string()), Value::Sequence(list));
        }
    }
    if let Some(reality) = reality {
        map.insert(Value::String("reality-opts".into()), Value::Mapping(reality));
    }

    apply_transport_opts(&mut map, &parts.query);
    Ok(map)
}

fn parse_vmess(rest: &str) -> Result<Mapping, String> {
    let encoded = rest.trim();
    if encoded.split(['/', '?', '#']).next().is_some_and(|authority| authority.contains('@')) {
        return parse_v_share_link(encoded, "vmess");
    }
    let decoded =
        try_decode_base64_text(encoded).ok_or_else(|| "VMess 链接 Base64 解码失败".to_string())?;
    let json: serde_json::Value =
        serde_json::from_str(decoded.trim()).map_err(|_| "VMess 链接 JSON 解析失败".to_string())?;
    let obj = json
        .as_object()
        .ok_or_else(|| "VMess 链接内容必须是 JSON 对象".to_string())?;

    let server = json_str(obj, "add").ok_or_else(|| "VMess 缺少服务器地址 (add)".to_string())?;
    let port = json_u16(obj, "port").ok_or_else(|| "VMess 缺少有效端口 (port)".to_string())?;
    let uuid = json_str(obj, "id").ok_or_else(|| "VMess 缺少 UUID (id)".to_string())?;
    let name = json_str(obj, "ps")
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{server}:{port}"));
    let alter_id = json_u64(obj, "aid").unwrap_or(0);
    let cipher = json_str(obj, "scy")
        .or_else(|| json_str(obj, "cipher"))
        .unwrap_or("auto");

    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", "vmess");
    set_str(&mut map, "server", server);
    set_u64(&mut map, "port", u64::from(port));
    set_str(&mut map, "uuid", uuid);
    set_u64(&mut map, "alterId", alter_id);
    set_str(&mut map, "cipher", cipher);
    set_bool(&mut map, "udp", true);

    let tls_enabled = matches!(
        json_str(obj, "tls")
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("tls" | "1" | "true")
    );
    if tls_enabled {
        set_bool(&mut map, "tls", true);
        if let Some(sni) = json_str(obj, "sni").or_else(|| json_str(obj, "host")) {
            set_str(&mut map, "servername", sni);
        }
    }
    if let Some(fp) = json_str(obj, "fp") {
        set_str(&mut map, "client-fingerprint", fp);
    }
    if let Some(alpn) = json_str(obj, "alpn") {
        let list = parse_alpn_list(alpn);
        if !list.is_empty() {
            map.insert(Value::String("alpn".to_string()), Value::Sequence(list));
        }
    }
    if matches!(
        json_str(obj, "allowInsecure")
            .or_else(|| json_str(obj, "skip-cert-verify"))
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true")
    ) {
        set_bool(&mut map, "skip-cert-verify", true);
    }

    let mut query = BTreeMap::new();
    if let Some(net) = json_str(obj, "net") {
        query.insert("type".to_string(), net.to_string());
    }
    if let Some(host) = json_str(obj, "host") {
        query.insert("host".to_string(), host.to_string());
    }
    if let Some(path) = json_str(obj, "path") {
        query.insert("path".to_string(), path.to_string());
        query.insert("serviceName".to_string(), path.to_string());
    }
    apply_transport_opts(&mut map, &query);

    Ok(map)
}

fn parse_trojan(rest: &str) -> Result<Mapping, String> {
    let parts = split_standard_uri(rest, Some(443))?;
    let reality = reality_link_options(&parts.query)?;
    let password = parts
        .userinfo
        .map(|u| percent_decode(&u))
        .filter(|u| !u.is_empty())
        .ok_or_else(|| "Trojan 链接缺少密码".to_string())?;
    let name = default_node_name(parts.fragment, &parts.host, parts.port);

    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", "trojan");
    set_str(&mut map, "server", &parts.host);
    set_u64(&mut map, "port", u64::from(parts.port));
    set_str(&mut map, "password", &password);
    set_bool(
        &mut map,
        "udp",
        query_bool(&parts.query, &["udp"]).unwrap_or(true),
    );

    if let Some(sni) = query_get(&parts.query, &["sni", "peer", "servername"]) {
        set_str(&mut map, "sni", sni);
    }
    if let Some(fp) = query_get(&parts.query, &["fp", "client-fingerprint"]) {
        set_str(&mut map, "client-fingerprint", fp);
    } else if reality.is_some() {
        set_str(&mut map, "client-fingerprint", "chrome");
    }
    if let Some(pin) = query_get(&parts.query, &["fingerprint", "pinSHA256"]) {
        set_str(&mut map, "fingerprint", pin);
    }
    if query_bool(
        &parts.query,
        &["allowInsecure", "insecure", "skip-cert-verify"],
    ) == Some(true)
    {
        set_bool(&mut map, "skip-cert-verify", true);
    }
    if let Some(alpn) = query_get(&parts.query, &["alpn"]) {
        let list = parse_alpn_list(alpn);
        if !list.is_empty() {
            map.insert(Value::String("alpn".to_string()), Value::Sequence(list));
        }
    }
    if let Some(reality) = reality {
        map.insert(Value::String("reality-opts".into()), Value::Mapping(reality));
    }

    apply_transport_opts(&mut map, &parts.query);
    Ok(map)
}

fn parse_ss(rest: &str) -> Result<Mapping, String> {
    let (before_frag, fragment) = match rest.split_once('#') {
        Some((left, frag)) => (left, Some(percent_decode(frag))),
        None => (rest, None),
    };
    let (main_part, query_str) = match before_frag.split_once('?') {
        Some((left, q)) => (left, Some(q)),
        None => (before_frag, None),
    };
    let (method, password, host, port) =
        if let Some((userinfo, hostport_and_path)) = main_part.rsplit_once('@') {
            let hostport = hostport_and_path
                .split_once('/')
                .map(|(hp, _)| hp)
                .unwrap_or(hostport_and_path);
            let decoded_userinfo = if userinfo.contains(':') {
                percent_decode(userinfo)
            } else {
                try_decode_base64_text(userinfo)
                    .ok_or_else(|| "Shadowsocks 凭据 Base64 解码失败".to_string())?
            };
            let (method, password) = decoded_userinfo
                .split_once(':')
                .ok_or_else(|| "Shadowsocks 缺少加密方式或密码".to_string())?;
            let (host, port) = parse_host_port(hostport, None)?;
            (method.to_string(), password.to_string(), host, port)
        } else {
            let decoded = try_decode_base64_text(main_part)
                .or_else(|| {
                    let stripped = main_part.trim_end_matches('/');
                    if stripped.len() < main_part.len() {
                        try_decode_base64_text(stripped)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| "Shadowsocks 链接 Base64 解码失败".to_string())?;
            let (cred, hostport) = decoded
                .rsplit_once('@')
                .ok_or_else(|| "Shadowsocks 链接缺少服务器地址".to_string())?;
            let (method, password) = cred
                .split_once(':')
                .ok_or_else(|| "Shadowsocks 缺少加密方式或密码".to_string())?;
            let (host, port) = parse_host_port(hostport, None)?;
            (method.to_string(), password.to_string(), host, port)
        };

    if method.trim().is_empty() || password.is_empty() {
        return Err("Shadowsocks 加密方式或密码不能为空".to_string());
    }

    let name = default_node_name(fragment, &host, port);
    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", "ss");
    set_str(&mut map, "server", &host);
    set_u64(&mut map, "port", u64::from(port));
    set_str(&mut map, "cipher", method.trim());
    set_str(&mut map, "password", &password);
    set_bool(&mut map, "udp", true);

    if let Some(q) = query_str {
        let query = parse_query_params(q);
        if query_bool(&query, &["udp-over-tcp", "uot"]) == Some(true) {
            set_bool(&mut map, "udp-over-tcp", true);
            if let Some(version) = query_get(&query, &["udp-over-tcp-version"]) {
                set_str(&mut map, "udp-over-tcp-version", version);
            }
        }
        if let Some(plugin_raw) = query_get(&query, &["plugin"]) {
            let mut parts = plugin_raw.split(';');
            if let Some(plugin_name) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                let normalized = match plugin_name {
                    "obfs-local" | "simple-obfs" => "obfs",
                    other => other,
                };
                set_str(&mut map, "plugin", normalized);
                let mut opts = Mapping::new();
                for kv in parts {
                    let kv = kv.trim();
                    if kv.is_empty() {
                        continue;
                    }
                    if let Some((k, v)) = kv.split_once('=') {
                        let key = match k.trim() {
                            "obfs" => "mode",
                            "obfs-host" => "host",
                            other => other,
                        };
                        let val = v.trim();
                        if matches!(
                            key,
                            "tls" | "mux" | "skip-cert-verify" | "v2ray-http-upgrade" | "v2ray-http-upgrade-fast-open"
                        ) || normalized == "restls" && key == "force-tls12" {
                            match val.to_ascii_lowercase().as_str() {
                                "1" | "true" | "yes" => set_bool(&mut opts, key, true),
                                "0" | "false" | "no" => set_bool(&mut opts, key, false),
                                _ => set_str(&mut opts, key, val),
                            }
                        } else if key == "version" {
                            if let Ok(num) = val.parse::<u64>() {
                                set_u64(&mut opts, key, num);
                            } else {
                                set_str(&mut opts, key, val);
                            }
                        } else {
                            set_str(&mut opts, key, val);
                        }
                    } else if matches!(kv, "tls" | "mux" | "skip-cert-verify" | "v2ray-http-upgrade" | "v2ray-http-upgrade-fast-open")
                        || normalized == "restls" && kv == "force-tls12"
                    {
                        set_bool(&mut opts, kv, true);
                    }
                }
                if !opts.is_empty() {
                    map.insert(
                        Value::String("plugin-opts".to_string()),
                        Value::Mapping(opts),
                    );
                }
            }
        }
    }

    Ok(map)
}

fn parse_hysteria(rest: &str) -> Result<Mapping, String> {
    let parts = split_standard_uri(rest, None)?;
    let mut map = Mapping::new();
    let name = default_node_name(parts.fragment, &parts.host, parts.port);
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", "hysteria");
    set_str(&mut map, "server", &parts.host);
    set_u64(&mut map, "port", u64::from(parts.port));
    for (key, aliases) in [
        ("up", &["up", "upmbps"][..]),
        ("down", &["down", "downmbps"][..]),
        ("auth-str", &["auth"][..]),
        ("sni", &["peer", "sni"][..]),
        ("obfs", &["obfs"][..]),
        ("protocol", &["protocol"][..]),
    ] {
        if let Some(value) = query_get(&parts.query, aliases) {
            set_str(&mut map, key, value);
        }
    }
    if let Some(alpn) = query_get(&parts.query, &["alpn"]) {
        map.insert(
            Value::String("alpn".to_string()),
            Value::Sequence(parse_alpn_list(alpn)),
        );
    }
    if query_bool(&parts.query, &["insecure"]) == Some(true) {
        set_bool(&mut map, "skip-cert-verify", true);
    }
    Ok(map)
}

fn parse_hysteria2(rest: &str) -> Result<Mapping, String> {
    let parts = split_standard_uri(rest, Some(443))?;
    let password = parts
        .userinfo
        .map(|u| percent_decode(&u))
        .filter(|u| !u.is_empty())
        .ok_or_else(|| "Hysteria2 链接缺少密码".to_string())?;
    let name = default_node_name(parts.fragment, &parts.host, parts.port);

    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", "hysteria2");
    set_str(&mut map, "server", &parts.host);
    set_u64(&mut map, "port", u64::from(parts.port));
    set_str(&mut map, "password", &password);

    if let Some(sni) = query_get(&parts.query, &["sni", "servername"]) {
        set_str(&mut map, "sni", sni);
    }
    if query_bool(
        &parts.query,
        &["insecure", "allowInsecure", "skip-cert-verify"],
    ) == Some(true)
    {
        set_bool(&mut map, "skip-cert-verify", true);
    }
    if let Some(obfs) = query_get(&parts.query, &["obfs"]) {
        if obfs != "none" {
            set_str(&mut map, "obfs", obfs);
            if let Some(obfs_pw) = query_get(&parts.query, &["obfs-password"]) {
                set_str(&mut map, "obfs-password", obfs_pw);
            }
        }
    }
    if let Some(alpn) = query_get(&parts.query, &["alpn"]) {
        let list = parse_alpn_list(alpn);
        if !list.is_empty() {
            map.insert(Value::String("alpn".to_string()), Value::Sequence(list));
        }
    }
    if let Some(mport) = query_get(&parts.query, &["mport", "ports"]) {
        set_str(&mut map, "ports", mport);
    }
    if let Some(hop) = query_get(&parts.query, &["hop-interval", "hop_interval"]) {
        if let Ok(secs) = hop.parse::<u64>() {
            set_u64(&mut map, "hop-interval", secs);
        } else {
            set_str(&mut map, "hop-interval", hop);
        }
    }
    if let Some(pin) = query_get(&parts.query, &["pinSHA256", "fingerprint"]) {
        set_str(&mut map, "fingerprint", pin);
    }
    if let Some(up) = query_get(&parts.query, &["up"]) {
        let normalized = normalize_hy2_bandwidth(up);
        set_str(&mut map, "up", &normalized);
    }
    if let Some(down) = query_get(&parts.query, &["down"]) {
        let normalized = normalize_hy2_bandwidth(down);
        set_str(&mut map, "down", &normalized);
    }

    Ok(map)
}

fn parse_tuic(rest: &str) -> Result<Mapping, String> {
    let parts = split_standard_uri(rest, Some(443))?;
    let userinfo = parts
        .userinfo
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "TUIC 链接缺少令牌或 UUID 和密码".to_string())?;
    let name = default_node_name(parts.fragment, &parts.host, parts.port);

    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", "tuic");
    set_str(&mut map, "server", &parts.host);
    set_u64(&mut map, "port", u64::from(parts.port));
    if let Some((uuid, password)) = userinfo.split_once(':') {
        if uuid.is_empty() || password.is_empty() {
            return Err("TUIC 链接 UUID 或密码不能为空".to_string());
        }
        set_str(&mut map, "uuid", &percent_decode(uuid));
        set_str(&mut map, "password", &percent_decode(password));
    } else {
        set_str(&mut map, "token", &percent_decode(&userinfo));
    }

    if let Some(sni) = query_get(&parts.query, &["sni", "servername"]) {
        set_str(&mut map, "sni", sni);
    }
    if let Some(cc) = query_get(
        &parts.query,
        &["congestion_control", "congestion-controller"],
    ) {
        set_str(&mut map, "congestion-controller", cc);
    }
    if let Some(mode) = query_get(&parts.query, &["udp_relay_mode", "udp-relay-mode"]) {
        set_str(&mut map, "udp-relay-mode", mode);
    }
    if let Some(alpn) = query_get(&parts.query, &["alpn"]) {
        let list = parse_alpn_list(alpn);
        if !list.is_empty() {
            map.insert(Value::String("alpn".to_string()), Value::Sequence(list));
        }
    }
    if query_bool(&parts.query, &["disable_sni", "disable-sni"]) == Some(true) {
        set_bool(&mut map, "disable-sni", true);
    }
    if query_bool(&parts.query, &["reduce_rtt", "reduce-rtt"]) == Some(true) {
        set_bool(&mut map, "reduce-rtt", true);
    }
    if query_bool(
        &parts.query,
        &[
            "allow_insecure",
            "allowInsecure",
            "insecure",
            "skip-cert-verify",
        ],
    ) == Some(true)
    {
        set_bool(&mut map, "skip-cert-verify", true);
    }

    Ok(map)
}

fn parse_anytls(rest: &str) -> Result<Mapping, String> {
    let parts = split_standard_uri(rest, Some(443))?;
    if query_get(&parts.query, &["security"]).is_some_and(|value| value.eq_ignore_ascii_case("reality"))
        || query_get(&parts.query, &["pbk", "public-key"]).is_some()
    {
        return Err("AnyTLS 链接要求 REALITY，当前内核暂不支持此组合".into());
    }
    let password = parts
        .userinfo
        .as_deref()
        .map(|info| percent_decode(info.split_once(':').map_or(info, |(_, password)| password)))
        .filter(|u| !u.is_empty())
        .ok_or_else(|| "AnyTLS 链接缺少密码".to_string())?;
    let name = default_node_name(parts.fragment, &parts.host, parts.port);

    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", "anytls");
    set_str(&mut map, "server", &parts.host);
    set_u64(&mut map, "port", u64::from(parts.port));
    set_str(&mut map, "password", &password);
    set_bool(
        &mut map,
        "udp",
        query_bool(&parts.query, &["udp"]).unwrap_or(true),
    );

    if let Some(sni) = query_get(&parts.query, &["sni", "servername"]) {
        set_str(&mut map, "sni", sni);
    }
    if let Some(fp) = query_get(&parts.query, &["fp", "client-fingerprint"]) {
        set_str(&mut map, "client-fingerprint", fp);
    }
    if let Some(pin) = query_get(&parts.query, &["hpkp", "fingerprint", "pinSHA256"]) {
        set_str(&mut map, "fingerprint", pin);
    }
    if query_bool(
        &parts.query,
        &["insecure", "allowInsecure", "skip-cert-verify"],
    ) == Some(true)
    {
        set_bool(&mut map, "skip-cert-verify", true);
    }
    if let Some(alpn) = query_get(&parts.query, &["alpn"]) {
        let list = parse_alpn_list(alpn);
        if !list.is_empty() {
            map.insert(Value::String("alpn".to_string()), Value::Sequence(list));
        }
    }
    for key in [
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
    ] {
        if let Some(raw_num) = query_get(&parts.query, &[key]) {
            if let Ok(num) = raw_num.parse::<u64>() {
                set_u64(&mut map, key, num);
            }
        }
    }
    if let Some(disable_reuse) = query_bool(&parts.query, &["disable-reuse"]) {
        set_bool(&mut map, "disable-reuse", disable_reuse);
    }
    if let Some(metadata) = query_get(&parts.query, &["client-metadata"]) {
        set_str(&mut map, "client-metadata", metadata);
    }

    Ok(map)
}

fn parse_socks5(rest: &str) -> Result<Mapping, String> {
    let parts = split_standard_uri(rest, None)?;
    let name = default_node_name(parts.fragment, &parts.host, parts.port);

    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", "socks5");
    set_str(&mut map, "server", &parts.host);
    set_u64(&mut map, "port", u64::from(parts.port));
    set_bool(
        &mut map,
        "udp",
        query_bool(&parts.query, &["udp"]).unwrap_or(true),
    );

    if let Some(userinfo) = parts.userinfo {
        let (user, pass) = split_user_pass(&userinfo);
        if !user.is_empty() {
            set_str(&mut map, "username", &user);
        }
        if !pass.is_empty() {
            set_str(&mut map, "password", &pass);
        }
    }
    if query_bool(&parts.query, &["tls"]) == Some(true) {
        set_bool(&mut map, "tls", true);
    }
    if query_bool(
        &parts.query,
        &["insecure", "allowInsecure", "skip-cert-verify"],
    ) == Some(true)
    {
        set_bool(&mut map, "skip-cert-verify", true);
    }

    Ok(map)
}

fn parse_http(rest: &str, is_https: bool) -> Result<Mapping, String> {
    let default_port = if is_https { Some(443) } else { Some(80) };
    let parts = split_standard_uri(rest, default_port)?;
    let name = default_node_name(parts.fragment, &parts.host, parts.port);

    let mut map = Mapping::new();
    set_str(&mut map, "name", &name);
    set_str(&mut map, "type", "http");
    set_str(&mut map, "server", &parts.host);
    set_u64(&mut map, "port", u64::from(parts.port));

    if let Some(userinfo) = parts.userinfo {
        let (user, pass) = split_user_pass(&userinfo);
        if !user.is_empty() {
            set_str(&mut map, "username", &user);
        }
        if !pass.is_empty() {
            set_str(&mut map, "password", &pass);
        }
    }
    if is_https || query_bool(&parts.query, &["tls"]) == Some(true) {
        set_bool(&mut map, "tls", true);
    }
    if let Some(sni) = query_get(&parts.query, &["sni", "servername"]) {
        set_str(&mut map, "sni", sni);
    }
    if query_bool(
        &parts.query,
        &["insecure", "allowInsecure", "skip-cert-verify"],
    ) == Some(true)
    {
        set_bool(&mut map, "skip-cert-verify", true);
    }

    Ok(map)
}

fn split_user_pass(userinfo: &str) -> (String, String) {
    if let Some((u, p)) = userinfo.split_once(':') {
        (percent_decode(u), percent_decode(p))
    } else if let Some(decoded) = try_decode_base64_text(userinfo) {
        if let Some((u, p)) = decoded.split_once(':') {
            return (u.to_string(), p.to_string());
        }
        (percent_decode(userinfo), String::new())
    } else {
        (percent_decode(userinfo), String::new())
    }
}

fn normalize_hy2_bandwidth(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
        format!("{trimmed} Mbps")
    } else {
        trimmed.to_string()
    }
}

fn split_ws_early_data(raw_path: &str) -> (String, Option<u64>) {
    let Some((base, query)) = raw_path.split_once('?') else {
        return (raw_path.to_string(), None);
    };
    let mut ed: Option<u64> = None;
    let mut kept = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("ed") {
                if let Ok(parsed) = v.trim().parse::<u64>() {
                    if parsed > 0 {
                        ed = Some(parsed);
                        continue;
                    }
                }
            }
        }
        kept.push(pair);
    }
    if ed.is_none() {
        return (raw_path.to_string(), None);
    }
    let clean = if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    };
    (clean, ed)
}

fn apply_transport_opts(map: &mut Mapping, query: &BTreeMap<String, String>) {
    let network = query_get(query, &["type", "net"])
        .unwrap_or("")
        .to_ascii_lowercase();
    match network.as_str() {
        "ws" | "httpupgrade" => {
            set_str(map, "network", "ws");
            let mut ws = Mapping::new();
            let mut early_data: Option<u64> = query_get(query, &["max-early-data", "ed"])
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&v| v > 0);
            if let Some(raw_path) = query_get(query, &["path"]) {
                if network == "ws" {
                    let (clean_path, path_ed) = split_ws_early_data(raw_path);
                    if early_data.is_none() {
                        early_data = path_ed;
                    }
                    set_str(&mut ws, "path", &clean_path);
                } else {
                    set_str(&mut ws, "path", raw_path);
                }
            }
            if let Some(host) = query_get(query, &["host"]) {
                let mut headers = Mapping::new();
                set_str(&mut headers, "Host", host);
                ws.insert(
                    Value::String("headers".to_string()),
                    Value::Mapping(headers),
                );
            }
            if network == "httpupgrade" {
                set_bool(&mut ws, "v2ray-http-upgrade", true);
            } else if let Some(ed) = early_data {
                set_u64(&mut ws, "max-early-data", ed);
                let header_name = query_get(query, &["early-data-header-name"])
                    .unwrap_or("Sec-WebSocket-Protocol");
                set_str(&mut ws, "early-data-header-name", header_name);
            }
            if !ws.is_empty() {
                map.insert(Value::String("ws-opts".to_string()), Value::Mapping(ws));
            }
        }
        "xhttp" | "splithttp" => {
            set_str(map, "network", "xhttp");
            let mut xhttp = Mapping::new();
            if let Some(path) = query_get(query, &["path"]) {
                set_str(&mut xhttp, "path", path);
            }
            if let Some(host) = query_get(query, &["host"]) {
                set_str(&mut xhttp, "host", host);
            }
            if let Some(mode) = query_get(query, &["mode"]) {
                set_str(&mut xhttp, "mode", mode);
            }
            if let Some(extra_raw) = query_get(query, &["extra"]) {
                if let Ok(extra) = serde_json::from_str::<Value>(extra_raw) {
                    if let Some(fields) = extra.as_mapping() {
                        xhttp::apply_extra(fields, &mut xhttp);
                    }
                    xhttp.insert(Value::String("extra".to_string()), extra);
                }
            }
            if !xhttp.is_empty() {
                map.insert(
                    Value::String("xhttp-opts".to_string()),
                    Value::Mapping(xhttp),
                );
            }
        }
        "grpc" => {
            set_str(map, "network", "grpc");
            if let Some(service) = query_get(query, &["serviceName", "path"]) {
                let mut grpc = Mapping::new();
                set_str(&mut grpc, "grpc-service-name", service);
                map.insert(Value::String("grpc-opts".to_string()), Value::Mapping(grpc));
            }
        }
        "h2" | "http" => {
            set_str(map, "network", "h2");
            let mut h2 = Mapping::new();
            if let Some(path) = query_get(query, &["path"]) {
                set_str(&mut h2, "path", path);
            }
            if let Some(host) = query_get(query, &["host"]) {
                h2.insert(
                    Value::String("host".to_string()),
                    Value::Sequence(vec![Value::String(host.to_string())]),
                );
            }
            if !h2.is_empty() {
                map.insert(Value::String("h2-opts".to_string()), Value::Mapping(h2));
            }
        }
        _ => {}
    }
}

pub(crate) fn set_str(map: &mut Mapping, key: &str, value: &str) {
    map.insert(
        Value::String(key.to_string()),
        Value::String(value.to_string()),
    );
}

pub(crate) fn set_u64(map: &mut Mapping, key: &str, value: u64) {
    map.insert(Value::String(key.to_string()), Value::Number(value.into()));
}

pub(crate) fn set_bool(map: &mut Mapping, key: &str, value: bool) {
    map.insert(Value::String(key.to_string()), Value::Bool(value));
}

fn json_str<'a>(obj: &'a serde_json::Map<String, serde_json::Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn json_u64(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<u64> {
    let val = obj.get(key)?;
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    if let Some(s) = val.as_str() {
        return s.trim().parse::<u64>().ok();
    }
    None
}

fn json_u16(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<u16> {
    json_u64(obj, key)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p > 0)
}

pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn try_decode_base64_text(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 8 {
        return None;
    }
    let engines = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}
