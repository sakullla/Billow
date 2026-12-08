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

#[allow(dead_code)]
pub(crate) fn serialize_node_to_uri(map: &Mapping) -> Result<String, String> {
    let protocol = req_trimmed_str(map, "type", "协议类型（type）")?.to_ascii_lowercase();
    match protocol.as_str() {
        "ss" => serialize_ss(map),
        "vmess" => serialize_vmess(map),
        "vless" => serialize_vless(map),
        "trojan" => serialize_trojan(map),
        "hysteria" => serialize_hysteria(map),
        "hysteria2" | "hy2" => serialize_hysteria2(map),
        "tuic" => serialize_tuic(map),
        "anytls" => serialize_anytls(map),
        "socks5" | "socks5h" | "socks" => serialize_socks5(map),
        "http" => serialize_http(map, false),
        "https" => serialize_http(map, true),
        other => Err(format!("暂不支持将 {other} 协议节点导出为标准 URI 链接")),
    }
}

struct QueryBuilder {
    pairs: Vec<(String, String)>,
}

impl QueryBuilder {
    fn new() -> Self {
        Self { pairs: Vec::new() }
    }

    fn push(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.pairs.push((key.into(), value.into()));
    }

    fn encode(&self) -> String {
        let mut out = String::new();
        for (idx, (k, v)) in self.pairs.iter().enumerate() {
            if idx > 0 {
                out.push('&');
            }
            out.push_str(&percent_encode(k));
            out.push('=');
            out.push_str(&percent_encode(v));
        }
        out
    }
}

fn percent_encode(input: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn format_standard_uri(
    scheme: &str,
    userinfo: Option<&str>,
    server: &str,
    port: u16,
    query: &QueryBuilder,
    name: Option<&str>,
) -> String {
    let mut uri = String::new();
    uri.push_str(scheme);
    uri.push_str("://");
    if let Some(info) = userinfo.filter(|s| !s.is_empty()) {
        uri.push_str(info);
        uri.push('@');
    }
    uri.push_str(&format_host_port(server, port));
    let encoded_query = query.encode();
    if !encoded_query.is_empty() {
        uri.push('?');
        uri.push_str(&encoded_query);
    }
    if let Some(name) = name.filter(|s| !s.is_empty()) {
        uri.push('#');
        uri.push_str(&percent_encode(name));
    }
    uri
}

fn map_get<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    map.get(Value::String(key.to_string()))
        .filter(|value| !value.is_null())
}

fn reject_unknown_keys(map: &Mapping, allowed: &[&str], scope: Option<&str>) -> Result<(), String> {
    let mut unknown = Vec::new();
    for (key, value) in map {
        if value.is_null() {
            continue;
        }
        let Some(name) = key.as_str() else {
            return Err("节点配置包含非字符串字段名，无法无损编码为标准 URI".to_string());
        };
        if !allowed.contains(&name) {
            unknown.push(name.to_string());
        }
    }
    if !unknown.is_empty() {
        unknown.sort();
        let prefix = match scope {
            Some(scope) => format!("{scope} 包含无法无损编码为标准 URI 的扩展字段："),
            None => "节点包含无法无损编码为标准 URI 的扩展字段：".to_string(),
        };
        return Err(format!("{prefix}{}", unknown.join(", ")));
    }
    Ok(())
}

fn req_trimmed_str<'a>(map: &'a Mapping, key: &str, label: &str) -> Result<&'a str, String> {
    opt_trimmed_str(map, key)?
        .ok_or_else(|| format!("节点缺少必填字段：{label}"))
}

fn opt_trimmed_str<'a>(map: &'a Mapping, key: &str) -> Result<Option<&'a str>, String> {
    let Some(value) = map_get(map, key) else {
        return Ok(None);
    };
    let text = value
        .as_str()
        .ok_or_else(|| format!("字段 {key} 格式无效，应为字符串"))?
        .trim();
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

fn req_raw_str<'a>(map: &'a Mapping, key: &str, label: &str) -> Result<&'a str, String> {
    opt_raw_str(map, key)?
        .ok_or_else(|| format!("节点缺少必填字段：{label}"))
}

fn opt_raw_str<'a>(map: &'a Mapping, key: &str) -> Result<Option<&'a str>, String> {
    let Some(value) = map_get(map, key) else {
        return Ok(None);
    };
    let text = value
        .as_str()
        .ok_or_else(|| format!("字段 {key} 格式无效，应为字符串"))?;
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

fn req_server(map: &Mapping) -> Result<&str, String> {
    let raw = req_trimmed_str(map, "server", "服务器地址（server）")?;
    let host = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
        .trim();
    if host.is_empty() {
        return Err("节点缺少必填字段：服务器地址（server）".to_string());
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err(format!("服务器地址包含非法字符，无法编码为 URI：{host}"));
    }
    Ok(host)
}

fn req_port(map: &Mapping) -> Result<u16, String> {
    let value = map_get(map, "port")
        .ok_or_else(|| "节点缺少有效端口字段（port）".to_string())?;
    let port = if let Some(n) = value.as_u64() {
        u16::try_from(n).ok()
    } else if let Some(s) = value.as_str() {
        s.trim().parse::<u16>().ok()
    } else {
        None
    }
    .filter(|&p| p > 0)
    .ok_or_else(|| "节点端口字段无效（需为 1~65535）".to_string())?;
    Ok(port)
}

fn opt_bool(map: &Mapping, key: &str) -> Result<Option<bool>, String> {
    let Some(value) = map_get(map, key) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| format!("字段 {key} 格式无效，应为布尔值"))
}

fn opt_u64(map: &Mapping, key: &str) -> Result<Option<u64>, String> {
    let Some(value) = map_get(map, key) else {
        return Ok(None);
    };
    if let Some(n) = value.as_u64() {
        return Ok(Some(n));
    }
    if let Some(s) = value.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        return trimmed
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("字段 {key} 格式无效，应为非负整数"));
    }
    Err(format!("字段 {key} 格式无效，应为非负整数"))
}

fn opt_string_or_u64(map: &Mapping, key: &str) -> Result<Option<String>, String> {
    let Some(value) = map_get(map, key) else {
        return Ok(None);
    };
    if let Some(s) = value.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        return Ok(Some(trimmed.to_string()));
    }
    if let Some(n) = value.as_u64() {
        return Ok(Some(n.to_string()));
    }
    Err(format!("字段 {key} 格式无效，无法编码为 URI"))
}

fn opt_mapping<'a>(map: &'a Mapping, key: &str) -> Result<Option<&'a Mapping>, String> {
    let Some(value) = map_get(map, key) else {
        return Ok(None);
    };
    let mapping = value
        .as_mapping()
        .ok_or_else(|| format!("字段 {key} 格式无效，应为映射对象"))?;
    if mapping.is_empty() {
        Ok(None)
    } else {
        Ok(Some(mapping))
    }
}

fn opt_alpn(map: &Mapping) -> Result<Option<String>, String> {
    let Some(value) = map_get(map, "alpn") else {
        return Ok(None);
    };
    match value {
        Value::Sequence(seq) => {
            let mut items = Vec::with_capacity(seq.len());
            for item in seq {
                let text = item
                    .as_str()
                    .ok_or_else(|| "alpn 列表包含非字符串项，无法无损编码为 URI".to_string())?
                    .trim();
                if text.is_empty() {
                    continue;
                }
                if text.contains(',') {
                    return Err("alpn 项包含逗号，无法无损编码为 URI".to_string());
                }
                items.push(text.to_string());
            }
            if items.is_empty() {
                Ok(None)
            } else {
                Ok(Some(items.join(",")))
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        _ => Err("alpn 字段格式无效，无法无损编码为 URI".to_string()),
    }
}

fn opt_sni<'a>(map: &'a Mapping, primary: &str, alias: &str) -> Result<Option<&'a str>, String> {
    let first = opt_trimmed_str(map, primary)?;
    let second = opt_trimmed_str(map, alias)?;
    match (first, second) {
        (Some(a), Some(b)) if a != b => Err(format!(
            "节点同时设置了不同的 {primary} 与 {alias}，无法无损编码为 URI"
        )),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

fn ensure_absent_transport_opts(map: &Mapping, keys: &[&str]) -> Result<(), String> {
    for &key in keys {
        if let Some(value) = map_get(map, key) {
            let is_empty = value
                .as_mapping()
                .is_some_and(Mapping::is_empty);
            if !is_empty {
                return Err(format!(
                    "节点包含与当前传输层不匹配的扩展字段：{key}"
                ));
            }
        }
    }
    Ok(())
}

fn encode_user_pass(username: Option<&str>, password: Option<&str>) -> Option<String> {
    match (username, password) {
        (None, None) => None,
        (Some(user), Some(pass)) => Some(format!("{}:{}", percent_encode(user), percent_encode(pass))),
        (None, Some(pass)) => Some(format!(":{}", percent_encode(pass))),
        (Some(user), None) => {
            let encoded = percent_encode(user);
            if try_decode_base64_text(&encoded).is_some_and(|decoded| decoded.contains(':')) {
                Some(format!("{encoded}:"))
            } else {
                Some(encoded)
            }
        }
    }
}

fn encode_reality_opts(opts: &Mapping, query: &mut QueryBuilder) -> Result<(), String> {
    reject_unknown_keys(
        opts,
        &["public-key", "short-id", "support-x25519mlkem768"],
        Some("reality-opts"),
    )?;
    let public_key = req_trimmed_str(opts, "public-key", "reality-opts.public-key")?;
    query.push("pbk", public_key);
    if let Some(short_id) = opt_trimmed_str(opts, "short-id")? {
        query.push("sid", short_id);
    }
    if let Some(hybrid) = opt_bool(opts, "support-x25519mlkem768")? {
        query.push(
            "support-x25519mlkem768",
            if hybrid { "true" } else { "false" },
        );
    }
    Ok(())
}

fn extract_ws_host(ws: &Mapping) -> Result<Option<String>, String> {
    let Some(headers) = opt_mapping(ws, "headers")? else {
        return Ok(None);
    };
    let mut host: Option<String> = None;
    let mut extra_headers = Vec::new();
    for (k, v) in headers {
        if v.is_null() {
            continue;
        }
        let Some(name) = k.as_str() else {
            return Err("ws-opts.headers 包含非字符串请求头，无法编码为 URI".to_string());
        };
        if name.eq_ignore_ascii_case("host") {
            let val = v
                .as_str()
                .ok_or_else(|| "ws-opts.headers.Host 应为字符串".to_string())?
                .trim();
            if !val.is_empty() {
                if let Some(existing) = &host {
                    if existing != val {
                        return Err("ws-opts.headers 包含重复的 Host 请求头".to_string());
                    }
                } else {
                    host = Some(val.to_string());
                }
            }
        } else {
            extra_headers.push(name.to_string());
        }
    }
    if !extra_headers.is_empty() {
        extra_headers.sort();
        return Err(format!(
            "ws-opts.headers 包含除 Host 外无法无损编码的请求头：{}",
            extra_headers.join(", ")
        ));
    }
    Ok(host)
}

fn extract_h2_host(h2: &Mapping) -> Result<Option<String>, String> {
    let Some(value) = map_get(h2, "host") else {
        return Ok(None);
    };
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Value::Sequence(seq) => {
            let mut hosts = Vec::new();
            for item in seq {
                let text = item
                    .as_str()
                    .ok_or_else(|| "h2-opts.host 包含非字符串项，无法编码为 URI".to_string())?
                    .trim();
                if !text.is_empty() {
                    hosts.push(text.to_string());
                }
            }
            match hosts.len() {
                0 => Ok(None),
                1 => Ok(hosts.into_iter().next()),
                _ => Err("h2-opts.host 包含多个域名，无法无损编码为标准 URI".to_string()),
            }
        }
        _ => Err("h2-opts.host 格式无效，无法编码为 URI".to_string()),
    }
}

fn encode_transport_opts(map: &Mapping, query: &mut QueryBuilder) -> Result<(), String> {
    let network = opt_trimmed_str(map, "network")?
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    match network.as_str() {
        "tcp" => {
            ensure_absent_transport_opts(map, &["ws-opts", "grpc-opts", "h2-opts", "xhttp-opts"])?;
        }
        "ws" => {
            ensure_absent_transport_opts(map, &["grpc-opts", "h2-opts", "xhttp-opts"])?;
            if let Some(ws) = opt_mapping(map, "ws-opts")? {
                reject_unknown_keys(
                    ws,
                    &[
                        "path",
                        "headers",
                        "v2ray-http-upgrade",
                        "max-early-data",
                        "early-data-header-name",
                    ],
                    Some("ws-opts"),
                )?;
                let http_upgrade = opt_bool(ws, "v2ray-http-upgrade")?.unwrap_or(false);
                let early_data = opt_u64(ws, "max-early-data")?;
                let early_header = opt_trimmed_str(ws, "early-data-header-name")?;
                if early_data == Some(0) {
                    return Err("ws-opts.max-early-data 为 0，无法无损编码为标准 URI".to_string());
                }
                if http_upgrade && (early_data.is_some() || early_header.is_some()) {
                    return Err(
                        "ws-opts 同时设置 v2ray-http-upgrade 与 early-data，无法无损编码为标准 URI"
                            .to_string(),
                    );
                }
                if early_header.is_some() && early_data.is_none() {
                    return Err(
                        "ws-opts.early-data-header-name 仅在设置 max-early-data 时可无损编码"
                            .to_string(),
                    );
                }
                query.push("type", if http_upgrade { "httpupgrade" } else { "ws" });
                if let Some(path) = opt_trimmed_str(ws, "path")? {
                    if !http_upgrade && split_ws_early_data(path).1.is_some() {
                        return Err(
                            "ws-opts.path 包含保留参数 ?ed=，无法无损编码为标准 URI".to_string(),
                        );
                    }
                    query.push("path", path);
                }
                if let Some(host) = extract_ws_host(ws)? {
                    query.push("host", host);
                }
                if let Some(ed) = early_data {
                    query.push("max-early-data", ed.to_string());
                    if let Some(header_name) = early_header {
                        query.push("early-data-header-name", header_name);
                    }
                }
            } else {
                query.push("type", "ws");
            }
        }
        "grpc" => {
            ensure_absent_transport_opts(map, &["ws-opts", "h2-opts", "xhttp-opts"])?;
            query.push("type", "grpc");
            if let Some(grpc) = opt_mapping(map, "grpc-opts")? {
                reject_unknown_keys(grpc, &["grpc-service-name"], Some("grpc-opts"))?;
                if let Some(service) = opt_trimmed_str(grpc, "grpc-service-name")? {
                    query.push("serviceName", service);
                }
            }
        }
        "h2" => {
            ensure_absent_transport_opts(map, &["ws-opts", "grpc-opts", "xhttp-opts"])?;
            query.push("type", "h2");
            if let Some(h2) = opt_mapping(map, "h2-opts")? {
                reject_unknown_keys(h2, &["path", "host"], Some("h2-opts"))?;
                if let Some(path) = opt_trimmed_str(h2, "path")? {
                    query.push("path", path);
                }
                if let Some(host) = extract_h2_host(h2)? {
                    query.push("host", host);
                }
            }
        }
        "xhttp" => {
            ensure_absent_transport_opts(map, &["ws-opts", "grpc-opts", "h2-opts"])?;
            query.push("type", "xhttp");
            if let Some(xhttp_opts) = opt_mapping(map, "xhttp-opts")? {
                let extra_val = map_get(xhttp_opts, "extra");
                let mut derived = Mapping::new();
                if let Some(fields) = extra_val.and_then(Value::as_mapping) {
                    xhttp::apply_extra(fields, &mut derived);
                }
                let mut unsupported = Vec::new();
                for (k, v) in xhttp_opts {
                    if v.is_null() {
                        continue;
                    }
                    let Some(name) = k.as_str() else {
                        return Err("xhttp-opts 包含非字符串字段名，无法编码为 URI".to_string());
                    };
                    if matches!(name, "path" | "host" | "mode" | "extra") {
                        continue;
                    }
                    if derived.get(k) != Some(v) {
                        unsupported.push(name.to_string());
                    }
                }
                if !unsupported.is_empty() {
                    unsupported.sort();
                    return Err(format!(
                        "xhttp-opts 包含无法无损编码为标准 URI 的扩展字段：{}",
                        unsupported.join(", ")
                    ));
                }
                if let Some(path) = opt_trimmed_str(xhttp_opts, "path")? {
                    query.push("path", path);
                }
                if let Some(host) = opt_trimmed_str(xhttp_opts, "host")? {
                    query.push("host", host);
                }
                if let Some(mode) = opt_trimmed_str(xhttp_opts, "mode")? {
                    query.push("mode", mode);
                }
                if let Some(extra) = extra_val {
                    let encoded_extra = serde_json::to_string(extra)
                        .map_err(|err| format!("xhttp-opts.extra 序列化失败：{err}"))?;
                    query.push("extra", encoded_extra);
                }
            }
        }
        other => {
            return Err(format!("暂不支持将传输层 network={other} 编码为标准 URI"));
        }
    }
    Ok(())
}

fn serialize_ss(map: &Mapping) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "cipher",
            "password",
            "udp",
            "udp-over-tcp",
            "udp-over-tcp-version",
            "plugin",
            "plugin-opts",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let cipher = req_trimmed_str(map, "cipher", "加密方式（cipher）")?;
    if cipher.contains(':') {
        return Err("Shadowsocks 加密方式包含冒号，无法无损编码为 URI".to_string());
    }
    let password = req_raw_str(map, "password", "密码（password）")?;
    let name = opt_trimmed_str(map, "name")?;

    if opt_bool(map, "udp")? == Some(false) {
        return Err("Shadowsocks 标准 URI 无法无损表达 udp: false".to_string());
    }

    let mut query = QueryBuilder::new();
    let uot = opt_bool(map, "udp-over-tcp")?.unwrap_or(false);
    let uot_version = opt_string_or_u64(map, "udp-over-tcp-version")?;
    if uot {
        query.push("udp-over-tcp", "true");
        if let Some(version) = uot_version {
            query.push("udp-over-tcp-version", version);
        }
    } else if uot_version.is_some() {
        return Err(
            "Shadowsocks 未启用 udp-over-tcp 时无法无损编码 udp-over-tcp-version".to_string(),
        );
    }

    let plugin = opt_trimmed_str(map, "plugin")?;
    let plugin_opts = opt_mapping(map, "plugin-opts")?;
    if let Some(plugin_name) = plugin {
        if plugin_name.contains(';') || plugin_name.contains('=') {
            return Err("Shadowsocks plugin 名称包含分隔符，无法编码为 URI".to_string());
        }
        let normalized = match plugin_name {
            "obfs-local" | "simple-obfs" => "obfs",
            other => other,
        };
        let wire_plugin = if normalized == "obfs" {
            "obfs-local"
        } else {
            plugin_name
        };
        let mut segments = vec![wire_plugin.to_string()];
        if let Some(opts) = plugin_opts {
            for (k, v) in opts {
                if v.is_null() {
                    continue;
                }
                let Some(key) = k.as_str() else {
                    return Err("Shadowsocks plugin-opts 包含非字符串字段名".to_string());
                };
                if key.contains(';') || key.contains('=') {
                    return Err(format!(
                        "Shadowsocks plugin-opts 字段名包含分隔符，无法编码：{key}"
                    ));
                }
                if normalized != "obfs" && matches!(key, "obfs" | "obfs-host") {
                    return Err(format!(
                        "Shadowsocks plugin-opts 字段 {key} 在非 obfs 插件中无法无损往返"
                    ));
                }
                let wire_key = if normalized == "obfs" {
                    match key {
                        "mode" => "obfs",
                        "host" => "obfs-host",
                        other => other,
                    }
                } else {
                    key
                };
                let is_bool_key = matches!(
                    key,
                    "tls"
                        | "mux"
                        | "skip-cert-verify"
                        | "v2ray-http-upgrade"
                        | "v2ray-http-upgrade-fast-open"
                ) || (normalized == "restls" && key == "force-tls12");
                let wire_val = match v {
                    Value::String(s) => {
                        let trimmed = s.trim();
                        if trimmed.contains(';') || trimmed.contains('=') {
                            return Err(format!(
                                "Shadowsocks plugin-opts.{key} 包含分隔符，无法无损编码为 URI"
                            ));
                        }
                        if is_bool_key
                            && matches!(
                                trimmed.to_ascii_lowercase().as_str(),
                                "1" | "true" | "yes" | "0" | "false" | "no"
                            )
                        {
                            return Err(format!(
                                "Shadowsocks plugin-opts.{key} 字符串值会被解析为布尔值，无法无损往返"
                            ));
                        }
                        if key == "version" && trimmed.parse::<u64>().is_ok() {
                            return Err(
                                "Shadowsocks plugin-opts.version 字符串数字会被解析为整数，无法无损往返"
                                    .to_string(),
                            );
                        }
                        trimmed.to_string()
                    }
                    Value::Bool(b) => {
                        if !is_bool_key {
                            return Err(format!(
                                "Shadowsocks plugin-opts.{key} 布尔值无法无损编码为 URI"
                            ));
                        }
                        if *b { "true" } else { "false" }.to_string()
                    }
                    Value::Number(n) => {
                        let Some(u) = n.as_u64() else {
                            return Err(format!(
                                "Shadowsocks plugin-opts.{key} 数值格式无法无损编码为 URI"
                            ));
                        };
                        if key != "version" {
                            return Err(format!(
                                "Shadowsocks plugin-opts.{key} 数值类型无法无损编码为 URI"
                            ));
                        }
                        u.to_string()
                    }
                    Value::Mapping(_) | Value::Sequence(_) => {
                        return Err(format!(
                            "Shadowsocks plugin-opts 包含无法无损编码的复杂字段：{key}"
                        ));
                    }
                    Value::Null | Value::Tagged(_) => {
                        return Err(format!(
                            "Shadowsocks plugin-opts.{key} 格式无法无损编码为 URI"
                        ));
                    }
                };
                segments.push(format!("{wire_key}={wire_val}"));
            }
        }
        query.push("plugin", segments.join(";"));
    } else if plugin_opts.is_some() {
        return Err("Shadowsocks 未指定 plugin 时无法编码 plugin-opts".to_string());
    }

    let raw_cred = format!("{cipher}:{password}");
    let encoded_cred = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw_cred);
    let userinfo = if encoded_cred.len() >= 8 {
        encoded_cred
    } else {
        format!("{}:{}", percent_encode(cipher), percent_encode(password))
    };
    Ok(format_standard_uri(
        "ss",
        Some(&userinfo),
        server,
        port,
        &query,
        name,
    ))
}

fn serialize_vless(map: &Mapping) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "uuid",
            "udp",
            "flow",
            "encryption",
            "packet-encoding",
            "tls",
            "servername",
            "sni",
            "client-fingerprint",
            "fingerprint",
            "skip-cert-verify",
            "alpn",
            "reality-opts",
            "network",
            "ws-opts",
            "grpc-opts",
            "h2-opts",
            "xhttp-opts",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let uuid = req_raw_str(map, "uuid", "UUID（uuid）")?;
    let name = opt_trimmed_str(map, "name")?;

    let mut query = QueryBuilder::new();
    let encryption = opt_trimmed_str(map, "encryption")?.unwrap_or("none");
    query.push("encryption", encryption);
    if let Some(flow) = opt_trimmed_str(map, "flow")? {
        query.push("flow", flow);
    }
    if let Some(packet_encoding) = opt_trimmed_str(map, "packet-encoding")? {
        query.push("packetEncoding", packet_encoding);
    }
    if opt_bool(map, "udp")? == Some(false) {
        query.push("udp", "0");
    }

    let reality = opt_mapping(map, "reality-opts")?;
    let tls = opt_bool(map, "tls")?;
    if let Some(reality_opts) = reality {
        if tls == Some(false) {
            return Err("VLESS 节点启用 reality-opts 时不能设置 tls: false".to_string());
        }
        query.push("security", "reality");
        encode_reality_opts(reality_opts, &mut query)?;
    } else if tls == Some(true) {
        query.push("security", "tls");
    } else {
        query.push("security", "none");
    }

    if let Some(sni) = opt_sni(map, "servername", "sni")? {
        query.push("sni", sni);
    }
    if let Some(fp) = opt_trimmed_str(map, "client-fingerprint")? {
        query.push("fp", fp);
    }
    if let Some(pin) = opt_trimmed_str(map, "fingerprint")? {
        query.push("pcs", pin);
    }
    if opt_bool(map, "skip-cert-verify")? == Some(true) {
        query.push("allowInsecure", "1");
    }
    if let Some(alpn) = opt_alpn(map)? {
        query.push("alpn", alpn);
    }

    encode_transport_opts(map, &mut query)?;

    let userinfo = percent_encode(uuid);
    Ok(format_standard_uri(
        "vless",
        Some(&userinfo),
        server,
        port,
        &query,
        name,
    ))
}

fn serialize_vmess(map: &Mapping) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "uuid",
            "alterId",
            "cipher",
            "udp",
            "tls",
            "servername",
            "sni",
            "client-fingerprint",
            "fingerprint",
            "skip-cert-verify",
            "alpn",
            "reality-opts",
            "xudp",
            "packet-addr",
            "packet-encoding",
            "network",
            "ws-opts",
            "grpc-opts",
            "h2-opts",
            "xhttp-opts",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let uuid = req_raw_str(map, "uuid", "UUID（uuid）")?;
    let name = opt_trimmed_str(map, "name")?;
    let alter_id = opt_u64(map, "alterId")?.unwrap_or(0);
    let cipher = opt_trimmed_str(map, "cipher")?.unwrap_or("auto");
    let udp = opt_bool(map, "udp")?;
    let tls = opt_bool(map, "tls")?;
    let sni = opt_sni(map, "servername", "sni")?;
    let client_fp = opt_trimmed_str(map, "client-fingerprint")?;
    let cert_pin = opt_trimmed_str(map, "fingerprint")?;
    let skip_cert = opt_bool(map, "skip-cert-verify")?.unwrap_or(false);
    let alpn = opt_alpn(map)?;
    let reality = opt_mapping(map, "reality-opts")?;
    let xudp = opt_bool(map, "xudp")?;
    let packet_addr = opt_bool(map, "packet-addr")?;
    let packet_encoding = opt_trimmed_str(map, "packet-encoding")?;
    let network = opt_trimmed_str(map, "network")?
        .unwrap_or("tcp")
        .to_ascii_lowercase();

    if xudp == Some(true) && packet_addr == Some(true) {
        return Err("VMess 节点不能同时设置 xudp 与 packet-addr".to_string());
    }
    if reality.is_some() && tls == Some(false) {
        return Err("VMess 节点启用 reality-opts 时不能设置 tls: false".to_string());
    }

    let mut json_transport_host: Option<String> = None;
    let mut json_transport_path: Option<String> = None;
    let mut json_net = "tcp";
    let mut requires_aead_uri = udp == Some(false)
        || reality.is_some()
        || cert_pin.is_some()
        || xudp == Some(true)
        || packet_addr == Some(true)
        || packet_encoding.is_some();

    match network.as_str() {
        "tcp" => {
            ensure_absent_transport_opts(map, &["ws-opts", "grpc-opts", "h2-opts", "xhttp-opts"])?;
        }
        "ws" => {
            ensure_absent_transport_opts(map, &["grpc-opts", "h2-opts", "xhttp-opts"])?;
            json_net = "ws";
            if let Some(ws) = opt_mapping(map, "ws-opts")? {
                reject_unknown_keys(
                    ws,
                    &[
                        "path",
                        "headers",
                        "v2ray-http-upgrade",
                        "max-early-data",
                        "early-data-header-name",
                    ],
                    Some("ws-opts"),
                )?;
                let http_upgrade = opt_bool(ws, "v2ray-http-upgrade")?.unwrap_or(false);
                let early_data = opt_u64(ws, "max-early-data")?;
                let early_header = opt_trimmed_str(ws, "early-data-header-name")?;
                if early_data == Some(0) {
                    return Err("ws-opts.max-early-data 为 0，无法无损编码为标准 URI".to_string());
                }
                if http_upgrade && (early_data.is_some() || early_header.is_some()) {
                    return Err(
                        "ws-opts 同时设置 v2ray-http-upgrade 与 early-data，无法无损编码为标准 URI"
                            .to_string(),
                    );
                }
                if early_header.is_some() && early_data.is_none() {
                    return Err(
                        "ws-opts.early-data-header-name 仅在设置 max-early-data 时可无损编码"
                            .to_string(),
                    );
                }
                if http_upgrade {
                    json_net = "httpupgrade";
                }
                json_transport_host = extract_ws_host(ws)?;
                json_transport_path = opt_trimmed_str(ws, "path")?.map(str::to_string);
                if let Some(ed) = early_data {
                    if early_header
                        .is_some_and(|header| header != "Sec-WebSocket-Protocol")
                    {
                        requires_aead_uri = true;
                    } else {
                        let base_path = json_transport_path.as_deref().unwrap_or("/");
                        if split_ws_early_data(base_path).1.is_some() {
                            return Err(
                                "ws-opts.path 包含保留参数 ?ed=，无法无损编码为标准 URI"
                                    .to_string(),
                            );
                        }
                        let sep = if base_path.contains('?') { '&' } else { '?' };
                        json_transport_path = Some(format!("{base_path}{sep}ed={ed}"));
                    }
                } else if !http_upgrade
                    && json_transport_path
                        .as_deref()
                        .is_some_and(|p| split_ws_early_data(p).1.is_some())
                {
                    return Err(
                        "ws-opts.path 包含保留参数 ?ed=，无法无损编码为标准 URI".to_string(),
                    );
                }
            }
        }
        "grpc" => {
            ensure_absent_transport_opts(map, &["ws-opts", "h2-opts", "xhttp-opts"])?;
            json_net = "grpc";
            if let Some(grpc) = opt_mapping(map, "grpc-opts")? {
                reject_unknown_keys(grpc, &["grpc-service-name"], Some("grpc-opts"))?;
                json_transport_path =
                    opt_trimmed_str(grpc, "grpc-service-name")?.map(str::to_string);
            }
        }
        "h2" => {
            ensure_absent_transport_opts(map, &["ws-opts", "grpc-opts", "xhttp-opts"])?;
            json_net = "h2";
            if let Some(h2) = opt_mapping(map, "h2-opts")? {
                reject_unknown_keys(h2, &["path", "host"], Some("h2-opts"))?;
                json_transport_path = opt_trimmed_str(h2, "path")?.map(str::to_string);
                json_transport_host = extract_h2_host(h2)?;
            }
        }
        "xhttp" => {
            requires_aead_uri = true;
        }
        other => {
            return Err(format!("暂不支持将传输层 network={other} 编码为标准 URI"));
        }
    }

    let tls_enabled = tls == Some(true) || reality.is_some();
    if !tls_enabled && sni.is_some() {
        requires_aead_uri = true;
    }
    if tls_enabled && json_transport_host.is_some() && sni.is_none() {
        requires_aead_uri = true;
    }

    if !requires_aead_uri {
        let mut obj = serde_json::Map::new();
        obj.insert("v".into(), serde_json::Value::String("2".into()));
        obj.insert(
            "ps".into(),
            serde_json::Value::String(
                name.map(str::to_string)
                    .unwrap_or_else(|| format!("{server}:{port}")),
            ),
        );
        obj.insert("add".into(), serde_json::Value::String(server.into()));
        obj.insert("port".into(), serde_json::Value::String(port.to_string()));
        obj.insert("id".into(), serde_json::Value::String(uuid.into()));
        obj.insert(
            "aid".into(),
            serde_json::Value::String(alter_id.to_string()),
        );
        obj.insert("scy".into(), serde_json::Value::String(cipher.into()));
        obj.insert("net".into(), serde_json::Value::String(json_net.into()));
        obj.insert("type".into(), serde_json::Value::String("none".into()));
        obj.insert(
            "host".into(),
            serde_json::Value::String(json_transport_host.unwrap_or_default()),
        );
        obj.insert(
            "path".into(),
            serde_json::Value::String(json_transport_path.unwrap_or_default()),
        );
        obj.insert(
            "tls".into(),
            serde_json::Value::String(if tls_enabled { "tls" } else { "" }.into()),
        );
        if let Some(sni) = sni {
            obj.insert("sni".into(), serde_json::Value::String(sni.into()));
        }
        if let Some(fp) = client_fp {
            obj.insert("fp".into(), serde_json::Value::String(fp.into()));
        }
        if let Some(alpn) = alpn {
            obj.insert("alpn".into(), serde_json::Value::String(alpn));
        }
        if skip_cert {
            obj.insert("allowInsecure".into(), serde_json::Value::String("1".into()));
        }
        let encoded_json = serde_json::to_string(&serde_json::Value::Object(obj))
            .map_err(|err| format!("VMess JSON 序列化失败：{err}"))?;
        let payload = base64::engine::general_purpose::STANDARD.encode(encoded_json);
        return Ok(format!("vmess://{payload}"));
    }

    if alter_id != 0 {
        return Err(
            "VMess 节点同时包含非零 alterId 与标准 JSON URI 不支持的扩展字段，无法无损编码"
                .to_string(),
        );
    }

    let mut query = QueryBuilder::new();
    query.push("encryption", cipher);
    if udp == Some(false) {
        query.push("udp", "0");
    }
    if let Some(pe) = packet_encoding {
        query.push("packetEncoding", pe);
    } else if packet_addr == Some(true) {
        query.push("packetEncoding", "packet");
    } else if xudp == Some(true) {
        query.push("packetEncoding", "xudp");
    } else {
        query.push("packetEncoding", "none");
    }

    if let Some(reality_opts) = reality {
        query.push("security", "reality");
        encode_reality_opts(reality_opts, &mut query)?;
    } else if tls_enabled {
        query.push("security", "tls");
    } else {
        query.push("security", "none");
    }
    if let Some(sni) = sni {
        query.push("sni", sni);
    }
    if let Some(fp) = client_fp {
        query.push("fp", fp);
    }
    if let Some(pin) = cert_pin {
        query.push("pcs", pin);
    }
    if skip_cert {
        query.push("allowInsecure", "1");
    }
    if let Some(alpn) = alpn {
        query.push("alpn", alpn);
    }

    encode_transport_opts(map, &mut query)?;

    let userinfo = percent_encode(uuid);
    Ok(format_standard_uri(
        "vmess",
        Some(&userinfo),
        server,
        port,
        &query,
        name,
    ))
}

fn serialize_trojan(map: &Mapping) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "password",
            "udp",
            "tls",
            "sni",
            "servername",
            "client-fingerprint",
            "fingerprint",
            "skip-cert-verify",
            "alpn",
            "reality-opts",
            "network",
            "ws-opts",
            "grpc-opts",
            "h2-opts",
            "xhttp-opts",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let password = req_raw_str(map, "password", "密码（password）")?;
    let name = opt_trimmed_str(map, "name")?;

    if opt_bool(map, "tls")? == Some(false) {
        return Err("Trojan 标准 URI 不支持表达 tls: false".to_string());
    }

    let mut query = QueryBuilder::new();
    if opt_bool(map, "udp")? == Some(false) {
        query.push("udp", "0");
    }
    if let Some(reality_opts) = opt_mapping(map, "reality-opts")? {
        query.push("security", "reality");
        encode_reality_opts(reality_opts, &mut query)?;
    }
    if let Some(sni) = opt_sni(map, "sni", "servername")? {
        query.push("sni", sni);
    }
    if let Some(fp) = opt_trimmed_str(map, "client-fingerprint")? {
        query.push("fp", fp);
    }
    if let Some(pin) = opt_trimmed_str(map, "fingerprint")? {
        query.push("fingerprint", pin);
    }
    if opt_bool(map, "skip-cert-verify")? == Some(true) {
        query.push("allowInsecure", "1");
    }
    if let Some(alpn) = opt_alpn(map)? {
        query.push("alpn", alpn);
    }

    encode_transport_opts(map, &mut query)?;

    let userinfo = percent_encode(password);
    Ok(format_standard_uri(
        "trojan",
        Some(&userinfo),
        server,
        port,
        &query,
        name,
    ))
}

fn serialize_hysteria(map: &Mapping) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "up",
            "down",
            "auth-str",
            "sni",
            "obfs",
            "protocol",
            "alpn",
            "skip-cert-verify",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let name = opt_trimmed_str(map, "name")?;

    let mut query = QueryBuilder::new();
    if let Some(protocol) = opt_trimmed_str(map, "protocol")? {
        query.push("protocol", protocol);
    }
    if let Some(auth) = opt_raw_str(map, "auth-str")? {
        query.push("auth", auth);
    }
    if let Some(sni) = opt_trimmed_str(map, "sni")? {
        query.push("peer", sni);
    }
    if opt_bool(map, "skip-cert-verify")? == Some(true) {
        query.push("insecure", "1");
    }
    if let Some(up) = opt_string_or_u64(map, "up")? {
        query.push("upmbps", up);
    }
    if let Some(down) = opt_string_or_u64(map, "down")? {
        query.push("downmbps", down);
    }
    if let Some(alpn) = opt_alpn(map)? {
        query.push("alpn", alpn);
    }
    if let Some(obfs) = opt_trimmed_str(map, "obfs")? {
        query.push("obfs", obfs);
    }

    Ok(format_standard_uri(
        "hysteria",
        None,
        server,
        port,
        &query,
        name,
    ))
}

fn serialize_hysteria2(map: &Mapping) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "password",
            "sni",
            "skip-cert-verify",
            "obfs",
            "obfs-password",
            "alpn",
            "ports",
            "hop-interval",
            "fingerprint",
            "up",
            "down",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let password = req_raw_str(map, "password", "密码（password）")?;
    let name = opt_trimmed_str(map, "name")?;

    let mut query = QueryBuilder::new();
    if let Some(sni) = opt_trimmed_str(map, "sni")? {
        query.push("sni", sni);
    }
    if opt_bool(map, "skip-cert-verify")? == Some(true) {
        query.push("insecure", "1");
    }
    let obfs = opt_trimmed_str(map, "obfs")?;
    let obfs_password = opt_raw_str(map, "obfs-password")?;
    if let Some(obfs_mode) = obfs.filter(|mode| !mode.eq_ignore_ascii_case("none")) {
        query.push("obfs", obfs_mode);
        if let Some(obfs_pw) = obfs_password {
            query.push("obfs-password", obfs_pw);
        }
    } else if obfs_password.is_some() {
        return Err("Hysteria2 未启用 obfs 时无法无损编码 obfs-password".to_string());
    }
    if let Some(alpn) = opt_alpn(map)? {
        query.push("alpn", alpn);
    }
    if let Some(ports) = opt_string_or_u64(map, "ports")? {
        query.push("mport", ports);
    }
    if let Some(hop_interval) = opt_string_or_u64(map, "hop-interval")? {
        query.push("hop-interval", hop_interval);
    }
    if let Some(pin) = opt_trimmed_str(map, "fingerprint")? {
        query.push("pinSHA256", pin);
    }
    if let Some(up) = opt_string_or_u64(map, "up")? {
        query.push("up", up);
    }
    if let Some(down) = opt_string_or_u64(map, "down")? {
        query.push("down", down);
    }

    let userinfo = percent_encode(password);
    Ok(format_standard_uri(
        "hysteria2",
        Some(&userinfo),
        server,
        port,
        &query,
        name,
    ))
}

fn serialize_tuic(map: &Mapping) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "uuid",
            "password",
            "token",
            "sni",
            "congestion-controller",
            "udp-relay-mode",
            "alpn",
            "disable-sni",
            "reduce-rtt",
            "skip-cert-verify",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let name = opt_trimmed_str(map, "name")?;

    let token = opt_raw_str(map, "token")?;
    let uuid = opt_raw_str(map, "uuid")?;
    let password = opt_raw_str(map, "password")?;
    let userinfo = match (token, uuid, password) {
        (Some(tok), None, None) => percent_encode(tok),
        (None, Some(u), Some(p)) => format!("{}:{}", percent_encode(u), percent_encode(p)),
        (Some(_), _, _) => {
            return Err("TUIC 节点不能同时设置 token 与 uuid/password".to_string());
        }
        (None, Some(_), None) | (None, None, Some(_)) => {
            return Err("TUIC v5 节点必须同时包含 uuid 与 password".to_string());
        }
        (None, None, None) => {
            return Err("TUIC 节点缺少认证信息（token 或 uuid/password）".to_string());
        }
    };

    let mut query = QueryBuilder::new();
    if let Some(sni) = opt_trimmed_str(map, "sni")? {
        query.push("sni", sni);
    }
    if let Some(cc) = opt_trimmed_str(map, "congestion-controller")? {
        query.push("congestion_control", cc);
    }
    if let Some(mode) = opt_trimmed_str(map, "udp-relay-mode")? {
        query.push("udp_relay_mode", mode);
    }
    if let Some(alpn) = opt_alpn(map)? {
        query.push("alpn", alpn);
    }
    if opt_bool(map, "disable-sni")? == Some(true) {
        query.push("disable_sni", "1");
    }
    if opt_bool(map, "reduce-rtt")? == Some(true) {
        query.push("reduce_rtt", "1");
    }
    if opt_bool(map, "skip-cert-verify")? == Some(true) {
        query.push("allow_insecure", "1");
    }

    Ok(format_standard_uri(
        "tuic",
        Some(&userinfo),
        server,
        port,
        &query,
        name,
    ))
}

fn serialize_anytls(map: &Mapping) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "password",
            "udp",
            "sni",
            "client-fingerprint",
            "fingerprint",
            "skip-cert-verify",
            "alpn",
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
            "disable-reuse",
            "client-metadata",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let password = req_raw_str(map, "password", "密码（password）")?;
    let name = opt_trimmed_str(map, "name")?;

    let mut query = QueryBuilder::new();
    if opt_bool(map, "udp")? == Some(false) {
        query.push("udp", "0");
    }
    if let Some(sni) = opt_trimmed_str(map, "sni")? {
        query.push("sni", sni);
    }
    if let Some(fp) = opt_trimmed_str(map, "client-fingerprint")? {
        query.push("fp", fp);
    }
    if let Some(pin) = opt_trimmed_str(map, "fingerprint")? {
        query.push("hpkp", pin);
    }
    if opt_bool(map, "skip-cert-verify")? == Some(true) {
        query.push("insecure", "1");
    }
    if let Some(alpn) = opt_alpn(map)? {
        query.push("alpn", alpn);
    }
    for key in [
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
    ] {
        if let Some(num) = opt_u64(map, key)? {
            query.push(key, num.to_string());
        }
    }
    if let Some(disable_reuse) = opt_bool(map, "disable-reuse")? {
        query.push("disable-reuse", if disable_reuse { "1" } else { "0" });
    }
    if let Some(metadata) = opt_trimmed_str(map, "client-metadata")? {
        query.push("client-metadata", metadata);
    }

    let userinfo = percent_encode(password);
    Ok(format_standard_uri(
        "anytls",
        Some(&userinfo),
        server,
        port,
        &query,
        name,
    ))
}

fn serialize_socks5(map: &Mapping) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "username",
            "password",
            "udp",
            "tls",
            "skip-cert-verify",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let name = opt_trimmed_str(map, "name")?;
    let username = opt_raw_str(map, "username")?;
    let password = opt_raw_str(map, "password")?;
    let userinfo = encode_user_pass(username, password);

    let mut query = QueryBuilder::new();
    if opt_bool(map, "udp")? == Some(false) {
        query.push("udp", "0");
    }
    if opt_bool(map, "tls")? == Some(true) {
        query.push("tls", "1");
    }
    if opt_bool(map, "skip-cert-verify")? == Some(true) {
        query.push("insecure", "1");
    }

    Ok(format_standard_uri(
        "socks5",
        userinfo.as_deref(),
        server,
        port,
        &query,
        name,
    ))
}

fn serialize_http(map: &Mapping, force_https: bool) -> Result<String, String> {
    reject_unknown_keys(
        map,
        &[
            "name",
            "type",
            "server",
            "port",
            "username",
            "password",
            "tls",
            "sni",
            "skip-cert-verify",
        ],
        None,
    )?;
    let server = req_server(map)?;
    let port = req_port(map)?;
    let name = opt_trimmed_str(map, "name")?;
    let username = opt_raw_str(map, "username")?;
    let password = opt_raw_str(map, "password")?;
    let userinfo = encode_user_pass(username, password);

    let tls = opt_bool(map, "tls")?;
    if force_https && tls == Some(false) {
        return Err("HTTPS 节点不能同时设置 tls: false".to_string());
    }
    let is_https = force_https || tls == Some(true);

    let mut query = QueryBuilder::new();
    if let Some(sni) = opt_trimmed_str(map, "sni")? {
        query.push("sni", sni);
    }
    if opt_bool(map, "skip-cert-verify")? == Some(true) {
        query.push("insecure", "1");
    }

    Ok(format_standard_uri(
        if is_https { "https" } else { "http" },
        userinfo.as_deref(),
        server,
        port,
        &query,
        name,
    ))
}

#[cfg(test)]
mod serialize_tests {
    use super::*;

    fn yaml_mapping(raw: &str) -> Mapping {
        serde_yaml::from_str::<Mapping>(raw).expect("valid yaml mapping")
    }

    fn assert_roundtrip(uri: &str) {
        let parsed = parse_uri(uri).unwrap_or_else(|e| panic!("parse failed for {uri}: {e}"));
        let serialized = serialize_node_to_uri(&parsed)
            .unwrap_or_else(|e| panic!("serialize failed for {uri}: {e}"));
        let reparsed = parse_uri(&serialized)
            .unwrap_or_else(|e| panic!("reparse failed for {serialized} (from {uri}): {e}"));
        assert_eq!(parsed, reparsed, "roundtrip mismatch: {uri} -> {serialized}");
    }

    #[test]
    fn roundtrips_all_supported_protocols() {
        let cases = [
            // ss (basic, special chars in password, plugin obfs, v2ray-plugin, shadow-tls, uot)
            "ss://YWVzLTI1Ni1nY206cGFzcyFAIz8lOkA@ss.example.com:8388#SS%20%E9%A6%99%E6%B8%AF",
            "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@[2001:db8::1]:8388?udp-over-tcp=true&udp-over-tcp-version=2&plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#SS-IPv6",
            "ss://YWVzLTEyOC1nY206c2VjcmV0@ss2.example.com:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws%3Bskip-cert-verify%3Dtrue#SS-V2Ray",
            "ss://YWVzLTI1Ni1nY206c2VjcmV0@ss3.example.com:443?plugin=shadow-tls%3Bhost%3Dtls.example.com%3Bpassword%3Dstls-pass%3Bversion%3D3#SS-ShadowTLS",
            // vmess (standard JSON base64 + AEAD URI)
            "vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3Mg5pel5pysIiwiYWRkIjoidm1lc3MuZXhhbXBsZS5jb20iLCJwb3J0IjoiNDQzIiwiaWQiOiIxMTExMTExMS0xMTExLTExMTEtMTExMS0xMTExMTExMTExMTEiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6IndzIiwidHlwZSI6Im5vbmUiLCJob3N0IjoiY2RuLmV4YW1wbGUuY29tIiwicGF0aCI6Ii93cz9lZD0yMDQ4IiwidGxzIjoidGxzIiwic25pIjoidm1lc3MuZXhhbXBsZS5jb20iLCJmcCI6ImNocm9tZSIsImFscG4iOiJoMixodHRwLzEuMSIsImFsbG93SW5zZWN1cmUiOiIxIn0=",
            "vmess://22222222-2222-2222-2222-222222222222@vmess-aead.example.com:443?encryption=aes-128-gcm&udp=0&packetEncoding=packet&security=tls&sni=vmess.example.com&fp=firefox&pcs=deadbeef&type=grpc&serviceName=vmess-grpc#VMess-AEAD",
            // vless (reality + vision, ws + early data, httpupgrade, h2, xhttp + extra)
            "vless://33333333-3333-3333-3333-333333333333@vless.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=pubKey123&sid=01ab&support-x25519mlkem768=true&alpn=h2,http/1.1#VLESS-Reality",
            "vless://44444444-4444-4444-4444-444444444444@ws.example.com:443?encryption=none&udp=0&security=tls&sni=ws.example.com&allowInsecure=1&type=ws&path=%2Fchat&host=cdn.example.com&max-early-data=2048&early-data-header-name=X-ED#VLESS-WS",
            "vless://55555555-5555-5555-5555-555555555555@hu.example.com:443?encryption=none&security=tls&type=httpupgrade&path=%2Fup&host=hu.example.com#VLESS-HU",
            "vless://55555555-5555-5555-5555-555555555556@h2.example.com:443?encryption=none&security=tls&sni=h2.example.com&type=h2&path=%2Fh2&host=cdn-h2.example.com#VLESS-H2",
            "vless://66666666-6666-6666-6666-666666666666@xhttp.example.com:443?encryption=none&security=tls&sni=xhttp.example.com&type=xhttp&path=%2Fxh&host=xhttp.example.com&mode=auto&extra=%7B%22noGRPCHeader%22%3Atrue%2C%22xPaddingBytes%22%3A%22100-200%22%7D#VLESS-XHTTP",
            // trojan (basic + special password + grpc + reality)
            "trojan://p%40ss%3Aw%2Frd%3F%23%26%3D@trojan.example.com:443?sni=trojan.example.com&fp=safari&fingerprint=cafebabe&allowInsecure=1&alpn=h2&type=grpc&serviceName=tr-grpc#Trojan%20Special",
            "trojan://secret@trojan-r.example.com:443?udp=0&security=reality&pbk=pk456&sid=abcd&sni=example.org&fp=chrome#Trojan-Reality",
            // hysteria (v1)
            "hysteria://hy1.example.com:36712?protocol=udp&auth=hy1-auth%3A123&peer=hy1.example.com&insecure=1&upmbps=50&downmbps=200&alpn=h3&obfs=xplus#Hysteria-v1",
            // hysteria2
            "hysteria2://hy2%3Apass%40word@hy2.example.com:443?sni=hy2.example.com&insecure=1&obfs=salamander&obfs-password=obfs%3Apw&alpn=h3&mport=20000-30000&hop-interval=30&pinSHA256=sha256pin&up=100%20Mbps&down=500%20Mbps#Hysteria2",
            // tuic (v5 uuid:password + v4 token with colon)
            "tuic://77777777-7777-7777-7777-777777777777:tuic%3Apass@tuic5.example.com:443?sni=tuic5.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3&disable_sni=1&reduce_rtt=1&allow_insecure=1#TUIC-v5",
            "tuic://tok%3Aen%40v4@tuic4.example.com:443?sni=tuic4.example.com#TUIC-v4",
            // anytls
            "anytls://any%3Apass%40123@anytls.example.com:443?udp=0&sni=anytls.example.com&fp=chrome&hpkp=pin123&insecure=1&alpn=h2,http/1.1&idle-session-check-interval=30&idle-session-timeout=60&min-idle-session=2&disable-reuse=1&client-metadata=billow#AnyTLS",
            // socks5 (with auth, ipv6, tls)
            "socks5://user%3A1:p%40ss%232@[::1]:1080?udp=0&tls=1&insecure=1#SOCKS5-IPv6",
            "socks5://socks.example.com:1080#SOCKS5-NoAuth",
            // http & https
            "http://u%401:p%3A2@http.example.com:8080#HTTP-Proxy",
            "https://user:pass@https.example.com:8443?sni=https.example.com&insecure=1#HTTPS-Proxy",
        ];

        for uri in cases {
            assert_roundtrip(uri);
        }
    }

    #[test]
    fn http_with_tls_serializes_as_https_and_accepts_https_type() {
        let http_tls = yaml_mapping(
            "name: Secure HTTP\ntype: http\nserver: proxy.example.com\nport: 8443\ntls: true\nsni: proxy.example.com\n",
        );
        let uri = serialize_node_to_uri(&http_tls).expect("http+tls serializes");
        assert!(uri.starts_with("https://"), "expected https://, got {uri}");
        assert_eq!(parse_uri(&uri).unwrap(), http_tls);

        let https_type = yaml_mapping(
            "name: Explicit HTTPS\ntype: https\nserver: proxy.example.com\nport: 8443\n",
        );
        let uri2 = serialize_node_to_uri(&https_type).expect("https serializes");
        assert!(uri2.starts_with("https://"), "expected https://, got {uri2}");
        let parsed = parse_uri(&uri2).unwrap();
        assert_eq!(parsed.get("type").and_then(Value::as_str), Some("http"));
        assert_eq!(parsed.get("tls").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn standard_vmess_node_serializes_to_base64_json() {
        let vmess = yaml_mapping(
            "name: VMess HK\ntype: vmess\nserver: hk.example.com\nport: 443\nuuid: 11111111-1111-1111-1111-111111111111\nalterId: 0\ncipher: auto\nudp: true\ntls: true\nservername: hk.example.com\nnetwork: ws\nws-opts:\n  path: /ws\n  headers:\n    Host: hk.example.com\n",
        );
        let uri = serialize_node_to_uri(&vmess).expect("vmess serializes");
        assert!(uri.starts_with("vmess://"));
        assert!(!uri.contains('@'), "expected base64 JSON VMess URI, got {uri}");
        assert_eq!(parse_uri(&uri).unwrap(), vmess);
    }

    #[test]
    fn rejects_unsupported_protocols_with_clear_reason() {
        let wg = yaml_mapping(
            "name: WG\ntype: wireguard\nserver: wg.example.com\nport: 51820\nip: 10.0.0.2\nprivate-key: priv\npublic-key: pub\n",
        );
        let err = serialize_node_to_uri(&wg).expect_err("wireguard should be rejected");
        assert!(
            err.contains("wireguard"),
            "expected protocol name in error, got: {err}"
        );
    }

    #[test]
    fn rejects_lossy_extension_fields_with_clear_reason() {
        let with_dialer = yaml_mapping(
            "name: Chained\ntype: socks5\nserver: 1.2.3.4\nport: 1080\ndialer-proxy: Relay\n",
        );
        let err = serialize_node_to_uri(&with_dialer).expect_err("dialer-proxy should be rejected");
        assert!(err.contains("dialer-proxy"), "unexpected err: {err}");

        let with_smux = yaml_mapping(
            "name: Smux\ntype: trojan\nserver: 1.2.3.4\nport: 443\npassword: pw\nsmux:\n  enabled: true\n",
        );
        let err = serialize_node_to_uri(&with_smux).expect_err("smux should be rejected");
        assert!(err.contains("smux"), "unexpected err: {err}");

        let with_extra_ws_header = yaml_mapping(
            "name: WS\ntype: vless\nserver: 1.2.3.4\nport: 443\nuuid: 11111111-1111-1111-1111-111111111111\nnetwork: ws\nws-opts:\n  path: /ws\n  headers:\n    Host: a.example.com\n    X-Custom: secret\n",
        );
        let err = serialize_node_to_uri(&with_extra_ws_header)
            .expect_err("extra ws headers should be rejected");
        assert!(err.contains("X-Custom"), "unexpected err: {err}");

        let ss_udp_false = yaml_mapping(
            "name: SS\ntype: ss\nserver: 1.2.3.4\nport: 8388\ncipher: aes-256-gcm\npassword: pw\nudp: false\n",
        );
        let err = serialize_node_to_uri(&ss_udp_false).expect_err("ss udp:false should be rejected");
        assert!(err.contains("udp"), "unexpected err: {err}");

        let multi_h2_host = yaml_mapping(
            "name: H2\ntype: vless\nserver: 1.2.3.4\nport: 443\nuuid: 11111111-1111-1111-1111-111111111111\nnetwork: h2\nh2-opts:\n  host:\n    - a.example.com\n    - b.example.com\n",
        );
        let err = serialize_node_to_uri(&multi_h2_host)
            .expect_err("multiple h2 hosts should be rejected");
        assert!(err.contains("h2-opts.host"), "unexpected err: {err}");
    }

    #[test]
    fn encodes_username_resembling_base64_user_pass_safely() {
        // Base64 of "foo:bar" is "Zm9vOmJhcg==" (len >= 8).
        let node = yaml_mapping(
            "name: Socks\ntype: socks5\nserver: 1.2.3.4\nport: 1080\nusername: Zm9vOmJhcg==\nudp: true\n",
        );
        let uri = serialize_node_to_uri(&node).expect("socks5 serializes");
        let reparsed = parse_uri(&uri).expect("socks5 reparses");
        assert_eq!(reparsed, node);
    }
}
