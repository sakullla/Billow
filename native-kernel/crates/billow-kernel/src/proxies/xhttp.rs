use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, HeaderValue, Method, header::HeaderName, uri::Authority};
use rand::Rng;
use serde_yaml::{Mapping, Value};

use super::{
    ConfigError, Entry, RealitySettings, TlsSecurity, TlsSettings, block_bool, block_int,
    block_string, parse_reality, parse_tls_security, reject_block_keys, validate_reality,
};
use crate::outbound::xhttp::Pool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpVersion {
    H1,
    H2,
    H3,
}

impl HttpVersion {
    pub(crate) fn alpn(self) -> &'static str {
        match self {
            Self::H1 => "http/1.1",
            Self::H2 => "h2",
            Self::H3 => "h3",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Placement {
    Path,
    Query(String),
    Header(HeaderName),
    Cookie(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PaddingPlacement {
    Field(Placement),
    QueryInHeader(HeaderName, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaddingMethod {
    RepeatX,
    Tokenish,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionId {
    Hex,
    Uuid,
    Custom { table: String, length: Range },
}

impl SessionId {
    pub(crate) fn generate(&self) -> String {
        match self {
            Self::Hex => hex::encode(rand::random::<[u8; 16]>()),
            Self::Uuid => uuid::Uuid::new_v4().to_string(),
            Self::Custom { table, length } => {
                let mut rng = rand::thread_rng();
                let len = rng.gen_range(length.0..=length.1);
                (0..len)
                    .map(|_| char::from(table.as_bytes()[rng.gen_range(0..table.len())]))
                    .collect()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DataPlacement {
    Body,
    Header(String),
    Cookie(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Range(usize, usize);

impl Range {
    pub(crate) fn sample(self) -> usize {
        rand::thread_rng().gen_range(self.0..=self.1)
    }

    pub(crate) fn sample_limit(self) -> Option<usize> {
        (self.1 != 0).then(|| self.sample())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReuseLimits {
    pub(crate) max_concurrency: Range,
    pub(crate) max_connections: Range,
    pub(crate) max_reuses: Range,
    pub(crate) max_requests: Range,
    pub(crate) max_age: Range,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Security {
    Tls(TlsSecurity),
    Reality(RealitySettings),
}

impl Security {
    fn option(&self) -> Option<&'static str> {
        match self {
            Self::Tls(TlsSecurity::None) => None,
            Self::Tls(TlsSecurity::ShadowTls { .. }) => Some("shadow-tls-opts"),
            Self::Tls(TlsSecurity::Jls { .. }) => Some("jls-opts"),
            Self::Tls(TlsSecurity::Restls(_)) => Some("restls-opts"),
            Self::Reality(_) => Some("reality-opts"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequestSettings {
    pub(crate) version: HttpVersion,
    pub(crate) authority: Authority,
    pub(crate) path: String,
    pub(crate) headers: HeaderMap,
    pub(crate) pool: Option<Arc<Pool>>,
    pub(crate) security: Security,
    keep_alive: i64,
}

impl RequestSettings {
    pub(crate) fn keep_alive(&self) -> Option<Duration> {
        match self.keep_alive {
            0 => match self.version {
                HttpVersion::H1 => None,
                HttpVersion::H2 => Some(Duration::from_secs(45)),
                HttpVersion::H3 => Some(Duration::from_secs(10)),
            },
            seconds if seconds < 0 => None,
            seconds => Some(Duration::from_secs(seconds as u64)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DownloadSettings {
    pub(crate) request: RequestSettings,
    pub(crate) server: String,
    pub(crate) port: u16,
    pub(crate) tls: Option<TlsSettings>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpSettings {
    pub(crate) mode: Mode,
    pub(crate) request: RequestSettings,
    pub(crate) download: Option<DownloadSettings>,
    pub(crate) method: Method,
    pub(crate) no_grpc_header: bool,
    pub(crate) session: Placement,
    pub(crate) session_id: SessionId,
    pub(crate) seq: Placement,
    pub(crate) padding: Range,
    pub(crate) padding_placement: PaddingPlacement,
    pub(crate) padding_method: PaddingMethod,
    pub(crate) data: DataPlacement,
    pub(crate) chunk: Range,
    pub(crate) post_bytes: Range,
    pub(crate) post_delay_ms: Range,
}

impl XhttpSettings {
    pub(crate) fn needs_split(&self) -> bool {
        self.download.is_some()
            || (self.mode != Mode::StreamOne && self.request.version == HttpVersion::H1)
    }

    pub(crate) fn uses_quic(&self) -> bool {
        self.request.version == HttpVersion::H3
            || self.download_request().version == HttpVersion::H3
    }

    pub(crate) fn needs_transport_dial(&self) -> bool {
        self.needs_split() || self.uses_quic() || self.request.pool.is_some()
    }

    pub(crate) fn invalidate_pools(&self) {
        for request in std::iter::once(&self.request)
            .chain(self.download.as_ref().map(|download| &download.request))
        {
            if let Some(pool) = &request.pool {
                pool.invalidate();
            }
        }
    }

    pub(crate) fn download_request(&self) -> &RequestSettings {
        self.download
            .as_ref()
            .map_or(&self.request, |download| &download.request)
    }
}

impl Entry<'_> {
    pub(super) fn xhttp_settings(
        &mut self,
        server: &str,
        port: u16,
        tls_enabled: bool,
        tls: &TlsSettings,
        reality: Option<&RealitySettings>,
    ) -> Result<Arc<XhttpSettings>, ConfigError> {
        const OPT: &str = "xhttp-opts";
        let empty = Mapping::new();
        let block = self.block(OPT)?.unwrap_or(&empty);
        reject_block_keys(
            self,
            OPT,
            block,
            &[
                // Imported Xray links retain this field. Mihomo's pinned
                // XHTTPOptions has no extra field and does not apply it.
                "extra",
                "path",
                "host",
                "mode",
                "headers",
                "no-grpc-header",
                "x-padding-bytes",
                "x-padding-obfs-mode",
                "x-padding-key",
                "x-padding-header",
                "x-padding-placement",
                "x-padding-method",
                "uplink-http-method",
                "session-placement",
                "session-key",
                "session-table",
                "session-length",
                "seq-placement",
                "seq-key",
                "uplink-data-placement",
                "uplink-data-key",
                "uplink-chunk-size",
                "sc-max-each-post-bytes",
                "sc-min-posts-interval-ms",
                "download-settings",
                "reuse-settings",
            ],
        )?;
        let version = http_version(self, tls, tls_enabled, "alpn")?;
        let security = resolve_security(self, "", None, reality.cloned())?;
        validate_security(self, "", &security, server, tls_enabled, tls, version)?;
        let get = |key| block_string(self, OPT, block, key);
        let unsupported_value = |key: &str, value: &str| {
            self.unsupported(format!(
                "option '{OPT}.{key}' value '{value}' is not implemented"
            ))
        };
        let token = |key, value: &str| {
            value
                .parse::<HeaderName>()
                .map_err(|err| self.invalid(format!("option '{OPT}.{key}': {err}")))
        };
        let placement = |name, key_name, header_default, key_default| {
            let key = get(key_name)?;
            Ok(match get(name)?.as_str() {
                "" | "path" => Placement::Path,
                "query" => Placement::Query(default(key, key_default)),
                "header" => Placement::Header(token(key_name, &default(key, header_default))?),
                "cookie" => {
                    let key = default(key, key_default);
                    token(key_name, &key)?;
                    Placement::Cookie(key)
                }
                other => return Err(unsupported_value(name, other)),
            })
        };
        let session = placement("session-placement", "session-key", "x-session", "x_session")?;
        let seq = placement("seq-placement", "seq-key", "x-seq", "x_seq")?;
        let download_block = block
            .get("download-settings")
            .filter(|value| !value.is_null());
        let mode = match get("mode")?.as_str() {
            "" | "auto" if matches!(security, Security::Reality(_)) => {
                if download_block.is_some() {
                    Mode::StreamUp
                } else {
                    Mode::StreamOne
                }
            }
            "" | "auto" | "packet-up" => Mode::PacketUp,
            "stream-one" => Mode::StreamOne,
            "stream-up" => Mode::StreamUp,
            other => return Err(unsupported_value("mode", other)),
        };
        let path_meta = matches!(session, Placement::Path) || matches!(seq, Placement::Path);
        let host = get("host")?;
        let (pool, keep_alive) = reuse_settings(self, OPT, block, 0)?;
        let request = RequestSettings {
            version,
            authority: authority(self, OPT, &host, server, tls.sni.as_deref())?,
            path: path(get("path")?, path_meta),
            headers: headers(self, OPT, block)?.unwrap_or_default(),
            pool,
            security,
            keep_alive,
        };
        let download = match download_block {
            None => None,
            Some(Value::Mapping(download)) if mode != Mode::StreamOne => {
                Some(self.xhttp_download(
                    download,
                    &request,
                    &host,
                    server,
                    port,
                    tls_enabled,
                    tls,
                    path_meta,
                )?)
            }
            Some(Value::Mapping(_)) => {
                return Err(self.invalid(
                    "option 'xhttp-opts.download-settings' cannot be used with stream-one",
                ));
            }
            Some(_) => {
                return Err(self.invalid("option 'xhttp-opts.download-settings' must be a mapping"));
            }
        };

        let method = default(get("uplink-http-method")?, "POST")
            .parse::<Method>()
            .map_err(|err| self.invalid(format!("option '{OPT}.uplink-http-method': {err}")))?;
        if method == Method::GET {
            return Err(self.invalid("option 'xhttp-opts.uplink-http-method' must carry an upload (GET is reserved for download)"));
        }

        let range = |key, fallback, min, max| {
            let value = match block.get(key) {
                Some(Value::Number(n)) => n.to_string(),
                _ => get(key)?,
            };
            let value = default(value.trim().to_string(), fallback);
            let (low, high) = value.split_once('-').unwrap_or((&value, &value));
            match (low.trim().parse::<usize>(), high.trim().parse::<usize>()) {
                (Ok(low), Ok(high)) if low >= min && low <= high && high <= max => {
                    Ok(Range(low, high))
                }
                _ => Err(self.invalid(format!(
                    "option '{OPT}.{key}' must be a number or range within {min}..={max}"
                ))),
            }
        };
        let session_id = match get("session-table")?.as_str() {
            "" => SessionId::Hex,
            "uuid" => SessionId::Uuid,
            table => {
                let table = resolve_session_table(table);
                if !table.is_ascii() {
                    return Err(self.invalid(
                        "option 'xhttp-opts.session-table' must contain only ASCII characters",
                    ));
                }
                let length = range("session-length", "16-32", 1, 16 * 1024)?;
                if !enough_session_ids(table.len(), length) {
                    return Err(self.invalid("options 'xhttp-opts.session-table' and 'xhttp-opts.session-length' must allow at least 2^31 session IDs"));
                }
                SessionId::Custom {
                    table: table.into(),
                    length,
                }
            }
        };
        let padding = range("x-padding-bytes", "100-1000", 0, 16 * 1024)?;
        let (padding_placement, padding_method) =
            if block_bool(self, OPT, block, "x-padding-obfs-mode")? {
                let key = get("x-padding-key")?;
                let header = || token("x-padding-header", &get("x-padding-header")?);
                let method = if get("x-padding-method")? == "tokenish" {
                    PaddingMethod::Tokenish
                } else {
                    PaddingMethod::RepeatX
                };
                let placement = match get("x-padding-placement")?.as_str() {
                    "queryInHeader" => PaddingPlacement::QueryInHeader(header()?, key),
                    "header" => PaddingPlacement::Field(Placement::Header(header()?)),
                    "query" => PaddingPlacement::Field(Placement::Query(key)),
                    "cookie" => {
                        token("x-padding-key", &key)?;
                        PaddingPlacement::Field(Placement::Cookie(key))
                    }
                    other => return Err(unsupported_value("x-padding-placement", other)),
                };
                (placement, method)
            } else {
                (
                    PaddingPlacement::QueryInHeader(http::header::REFERER, "x_padding".into()),
                    PaddingMethod::RepeatX,
                )
            };

        let data_key = get("uplink-data-key")?;
        let (data, default_chunk) = match get("uplink-data-placement")?.as_str() {
            "" | "auto" | "body" => (DataPlacement::Body, "0"),
            "header" => {
                token("uplink-data-key", &format!("{data_key}-0"))?;
                (DataPlacement::Header(data_key), "3072-4096")
            }
            "cookie" => {
                token("uplink-data-key", &format!("{data_key}_0"))?;
                (DataPlacement::Cookie(data_key), "2048-3072")
            }
            other => return Err(unsupported_value("uplink-data-placement", other)),
        };
        let chunk = match range("uplink-chunk-size", default_chunk, 0, 16 * 1024)? {
            Range(0, 0) => match default_chunk {
                "3072-4096" => Range(3072, 4096),
                "2048-3072" => Range(2048, 3072),
                _ => Range(0, 0),
            },
            Range(a, b) => Range(a.max(64), b.max(64)),
        };
        Ok(Arc::new(XhttpSettings {
            mode,
            request,
            download,
            method,
            no_grpc_header: block_bool(self, OPT, block, "no-grpc-header")?,
            session,
            session_id,
            seq,
            padding,
            padding_placement,
            padding_method,
            data,
            chunk,
            post_bytes: range("sc-max-each-post-bytes", "1000000", 1, 16 * 1024 * 1024)?,
            post_delay_ms: range("sc-min-posts-interval-ms", "30", 1, 60_000)?,
        }))
    }

    fn xhttp_download(
        &self,
        block: &Mapping,
        upload: &RequestSettings,
        upload_host: &str,
        upload_server: &str,
        upload_port: u16,
        upload_tls: bool,
        inherited: &TlsSettings,
        path_meta: bool,
    ) -> Result<DownloadSettings, ConfigError> {
        const OPT: &str = "xhttp-opts.download-settings";
        reject_block_keys(
            self,
            OPT,
            block,
            &[
                "host",
                "path",
                "headers",
                "server",
                "port",
                "tls",
                "alpn",
                "servername",
                "skip-cert-verify",
                "name-cert-verify",
                "fingerprint",
                "certificate",
                "private-key",
                "client-fingerprint",
                "ech-opts",
                "reuse-settings",
                "reality-opts",
                "shadow-tls-opts",
                "jls-opts",
                "restls-opts",
            ],
        )?;
        let has = |key: &str| block.get(key).is_some_and(|value| !value.is_null());
        let mut entry = Entry {
            mapping: block,
            index: self.index,
            name: self.name.clone(),
            kind: self.kind.clone(),
            used: Default::default(),
        };
        let server = if has("server") {
            entry.server()?
        } else {
            upload_server.into()
        };
        let port = if has("port") {
            entry.port()?
        } else {
            upload_port
        };
        let use_tls = entry.bool("tls")?.unwrap_or(upload_tls);
        let mut tls = inherited.clone();
        let parsed = entry.tls_settings(false, true, use_tls)?;
        if has("alpn") {
            tls.alpn = parsed.alpn;
        }
        let version = http_version(self, &tls, use_tls, "xhttp-opts.download-settings.alpn")?;
        if has("servername") {
            tls.sni = entry.string("servername")?.filter(|s| !s.is_empty());
        }
        if has("skip-cert-verify") {
            tls.skip_cert_verify = parsed.skip_cert_verify;
        }
        if has("name-cert-verify") {
            tls.name_cert_verify = parsed.name_cert_verify;
        }
        if has("fingerprint") {
            tls.fingerprint = parsed.fingerprint;
        }
        if has("certificate") {
            tls.certificate = parsed.certificate;
        }
        if has("private-key") {
            tls.private_key = parsed.private_key;
        }
        if has("ech-opts") {
            tls.ech = parsed.ech;
        }
        if has("client-fingerprint") {
            tls.client_fingerprint = entry.client_fingerprint()?;
        }
        let reality = parse_reality(&mut entry, "xhttp-opts.download-settings.reality-opts")?;
        let prefix = "xhttp-opts.download-settings.";
        let security = resolve_security(&mut entry, prefix, Some(&upload.security), reality)?;
        validate_security(self, prefix, &security, &server, use_tls, &tls, version)?;
        let host = entry.string("host")?.unwrap_or_else(|| upload_host.into());
        let (pool, keep_alive) = reuse_settings(self, OPT, block, upload.keep_alive)?;
        let request = RequestSettings {
            version,
            authority: authority(self, OPT, &host, &server, tls.sni.as_deref())?,
            path: entry
                .string("path")?
                .map(|value| path(value, path_meta))
                .unwrap_or_else(|| upload.path.clone()),
            headers: headers(self, OPT, block)?.unwrap_or_else(|| upload.headers.clone()),
            pool,
            security,
            keep_alive,
        };
        Ok(DownloadSettings {
            request,
            server,
            port,
            tls: use_tls.then_some(tls),
        })
    }
}

fn resolve_security(
    entry: &mut Entry<'_>,
    prefix: &str,
    inherited: Option<&Security>,
    reality: Option<RealitySettings>,
) -> Result<Security, ConfigError> {
    let tls = Security::Tls(parse_tls_security(entry, prefix)?);
    let reality = reality.map(Security::Reality);
    // Each field overrides only its own mode. An explicit disabled value
    // clears that mode, while any other inherited protection still applies.
    let inherited = inherited.filter(|mode| {
        mode.option()
            .is_some_and(|key| entry.mapping.get(key).is_none_or(Value::is_null))
    });
    let mut modes = [Some(&tls), reality.as_ref(), inherited]
        .into_iter()
        .flatten()
        .filter_map(|mode| mode.option().map(|key| (mode, key)));
    let Some((mode, key)) = modes.next() else {
        return Ok(Security::Tls(TlsSecurity::None));
    };
    if let Some((_, conflict)) = modes.next() {
        return Err(entry.unsupported(format!(
            "options '{prefix}{key}' and '{prefix}{conflict}' are mutually exclusive"
        )));
    }
    Ok(mode.clone())
}

fn validate_security(
    entry: &Entry<'_>,
    prefix: &str,
    security: &Security,
    server: &str,
    use_tls: bool,
    tls: &TlsSettings,
    version: HttpVersion,
) -> Result<(), ConfigError> {
    let Some(key) = security.option() else {
        return Ok(());
    };
    let field = format!("{prefix}{key}");
    if version == HttpVersion::H3 {
        return Err(entry.unsupported(format!(
            "option '{field}' is unavailable with XHTTP over HTTP/3"
        )));
    }
    if matches!(security, Security::Reality(_)) {
        return validate_reality(entry, &field, server, use_tls, tls);
    }
    if !use_tls {
        return Err(entry.unsupported(format!("option '{field}' requires TLS")));
    }
    if tls.ech.is_some() {
        return Err(entry.unsupported(format!("option '{field}' cannot be combined with ECH")));
    }
    Ok(())
}

fn resolve_session_table(name: &str) -> &str {
    match name {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        custom => custom,
    }
}

fn enough_session_ids(symbols: usize, Range(min, max): Range) -> bool {
    let mut count = 0usize;
    let mut term = symbols.saturating_pow(min as u32);
    for _ in min..=max {
        count = count.saturating_add(term);
        if count >= 1 << 31 {
            return true;
        }
        term = term.saturating_mul(symbols);
    }
    false
}

fn reuse_settings(
    entry: &Entry<'_>,
    base: &str,
    block: &Mapping,
    inherited_keep_alive: i64,
) -> Result<(Option<Arc<Pool>>, i64), ConfigError> {
    let Some(value) = block.get("reuse-settings").filter(|value| !value.is_null()) else {
        return Ok((None, inherited_keep_alive));
    };
    let option = format!("{base}.reuse-settings");
    let block = value
        .as_mapping()
        .ok_or_else(|| entry.invalid(format!("option '{option}' must be a mapping")))?;
    reject_block_keys(
        entry,
        &option,
        block,
        &[
            "max-concurrency",
            "max-connections",
            "c-max-reuse-times",
            "h-max-request-times",
            "h-max-reusable-secs",
            "h-keep-alive-period",
        ],
    )?;
    let range = |key| {
        let value = match block.get(key) {
            Some(Value::Number(value)) => value.to_string(),
            _ => block_string(entry, &option, block, key)?,
        };
        let value = default(value.trim().into(), "0");
        let (low, high) = value.split_once('-').unwrap_or((&value, &value));
        match (low.trim().parse::<u32>(), high.trim().parse::<u32>()) {
            (Ok(low), Ok(high)) if low <= high => Ok(Range(low as usize, high as usize)),
            _ => Err(entry.invalid(format!(
                "option '{option}.{key}' must be a nonnegative integer or range"
            ))),
        }
    };
    let limits = ReuseLimits {
        max_concurrency: range("max-concurrency")?,
        max_connections: range("max-connections")?,
        max_reuses: range("c-max-reuse-times")?,
        max_requests: range("h-max-request-times")?,
        max_age: range("h-max-reusable-secs")?,
    };
    let keep_alive = block_int(entry, &option, block, "h-keep-alive-period")?;
    if keep_alive > i64::from(u32::MAX) {
        return Err(entry.invalid(format!(
            "option '{option}.h-keep-alive-period' is too large"
        )));
    }
    Ok((Some(Arc::new(Pool::new(limits))), keep_alive))
}

fn default(value: String, fallback: &str) -> String {
    if value.is_empty() {
        fallback.into()
    } else {
        value
    }
}

fn http_version(
    entry: &Entry<'_>,
    tls: &TlsSettings,
    use_tls: bool,
    key: &str,
) -> Result<HttpVersion, ConfigError> {
    match tls.alpn.as_slice() {
        [protocol] if protocol == "http/1.1" => Ok(HttpVersion::H1),
        [protocol] if protocol == "h3" && use_tls => Ok(HttpVersion::H3),
        [protocol] if protocol == "h3" => Err(entry.invalid(format!(
            "option '{key}' requires TLS for VLESS XHTTP over HTTP/3"
        ))),
        _ => Ok(HttpVersion::H2),
    }
}

fn authority(
    entry: &Entry<'_>,
    option: &str,
    host: &str,
    server: &str,
    sni: Option<&str>,
) -> Result<Authority, ConfigError> {
    let mut host = host.to_string();
    if host.is_empty() {
        host = sni.unwrap_or(server).to_string();
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            host = format!("[{host}]");
        }
    }
    host.parse()
        .map_err(|err| entry.invalid(format!("option '{option}.host': {err}")))
}

fn path(path: String, path_meta: bool) -> String {
    let mut path = crate::outbound::http_mask::escape_path(&path);
    if path_meta && !path.ends_with('/') {
        path.push('/');
    }
    path
}

fn headers(
    entry: &Entry<'_>,
    option: &str,
    block: &Mapping,
) -> Result<Option<HeaderMap>, ConfigError> {
    let Some(value) = block.get("headers").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let invalid = |message: &str| entry.invalid(format!("option '{option}.headers' {message}"));
    let map = value
        .as_mapping()
        .ok_or_else(|| invalid("must be a mapping"))?;
    let mut headers = HeaderMap::new();
    for (name, value) in map {
        let name: HeaderName = name
            .as_str()
            .ok_or_else(|| invalid("names must be strings"))?
            .parse()
            .map_err(|err| invalid(&format!("contains an invalid name: {err}")))?;
        let value: HeaderValue = value
            .as_str()
            .ok_or_else(|| invalid("values must be strings"))?
            .parse()
            .map_err(|err| invalid(&format!("contains an invalid value: {err}")))?;
        headers.insert(name, value);
    }
    Ok(Some(headers))
}
