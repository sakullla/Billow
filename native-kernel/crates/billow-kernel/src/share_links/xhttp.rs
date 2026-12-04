use serde_yaml::{Mapping, Value};

use super::{set_bool, set_str};

pub(super) fn apply_extra(extra: &Mapping, opts: &mut Mapping) {
    copy_headers(extra, opts);
    if extra.get("noGRPCHeader").and_then(Value::as_bool) == Some(true) {
        set_bool(opts, "no-grpc-header", true);
    }
    if let Some(value) = extra.get("xPaddingObfsMode").and_then(Value::as_bool) {
        set_bool(opts, "x-padding-obfs-mode", value);
    }
    copy_strings(
        extra,
        opts,
        &[
            ("xPaddingBytes", "x-padding-bytes"),
            ("xPaddingKey", "x-padding-key"),
            ("xPaddingHeader", "x-padding-header"),
            ("xPaddingPlacement", "x-padding-placement"),
            ("xPaddingMethod", "x-padding-method"),
            ("uplinkHTTPMethod", "uplink-http-method"),
            ("sessionPlacement", "session-placement"),
            ("sessionIDPlacement", "session-placement"),
            ("sessionKey", "session-key"),
            ("sessionIDKey", "session-key"),
            ("sessionIDTable", "session-table"),
            ("seqPlacement", "seq-placement"),
            ("seqKey", "seq-key"),
            ("uplinkDataPlacement", "uplink-data-placement"),
            ("uplinkDataKey", "uplink-data-key"),
        ],
    );
    copy_range(extra, opts, "sessionIDLength", "session-length");
    copy_numbers(
        extra,
        opts,
        &[
            ("uplinkChunkSize", "uplink-chunk-size"),
            ("scMaxEachPostBytes", "sc-max-each-post-bytes"),
            ("scMinPostsIntervalMs", "sc-min-posts-interval-ms"),
        ],
    );
    copy_reuse(extra, opts);
    if let Some(download) = extra.get("downloadSettings").and_then(Value::as_mapping) {
        let download = download_options(download);
        if !download.is_empty() {
            opts.insert(Value::from("download-settings"), Value::Mapping(download));
        }
    }
}

fn download_options(settings: &Mapping) -> Mapping {
    let mut opts = Mapping::new();
    copy_strings(settings, &mut opts, &[("address", "server")]);
    copy_numbers(settings, &mut opts, &[("port", "port")]);
    let security = settings
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let reality = security.eq_ignore_ascii_case("reality");
    if reality || security.eq_ignore_ascii_case("tls") {
        set_bool(&mut opts, "tls", true);
        if let Some(tls) = settings.get("tlsSettings").and_then(Value::as_mapping) {
            copy_strings(
                tls,
                &mut opts,
                &[
                    ("serverName", "servername"),
                    ("fingerprint", "client-fingerprint"),
                ],
            );
            if tls.get("allowInsecure").and_then(Value::as_bool) == Some(true) {
                set_bool(&mut opts, "skip-cert-verify", true);
            }
            if let Some(alpn) = tls.get("alpn").and_then(Value::as_sequence) {
                let names: Vec<_> = alpn
                    .iter()
                    .filter(|name| name.is_string())
                    .cloned()
                    .collect();
                if !names.is_empty() {
                    opts.insert(Value::from("alpn"), Value::Sequence(names));
                }
            }
        }
    }
    if reality {
        if let Some(settings) = settings.get("realitySettings").and_then(Value::as_mapping) {
            let mut reality = Mapping::new();
            copy_strings(
                settings,
                &mut reality,
                &[("publicKey", "public-key"), ("shortId", "short-id")],
            );
            if !reality.is_empty() {
                opts.insert(Value::from("reality-opts"), Value::Mapping(reality));
            }
        }
    }
    if let Some(xhttp) = settings.get("xhttpSettings").and_then(Value::as_mapping) {
        copy_strings(xhttp, &mut opts, &[("host", "host"), ("path", "path")]);
        copy_headers(xhttp, &mut opts);
        if let Some(extra) = xhttp.get("extra").and_then(Value::as_mapping) {
            copy_reuse(extra, &mut opts);
        }
    }
    opts
}

fn copy_reuse(extra: &Mapping, opts: &mut Mapping) {
    let Some(xmux) = extra.get("xmux").and_then(Value::as_mapping) else {
        return;
    };
    let mut reuse = Mapping::new();
    for (from, to) in [
        ("maxConnections", "max-connections"),
        ("maxConcurrency", "max-concurrency"),
        ("cMaxReuseTimes", "c-max-reuse-times"),
        ("hMaxRequestTimes", "h-max-request-times"),
        ("hMaxReusableSecs", "h-max-reusable-secs"),
    ] {
        copy_range(xmux, &mut reuse, from, to);
    }
    copy_numbers(
        xmux,
        &mut reuse,
        &[("hKeepAlivePeriod", "h-keep-alive-period")],
    );
    if !reuse.is_empty() {
        opts.insert(Value::from("reuse-settings"), Value::Mapping(reuse));
    }
}

fn copy_headers(source: &Mapping, opts: &mut Mapping) {
    if let Some(headers) = source
        .get("headers")
        .and_then(Value::as_mapping)
        .filter(|headers| !headers.is_empty())
    {
        opts.insert(Value::from("headers"), Value::Mapping(headers.clone()));
    }
}

fn copy_strings(source: &Mapping, opts: &mut Mapping, fields: &[(&str, &str)]) {
    for &(from, to) in fields {
        if let Some(value) = source
            .get(from)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            set_str(opts, to, value);
        }
    }
}

fn copy_range(source: &Mapping, opts: &mut Mapping, from: &str, to: &str) {
    match source.get(from) {
        Some(Value::String(value)) if !value.is_empty() => set_str(opts, to, value),
        Some(value) if value.is_number() => copy_numbers(source, opts, &[(from, to)]),
        _ => {}
    }
}

fn copy_numbers(source: &Mapping, opts: &mut Mapping, fields: &[(&str, &str)]) {
    for &(from, to) in fields {
        if let Some(value) = source.get(from).and_then(Value::as_f64) {
            opts.insert(Value::from(to), Value::from(value as i64));
        }
    }
}
