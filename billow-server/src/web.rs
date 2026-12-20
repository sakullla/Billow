use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, Response, StatusCode, header};

include!(concat!(env!("OUT_DIR"), "/embedded_web.rs"));

const FALLBACK_HTML: &[u8] = br#"<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Billow Server</title></head>
<body style="font-family:system-ui,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;line-height:1.6">
<h1>Billow Web Server</h1>
<p>Frontend assets were not embedded in this build. Run <code>npm run build</code> before building <code>billow-server</code>, or pass <code>--web-dir /path/to/dist</code>.</p>
</body>
</html>"#;

pub fn serve_web_asset(
    web_dir: Option<&Path>,
    raw_path: &str,
    accept_gzip: bool,
) -> Response<Body> {
    let clean = sanitize_web_path(raw_path);
    let candidate = if clean.is_empty() {
        "index.html"
    } else {
        &clean
    };

    if let Some(dir) = web_dir {
        if let Some((bytes, resolved_name)) = read_external_asset(dir, candidate) {
            return asset_response(bytes.into(), &resolved_name);
        }
        if !candidate.contains('.') {
            if let Some((bytes, resolved_name)) = read_external_asset(dir, "index.html") {
                return asset_response(bytes.into(), &resolved_name);
            }
        }
    }

    if let Some((bytes, compressed)) = embedded_asset(candidate) {
        if !compressed {
            return asset_response(Bytes::from_static(bytes), candidate);
        }
        let mut response = if accept_gzip {
            let mut response = asset_response(Bytes::from_static(bytes), candidate);
            response
                .headers_mut()
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            response
        } else {
            let mut decoded = Vec::new();
            if flate2::read::GzDecoder::new(bytes)
                .read_to_end(&mut decoded)
                .is_err()
            {
                return Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Body::empty())
                    .unwrap();
            }
            asset_response(decoded.into(), candidate)
        };
        response
            .headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        return response;
    }

    if candidate == "index.html" || !candidate.contains('.') {
        let html = embedded_asset("index.html")
            .map(|(bytes, _)| bytes)
            .unwrap_or(FALLBACK_HTML);
        return asset_response(Bytes::from_static(html), "index.html");
    }

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from("Not Found"))
        .unwrap()
}

fn sanitize_web_path(raw: &str) -> String {
    let trimmed = raw.trim_start_matches('/');
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

fn read_external_asset(dir: &Path, rel: &str) -> Option<(Vec<u8>, String)> {
    let root = dir.canonicalize().ok()?;
    let target: PathBuf = root.join(rel).canonicalize().ok()?;
    if !target.starts_with(&root) || !target.is_file() {
        return None;
    }
    let bytes = fs::read(&target).ok()?;
    Some((bytes, rel.to_string()))
}

fn asset_response(mut bytes: Bytes, name: &str) -> Response<Body> {
    // A failed API probe on a served panel must never silently open demo data.
    if name == "index.html" {
        if let Ok(html) = std::str::from_utf8(&bytes) {
            bytes = html
                .replacen(
                    "<head>",
                    r#"<head><meta name="billow-server" content="1">"#,
                    1,
                )
                .into();
        }
    }
    let mime = mime_guess::from_path(name)
        .first_or_octet_stream()
        .essence_str()
        .to_string();
    let cache = if name.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, cache)
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Frame-Options", "SAMEORIGIN")
        .header("Referrer-Policy", "no-referrer")
        .body(Body::from(bytes))
        .unwrap();
    if name == "index.html" {
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }
    resp
}
