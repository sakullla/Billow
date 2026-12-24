//! Network diagnostics that go beyond the exit-IP card: service availability
//! checks (R1) and DNS / IPv6 / WebRTC leak judgement (R2).
//!
//! Everything that decides an outcome is a pure function over captured
//! responses so the heuristics can be covered with fixtures. The transport
//! functions only fetch through the supplied proxy URL, never touch the
//! kernel or the user's group selection, and honour a shared cancel flag.

use std::collections::{BTreeSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::diagnostics::ExitIp;

/// Concurrent service checks per run.
pub const PROBE_CONCURRENCY: usize = 8;
/// Default upper bound for one response body.
pub const PROBE_BODY_LIMIT: u64 = 256 * 1024;
const BODY_LIMIT_512K: u64 = 512 * 1024;
const BODY_LIMIT_1M: u64 = 1024 * 1024;
const BODY_LIMIT_2M: u64 = 2 * 1024 * 1024;
const PROBE_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";
const BROWSER_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";
const YOUTUBE_CONSENT_COOKIE: &str = "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; GPS=1; VISITOR_INFO1_LIVE=4VwPMkB7W5A; PREF=tz=Asia.Shanghai";

pub const REASON_CANCELLED: &str = "cancelled";
pub const REASON_TIMEOUT: &str = "timeout";

// ---------------------------------------------------------------------------
// Service availability (R1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Available,
    Restricted,
    Unavailable,
    Failed,
}

/// Outcome of one service check. `reason` is a stable code (or a transport
/// message for `failed`) that the UI localises; `region` is what the service
/// reported, when it reported anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeVerdict {
    pub status: ProbeStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ProbeVerdict {
    pub fn available(region: Option<String>) -> Self {
        Self { status: ProbeStatus::Available, region, reason: None }
    }
    pub fn restricted(reason: &str, region: Option<String>) -> Self {
        Self { status: ProbeStatus::Restricted, region, reason: Some(reason.to_string()) }
    }
    pub fn unavailable(reason: &str, region: Option<String>) -> Self {
        Self { status: ProbeStatus::Unavailable, region, reason: Some(reason.to_string()) }
    }
    pub fn failed(reason: impl Into<String>) -> Self {
        Self { status: ProbeStatus::Failed, region: None, reason: Some(reason.into()) }
    }
}

/// One captured HTTP exchange. A transport failure is recorded with
/// `status == 0` and the message in `error`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub error: Option<String>,
}

impl ProbeResponse {
    pub fn new(status: u16, final_url: &str, headers: &[(&str, &str)], body: &str) -> Self {
        Self {
            status,
            final_url: final_url.to_string(),
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: body.to_string(),
            error: None,
        }
    }

    pub fn transport_error(message: &str) -> Self {
        Self { error: Some(message.to_string()), ..Default::default() }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMethod {
    Get,
    Post,
}

/// One HTTP request specification for a built-in service check.
#[derive(Debug, Clone, Copy)]
pub struct ProbeRequestSpec {
    pub url: &'static str,
    pub method: ProbeMethod,
    pub headers: &'static [(&'static str, &'static str)],
    pub body: Option<&'static str>,
    pub body_limit: u64,
}

impl ProbeRequestSpec {
    pub const fn get(url: &'static str, body_limit: u64) -> Self {
        Self { url, method: ProbeMethod::Get, headers: &[], body: None, body_limit }
    }

    pub const fn get_with_headers(
        url: &'static str,
        headers: &'static [(&'static str, &'static str)],
        body_limit: u64,
    ) -> Self {
        Self { url, method: ProbeMethod::Get, headers, body: None, body_limit }
    }

    pub const fn post(
        url: &'static str,
        headers: &'static [(&'static str, &'static str)],
        body: &'static str,
        body_limit: u64,
    ) -> Self {
        Self { url, method: ProbeMethod::Post, headers, body: Some(body), body_limit }
    }
}

/// A built-in service check: the requests fetched in order and the judgement
/// over their responses. The list is curated and updated with app releases.
#[derive(Debug, Clone, Copy)]
pub struct ServiceProbe {
    pub id: &'static str,
    pub name: &'static str,
    pub urls: &'static [&'static str],
    pub requests: &'static [ProbeRequestSpec],
    pub judge: fn(&[ProbeResponse]) -> ProbeVerdict,
}

const YOUTUBE_HEADERS: &[(&str, &str)] = &[
    ("Accept-Language", "en"),
    ("Cookie", YOUTUBE_CONSENT_COOKIE),
];
const TIKTOK_API_HEADERS: &[(&str, &str)] = &[
    ("Accept", "application/json, text/plain, */*"),
    ("Referer", "https://www.tiktok.com/"),
];
const CLAUDE_API_HEADERS: &[(&str, &str)] = &[
    ("Accept", "application/json"),
    ("Content-Type", "application/json"),
    ("anthropic-version", "2023-06-01"),
];

pub const SERVICES: &[ServiceProbe] = &[
    ServiceProbe {
        id: "chatgpt",
        name: "ChatGPT",
        urls: &["https://chatgpt.com/cdn-cgi/trace", "https://ios.chat.openai.com/"],
        requests: &[
            ProbeRequestSpec::get("https://chatgpt.com/cdn-cgi/trace", PROBE_BODY_LIMIT),
            ProbeRequestSpec::get("https://ios.chat.openai.com/", PROBE_BODY_LIMIT),
        ],
        judge: judge_chatgpt,
    },
    ServiceProbe {
        id: "claude",
        name: "Claude",
        urls: &[
            "https://claude.ai/cdn-cgi/trace",
            "https://claude.ai/",
            "https://api.anthropic.com/v1/messages",
        ],
        requests: &[
            ProbeRequestSpec::get("https://claude.ai/cdn-cgi/trace", PROBE_BODY_LIMIT),
            ProbeRequestSpec::get("https://claude.ai/", PROBE_BODY_LIMIT),
            ProbeRequestSpec::post("https://api.anthropic.com/v1/messages", CLAUDE_API_HEADERS, "{}", PROBE_BODY_LIMIT),
        ],
        judge: judge_claude,
    },
    ServiceProbe {
        id: "gemini",
        name: "Gemini",
        urls: &["https://gemini.google.com/"],
        requests: &[ProbeRequestSpec::get("https://gemini.google.com/", BODY_LIMIT_1M)],
        judge: judge_gemini,
    },
    ServiceProbe {
        id: "netflix",
        name: "Netflix",
        // Licensed titles first, then Netflix Original 80018499 to distinguish Originals Only vs Restricted.
        urls: &[
            "https://www.netflix.com/title/81280792",
            "https://www.netflix.com/title/70143836",
            "https://www.netflix.com/title/80018499",
        ],
        requests: &[
            ProbeRequestSpec::get("https://www.netflix.com/title/81280792", BODY_LIMIT_2M),
            ProbeRequestSpec::get("https://www.netflix.com/title/70143836", BODY_LIMIT_2M),
            ProbeRequestSpec::get("https://www.netflix.com/title/80018499", BODY_LIMIT_2M),
        ],
        judge: judge_netflix,
    },
    ServiceProbe {
        id: "youtube_premium",
        name: "YouTube Premium",
        urls: &["https://www.youtube.com/premium"],
        requests: &[ProbeRequestSpec::get_with_headers("https://www.youtube.com/premium", YOUTUBE_HEADERS, BODY_LIMIT_512K)],
        judge: judge_youtube_premium,
    },
    ServiceProbe {
        id: "disney_plus",
        name: "Disney+",
        urls: &["https://www.disneyplus.com/", "https://www.disneyplus.com/home"],
        requests: &[
            ProbeRequestSpec::get("https://www.disneyplus.com/", BODY_LIMIT_512K),
            ProbeRequestSpec::get("https://www.disneyplus.com/home", BODY_LIMIT_512K),
        ],
        judge: judge_disney_plus,
    },
    ServiceProbe {
        id: "spotify",
        name: "Spotify",
        urls: &["https://open.spotify.com/", "https://www.spotify.com/tw/signup"],
        requests: &[
            ProbeRequestSpec::get("https://open.spotify.com/", BODY_LIMIT_512K),
            ProbeRequestSpec::get("https://www.spotify.com/tw/signup", BODY_LIMIT_512K),
        ],
        judge: judge_spotify,
    },
    ServiceProbe {
        id: "tiktok",
        name: "TikTok",
        urls: &["https://www.tiktok.com/passport/web/store_region/", "https://www.tiktok.com/"],
        requests: &[
            ProbeRequestSpec::post("https://www.tiktok.com/passport/web/store_region/", TIKTOK_API_HEADERS, "", 32 * 1024),
            ProbeRequestSpec::get("https://www.tiktok.com/", BODY_LIMIT_512K),
        ],
        judge: judge_tiktok,
    },
    ServiceProbe {
        id: "steam",
        name: "Steam",
        urls: &["https://store.steampowered.com/app/761830"],
        requests: &[ProbeRequestSpec::get("https://store.steampowered.com/app/761830", PROBE_BODY_LIMIT)],
        judge: judge_steam,
    },
];

/// Look up a built-in service by id.
pub fn service(id: &str) -> Option<&'static ServiceProbe> {
    SERVICES.iter().find(|service| service.id == id)
}

/// Built-in services selected by id, in catalogue order. An empty selection
/// means every service.
pub fn services_by_ids(ids: &[String]) -> Vec<ServiceProbe> {
    SERVICES
        .iter()
        .filter(|service| ids.is_empty() || ids.iter().any(|id| id == service.id))
        .copied()
        .collect()
}

/// Judge one service from its captured responses (one per URL, in order).
pub fn classify(id: &str, responses: &[ProbeResponse]) -> ProbeVerdict {
    match service(id) {
        Some(service) => (service.judge)(responses),
        None => ProbeVerdict::failed("unknown_service"),
    }
}

/// Convenience form for single-URL services: judge one
/// `(status, final_url, headers, body)` exchange.
pub fn classify_response(
    id: &str,
    status: u16,
    final_url: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> ProbeVerdict {
    classify(id, &[ProbeResponse::new(status, final_url, headers, body)])
}

/// Shared failure handling: no response, rate limiting and server errors are
/// "check failed", never "unavailable".
fn transport_failure(response: Option<&ProbeResponse>) -> Option<ProbeVerdict> {
    let Some(response) = response else {
        return Some(ProbeVerdict::failed("no_response"));
    };
    if response.status == 0 {
        return Some(ProbeVerdict::failed(response.error.clone().unwrap_or_else(|| "no_response".into())));
    }
    if response.status == 429 {
        return Some(ProbeVerdict::failed("rate_limited"));
    }
    if response.status >= 500 {
        return Some(ProbeVerdict::failed(format!("http_{}", response.status)));
    }
    None
}

fn contains_ci(text: &str, needle: &str) -> bool {
    text.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

/// Detect Cloudflare / anti-bot interstitial challenges so they are reported as
/// `challenge_required` rather than misclassified as a geo-block.
pub fn is_cloudflare_challenge(resp: &ProbeResponse) -> bool {
    if resp.header("cf-mitigated").is_some_and(|v| contains_ci(v, "challenge")) {
        return true;
    }
    let lower = resp.body.to_ascii_lowercase();
    lower.contains("just a moment")
        || lower.contains("challenge-platform")
        || lower.contains("cf-turnstile")
        || lower.contains("checking your browser")
}

fn has_generic_geo_denial(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("not available in your country")
        || lower.contains("not available in your region")
        || lower.contains("not available in your location")
        || lower.contains("unavailable in your country")
        || lower.contains("unavailable in your region")
        || lower.contains("unavailable in your location")
}

/// Extract the country code from a `xx-YY` or `xx_YY` locale string.
fn locale_country(locale: &str) -> Option<String> {
    let (_, cc) = locale.split_once('-').or_else(|| locale.split_once('_'))?;
    let cc = cc.trim().to_ascii_uppercase();
    is_country_code(&cc).then_some(cc)
}

/// Extract a 2-letter country from `<html ... lang="xx-YY">`.
fn html_lang_country(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let html_start = lower.find("<html")?;
    let rest = &lower[html_start..];
    let tag_end = rest.find('>')?;
    let tag = &rest[..tag_end];
    let lang_idx = tag.find("lang=\"")? + "lang=\"".len();
    let val_end = tag[lang_idx..].find('"')?;
    locale_country(&tag[lang_idx..lang_idx + val_end])
}

/// Extract the first country code from `"availableLocales":["en-US", ...]`.
fn available_locales_country(body: &str) -> Option<String> {
    let idx = body.find("\"availableLocales\"")?;
    let rest = &body[idx + "\"availableLocales\"".len()..];
    let bracket = rest.find('[')? + 1;
    let after = rest[bracket..].trim_start();
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    locale_country(&after[..end])
}

/// Extract a 2-letter country code from `Set-Cookie: TTRegionCode=XX`.
fn tiktok_cookie_region(resp: &ProbeResponse) -> Option<String> {
    for val in resp.header_values("set-cookie") {
        for part in val.split(';') {
            let trimmed = part.trim();
            if let Some(code) = trimmed
                .strip_prefix("TTRegionCode=")
                .or_else(|| trimmed.strip_prefix("ttregioncode="))
            {
                let cc = code.trim().to_ascii_uppercase();
                if is_country_code(&cc) {
                    return Some(cc);
                }
            }
        }
    }
    None
}

/// Extract region from `/intl-XX` or `/XX/` in a Spotify URL.
fn spotify_url_region(url: &str) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    let path = lower.split("://").nth(1).unwrap_or(&lower);
    let after_host = path.split_once('/')?.1;
    for segment in after_host.split('/') {
        let seg = segment.split('?').next().unwrap_or(segment);
        if let Some(code) = seg.strip_prefix("intl-") {
            let cc = code.to_ascii_uppercase();
            if is_country_code(&cc) {
                return Some(cc);
            }
        }
    }
    // Check first path segment like `/us/` or `/jp/` when not a locale-neutral route.
    let first = after_host.split('/').next()?.split('?').next()?;
    let cc = first.to_ascii_uppercase();
    if is_country_code(&cc) && !matches!(cc.as_str(), "US" | "TW" if after_host.contains("/signup")) {
        return Some(cc);
    }
    None
}

/// `loc=XX` from a Cloudflare `/cdn-cgi/trace` body.
pub fn trace_location(body: &str) -> Option<String> {
    body.lines()
        .find_map(|line| line.trim().strip_prefix("loc="))
        .map(|code| code.trim().to_ascii_uppercase())
        .filter(|code| is_country_code(code))
}

fn is_country_code(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase())
}

/// The string value of the first `"key":"value"` occurrence (tolerating
/// whitespace) in a page body.
fn quoted_value(body: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{key}\"");
    let mut rest = body;
    while let Some(index) = rest.find(&pattern) {
        rest = &rest[index + pattern.len()..];
        let after = rest.trim_start();
        let Some(after) = after.strip_prefix(':') else { continue };
        let after = after.trim_start();
        let Some(after) = after.strip_prefix('"') else { continue };
        if let Some(end) = after.find('"') {
            let value = after[..end].trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn country_value(body: &str, keys: &[&str]) -> Option<String> {
    keys.iter()
        .filter_map(|key| quoted_value(body, key))
        .map(|value| value.to_ascii_uppercase())
        .find(|value| is_country_code(value))
}

/// Regions where OpenAI and Anthropic do not offer their consumer apps.
/// Curated; refreshed with releases.
const AI_UNSUPPORTED: &[&str] = &["AF", "CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU", "VE"];

fn judge_chatgpt(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let trace = &responses[0];
    let region = trace_location(&trace.body);
    if let Some(app) = responses.get(1).filter(|response| response.status != 0) {
        if app.status == 429 {
            return ProbeVerdict::failed("rate_limited");
        }
        if contains_ci(&app.body, "unsupported_country")
            || contains_ci(&app.body, "country_not_supported")
            || contains_ci(&app.body, "blocked_why_headline")
        {
            return ProbeVerdict::unavailable("unsupported_region", region);
        }
        if contains_ci(&app.body, "vpn") {
            return ProbeVerdict::restricted("vpn_blocked", region);
        }
        if app.body.contains("cf_details") && (app.body.contains("(1)") || app.body.contains("(2)")) {
            return ProbeVerdict::restricted("web_only", region);
        }
    }
    if let Some(code) = region {
        if AI_UNSUPPORTED.contains(&code.as_str()) {
            return ProbeVerdict::unavailable("unsupported_region", Some(code));
        }
        return ProbeVerdict::available(Some(code));
    }
    if is_cloudflare_challenge(trace) || responses.get(1).is_some_and(is_cloudflare_challenge) {
        return ProbeVerdict::failed("challenge_required");
    }
    ProbeVerdict::failed("no_region")
}

fn judge_claude(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let trace = &responses[0];
    let region = trace_location(&trace.body);
    if let Some(app) = responses.get(1).filter(|response| response.status != 0) {
        let loc_url = format!("{} {}", app.final_url, app.header("location").unwrap_or(""));
        if contains_ci(&loc_url, "unavailable-in-region")
            || contains_ci(&loc_url, "/unavailable")
            || contains_ci(&app.body, "app-unavailable-in-region")
            || contains_ci(&app.body, "claude is not available")
            || has_generic_geo_denial(&app.body)
        {
            return ProbeVerdict::unavailable("unsupported_region", region);
        }
        if app.status == 429 {
            return ProbeVerdict::failed("rate_limited");
        }
        if is_cloudflare_challenge(app) {
            if let Some(ref code) = region {
                if AI_UNSUPPORTED.contains(&code.as_str()) {
                    return ProbeVerdict::unavailable("unsupported_region", Some(code.clone()));
                }
            }
            if let Some(api) = responses.get(2).filter(|response| response.status != 0) {
                if api.status == 401
                    && (contains_ci(&api.body, "authentication_error") || contains_ci(&api.body, "x-api-key"))
                {
                    return ProbeVerdict::available(region);
                }
                if api.status == 403
                    && (contains_ci(&api.body, "request_not_allowed")
                        || contains_ci(&api.body, "not available")
                        || contains_ci(&api.body, "country")
                        || contains_ci(&api.body, "region")
                        || contains_ci(&api.body, "unsupported"))
                {
                    return ProbeVerdict::unavailable("unsupported_region", region);
                }
            }
            return ProbeVerdict::failed("challenge_required");
        }
    }
    match region {
        Some(code) if AI_UNSUPPORTED.contains(&code.as_str()) => ProbeVerdict::unavailable("unsupported_region", Some(code)),
        Some(code) => ProbeVerdict::available(Some(code)),
        None if is_cloudflare_challenge(trace) => ProbeVerdict::failed("challenge_required"),
        None => ProbeVerdict::failed("no_region"),
    }
}

/// Gemini embeds its region as an ISO-3166 alpha-3 code after `,2,1,200,`.
fn gemini_region(body: &str) -> Option<String> {
    let marker = ",2,1,200,\"";
    let start = body.find(marker)? + marker.len();
    let code: String = body[start..].chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    (code.len() == 3).then(|| code.to_ascii_uppercase())
}

fn judge_gemini(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let page = &responses[0];
    if is_cloudflare_challenge(page) {
        return ProbeVerdict::failed("challenge_required");
    }
    let region = gemini_region(&page.body);
    let url_lower = page.final_url.to_ascii_lowercase();
    if page.body.contains("\\\"45631641\\\":false")
        || page.body.contains("\"45631641\":false")
        || contains_ci(&page.body, "not available in your country")
        || contains_ci(&page.body, "not available in your region")
        || url_lower.contains("/faq")
        || url_lower.contains("unsupported")
    {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    if page.status == 200
        && (page.body.contains("45631641,null,true")
            || page.body.contains("\\\"45631641\\\":true")
            || page.body.contains("\"45631641\":true"))
    {
        return ProbeVerdict::available(region);
    }
    if page.status == 403 {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    if page.status == 200 {
        return ProbeVerdict::failed("unrecognized");
    }
    ProbeVerdict::failed(format!("http_{}", page.status))
}

/// Region from a Netflix locale path such as `/sg-en/title/...` or `/jp/...`.
fn netflix_path_region(url: &str) -> Option<String> {
    let path = url.split("netflix.com/").nth(1)?;
    let segment = path.split('/').next()?;
    let code = segment.split('-').next()?.to_ascii_uppercase();
    (segment != "title" && is_country_code(&code)).then_some(code)
}

fn netflix_response_region(response: &ProbeResponse) -> Option<String> {
    response
        .body
        .find("\"requestCountry\"")
        .and_then(|index| country_value(&response.body[index..], &["id"]))
        .or_else(|| country_value(&response.body, &["countryCode", "country"]))
        .or_else(|| netflix_path_region(&response.final_url))
        .or_else(|| response.header("location").and_then(netflix_path_region))
        .or_else(|| response.header("x-originating-url").and_then(netflix_path_region))
        .or_else(|| quoted_value(&response.body, "locale").and_then(|v| locale_country(&v)))
}

fn netflix_region(responses: &[ProbeResponse]) -> Option<String> {
    responses
        .iter()
        .filter(|response| response.status == 200)
        .find_map(netflix_response_region)
        .or_else(|| responses.iter().find_map(netflix_response_region))
}

fn netflix_is_explicit_country_denial(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("netflix is not available")
        || lower.contains("not available in your country")
        || lower.contains("not available in your region")
        || lower.contains("oh no! this service is not available")
        || lower.contains("\"promotion_enabled\":false")
}

fn netflix_is_unavailable_body(body: &str) -> bool {
    if netflix_is_explicit_country_denial(body) {
        return true;
    }
    let lower = body.to_ascii_lowercase();
    lower.contains("lost your way")
        || lower.contains("page not found")
        || lower.contains("title currently isn't available")
}

fn netflix_has_full_signal(resp: &ProbeResponse) -> bool {
    if resp.status != 200 || netflix_is_unavailable_body(&resp.body) {
        return false;
    }
    let lower = resp.body.to_ascii_lowercase();
    lower.contains("og:video")
        || lower.contains("requestcountry")
        || lower.contains("\"countrycode\"")
        || lower.contains("\"videoid\"")
        || lower.contains("\"titleid\"")
        || lower.contains("netflix.reactcontext")
        || lower.contains("netflix.falcorcache")
        || lower.contains("data-uia=\"title-info")
        || lower.contains("data-uia=\"nmtitle")
        || lower.contains("\"promotion_enabled\":true")
        || netflix_path_region(&resp.final_url).is_some()
}

fn judge_netflix(responses: &[ProbeResponse]) -> ProbeVerdict {
    if responses.is_empty() || responses.iter().all(|r| r.status == 0) {
        return transport_failure(responses.first()).unwrap_or_else(|| ProbeVerdict::failed("no_response"));
    }
    let region = netflix_region(responses);
    if responses.iter().any(|r| r.status != 0 && netflix_is_explicit_country_denial(&r.body)) {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }

    // Separate licensed titles (81280792 / 70143836) from the Netflix Original (80018499).
    let mut licensed: Vec<&ProbeResponse> = Vec::new();
    let mut original: Option<&ProbeResponse> = None;
    for (idx, resp) in responses.iter().enumerate() {
        if resp.final_url.contains("/80018499") || idx == 2 {
            original = Some(resp);
        } else {
            licensed.push(resp);
        }
    }

    if licensed.iter().any(|r| netflix_has_full_signal(r)) {
        return ProbeVerdict::available(region);
    }
    if let Some(resp) = licensed.iter().find(|r| r.status == 429) {
        return transport_failure(Some(resp)).unwrap_or_else(|| ProbeVerdict::failed("rate_limited"));
    }
    if licensed.iter().any(|r| is_cloudflare_challenge(r)) {
        return ProbeVerdict::failed("challenge_required");
    }

    if let Some(orig) = original {
        if let Some(failure) = transport_failure(Some(orig)) {
            return failure;
        }
        if is_cloudflare_challenge(orig) {
            return ProbeVerdict::failed("challenge_required");
        }
        if netflix_has_full_signal(orig) {
            return ProbeVerdict::restricted("originals_only", region);
        }
        if orig.status == 403 {
            return ProbeVerdict::unavailable("blocked", region);
        }
        if orig.status == 404 || netflix_is_unavailable_body(&orig.body) {
            return ProbeVerdict::unavailable("unsupported_region", region);
        }
        if orig.status == 200 {
            return ProbeVerdict::failed("unrecognized");
        }
        return ProbeVerdict::failed(format!("http_{}", orig.status));
    }

    if let Some(resp) = responses.iter().find(|r| r.status == 429 || r.status >= 500 || r.status == 0) {
        return transport_failure(Some(resp)).unwrap_or_else(|| ProbeVerdict::failed("no_response"));
    }
    if responses.iter().any(|r| r.status == 403) {
        return ProbeVerdict::unavailable("blocked", region);
    }
    if responses.iter().any(|r| r.status == 404 || netflix_is_unavailable_body(&r.body)) {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    ProbeVerdict::failed("unrecognized")
}

fn judge_youtube_premium(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let page = &responses[0];
    if is_cloudflare_challenge(page) || contains_ci(&page.final_url, "/sorry/index") {
        return ProbeVerdict::failed("challenge_required");
    }
    if contains_ci(&page.body, "www.google.cn") {
        return ProbeVerdict::unavailable("unsupported_region", Some("CN".into()));
    }
    let region = country_value(&page.body, &["INNERTUBE_CONTEXT_GL", "countryCode", "GL"]);
    if contains_ci(&page.body, "YouTube Premium is not available in your country")
        || contains_ci(&page.body, "Premium is not available in your country")
        || contains_ci(&page.body, "This offer is not available")
        || has_generic_geo_denial(&page.body)
    {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    if page.status == 200
        && (contains_ci(&page.body, "ad-free")
            || page.body.contains("purchaseButtonOverride")
            || contains_ci(&page.body, "start trial")
            || region.is_some()
            || contains_ci(&page.body, "youtube premium")
            || contains_ci(&page.body, "innertube_context_gl"))
    {
        return ProbeVerdict::available(region);
    }
    ProbeVerdict::failed(if page.status == 200 { "unrecognized".to_string() } else { format!("http_{}", page.status) })
}

/// Region from a Disney+ locale path such as `/en-gb/`.
fn locale_path_region(url: &str) -> Option<String> {
    let path = url.split("://").nth(1).unwrap_or(url);
    path.split('/').skip(1).find_map(|segment| {
        let seg = segment.split('?').next().unwrap_or(segment);
        let (lang, country) = seg.split_once('-')?;
        let country = country.to_ascii_uppercase();
        (lang.len() == 2 && is_country_code(&country)).then_some(country)
    })
}

fn judge_disney_one(page: &ProbeResponse) -> ProbeVerdict {
    if let Some(failure) = transport_failure(Some(page)) {
        return failure;
    }
    if is_cloudflare_challenge(page) {
        return ProbeVerdict::failed("challenge_required");
    }
    let region = country_value(&page.body, &["countryCode", "country", "location", "region"])
        .or_else(|| available_locales_country(&page.body))
        .or_else(|| quoted_value(&page.body, "locale").and_then(|v| locale_country(&v)))
        .or_else(|| html_lang_country(&page.body))
        .or_else(|| locale_path_region(&page.final_url))
        .or_else(|| page.header("location").and_then(locale_path_region));

    let loc_url = format!("{} {}", page.final_url, page.header("location").unwrap_or(""));
    let lower_body = page.body.to_ascii_lowercase();
    if contains_ci(&loc_url, "/unavailable")
        || contains_ci(&loc_url, "unavailable")
        || contains_ci(&loc_url, "/preview")
        || contains_ci(&loc_url, "preview.disneyplus")
        || lower_body.contains("\"inservicearea\":false")
        || lower_body.contains("\"insupportedlocation\":false")
        || lower_body.contains("\"hascontent\":false")
        || lower_body.contains("forbidden-location")
        || lower_body.contains("sorry, disney+ is not available")
        || lower_body.contains("disney+ is not available")
        || has_generic_geo_denial(&page.body)
    {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    match page.status {
        200 => {
            if lower_body.contains("\"inservicearea\":true")
                || lower_body.contains("\"insupportedlocation\":true")
                || lower_body.contains("disneyplus")
                || lower_body.contains("disney+")
                || lower_body.contains("disney-plus")
                || lower_body.contains("bamgrid")
                || lower_body.contains("dssott")
                || lower_body.contains("starplus")
                || lower_body.contains("data-testid=\"hero")
                || region.is_some()
            {
                ProbeVerdict::available(region)
            } else {
                ProbeVerdict::failed("unrecognized")
            }
        }
        403 => ProbeVerdict::unavailable("blocked", region),
        status => ProbeVerdict::failed(format!("http_{status}")),
    }
}

fn judge_disney_plus(responses: &[ProbeResponse]) -> ProbeVerdict {
    let Some(first) = responses.first() else {
        return ProbeVerdict::failed("no_response");
    };
    let v0 = judge_disney_one(first);
    if matches!(v0.status, ProbeStatus::Available | ProbeStatus::Unavailable) {
        return v0;
    }
    if let Some(second) = responses.get(1) {
        let v1 = judge_disney_one(second);
        if matches!(v1.status, ProbeStatus::Available | ProbeStatus::Unavailable) {
            return v1;
        }
    }
    v0
}

fn judge_spotify_one(page: &ProbeResponse) -> ProbeVerdict {
    if let Some(failure) = transport_failure(Some(page)) {
        return failure;
    }
    if is_cloudflare_challenge(page) {
        return ProbeVerdict::failed("challenge_required");
    }
    // Backward-compatible support for legacy signup JSON fixtures.
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&page.body) {
        let legacy_region = value
            .get("country")
            .and_then(serde_json::Value::as_str)
            .map(str::to_ascii_uppercase)
            .filter(|code| is_country_code(code));
        match value.get("status").and_then(serde_json::Value::as_i64) {
            Some(311) => return ProbeVerdict::available(legacy_region),
            Some(120 | 320) => return ProbeVerdict::unavailable("unsupported_region", legacy_region),
            _ => {}
        }
    }

    let region = country_value(&page.body, &["geoCountry", "countryCode", "country", "market", "geoCountryMarket"])
        .or_else(|| spotify_url_region(&page.final_url))
        .or_else(|| page.header("location").and_then(spotify_url_region));

    let loc_url = format!("{} {}", page.final_url, page.header("location").unwrap_or(""));
    let lower_body = page.body.to_ascii_lowercase();
    if contains_ci(&loc_url, "/not-available")
        || contains_ci(&loc_url, "/unavailable")
        || lower_body.contains("\"is_country_launched\":false")
        || lower_body.contains("spotify is currently not available in your country")
        || has_generic_geo_denial(&page.body)
    {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    if (200..300).contains(&page.status) {
        if region.is_some() || lower_body.contains("\"is_country_launched\":true") || lower_body.contains("spotify") {
            return ProbeVerdict::available(region);
        }
        return ProbeVerdict::failed("unrecognized");
    }
    if page.status == 403 {
        return ProbeVerdict::unavailable("blocked", region);
    }
    ProbeVerdict::failed(format!("http_{}", page.status))
}

fn judge_spotify(responses: &[ProbeResponse]) -> ProbeVerdict {
    let Some(first) = responses.first() else {
        return ProbeVerdict::failed("no_response");
    };
    let v0 = judge_spotify_one(first);
    let Some(second) = responses.get(1) else {
        return v0;
    };
    if v0.status == ProbeStatus::Unavailable || (v0.status == ProbeStatus::Available && v0.region.is_some()) {
        return v0;
    }
    let v1 = judge_spotify_one(second);
    if v0.status == ProbeStatus::Available {
        if v1.status == ProbeStatus::Unavailable || (v1.status == ProbeStatus::Available && v1.region.is_some()) {
            return v1;
        }
        return v0;
    }
    if v1.status != ProbeStatus::Failed { v1 } else { v0 }
}

fn tiktok_extract_region(resp: &ProbeResponse) -> Option<String> {
    tiktok_cookie_region(resp)
        .or_else(|| country_value(&resp.body, &["store_region", "region", "regionCode", "ttRegionCode", "country"]))
}

fn tiktok_url_denied(resp: &ProbeResponse) -> bool {
    let final_lower = resp.final_url.trim().trim_end_matches('/').to_ascii_lowercase();
    let loc_lower = resp.header("location").unwrap_or("").trim().trim_end_matches('/').to_ascii_lowercase();
    let combined = format!("{final_lower} {loc_lower}");
    final_lower.ends_with("/about")
        || loc_lower.ends_with("/about")
        || combined.contains("/status")
        || combined.contains("landing")
        || combined.contains("notfound")
}

fn tiktok_step0_decisive(resp: &ProbeResponse) -> Option<ProbeVerdict> {
    if resp.status == 0 {
        return None;
    }
    let region = tiktok_extract_region(resp);
    if tiktok_url_denied(resp) {
        return Some(ProbeVerdict::unavailable("unsupported_region", region));
    }
    if let Some(code) = region {
        if matches!(code.as_str(), "CN" | "HK") {
            return Some(ProbeVerdict::unavailable("unsupported_region", Some(code)));
        }
        if (200..300).contains(&resp.status) {
            return Some(ProbeVerdict::available(Some(code)));
        }
    }
    None
}

fn judge_tiktok(responses: &[ProbeResponse]) -> ProbeVerdict {
    let Some(first) = responses.first() else {
        return ProbeVerdict::failed("no_response");
    };
    // If the first response is from the lightweight store_region API and already decisive, use it.
    let first_is_api = first.final_url.contains("store_region") || responses.len() > 1;
    let store_region = if first_is_api {
        if let Some(verdict) = tiktok_step0_decisive(first) {
            return verdict;
        }
        tiktok_extract_region(first)
    } else {
        None
    };

    let page = if responses.len() > 1 { &responses[1] } else { first };
    if let Some(failure) = transport_failure(Some(page)) {
        return failure;
    }
    if is_cloudflare_challenge(page) {
        return ProbeVerdict::failed("challenge_required");
    }
    let region = tiktok_cookie_region(page)
        .or(store_region)
        .or_else(|| country_value(&page.body, &["store_region", "region", "regionCode", "ttRegionCode", "country"]));

    // Unlocked TikTok SPA HTML embeds i18n error strings like acct_geo_block_restriction;
    // ignore generic body geo-denial text when the normal app shell is present.
    let is_app_shell = page.body.contains("acct_geo_block_restriction")
        || page.body.contains("__UNIVERSAL_DATA_FOR_REHYDRATION__")
        || page.body.contains("SIGI_STATE");
    if tiktok_url_denied(page)
        || contains_ci(&page.body, "tiktok is currently unavailable")
        || (!is_app_shell && has_generic_geo_denial(&page.body))
        || matches!(region.as_deref(), Some("CN" | "HK"))
    {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    match page.status {
        200..=299 => {
            if region.is_some() {
                ProbeVerdict::available(region)
            } else {
                ProbeVerdict::failed("unrecognized")
            }
        }
        403 => ProbeVerdict::unavailable("blocked", region),
        status => ProbeVerdict::failed(format!("http_{status}")),
    }
}

fn steam_country(body: &str) -> Option<String> {
    let index = body.find("strCountryCode")?;
    let rest = &body[index..];
    let start = rest.find('"')? + 1;
    let code: String = rest[start..].chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    let code = code.to_ascii_uppercase();
    is_country_code(&code).then_some(code)
}

fn steam_currency(body: &str) -> Option<String> {
    let index = body.find("priceCurrency")?;
    let rest = &body[index..];
    let start = rest.find("content=\"")? + "content=\"".len();
    let code: String = rest[start..].chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    (code.len() == 3).then(|| code.to_ascii_uppercase())
}

fn judge_steam(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let page = &responses[0];
    if is_cloudflare_challenge(page) {
        return ProbeVerdict::failed("challenge_required");
    }
    if page.status != 200 {
        return ProbeVerdict::failed(format!("http_{}", page.status));
    }
    // The store reports its storefront country; the currency is the fallback.
    match steam_country(&page.body).or_else(|| steam_currency(&page.body)) {
        Some(region) => ProbeVerdict::available(Some(region)),
        None => ProbeVerdict::failed("unrecognized"),
    }
}

/// One row of a service check run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceProbeResult {
    pub id: String,
    pub name: String,
    #[serde(flatten)]
    pub verdict: ProbeVerdict,
    pub elapsed_ms: u64,
}

/// Progressive event emitted as each service check completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceProbeItemEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub result: ServiceProbeResult,
}

#[derive(Debug, Clone, Copy)]
pub struct ProbeTimeouts {
    pub connect: Duration,
    pub per_request: Duration,
}

impl Default for ProbeTimeouts {
    fn default() -> Self {
        Self { connect: Duration::from_secs(3), per_request: Duration::from_secs(8) }
    }
}

fn probe_agent(proxy_url: Option<&str>, timeouts: ProbeTimeouts) -> Result<ureq::Agent, String> {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(timeouts.connect.min(timeouts.per_request))
        .timeout(timeouts.per_request)
        .redirects(5)
        .try_proxy_from_env(false);
    if let Some(proxy_url) = proxy_url {
        builder = builder.proxy(ureq::Proxy::new(proxy_url).map_err(|err| err.to_string())?);
    }
    Ok(builder.build())
}

fn transport_message(transport: &ureq::Transport) -> String {
    let text = transport.to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("os error 10060") {
        REASON_TIMEOUT.to_string()
    } else if lower.contains("invalid peer certificate")
        || lower.contains("unsupportedcertversion")
        || lower.contains("unknownissuer")
        || lower.contains("certnotvalid")
    {
        "tls_cert_invalid".to_string()
    } else {
        text
    }
}

fn capture_limit(response: ureq::Response, limit: u64, service_id: Option<&str>) -> ProbeResponse {
    let status = response.status();
    let final_url = response.get_url().to_string();
    let mut headers = Vec::new();
    for name in response.headers_names() {
        for value in response.all(&name) {
            headers.push((name.clone(), value.to_string()));
        }
    }
    let netflix_fast = service_id == Some("netflix")
        && status == 200
        && netflix_path_region(&final_url).is_some();
    let mut bytes = Vec::new();
    if netflix_fast {
        // Netflix title pages are ~1 MiB; when the locale URL already gave us
        // the region, stop streaming as soon as title markers appear (~64 KiB)
        // instead of waiting for the remaining megabyte.
        let mut reader = response.into_reader().take(limit);
        let mut chunk = [0u8; 32 * 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    bytes.extend_from_slice(&chunk[..n]);
                    if bytes.len() >= 32 * 1024 {
                        let preview = String::from_utf8_lossy(&bytes);
                        let candidate = ProbeResponse {
                            status,
                            final_url: final_url.clone(),
                            headers: Vec::new(),
                            body: preview.into_owned(),
                            error: None,
                        };
                        if netflix_has_full_signal(&candidate) || netflix_is_explicit_country_denial(&candidate.body) {
                            break;
                        }
                    }
                }
            }
        }
    } else {
        let _ = response.into_reader().take(limit).read_to_end(&mut bytes);
    }
    ProbeResponse { status, final_url, headers, body: String::from_utf8_lossy(&bytes).into_owned(), error: None }
}

fn fetch(agent: &ureq::Agent, url: &str) -> ProbeResponse {
    let spec = ProbeRequestSpec {
        url: "",
        method: ProbeMethod::Get,
        headers: &[],
        body: None,
        body_limit: PROBE_BODY_LIMIT,
    };
    fetch_url_spec(agent, url, &spec, None)
}

fn fetch_spec(agent: &ureq::Agent, spec: &ProbeRequestSpec, service_id: Option<&str>) -> ProbeResponse {
    fetch_url_spec(agent, spec.url, spec, service_id)
}

fn fetch_url_spec(agent: &ureq::Agent, url: &str, spec: &ProbeRequestSpec, service_id: Option<&str>) -> ProbeResponse {
    let mut request = match spec.method {
        ProbeMethod::Get => agent.get(url),
        ProbeMethod::Post => agent.post(url),
    };
    let has_header = |name: &str| spec.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
    if !has_header("User-Agent") {
        request = request.set("User-Agent", PROBE_USER_AGENT);
    }
    if !has_header("Accept") {
        request = request.set("Accept", BROWSER_ACCEPT);
    }
    if !has_header("Accept-Language") {
        request = request.set("Accept-Language", "en-US,en;q=0.9");
    }
    if spec.method == ProbeMethod::Get {
        if !has_header("Sec-Fetch-Dest") {
            request = request.set("Sec-Fetch-Dest", "document");
        }
        if !has_header("Sec-Fetch-Mode") {
            request = request.set("Sec-Fetch-Mode", "navigate");
        }
        if !has_header("Sec-Fetch-Site") {
            request = request.set("Sec-Fetch-Site", "none");
        }
        if !has_header("Upgrade-Insecure-Requests") {
            request = request.set("Upgrade-Insecure-Requests", "1");
        }
    }
    for (k, v) in spec.headers {
        request = request.set(k, v);
    }
    let result = match spec.method {
        ProbeMethod::Get => request.call(),
        ProbeMethod::Post => request.send_string(spec.body.unwrap_or("")),
    };
    match result {
        Ok(response) | Err(ureq::Error::Status(_, response)) => capture_limit(response, spec.body_limit, service_id),
        Err(ureq::Error::Transport(transport)) => ProbeResponse::transport_error(&transport_message(&transport)),
    }
}

/// Decide whether `probe_one` already has a definitive answer after the latest
/// response so multi-step detectors skip unnecessary fallback requests.
fn should_stop_early(service_id: &str, responses: &[ProbeResponse]) -> bool {
    let count = responses.len();
    let Some(last) = responses.last() else { return false };
    match service_id {
        "netflix" => {
            if count <= 2 && (netflix_has_full_signal(last) || netflix_is_explicit_country_denial(&last.body)) {
                return true;
            }
            false
        }
        "tiktok" => count == 1 && tiktok_step0_decisive(last).is_some(),
        "spotify" => {
            if count == 1 {
                let v = judge_spotify_one(last);
                return v.status == ProbeStatus::Unavailable || (v.status == ProbeStatus::Available && v.region.is_some());
            }
            false
        }
        "disney_plus" => {
            if count == 1 {
                let v = judge_disney_one(last);
                return matches!(v.status, ProbeStatus::Available | ProbeStatus::Unavailable);
            }
            false
        }
        "claude" => {
            if count == 1 && last.status == 0 {
                return true;
            }
            if count == 2 {
                // Only call the Anthropic API fallback when claude.ai hit a Cloudflare challenge
                // and trace_location wasn't already an unsupported region.
                if !is_cloudflare_challenge(last) {
                    return true;
                }
                if trace_location(&responses[0].body)
                    .is_some_and(|code| AI_UNSUPPORTED.contains(&code.as_str()))
                {
                    return true;
                }
            }
            false
        }
        _ => count == 1 && last.status == 0,
    }
}

fn probe_one(agent: &ureq::Agent, service: &ServiceProbe, cancel: &AtomicBool) -> ServiceProbeResult {
    let started = Instant::now();
    let specs_len = if service.requests.is_empty() { service.urls.len() } else { service.requests.len() };
    let mut responses = Vec::with_capacity(specs_len);
    let mut cancelled = false;
    let fetch_index = |index: usize| {
        if let Some(spec) = service.requests.get(index) {
            fetch_spec(agent, spec, Some(service.id))
        } else {
            fetch(agent, service.urls[index])
        }
    };
    let mut start_index = 0usize;
    // ChatGPT and Claude need both cdn-cgi/trace (step 0) and the main app
    // endpoint (step 1) on every normal run; issue both in parallel to save
    // one full RTT (~1-1.5s on mobile VPNs).
    if matches!(service.id, "chatgpt" | "claude") && specs_len >= 2 && !cancel.load(Ordering::SeqCst) {
        let (r0, r1) = std::thread::scope(|scope| {
            let h0 = scope.spawn(|| fetch_index(0));
            let h1 = scope.spawn(|| fetch_index(1));
            (
                h0.join().unwrap_or_else(|_| ProbeResponse::transport_error("no_response")),
                h1.join().unwrap_or_else(|_| ProbeResponse::transport_error("no_response")),
            )
        });
        responses.push(r0);
        responses.push(r1);
        start_index = 2;
        if cancel.load(Ordering::SeqCst) {
            cancelled = true;
        }
    }
    if !cancelled && !(start_index > 0 && should_stop_early(service.id, &responses)) {
        for index in start_index..specs_len {
            if cancel.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            let response = fetch_index(index);
            responses.push(response);
            if should_stop_early(service.id, &responses) {
                break;
            }
        }
    }
    let verdict = if cancelled { ProbeVerdict::failed(REASON_CANCELLED) } else { (service.judge)(&responses) };
    ServiceProbeResult {
        id: service.id.to_string(),
        name: service.name.to_string(),
        verdict,
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

/// Run the selected service checks through `proxy_url` (the mixed port or
/// the per-node probe port), at most [`PROBE_CONCURRENCY`] at a time. One
/// service failing never affects another; once `cancel` is set, services not
/// yet started (and remaining URLs) report `failed` / `cancelled`. Results
/// keep the order of `services`.
pub fn run_service_probe(
    proxy_url: &str,
    services: &[ServiceProbe],
    cancel: &AtomicBool,
) -> Result<Vec<ServiceProbeResult>, String> {
    run_service_probe_with(proxy_url, services, cancel, ProbeTimeouts::default())
}

pub fn run_service_probe_with(
    proxy_url: &str,
    services: &[ServiceProbe],
    cancel: &AtomicBool,
    timeouts: ProbeTimeouts,
) -> Result<Vec<ServiceProbeResult>, String> {
    run_service_probe_streaming(proxy_url, services, cancel, timeouts, &|_| {})
}

/// Like [`run_service_probe_with`], invoking `on_item` as soon as each
/// individual service completes so callers can stream progress in real time.
pub fn run_service_probe_streaming(
    proxy_url: &str,
    services: &[ServiceProbe],
    cancel: &AtomicBool,
    timeouts: ProbeTimeouts,
    on_item: &(dyn Fn(&ServiceProbeResult) + Sync),
) -> Result<Vec<ServiceProbeResult>, String> {
    run_service_probe_streaming_bounded(
        proxy_url,
        services,
        cancel,
        timeouts,
        PROBE_CONCURRENCY,
        on_item,
    )
}

fn run_service_probe_streaming_bounded(
    proxy_url: &str,
    services: &[ServiceProbe],
    cancel: &AtomicBool,
    timeouts: ProbeTimeouts,
    max_concurrency: usize,
    on_item: &(dyn Fn(&ServiceProbeResult) + Sync),
) -> Result<Vec<ServiceProbeResult>, String> {
    let agent = probe_agent(Some(proxy_url), timeouts)?;
    let next = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<ServiceProbeResult>>> = Mutex::new(vec![None; services.len()]);
    let workers = services.len().min(max_concurrency.max(1));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::SeqCst);
                let Some(service) = services.get(index) else { break };
                let result = if cancel.load(Ordering::SeqCst) {
                    ServiceProbeResult {
                        id: service.id.to_string(),
                        name: service.name.to_string(),
                        verdict: ProbeVerdict::failed(REASON_CANCELLED),
                        elapsed_ms: 0,
                    }
                } else {
                    probe_one(&agent, service, cancel)
                };
                on_item(&result);
                if let Ok(mut slots) = slots.lock() {
                    slots[index] = Some(result);
                }
            });
        }
    });
    let slots = slots.into_inner().map_err(|_| "probe worker panicked".to_string())?;
    Ok(slots
        .into_iter()
        .zip(services)
        .map(|(slot, service)| {
            slot.unwrap_or_else(|| ServiceProbeResult {
                id: service.id.to_string(),
                name: service.name.to_string(),
                verdict: ProbeVerdict::failed("no_response"),
                elapsed_ms: 0,
            })
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Multi-slot concurrent per-node probe pool (R8, ADR-3)
// ---------------------------------------------------------------------------

/// Maximum concurrent per-node probe slots (`BILLOW-PROBE`, `BILLOW-PROBE-2`, `BILLOW-PROBE-3`).
#[allow(dead_code)]
pub const MAX_PROBE_SLOTS: usize = crate::nodes::PROBE_SLOTS;

/// One hidden `(group_name, loopback_port)` channel for per-node probing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSlot {
    pub group: String,
    pub port: u16,
}

/// Bounded concurrency pool managing 1..=3 hidden `BILLOW-PROBE*` slots.
/// Supports graceful single-slot fallback and cancellable waiting without ever
/// changing the user's selected proxy groups.
pub struct ProbeSlotPool {
    in_use: Mutex<BTreeSet<String>>,
    ready: Condvar,
}

impl ProbeSlotPool {
    pub fn new() -> Self {
        Self {
            in_use: Mutex::new(BTreeSet::new()),
            ready: Condvar::new(),
        }
    }

    /// Wait until one of `available` (at most [`MAX_PROBE_SLOTS`]) is free or
    /// `cancel` is signalled. Returns an RAII lease that releases the slot on drop.
    pub fn acquire<'a>(
        &'a self,
        available: &[ProbeSlot],
        cancel: &AtomicBool,
    ) -> Result<ProbeSlotLease<'a>, String> {
        let candidates: Vec<&ProbeSlot> = available
            .iter()
            .filter(|slot| !slot.group.is_empty() && slot.port > 0)
            .take(MAX_PROBE_SLOTS)
            .collect();
        if candidates.is_empty() {
            return Err("no_probe_slots".to_string());
        }
        let mut guard = self
            .in_use
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(REASON_CANCELLED.to_string());
            }
            if let Some(slot) = candidates
                .iter()
                .find(|slot| !guard.contains(&slot.group))
            {
                guard.insert(slot.group.clone());
                return Ok(ProbeSlotLease {
                    pool: self,
                    slot: (*slot).clone(),
                });
            }
            let (next, _) = self
                .ready
                .wait_timeout(guard, Duration::from_millis(25))
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard = next;
        }
    }

    /// Non-blocking acquire: returns `None` immediately when every slot is busy.
    #[allow(dead_code)]
    pub fn try_acquire<'a>(&'a self, available: &[ProbeSlot]) -> Option<ProbeSlotLease<'a>> {
        let candidates: Vec<&ProbeSlot> = available
            .iter()
            .filter(|slot| !slot.group.is_empty() && slot.port > 0)
            .take(MAX_PROBE_SLOTS)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let mut guard = self
            .in_use
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slot = candidates
            .iter()
            .find(|slot| !guard.contains(&slot.group))?;
        guard.insert(slot.group.clone());
        Some(ProbeSlotLease {
            pool: self,
            slot: (*slot).clone(),
        })
    }
}

impl Default for ProbeSlotPool {
    fn default() -> Self {
        Self::new()
    }
}

/// Exclusive lease of one `BILLOW-PROBE*` slot; automatically freed on drop.
pub struct ProbeSlotLease<'a> {
    pool: &'a ProbeSlotPool,
    slot: ProbeSlot,
}

impl ProbeSlotLease<'_> {
    pub fn slot(&self) -> &ProbeSlot {
        &self.slot
    }
}

impl Drop for ProbeSlotLease<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .pool
            .in_use
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&self.slot.group);
        self.pool.ready.notify_one();
    }
}

/// Shared process-wide probe slot pool for Tauri IPC commands.
#[allow(dead_code)]
pub fn shared_probe_pool() -> &'static ProbeSlotPool {
    static POOL: OnceLock<ProbeSlotPool> = OnceLock::new();
    POOL.get_or_init(ProbeSlotPool::new)
}

/// Probe one node by leasing an available hidden `BILLOW-PROBE*` slot from `pool`.
/// Only the hidden probe group is written, so user selections stay untouched.
#[allow(dead_code)]
pub fn probe_node_with_pool(
    pool: &ProbeSlotPool,
    endpoint: &crate::nodes::ControllerEndpoint,
    available_slots: &[ProbeSlot],
    node: &str,
    services: &[ServiceProbe],
    cancel: &AtomicBool,
    timeouts: ProbeTimeouts,
    on_item: &(dyn Fn(&ServiceProbeResult) + Sync),
) -> Result<Vec<ServiceProbeResult>, String> {
    let lease = pool.acquire(available_slots, cancel)?;
    if cancel.load(Ordering::SeqCst) {
        return Err(REASON_CANCELLED.to_string());
    }
    crate::nodes::put_selection(endpoint, &lease.slot().group, node)?;
    let inner_concurrency = if available_slots.len() > 1 {
        PROBE_CONCURRENCY.min(4)
    } else {
        PROBE_CONCURRENCY
    };
    run_service_probe_streaming_bounded(
        &format!("http://127.0.0.1:{}", lease.slot().port),
        services,
        cancel,
        timeouts,
        inner_concurrency,
        on_item,
    )
}

/// Aggregated result for one node inside a concurrent group probe run (R8).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeServiceProbeResult {
    pub node: String,
    pub results: Vec<ServiceProbeResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Run service availability checks across multiple nodes concurrently using up to
/// [`MAX_PROBE_SLOTS`] hidden `BILLOW-PROBE*` slots (gracefully degrading to 1 slot
/// when only one slot is available). Results preserve the order of `nodes`.
#[allow(dead_code)]
pub fn run_group_service_probe_streaming(
    pool: &ProbeSlotPool,
    endpoint: &crate::nodes::ControllerEndpoint,
    available_slots: &[ProbeSlot],
    nodes: &[String],
    services: &[ServiceProbe],
    cancel: &AtomicBool,
    timeouts: ProbeTimeouts,
    on_item: &(dyn Fn(&str, &ServiceProbeResult) + Sync),
) -> Result<Vec<NodeServiceProbeResult>, String> {
    let slot_count = available_slots
        .iter()
        .filter(|slot| !slot.group.is_empty() && slot.port > 0)
        .take(MAX_PROBE_SLOTS)
        .count();
    if slot_count == 0 {
        return Err("no_probe_slots".to_string());
    }
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<NodeServiceProbeResult>>> =
        Mutex::new(vec![None; nodes.len()]);
    let workers = nodes.len().min(slot_count);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::SeqCst);
                let Some(node) = nodes.get(index) else { break };
                let outcome = if cancel.load(Ordering::SeqCst) {
                    NodeServiceProbeResult {
                        node: node.clone(),
                        results: Vec::new(),
                        error: Some(REASON_CANCELLED.to_string()),
                    }
                } else {
                    match probe_node_with_pool(
                        pool,
                        endpoint,
                        available_slots,
                        node,
                        services,
                        cancel,
                        timeouts,
                        &|item| on_item(node, item),
                    ) {
                        Ok(items) => NodeServiceProbeResult {
                            node: node.clone(),
                            results: items,
                            error: None,
                        },
                        Err(err) => NodeServiceProbeResult {
                            node: node.clone(),
                            results: Vec::new(),
                            error: Some(err),
                        },
                    }
                };
                if let Ok(mut guard) = results.lock() {
                    guard[index] = Some(outcome);
                }
            });
        }
    });
    let results = results
        .into_inner()
        .map_err(|_| "group probe worker panicked".to_string())?;
    Ok(results
        .into_iter()
        .zip(nodes)
        .map(|(item, node)| {
            item.unwrap_or_else(|| NodeServiceProbeResult {
                node: node.clone(),
                results: Vec::new(),
                error: Some(REASON_CANCELLED.to_string()),
            })
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Leak measurement (R2, R7.5)
// ---------------------------------------------------------------------------
//
// Every platform measures for real. Probe traffic enters the kernel through
// the mixed port (HTTP proxy for TCP, SOCKS5 UDP ASSOCIATE for UDP), so it
// follows the same rules and outbounds as the traffic of other apps that the
// TUN / VPN / Packet Tunnel hands to the kernel. Direct requests describe what
// bypasses the kernel; how to read them depends on [`LeakPlatform`].

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeakStatus {
    Safe,
    Risk,
    /// Only for network failures (or cancel): the check could not finish.
    Incomplete,
}

/// One fact a conclusion rests on. `kind` is a stable code the UI labels;
/// `value` is an address or a fact code; `label` is extra context such as
/// the country and network of a resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeakEvidence {
    pub kind: &'static str,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl LeakEvidence {
    fn new(kind: &'static str, value: impl Into<String>) -> Self {
        Self { kind, value: value.into(), label: None }
    }
    fn labelled(kind: &'static str, value: impl Into<String>, label: Option<String>) -> Self {
        Self { kind, value: value.into(), label: label.filter(|text| !text.is_empty()) }
    }
}

pub const EVIDENCE_EXIT: &str = "exit";
pub const EVIDENCE_RESOLVER: &str = "resolver";
pub const EVIDENCE_IPV6_EXIT: &str = "ipv6_exit";
pub const EVIDENCE_IPV6_DEVICE: &str = "ipv6_device";
pub const EVIDENCE_STUN_MAPPED: &str = "stun_mapped";
pub const EVIDENCE_WEBRTC_CANDIDATE: &str = "webrtc_candidate";
/// `value` is a fact code (see `FACT_*`).
pub const EVIDENCE_FACT: &str = "fact";

pub const FACT_VPN_ROUTES_IPV6: &str = "vpn_routes_ipv6";
pub const FACT_VPN_SKIPS_IPV6: &str = "vpn_skips_ipv6";
pub const FACT_UDP_REJECTED: &str = "udp_rejected";
pub const FACT_UDP_NO_RESPONSE: &str = "udp_no_response";
pub const FACT_SYSTEM_RESOLVER: &str = "system_resolver_checked";

/// Resolver rows shown as evidence at most.
const EVIDENCE_LIMIT: usize = 8;

/// One leak item. `reason` is a stable code for the UI; `suggestions` are
/// settings catalogue ids opened with `openSettings(tab, focus)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeakCheck {
    pub id: &'static str,
    pub status: LeakStatus,
    pub reason: &'static str,
    pub evidence: Vec<LeakEvidence>,
    pub suggestions: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

impl LeakCheck {
    fn new(id: &'static str, status: LeakStatus, reason: &'static str) -> Self {
        Self { id, status, reason, evidence: Vec::new(), suggestions: Vec::new(), elapsed_ms: None }
    }
    pub fn incomplete(id: &'static str, reason: &'static str) -> Self {
        Self::new(id, LeakStatus::Incomplete, reason)
    }
    fn with(mut self, evidence: LeakEvidence) -> Self {
        self.evidence.push(evidence);
        self
    }
    fn with_all(mut self, evidence: impl IntoIterator<Item = LeakEvidence>) -> Self {
        self.evidence.extend(evidence);
        self
    }
    fn suggest(mut self, ids: &[&'static str]) -> Self {
        self.suggestions = ids.to_vec();
        self
    }
    fn with_elapsed(mut self, elapsed_ms: u64) -> Self {
        self.elapsed_ms = Some(elapsed_ms);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeakTestPhase {
    ExitIp,
    Dns,
    Ipv6,
    Webrtc,
}

/// Progressive event emitted as each phase of a leak test finishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeakTestItemEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    pub phase: LeakTestPhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<ExitIp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<LeakCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeakReport {
    pub dns: LeakCheck,
    pub ipv6: LeakCheck,
    pub webrtc: LeakCheck,
}

impl LeakReport {
    pub fn all(reason: &'static str) -> Self {
        Self {
            dns: LeakCheck::incomplete("dns", reason),
            ipv6: LeakCheck::incomplete("ipv6", reason),
            webrtc: LeakCheck::incomplete("webrtc", reason),
        }
    }
}

pub const DNS_SUGGESTIONS: &[&str] = &["tun", "tun-dns-hijack", "dns-override", "dns-mode"];
pub const IPV6_SUGGESTIONS: &[&str] = &["ipv6", "dns-ipv6", "tun"];
pub const WEBRTC_SUGGESTIONS: &[&str] = &["tun", "tun-strict-route"];

/// What the proxy side looks like to the outside.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitSide {
    /// Exit addresses seen through the proxy (IPv4 and, when known, IPv6).
    pub ips: Vec<String>,
    pub country_code: Option<String>,
    pub network: Option<String>,
}

impl ExitSide {
    pub fn from_exit_ip(exit: &ExitIp) -> Self {
        let network = exit.asn_org.clone().or_else(|| Some(exit.isp.clone()).filter(|isp| !isp.is_empty()));
        let country_code = exit.country_code.clone().or_else(|| {
            let region = exit.region.trim().to_ascii_uppercase();
            is_country_code(&region).then_some(region)
        });
        Self {
            ips: Some(exit.ip.clone()).filter(|ip| !ip.is_empty()).into_iter().collect(),
            country_code,
            network,
        }
    }

    fn has_ip(&self, ip: &str) -> bool {
        let Ok(wanted) = ip.trim().parse::<std::net::IpAddr>() else { return false };
        self.ips.iter().any(|known| known.trim().parse::<std::net::IpAddr>().is_ok_and(|known| known == wanted))
    }

    fn add_ip(&mut self, ip: &str) {
        let ip = ip.trim();
        if ip.parse::<std::net::IpAddr>().is_ok() && !self.has_ip(ip) {
            self.ips.push(ip.to_string());
        }
    }

    fn label(&self) -> Option<String> {
        place_label(self.country_code.as_deref(), self.network.as_deref())
    }

    /// The exit addresses as evidence rows (the first carries the place).
    fn evidence(&self) -> Vec<LeakEvidence> {
        self.ips
            .iter()
            .enumerate()
            .map(|(index, ip)| LeakEvidence::labelled(EVIDENCE_EXIT, ip.clone(), if index == 0 { self.label() } else { None }))
            .collect()
    }
}

fn place_label(country: Option<&str>, network: Option<&str>) -> Option<String> {
    let parts: Vec<&str> = [country, network].into_iter().flatten().map(str::trim).filter(|part| !part.is_empty()).collect();
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// One DNS resolver reported by the leak-test service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolverInfo {
    pub ip: String,
    pub country_code: Option<String>,
    pub network: Option<String>,
}

impl ResolverInfo {
    fn evidence(&self) -> LeakEvidence {
        LeakEvidence::labelled(EVIDENCE_RESOLVER, self.ip.clone(), place_label(self.country_code.as_deref(), self.network.as_deref()))
    }
}

/// How traffic reaches the kernel on this platform, which decides what a
/// direct (non-proxied) request from the app stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeakPlatform {
    /// Desktop system proxy: proxy-aware apps use the mixed port, everything
    /// else (system resolver, browser WebRTC, IPv6 of other apps) goes direct.
    SystemProxy,
    /// Desktop TUN and the iOS / macOS Packet Tunnel: the app's own sockets
    /// are captured, so a direct request is what any app would see.
    Tunnel,
    /// Android: Billow is excluded from its own VPN, so a direct request
    /// shows the device's native network; `routes_ipv6` says whether the VPN
    /// captures `::/0` for every other app.
    AppExcluded { routes_ipv6: bool },
}

/// Strip an `AS1234 ` prefix and compare organisation names loosely.
fn same_network(a: &str, b: &str) -> bool {
    fn normalize(text: &str) -> String {
        let text = text.trim();
        let text = match text.split_once(' ') {
            Some((head, tail))
                if head.len() > 2
                    && head[..2].eq_ignore_ascii_case("AS")
                    && head[2..].bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                tail
            }
            _ => text,
        };
        text.to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect()
    }
    let (a, b) = (normalize(a), normalize(b));
    !a.is_empty() && !b.is_empty() && (a == b || a.contains(&b) || b.contains(&a))
}

/// DNS: every resolver that saw our lookups must sit on the exit side (same
/// country or same network) and must not belong to the device's own network
/// `local` (seen by a direct request; ignored when it is the exit itself, as
/// under TUN). No resolver at all while FakeIP / TUN hijack is active means
/// the lookups never left the kernel.
pub fn judge_dns(exit: &ExitSide, local: Option<&ResolverInfo>, resolvers: &[ResolverInfo], hijacked: bool) -> LeakCheck {
    if resolvers.is_empty() {
        return if hijacked {
            LeakCheck::new("dns", LeakStatus::Safe, "dns_hijacked")
        } else {
            LeakCheck::incomplete("dns", "dns_no_resolvers")
        };
    }
    if exit.country_code.is_none() && exit.network.is_none() {
        return LeakCheck::incomplete("dns", "exit_unknown")
            .with_all(resolvers.iter().take(EVIDENCE_LIMIT).map(ResolverInfo::evidence));
    }
    // The device's own network, when it is distinguishable from the exit.
    let local_network = local
        .filter(|local| !exit.has_ip(&local.ip))
        .and_then(|local| local.network.as_deref())
        .filter(|network| !matches!(&exit.network, Some(exit_net) if same_network(exit_net, network)));
    let (inside, foreign): (Vec<&ResolverInfo>, Vec<&ResolverInfo>) = resolvers.iter().partition(|resolver| {
        let local_isp = matches!((&resolver.network, local_network), (Some(a), Some(b)) if same_network(a, b));
        if local_isp {
            return false;
        }
        let same_country = matches!((&resolver.country_code, &exit.country_code), (Some(a), Some(b)) if a.eq_ignore_ascii_case(b));
        let same_net = matches!((&resolver.network, &exit.network), (Some(a), Some(b)) if same_network(a, b));
        same_country || same_net
    });
    if foreign.is_empty() {
        return LeakCheck::new("dns", LeakStatus::Safe, "dns_exit_side")
            .with_all(inside.iter().take(EVIDENCE_LIMIT).map(|resolver| resolver.evidence()))
            .with_all(exit.evidence());
    }
    LeakCheck::new("dns", LeakStatus::Risk, "dns_resolver_outside_exit")
        .with_all(foreign.iter().take(EVIDENCE_LIMIT).map(|resolver| resolver.evidence()))
        .with_all(exit.evidence())
        .suggest(DNS_SUGGESTIONS)
}

/// Result of an IPv6-only request made directly (bypassing the proxy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ipv6Direct {
    /// Confirmed: this device has no public IPv6 route of its own.
    Unreachable,
    /// The address the IPv6-only endpoint saw.
    Address(String),
}

/// IPv6. Where the app's sockets are captured (TUN, Packet Tunnel) or bypass
/// the kernel like other apps (system proxy), a direct IPv6 request that
/// leaves from an address other than the exit bypasses the proxy. On Android
/// the direct request shows the device's native IPv6, which is only a leak
/// when the VPN does not capture `::/0`.
pub fn judge_ipv6(exit: &ExitSide, direct: &Ipv6Direct, platform: LeakPlatform) -> LeakCheck {
    let exit_v6: Vec<LeakEvidence> = exit
        .ips
        .iter()
        .filter(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())
        .map(|ip| LeakEvidence::new(EVIDENCE_IPV6_EXIT, ip.clone()))
        .collect();
    let address = match direct {
        Ipv6Direct::Unreachable => {
            return LeakCheck::new("ipv6", LeakStatus::Safe, "ipv6_no_egress").with_all(exit_v6);
        }
        Ipv6Direct::Address(address) => address,
    };
    let Ok(parsed) = address.trim().parse::<std::net::Ipv6Addr>() else {
        return LeakCheck::incomplete("ipv6", "ipv6_bad_response");
    };
    let device = LeakEvidence::new(EVIDENCE_IPV6_DEVICE, parsed.to_string());
    match platform {
        LeakPlatform::AppExcluded { routes_ipv6: true } => LeakCheck::new("ipv6", LeakStatus::Safe, "ipv6_captured")
            .with(device)
            .with(LeakEvidence::new(EVIDENCE_FACT, FACT_VPN_ROUTES_IPV6))
            .with_all(exit_v6),
        LeakPlatform::AppExcluded { routes_ipv6: false } => LeakCheck::new("ipv6", LeakStatus::Risk, "ipv6_not_captured")
            .with(device)
            .with(LeakEvidence::new(EVIDENCE_FACT, FACT_VPN_SKIPS_IPV6))
            .suggest(IPV6_SUGGESTIONS),
        LeakPlatform::SystemProxy | LeakPlatform::Tunnel => {
            if exit.has_ip(&parsed.to_string()) {
                LeakCheck::new("ipv6", LeakStatus::Safe, "ipv6_via_exit").with(device)
            } else if exit.ips.is_empty() {
                LeakCheck::incomplete("ipv6", "exit_unknown").with(device)
            } else {
                LeakCheck::new("ipv6", LeakStatus::Risk, "ipv6_bypasses_proxy")
                    .with(device)
                    .with_all(exit.evidence())
                    .suggest(IPV6_SUGGESTIONS)
            }
        }
    }
}

fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || octets[0] == 0
                || octets[0] >= 240
                // 100.64.0.0/10 carrier-grade NAT and 198.18.0.0/15 (FakeIP / TUN).
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
                || (octets[0] == 198 && (octets[1] & 0xfe) == 18))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(&std::net::IpAddr::V4(v4));
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible (::w.x.y.z) and IPv4-translated (::ffff:0:w.x.y.z).
            if segs[0..6] == [0, 0, 0, 0, 0, 0] || segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
                let v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_public_ip(&std::net::IpAddr::V4(v4));
            }
            let first = segs[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || (first == 0x2001 && segs[1] == 0x0db8)
                // 100::/64 discard-only and 64:ff9b::/96, 64:ff9b:1::/48 NAT64 prefixes.
                || segs[0..4] == [0x0100, 0, 0, 0]
                || (segs[0] == 0x0064
                    && segs[1] == 0xff9b
                    && (segs[2] == 1 || segs[2..6] == [0, 0, 0, 0])))
        }
    }
}

/// What the device's own IPv6 routing table offers this app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6Route {
    /// No IPv6 route at all (network unreachable / no address).
    None,
    /// A route whose source address is not public (a TUN / VPN ULA, NAT66):
    /// IPv6 either goes into the tunnel or nowhere.
    Internal,
    /// A route sourced from a public address: native IPv6 egress exists.
    Public,
}

/// Ask the routing table (no packet is sent) which source address a global
/// IPv6 destination would use.
pub fn ipv6_route() -> Ipv6Route {
    let Ok(socket) = std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)) else {
        return Ipv6Route::None;
    };
    let target: std::net::SocketAddr = "[2001:4860:4860::8888]:53".parse().expect("static address");
    if socket.connect(target).is_err() {
        return Ipv6Route::None;
    }
    match socket.local_addr() {
        Ok(address) if address.ip().is_unspecified() => Ipv6Route::None,
        Ok(address) if is_public_ip(&address.ip()) => Ipv6Route::Public,
        Ok(_) => Ipv6Route::Internal,
        Err(_) => Ipv6Route::None,
    }
}

/// WebRTC from WebView candidates (desktop system proxy): public addresses
/// discovered via STUN must all be exit addresses.
pub fn judge_webrtc_candidates(exit: &ExitSide, candidates: &[String]) -> LeakCheck {
    let mut public: Vec<std::net::IpAddr> = candidates
        .iter()
        .filter_map(|candidate| candidate.trim().parse::<std::net::IpAddr>().ok())
        .filter(is_public_ip)
        .collect();
    public.sort();
    public.dedup();
    if public.is_empty() {
        return LeakCheck::new("webrtc", LeakStatus::Safe, "webrtc_no_public_candidate");
    }
    if exit.ips.is_empty() {
        return LeakCheck::incomplete("webrtc", "exit_unknown");
    }
    let leaked: Vec<String> = public.iter().filter(|ip| !exit.has_ip(&ip.to_string())).map(ToString::to_string).collect();
    if leaked.is_empty() {
        LeakCheck::new("webrtc", LeakStatus::Safe, "webrtc_matches_exit")
            .with_all(public.iter().map(|ip| LeakEvidence::new(EVIDENCE_WEBRTC_CANDIDATE, ip.to_string())))
    } else {
        LeakCheck::new("webrtc", LeakStatus::Risk, "webrtc_exposes_address")
            .with_all(leaked.into_iter().map(|ip| LeakEvidence::new(EVIDENCE_WEBRTC_CANDIDATE, ip)))
            .with_all(exit.evidence())
            .suggest(WEBRTC_SUGGESTIONS)
    }
}

/// Outcome of one STUN Binding exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StunOutcome {
    /// The public address and port the STUN server saw.
    Mapped(std::net::SocketAddr),
    /// The SOCKS5 server refused UDP ASSOCIATE.
    UdpRejected,
    /// Binding Requests went out but no STUN server answered in time.
    NoResponse,
    /// The mixed port itself could not be reached (network failure).
    ProxyUnreachable(String),
    /// No Binding Request could be sent at all (STUN host did not resolve,
    /// no route, socket error): a network failure, not evidence of blocking.
    SendFailed(String),
    Cancelled,
}

/// WebRTC from a STUN Binding (TUN, VPN, Packet Tunnel, or a direct check
/// under the system proxy when the WebView has no WebRTC): a mapped address
/// equal to the exit is safe and any other address is exposed. Without a
/// mapped address nothing was measured: a proxy that refuses UDP ASSOCIATE
/// does not show that browsers' UDP is blocked (they may bypass the proxy),
/// and silence may just be an unreachable STUN server, so both stay
/// incomplete instead of being reported as safe.
pub fn judge_stun(exit: &ExitSide, outcome: &StunOutcome) -> LeakCheck {
    match outcome {
        StunOutcome::Mapped(mapped) => {
            let ip = mapped.ip().to_string();
            let evidence = LeakEvidence::new(EVIDENCE_STUN_MAPPED, ip.clone());
            if exit.has_ip(&ip) {
                LeakCheck::new("webrtc", LeakStatus::Safe, "webrtc_matches_exit").with(evidence)
            } else if exit.ips.is_empty() {
                LeakCheck::incomplete("webrtc", "exit_unknown").with(evidence)
            } else {
                LeakCheck::new("webrtc", LeakStatus::Risk, "webrtc_exposes_address")
                    .with(evidence)
                    .with_all(exit.evidence())
                    .suggest(WEBRTC_SUGGESTIONS)
            }
        }
        StunOutcome::UdpRejected => LeakCheck::incomplete("webrtc", "webrtc_udp_rejected")
            .with(LeakEvidence::new(EVIDENCE_FACT, FACT_UDP_REJECTED)),
        StunOutcome::NoResponse => LeakCheck::incomplete("webrtc", "webrtc_no_response")
            .with(LeakEvidence::new(EVIDENCE_FACT, FACT_UDP_NO_RESPONSE)),
        StunOutcome::ProxyUnreachable(_) | StunOutcome::SendFailed(_) => LeakCheck::incomplete("webrtc", "request_failed"),
        StunOutcome::Cancelled => LeakCheck::incomplete("webrtc", REASON_CANCELLED),
    }
}

// --- STUN ------------------------------------------------------------------

const STUN_MAGIC: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED: u16 = 0x0020;
/// How long to wait before resending a Binding Request (UDP may drop it).
const STUN_RETRANSMIT: Duration = Duration::from_millis(500);

fn stun_transaction_id() -> [u8; 12] {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    // Counter (unique within the process) + process id + clock: distinct even
    // when the clock is coarser than the call rate.
    let counter = COUNTER.fetch_add(1, Ordering::SeqCst) as u32;
    let mut id = [0u8; 12];
    id[..4].copy_from_slice(&counter.to_be_bytes());
    id[4..].copy_from_slice(&((nanos as u64) ^ ((std::process::id() as u64) << 32)).to_be_bytes());
    id
}

/// A 20-byte STUN Binding Request (RFC 5389) without attributes.
pub fn stun_binding_request(transaction: &[u8; 12]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(20);
    packet.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&STUN_MAGIC.to_be_bytes());
    packet.extend_from_slice(transaction);
    packet
}

/// The mapped address of a Binding Success response for `transaction`,
/// preferring XOR-MAPPED-ADDRESS over the legacy MAPPED-ADDRESS.
pub fn parse_stun_response(packet: &[u8], transaction: &[u8; 12]) -> Option<std::net::SocketAddr> {
    if packet.len() < 20 || u16::from_be_bytes([packet[0], packet[1]]) != STUN_BINDING_SUCCESS {
        return None;
    }
    if u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) != STUN_MAGIC || &packet[8..20] != transaction {
        return None;
    }
    let length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let body = packet.get(20..20 + length)?;
    let mut legacy = None;
    let mut offset = 0;
    while offset + 4 <= body.len() {
        let kind = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let size = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        let value = body.get(offset + 4..offset + 4 + size)?;
        match kind {
            STUN_ATTR_XOR_MAPPED => {
                if let Some(address) = stun_address(value, Some(&packet[4..20])) {
                    return Some(address);
                }
            }
            STUN_ATTR_MAPPED => legacy = legacy.or_else(|| stun_address(value, None)),
            _ => {}
        }
        offset += 4 + size.div_ceil(4) * 4;
    }
    legacy
}

/// Decode a (XOR-)MAPPED-ADDRESS value; `xor` is the magic cookie followed by
/// the transaction id.
fn stun_address(value: &[u8], xor: Option<&[u8]>) -> Option<std::net::SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if let Some(key) = xor {
        port ^= u16::from_be_bytes([key[0], key[1]]);
    }
    let mut address = value[4..].to_vec();
    if let Some(key) = xor {
        for (byte, mask) in address.iter_mut().zip(key.iter()) {
            *byte ^= mask;
        }
    }
    match (value[1], address.len()) {
        (0x01, 4) => Some(std::net::SocketAddr::from(([address[0], address[1], address[2], address[3]], port))),
        (0x02, 16) => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&address);
            Some(std::net::SocketAddr::from((octets, port)))
        }
        _ => None,
    }
}

/// `host:port` with an optional `[v6]` host.
fn split_host_port(server: &str) -> Option<(String, u16)> {
    let (host, port) = server.trim().rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

/// SOCKS5 address field (ATYP + address + port).
fn socks_address(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let name = &host.as_bytes()[..host.len().min(255)];
            out.push(0x03);
            out.push(name.len() as u8);
            out.extend_from_slice(name);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// Read a SOCKS5 address field from a stream.
fn read_socks_address(stream: &mut impl Read, atyp: u8) -> std::io::Result<std::net::SocketAddr> {
    let ip: std::net::IpAddr = match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets)?;
            octets.into()
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets)?;
            octets.into()
        }
        0x03 => {
            // A relay announced by name is unusual; read and fall back to the proxy host.
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name)?;
            std::net::Ipv4Addr::UNSPECIFIED.into()
        }
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad socks address")),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port)?;
    Ok(std::net::SocketAddr::new(ip, u16::from_be_bytes(port)))
}

/// Strip the SOCKS5 UDP request header (RSV RSV FRAG ATYP ADDR PORT).
fn socks_udp_payload(datagram: &[u8]) -> Option<&[u8]> {
    if datagram.len() < 4 || datagram[2] != 0 {
        return None;
    }
    let header = match datagram[3] {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => 4 + 1 + *datagram.get(4)? as usize + 2,
        _ => return None,
    };
    datagram.get(header..)
}

/// Send Binding Requests through `send` to each server in turn and wait for
/// a matching answer from `receive`, giving each server an equal share of
/// `timeout`.
fn stun_exchange(
    servers: &[String],
    timeout: Duration,
    cancel: &AtomicBool,
    send: &mut dyn FnMut(&str, u16, &[u8]) -> std::io::Result<()>,
    receive: &mut dyn FnMut(&mut [u8]) -> std::io::Result<usize>,
    unwrap: &dyn Fn(&[u8]) -> Option<&[u8]>,
) -> StunOutcome {
    let targets: Vec<(String, u16)> = servers.iter().filter_map(|server| split_host_port(server)).collect();
    if targets.is_empty() {
        return StunOutcome::SendFailed("no stun server".into());
    }
    let share = timeout / targets.len() as u32;
    let mut buffer = [0u8; 1500];
    let mut sent_any = false;
    let mut last_error = String::new();
    for (host, port) in targets {
        let transaction = stun_transaction_id();
        let request = stun_binding_request(&transaction);
        let until = Instant::now() + share;
        let mut next_send = Instant::now();
        while Instant::now() < until {
            if cancel.load(Ordering::SeqCst) {
                return StunOutcome::Cancelled;
            }
            if Instant::now() >= next_send {
                if let Err(error) = send(&host, port, &request) {
                    last_error = error.to_string();
                    break;
                }
                sent_any = true;
                next_send = Instant::now() + STUN_RETRANSMIT;
            }
            match receive(&mut buffer) {
                Ok(size) => {
                    if let Some(mapped) = unwrap(&buffer[..size]).and_then(|payload| parse_stun_response(payload, &transaction)) {
                        return StunOutcome::Mapped(mapped);
                    }
                }
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        }
    }
    if sent_any { StunOutcome::NoResponse } else { StunOutcome::SendFailed(last_error) }
}

/// STUN Binding through the kernel: SOCKS5 UDP ASSOCIATE on the mixed port
/// `proxy`, then Binding Requests to `servers` (`host:port`, tried in order)
/// through the relay. The UDP then follows the kernel's rules exactly like a
/// browser's WebRTC traffic captured by TUN / VPN / Packet Tunnel.
pub fn stun_via_socks5(proxy: std::net::SocketAddr, servers: &[String], timeout: Duration, cancel: &AtomicBool) -> StunOutcome {
    use std::io::Write;
    if cancel.load(Ordering::SeqCst) {
        return StunOutcome::Cancelled;
    }
    let connect = timeout.min(Duration::from_secs(3));
    let mut control = match std::net::TcpStream::connect_timeout(&proxy, connect) {
        Ok(stream) => stream,
        Err(error) => return StunOutcome::ProxyUnreachable(error.to_string()),
    };
    let _ = control.set_read_timeout(Some(connect));
    let _ = control.set_write_timeout(Some(connect));
    let mut greeting = [0u8; 2];
    if let Err(error) = control.write_all(&[0x05, 0x01, 0x00]).and_then(|_| control.read_exact(&mut greeting)) {
        return StunOutcome::ProxyUnreachable(error.to_string());
    }
    if greeting != [0x05, 0x00] {
        return StunOutcome::ProxyUnreachable("socks5 handshake refused".into());
    }
    // Client address unknown up front: 0.0.0.0:0.
    let mut associate = vec![0x05, 0x03, 0x00];
    associate.extend_from_slice(&socks_address("0.0.0.0", 0));
    let mut reply = [0u8; 4];
    // A server without UDP support may reject or simply close the request.
    if control.write_all(&associate).and_then(|_| control.read_exact(&mut reply)).is_err() || reply[0] != 0x05 || reply[1] != 0x00 {
        return StunOutcome::UdpRejected;
    }
    let Ok(mut relay) = read_socks_address(&mut control, reply[3]) else {
        return StunOutcome::UdpRejected;
    };
    if relay.ip().is_unspecified() {
        relay.set_ip(proxy.ip());
    }
    let bind: std::net::SocketAddr = if relay.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let socket = match std::net::UdpSocket::bind(bind) {
        Ok(socket) => socket,
        Err(error) => return StunOutcome::ProxyUnreachable(error.to_string()),
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));
    let outcome = stun_exchange(
        servers,
        timeout,
        cancel,
        &mut |host, port, request| {
            let mut datagram = vec![0x00, 0x00, 0x00];
            datagram.extend_from_slice(&socks_address(host, port));
            datagram.extend_from_slice(request);
            socket.send_to(&datagram, relay).map(|_| ())
        },
        &mut |buffer| socket.recv_from(buffer).map(|(size, _)| size),
        &socks_udp_payload,
    );
    // The association lives as long as the control connection.
    drop(control);
    outcome
}

/// STUN Binding straight from this device (no proxy): what a browser's
/// WebRTC exposes when only the system proxy is set.
pub fn stun_direct(servers: &[String], timeout: Duration, cancel: &AtomicBool) -> StunOutcome {
    use std::net::ToSocketAddrs;
    let socket = match std::net::UdpSocket::bind(("0.0.0.0", 0)) {
        Ok(socket) => socket,
        Err(error) => return StunOutcome::SendFailed(error.to_string()),
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));
    stun_exchange(
        servers,
        timeout,
        cancel,
        &mut |host, port, request| {
            let target = (host, port)
                .to_socket_addrs()?
                .find(std::net::SocketAddr::is_ipv4)
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no IPv4 address"))?;
            socket.send_to(request, target).map(|_| ())
        },
        &mut |buffer| socket.recv_from(buffer).map(|(size, _)| size),
        &|datagram| Some(datagram),
    )
}

// --- Orchestration -----------------------------------------------------------

/// Parse the bash.ws `dnsleak/test/<id>?json` body into the resolvers (type
/// `dns`) and the addresses the HTTP request arrived from (type `ip`).
pub fn dnsleak_from_body(body: &str) -> (Vec<ResolverInfo>, Vec<ResolverInfo>) {
    let Ok(serde_json::Value::Array(rows)) = serde_json::from_str::<serde_json::Value>(body) else {
        return (Vec::new(), Vec::new());
    };
    let text = |row: &serde_json::Value, key: &str| {
        row.get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    let mut resolvers = Vec::new();
    let mut exits = Vec::new();
    for row in &rows {
        let Some(ip) = text(row, "ip") else { continue };
        let info = ResolverInfo {
            ip,
            country_code: text(row, "country").map(|c| c.to_ascii_uppercase()).filter(|c| is_country_code(c)),
            network: text(row, "asn"),
        };
        match text(row, "type").as_deref() {
            Some("dns") => resolvers.push(info),
            Some("ip") => exits.push(info),
            _ => {}
        }
    }
    (resolvers, exits)
}

/// Unique probe names requested through the kernel per run.
pub const DNS_PROXIED_PROBES: usize = 6;
/// Extra names resolved by the system resolver: the path other apps take
/// (bypassing the kernel under the system proxy; TUN dns-hijack or the
/// VPN's DNS under TUN / Packet Tunnel).
pub const DNS_SYSTEM_PROBES: usize = 4;

/// The exit IP for a leak test. A request in flight cannot be interrupted and may block for seconds,
/// so it runs on its own thread: a cancel returns at once and the late answer is dropped.
pub fn exit_ip_until_cancelled(proxy_url: &str, cancel: &Arc<AtomicBool>) -> Option<ExitIp> {
    let (answer, answered) = sync_channel(1);
    let (proxy, flag) = (proxy_url.to_string(), Arc::clone(cancel));
    std::thread::spawn(move || {
        let _ = answer.send(crate::diagnostics::cancellable_exit_ip(&proxy, true, &flag).ok().flatten());
    });
    while !cancel.load(Ordering::SeqCst) {
        match answered.recv_timeout(Duration::from_millis(50)) {
            Ok(exit_ip) => return exit_ip,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return None,
        }
    }
    None
}

/// One leak test as both hosts run it: look up the exit IP, then run the checks, emitting an event
/// per phase. Cancelled before the checks start, every check reports [`REASON_CANCELLED`].
#[allow(clippy::too_many_arguments)]
pub fn leak_test_with_runner<FExit, FRun, FEmit>(
    proxy_url: String,
    socks_addr: SocketAddr,
    platform: LeakPlatform,
    dns_hijacked: bool,
    webrtc_candidates: Option<Vec<String>>,
    run_id: Option<u64>,
    cancel: &AtomicBool,
    lookup_exit_ip: FExit,
    run_leak: FRun,
    emit_event: FEmit,
) -> LeakReport
where
    FExit: FnOnce(&str, &AtomicBool) -> Option<ExitIp>,
    FRun: FnOnce(&LeakTestInput, &AtomicBool, &dyn Fn(LeakTestPhase, &LeakCheck)) -> LeakReport,
    FEmit: Fn(LeakTestItemEvent),
{
    let emit_cancelled = |emit: &FEmit| -> LeakReport {
        let report = LeakReport::all(REASON_CANCELLED);
        emit(LeakTestItemEvent { run_id, phase: LeakTestPhase::Dns, exit_ip: None, check: Some(report.dns.clone()) });
        emit(LeakTestItemEvent { run_id, phase: LeakTestPhase::Ipv6, exit_ip: None, check: Some(report.ipv6.clone()) });
        emit(LeakTestItemEvent { run_id, phase: LeakTestPhase::Webrtc, exit_ip: None, check: Some(report.webrtc.clone()) });
        report
    };
    if cancel.load(Ordering::SeqCst) {
        return emit_cancelled(&emit_event);
    }
    let exit_ip = lookup_exit_ip(&proxy_url, cancel);
    if cancel.load(Ordering::SeqCst) {
        return emit_cancelled(&emit_event);
    }
    let exit = exit_ip.as_ref().map(ExitSide::from_exit_ip).unwrap_or_default();
    emit_event(LeakTestItemEvent {
        run_id,
        phase: LeakTestPhase::ExitIp,
        exit_ip,
        check: None,
    });
    let input = LeakTestInput { proxy_url, socks_addr, exit, platform, dns_hijacked, webrtc_candidates };
    run_leak(&input, cancel, &|phase, check| {
        emit_event(LeakTestItemEvent {
            run_id,
            phase,
            exit_ip: None,
            check: Some(check.clone()),
        });
    })
}

/// Endpoints used by [`leak_test_with`]; tests point them at local servers.
#[derive(Debug, Clone)]
pub struct LeakEndpoints {
    pub dnsleak_base: String,
    pub dnsleak_domain: String,
    /// bash.ws reached directly (no proxy) to learn the device's own network;
    /// `None` skips it.
    pub dnsleak_direct_base: Option<String>,
    /// Secondary DNS leak endpoint (`https://ipleak.net`); dual-stack and
    /// single-RTT when `prefer_ipleak` is true. `None` disables it.
    pub dnsleak_fallback_base: Option<String>,
    /// Domain for `ipleak.net` subdomain probes (`{session}-{step}.{domain}`);
    /// `None` or localhost uses `{dnsleak_fallback_base}/dnsdetection/` directly.
    pub dnsleak_fallback_domain: Option<String>,
    /// Prefer the fast dual-stack `ipleak.net` path first and fall back to
    /// `bash.ws` only on failure; unit tests targeting `bash.ws` set `false`.
    pub prefer_ipleak: bool,
    /// Optional IPv4-only exit lookup (`https://api4.ipify.org/`) used when the
    /// exit side only knows an IPv6 address, preventing false WebRTC IPv4 leak
    /// warnings on dual-stack proxies.
    pub ipv4_url: Option<String>,
    pub ipv6_url: String,
    /// Routing-table check used when the direct IPv6 request fails.
    pub ipv6_route: fn() -> Ipv6Route,
    /// `host:port`, tried in order.
    pub stun_servers: Vec<String>,
    pub timeouts: ProbeTimeouts,
    /// Overall budget of one STUN measurement.
    pub stun_timeout: Duration,
}

impl Default for LeakEndpoints {
    fn default() -> Self {
        Self {
            dnsleak_base: "https://bash.ws".into(),
            dnsleak_domain: "bash.ws".into(),
            dnsleak_direct_base: Some("https://bash.ws".into()),
            dnsleak_fallback_base: Some("https://ipleak.net".into()),
            dnsleak_fallback_domain: Some("ipleak.net".into()),
            prefer_ipleak: true,
            ipv4_url: Some("https://api4.ipify.org/".into()),
            ipv6_url: "https://api6.ipify.org/".into(),
            ipv6_route,
            stun_servers: vec!["stun.l.google.com:19302".into(), "stun.cloudflare.com:3478".into()],
            timeouts: ProbeTimeouts { connect: Duration::from_secs(3), per_request: Duration::from_secs(6) },
            stun_timeout: Duration::from_secs(4),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LeakTestInput {
    /// The mixed port as an HTTP proxy URL.
    pub proxy_url: String,
    /// The mixed port as a SOCKS5 server (UDP ASSOCIATE for STUN).
    pub socks_addr: std::net::SocketAddr,
    pub exit: ExitSide,
    pub platform: LeakPlatform,
    /// FakeIP or TUN DNS hijack is active.
    pub dns_hijacked: bool,
    /// STUN candidates gathered by the WebView; `None` when unsupported.
    /// Only the system-proxy platform uses them.
    pub webrtc_candidates: Option<Vec<String>>,
}

fn text_body(response: &ProbeResponse) -> Option<String> {
    (response.status == 200).then(|| response.body.trim().to_string()).filter(|body| !body.is_empty())
}

/// Resolve the bash.ws probe names through the system resolver, in parallel,
/// waiting at most `deadline` overall.
fn resolve_with_system(hosts: Vec<String>, deadline: Duration) {
    use std::net::ToSocketAddrs;
    let (sender, receiver) = std::sync::mpsc::channel();
    let count = hosts.len();
    for host in hosts {
        let sender = sender.clone();
        std::thread::spawn(move || {
            let _ = (host.as_str(), 80).to_socket_addrs();
            let _ = sender.send(());
        });
    }
    let until = Instant::now() + deadline;
    for _ in 0..count {
        let left = until.saturating_duration_since(Instant::now());
        if receiver.recv_timeout(left).is_err() {
            break;
        }
    }
}

/// Run the leak test with the default endpoints and the system resolver.
pub fn leak_test(input: &LeakTestInput, cancel: &AtomicBool) -> LeakReport {
    leak_test_streaming_default(input, cancel, &|_, _| {})
}

/// Run the leak test with default endpoints while streaming each completed
/// phase to `on_phase`.
pub fn leak_test_streaming_default(
    input: &LeakTestInput,
    cancel: &AtomicBool,
    on_phase: &dyn Fn(LeakTestPhase, &LeakCheck),
) -> LeakReport {
    leak_test_streaming(
        input,
        &LeakEndpoints::default(),
        &|hosts| resolve_with_system(hosts, Duration::from_secs(4)),
        cancel,
        on_phase,
    )
}

/// Request every probe name through the kernel at once; responses are
/// irrelevant, only the lookups the kernel causes matter.
fn request_through_kernel(agent: &ureq::Agent, hosts: &[String], cancel: &AtomicBool) {
    std::thread::scope(|scope| {
        for host in hosts {
            scope.spawn(move || {
                if !cancel.load(Ordering::SeqCst) {
                    let _ = fetch(agent, &format!("http://{host}/"));
                }
            });
        }
    });
}

/// The device's own network as bash.ws sees a direct request (an `ip` row of
/// an otherwise empty test). Best effort: `None` on any failure.
fn local_network(agent: &ureq::Agent, base: &str, cancel: &AtomicBool) -> Option<ResolverInfo> {
    let base = base.trim_end_matches('/');
    let id = text_body(&fetch(agent, &format!("{base}/id")))?;
    if !id.bytes().all(|byte| byte.is_ascii_alphanumeric()) || cancel.load(Ordering::SeqCst) {
        return None;
    }
    let result = fetch(agent, &format!("{base}/dnsleak/test/{id}?json"));
    (result.status == 200).then(|| dnsleak_from_body(&result.body).1.into_iter().next()).flatten()
}

/// Measure all three items. DNS: unique bash.ws names requested through the
/// kernel and resolved by the system resolver (the path of other apps: TUN
/// dns-hijack / VPN DNS, or straight out under the system proxy), then the
/// resolvers bash.ws saw compared with the exit and the device's own network.
/// Android skips the system resolver: Billow is excluded from its own VPN, so
/// its resolver is not the one other apps use. IPv6: api6 through the
/// proxy and directly, read per [`LeakPlatform`]. WebRTC: a STUN Binding
/// through SOCKS5 UDP (WebView candidates, or a direct STUN, under the system
/// proxy). Never changes any setting.
pub fn leak_test_with(
    input: &LeakTestInput,
    endpoints: &LeakEndpoints,
    resolve: &dyn Fn(Vec<String>),
    cancel: &AtomicBool,
) -> LeakReport {
    leak_test_streaming(input, endpoints, resolve, cancel, &|_, _| {})
}

/// Sleep for `duration` in small 50ms slices, returning `true` immediately if
/// `cancel` is signalled.
fn sleep_cancelable(duration: Duration, cancel: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if cancel.load(Ordering::SeqCst) {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
    cancel.load(Ordering::SeqCst)
}

/// Generate a 40-character lowercase hex session token using stdlib entropy
/// (zero extra crates) for `ipleak.net` subdomain DNS detection.
fn random_hex_40() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::AtomicU64;
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let mut out = String::with_capacity(48);
    for chunk in 0..3u64 {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(SEQ.fetch_add(1, Ordering::Relaxed));
        hasher.write_u64(chunk);
        if let Ok(since) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            hasher.write_u128(since.as_nanos());
        }
        out.push_str(&format!("{:016x}", hasher.finish()));
    }
    out.truncate(40);
    out
}

/// Parse `ipleak.net` `/dnsdetection/` JSON `{"ip": {"<addr>": <count>, ...}}`.
pub fn parse_ipleak_dnsdetection(body: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(map) = value.get("ip").and_then(serde_json::Value::as_object) else {
        return Vec::new();
    };
    map.keys()
        .map(|k| k.trim())
        .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        .map(str::to_string)
        .collect()
}

/// Parse `ipleak.net` `/json/` or `/json/{ip}` into a [`ResolverInfo`].
pub fn parse_ipleak_ip_json(body: &str, fallback_ip: Option<&str>) -> Option<ResolverInfo> {
    let value = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let text = |key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let ip = text("ip").or_else(|| fallback_ip.map(str::to_string))?;
    let country_code = text("country_code")
        .or_else(|| text("registered_country_code"))
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| is_country_code(c));
    let as_num = value.get("as_number").and_then(|v| {
        v.as_u64()
            .map(|n| format!("AS{n}"))
            .or_else(|| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(|s| {
                if s.starts_with("AS") || s.starts_with("as") { s.to_ascii_uppercase() } else { format!("AS{s}") }
            }))
    });
    let isp = text("isp_name");
    let network = match (as_num, isp) {
        (Some(asn), Some(isp)) => {
            if isp.to_ascii_uppercase().contains(&asn) { Some(isp) } else { Some(format!("{asn} {isp}")) }
        }
        (Some(asn), None) => Some(asn),
        (None, Some(isp)) => Some(isp),
        (None, None) => None,
    };
    Some(ResolverInfo { ip, country_code, network })
}

/// Fast dual-stack DNS leak measurement via `ipleak.net`. Issues probe steps,
/// optional exit/local lookups, and per-resolver metadata queries in parallel
/// so the full check finishes in ~2 RTTs instead of ~10 sequential requests.
fn measure_dns_ipleak(
    proxied: &ureq::Agent,
    direct: &ureq::Agent,
    input: &LeakTestInput,
    endpoints: &LeakEndpoints,
    resolve: &dyn Fn(Vec<String>),
    exit: &mut ExitSide,
    local: Option<ResolverInfo>,
    cancel: &AtomicBool,
) -> Option<LeakCheck> {
    let fallback_base = endpoints.dnsleak_fallback_base.as_deref()?.trim_end_matches('/');
    if fallback_base.is_empty() || cancel.load(Ordering::SeqCst) {
        return None;
    }
    let scheme = if fallback_base.starts_with("http://") { "http://" } else { "https://" };
    let session = random_hex_40();
    let domain = endpoints
        .dnsleak_fallback_domain
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case("localhost") && !d.starts_with("127.0.0.1"));
    let step_url = |step: usize| match domain {
        Some(dom) => format!("{scheme}{session}-{step}.{dom}/dnsdetection/"),
        None => format!("{fallback_base}/dnsdetection/?session={session}&step={step}"),
    };
    let system = matches!(input.platform, LeakPlatform::SystemProxy | LeakPlatform::Tunnel);
    let need_exit = exit.country_code.is_none() || exit.ips.is_empty();
    let need_local = local.is_none() && endpoints.dnsleak_direct_base.is_some();

    let (r1, r2, exit_info, direct_local) = std::thread::scope(|scope| {
        let u1 = step_url(1);
        let u2 = step_url(2);
        let h1 = scope.spawn(move || fetch(proxied, &u1));
        let h2 = scope.spawn(move || fetch(proxied, &u2));
        let h_exit = need_exit.then(|| {
            let url = format!("{fallback_base}/json/");
            scope.spawn(move || {
                let resp = fetch(proxied, &url);
                (resp.status == 200).then(|| parse_ipleak_ip_json(&resp.body, None)).flatten()
            })
        });
        let h_local = need_local.then(|| {
            let url = format!("{fallback_base}/json/");
            scope.spawn(move || {
                let resp = fetch(direct, &url);
                (resp.status == 200).then(|| parse_ipleak_ip_json(&resp.body, None)).flatten()
            })
        });
        if system && !cancel.load(Ordering::SeqCst) {
            if let Some(dom) = domain {
                resolve(vec![format!("{session}-sys1.{dom}"), format!("{session}-sys2.{dom}")]);
            } else {
                resolve(vec![format!("{session}-sys1.ipleak.local"), format!("{session}-sys2.ipleak.local")]);
            }
        }
        (
            h1.join().unwrap_or_else(|_| ProbeResponse::transport_error("no_response")),
            h2.join().unwrap_or_else(|_| ProbeResponse::transport_error("no_response")),
            h_exit.and_then(|h| h.join().ok().flatten()),
            h_local.and_then(|h| h.join().ok().flatten()),
        )
    });

    if cancel.load(Ordering::SeqCst) {
        return Some(LeakCheck::incomplete("dns", REASON_CANCELLED));
    }

    let mut seen_ips: Vec<String> = Vec::new();
    let mut any_ok = false;
    for resp in [&r1, &r2] {
        if resp.status == 200 {
            any_ok = true;
            for ip in parse_ipleak_dnsdetection(&resp.body) {
                if !seen_ips.contains(&ip) {
                    seen_ips.push(ip);
                }
            }
        }
    }

    // Pull one final snapshot after system-resolver probes or when the first
    // wave returned no resolvers yet.
    if (system || seen_ips.is_empty()) && !cancel.load(Ordering::SeqCst) {
        if system && sleep_cancelable(Duration::from_millis(100), cancel) {
            return Some(LeakCheck::incomplete("dns", REASON_CANCELLED));
        }
        let r3 = fetch(proxied, &step_url(3));
        if r3.status == 200 {
            any_ok = true;
            for ip in parse_ipleak_dnsdetection(&r3.body) {
                if !seen_ips.contains(&ip) {
                    seen_ips.push(ip);
                }
            }
        }
    }

    if cancel.load(Ordering::SeqCst) {
        return Some(LeakCheck::incomplete("dns", REASON_CANCELLED));
    }
    if !any_ok {
        return None;
    }

    if let Some(info) = exit_info {
        exit.add_ip(&info.ip);
        exit.country_code = exit.country_code.clone().or(info.country_code);
        exit.network = exit.network.clone().or(info.network);
    }
    let local = local.or(direct_local);

    // Enrich all observed resolver IPs concurrently (1 RTT instead of up to 6).
    let ips_to_enrich: Vec<String> = seen_ips.into_iter().take(6).collect();
    let resolvers: Vec<ResolverInfo> = std::thread::scope(|scope| {
        let handles: Vec<_> = ips_to_enrich
            .into_iter()
            .map(|ip| {
                let url = format!("{fallback_base}/json/{ip}");
                scope.spawn(move || {
                    if cancel.load(Ordering::SeqCst) {
                        return ResolverInfo { ip, country_code: None, network: None };
                    }
                    let resp = fetch(proxied, &url);
                    if resp.status == 200 {
                        parse_ipleak_ip_json(&resp.body, Some(&ip))
                            .unwrap_or(ResolverInfo { ip, country_code: None, network: None })
                    } else {
                        ResolverInfo { ip, country_code: None, network: None }
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });
    if cancel.load(Ordering::SeqCst) {
        return Some(LeakCheck::incomplete("dns", REASON_CANCELLED));
    }

    let check = judge_dns(exit, local.as_ref(), &resolvers, input.dns_hijacked);
    Some(if system { check.with(LeakEvidence::new(EVIDENCE_FACT, FACT_SYSTEM_RESOLVER)) } else { check })
}

/// Primary or fallback DNS leak measurement via `bash.ws`.
fn measure_dns_bash_ws(
    proxied: &ureq::Agent,
    direct: &ureq::Agent,
    input: &LeakTestInput,
    endpoints: &LeakEndpoints,
    resolve: &dyn Fn(Vec<String>),
    exit: &mut ExitSide,
    cancel: &AtomicBool,
) -> (LeakCheck, Option<ResolverInfo>, bool) {
    let cancelled = || cancel.load(Ordering::SeqCst);
    let base = endpoints.dnsleak_base.trim_end_matches('/');
    let system = matches!(input.platform, LeakPlatform::SystemProxy | LeakPlatform::Tunnel);
    let fetch_bash_id = || {
        text_body(&fetch(proxied, &format!("{base}/id")))
            .filter(|id| id.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    };
    let mut id = fetch_bash_id();
    if id.is_none() && !cancelled() && !sleep_cancelable(Duration::from_millis(120), cancel) {
        id = fetch_bash_id();
    }

    let mut primary_local: Option<ResolverInfo> = None;
    let mut needs_fallback = false;
    let check = match id {
        Some(id) => {
            if cancelled() {
                LeakCheck::incomplete("dns", REASON_CANCELLED)
            } else {
                let name = |n: usize| format!("{n}.{id}.{}", endpoints.dnsleak_domain);
                let kernel_names: Vec<String> = (1..=DNS_PROXIED_PROBES).map(name).collect();
                let local = std::thread::scope(|scope| {
                    let local = endpoints
                        .dnsleak_direct_base
                        .as_deref()
                        .map(|direct_base| scope.spawn(|| local_network(direct, direct_base, cancel)));
                    request_through_kernel(proxied, &kernel_names, cancel);
                    if system && !cancelled() {
                        resolve((DNS_PROXIED_PROBES + 1..=DNS_PROXIED_PROBES + DNS_SYSTEM_PROBES).map(name).collect());
                    }
                    local.and_then(|handle| handle.join().ok().flatten())
                });
                primary_local = local.clone();
                if cancelled() || sleep_cancelable(Duration::from_millis(120), cancel) {
                    LeakCheck::incomplete("dns", REASON_CANCELLED)
                } else {
                    let mut result = fetch(proxied, &format!("{base}/dnsleak/test/{id}?json"));
                    let mut parsed = if result.status == 200 {
                        dnsleak_from_body(&result.body)
                    } else {
                        (Vec::new(), Vec::new())
                    };
                    if (result.status != 200 || parsed.0.is_empty())
                        && !cancelled()
                        && !sleep_cancelable(Duration::from_millis(150), cancel)
                    {
                        result = fetch(proxied, &format!("{base}/dnsleak/test/{id}?json"));
                        parsed = if result.status == 200 {
                            dnsleak_from_body(&result.body)
                        } else {
                            (Vec::new(), Vec::new())
                        };
                    }
                    if result.status == 200 {
                        let (resolvers, exits) = parsed;
                        for seen in &exits {
                            exit.add_ip(&seen.ip);
                        }
                        if let Some(seen) = exits.first() {
                            exit.country_code = exit.country_code.clone().or_else(|| seen.country_code.clone());
                            exit.network = exit.network.clone().or_else(|| seen.network.clone());
                        }
                        if resolvers.is_empty() && !input.dns_hijacked {
                            needs_fallback = true;
                        }
                        let check = judge_dns(exit, local.as_ref(), &resolvers, input.dns_hijacked);
                        if system { check.with(LeakEvidence::new(EVIDENCE_FACT, FACT_SYSTEM_RESOLVER)) } else { check }
                    } else if cancelled() {
                        LeakCheck::incomplete("dns", REASON_CANCELLED)
                    } else {
                        needs_fallback = true;
                        LeakCheck::incomplete("dns", "request_failed")
                    }
                }
            }
        }
        None if cancelled() => LeakCheck::incomplete("dns", REASON_CANCELLED),
        None => {
            needs_fallback = true;
            LeakCheck::incomplete("dns", "request_failed")
        }
    };
    (check, primary_local, needs_fallback)
}

/// Like [`leak_test_with`], streaming each completed phase via `on_phase`,
/// recording per-check `elapsed_ms`, and preserving completed phases if
/// `cancel` is signalled mid-run.
pub fn leak_test_streaming(
    input: &LeakTestInput,
    endpoints: &LeakEndpoints,
    resolve: &dyn Fn(Vec<String>),
    cancel: &AtomicBool,
    on_phase: &dyn Fn(LeakTestPhase, &LeakCheck),
) -> LeakReport {
    let cancelled = || cancel.load(Ordering::SeqCst);
    let (Ok(proxied), Ok(direct)) = (
        probe_agent(Some(&input.proxy_url), endpoints.timeouts),
        probe_agent(None, endpoints.timeouts),
    ) else {
        let report = LeakReport::all("request_failed");
        on_phase(LeakTestPhase::Dns, &report.dns);
        on_phase(LeakTestPhase::Ipv6, &report.ipv6);
        on_phase(LeakTestPhase::Webrtc, &report.webrtc);
        return report;
    };
    if cancelled() {
        let report = LeakReport::all(REASON_CANCELLED);
        on_phase(LeakTestPhase::Dns, &report.dns);
        on_phase(LeakTestPhase::Ipv6, &report.ipv6);
        on_phase(LeakTestPhase::Webrtc, &report.webrtc);
        return report;
    }

    let dns_started = Instant::now();
    let mut exit = input.exit.clone();
    let dns = if endpoints.prefer_ipleak && endpoints.dnsleak_fallback_base.is_some() {
        match measure_dns_ipleak(&proxied, &direct, input, endpoints, resolve, &mut exit, None, cancel) {
            Some(check) if check.status != LeakStatus::Incomplete || check.reason == REASON_CANCELLED => check,
            first_try => {
                if cancelled() {
                    LeakCheck::incomplete("dns", REASON_CANCELLED)
                } else {
                    let (bash_check, _, _) =
                        measure_dns_bash_ws(&proxied, &direct, input, endpoints, resolve, &mut exit, cancel);
                    if bash_check.status != LeakStatus::Incomplete {
                        bash_check
                    } else {
                        first_try.unwrap_or(bash_check)
                    }
                }
            }
        }
    } else {
        let (primary_dns, primary_local, needs_fallback) =
            measure_dns_bash_ws(&proxied, &direct, input, endpoints, resolve, &mut exit, cancel);
        if needs_fallback && !cancelled() {
            measure_dns_ipleak(&proxied, &direct, input, endpoints, resolve, &mut exit, primary_local, cancel)
                .unwrap_or(primary_dns)
        } else {
            primary_dns
        }
    }
    .with_elapsed(dns_started.elapsed().as_millis() as u64);
    on_phase(LeakTestPhase::Dns, &dns);
    if cancelled() {
        let ipv6 = LeakCheck::incomplete("ipv6", REASON_CANCELLED);
        let webrtc = LeakCheck::incomplete("webrtc", REASON_CANCELLED);
        on_phase(LeakTestPhase::Ipv6, &ipv6);
        on_phase(LeakTestPhase::Webrtc, &webrtc);
        return LeakReport { dns, ipv6, webrtc };
    }

    let ipv6_started = Instant::now();
    let need_ipv4_exit = endpoints.ipv4_url.is_some()
        && !exit.ips.iter().any(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok());
    // Probe proxied IPv6, direct IPv6, and (when exit only has IPv6) proxied
    // IPv4 concurrently so the phase completes in 1 RTT and WebRTC STUN over
    // IPv4 recognizes dual-stack proxy exits instead of false-flagging leaks.
    let proxied_ref = &proxied;
    let direct_ref = &direct;
    let (proxied_v6, direct_v6, proxied_v4) = std::thread::scope(|scope| {
        let h_proxied_v6 = scope.spawn(move || fetch(proxied_ref, &endpoints.ipv6_url));
        let h_direct_v6 = scope.spawn(move || fetch(direct_ref, &endpoints.ipv6_url));
        let h_proxied_v4 = need_ipv4_exit.then(|| {
            let url = endpoints.ipv4_url.as_deref().unwrap_or("");
            scope.spawn(move || fetch(proxied_ref, url))
        });
        (
            h_proxied_v6.join().unwrap_or_else(|_| ProbeResponse::transport_error("no_response")),
            h_direct_v6.join().unwrap_or_else(|_| ProbeResponse::transport_error("no_response")),
            h_proxied_v4.and_then(|h| h.join().ok()),
        )
    });
    if let Some(v6) = text_body(&proxied_v6) {
        if v6.parse::<std::net::Ipv6Addr>().is_ok() {
            exit.add_ip(&v6);
        }
    }
    if let Some(v4) = proxied_v4.as_ref().and_then(text_body) {
        if v4.parse::<std::net::Ipv4Addr>().is_ok() {
            exit.add_ip(&v4);
        }
    }
    if cancelled() {
        let ipv6 = LeakCheck::incomplete("ipv6", REASON_CANCELLED)
            .with_elapsed(ipv6_started.elapsed().as_millis() as u64);
        let webrtc = LeakCheck::incomplete("webrtc", REASON_CANCELLED);
        on_phase(LeakTestPhase::Ipv6, &ipv6);
        on_phase(LeakTestPhase::Webrtc, &webrtc);
        return LeakReport { dns, ipv6, webrtc };
    }
    let ipv6 = match text_body(&direct_v6) {
        Some(address) => judge_ipv6(&exit, &Ipv6Direct::Address(address), input.platform),
        None if cancelled() => LeakCheck::incomplete("ipv6", REASON_CANCELLED),
        // A transport failure only proves "no IPv6" when the routing table
        // has no public IPv6 source; otherwise it is a network failure
        // (timeout, DNS, endpoint down).
        None if direct_v6.status == 0 && (endpoints.ipv6_route)() != Ipv6Route::Public => {
            judge_ipv6(&exit, &Ipv6Direct::Unreachable, input.platform)
        }
        None => LeakCheck::incomplete("ipv6", "request_failed"),
    }
    .with_elapsed(ipv6_started.elapsed().as_millis() as u64);
    on_phase(LeakTestPhase::Ipv6, &ipv6);
    if cancelled() {
        let webrtc = LeakCheck::incomplete("webrtc", REASON_CANCELLED);
        on_phase(LeakTestPhase::Webrtc, &webrtc);
        return LeakReport { dns, ipv6, webrtc };
    }

    let webrtc_started = Instant::now();
    let webrtc = match (input.platform, input.webrtc_candidates.as_deref()) {
        (LeakPlatform::SystemProxy, Some(candidates)) => judge_webrtc_candidates(&exit, candidates),
        (LeakPlatform::SystemProxy, None) => judge_stun(&exit, &stun_direct(&endpoints.stun_servers, endpoints.stun_timeout, cancel)),
        _ => judge_stun(&exit, &stun_via_socks5(input.socks_addr, &endpoints.stun_servers, endpoints.stun_timeout, cancel)),
    };
    let webrtc = if cancelled() && webrtc.status == LeakStatus::Incomplete && webrtc.reason != REASON_CANCELLED {
        LeakCheck::incomplete("webrtc", REASON_CANCELLED)
    } else {
        webrtc
    }
    .with_elapsed(webrtc_started.elapsed().as_millis() as u64);
    on_phase(LeakTestPhase::Webrtc, &webrtc);
    LeakReport { dns, ipv6, webrtc }
}

// ---------------------------------------------------------------------------
// On-demand bounded speed test: idle latency, download, upload
// ---------------------------------------------------------------------------

/// Default duration cap of each phase (10 seconds).
#[allow(dead_code)]
pub const DEFAULT_BANDWIDTH_MAX_DURATION_MS: u64 = 10_000;
#[allow(dead_code)]
pub const MIN_BANDWIDTH_MAX_DURATION_MS: u64 = 200;
#[allow(dead_code)]
pub const MAX_BANDWIDTH_MAX_DURATION_MS: u64 = 30_000;

/// Default traffic cap of a whole run (25 MiB).
#[allow(dead_code)]
pub const DEFAULT_BANDWIDTH_MAX_BYTES: u64 = 25 * 1024 * 1024;
#[allow(dead_code)]
pub const MIN_BANDWIDTH_MAX_BYTES: u64 = 16 * 1024;
#[allow(dead_code)]
pub const MAX_BANDWIDTH_MAX_BYTES: u64 = 100 * 1024 * 1024;

/// One built-in public endpoint for manual bandwidth testing. What a source
/// supports is mirrored by `BANDWIDTH_TEST_SOURCES` in `src/lib/types.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthTestSource {
    pub id: &'static str,
    pub url: &'static str,
    /// `url` takes the wanted size as its `bytes` parameter.
    pub sized_download: bool,
    pub upload_url: Option<&'static str>,
    pub latency_url: Option<&'static str>,
}

/// Curated public HTTPS endpoints. Only used when explicitly triggered by the user.
pub const BANDWIDTH_SOURCES: &[BandwidthTestSource] = &[
    BandwidthTestSource {
        id: "cloudflare",
        url: "https://speed.cloudflare.com/__down",
        sized_download: true,
        upload_url: Some("https://speed.cloudflare.com/__up"),
        latency_url: Some("https://speed.cloudflare.com/__down?bytes=0"),
    },
    BandwidthTestSource {
        id: "hetzner",
        url: "https://fsn1-speed.hetzner.com/100MB.bin",
        sized_download: false,
        upload_url: None,
        latency_url: None,
    },
    BandwidthTestSource {
        id: "cachefly",
        url: "https://cachefly.cachefly.net/100mb.test",
        sized_download: false,
        upload_url: None,
        latency_url: None,
    },
];

/// Look up a built-in bandwidth test source by id.
#[allow(dead_code)]
pub fn bandwidth_source(id: &str) -> Option<&'static BandwidthTestSource> {
    BANDWIDTH_SOURCES
        .iter()
        .find(|source| source.id.eq_ignore_ascii_case(id.trim()))
}

const MAX_BANDWIDTH_REDIRECTS: usize = 5;

fn is_valid_public_tld(tld: &str) -> bool {
    if tld.len() < 2 {
        return false;
    }
    if tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return true;
    }
    tld.starts_with("xn--")
        && tld.len() > 4
        && !tld.ends_with('-')
        && tld[4..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Validate a custom HTTPS URL for bandwidth testing. Rejects non-HTTPS schemes,
/// embedded credentials, whitespace/control chars, localhost/local domains,
/// non-standard numeric/octal/hex IP shorthands, and non-public IP literals
/// (loopback, private, link-local, CGNAT, FakeIP, ULA, IPv4-mapped IPv6, multicast).
#[allow(dead_code)]
pub fn validate_bandwidth_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("测速 URL 不能为空".to_string());
    }
    if trimmed.len() > 2048 {
        return Err("测速 URL 过长（上限 2048 字符）".to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
    {
        return Err("测速 URL 包含空白或非法字符".to_string());
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err("测速 URL 必须以 https:// 开头".to_string());
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err("仅支持 HTTPS 测速 URL".to_string());
    }
    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("测速 URL 缺少主机名".to_string());
    }
    if authority.contains('@') {
        return Err("测速 URL 不能包含认证凭据".to_string());
    }

    let (host, port_str, bracketed_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err("测速 URL 的 IPv6 地址格式无效".to_string());
        };
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err("测速 URL 的端口格式无效".to_string());
        };
        (ipv6, port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("测速 URL 的 IPv6 地址缺少方括号".to_string());
        }
        (h, Some(p), false)
    } else {
        (authority, None, false)
    };

    if let Some(port_text) = port_str {
        let port = port_text
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "测速 URL 端口无效（需为 1~65535）".to_string())?;
        let _ = port;
    }

    let host = host.trim();
    if host.is_empty() {
        return Err("测速 URL 缺少主机名".to_string());
    }
    if bracketed_ipv6 {
        let ipv6 = host
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "测速 URL 的 IPv6 地址格式无效".to_string())?;
        if !is_public_ip(&std::net::IpAddr::V6(ipv6)) {
            return Err("测速 URL 不能指向本地或私网 IP 地址".to_string());
        }
        return Ok(format!("https://{rest}"));
    }

    let lower_host = host.to_ascii_lowercase();
    if lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".internal")
        || lower_host.ends_with(".localdomain")
        || lower_host.ends_with(".home.arpa")
    {
        return Err("测速 URL 不能指向本地或内网域名".to_string());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !is_public_ip(&ip) {
            return Err("测速 URL 不能指向本地或私网 IP 地址".to_string());
        }
    } else {
        // Basic public hostname check: at least two valid LDH labels and a valid
        // public TLD (rejects numeric/octal/hex IPv4 shorthands like 127.1, 0177.0.0.1, 0x7f.0.0.1).
        let labels: Vec<&str> = lower_host.split('.').collect();
        if labels.len() < 2
            || labels.iter().any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || !labels.last().copied().is_some_and(is_valid_public_tld)
        {
            return Err("测速 URL 主机名格式无效".to_string());
        }
    }

    Ok(format!("https://{rest}"))
}

fn normalize_url_path(path: &str) -> String {
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return "/".to_string();
    }
    let mut out = format!("/{}", segments.join("/"));
    if trailing_slash {
        out.push('/');
    }
    out
}

fn has_url_scheme(value: &str) -> bool {
    let Some(colon) = value.find(':') else {
        return false;
    };
    let delim = value.find(['/', '?', '#']).unwrap_or(value.len());
    if colon == 0 || colon >= delim {
        return false;
    }
    let bytes = value[..colon].as_bytes();
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn resolve_redirect_url(current_url: &str, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err("重定向目标为空".to_string());
    }
    let base = current_url.split('#').next().unwrap_or(current_url);
    let Some((scheme, rest)) = base.split_once("://") else {
        return Err("当前测速 URL 格式无效".to_string());
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("当前测速 URL 缺少主机名".to_string());
    }
    let lower_scheme = scheme.to_ascii_lowercase();
    let origin = format!("{lower_scheme}://{authority}");
    let after_authority = &rest[authority_end..];
    let current_path = after_authority.split('?').next().unwrap_or("");

    let candidate = if loc.starts_with("//") {
        format!("{lower_scheme}:{loc}")
    } else if has_url_scheme(loc) {
        loc.to_string()
    } else if loc.starts_with('/') {
        format!("{origin}{loc}")
    } else if loc.starts_with('?') {
        let base_path = if current_path.is_empty() { "/" } else { current_path };
        format!("{origin}{base_path}{loc}")
    } else if loc.starts_with('#') {
        format!("{base}{loc}")
    } else {
        let dir = match current_path.rfind('/') {
            Some(idx) => &current_path[..=idx],
            None => "/",
        };
        let (rel_path, suffix) = match loc.find(['?', '#']) {
            Some(idx) => (&loc[..idx], &loc[idx..]),
            None => (loc, ""),
        };
        let normalized = normalize_url_path(&format!("{dir}{rel_path}"));
        format!("{origin}{normalized}{suffix}")
    };

    validate_bandwidth_url(&candidate)
}

/// Settings of one manual speed test run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BandwidthTestConfig {
    /// Download address.
    pub url: String,
    /// The download address takes the wanted size as its `bytes` parameter.
    pub sized_download: bool,
    /// `None`: the source cannot take uploads, or the user chose download only.
    pub upload_url: Option<String>,
    /// `None`: the source has no address suited to latency samples.
    pub latency_url: Option<String>,
    /// Cap of every phase.
    pub max_duration: Duration,
    /// Cap of download, upload and latency together.
    pub max_bytes: u64,
    pub connect_timeout: Duration,
    pub progress_interval: Duration,
    pub run_id: Option<u64>,
    /// Unique per run, unlike `run_id`, which every browser tab counts for itself.
    pub test_id: Option<String>,
    pub node: Option<String>,
}

impl Default for BandwidthTestConfig {
    fn default() -> Self {
        Self {
            url: BANDWIDTH_SOURCES[0].url.to_string(),
            sized_download: false,
            upload_url: None,
            latency_url: None,
            max_duration: Duration::from_millis(DEFAULT_BANDWIDTH_MAX_DURATION_MS),
            max_bytes: DEFAULT_BANDWIDTH_MAX_BYTES,
            connect_timeout: Duration::from_secs(5),
            progress_interval: Duration::from_millis(150),
            run_id: None,
            test_id: None,
            node: None,
        }
    }
}

impl BandwidthTestConfig {
    /// Addresses and phases of a built-in source or a custom URL. A custom URL
    /// wins over the source and is only ever downloaded from.
    #[allow(dead_code)]
    pub fn for_source(
        source_id: Option<&str>,
        custom_url: Option<&str>,
        download_only: bool,
    ) -> Result<Self, String> {
        if let Some(custom) = custom_url.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(Self { url: validate_bandwidth_url(custom)?, ..Self::default() });
        }
        let source = match source_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => bandwidth_source(id).ok_or_else(|| format!("未知测速源：{id}"))?,
            None => &BANDWIDTH_SOURCES[0],
        };
        Ok(Self {
            url: source.url.to_string(),
            sized_download: source.sized_download,
            upload_url: source.upload_url.filter(|_| !download_only).map(str::to_string),
            latency_url: source.latency_url.map(str::to_string),
            ..Self::default()
        })
    }

    /// Enforce hard safety bounds on duration and byte caps.
    pub fn clamped_limits(&self) -> (Duration, u64) {
        let max_duration_ms = (self.max_duration.as_millis() as u64)
            .clamp(MIN_BANDWIDTH_MAX_DURATION_MS, MAX_BANDWIDTH_MAX_DURATION_MS);
        let max_bytes = self
            .max_bytes
            .clamp(MIN_BANDWIDTH_MAX_BYTES, MAX_BANDWIDTH_MAX_BYTES);
        (Duration::from_millis(max_duration_ms), max_bytes)
    }

    /// Every address must be public HTTPS before anything is requested.
    fn validated(&self) -> Result<Self, String> {
        let mut checked = self.clone();
        checked.url = validate_bandwidth_url(&self.url)?;
        for url in [&mut checked.upload_url, &mut checked.latency_url].into_iter().flatten() {
            *url = validate_bandwidth_url(url)?;
        }
        Ok(checked)
    }
}

/// Why a transfer stopped. Everything except `Cancelled` is a normal end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BandwidthStopReason {
    Completed,
    MaxBytes,
    MaxDuration,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BandwidthPhase {
    Latency,
    Download,
    Upload,
}

/// Upload figures. Only bytes the server confirmed with a success response count.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BandwidthUpload {
    pub bytes_sent: u64,
    /// Phase time up to the last confirmed block.
    pub elapsed_ms: u64,
    /// Confirmed bytes per second over the whole time from the first full-speed
    /// block to the latest confirmation, less the wait for that answer.
    pub avg_bps: u64,
    /// The best such rate over any run of blocks.
    pub peak_bps: u64,
    /// `None` while the phase is running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<BandwidthStopReason>,
}

/// Figures shared by progress events and the final result.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct BandwidthMeasurements {
    /// `None`: not run, still running, or failed (see `download_error`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_stop_reason: Option<BandwidthStopReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload: Option<BandwidthUpload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_error: Option<String>,
    /// Median round trip before the transfers, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_latency_ms: Option<f64>,
    /// Mean difference between neighbouring idle samples.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    /// Median of the round trips that lie entirely within the time data was
    /// flowing; `None` with fewer than three of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_latency_ms: Option<f64>,
    /// As above. Time in which every block only waits for its answer is not
    /// data flow.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_error: Option<String>,
    /// Everything the run used: received, sent (confirmed or not) and an
    /// estimate for the latency requests.
    pub total_bytes: u64,
}

/// Incremental progress event. The unprefixed transfer fields always describe
/// the download; upload figures are in `upload`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BandwidthTestProgress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub url: String,
    pub phase: BandwidthPhase,
    pub phase_elapsed_ms: u64,
    /// Byte budget of the current phase.
    pub phase_max_bytes: u64,
    pub bytes_received: u64,
    /// Cap of the whole run.
    pub max_bytes: u64,
    pub elapsed_ms: u64,
    pub max_duration_ms: u64,
    pub current_bps: u64,
    pub avg_bps: u64,
    pub peak_bps: u64,
    /// Rate of the latest upload blocks; 0 outside the upload phase.
    pub upload_current_bps: u64,
    #[serde(flatten)]
    pub measured: BandwidthMeasurements,
    /// True once, on the last event of a run that returns a result.
    pub done: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<BandwidthStopReason>,
}

/// Final summary of a run. The unprefixed transfer fields are the download.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BandwidthTestResult {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub bytes_received: u64,
    pub elapsed_ms: u64,
    pub avg_bps: u64,
    pub peak_bps: u64,
    /// `Cancelled` when the run was cancelled in any phase; otherwise how the
    /// download ended (the upload, when the download failed).
    pub stop_reason: BandwidthStopReason,
    #[serde(flatten)]
    pub measured: BandwidthMeasurements,
}

/// Cancels that arrived before their test was registered. Ids are never reused,
/// so an entry that is never claimed only takes up room until it is pushed out.
const MAX_EARLY_BANDWIDTH_CANCELS: usize = 32;
const MAX_BANDWIDTH_TEST_ID: usize = 64;

/// Independent of the service and leak checks, so cancelling a speed test never
/// cancels one of those (and vice versa).
struct BandwidthCancels {
    active: Option<(Option<String>, Arc<AtomicBool>)>,
    early: VecDeque<String>,
}

static BANDWIDTH_CANCELS: Mutex<BandwidthCancels> =
    Mutex::new(BandwidthCancels { active: None, early: VecDeque::new() });

fn bandwidth_cancels() -> std::sync::MutexGuard<'static, BandwidthCancels> {
    BANDWIDTH_CANCELS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn bandwidth_test_id(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|id| !id.is_empty() && id.len() <= MAX_BANDWIDTH_TEST_ID)
}

/// Register a test, cancelling the one it supersedes. A test that was cancelled
/// before it got here starts out cancelled and supersedes nothing.
#[allow(dead_code)]
pub fn begin_bandwidth_test(test_id: Option<&str>) -> Arc<AtomicBool> {
    let id = bandwidth_test_id(test_id);
    let mut cancels = bandwidth_cancels();
    if let Some(index) = id.and_then(|id| cancels.early.iter().position(|early| early == id)) {
        cancels.early.remove(index);
        return Arc::new(AtomicBool::new(true));
    }
    let flag = Arc::new(AtomicBool::new(false));
    if let Some((_, previous)) = cancels.active.replace((id.map(str::to_string), Arc::clone(&flag))) {
        previous.store(true, Ordering::SeqCst);
    }
    flag
}

#[allow(dead_code)]
pub fn end_bandwidth_test(flag: &Arc<AtomicBool>) {
    let mut cancels = bandwidth_cancels();
    if cancels.active.as_ref().is_some_and(|(_, current)| Arc::ptr_eq(current, flag)) {
        cancels.active = None;
    }
}

/// With an id only that test is cancelled, now or when it registers. Without
/// one, whatever is running. True when a running test was signalled.
#[allow(dead_code)]
pub fn cancel_bandwidth_test(test_id: Option<&str>) -> bool {
    let given = test_id.is_some_and(|raw| !raw.trim().is_empty());
    let id = bandwidth_test_id(test_id);
    if given && id.is_none() {
        return false;
    }
    let mut cancels = bandwidth_cancels();
    if let Some((active, flag)) = cancels.active.as_ref() {
        if id.is_none() || active.as_deref() == id {
            flag.store(true, Ordering::SeqCst);
            return true;
        }
    }
    if let Some(id) = id {
        if !cancels.early.iter().any(|early| early == id) {
            if cancels.early.len() >= MAX_EARLY_BANDWIDTH_CANCELS {
                cancels.early.pop_front();
            }
            cancels.early.push_back(id.to_string());
        }
    }
    false
}

fn calc_bps(bytes: u64, elapsed_ms: u64) -> u64 {
    if bytes == 0 {
        return 0;
    }
    let ms = elapsed_ms.max(1) as u128;
    ((bytes as u128) * 1000 / ms).min(u64::MAX as u128) as u64
}

/// What a test runs through: the current exit, or one node on a hidden slot.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub enum BandwidthTarget {
    Exit(u16),
    Node {
        endpoint: crate::nodes::ControllerEndpoint,
        slots: Vec<ProbeSlot>,
        node: String,
    },
}

#[allow(dead_code)]
impl BandwidthTarget {
    /// A named node without a usable slot is an error: measuring the current
    /// exit instead would report the wrong line.
    pub fn choose(
        node: Option<&str>,
        exit_port: Option<u16>,
        endpoint: Option<crate::nodes::ControllerEndpoint>,
        slots: Vec<ProbeSlot>,
    ) -> Result<Self, String> {
        use crate::i18n::{tr, Key};
        let port = exit_port.ok_or_else(|| tr(Key::BandwidthTestNotConnected).to_string())?;
        let Some(node) = node.map(str::trim).filter(|name| !name.is_empty()) else {
            return Ok(Self::Exit(port));
        };
        match endpoint {
            Some(endpoint) if !slots.is_empty() => {
                Ok(Self::Node { endpoint, slots, node: node.to_string() })
            }
            _ => Err(tr(Key::BandwidthTestNoProbe).to_string()),
        }
    }

    pub fn run(
        &self,
        config: &BandwidthTestConfig,
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(&BandwidthTestProgress),
    ) -> Result<BandwidthTestResult, String> {
        match self {
            Self::Exit(port) => {
                run_bandwidth_test(&format!("http://127.0.0.1:{port}"), config, cancel, on_progress)
            }
            Self::Node { endpoint, slots, node } => run_node_bandwidth_test(
                shared_probe_pool(),
                endpoint,
                slots,
                node,
                config,
                cancel,
                on_progress,
            ),
        }
    }
}

/// Run an on-demand bounded speed test through `proxy_url`.
/// Validates every address as public HTTPS before making any network request.
#[allow(dead_code)]
pub fn run_bandwidth_test(
    proxy_url: &str,
    config: &BandwidthTestConfig,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(&BandwidthTestProgress),
) -> Result<BandwidthTestResult, String> {
    run_bandwidth_test_inner(proxy_url, &config.validated()?, cancel, on_progress)
}

/// Run an on-demand bounded speed test through a specific node. One
/// `BILLOW-PROBE*` slot from `pool` is held for every phase; user group
/// selections are never altered.
#[allow(dead_code)]
pub fn run_node_bandwidth_test(
    pool: &ProbeSlotPool,
    endpoint: &crate::nodes::ControllerEndpoint,
    available_slots: &[ProbeSlot],
    node: &str,
    config: &BandwidthTestConfig,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(&BandwidthTestProgress),
) -> Result<BandwidthTestResult, String> {
    run_node_bandwidth_test_inner(
        pool,
        endpoint,
        available_slots,
        node,
        config.validated()?,
        cancel,
        on_progress,
    )
}

fn run_node_bandwidth_test_inner(
    pool: &ProbeSlotPool,
    endpoint: &crate::nodes::ControllerEndpoint,
    available_slots: &[ProbeSlot],
    node: &str,
    mut checked: BandwidthTestConfig,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(&BandwidthTestProgress),
) -> Result<BandwidthTestResult, String> {
    checked.node.get_or_insert_with(|| node.to_string());
    let cancelled = |on_progress: &mut dyn FnMut(&BandwidthTestProgress)| {
        Ok(BandwidthRun::new("", &checked, cancel, on_progress).finish(BandwidthStopReason::Cancelled))
    };
    let lease = match pool.acquire(available_slots, cancel) {
        Ok(lease) => lease,
        Err(err) if err == REASON_CANCELLED => return cancelled(on_progress),
        Err(err) => return Err(err),
    };
    if let Err(err) = crate::nodes::put_selection(endpoint, &lease.slot().group, node) {
        if cancel.load(Ordering::SeqCst) {
            return cancelled(on_progress);
        }
        return Err(err);
    }
    run_bandwidth_test_inner(
        &format!("http://127.0.0.1:{}", lease.slot().port),
        &checked,
        cancel,
        on_progress,
    )
}

fn run_bandwidth_test_inner(
    proxy_url: &str,
    config: &BandwidthTestConfig,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(&BandwidthTestProgress),
) -> Result<BandwidthTestResult, String> {
    BandwidthRun::new(proxy_url, config, cancel, on_progress).run()
}

/// Too few latency samples for a figure.
pub const REASON_INSUFFICIENT_SAMPLES: &str = "insufficient_samples";

const IDLE_LATENCY_SAMPLES: usize = 10;
/// Per transfer. Both transfers and the idle samples fit the latency budget.
const LOADED_LATENCY_SAMPLES: usize = 32;
/// Connections that take turns during a transfer. A transfer may last only a
/// few round trips, too short for samples that wait for each other.
const LATENCY_LINES: usize = 4;
const MIN_LATENCY_SAMPLES: usize = 3;
const IDLE_LATENCY_MAX_DURATION: Duration = Duration::from_secs(5);
const LATENCY_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const LATENCY_MIN_GAP: Duration = Duration::from_millis(25);
const LATENCY_MAX_GAP: Duration = Duration::from_secs(1);
/// Estimated traffic of one latency request, and of opening its connection.
const LATENCY_REQUEST_COST: u64 = 1024;
const LATENCY_CONNECT_COST: u64 = 6 * 1024;
const LATENCY_BUDGET: u64 = 128 * 1024;

/// Connections that keep upload data moving while one waits for its answer.
const UPLOAD_LANES: usize = 2;
/// First request of a lane: opens the connection and, being too small to take
/// any time to send, shows how long an answer takes.
const UPLOAD_OPENER: u64 = 1024;
const UPLOAD_MIN_BLOCK: u64 = 64 * 1024;
/// First block of a line so slow that a regular one might not be answered in time.
const UPLOAD_SLOW_BLOCK: u64 = 16 * 1024;
const UPLOAD_MAX_BLOCK: u64 = 8 * 1024 * 1024;
/// Blocks grow towards this long, well above the round trip of most lines.
const UPLOAD_BLOCK_TARGET_MS: u64 = 2_000;
/// How often a phase looks at the cancel flag and its deadline.
const BANDWIDTH_POLL: Duration = Duration::from_millis(20);

fn bandwidth_agent(proxy_url: &str, connect_timeout: Duration) -> Result<ureq::Agent, String> {
    Ok(ureq::AgentBuilder::new()
        .timeout_connect(connect_timeout)
        .timeout_write(connect_timeout)
        .timeout_read(Duration::from_secs(3))
        // Redirects are followed by hand so that every hop is validated.
        .redirects(0)
        .try_proxy_from_env(false)
        .proxy(ureq::Proxy::new(proxy_url).map_err(|err| err.to_string())?)
        .build())
}

/// Open a `CONNECT` tunnel to `target` through the HTTP proxy at `proxy`.
fn open_tunnel(proxy: &str, target: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    let address = proxy
        .strip_prefix("http://")
        .unwrap_or(proxy)
        .parse::<SocketAddr>()
        .map_err(std::io::Error::other)?;
    let mut stream = TcpStream::connect_timeout(&address, timeout)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())?;
    // Byte by byte: whatever follows the head belongs to the tunnel.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 || stream.read(&mut byte)? == 0 {
            return Err(std::io::Error::other("connection_closed"));
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if !status.starts_with('2') {
        return Err(std::io::Error::other(format!("http_{status}")));
    }
    stream.set_read_timeout(None)?;
    Ok(stream)
}

/// Hand one local connection over to a tunnel and return where to connect.
fn relay_tunnel(tunnel: TcpStream, timeout: Duration) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    std::thread::spawn(move || {
        let deadline = Instant::now() + timeout;
        let local = loop {
            match listener.accept() {
                Ok((local, _)) => break local,
                Err(error) if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => return,
            }
        };
        drop(listener);
        let _ = local.set_nonblocking(false);
        let _ = local.set_nodelay(true);
        let (Ok(local_back), Ok(tunnel_back)) = (local.try_clone(), tunnel.try_clone()) else {
            return;
        };
        let copy = |mut from: TcpStream, mut to: TcpStream| {
            let _ = std::io::copy(&mut from, &mut to);
            let _ = from.shutdown(Shutdown::Both);
            let _ = to.shutdown(Shutdown::Both);
        };
        std::thread::spawn(move || copy(tunnel_back, local_back));
        copy(local, tunnel);
    });
    Ok(address)
}

/// One connection that is really kept. ureq 2 files a connection made through a
/// proxy under a key it never looks up again, so every request would open a new
/// one and each sample would include the TLS handshake. Here the tunnel is
/// opened outside ureq, which then sees a direct connection.
#[derive(Clone)]
struct KeptLine {
    agent: ureq::Agent,
    /// How often a connection had to be opened.
    opened: Arc<AtomicUsize>,
    /// Held during a latency request. One left over from the previous phase
    /// would otherwise make the next request open a second connection.
    in_use: Arc<Mutex<()>>,
}

impl KeptLine {
    fn new(proxy_url: &str, connect_timeout: Duration) -> Self {
        let proxy = proxy_url.to_string();
        let opened = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&opened);
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(connect_timeout)
            .timeout_write(connect_timeout)
            .redirects(0)
            .try_proxy_from_env(false)
            .resolver(move |target: &str| {
                count.fetch_add(1, Ordering::SeqCst);
                let tunnel = open_tunnel(&proxy, target, connect_timeout)?;
                Ok(vec![relay_tunnel(tunnel, connect_timeout)?])
            })
            .build();
        Self { agent, opened, in_use: Arc::default() }
    }
}

fn bandwidth_request(agent: &ureq::Agent, method: &str, url: &str) -> ureq::Request {
    agent
        .request(method, url)
        .set("User-Agent", PROBE_USER_AGENT)
        .set("Cache-Control", "no-cache")
        .set("Accept-Encoding", "identity")
}

fn bandwidth_error(error: ureq::Error) -> String {
    match error {
        ureq::Error::Status(status, _) => format!("http_{status}"),
        ureq::Error::Transport(transport) => {
            // Tunnel failures surface as resolver errors; the cause says more.
            match std::error::Error::source(&transport) {
                Some(cause) if transport.kind() == ureq::ErrorKind::Dns => match cause.to_string() {
                    text if text.contains("timed out") => REASON_TIMEOUT.to_string(),
                    text => text,
                },
                // The address is known to the caller and may carry a private query.
                _ => match (transport_message(&transport), transport.url()) {
                    (text, Some(url)) => text.replace(&format!("{url}: "), ""),
                    (text, None) => text,
                },
            }
        }
    }
}

fn require_success(response: ureq::Response) -> Result<ureq::Response, String> {
    match response.status() {
        200..=299 => Ok(response),
        status => Err(format!("http_{status}")),
    }
}

/// Open the download, validating each redirect before following it.
fn open_download(
    agent: &ureq::Agent,
    url: &str,
    referer: Option<&str>,
    stop: &AtomicBool,
) -> Result<ureq::Response, String> {
    let mut current_url = url.to_string();
    let mut redirects = 0usize;
    loop {
        let mut request = bandwidth_request(agent, "GET", &current_url);
        if let Some(referer) = referer.filter(|_| redirects == 0) {
            request = request.set("Referer", referer);
        }
        let response = request
            .call()
            .map_err(bandwidth_error)?;
        let status = response.status();
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return require_success(response);
        }
        if redirects >= MAX_BANDWIDTH_REDIRECTS {
            return Err("重定向次数过多".to_string());
        }
        let location = response
            .header("location")
            .ok_or_else(|| format!("http_{status}"))?;
        current_url = resolve_redirect_url(&current_url, location)?;
        redirects += 1;
        if stop.load(Ordering::SeqCst) {
            return Err(REASON_CANCELLED.to_string());
        }
    }
}

/// Network calls block, so they run on a worker that a phase can walk away
/// from. Dropping the handle tells the worker to stop at its next step.
struct BandwidthWorker<T> {
    stop: Arc<AtomicBool>,
    events: Receiver<T>,
}

impl<T: Send + 'static> BandwidthWorker<T> {
    fn spawn(work: impl FnOnce(&SyncSender<T>, Arc<AtomicBool>) + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let (sender, events) = sync_channel(LOADED_LATENCY_SAMPLES + 1);
        std::thread::spawn(move || work(&sender, worker_stop));
        Self { stop, events }
    }
}

impl<T> Drop for BandwidthWorker<T> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// When the data of one transfer was moving.
#[derive(Default)]
struct DataFlow(Mutex<FlowState>);

#[derive(Default)]
struct FlowState {
    /// First and latest data activity.
    active: Option<(Instant, Instant)>,
    ended: bool,
}

impl DataFlow {
    fn lock(&self) -> std::sync::MutexGuard<'_, FlowState> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Data moved just now.
    fn touch(&self) {
        let now = Instant::now();
        let mut state = self.lock();
        let first = state.active.map_or(now, |(first, _)| first);
        state.active = Some((first, now));
    }

    fn end(&self) {
        self.lock().ended = true;
    }

    fn ended(&self) -> bool {
        self.lock().ended
    }

    fn active(&self) -> Option<(Instant, Instant)> {
        self.lock().active
    }
}

/// One answered upload request.
#[derive(Clone, Copy)]
struct UploadBlock {
    size: u64,
    /// First byte handed over, on an open connection.
    started: Instant,
    answered: Instant,
}

impl UploadBlock {
    fn seconds(&self) -> f64 {
        self.answered.duration_since(self.started).as_secs_f64()
    }

    /// Time its data was moving, given how long an answer takes. The floor
    /// keeps a varying wait from making small blocks look infinitely fast.
    fn moving_seconds(&self, wait: Duration) -> f64 {
        moving_seconds(self.seconds(), wait)
    }
}

fn moving_seconds(seconds: f64, wait: Duration) -> f64 {
    (seconds - wait.as_secs_f64()).max(seconds / 2.0).max(0.001)
}

/// Rate from `from` to the latest answer. Only blocks that lie entirely within
/// that time count, and parallel ones share it, so it never overstates.
fn upload_rate(blocks: &[UploadBlock], from: Instant, wait: Duration) -> u64 {
    let inside = blocks.iter().filter(|block| block.started >= from);
    let (bytes, until) = inside.fold((0, from), |(bytes, until), block| {
        (bytes + block.size, until.max(block.answered))
    });
    (bytes as f64 / moving_seconds(until.duration_since(from).as_secs_f64(), wait)) as u64
}

/// The times in which at least one block had data on its way: buffers on the
/// path hide when the last byte is delivered, but not later than one `wait`
/// before the answer.
fn upload_spans(blocks: &[UploadBlock], wait: Duration) -> Vec<(Instant, Instant)> {
    let mut moving: Vec<_> = blocks
        .iter()
        .filter_map(|block| Some((block.started, block.answered.checked_sub(wait)?)))
        .filter(|(start, end)| start < end)
        .collect();
    moving.sort();
    let mut spans: Vec<(Instant, Instant)> = Vec::new();
    for (start, end) in moving {
        match spans.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => spans.push((start, end)),
        }
    }
    spans
}

#[derive(Clone, Copy)]
struct LatencySample {
    started: Instant,
    finished: Instant,
}

impl LatencySample {
    fn millis(&self) -> f64 {
        self.finished.duration_since(self.started).as_secs_f64() * 1000.0
    }
}

type LatencyWorker = BandwidthWorker<Result<LatencySample, String>>;

/// Sends small requests and charges them to the latency budget.
#[derive(Clone)]
struct LatencyProbe {
    url: String,
    used: Arc<AtomicU64>,
    budget: u64,
}

impl LatencyProbe {
    fn charge(&self, cost: u64) -> bool {
        let mut used = self.used.load(Ordering::SeqCst);
        while used + cost <= self.budget {
            match self.used.compare_exchange(used, used + cost, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return true,
                Err(now) => used = now,
            }
        }
        false
    }

    /// `None` once the budget is spent. `Some(Ok(None))` when the request had
    /// to open a connection first, which makes it useless as a sample.
    fn send(&self, line: &KeptLine) -> Option<Result<Option<LatencySample>, String>> {
        let _in_use = line.in_use.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let opened = line.opened.load(Ordering::SeqCst);
        let cost = if opened == 0 { LATENCY_CONNECT_COST } else { LATENCY_REQUEST_COST };
        if !self.charge(cost) {
            return None;
        }
        let started = Instant::now();
        let outcome = bandwidth_request(&line.agent, "GET", &self.url)
            .timeout(LATENCY_REQUEST_TIMEOUT)
            .call()
            .map_err(bandwidth_error)
            .and_then(require_success)
            .map(|response| {
                let finished = Instant::now();
                // Reading to the end keeps the connection for the next sample.
                let _ = response.into_reader().take(4096).read_to_end(&mut Vec::new());
                LatencySample { started, finished }
            });
        let reopened = line.opened.load(Ordering::SeqCst) != opened;
        if reopened && opened > 0 {
            // The server had dropped the connection in the meantime.
            self.used.fetch_add(LATENCY_CONNECT_COST, Ordering::SeqCst);
        }
        Some(outcome.map(|sample| Some(sample).filter(|_| !reopened)))
    }
}

/// Upload filler of a known length that ends early once the run moved on.
struct PaddingReader {
    remaining: u64,
    stop: Arc<AtomicBool>,
    /// Set at the first call, which comes once the connection is open.
    started: Arc<OnceLock<Instant>>,
    /// `None` for the first small blocks, which hardly load the line.
    flow: Option<Arc<DataFlow>>,
}

impl Read for PaddingReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.stop.load(Ordering::SeqCst) {
            return Err(std::io::Error::other(REASON_CANCELLED));
        }
        self.started.get_or_init(Instant::now);
        if let Some(flow) = &self.flow {
            flow.touch();
        }
        let len = buf.len().min(self.remaining.min(usize::MAX as u64) as usize);
        buf[..len].fill(b'0');
        self.remaining -= len as u64;
        Ok(len)
    }
}

fn round_tenth(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn median_ms(samples: &[f64]) -> Option<f64> {
    if samples.len() < MIN_LATENCY_SAMPLES {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    Some(round_tenth(if sorted.len() % 2 == 0 {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    } else {
        sorted[middle]
    }))
}

fn jitter_ms(samples: &[f64]) -> Option<f64> {
    if samples.len() < MIN_LATENCY_SAMPLES {
        return None;
    }
    let total: f64 = samples.windows(2).map(|pair| (pair[1] - pair[0]).abs()).sum();
    Some(round_tenth(total / (samples.len() - 1) as f64))
}

enum DownloadEvent {
    Opened,
    Bytes(usize),
    Ended,
    Failed(String),
}

struct BandwidthRun<'a> {
    proxy_url: &'a str,
    config: &'a BandwidthTestConfig,
    cancel: &'a AtomicBool,
    on_progress: &'a mut dyn FnMut(&BandwidthTestProgress),
    max_duration: Duration,
    interval: Duration,
    connect_timeout: Duration,
    /// Set aside for latency requests; the transfers share the rest.
    latency_budget: u64,
    latency_used: Arc<AtomicU64>,
    /// Open connections for latency requests. The idle samples use the first.
    latency_lines: Vec<KeptLine>,
    transferred: u64,
    state: BandwidthTestProgress,
}

impl<'a> BandwidthRun<'a> {
    fn new(
        proxy_url: &'a str,
        config: &'a BandwidthTestConfig,
        cancel: &'a AtomicBool,
        on_progress: &'a mut dyn FnMut(&BandwidthTestProgress),
    ) -> Self {
        let (max_duration, max_bytes) = config.clamped_limits();
        let connect_timeout = config.connect_timeout.min(max_duration).max(Duration::from_millis(200));
        let phase = if config.latency_url.is_some() {
            BandwidthPhase::Latency
        } else {
            BandwidthPhase::Download
        };
        Self {
            proxy_url,
            config,
            cancel,
            on_progress,
            max_duration,
            interval: config
                .progress_interval
                .clamp(Duration::from_millis(20), Duration::from_secs(1)),
            connect_timeout,
            latency_budget: match config.latency_url {
                Some(_) => LATENCY_BUDGET.min(max_bytes / 8),
                None => 0,
            },
            latency_used: Arc::new(AtomicU64::new(0)),
            latency_lines: Vec::new(),
            transferred: 0,
            state: BandwidthTestProgress {
                run_id: config.run_id,
                test_id: config.test_id.clone(),
                node: config.node.clone(),
                url: config.url.clone(),
                phase,
                phase_elapsed_ms: 0,
                phase_max_bytes: 0,
                bytes_received: 0,
                max_bytes,
                elapsed_ms: 0,
                max_duration_ms: max_duration.as_millis() as u64,
                current_bps: 0,
                avg_bps: 0,
                peak_bps: 0,
                upload_current_bps: 0,
                measured: BandwidthMeasurements::default(),
                done: false,
                stop_reason: None,
            },
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn emit(&mut self) {
        self.state.measured.total_bytes =
            self.transferred + self.latency_used.load(Ordering::SeqCst);
        (self.on_progress)(&self.state);
    }

    fn enter(&mut self, phase: BandwidthPhase, max_bytes: u64) -> Instant {
        self.state.phase = phase;
        self.state.phase_max_bytes = max_bytes;
        self.state.phase_elapsed_ms = 0;
        self.emit();
        Instant::now()
    }

    fn finish(mut self, stop_reason: BandwidthStopReason) -> BandwidthTestResult {
        self.state.done = true;
        self.state.stop_reason = Some(stop_reason);
        self.emit();
        let state = self.state;
        BandwidthTestResult {
            url: state.url,
            node: state.node,
            bytes_received: state.bytes_received,
            elapsed_ms: state.elapsed_ms,
            avg_bps: state.avg_bps,
            peak_bps: state.peak_bps,
            stop_reason,
            measured: state.measured,
        }
    }

    fn run(mut self) -> Result<BandwidthTestResult, String> {
        use BandwidthStopReason::Cancelled;
        if self.cancelled() {
            return Ok(self.finish(Cancelled));
        }
        let transfer_budget = self.state.max_bytes - self.latency_budget;
        let upload_budget = match self.config.upload_url {
            Some(_) => transfer_budget * 3 / 10,
            None => 0,
        };
        let download_budget = transfer_budget - upload_budget;

        if let Some(url) = self.config.latency_url.clone() {
            self.measure_idle_latency(&url);
            if self.cancelled() {
                return Ok(self.finish(Cancelled));
            }
        }

        let download = self.download(download_budget);
        match &download {
            Ok(reason) => self.state.measured.download_stop_reason = Some(*reason),
            Err(error) => {
                self.state.measured.download_error = Some(error.clone());
                self.state.bytes_received = 0;
                self.state.elapsed_ms = 0;
                self.state.avg_bps = 0;
                self.state.peak_bps = 0;
            }
        }
        self.state.current_bps = 0;
        if download == Ok(Cancelled) {
            return Ok(self.finish(Cancelled));
        }

        let mut upload = None;
        if let Some(url) = self.config.upload_url.clone() {
            if self.cancelled() {
                return Ok(self.finish(Cancelled));
            }
            let outcome = self.upload(&url, upload_budget);
            self.state.upload_current_bps = 0;
            match &outcome {
                Ok(reason) => {
                    if let Some(upload) = &mut self.state.measured.upload {
                        upload.stop_reason = Some(*reason);
                    }
                }
                Err(error) => {
                    self.state.measured.upload = None;
                    self.state.measured.upload_error = Some(error.clone());
                }
            }
            if outcome == Ok(Cancelled) {
                return Ok(self.finish(Cancelled));
            }
            upload = outcome.ok();
        }

        match (download, upload) {
            (Ok(reason), _) | (Err(_), Some(reason)) => Ok(self.finish(reason)),
            (Err(_), None) if self.state.measured.idle_latency_ms.is_some() => {
                Ok(self.finish(BandwidthStopReason::Completed))
            }
            (Err(error), None) => Err(error),
        }
    }

    fn latency_probe(&self, url: &str) -> LatencyProbe {
        LatencyProbe {
            url: url.to_string(),
            used: Arc::clone(&self.latency_used),
            budget: self.latency_budget,
        }
    }

    /// Time small requests one after another before the transfers.
    fn sample_idle_latency(&self, url: &str, line: KeptLine) -> LatencyWorker {
        let probe = self.latency_probe(url);
        BandwidthWorker::spawn(move |events, stop| {
            while !stop.load(Ordering::SeqCst) {
                let done = match probe.send(&line) {
                    None => true,
                    Some(Ok(None)) => false,
                    Some(Ok(Some(sample))) => events.send(Ok(sample)).is_err(),
                    Some(Err(error)) => {
                        let _ = events.send(Err(error));
                        true
                    }
                };
                if done {
                    return;
                }
                std::thread::sleep(LATENCY_MIN_GAP);
            }
        })
    }

    /// Open the connections for all latency samples at once, so that no
    /// handshake falls into the idle samples or a transfer.
    fn open_latency_lines(&self, url: &str) -> Receiver<Result<KeptLine, String>> {
        let probe = self.latency_probe(url);
        let (sender, opened) = sync_channel(LATENCY_LINES);
        // Samples need the larger part of the budget.
        let cost = LATENCY_LINES as u64 * LATENCY_CONNECT_COST
            + IDLE_LATENCY_SAMPLES as u64 * LATENCY_REQUEST_COST;
        let count = if cost > self.latency_budget / 2 { 1 } else { LATENCY_LINES };
        for _ in 0..count {
            let line = KeptLine::new(self.proxy_url, self.connect_timeout);
            let (probe, sender) = (probe.clone(), sender.clone());
            std::thread::spawn(move || {
                if let Some(outcome) = probe.send(&line) {
                    let _ = sender.send(outcome.map(|_| line));
                }
            });
        }
        opened
    }

    /// The connections open first, then the samples follow; both share the
    /// time limit. Connections that fail or come too late are left out.
    fn measure_idle_latency(&mut self, url: &str) {
        let started = self.enter(BandwidthPhase::Latency, self.latency_budget);
        let limit = self.max_duration.min(IDLE_LATENCY_MAX_DURATION);
        let mut samples = Vec::new();
        let mut error = None;
        let opening = self.open_latency_lines(url);
        // Stragglers get as long again as the first connection took.
        let mut open_until = limit;
        while !self.cancelled() && started.elapsed() < open_until {
            match opening.recv_timeout(BANDWIDTH_POLL) {
                Ok(Ok(line)) => {
                    if self.latency_lines.is_empty() {
                        open_until = limit.min(started.elapsed() * 2);
                    }
                    self.latency_lines.push(line);
                }
                Ok(Err(failure)) => error = Some(failure),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        if let Some(line) = self.latency_lines.first().cloned() {
            error = None;
            let worker = self.sample_idle_latency(url, line);
            while samples.len() < IDLE_LATENCY_SAMPLES
                && !self.cancelled()
                && started.elapsed() < limit
            {
                match worker.events.recv_timeout(BANDWIDTH_POLL) {
                    Ok(Ok(sample)) => samples.push(sample.millis()),
                    Ok(Err(failure)) => {
                        error = Some(failure);
                        break;
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            self.latency_lines.extend(opening.try_iter().filter_map(Result::ok));
        }
        if samples.is_empty() && started.elapsed() >= limit {
            error.get_or_insert_with(|| REASON_TIMEOUT.to_string());
        }
        self.state.measured.idle_latency_ms = median_ms(&samples);
        self.state.measured.jitter_ms = jitter_ms(&samples);
        if self.state.measured.idle_latency_ms.is_none() && !self.cancelled() {
            self.state.measured.latency_error =
                Some(error.unwrap_or_else(|| REASON_INSUFFICIENT_SAMPLES.to_string()));
        }
        self.state.phase_elapsed_ms = started.elapsed().as_millis() as u64;
    }

    /// Latency while the data of `flow` moves. Skipped when the idle samples
    /// failed. The open connections take turns, so that samples overlap: close
    /// together at first, as a fast line is done in about a second, then ever
    /// further apart. Stops at the latency budget.
    fn sample_loaded_latency(&self, flow: &Arc<DataFlow>) -> Option<LatencyWorker> {
        self.state.measured.idle_latency_ms?;
        let probe = self.latency_probe(self.config.latency_url.as_deref()?);
        let lines = self.latency_lines.clone();
        let flow = Arc::clone(flow);
        Some(BandwidthWorker::spawn(move |events, stop| {
            // Requests sent so far, and when the next one is due.
            let turns = Mutex::new((0usize, Instant::now()));
            let take_turn = || loop {
                if stop.load(Ordering::SeqCst) || flow.ended() {
                    return false;
                }
                if let Some((first, _)) = flow.active() {
                    let mut turns = turns.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    if turns.0 >= LOADED_LATENCY_SAMPLES {
                        return false;
                    }
                    let now = Instant::now();
                    if now >= turns.1 {
                        let gap = (first.elapsed() / 5).clamp(LATENCY_MIN_GAP, LATENCY_MAX_GAP);
                        *turns = (turns.0 + 1, now + gap);
                        return true;
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            };
            std::thread::scope(|scope| {
                for line in &lines {
                    let (probe, take_turn) = (&probe, &take_turn);
                    scope.spawn(move || {
                        while take_turn() {
                            match probe.send(line) {
                                Some(Ok(None)) => {}
                                Some(Ok(Some(sample))) if events.send(Ok(sample)).is_ok() => {}
                                _ => return,
                            }
                        }
                    });
                }
            });
        }))
    }

    /// Median of the samples whose whole round trip fell into one of `spans`.
    fn loaded_latency(worker: Option<LatencyWorker>, spans: &[(Instant, Instant)]) -> Option<f64> {
        let samples: Vec<f64> = worker?
            .events
            .try_iter()
            .filter_map(Result::ok)
            .filter(|sample| {
                spans.iter().any(|(start, end)| *start <= sample.started && sample.finished <= *end)
            })
            .map(|sample| sample.millis())
            .collect();
        median_ms(&samples)
    }

    fn download(&mut self, budget: u64) -> Result<BandwidthStopReason, String> {
        let url = if self.config.sized_download {
            format!("{}?bytes={budget}", self.config.url)
        } else {
            self.config.url.clone()
        };
        // Cloudflare refuses many sizes above 10 MB (HTTP 403) unless the
        // request names a page it came from.
        let referer = self.config.sized_download.then(|| {
            let origin = url.splitn(4, '/').take(3).collect::<Vec<_>>().join("/");
            format!("{origin}/")
        });
        self.state.url = url.clone();
        let phase_started = self.enter(BandwidthPhase::Download, budget);
        let agent = bandwidth_agent(self.proxy_url, self.connect_timeout)?;
        let flow = Arc::new(DataFlow::default());
        let loaded = self.sample_loaded_latency(&flow);
        let worker_flow = Arc::clone(&flow);
        let worker = BandwidthWorker::spawn(move |events, stop| {
            let mut reader = match open_download(&agent, &url, referer.as_deref(), &stop) {
                Ok(response) => response.into_reader().take(budget),
                Err(error) => {
                    let _ = events.send(DownloadEvent::Failed(error));
                    return;
                }
            };
            let mut event = DownloadEvent::Opened;
            let mut buffer = [0u8; 32 * 1024];
            // A failed send means the phase is over.
            while !stop.load(Ordering::SeqCst) && events.send(event).is_ok() {
                event = match reader.read(&mut buffer) {
                    Ok(0) => DownloadEvent::Ended,
                    Ok(read) => {
                        worker_flow.touch();
                        DownloadEvent::Bytes(read)
                    }
                    Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                        DownloadEvent::Failed(REASON_TIMEOUT.to_string())
                    }
                    Err(error) => DownloadEvent::Failed(error.to_string()),
                };
                if matches!(event, DownloadEvent::Ended | DownloadEvent::Failed(_)) {
                    worker_flow.end();
                    let _ = events.send(event);
                    return;
                }
            }
        });

        // Rates are measured from the first response, not from the request.
        let mut started: Option<Instant> = None;
        let mut window_start = phase_started;
        let mut window_bytes = 0u64;
        let outcome = loop {
            if self.cancelled() {
                break Ok(BandwidthStopReason::Cancelled);
            }
            if self.state.bytes_received >= budget {
                break Ok(BandwidthStopReason::MaxBytes);
            }
            if phase_started.elapsed() >= self.max_duration {
                break match self.state.bytes_received {
                    0 => Err(REASON_TIMEOUT.to_string()),
                    _ => Ok(BandwidthStopReason::MaxDuration),
                };
            }
            match worker.events.recv_timeout(BANDWIDTH_POLL) {
                Ok(DownloadEvent::Opened) => {
                    window_start = Instant::now();
                    started = Some(window_start);
                }
                Ok(DownloadEvent::Bytes(read)) => {
                    self.state.bytes_received += read as u64;
                    self.transferred += read as u64;
                    window_bytes += read as u64;
                }
                Ok(DownloadEvent::Ended) => break Ok(BandwidthStopReason::Completed),
                Ok(DownloadEvent::Failed(error)) => break Err(error),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break Err("connection_closed".to_string()),
            }
            // Only full windows count towards the peak: the first bytes arrive
            // together with the headers and would look infinitely fast.
            let window = window_start.elapsed();
            if window >= self.interval {
                self.state.phase_elapsed_ms = phase_started.elapsed().as_millis() as u64;
                if let Some(started) = started {
                    self.state.elapsed_ms = started.elapsed().as_millis() as u64;
                    self.state.avg_bps = calc_bps(self.state.bytes_received, self.state.elapsed_ms);
                    self.state.current_bps = calc_bps(window_bytes, window.as_millis() as u64);
                    self.state.peak_bps =
                        self.state.peak_bps.max(self.state.current_bps).max(self.state.avg_bps);
                }
                self.emit();
                window_start = Instant::now();
                window_bytes = 0;
            }
        };
        // Dropping the worker closes its connection and ends the transfer.
        drop(worker);
        self.state.phase_elapsed_ms = phase_started.elapsed().as_millis() as u64;
        self.state.elapsed_ms = started.map_or(0, |started| started.elapsed().as_millis() as u64);
        self.state.avg_bps = calc_bps(self.state.bytes_received, self.state.elapsed_ms);
        self.state.peak_bps = self.state.peak_bps.max(self.state.avg_bps);
        if outcome.is_ok() {
            self.state.measured.download_latency_ms = Self::loaded_latency(loaded, flow.active().as_slice());
        }
        outcome
    }

    /// Send `size` bytes as one fixed-length POST and report its answer.
    fn send_block(
        &mut self,
        lane: usize,
        line: &KeptLine,
        request: UploadRequest<'_>,
        answers: &SyncSender<UploadAnswer>,
        stop: &Arc<AtomicBool>,
    ) {
        let UploadRequest { url, size, timeout, flow } = request;
        self.transferred += size;
        let request = bandwidth_request(&line.agent, "POST", url)
            .set("Content-Type", "application/octet-stream")
            .set("Content-Length", &size.to_string())
            .timeout(timeout.max(BANDWIDTH_POLL));
        let (answers, stop) = (answers.clone(), Arc::clone(stop));
        std::thread::spawn(move || {
            let started = Arc::new(OnceLock::new());
            let body = PaddingReader { remaining: size, stop, started: Arc::clone(&started), flow };
            let sent = Instant::now();
            let outcome = request.send(body).map_err(bandwidth_error).and_then(require_success);
            let answered = Instant::now();
            let outcome = outcome.map(|response| {
                // Reading to the end keeps the connection for the next block.
                let _ = response.into_reader().take(4096).read_to_end(&mut Vec::new());
                UploadBlock { size, started: *started.get().unwrap_or(&sent), answered }
            });
            let _ = answers.send((lane, outcome));
        });
    }

    /// Fixed-length POSTs on two connections, so that one keeps sending while
    /// the other waits for its answer. Writing into the local proxy says nothing
    /// about delivery, so a block counts once the server answered it. The second
    /// connection joins once the first block shows that the line can fill both.
    fn upload(&mut self, url: &str, budget: u64) -> Result<BandwidthStopReason, String> {
        self.state.measured.upload = Some(BandwidthUpload::default());
        let phase_started = self.enter(BandwidthPhase::Upload, budget);
        let flow = Arc::new(DataFlow::default());
        let loaded = self.sample_loaded_latency(&flow);
        let lines: Vec<_> = (0..UPLOAD_LANES)
            .map(|_| KeptLine::new(self.proxy_url, self.connect_timeout))
            .collect();
        let (answers, answered) = sync_channel(UPLOAD_LANES);
        // Leaving the phase makes the requests under way end early.
        let stop = Arc::new(AtomicBool::new(false));
        let _stop_on_return = StopOnDrop(Arc::clone(&stop));

        let mut sent = 0u64;
        for (lane, line) in lines.iter().enumerate() {
            let size = UPLOAD_OPENER.min(budget / 8);
            sent += size;
            let request = UploadRequest { url, size, timeout: self.max_duration, flow: None };
            self.send_block(lane, line, request, &answers, &stop);
        }
        let mut under_way = UPLOAD_LANES;
        // How long an answer takes. The shorter one never overstates a rate,
        // the longer one never takes waiting for data flow.
        let mut waits: Option<(Duration, Duration)> = None;
        let mut confirmed = BandwidthUpload::default();
        let mut blocks: Vec<UploadBlock> = Vec::new();
        let mut opened = [false; UPLOAD_LANES];
        // The open connection that has not joined yet.
        let mut spare: Option<usize> = None;
        // Blocks sent since the first small one was answered.
        let mut full_blocks = 0usize;
        let mut first_full_size = 0u64;
        let mut full_speed_from: Option<Instant> = None;
        let mut last_emit = Instant::now();
        let outcome = loop {
            if self.cancelled() {
                break Ok(BandwidthStopReason::Cancelled);
            }
            if phase_started.elapsed() >= self.max_duration {
                break if blocks.is_empty() {
                    Err(REASON_TIMEOUT.to_string())
                } else {
                    Ok(BandwidthStopReason::MaxDuration)
                };
            }
            if last_emit.elapsed() >= self.interval {
                last_emit = Instant::now();
                self.state.phase_elapsed_ms = phase_started.elapsed().as_millis() as u64;
                self.emit();
            }
            let (lane, block) = match answered.recv_timeout(BANDWIDTH_POLL) {
                Ok((lane, Ok(block))) => (lane, block),
                Ok((_, Err(error))) => {
                    // The request deadline is the phase deadline.
                    if phase_started.elapsed() + BANDWIDTH_POLL >= self.max_duration
                        && !blocks.is_empty()
                    {
                        break Ok(BandwidthStopReason::MaxDuration);
                    }
                    break Err(error);
                }
                Err(_) => continue,
            };
            under_way -= 1;
            confirmed.bytes_sent += block.size;
            confirmed.elapsed_ms = phase_started.elapsed().as_millis() as u64;
            let left = self.max_duration.saturating_sub(phase_started.elapsed());

            let mut joining = None;
            let wanted = if !std::mem::replace(&mut opened[lane], true) {
                let first = waits.is_none();
                let wait = block.answered.duration_since(block.started);
                waits = Some(waits.map_or((wait, wait), |(short, long)| (short.min(wait), long.max(wait))));
                if first {
                    // What the answer took beyond the idle latency hints at a
                    // slow line. The first block should need half the time left.
                    let idle = self.state.measured.idle_latency_ms.unwrap_or(0.0) / 1000.0;
                    let sending = (wait.as_secs_f64() - idle).max(0.001);
                    let fitting = block.size as f64 / sending * left.as_secs_f64() / 2.0;
                    (fitting as u64).clamp(UPLOAD_SLOW_BLOCK, UPLOAD_MIN_BLOCK)
                } else {
                    spare = Some(lane);
                    0
                }
            } else {
                blocks.push(block);
                let wait = waits.map_or(Duration::ZERO, |(short, _)| short);
                // Small first blocks spend most of their time on the round trip.
                let from = full_speed_from
                    .filter(|from| blocks.iter().any(|block| block.started >= *from))
                    .unwrap_or(blocks[0].started);
                confirmed.avg_bps = upload_rate(&blocks, from, wait);
                confirmed.peak_bps = blocks
                    .iter()
                    .map(|block| upload_rate(&blocks, block.started, wait))
                    .fold(confirmed.peak_bps.max(confirmed.avg_bps), u64::max);
                let recent = &blocks[blocks.len().saturating_sub(UPLOAD_LANES)..];
                let recent_from = recent.iter().map(|block| block.started).min().unwrap_or(from);
                self.state.upload_current_bps = upload_rate(recent, recent_from, wait);
                self.state.measured.upload = Some(confirmed.clone());

                // A block lost in the round trip says little about the rate, so
                // a small one must not slow down the growth.
                let unresolved = block.seconds() < 2.0 * wait.as_secs_f64();
                let size = if unresolved { block.size.max(UPLOAD_MIN_BLOCK) } else { block.size };
                let rate = size as f64 / block.moving_seconds(wait);
                // The next block should be answered before the phase ends.
                let fitting = (rate * left.as_secs_f64() * 0.8) as u64;
                let target = (rate * UPLOAD_BLOCK_TARGET_MS as f64 / 1000.0) as u64;
                let target = target.clamp(UPLOAD_MIN_BLOCK, UPLOAD_MAX_BLOCK);
                // Very different sizes at the start keep the answers of the two
                // lanes more than a round trip apart, and some budget has to
                // remain for the block that follows the small one.
                let first_target = target.min((budget - sent) / 2);
                let sized = |target: u64, fitting: u64| {
                    if fitting < UPLOAD_MIN_BLOCK { 0 } else { target.max(UPLOAD_MIN_BLOCK).min(fitting) }
                };
                // Two blocks at once take twice as long each. On a slow line
                // neither might be answered in time.
                let fitting = if fitting >= 4 * UPLOAD_MIN_BLOCK && spare.is_some() {
                    let size = match full_blocks {
                        0 => first_target / 16,
                        _ => target,
                    };
                    joining = spare.take().map(|lane| (lane, sized(size, fitting / 2)));
                    fitting / 2
                } else {
                    fitting
                };
                sized(
                    match full_blocks {
                        0 => first_target,
                        1 => target.min(first_full_size / 16),
                        _ => target,
                    },
                    fitting,
                )
            };
            for (lane, wanted) in std::iter::once((lane, wanted)).chain(joining) {
                let size = wanted.min(budget - sent);
                if size == 0 {
                    continue;
                }
                let full_speed = !blocks.is_empty();
                if full_speed {
                    if full_blocks == 0 {
                        first_full_size = size;
                        full_speed_from = Some(Instant::now());
                    }
                    full_blocks += 1;
                }
                sent += size;
                // Samples taken before this would only keep the connections busy.
                let flow = full_speed.then(|| Arc::clone(&flow));
                let request = UploadRequest { url, size, timeout: left, flow };
                self.send_block(lane, &lines[lane], request, &answers, &stop);
                under_way += 1;
            }
            if under_way == 0 {
                break Ok(if sent == budget {
                    BandwidthStopReason::MaxBytes
                } else {
                    BandwidthStopReason::MaxDuration
                });
            }
        };
        flow.end();
        self.state.phase_elapsed_ms = phase_started.elapsed().as_millis() as u64;
        self.state.measured.upload = Some(confirmed).filter(|_| !blocks.is_empty());
        if outcome.is_ok() {
            let wait = waits.map_or(Duration::ZERO, |(_, long)| long);
            self.state.measured.upload_latency_ms =
                Self::loaded_latency(loaded, &upload_spans(&blocks, wait));
        }
        outcome
    }
}

/// The lane it was sent on, and its answer.
type UploadAnswer = (usize, Result<UploadBlock, String>);

struct UploadRequest<'a> {
    url: &'a str,
    size: u64,
    timeout: Duration,
    flow: Option<Arc<DataFlow>>,
}

struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Arc;

    fn one(id: &str, status: u16, url: &str, body: &str) -> ProbeVerdict {
        classify_response(id, status, url, &[], body)
    }

    #[test]
    fn catalogue_lists_the_required_services_with_unique_ids() {
        let ids: Vec<&str> = SERVICES.iter().map(|service| service.id).collect();
        for wanted in ["chatgpt", "claude", "gemini", "netflix", "youtube_premium", "disney_plus", "spotify", "tiktok", "steam"] {
            assert!(ids.contains(&wanted), "{wanted}");
        }
        let mut unique = ids.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), ids.len());
        assert!(SERVICES.iter().all(|service| !service.urls.is_empty() && service.urls.iter().all(|url| url.starts_with("https://"))));
        assert_eq!(services_by_ids(&[]).len(), SERVICES.len());
        let picked = services_by_ids(&["steam".into(), "chatgpt".into(), "nope".into()]);
        assert_eq!(picked.iter().map(|s| s.id).collect::<Vec<_>>(), ["chatgpt", "steam"]);
        assert_eq!(classify("nope", &[]).status, ProbeStatus::Failed);
    }

    #[test]
    fn shared_failures_are_never_reported_as_unavailable() {
        for service in SERVICES {
            let verdict = (service.judge)(&[ProbeResponse::transport_error(REASON_TIMEOUT)]);
            assert_eq!(verdict, ProbeVerdict::failed(REASON_TIMEOUT), "{}", service.id);
            assert_eq!((service.judge)(&[]).status, ProbeStatus::Failed, "{}", service.id);
            let busy = (service.judge)(&[ProbeResponse::new(503, "https://x/", &[], ""), ProbeResponse::new(503, "https://x/", &[], "")]);
            assert_eq!(busy.status, ProbeStatus::Failed, "{}", service.id);
            let limited = (service.judge)(&[ProbeResponse::new(429, "https://x/", &[], ""), ProbeResponse::new(429, "https://x/", &[], "")]);
            assert_eq!(limited.reason.as_deref(), Some("rate_limited"), "{}", service.id);
        }
    }

    #[test]
    fn chatgpt_uses_trace_location_and_app_endpoint_markers() {
        let trace = |loc: &str| ProbeResponse::new(200, "https://chatgpt.com/cdn-cgi/trace", &[], &format!("fl=1\nip=1.2.3.4\nloc={loc}\ntls=TLSv1.3\n"));
        let app = |body: &str| ProbeResponse::new(403, "https://ios.chat.openai.com/", &[], body);
        assert_eq!(classify("chatgpt", &[trace("US"), app("{\"cf_details\":\"Request is not allowed.\"}")]), ProbeVerdict::available(Some("US".into())));
        assert_eq!(
            classify("chatgpt", &[trace("JP"), app("{\"cf_details\":\"unsupported_country\"}")]),
            ProbeVerdict::unavailable("unsupported_region", Some("JP".into()))
        );
        assert_eq!(
            classify("chatgpt", &[trace("SG"), app("It looks like you are using a VPN")]),
            ProbeVerdict::restricted("vpn_blocked", Some("SG".into()))
        );
        assert_eq!(classify("chatgpt", &[trace("HK")]), ProbeVerdict::unavailable("unsupported_region", Some("HK".into())));
        // App endpoint unreachable: trace alone decides.
        assert_eq!(classify("chatgpt", &[trace("DE"), ProbeResponse::transport_error("reset")]).status, ProbeStatus::Available);
        assert_eq!(classify("chatgpt", &[ProbeResponse::new(200, "", &[], "fl=1")]), ProbeVerdict::failed("no_region"));
    }

    #[test]
    fn claude_follows_the_unsupported_country_redirect() {
        let trace = |loc: &str| ProbeResponse::new(200, "https://claude.ai/cdn-cgi/trace", &[], &format!("loc={loc}\n"));
        let home = |url: &str| ProbeResponse::new(200, url, &[], "<html></html>");
        assert_eq!(classify("claude", &[trace("US"), home("https://claude.ai/login")]), ProbeVerdict::available(Some("US".into())));
        assert_eq!(
            classify("claude", &[trace("TH"), home("https://www.anthropic.com/app-unavailable-in-region")]),
            ProbeVerdict::unavailable("unsupported_region", Some("TH".into()))
        );
        assert_eq!(classify("claude", &[trace("CN")]).status, ProbeStatus::Unavailable);
    }

    #[test]
    fn gemini_reads_the_page_marker_and_region() {
        let ok = one("gemini", 200, "https://gemini.google.com/app", "x,45631641,null,true,y,2,1,200,\"USA\",z");
        assert_eq!(ok, ProbeVerdict::available(Some("USA".into())));
        let escaped_ok = one("gemini", 200, "https://gemini.google.com/app", r#"x,\"45631641\":true,y,2,1,200,"JPN",z"#);
        assert_eq!(escaped_ok, ProbeVerdict::available(Some("JPN".into())));
        let json_ok = one("gemini", 200, "https://gemini.google.com/app", r#"{"45631641":true},2,1,200,"SGP""#);
        assert_eq!(json_ok, ProbeVerdict::available(Some("SGP".into())));
        let denied = one("gemini", 200, "https://gemini.google.com/", r#"{"45631641":false},2,1,200,"HKG""#);
        assert_eq!(denied, ProbeVerdict::unavailable("unsupported_region", Some("HKG".into())));
        let faq = one("gemini", 200, "https://gemini.google.com/faq", "<html>");
        assert_eq!(faq, ProbeVerdict::unavailable("unsupported_region", None));
        // Consent page or missing markers without explicit denial -> unrecognized, not false unavailable.
        let consent = one("gemini", 200, "https://consent.google.com/m", "<html>consent</html>");
        assert_eq!(consent, ProbeVerdict::failed("unrecognized"));
        assert_eq!(one("gemini", 404, "", "").status, ProbeStatus::Failed);
    }

    #[test]
    fn netflix_distinguishes_full_originals_only_and_unavailable() {
        let page = |status, url: &str, body: &str| ProbeResponse::new(status, url, &[], body);
        let full = classify(
            "netflix",
            &[page(200, "https://www.netflix.com/sg-en/title/81280792", r#"{"requestCountry":{"id":"SG"}}"#)],
        );
        assert_eq!(full, ProbeVerdict::available(Some("SG".into())));
        // First licensed title 404, second licensed title 200 -> full unlock.
        let second_licensed = classify(
            "netflix",
            &[
                page(404, "https://www.netflix.com/title/81280792", ""),
                page(200, "https://www.netflix.com/title/70143836", r#"{"countryCode":"US","videoId":70143836}"#),
            ],
        );
        assert_eq!(second_licensed, ProbeVerdict::available(Some("US".into())));
        // Both licensed titles 404, Netflix Original 80018499 200 -> originals_only.
        let originals = classify(
            "netflix",
            &[
                page(404, "https://www.netflix.com/title/81280792", ""),
                page(404, "https://www.netflix.com/title/70143836", ""),
                page(200, "https://www.netflix.com/title/80018499", r#"{"requestCountry":{"id":"tw","supportedLocales":[]}}"#),
            ],
        );
        assert_eq!(originals, ProbeVerdict::restricted("originals_only", Some("TW".into())));
        let none = classify("netflix", &[page(404, "", ""), page(404, "", ""), page(404, "", "")]);
        assert_eq!(none, ProbeVerdict::unavailable("unsupported_region", None));
        let banned = classify("netflix", &[page(403, "", ""), page(403, "", ""), page(403, "", "")]);
        assert_eq!(banned, ProbeVerdict::unavailable("blocked", None));
        // Region marker appearing past 650 KiB (Netflix pages are ~900 KiB–1.2 MiB).
        let big_body = format!("{} \"requestCountry\":{{\"id\":\"JP\"}}", "a".repeat(700 * 1024));
        let big = classify("netflix", &[page(200, "https://www.netflix.com/title/81280792", &big_body)]);
        assert_eq!(big, ProbeVerdict::available(Some("JP".into())));
    }

    #[test]
    fn youtube_premium_detects_region_and_unavailable_copy() {
        let ok = one("youtube_premium", 200, "https://www.youtube.com/premium", r#"{"INNERTUBE_CONTEXT_GL":"JP"} Enjoy ad-free videos"#);
        assert_eq!(ok, ProbeVerdict::available(Some("JP".into())));
        let no = one("youtube_premium", 200, "https://www.youtube.com/premium", r#""countryCode":"RU" Premium is not available in your country"#);
        assert_eq!(no, ProbeVerdict::unavailable("unsupported_region", Some("RU".into())));
        let cn = one("youtube_premium", 200, "https://www.youtube.com/premium", "<a href=\"https://www.google.cn\">");
        assert_eq!(cn, ProbeVerdict::unavailable("unsupported_region", Some("CN".into())));
        assert_eq!(one("youtube_premium", 200, "", "captcha").reason.as_deref(), Some("unrecognized"));
    }

    #[test]
    fn disney_plus_treats_preview_and_unavailable_redirects_as_unavailable() {
        assert_eq!(one("disney_plus", 200, "https://www.disneyplus.com/en-gb/", ""), ProbeVerdict::available(Some("GB".into())));
        assert_eq!(
            one("disney_plus", 200, "https://www.disneyplus.com/", r#"{"region":"us"}"#),
            ProbeVerdict::available(Some("US".into()))
        );
        assert_eq!(
            one("disney_plus", 200, "https://preview.disneyplus.com/unavailable/", "").status,
            ProbeStatus::Unavailable
        );
        assert_eq!(one("disney_plus", 403, "https://www.disneyplus.com/", ""), ProbeVerdict::unavailable("blocked", None));
    }

    #[test]
    fn spotify_maps_signup_status_codes() {
        assert_eq!(one("spotify", 200, "", r#"{"status":311,"country":"de"}"#), ProbeVerdict::available(Some("DE".into())));
        assert_eq!(one("spotify", 200, "", r#"{"status":320,"country":"CN"}"#), ProbeVerdict::unavailable("unsupported_region", Some("CN".into())));
        assert_eq!(one("spotify", 200, "", r#"{"status":120}"#).status, ProbeStatus::Unavailable);
        assert_eq!(one("spotify", 200, "", "<html>"), ProbeVerdict::failed("unrecognized"));
    }

    #[test]
    fn tiktok_reads_region_and_notfound_redirect() {
        assert_eq!(one("tiktok", 200, "https://www.tiktok.com/", r#""region":"SG""#), ProbeVerdict::available(Some("SG".into())));
        assert_eq!(one("tiktok", 200, "https://www.tiktok.com/hk/notfound", "").status, ProbeStatus::Unavailable);
        assert_eq!(one("tiktok", 403, "https://www.tiktok.com/", ""), ProbeVerdict::unavailable("blocked", None));
    }

    #[test]
    fn steam_reports_storefront_country_or_currency() {
        let page = r#"<script>var g_strCountryCode = "KZ";</script><meta itemprop="priceCurrency" content="KZT">"#;
        assert_eq!(one("steam", 200, "https://store.steampowered.com/app/761830", page), ProbeVerdict::available(Some("KZ".into())));
        let currency = r#"<meta itemprop="priceCurrency" content="usd">"#;
        assert_eq!(one("steam", 200, "", currency), ProbeVerdict::available(Some("USD".into())));
        assert_eq!(one("steam", 200, "", "<html>"), ProbeVerdict::failed("unrecognized"));
        assert_eq!(one("steam", 302, "", ""), ProbeVerdict::failed("http_302"));
    }

    #[test]
    fn verdict_serializes_flat_with_snake_case_status() {
        let row = ServiceProbeResult {
            id: "netflix".into(),
            name: "Netflix".into(),
            verdict: ProbeVerdict::restricted("originals_only", Some("TW".into())),
            elapsed_ms: 12,
        };
        assert_eq!(
            serde_json::to_value(&row).unwrap(),
            serde_json::json!({"id":"netflix","name":"Netflix","status":"restricted","region":"TW","reason":"originals_only","elapsed_ms":12})
        );
        let ok = serde_json::to_value(ProbeVerdict::available(None)).unwrap();
        assert_eq!(ok, serde_json::json!({"status":"available"}));
    }

    // --- transport --------------------------------------------------------

    fn read_request_line(stream: &mut TcpStream) -> String {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        while let Ok(n) = stream.read(&mut tmp) {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string()
    }

    fn respond(stream: &mut TcpStream, status: &str, body: &str) {
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nX-Probe: yes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    /// A tiny forward proxy: `route(request_line) -> (status, body, delay)`.
    fn spawn_proxy(
        route: impl Fn(&str) -> (String, String, Duration) + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let peak = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let route = Arc::new(route);
        let (seen2, peak2) = (seen.clone(), peak.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let (seen, peak, active, route) = (seen2.clone(), peak2.clone(), active.clone(), route.clone());
                std::thread::spawn(move || {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    let line = read_request_line(&mut stream);
                    seen.lock().unwrap().push(line.clone());
                    let (status, body, delay) = route(&line);
                    std::thread::sleep(delay);
                    // Decrement before flushing the response so the client cannot
                    // open the next connection while this completed handler is
                    // still counted as in-flight on loaded CI runners.
                    active.fetch_sub(1, Ordering::SeqCst);
                    respond(&mut stream, &status, &body);
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), seen, peak)
    }

    fn fake_service(id: &'static str, urls: &'static [&'static str]) -> ServiceProbe {
        fn judge(responses: &[ProbeResponse]) -> ProbeVerdict {
            if let Some(failure) = transport_failure(responses.first()) {
                return failure;
            }
            let first = &responses[0];
            assert_eq!(first.header("x-probe"), Some("yes"));
            if first.body.contains("ok") {
                ProbeVerdict::available(Some(first.body.trim_start_matches("ok:").to_string()))
            } else {
                ProbeVerdict::unavailable("unsupported_region", None)
            }
        }
        ServiceProbe { id, name: id, urls, requests: &[], judge }
    }

    #[test]
    fn service_probe_runs_through_the_proxy_with_bounded_concurrency() {
        let (proxy, seen, peak) = spawn_proxy(|line| {
            let delay = Duration::from_millis(150);
            if line.contains("down.invalid") {
                ("500 Internal Server Error".into(), String::new(), delay)
            } else if line.contains("blocked.invalid") {
                ("403 Forbidden".into(), "no".into(), delay)
            } else {
                ("200 OK".into(), "ok:SG".into(), delay)
            }
        });
        static OK: &[&str] = &["http://ok.invalid/a"];
        static DOWN: &[&str] = &["http://down.invalid/a"];
        static BLOCKED: &[&str] = &["http://blocked.invalid/a"];
        let mut services = vec![fake_service("down", DOWN), fake_service("blocked", BLOCKED)];
        for _ in 0..10 {
            services.push(fake_service("ok", OK));
        }
        let cancel = AtomicBool::new(false);
        let results = run_service_probe(&proxy, &services, &cancel).unwrap();
        assert_eq!(results.len(), 12);
        assert_eq!(results[0].verdict, ProbeVerdict::failed("http_500"));
        assert_eq!(results[1].verdict.status, ProbeStatus::Unavailable);
        assert!(results[2..].iter().all(|row| row.verdict == ProbeVerdict::available(Some("SG".into()))));
        let peak = peak.load(Ordering::SeqCst);
        assert!(peak <= PROBE_CONCURRENCY && peak >= 2, "peak {peak}");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 12);
        assert!(seen.iter().all(|line| line.starts_with("GET http://")), "{seen:?}");
    }

    #[test]
    fn service_probe_times_out_and_honours_cancel() {
        let (proxy, seen, _) = spawn_proxy(|_| ("200 OK".into(), "ok:US".into(), Duration::from_millis(500)));
        static SLOW: &[&str] = &["http://slow.invalid/"];
        let services = vec![fake_service("slow", SLOW)];
        let timeouts = ProbeTimeouts { connect: Duration::from_millis(200), per_request: Duration::from_millis(100) };
        let results = run_service_probe_with(&proxy, &services, &AtomicBool::new(false), timeouts).unwrap();
        assert_eq!(results[0].verdict, ProbeVerdict::failed(REASON_TIMEOUT));

        let before = seen.lock().unwrap().len();
        let cancelled = AtomicBool::new(true);
        let services = vec![fake_service("a", SLOW), fake_service("b", SLOW)];
        let results = run_service_probe(&proxy, &services, &cancelled).unwrap();
        assert!(results.iter().all(|row| row.verdict == ProbeVerdict::failed(REASON_CANCELLED)));
        assert_eq!(results.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(seen.lock().unwrap().len(), before, "cancelled run must not send requests");
    }

    // --- leak judgement ---------------------------------------------------

    fn exit_sg() -> ExitSide {
        ExitSide { ips: vec!["198.51.100.7".into()], country_code: Some("SG".into()), network: Some("AS14061 DigitalOcean, LLC".into()) }
    }

    fn resolver(ip: &str, country: &str, network: &str) -> ResolverInfo {
        ResolverInfo { ip: ip.into(), country_code: Some(country.into()), network: Some(network.into()) }
    }

    fn values(check: &LeakCheck, kind: &str) -> Vec<String> {
        check.evidence.iter().filter(|item| item.kind == kind).map(|item| item.value.clone()).collect()
    }

    #[test]
    fn dns_judgement_compares_resolvers_with_the_exit() {
        let safe = judge_dns(&exit_sg(), None, &[resolver("8.8.8.8", "SG", "Google LLC"), resolver("1.1.1.1", "US", "DigitalOcean LLC")], false);
        assert_eq!((safe.status, safe.reason), (LeakStatus::Safe, "dns_exit_side"));
        assert!(safe.suggestions.is_empty());
        assert_eq!(values(&safe, EVIDENCE_RESOLVER), ["8.8.8.8", "1.1.1.1"]);

        // A resolver of the local ISP while the exit is abroad is a leak.
        let leak = judge_dns(&exit_sg(), None, &[resolver("8.8.8.8", "SG", "Google LLC"), resolver("202.96.128.86", "CN", "China Telecom")], false);
        assert_eq!((leak.status, leak.reason), (LeakStatus::Risk, "dns_resolver_outside_exit"));
        assert_eq!(leak.evidence[0], LeakEvidence::labelled(EVIDENCE_RESOLVER, "202.96.128.86", Some("CN · China Telecom".into())));
        assert_eq!(values(&leak, EVIDENCE_EXIT), ["198.51.100.7"]);
        assert_eq!(leak.suggestions, DNS_SUGGESTIONS);

        assert_eq!(judge_dns(&exit_sg(), None, &[], true).status, LeakStatus::Safe);
        let none = judge_dns(&exit_sg(), None, &[], false);
        assert_eq!((none.status, none.reason), (LeakStatus::Incomplete, "dns_no_resolvers"));
        assert_eq!(judge_dns(&ExitSide::default(), None, &[resolver("8.8.8.8", "US", "Google")], false).reason, "exit_unknown");
    }

    #[test]
    fn dns_judgement_flags_the_local_operator_even_in_the_exit_country() {
        // A JP user on a JP node: the ISP resolver shares the exit's country.
        let exit = ExitSide { ips: vec!["198.51.100.7".into()], country_code: Some("JP".into()), network: Some("AS2516 KDDI-Cloud".into()) };
        let local = resolver("203.0.113.20", "JP", "AS4713 NTT Communications");
        let resolvers = [resolver("8.8.8.8", "JP", "Google LLC"), resolver("203.0.113.53", "JP", "NTT Communications Corporation")];
        let leak = judge_dns(&exit, Some(&local), &resolvers, false);
        assert_eq!((leak.status, leak.reason), (LeakStatus::Risk, "dns_resolver_outside_exit"));
        assert_eq!(values(&leak, EVIDENCE_RESOLVER), ["203.0.113.53"]);
        // Without the local network only the country can be compared.
        assert_eq!(judge_dns(&exit, None, &resolvers, false).status, LeakStatus::Safe);
        // Under TUN the direct request leaves through the exit: no local network to flag.
        let captured = ResolverInfo { ip: "198.51.100.7".into(), ..local.clone() };
        assert_eq!(judge_dns(&exit, Some(&captured), &resolvers, false).status, LeakStatus::Safe);
        let same_as_exit = resolver("203.0.113.20", "JP", "KDDI-Cloud");
        let exit_resolvers = [resolver("203.0.113.54", "JP", "KDDI-Cloud Inc")];
        assert_eq!(judge_dns(&exit, Some(&same_as_exit), &exit_resolvers, false).status, LeakStatus::Safe);
    }

    #[test]
    fn ipv6_judgement_reads_the_direct_address_per_platform() {
        for platform in [LeakPlatform::SystemProxy, LeakPlatform::Tunnel, LeakPlatform::AppExcluded { routes_ipv6: false }] {
            assert_eq!(judge_ipv6(&exit_sg(), &Ipv6Direct::Unreachable, platform).status, LeakStatus::Safe);
            assert_eq!(judge_ipv6(&exit_sg(), &Ipv6Direct::Address("garbage".into()), platform).status, LeakStatus::Incomplete);
        }
        let leak = judge_ipv6(&exit_sg(), &Ipv6Direct::Address("2408:8000::1".into()), LeakPlatform::Tunnel);
        assert_eq!((leak.status, leak.reason), (LeakStatus::Risk, "ipv6_bypasses_proxy"));
        assert_eq!(values(&leak, EVIDENCE_IPV6_DEVICE), ["2408:8000::1"]);
        assert_eq!(leak.suggestions, IPV6_SUGGESTIONS);
        let mut exit = exit_sg();
        exit.ips.push("2400:6180:0:d0::1".into());
        let via = judge_ipv6(&exit, &Ipv6Direct::Address("2400:6180:0:D0:0::1".into()), LeakPlatform::Tunnel);
        assert_eq!((via.status, via.reason), (LeakStatus::Safe, "ipv6_via_exit"));
        assert_eq!(
            judge_ipv6(&ExitSide::default(), &Ipv6Direct::Address("2408::1".into()), LeakPlatform::SystemProxy).reason,
            "exit_unknown"
        );

        // Android: the native address is a leak only while the VPN skips ::/0.
        let open = judge_ipv6(&exit_sg(), &Ipv6Direct::Address("2408:8000::1".into()), LeakPlatform::AppExcluded { routes_ipv6: false });
        assert_eq!((open.status, open.reason), (LeakStatus::Risk, "ipv6_not_captured"));
        assert_eq!(values(&open, EVIDENCE_IPV6_DEVICE), ["2408:8000::1"]);
        assert_eq!(values(&open, EVIDENCE_FACT), [FACT_VPN_SKIPS_IPV6]);
        let taken = judge_ipv6(&exit_sg(), &Ipv6Direct::Address("2408:8000::1".into()), LeakPlatform::AppExcluded { routes_ipv6: true });
        assert_eq!((taken.status, taken.reason), (LeakStatus::Safe, "ipv6_captured"));
        assert_eq!(values(&taken, EVIDENCE_FACT), [FACT_VPN_ROUTES_IPV6]);
    }

    #[test]
    fn webrtc_candidate_judgement_ignores_private_candidates() {
        let private = ["192.168.1.2".to_string(), "fe80::1".into(), "198.18.0.1".into(), "not-ip.local".into()];
        assert_eq!(judge_webrtc_candidates(&exit_sg(), &private).reason, "webrtc_no_public_candidate");
        let same = ["198.51.100.7".to_string(), "10.0.0.2".into()];
        assert_eq!(judge_webrtc_candidates(&exit_sg(), &same).status, LeakStatus::Safe);
        let risk = judge_webrtc_candidates(&ExitSide { ips: vec!["192.0.2.1".into()], ..exit_sg() }, &["8.8.4.4".to_string()]);
        assert_eq!((risk.status, values(&risk, EVIDENCE_WEBRTC_CANDIDATE)), (LeakStatus::Risk, vec!["8.8.4.4".to_string()]));
        assert_eq!(risk.suggestions, WEBRTC_SUGGESTIONS);
    }

    #[test]
    fn stun_judgement_compares_the_mapped_address_with_the_exit() {
        let mapped = |ip: &str| StunOutcome::Mapped(format!("{ip}:40000").parse().unwrap());
        let safe = judge_stun(&exit_sg(), &mapped("198.51.100.7"));
        assert_eq!((safe.status, values(&safe, EVIDENCE_STUN_MAPPED)), (LeakStatus::Safe, vec!["198.51.100.7".to_string()]));
        let risk = judge_stun(&exit_sg(), &mapped("203.0.113.9"));
        assert_eq!((risk.status, risk.reason), (LeakStatus::Risk, "webrtc_exposes_address"));
        assert_eq!(values(&risk, EVIDENCE_STUN_MAPPED), ["203.0.113.9"]);
        assert_eq!(risk.suggestions, WEBRTC_SUGGESTIONS);
        // A proxy that refuses UDP forwarding measured nothing: never safe.
        let rejected = judge_stun(&exit_sg(), &StunOutcome::UdpRejected);
        assert_eq!((rejected.status, rejected.reason), (LeakStatus::Incomplete, "webrtc_udp_rejected"));
        assert_eq!(values(&rejected, EVIDENCE_FACT), [FACT_UDP_REJECTED]);
        // Neither does a relay (or direct path) that nobody answers.
        let silent = judge_stun(&exit_sg(), &StunOutcome::NoResponse);
        assert_eq!((silent.status, silent.reason), (LeakStatus::Incomplete, "webrtc_no_response"));
        assert_eq!(values(&silent, EVIDENCE_FACT), [FACT_UDP_NO_RESPONSE]);
        let failed = judge_stun(&exit_sg(), &StunOutcome::ProxyUnreachable("refused".into()));
        assert_eq!((failed.status, failed.reason), (LeakStatus::Incomplete, "request_failed"));
        assert_eq!(judge_stun(&exit_sg(), &StunOutcome::Cancelled).reason, REASON_CANCELLED);
        let unsent = judge_stun(&exit_sg(), &StunOutcome::SendFailed("lookup failed".into()));
        assert_eq!((unsent.status, unsent.reason), (LeakStatus::Incomplete, "request_failed"));

    }

    #[test]
    fn leak_check_serializes_status_evidence_and_suggestions() {
        let check = judge_stun(&exit_sg(), &StunOutcome::Mapped("203.0.113.9:1".parse().unwrap()));
        assert_eq!(
            serde_json::to_value(&check).unwrap(),
            serde_json::json!({
                "id": "webrtc",
                "status": "risk",
                "reason": "webrtc_exposes_address",
                "evidence": [
                    {"kind": "stun_mapped", "value": "203.0.113.9"},
                    {"kind": "exit", "value": "198.51.100.7", "label": "SG · AS14061 DigitalOcean, LLC"}
                ],
                "suggestions": ["tun", "tun-strict-route"]
            })
        );
    }

    #[test]
    fn dnsleak_body_splits_resolvers_and_exit_rows() {
        let body = r#"[
            {"ip":"198.51.100.7","country":"SG","country_name":"Singapore","asn":"DigitalOcean, LLC","type":"ip"},
            {"ip":"8.8.8.8","country":"us","country_name":"United States","asn":"Google LLC","type":"dns"},
            {"ip":"","country":"","asn":"DNS is not leaking.","type":"conclusion"}
        ]"#;
        let (resolvers, exits) = dnsleak_from_body(body);
        assert_eq!(resolvers, [resolver("8.8.8.8", "US", "Google LLC")]);
        assert_eq!(exits[0].country_code.as_deref(), Some("SG"));
        assert_eq!(dnsleak_from_body("oops"), (Vec::new(), Vec::new()));
    }

    // --- STUN stubs ---------------------------------------------------------

    fn stun_success(request: &[u8], mapped: std::net::SocketAddr) -> Vec<u8> {
        let key: Vec<u8> = request[4..20].to_vec();
        let mut value = vec![0x00];
        let (family, address) = match mapped.ip() {
            std::net::IpAddr::V4(ip) => (0x01, ip.octets().to_vec()),
            std::net::IpAddr::V6(ip) => (0x02, ip.octets().to_vec()),
        };
        value.push(family);
        value.extend_from_slice(&(mapped.port() ^ u16::from_be_bytes([key[0], key[1]])).to_be_bytes());
        value.extend(address.iter().zip(key.iter()).map(|(byte, mask)| byte ^ mask));
        // An unknown attribute first, to exercise attribute skipping.
        let mut attributes = vec![0x80, 0x22, 0x00, 0x03, b'b', b'w', b'x', 0x00];
        attributes.extend_from_slice(&STUN_ATTR_XOR_MAPPED.to_be_bytes());
        attributes.extend_from_slice(&(value.len() as u16).to_be_bytes());
        attributes.extend_from_slice(&value);
        let mut packet = STUN_BINDING_SUCCESS.to_be_bytes().to_vec();
        packet.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
        packet.extend_from_slice(&key);
        packet.extend_from_slice(&attributes);
        packet
    }

    /// A STUN server on loopback answering every Binding with `mapped`.
    fn spawn_stun(mapped: &str) -> String {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let mapped: std::net::SocketAddr = mapped.parse().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while let Ok((size, from)) = socket.recv_from(&mut buffer) {
                if size >= 20 && buffer[..2] == STUN_BINDING_REQUEST.to_be_bytes() {
                    let _ = socket.send_to(&stun_success(&buffer[..size], mapped), from);
                }
            }
        });
        address.to_string()
    }

    #[derive(Clone, Copy, PartialEq)]
    enum SocksMode {
        Relay,
        Reject,
        /// Accepts the association but drops every datagram.
        Blackhole,
    }

    /// A SOCKS5 server with UDP ASSOCIATE that relays datagrams to IPv4
    /// targets; it records the targets it relayed to.
    fn spawn_socks(mode: SocksMode) -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let seen = targets.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut control) = stream else { break };
                let seen = seen.clone();
                std::thread::spawn(move || {
                    let mut head = [0u8; 3];
                    control.read_exact(&mut head).unwrap();
                    control.write_all(&[0x05, 0x00]).unwrap();
                    let mut request = [0u8; 10];
                    control.read_exact(&mut request).unwrap();
                    assert_eq!(request[1], 0x03, "UDP ASSOCIATE");
                    if mode == SocksMode::Reject {
                        let _ = control.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                        return;
                    }
                    let relay = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                    let port = relay.local_addr().unwrap().port();
                    // Announce 0.0.0.0 like many servers do: the client must use the proxy host.
                    let mut reply = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0];
                    reply.extend_from_slice(&port.to_be_bytes());
                    control.write_all(&reply).unwrap();
                    let _ = relay.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buffer = [0u8; 1500];
                    // A UDP association has one client. Forward both directions
                    // on the same socket so a silent target never stalls retries
                    // or requests to the next STUN server.
                    let mut client = None;
                    while let Ok((size, from)) = relay.recv_from(&mut buffer) {
                        let client = *client.get_or_insert(from);
                        let datagram = &buffer[..size];
                        if from != client {
                            let mut wrapped = vec![0, 0, 0];
                            wrapped.extend_from_slice(&socks_address(&from.ip().to_string(), from.port()));
                            wrapped.extend_from_slice(datagram);
                            relay.send_to(&wrapped, client).unwrap();
                            continue;
                        }
                        assert_eq!(&datagram[..3], &[0, 0, 0]);
                        let target = match datagram[3] {
                            0x01 => std::net::SocketAddr::from((
                                [datagram[4], datagram[5], datagram[6], datagram[7]],
                                u16::from_be_bytes([datagram[8], datagram[9]]),
                            )),
                            other => panic!("unexpected atyp {other}"),
                        };
                        seen.lock().unwrap().push(target.to_string());
                        if mode == SocksMode::Relay {
                            relay.send_to(&datagram[10..], target).unwrap();
                        }
                    }
                });
            }
        });
        (address, targets)
    }

    #[test]
    fn stun_messages_round_trip() {
        let id = stun_transaction_id();
        let request = stun_binding_request(&id);
        assert_eq!(request.len(), 20);
        assert_ne!(stun_transaction_id(), id);
        let v4: std::net::SocketAddr = "203.0.113.9:54321".parse().unwrap();
        assert_eq!(parse_stun_response(&stun_success(&request, v4), &id), Some(v4));
        let v6: std::net::SocketAddr = "[2001:db8::7]:3478".parse().unwrap();
        assert_eq!(parse_stun_response(&stun_success(&request, v6), &id), Some(v6));
        // Another transaction, or a truncated packet, is ignored.
        assert_eq!(parse_stun_response(&stun_success(&stun_binding_request(&[7; 12]), v4), &id), None);
        assert_eq!(parse_stun_response(&request[..10], &id), None);
        // Legacy MAPPED-ADDRESS (no XOR).
        let mut legacy = STUN_BINDING_SUCCESS.to_be_bytes().to_vec();
        legacy.extend_from_slice(&12u16.to_be_bytes());
        legacy.extend_from_slice(&request[4..20]);
        legacy.extend_from_slice(&[0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x1f, 0x90, 192, 0, 2, 1]);
        assert_eq!(parse_stun_response(&legacy, &id), Some("192.0.2.1:8080".parse().unwrap()));
        assert_eq!(socks_udp_payload(&[0, 0, 0, 1, 1, 2, 3, 4, 0, 80, 9, 9]), Some(&[9u8, 9][..]));
        assert_eq!(socks_udp_payload(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 80, 9]), None, "fragments are dropped");
    }

    #[test]
    fn stun_via_socks5_reads_the_mapped_address_through_the_relay() {
        let stun = spawn_stun("198.51.100.7:40000");
        let (socks, targets) = spawn_socks(SocksMode::Relay);
        // The first server never answers; the backup does.
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let servers = vec![dead.local_addr().unwrap().to_string(), stun.clone()];
        // The backup must be reachable even while both attempts at the first
        // server are unanswered. Each server has 800 ms, including a retry.
        let outcome = stun_via_socks5(socks, &servers, Duration::from_millis(1600), &AtomicBool::new(false));
        assert_eq!(outcome, StunOutcome::Mapped("198.51.100.7:40000".parse().unwrap()));
        let seen = targets.lock().unwrap().clone();
        assert_eq!(seen.first(), Some(&servers[0]));
        assert!(seen.contains(&stun), "{seen:?}");
        assert_eq!(judge_stun(&exit_sg(), &outcome).status, LeakStatus::Safe);

        let other = spawn_stun("203.0.113.50:1234");
        let exposed = stun_via_socks5(socks, &[other], Duration::from_secs(2), &AtomicBool::new(false));
        assert_eq!(judge_stun(&exit_sg(), &exposed).status, LeakStatus::Risk);
    }

    #[test]
    fn stun_via_socks5_treats_refused_or_silent_udp_as_blocked() {
        let stun = spawn_stun("198.51.100.7:40000");
        let (reject, _) = spawn_socks(SocksMode::Reject);
        assert_eq!(stun_via_socks5(reject, &[stun.clone()], Duration::from_secs(1), &AtomicBool::new(false)), StunOutcome::UdpRejected);
        let (silent, targets) = spawn_socks(SocksMode::Blackhole);
        let started = Instant::now();
        assert_eq!(stun_via_socks5(silent, &[stun.clone()], Duration::from_millis(700), &AtomicBool::new(false)), StunOutcome::NoResponse);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(targets.lock().unwrap().len() >= 2, "the request is retransmitted");
        // Nothing listening on the mixed port is a network failure, not "safe".
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert!(matches!(stun_via_socks5(closed, &[stun.clone()], Duration::from_secs(1), &AtomicBool::new(false)), StunOutcome::ProxyUnreachable(_)));
        assert_eq!(stun_via_socks5(silent, &[stun], Duration::from_secs(1), &AtomicBool::new(true)), StunOutcome::Cancelled);
    }

    #[test]
    fn stun_direct_reads_the_mapped_address() {
        let stun = spawn_stun("203.0.113.50:1234");
        assert_eq!(stun_direct(&[stun], Duration::from_secs(1), &AtomicBool::new(false)), StunOutcome::Mapped("203.0.113.50:1234".parse().unwrap()));
    }

    #[test]
    fn stun_that_cannot_be_sent_is_a_network_failure() {
        // The STUN host has no usable (IPv4) address: nothing was sent, so nothing is proven.
        let outcome = stun_direct(&["[::1]:3478".into()], Duration::from_millis(500), &AtomicBool::new(false));
        assert!(matches!(outcome, StunOutcome::SendFailed(_)), "{outcome:?}");
        assert_eq!(judge_stun(&exit_sg(), &outcome).status, LeakStatus::Incomplete);
        assert!(matches!(stun_direct(&[], Duration::from_millis(100), &AtomicBool::new(false)), StunOutcome::SendFailed(_)));
    }

    // --- end-to-end with local stubs ------------------------------------------

    const RESOLVERS_ISP: &str = r#"[{"ip":"198.51.100.7","country":"SG","asn":"DigitalOcean, LLC","type":"ip"},{"ip":"202.96.128.86","country":"CN","asn":"China Telecom","type":"dns"}]"#;
    const RESOLVERS_EXIT: &str = r#"[{"ip":"198.51.100.7","country":"SG","asn":"DigitalOcean, LLC","type":"ip"},{"ip":"198.51.100.53","country":"SG","asn":"DigitalOcean, LLC","type":"dns"}]"#;

    /// The bash.ws side through the proxy stub; the proxy has no IPv6 exit.
    fn spawn_dnsleak(resolvers: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
        spawn_dnsleak_with(move || resolvers)
    }

    /// Like [`spawn_dnsleak`], choosing the resolver rows when the result is read.
    fn spawn_dnsleak_with(resolvers: impl Fn() -> &'static str + Send + Sync + 'static) -> (String, Arc<Mutex<Vec<String>>>) {
        let (proxy, seen, _) = spawn_proxy(move |line| {
            let none = Duration::ZERO;
            if line.contains("bash.invalid/id ") {
                ("200 OK".into(), "abc123\n".into(), none)
            } else if line.contains("/dnsleak/test/abc123?json") {
                ("200 OK".into(), resolvers().into(), none)
            } else if line.contains(".abc123.bash.invalid/") {
                ("404 Not Found".into(), String::new(), none)
            } else {
                ("502 Bad Gateway".into(), String::new(), none)
            }
        });
        (proxy, seen)
    }

    /// A direct HTTP endpoint answering with `body` (or 500 when `None`).
    fn spawn_direct(body: Option<&'static str>) -> String {
        let direct = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/", direct.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for stream in direct.incoming() {
                let Ok(mut stream) = stream else { break };
                let _ = read_request_line(&mut stream);
                match body {
                    Some(body) => respond(&mut stream, "200 OK", body),
                    None => respond(&mut stream, "500 Internal Server Error", ""),
                }
            }
        });
        url
    }

    fn endpoints(ipv6_url: String, stun: Vec<String>) -> LeakEndpoints {
        LeakEndpoints {
            dnsleak_base: "http://bash.invalid".into(),
            dnsleak_domain: "bash.invalid".into(),
            dnsleak_direct_base: None,
            dnsleak_fallback_base: None,
            dnsleak_fallback_domain: None,
            prefer_ipleak: false,
            ipv4_url: None,
            ipv6_url,
            ipv6_route: || Ipv6Route::None,
            stun_servers: stun,
            timeouts: ProbeTimeouts { connect: Duration::from_secs(1), per_request: Duration::from_secs(2) },
            stun_timeout: Duration::from_millis(1500),
        }
    }

    fn input(proxy: String, socks: std::net::SocketAddr, platform: LeakPlatform) -> LeakTestInput {
        LeakTestInput {
            proxy_url: proxy,
            socks_addr: socks,
            exit: ExitSide { ips: vec!["198.51.100.7".into()], ..Default::default() },
            platform,
            dns_hijacked: false,
            webrtc_candidates: None,
        }
    }

    #[test]
    fn tunnel_platforms_measure_every_item_through_the_kernel() {
        let (proxy, seen) = spawn_dnsleak(RESOLVERS_ISP);
        let direct_url = spawn_direct(Some("2408:8000::1"));
        let (socks, targets) = spawn_socks(SocksMode::Relay);
        let stun = spawn_stun("198.51.100.7:40000");
        let resolved = Mutex::new(Vec::new());
        let input = input(proxy, socks, LeakPlatform::Tunnel);
        let report = leak_test_with(&input, &endpoints(direct_url.clone(), vec![stun.clone()]), &|hosts| resolved.lock().unwrap().extend(hosts), &AtomicBool::new(false));

        assert_eq!((report.dns.status, report.dns.reason), (LeakStatus::Risk, "dns_resolver_outside_exit"), "{:?}", report.dns);
        assert_eq!(values(&report.dns, EVIDENCE_RESOLVER), ["202.96.128.86"]);
        // Exit place came from the bash.ws `ip` row.
        assert_eq!(report.dns.evidence.iter().find(|e| e.kind == EVIDENCE_EXIT).unwrap().label.as_deref(), Some("SG · DigitalOcean, LLC"));
        assert_eq!((report.ipv6.status, report.ipv6.reason), (LeakStatus::Risk, "ipv6_bypasses_proxy"), "{:?}", report.ipv6);
        assert_eq!(values(&report.ipv6, EVIDENCE_IPV6_DEVICE), ["2408:8000::1"]);
        assert_eq!((report.webrtc.status, report.webrtc.reason), (LeakStatus::Safe, "webrtc_matches_exit"), "{:?}", report.webrtc);
        assert!(targets.lock().unwrap().contains(&stun));

        // The probe names went through the kernel and the system resolver,
        // which TUN dns-hijack / the VPN DNS capture like any other app's.
        let resolved = resolved.into_inner().unwrap();
        assert_eq!(resolved.len(), DNS_SYSTEM_PROBES);
        assert_eq!(resolved[0], format!("{}.abc123.bash.invalid", DNS_PROXIED_PROBES + 1));
        assert_eq!(values(&report.dns, EVIDENCE_FACT), [FACT_SYSTEM_RESOLVER]);
        let seen = seen.lock().unwrap();
        for n in 1..=DNS_PROXIED_PROBES {
            assert!(seen.iter().any(|line| line.starts_with(&format!("GET http://{n}.abc123.bash.invalid/ "))), "{n}: {seen:?}");
        }
        assert!(seen.iter().any(|line| line.starts_with("GET http://bash.invalid/dnsleak/test/abc123?json ")), "{seen:?}");
    }

    #[test]
    fn tunnel_detects_a_system_resolver_that_bypasses_dns_hijack() {
        // The kernel path is clean; only names the system resolver looks up
        // reach the ISP resolver (TUN with dns-hijack turned off).
        let leaked = Arc::new(AtomicBool::new(false));
        let flag = leaked.clone();
        let (proxy, _) = spawn_dnsleak_with(move || if flag.load(Ordering::SeqCst) { RESOLVERS_ISP } else { RESOLVERS_EXIT });
        let direct_url = spawn_direct(Some("198.51.100.7"));
        let (socks, _) = spawn_socks(SocksMode::Reject);
        let tunnel = input(proxy, socks, LeakPlatform::Tunnel);
        let hijack_off = |hosts: Vec<String>| {
            assert_eq!(hosts.len(), DNS_SYSTEM_PROBES);
            leaked.store(true, Ordering::SeqCst);
        };
        let report = leak_test_with(&tunnel, &endpoints(direct_url.clone(), vec![]), &hijack_off, &AtomicBool::new(false));
        assert_eq!((report.dns.status, report.dns.reason), (LeakStatus::Risk, "dns_resolver_outside_exit"), "{:?}", report.dns);
        assert_eq!(values(&report.dns, EVIDENCE_RESOLVER), ["202.96.128.86"]);
        assert_eq!(report.dns.suggestions, DNS_SUGGESTIONS);

        // With hijack on, the system resolver lookups stay inside the kernel.
        leaked.store(false, Ordering::SeqCst);
        let report = leak_test_with(&tunnel, &endpoints(direct_url, vec![]), &|_| {}, &AtomicBool::new(false));
        assert_eq!((report.dns.status, report.dns.reason), (LeakStatus::Safe, "dns_exit_side"));
    }

    #[test]
    fn the_local_network_seen_directly_marks_same_country_isp_resolvers() {
        // bash.ws reached directly reports the device's own network.
        const LOCAL: &str = r#"[{"ip":"203.0.113.20","country":"SG","asn":"Singtel","type":"ip"}]"#;
        const SAME_COUNTRY_ISP: &str = r#"[{"ip":"198.51.100.7","country":"SG","asn":"DigitalOcean, LLC","type":"ip"},{"ip":"203.0.113.53","country":"SG","asn":"Singtel Ltd","type":"dns"}]"#;
        let direct = TcpListener::bind("127.0.0.1:0").unwrap();
        let direct_base = format!("http://127.0.0.1:{}", direct.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for stream in direct.incoming() {
                let Ok(mut stream) = stream else { break };
                let line = read_request_line(&mut stream);
                if line.starts_with("GET /id ") {
                    respond(&mut stream, "200 OK", "local9");
                } else if line.starts_with("GET /dnsleak/test/local9?json ") {
                    respond(&mut stream, "200 OK", LOCAL);
                } else {
                    respond(&mut stream, "200 OK", "2408:8000::1");
                }
            }
        });
        let (proxy, _) = spawn_dnsleak(SAME_COUNTRY_ISP);
        let (socks, _) = spawn_socks(SocksMode::Reject);
        let mut ends = endpoints(format!("{direct_base}/ip"), vec![]);
        let android = input(proxy, socks, LeakPlatform::AppExcluded { routes_ipv6: true });
        let unaware = leak_test_with(&android, &ends, &|_| {}, &AtomicBool::new(false));
        assert_eq!(unaware.dns.status, LeakStatus::Safe, "same country only");
        ends.dnsleak_direct_base = Some(direct_base);
        let report = leak_test_with(&android, &ends, &|_| {}, &AtomicBool::new(false));
        assert_eq!((report.dns.status, values(&report.dns, EVIDENCE_RESOLVER)), (LeakStatus::Risk, vec!["203.0.113.53".to_string()]));
    }

    #[test]
    fn a_failed_direct_ipv6_request_is_safe_only_without_a_public_ipv6_route() {
        let (proxy, _) = spawn_dnsleak(RESOLVERS_EXIT);
        let (socks, _) = spawn_socks(SocksMode::Reject);
        // Nothing listens: a transport failure (status 0).
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let tunnel = input(proxy, socks, LeakPlatform::Tunnel);
        let mut ends = endpoints(format!("http://{dead}/"), vec![]);
        for route in [(|| Ipv6Route::None) as fn() -> Ipv6Route, || Ipv6Route::Internal] {
            ends.ipv6_route = route;
            let report = leak_test_with(&tunnel, &ends, &|_| {}, &AtomicBool::new(false));
            assert_eq!((report.ipv6.status, report.ipv6.reason), (LeakStatus::Safe, "ipv6_no_egress"));
        }
        // Native IPv6 exists, yet the request failed (timeout, DNS, outage).
        ends.ipv6_route = || Ipv6Route::Public;
        let report = leak_test_with(&tunnel, &ends, &|_| {}, &AtomicBool::new(false));
        assert_eq!((report.ipv6.status, report.ipv6.reason), (LeakStatus::Incomplete, "request_failed"));
        // The routing-table check itself never panics or sends traffic.
        let _ = ipv6_route();
    }

    #[test]
    fn exit_side_resolvers_and_captured_ipv6_are_safe_on_android() {
        let (proxy, _) = spawn_dnsleak(RESOLVERS_EXIT);
        let direct_url = spawn_direct(Some("2408:8000::1"));
        let (socks, _) = spawn_socks(SocksMode::Reject);
        let stun = spawn_stun("198.51.100.7:40000");
        let routed = input(proxy.clone(), socks, LeakPlatform::AppExcluded { routes_ipv6: true });
        let report = leak_test_with(&routed, &endpoints(direct_url.clone(), vec![stun.clone()]), &|_| panic!("no system resolver"), &AtomicBool::new(false));
        assert_eq!((report.dns.status, report.dns.reason), (LeakStatus::Safe, "dns_exit_side"));
        assert_eq!((report.ipv6.status, report.ipv6.reason), (LeakStatus::Safe, "ipv6_captured"));
        assert_eq!((report.webrtc.status, report.webrtc.reason), (LeakStatus::Incomplete, "webrtc_udp_rejected"));

        let skipped = input(proxy, socks, LeakPlatform::AppExcluded { routes_ipv6: false });
        let report = leak_test_with(&skipped, &endpoints(direct_url, vec![stun]), &|_| {}, &AtomicBool::new(false));
        assert_eq!((report.ipv6.status, report.ipv6.reason), (LeakStatus::Risk, "ipv6_not_captured"));
        assert_eq!(values(&report.ipv6, EVIDENCE_IPV6_DEVICE), ["2408:8000::1"]);
    }

    #[test]
    fn system_proxy_also_checks_the_system_resolver_and_webview_candidates() {
        let (proxy, _) = spawn_dnsleak(RESOLVERS_EXIT);
        let direct_url = spawn_direct(Some("2408:8000::1"));
        let (socks, targets) = spawn_socks(SocksMode::Relay);
        let resolved = Mutex::new(Vec::new());
        let mut desktop = input(proxy.clone(), socks, LeakPlatform::SystemProxy);
        desktop.webrtc_candidates = Some(vec!["8.8.4.4".into()]);
        let report = leak_test_with(&desktop, &endpoints(direct_url.clone(), vec![]), &|hosts| resolved.lock().unwrap().extend(hosts), &AtomicBool::new(false));
        let resolved = resolved.into_inner().unwrap();
        assert_eq!(resolved.len(), DNS_SYSTEM_PROBES);
        assert_eq!(resolved[0], format!("{}.abc123.bash.invalid", DNS_PROXIED_PROBES + 1));
        assert_eq!(values(&report.dns, EVIDENCE_FACT), [FACT_SYSTEM_RESOLVER]);
        assert_eq!((report.webrtc.status, values(&report.webrtc, EVIDENCE_WEBRTC_CANDIDATE)), (LeakStatus::Risk, vec!["8.8.4.4".to_string()]));
        assert!(targets.lock().unwrap().is_empty(), "system proxy WebRTC does not use SOCKS5");

        // Without WebView WebRTC the browser path is measured with a direct STUN.
        desktop.webrtc_candidates = None;
        let stun = spawn_stun("203.0.113.50:1234");
        let report = leak_test_with(&desktop, &endpoints(direct_url, vec![stun]), &|_| {}, &AtomicBool::new(false));
        assert_eq!((report.webrtc.status, values(&report.webrtc, EVIDENCE_STUN_MAPPED)), (LeakStatus::Risk, vec!["203.0.113.50".to_string()]));
    }

    #[test]
    fn network_failures_are_incomplete_and_cancel_stops_the_run() {
        // Neither the proxy nor the mixed port answers.
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let direct_url = spawn_direct(None);
        let stun = spawn_stun("198.51.100.7:40000");
        let failing = input(format!("http://{dead}"), dead, LeakPlatform::Tunnel);
        let report = leak_test_with(&failing, &endpoints(direct_url.clone(), vec![stun.clone()]), &|_| {}, &AtomicBool::new(false));
        for check in [&report.dns, &report.ipv6, &report.webrtc] {
            assert_eq!((check.status, check.reason), (LeakStatus::Incomplete, "request_failed"), "{check:?}");
        }

        let (proxy, seen) = spawn_dnsleak(RESOLVERS_EXIT);
        let cancelled = leak_test_with(&input(proxy, dead, LeakPlatform::Tunnel), &endpoints(direct_url, vec![stun]), &|_| {}, &AtomicBool::new(true));
        for check in [&cancelled.dns, &cancelled.ipv6, &cancelled.webrtc] {
            assert_eq!((check.status, check.reason), (LeakStatus::Incomplete, REASON_CANCELLED));
        }
        std::thread::sleep(Duration::from_millis(50));
        assert!(seen.lock().unwrap().is_empty(), "a cancelled run sends nothing");
    }

    #[test]
    fn service_probe_streams_items_progressively_and_preserves_order() {
        let (proxy, _, _) = spawn_proxy(|line| {
            if line.contains("slow.invalid") {
                ("200 OK".into(), "ok:US".into(), Duration::from_millis(180))
            } else {
                ("200 OK".into(), "ok:JP".into(), Duration::from_millis(10))
            }
        });
        static SLOW: &[&str] = &["http://slow.invalid/a"];
        static FAST: &[&str] = &["http://fast.invalid/a"];
        let services = vec![fake_service("slow", SLOW), fake_service("fast", FAST)];
        let streamed: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let results = run_service_probe_streaming(
            &proxy,
            &services,
            &AtomicBool::new(false),
            ProbeTimeouts::default(),
            &|item| streamed.lock().unwrap().push(item.id.clone()),
        )
        .unwrap();
        assert_eq!(results.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["slow", "fast"]);
        assert_eq!(*streamed.lock().unwrap(), vec!["fast".to_string(), "slow".to_string()]);
    }

    #[test]
    fn leak_test_records_elapsed_ms_and_streams_each_phase_in_order() {
        let (proxy, _) = spawn_dnsleak(RESOLVERS_EXIT);
        let direct_url = spawn_direct(Some("2408:8000::1"));
        let (socks, _) = spawn_socks(SocksMode::Relay);
        let stun = spawn_stun("198.51.100.7:40000");
        let phases: Mutex<Vec<(LeakTestPhase, LeakStatus, Option<u64>)>> = Mutex::new(Vec::new());
        let report = leak_test_streaming(
            &input(proxy, socks, LeakPlatform::Tunnel),
            &endpoints(direct_url, vec![stun]),
            &|_| {},
            &AtomicBool::new(false),
            &|phase, check| phases.lock().unwrap().push((phase, check.status, check.elapsed_ms)),
        );
        assert!(report.dns.elapsed_ms.is_some());
        assert!(report.ipv6.elapsed_ms.is_some());
        assert!(report.webrtc.elapsed_ms.is_some());
        let seen = phases.into_inner().unwrap();
        assert_eq!(
            seen.iter().map(|(phase, status, _)| (*phase, *status)).collect::<Vec<_>>(),
            vec![
                (LeakTestPhase::Dns, LeakStatus::Safe),
                (LeakTestPhase::Ipv6, LeakStatus::Risk),
                (LeakTestPhase::Webrtc, LeakStatus::Safe),
            ]
        );
        assert!(seen.iter().all(|(_, _, elapsed)| elapsed.is_some()));
    }

    #[test]
    fn leak_test_cancel_mid_run_preserves_completed_phases() {
        // Cancel right after DNS finishes: DNS stays intact while IPv6 and WebRTC are marked cancelled.
        let (proxy, _) = spawn_dnsleak(RESOLVERS_EXIT);
        let direct_url = spawn_direct(Some("2408:8000::1"));
        let (socks, targets) = spawn_socks(SocksMode::Relay);
        let stun = spawn_stun("198.51.100.7:40000");
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_on_dns = cancel.clone();
        let phases: Mutex<Vec<(LeakTestPhase, LeakStatus, &'static str)>> = Mutex::new(Vec::new());
        let report = leak_test_streaming(
            &input(proxy.clone(), socks, LeakPlatform::Tunnel),
            &endpoints(direct_url.clone(), vec![stun.clone()]),
            &|_| {},
            &cancel,
            &|phase, check| {
                phases.lock().unwrap().push((phase, check.status, check.reason));
                if phase == LeakTestPhase::Dns {
                    cancel_on_dns.store(true, Ordering::SeqCst);
                }
            },
        );
        assert_eq!((report.dns.status, report.dns.reason), (LeakStatus::Safe, "dns_exit_side"));
        assert!(report.dns.elapsed_ms.is_some());
        assert_eq!((report.ipv6.status, report.ipv6.reason), (LeakStatus::Incomplete, REASON_CANCELLED));
        assert_eq!((report.webrtc.status, report.webrtc.reason), (LeakStatus::Incomplete, REASON_CANCELLED));
        assert!(targets.lock().unwrap().is_empty(), "cancelled before WebRTC: STUN not sent");
        assert_eq!(
            *phases.lock().unwrap(),
            vec![
                (LeakTestPhase::Dns, LeakStatus::Safe, "dns_exit_side"),
                (LeakTestPhase::Ipv6, LeakStatus::Incomplete, REASON_CANCELLED),
                (LeakTestPhase::Webrtc, LeakStatus::Incomplete, REASON_CANCELLED),
            ]
        );

        // Cancel right after IPv6 finishes: DNS and IPv6 stay intact while only WebRTC is cancelled.
        let cancel2 = Arc::new(AtomicBool::new(false));
        let cancel_on_ipv6 = cancel2.clone();
        let report2 = leak_test_streaming(
            &input(proxy, socks, LeakPlatform::Tunnel),
            &endpoints(direct_url, vec![stun]),
            &|_| {},
            &cancel2,
            &|phase, _| {
                if phase == LeakTestPhase::Ipv6 {
                    cancel_on_ipv6.store(true, Ordering::SeqCst);
                }
            },
        );
        assert_eq!((report2.dns.status, report2.dns.reason), (LeakStatus::Safe, "dns_exit_side"));
        assert_eq!((report2.ipv6.status, report2.ipv6.reason), (LeakStatus::Risk, "ipv6_bypasses_proxy"));
        assert!(report2.ipv6.elapsed_ms.is_some());
        assert_eq!((report2.webrtc.status, report2.webrtc.reason), (LeakStatus::Incomplete, REASON_CANCELLED));
    }

    #[test]
    fn streaming_events_serialize_with_optional_run_id_and_elapsed_ms() {
        let probe_ev = ServiceProbeItemEvent {
            run_id: Some(7),
            node: Some("JP 01".into()),
            result: ServiceProbeResult {
                id: "chatgpt".into(),
                name: "ChatGPT".into(),
                verdict: ProbeVerdict::available(Some("JP".into())),
                elapsed_ms: 145,
            },
        };
        assert_eq!(
            serde_json::to_value(&probe_ev).unwrap(),
            serde_json::json!({
                "run_id": 7,
                "node": "JP 01",
                "result": {
                    "id": "chatgpt",
                    "name": "ChatGPT",
                    "status": "available",
                    "region": "JP",
                    "elapsed_ms": 145
                }
            })
        );
        let check = judge_stun(&exit_sg(), &StunOutcome::Mapped("198.51.100.7:1".parse().unwrap())).with_elapsed(88);
        let leak_ev = LeakTestItemEvent {
            run_id: Some(9),
            phase: LeakTestPhase::Webrtc,
            exit_ip: None,
            check: Some(check),
        };
        let value = serde_json::to_value(&leak_ev).unwrap();
        assert_eq!(value["run_id"], 9);
        assert_eq!(value["phase"], "webrtc");
        assert!(value.get("exit_ip").is_none());
        assert_eq!(value["check"]["elapsed_ms"], 88);
    }

    #[test]
    fn upgraded_detectors_handle_cloudflare_fallbacks_spotify_tiktok_and_disney() {
        // Cloudflare challenge helper
        let cf_hdr = ProbeResponse::new(403, "https://claude.ai/", &[("cf-mitigated", "challenge")], "");
        assert!(is_cloudflare_challenge(&cf_hdr));
        assert!(is_cloudflare_challenge(&ProbeResponse::new(403, "https://x/", &[], "<title>Just a moment...</title>")));

        // ChatGPT web_only on cf_details (1)/(2) & challenge_required when no region
        let trace_us = ProbeResponse::new(200, "https://chatgpt.com/cdn-cgi/trace", &[], "loc=US\n");
        let app_web_only = ProbeResponse::new(403, "https://ios.chat.openai.com/", &[], r#"{"cf_details":"Something went wrong (1)"}"#);
        assert_eq!(classify("chatgpt", &[trace_us, app_web_only]), ProbeVerdict::restricted("web_only", Some("US".into())));
        assert_eq!(
            classify("chatgpt", &[ProbeResponse::new(200, "", &[], "fl=1"), cf_hdr.clone()]),
            ProbeVerdict::failed("challenge_required")
        );

        // Claude Cloudflare Turnstile challenge -> Anthropic API fallback
        let claude_trace_jp = ProbeResponse::new(200, "https://claude.ai/cdn-cgi/trace", &[], "loc=JP\n");
        let claude_api_401 = ProbeResponse::new(401, "https://api.anthropic.com/v1/messages", &[], r#"{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}"#);
        assert_eq!(
            classify("claude", &[claude_trace_jp.clone(), cf_hdr.clone(), claude_api_401]),
            ProbeVerdict::available(Some("JP".into()))
        );
        let claude_api_403 = ProbeResponse::new(403, "https://api.anthropic.com/v1/messages", &[], r#"{"error":{"type":"request_not_allowed","message":"not available in your country"}}"#);
        assert_eq!(
            classify("claude", &[claude_trace_jp, cf_hdr.clone(), claude_api_403]),
            ProbeVerdict::unavailable("unsupported_region", Some("JP".into()))
        );
        let claude_trace_hk = ProbeResponse::new(200, "https://claude.ai/cdn-cgi/trace", &[], "loc=HK\n");
        assert_eq!(
            classify("claude", &[claude_trace_hk, cf_hdr]),
            ProbeVerdict::unavailable("unsupported_region", Some("HK".into()))
        );

        // Spotify open.spotify.com + /tw/signup fallback
        assert_eq!(
            one("spotify", 200, "https://open.spotify.com/", r#"<html>"geoCountry":"JP" Spotify</html>"#),
            ProbeVerdict::available(Some("JP".into()))
        );
        assert_eq!(
            classify(
                "spotify",
                &[
                    ProbeResponse::new(200, "https://open.spotify.com/", &[], "<html>Spotify Web Player</html>"),
                    ProbeResponse::new(200, "https://www.spotify.com/tw/signup", &[], r#"{"market":"US","is_country_launched":true}"#),
                ],
            ),
            ProbeVerdict::available(Some("US".into()))
        );
        assert_eq!(
            one("spotify", 200, "https://www.spotify.com/not-available/", "<html></html>"),
            ProbeVerdict::unavailable("unsupported_region", None)
        );
        assert_eq!(
            one("spotify", 200, "https://open.spotify.com/", r#"{"is_country_launched":false,"country":"CN"}"#),
            ProbeVerdict::unavailable("unsupported_region", Some("CN".into()))
        );

        // TikTok store_region POST + SPA shell ignoring i18n denial string
        assert_eq!(
            classify(
                "tiktok",
                &[ProbeResponse::new(200, "https://www.tiktok.com/passport/web/store_region/", &[], r#"{"data":{"store_region":"jp"}}"#)],
            ),
            ProbeVerdict::available(Some("JP".into()))
        );
        assert_eq!(
            classify(
                "tiktok",
                &[ProbeResponse::new(200, "https://www.tiktok.com/passport/web/store_region/", &[], r#"{"data":{"store_region":"hk"}}"#)],
            ),
            ProbeVerdict::unavailable("unsupported_region", Some("HK".into()))
        );
        let spa_html = r#"<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__">{"region":"US","acct_geo_block_restriction_error_desc":"Not available in your country or region."}</script>"#;
        assert_eq!(
            classify(
                "tiktok",
                &[
                    ProbeResponse::new(200, "https://www.tiktok.com/passport/web/store_region/", &[], "{}"),
                    ProbeResponse::new(200, "https://www.tiktok.com/", &[], spa_html),
                ],
            ),
            ProbeVerdict::available(Some("US".into()))
        );
        assert_eq!(
            one("tiktok", 200, "https://www.tiktok.com/about", "").status,
            ProbeStatus::Unavailable
        );

        // Disney+ inServiceArea / hasContent / availableLocales / /home fallback
        assert_eq!(
            one("disney_plus", 200, "https://www.disneyplus.com/", r#"{"inServiceArea":false,"countryCode":"CN"}"#),
            ProbeVerdict::unavailable("unsupported_region", Some("CN".into()))
        );
        assert_eq!(
            classify(
                "disney_plus",
                &[
                    ProbeResponse::new(502, "https://www.disneyplus.com/", &[], ""),
                    ProbeResponse::new(200, "https://www.disneyplus.com/home", &[], r#"{"availableLocales":["en-JP"],"disneyplus":true}"#),
                ],
            ),
            ProbeVerdict::available(Some("JP".into()))
        );

        // YouTube Premium modern markers + sorry challenge
        assert_eq!(
            one("youtube_premium", 200, "https://www.youtube.com/premium", r#"<title>YouTube Premium</title>"INNERTUBE_CONTEXT_GL":"SG""#),
            ProbeVerdict::available(Some("SG".into()))
        );
        assert_eq!(
            one("youtube_premium", 200, "https://www.google.com/sorry/index", "captcha"),
            ProbeVerdict::failed("challenge_required")
        );
    }

    #[test]
    fn dns_leak_falls_back_to_ipleak_when_bash_ws_fails_or_returns_no_resolvers() {
        let (proxy, seen, _) = spawn_proxy(|line| {
            let none = Duration::ZERO;
            if line.contains("bash.invalid") {
                ("502 Bad Gateway".into(), String::new(), none)
            } else if line.contains("/dnsdetection/") {
                ("200 OK".into(), r#"{"ip":{"202.96.128.86":2,"198.51.100.53":1}}"#.into(), none)
            } else if line.contains("/json/202.96.128.86") {
                ("200 OK".into(), r#"{"ip":"202.96.128.86","country_code":"CN","as_number":4134,"isp_name":"China Telecom"}"#.into(), none)
            } else if line.contains("/json/198.51.100.53") {
                ("200 OK".into(), r#"{"ip":"198.51.100.53","country_code":"SG","as_number":14061,"isp_name":"DigitalOcean"}"#.into(), none)
            } else if line.contains("/json/") {
                ("200 OK".into(), r#"{"ip":"198.51.100.7","country_code":"SG","as_number":14061,"isp_name":"DigitalOcean"}"#.into(), none)
            } else {
                ("502 Bad Gateway".into(), String::new(), none)
            }
        });
        let direct_url = spawn_direct(Some("2408:8000::1"));
        let (socks, _) = spawn_socks(SocksMode::Reject);
        let mut ends = endpoints(direct_url, vec![]);
        ends.dnsleak_fallback_base = Some("http://ipleak.invalid".into());
        ends.dnsleak_fallback_domain = Some("ipleak.invalid".into());
        let resolved = Mutex::new(Vec::new());
        let report = leak_test_with(
            &input(proxy, socks, LeakPlatform::Tunnel),
            &ends,
            &|hosts| resolved.lock().unwrap().extend(hosts),
            &AtomicBool::new(false),
        );
        assert_eq!((report.dns.status, report.dns.reason), (LeakStatus::Risk, "dns_resolver_outside_exit"), "{:?}", report.dns);
        assert_eq!(values(&report.dns, EVIDENCE_RESOLVER), ["202.96.128.86"]);
        assert_eq!(values(&report.dns, EVIDENCE_FACT), [FACT_SYSTEM_RESOLVER]);
        assert_eq!(resolved.into_inner().unwrap().len(), 2, "system resolver probed via ipleak fallback");
        let seen = seen.lock().unwrap();
        assert!(seen.iter().any(|line| line.contains(".ipleak.invalid/dnsdetection/")), "{seen:?}");
        assert!(seen.iter().any(|line| line.contains("ipleak.invalid/json/202.96.128.86")), "{seen:?}");
    }

    #[test]
    fn dns_leak_retries_transient_bash_ws_id_failure() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        let (proxy, _, _) = spawn_proxy(move |line| {
            let none = Duration::ZERO;
            if line.contains("bash.invalid/id ") {
                if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    ("502 Bad Gateway".into(), String::new(), none)
                } else {
                    ("200 OK".into(), "retry1\n".into(), none)
                }
            } else if line.contains("/dnsleak/test/retry1?json") {
                ("200 OK".into(), RESOLVERS_EXIT.into(), none)
            } else if line.contains(".retry1.bash.invalid/") {
                ("404 Not Found".into(), String::new(), none)
            } else {
                ("502 Bad Gateway".into(), String::new(), none)
            }
        });
        let direct_url = spawn_direct(None);
        let (socks, _) = spawn_socks(SocksMode::Reject);
        let report = leak_test_with(&input(proxy, socks, LeakPlatform::Tunnel), &endpoints(direct_url, vec![]), &|_| {}, &AtomicBool::new(false));
        assert_eq!((report.dns.status, report.dns.reason), (LeakStatus::Safe, "dns_exit_side"));
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn prefer_ipleak_skips_bash_ws_and_dual_stack_ipv4_matches_webrtc_stun() {
        let (proxy, seen, _) = spawn_proxy(|line| {
            let none = Duration::ZERO;
            if line.contains("/dnsdetection/") {
                ("200 OK".into(), r#"{"ip":{"198.51.100.53":2}}"#.into(), none)
            } else if line.contains("/json/198.51.100.53") {
                ("200 OK".into(), r#"{"ip":"198.51.100.53","country_code":"HK","as_number":38136,"isp_name":"Akari Networks"}"#.into(), none)
            } else if line.contains("api4.invalid") {
                ("200 OK".into(), "103.100.176.124".into(), none)
            } else if line.contains("127.0.0.1") {
                ("200 OK".into(), "2407:cdc0:b027::270".into(), none)
            } else {
                ("502 Bad Gateway".into(), String::new(), none)
            }
        });
        let direct_url = spawn_direct(Some("240e:359:511::1"));
        let (socks, _) = spawn_socks(SocksMode::Relay);
        // STUN over IPv4 maps to the proxy's IPv4 exit, while initial exit only had IPv6.
        let stun = spawn_stun("103.100.176.124:41234");
        let mut ends = endpoints(direct_url, vec![stun]);
        ends.prefer_ipleak = true;
        ends.dnsleak_fallback_base = Some("http://ipleak.invalid".into());
        ends.dnsleak_fallback_domain = Some("ipleak.invalid".into());
        ends.ipv4_url = Some("http://api4.invalid/".into());
        let mut inp = input(proxy, socks, LeakPlatform::AppExcluded { routes_ipv6: true });
        inp.exit = ExitSide {
            ips: vec!["2407:cdc0:b027::270".into()],
            country_code: Some("HK".into()),
            network: Some("AS38136 Akari Networks".into()),
        };
        let report = leak_test_with(&inp, &ends, &|_| {}, &AtomicBool::new(false));
        assert_eq!((report.dns.status, report.dns.reason), (LeakStatus::Safe, "dns_exit_side"), "{:?}", report.dns);
        assert_eq!((report.webrtc.status, report.webrtc.reason), (LeakStatus::Safe, "webrtc_matches_exit"), "{:?}", report.webrtc);
        let seen = seen.lock().unwrap();
        assert!(!seen.iter().any(|line| line.contains("bash.invalid")), "should not touch bash.ws when ipleak succeeds: {seen:?}");
    }

    #[test]
    fn prefer_ipleak_falls_back_to_bash_ws_when_ipleak_fails() {
        let (proxy, seen, _) = spawn_proxy(|line| {
            let none = Duration::ZERO;
            if line.contains("ipleak.invalid") {
                ("502 Bad Gateway".into(), String::new(), none)
            } else if line.contains("bash.invalid/id ") {
                ("200 OK".into(), "fb123\n".into(), none)
            } else if line.contains("/dnsleak/test/fb123?json") {
                ("200 OK".into(), RESOLVERS_EXIT.into(), none)
            } else if line.contains(".fb123.bash.invalid/") {
                ("404 Not Found".into(), String::new(), none)
            } else {
                ("502 Bad Gateway".into(), String::new(), none)
            }
        });
        let direct_url = spawn_direct(None);
        let (socks, _) = spawn_socks(SocksMode::Reject);
        let mut ends = endpoints(direct_url, vec![]);
        ends.prefer_ipleak = true;
        ends.dnsleak_fallback_base = Some("http://ipleak.invalid".into());
        ends.dnsleak_fallback_domain = Some("ipleak.invalid".into());
        let report = leak_test_with(&input(proxy, socks, LeakPlatform::Tunnel), &ends, &|_| {}, &AtomicBool::new(false));
        assert_eq!((report.dns.status, report.dns.reason), (LeakStatus::Safe, "dns_exit_side"), "{:?}", report.dns);
        let seen = seen.lock().unwrap();
        assert!(seen.iter().any(|line| line.contains("bash.invalid/id")), "should fall back to bash.ws: {seen:?}");
    }

    // --- multi-slot probe pool & group concurrency -------------------------

    #[test]
    fn probe_slot_pool_supports_three_slots_single_slot_fallback_and_cancel() {
        let pool = ProbeSlotPool::new();
        let slots = vec![
            ProbeSlot { group: "BILLOW-PROBE".into(), port: 20001 },
            ProbeSlot { group: "BILLOW-PROBE-2".into(), port: 20002 },
            ProbeSlot { group: "BILLOW-PROBE-3".into(), port: 20003 },
        ];
        let cancel = AtomicBool::new(false);
        assert!(pool.acquire(&[], &cancel).is_err());

        let l1 = pool.acquire(&slots, &cancel).unwrap();
        let l2 = pool.acquire(&slots, &cancel).unwrap();
        let l3 = pool.acquire(&slots, &cancel).unwrap();
        assert_eq!(l1.slot().group, "BILLOW-PROBE");
        assert_eq!(l2.slot().group, "BILLOW-PROBE-2");
        assert_eq!(l3.slot().group, "BILLOW-PROBE-3");
        assert!(pool.try_acquire(&slots).is_none());

        // Waiting thread unblocks as soon as cancel is set.
        let wait_cancel = Arc::new(AtomicBool::new(false));
        let wait_cancel_bg = Arc::clone(&wait_cancel);
        std::thread::scope(|scope| {
            let h = scope.spawn(|| pool.acquire(&slots, &wait_cancel));
            std::thread::sleep(Duration::from_millis(40));
            wait_cancel_bg.store(true, Ordering::SeqCst);
            let err = h.join().unwrap().err().unwrap();
            assert_eq!(err, REASON_CANCELLED);
        });

        // Dropping one lease frees that exact slot for immediate re-acquire.
        drop(l2);
        let reacquired = pool.try_acquire(&slots).expect("slot 2 should be free");
        assert_eq!(reacquired.slot().group, "BILLOW-PROBE-2");
        drop(l1);
        drop(l3);
        drop(reacquired);

        // Single-slot degradation works cleanly.
        let single = vec![ProbeSlot { group: "BILLOW-PROBE".into(), port: 20001 }];
        let s1 = pool.acquire(&single, &cancel).unwrap();
        assert!(pool.try_acquire(&single).is_none());
        drop(s1);
        let s2 = pool.acquire(&single, &cancel).unwrap();
        assert_eq!(s2.slot().group, "BILLOW-PROBE");
    }

    fn spawn_controller_server() -> (crate::nodes::ControllerEndpoint, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let seen = Arc::clone(&seen_bg);
                std::thread::spawn(move || {
                    let line = read_request_line(&mut stream);
                    seen.lock().unwrap().push(line);
                    respond(&mut stream, "204 No Content", "");
                });
            }
        });
        (
            crate::nodes::ControllerEndpoint {
                host: "127.0.0.1".into(),
                port,
                secret: "test".into(),
            },
            seen,
        )
    }

    #[test]
    fn group_service_probe_runs_concurrently_across_three_slots_without_touching_user_groups() {
        let (endpoint, controller_seen) = spawn_controller_server();
        let active_total = Arc::new(AtomicUsize::new(0));
        let peak_total = Arc::new(AtomicUsize::new(0));
        let mut slots = Vec::new();
        for idx in 0..3 {
            let active = Arc::clone(&active_total);
            let peak = Arc::clone(&peak_total);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { break };
                    let active = Arc::clone(&active);
                    let peak = Arc::clone(&peak);
                    std::thread::spawn(move || {
                        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        let _ = read_request_line(&mut stream);
                        std::thread::sleep(Duration::from_millis(80));
                        active.fetch_sub(1, Ordering::SeqCst);
                        respond(&mut stream, "200 OK", "ok:JP");
                    });
                }
            });
            slots.push(ProbeSlot {
                group: crate::nodes::probe_group_name(idx),
                port,
            });
        }

        static URLS: &[&str] = &["http://ok.invalid/check"];
        let services = vec![fake_service("svc1", URLS)];
        let nodes: Vec<String> = (1..=6).map(|i| format!("Node-{i}")).collect();
        let pool = ProbeSlotPool::new();
        let cancel = AtomicBool::new(false);
        let streamed: Mutex<Vec<String>> = Mutex::new(Vec::new());

        let results = run_group_service_probe_streaming(
            &pool,
            &endpoint,
            &slots,
            &nodes,
            &services,
            &cancel,
            ProbeTimeouts::default(),
            &|node, _| streamed.lock().unwrap().push(node.to_string()),
        )
        .unwrap();

        assert_eq!(results.len(), 6);
        assert_eq!(
            results.iter().map(|r| r.node.clone()).collect::<Vec<_>>(),
            nodes
        );
        for item in &results {
            assert!(item.error.is_none(), "{:?}", item.error);
            assert_eq!(item.results.len(), 1);
            assert_eq!(item.results[0].verdict, ProbeVerdict::available(Some("JP".into())));
        }
        assert_eq!(streamed.lock().unwrap().len(), 6);
        assert!(
            peak_total.load(Ordering::SeqCst) >= 2,
            "3-slot group probe should overlap multiple nodes concurrently"
        );

        {
            let puts = controller_seen.lock().unwrap();
            assert_eq!(puts.len(), 6);
            assert!(
                puts.iter().all(|line| line.starts_with("PUT /proxies/BILLOW-PROBE")),
                "must only ever write BILLOW-PROBE* groups: {puts:?}"
            );
        }

        // Single-slot degradation completes all nodes cleanly.
        let single_results = run_group_service_probe_streaming(
            &pool,
            &endpoint,
            &slots[..1],
            &nodes[..2],
            &services,
            &cancel,
            ProbeTimeouts::default(),
            &|_, _| {},
        )
        .unwrap();
        assert_eq!(single_results.len(), 2);
        assert!(single_results.iter().all(|r| r.error.is_none()));

        // Pre-cancelled run marks nodes cancelled without touching controller.
        let before_puts = controller_seen.lock().unwrap().len();
        let cancelled = AtomicBool::new(true);
        let cancel_results = run_group_service_probe_streaming(
            &pool,
            &endpoint,
            &slots,
            &nodes[..3],
            &services,
            &cancelled,
            ProbeTimeouts::default(),
            &|_, _| {},
        )
        .unwrap();
        assert!(cancel_results
            .iter()
            .all(|r| r.error.as_deref() == Some(REASON_CANCELLED)));
        assert_eq!(controller_seen.lock().unwrap().len(), before_puts);
    }

    // --- bandwidth speed test ----------------------------------------------

    #[test]
    fn bandwidth_url_validation_accepts_public_https_and_rejects_unsafe_targets() {
        for source in BANDWIDTH_SOURCES {
            assert!(
                validate_bandwidth_url(source.url).is_ok(),
                "built-in source {} must validate",
                source.id
            );
            let config = BandwidthTestConfig::for_source(Some(source.id), None, false).unwrap();
            assert_eq!(config.url, source.url);
            assert_eq!(config.upload_url.as_deref(), source.upload_url);
            assert!(config.validated().is_ok());
            let download_only = BandwidthTestConfig::for_source(Some(source.id), None, true).unwrap();
            assert_eq!(download_only.upload_url, None);
            assert_eq!(download_only.latency_url.as_deref(), source.latency_url);
        }
        assert_eq!(
            BandwidthTestConfig::for_source(None, None, false).unwrap().url,
            BANDWIDTH_SOURCES[0].url
        );
        assert!(BandwidthTestConfig::for_source(Some("unknown-source"), None, false).is_err());
        let custom = BandwidthTestConfig::for_source(
            Some("cloudflare"),
            Some("https://speed.example.com/10mb.bin?key=1"),
            false,
        )
        .unwrap();
        assert_eq!(custom.url, "https://speed.example.com/10mb.bin?key=1");
        assert_eq!((custom.sized_download, custom.upload_url, custom.latency_url), (false, None, None));

        for valid in [
            "https://speed.cloudflare.com/__down?bytes=1048576",
            "HTTPS://example.com:8443/path/file.bin",
            "https://1.1.1.1/test.bin",
            "https://[2606:4700:4700::1111]/test.bin",
            "https://[::ffff:1.1.1.1]/test.bin",
            "https://speed.xn--fiqs8s/test.bin",
        ] {
            assert!(validate_bandwidth_url(valid).is_ok(), "should accept {valid}");
        }

        for invalid in [
            "",
            "   ",
            "http://speed.cloudflare.com/file.bin",
            "ftp://example.com/file.bin",
            "file:///etc/passwd",
            "https://user:pass@example.com/file.bin",
            "https://localhost/file.bin",
            "https://sub.localhost/file.bin",
            "https://printer.local/file.bin",
            "https://host.localdomain/file.bin",
            "https://router.home.arpa/file.bin",
            "https://127.0.0.1/file.bin",
            "https://127.1/file.bin",
            "https://127.0.1/file.bin",
            "https://0177.0.0.1/file.bin",
            "https://0x7f.0.0.1/file.bin",
            "https://0x7f.0x0.0x0.0x1/file.bin",
            "https://127.0.0.0x1/file.bin",
            "https://0.0.0.1/file.bin",
            "https://224.0.0.1/file.bin",
            "https://240.0.0.1/file.bin",
            "https://10.0.0.1/file.bin",
            "https://192.168.1.1/file.bin",
            "https://198.18.0.1/file.bin",
            "https://[::1]/file.bin",
            "https://[fc00::1]/file.bin",
            "https://[ff02::1]/file.bin",
            "https://[::ffff:127.0.0.1]/file.bin",
            "https://[::ffff:7f00:1]/file.bin",
            "https://[::ffff:169.254.169.254]/file.bin",
            "https://[::ffff:10.0.0.1]/file.bin",
            "https://[::ffff:192.168.1.1]/file.bin",
            "https://[::ffff:198.18.0.1]/file.bin",
            "https://[::127.0.0.1]/file.bin",
            "https://[::ffff:0:127.0.0.1]/file.bin",
            "https://[64:ff9b::127.0.0.1]/file.bin",
            "https://[example.com]/file.bin",
            "https://127.0.0.1\\@example.com/file.bin",
            "https://intranet/file.bin",
            "https://example.com:0/file.bin",
            "https://example.com/has space",
        ] {
            assert!(
                validate_bandwidth_url(invalid).is_err(),
                "should reject {invalid}"
            );
        }

        // Redirect Location resolution & safety re-validation.
        let base = "https://speed.example.com:8443/a/b/file.bin?x=1";
        assert_eq!(
            resolve_redirect_url(base, "/cdn/big.bin?k=2").unwrap(),
            "https://speed.example.com:8443/cdn/big.bin?k=2"
        );
        assert_eq!(
            resolve_redirect_url(base, "../c/big.bin").unwrap(),
            "https://speed.example.com:8443/a/c/big.bin"
        );
        assert_eq!(
            resolve_redirect_url(base, "?bytes=1024").unwrap(),
            "https://speed.example.com:8443/a/b/file.bin?bytes=1024"
        );
        assert_eq!(
            resolve_redirect_url(base, "//cdn.example.com/big.bin").unwrap(),
            "https://cdn.example.com/big.bin"
        );
        assert_eq!(
            resolve_redirect_url(base, "https://cdn.example.com/big.bin").unwrap(),
            "https://cdn.example.com/big.bin"
        );
        for unsafe_loc in [
            "",
            "http://127.0.0.1:17690/proxies",
            "http://cdn.example.com/big.bin",
            "https://192.168.1.1/big.bin",
            "//127.0.0.1/big.bin",
            "https://[::ffff:127.0.0.1]/big.bin",
            "https://0x7f.0.0.1/big.bin",
            "https://127.1/big.bin",
            "https://user:pass@cdn.example.com/big.bin",
        ] {
            assert!(
                resolve_redirect_url(base, unsafe_loc).is_err(),
                "should reject redirect location {unsafe_loc}"
            );
        }

        // Public entrypoint rejects invalid URL before touching proxy.
        let cfg = BandwidthTestConfig {
            url: "http://127.0.0.1/secret".into(),
            ..BandwidthTestConfig::default()
        };
        let cancel = AtomicBool::new(false);
        assert!(run_bandwidth_test("http://127.0.0.1:1", &cfg, &cancel, &mut |_| {}).is_err());
    }

    #[test]
    fn bandwidth_test_blocks_unsafe_http_redirects_without_following() {
        for location in [
            "http://127.0.0.1:17690/proxies",
            "https://192.168.1.1/internal.bin",
            "https://[::ffff:127.0.0.1]/secret",
            "https://0x7f.0.0.1/secret",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(AtomicUsize::new(0));
            let req_bg = Arc::clone(&requests);
            let loc_owned = location.to_string();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { break };
                    let count = req_bg.fetch_add(1, Ordering::SeqCst);
                    let _ = read_request_line(&mut stream);
                    let response = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc_owned}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                    if count >= 1 {
                        break;
                    }
                }
            });

            let proxy = format!("http://127.0.0.1:{port}");
            let cfg = BandwidthTestConfig {
                url: "http://speed.invalid/start.bin".into(),
                max_duration: Duration::from_secs(3),
                max_bytes: 64 * 1024,
                connect_timeout: Duration::from_secs(2),
                progress_interval: Duration::from_millis(50),
                run_id: None,
                node: None,
                ..BandwidthTestConfig::default()
            };
            let cancel = AtomicBool::new(false);
            let err = run_bandwidth_test_inner(&proxy, &cfg, &cancel, &mut |_| {}).unwrap_err();
            assert!(!err.is_empty());
            assert_eq!(
                requests.load(Ordering::SeqCst),
                1,
                "unsafe redirect {location} must not trigger a second request"
            );
        }
    }

    #[test]
    fn bandwidth_test_peak_bps_is_not_inflated_by_initial_header_coupled_burst() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let initial_burst = 16 * 1024usize;
        let steady_chunk = 4 * 1024usize;
        let steady_count = 8usize;
        let steady_delay = Duration::from_millis(50);
        let total = initial_burst + steady_chunk * steady_count;
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_request_line(&mut stream);
                // Write HTTP headers and the first 16 KiB body bytes together so ureq
                // pre-buffers body data while reading response headers.
                let mut head_and_burst = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes();
                head_and_burst.extend(std::iter::repeat(b'A').take(initial_burst));
                if stream.write_all(&head_and_burst).is_err() {
                    return;
                }
                let _ = stream.flush();
                let chunk = vec![b'B'; steady_chunk];
                for _ in 0..steady_count {
                    std::thread::sleep(steady_delay);
                    if stream.write_all(&chunk).is_err() {
                        break;
                    }
                    let _ = stream.flush();
                }
            }
        });

        let proxy = format!("http://127.0.0.1:{port}");
        let cfg = BandwidthTestConfig {
            url: "http://speed.invalid/burst.bin".into(),
            max_duration: Duration::from_secs(5),
            max_bytes: 2 * 1024 * 1024,
            connect_timeout: Duration::from_secs(2),
            progress_interval: Duration::from_millis(100),
            run_id: Some(42),
            node: None,
            ..BandwidthTestConfig::default()
        };
        let cancel = AtomicBool::new(false);
        let res = run_bandwidth_test_inner(&proxy, &cfg, &cancel, &mut |_| {}).unwrap();
        assert_eq!(res.stop_reason, BandwidthStopReason::Completed);
        assert_eq!(res.bytes_received, total as u64);
        assert!(res.peak_bps >= res.avg_bps);
        // Without waiting for a full sampling window, the 16 KiB pre-buffered read at
        // elapsed_ms == 0 would report >= 16 MB/s. With window gating it stays well
        // below 1 MB/s (steady link is ~80 KB/s, first 100 ms window ~240 KB/s).
        assert!(
            res.peak_bps < 1_000_000,
            "peak_bps should not be inflated by sub-ms header prefetch: peak={} avg={}",
            res.peak_bps,
            res.avg_bps
        );
    }

    #[test]
    fn node_bandwidth_test_cancel_while_waiting_for_slot_emits_terminal_progress() {
        let (endpoint, controller_seen) = spawn_controller_server();
        let slots = vec![ProbeSlot {
            group: "BILLOW-PROBE".into(),
            port: 29999,
        }];
        let pool = ProbeSlotPool::new();
        let hold_cancel = AtomicBool::new(false);
        let held_lease = pool.acquire(&slots, &hold_cancel).unwrap();

        let cfg = BandwidthTestConfig {
            url: "https://speed.cloudflare.com/__down?bytes=1048576".into(),
            max_duration: Duration::from_secs(5),
            max_bytes: 64 * 1024,
            connect_timeout: Duration::from_secs(2),
            progress_interval: Duration::from_millis(50),
            run_id: Some(77),
            node: None,
            ..BandwidthTestConfig::default()
        };

        // 1. Cancel while blocked waiting for a busy probe slot.
        let wait_cancel = Arc::new(AtomicBool::new(false));
        let wait_cancel_bg = Arc::clone(&wait_cancel);
        let updates = Arc::new(Mutex::new(Vec::<BandwidthTestProgress>::new()));
        let updates_bg = Arc::clone(&updates);
        std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                run_node_bandwidth_test(
                    &pool,
                    &endpoint,
                    &slots,
                    "JP-01",
                    &cfg,
                    &wait_cancel,
                    &mut |progress| updates_bg.lock().unwrap().push(progress.clone()),
                )
            });
            std::thread::sleep(Duration::from_millis(40));
            wait_cancel_bg.store(true, Ordering::SeqCst);
            let res = handle
                .join()
                .unwrap()
                .expect("cancelling while waiting on slot must return Ok(Cancelled)");
            assert_eq!(res.stop_reason, BandwidthStopReason::Cancelled);
            assert_eq!(res.node.as_deref(), Some("JP-01"));
            assert_eq!(res.bytes_received, 0);
        });
        let seen_updates = updates.lock().unwrap();
        assert_eq!(seen_updates.len(), 1);
        assert!(seen_updates[0].done);
        assert_eq!(seen_updates[0].stop_reason, Some(BandwidthStopReason::Cancelled));
        assert_eq!(seen_updates[0].run_id, Some(77));
        assert_eq!(seen_updates[0].node.as_deref(), Some("JP-01"));
        assert!(controller_seen.lock().unwrap().is_empty());

        drop(held_lease);

        // 2. Pre-cancelled call also emits done: true terminal progress and returns Ok(Cancelled).
        let pre_cancel = AtomicBool::new(true);
        let mut pre_updates = Vec::new();
        let pre_res = run_node_bandwidth_test(
            &pool,
            &endpoint,
            &slots,
            "SG-01",
            &cfg,
            &pre_cancel,
            &mut |p| pre_updates.push(p.clone()),
        )
        .expect("pre-cancelled node bandwidth test must return Ok(Cancelled)");
        assert_eq!(pre_res.stop_reason, BandwidthStopReason::Cancelled);
        assert_eq!(pre_updates.len(), 1);
        assert!(pre_updates[0].done);
        assert_eq!(pre_updates[0].stop_reason, Some(BandwidthStopReason::Cancelled));
        assert!(controller_seen.lock().unwrap().is_empty());
    }

    /// Spawn a streaming HTTP proxy that sends `chunk_count` chunks of `chunk_size`
    /// bytes separated by `chunk_delay`.
    fn spawn_streaming_proxy(
        status: &'static str,
        chunk_size: usize,
        chunk_count: usize,
        chunk_delay: Duration,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    let _ = read_request_line(&mut stream);
                    let total = chunk_size * chunk_count;
                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                    );
                    if stream.write_all(header.as_bytes()).is_err() {
                        return;
                    }
                    let chunk = vec![b'B'; chunk_size];
                    for _ in 0..chunk_count {
                        if !chunk_delay.is_zero() {
                            std::thread::sleep(chunk_delay);
                        }
                        if stream.write_all(&chunk).is_err() {
                            break;
                        }
                        let _ = stream.flush();
                    }
                });
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn bandwidth_test_enforces_byte_cap_duration_cap_completion_and_cancel() {
        // 1. Byte cap stops transfer at max_bytes even when server offers more.
        let proxy_big = spawn_streaming_proxy("200 OK", 16 * 1024, 32, Duration::from_millis(5));
        let cfg = BandwidthTestConfig {
            url: "http://speed.invalid/big.bin".into(),
            max_duration: Duration::from_secs(5),
            max_bytes: 64 * 1024,
            connect_timeout: Duration::from_secs(2),
            progress_interval: Duration::from_millis(20),
            run_id: Some(11),
            node: Some("HK-01".into()),
            ..BandwidthTestConfig::default()
        };
        let cancel = AtomicBool::new(false);
        let mut updates = Vec::new();
        let res = run_bandwidth_test_inner(&proxy_big, &cfg, &cancel, &mut |p| updates.push(p.clone())).unwrap();
        assert_eq!(res.stop_reason, BandwidthStopReason::MaxBytes);
        assert_eq!(res.bytes_received, 64 * 1024);
        assert!(res.avg_bps > 0);
        assert!(res.peak_bps >= res.avg_bps);
        assert_eq!(res.node.as_deref(), Some("HK-01"));
        assert!(!updates.is_empty());
        let last = updates.last().unwrap();
        assert!(last.done);
        assert_eq!(last.stop_reason, Some(BandwidthStopReason::MaxBytes));
        assert_eq!(last.run_id, Some(11));

        // 2. Duration cap stops throttled download cleanly.
        let proxy_slow = spawn_streaming_proxy("200 OK", 4 * 1024, 200, Duration::from_millis(40));
        let slow_cfg = BandwidthTestConfig {
            url: "http://speed.invalid/slow.bin".into(),
            max_duration: Duration::from_millis(220),
            max_bytes: 2 * 1024 * 1024,
            connect_timeout: Duration::from_secs(2),
            progress_interval: Duration::from_millis(50),
            run_id: None,
            node: None,
            ..BandwidthTestConfig::default()
        };
        let slow_res = run_bandwidth_test_inner(&proxy_slow, &slow_cfg, &cancel, &mut |_| {}).unwrap();
        assert_eq!(slow_res.stop_reason, BandwidthStopReason::MaxDuration);
        assert!(slow_res.bytes_received > 0 && slow_res.bytes_received < slow_cfg.max_bytes);

        // 3. Independent cancel token aborts transfer mid-stream.
        let proxy_cancel = spawn_streaming_proxy("200 OK", 4 * 1024, 500, Duration::from_millis(30));
        let cancel_cfg = BandwidthTestConfig {
            url: "http://speed.invalid/cancel.bin".into(),
            max_duration: Duration::from_secs(5),
            max_bytes: 5 * 1024 * 1024,
            connect_timeout: Duration::from_secs(2),
            progress_interval: Duration::from_millis(20),
            run_id: Some(99),
            test_id: Some("mid-stream".into()),
            node: None,
            ..BandwidthTestConfig::default()
        };
        let registry = lock_bandwidth_registry();
        let bw_flag = begin_bandwidth_test(None);
        let trigger = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(90));
            assert!(cancel_bandwidth_test(None));
        });
        let mut ids = BTreeSet::new();
        let cancel_res = run_bandwidth_test_inner(&proxy_cancel, &cancel_cfg, &bw_flag, &mut |p| {
            ids.insert(serde_json::to_value(p).unwrap()["test_id"].as_str().map(str::to_string));
        })
        .unwrap();
        trigger.join().unwrap();
        end_bandwidth_test(&bw_flag);
        assert!(!cancel_bandwidth_test(None));
        drop(registry);
        assert_eq!(ids, BTreeSet::from([Some("mid-stream".to_string())]), "every event names its test");
        assert_eq!(cancel_res.stop_reason, BandwidthStopReason::Cancelled);
        assert!(cancel_res.bytes_received < cancel_cfg.max_bytes);

        // 4. Small file finishes with Completed before limits.
        let proxy_small = spawn_streaming_proxy("200 OK", 8 * 1024, 3, Duration::ZERO);
        let small_cfg = BandwidthTestConfig {
            url: "http://speed.invalid/small.bin".into(),
            max_duration: Duration::from_secs(5),
            max_bytes: 256 * 1024,
            connect_timeout: Duration::from_secs(2),
            progress_interval: Duration::from_millis(20),
            run_id: None,
            node: None,
            ..BandwidthTestConfig::default()
        };
        let small_res = run_bandwidth_test_inner(&proxy_small, &small_cfg, &cancel, &mut |_| {}).unwrap();
        assert_eq!(small_res.stop_reason, BandwidthStopReason::Completed);
        assert_eq!(small_res.bytes_received, 24 * 1024);

        // 5. Non-2xx status reports HTTP error.
        let proxy_err = spawn_streaming_proxy("404 Not Found", 0, 0, Duration::ZERO);
        let err = run_bandwidth_test_inner(&proxy_err, &small_cfg, &cancel, &mut |_| {}).unwrap_err();
        assert_eq!(err, "http_404");
    }

    /// The registry is global: tests that use it take turns.
    fn lock_bandwidth_registry() -> std::sync::MutexGuard<'static, ()> {
        static TURN: Mutex<()> = Mutex::new(());
        TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn bandwidth_cancel_only_hits_its_own_test() {
        let _registry = lock_bandwidth_registry();
        let on = |flag: &Arc<AtomicBool>| flag.load(Ordering::SeqCst);
        // Another test's cancel, repeated or late, leaves the running one alone.
        let b = begin_bandwidth_test(Some("b"));
        assert!(!cancel_bandwidth_test(Some("a")));
        assert!(!on(&b));
        // "a" was cancelled before it registered: cancelled at once, and "b" goes on.
        let a = begin_bandwidth_test(Some("a"));
        assert!(on(&a) && !on(&b));
        end_bandwidth_test(&a);
        assert!(cancel_bandwidth_test(Some("b")) && on(&b));
        end_bandwidth_test(&b);
        // Claimed once.
        let again = begin_bandwidth_test(Some("a"));
        assert!(!on(&again));
        // A new test still supersedes the running one, and calls without an id work as before.
        let plain = begin_bandwidth_test(None);
        assert!(on(&again) && !on(&plain));
        assert!(cancel_bandwidth_test(None) && on(&plain));
        end_bandwidth_test(&plain);
        assert!(!cancel_bandwidth_test(None));
        // Bounded: the oldest is dropped. Overlong ids are refused.
        for n in 0..=MAX_EARLY_BANDWIDTH_CANCELS {
            cancel_bandwidth_test(Some(&format!("early-{n}")));
        }
        assert_eq!(bandwidth_cancels().early.len(), MAX_EARLY_BANDWIDTH_CANCELS);
        assert!(!on(&begin_bandwidth_test(Some("early-0"))));
        assert!(on(&begin_bandwidth_test(Some("early-32"))));
        assert!(!cancel_bandwidth_test(Some(&"x".repeat(65))));
    }

    /// How the fake speed proxy answers one request.
    #[derive(Clone, Copy)]
    struct SpeedReply {
        status: u16,
        body: usize,
        delay: Duration,
        /// Replaces `delay` while another request moves body data.
        busy_delay: Option<Duration>,
        /// Bytes per second of the line, which all paced bodies in either
        /// direction share; `None`: at once.
        rate: Option<u64>,
    }

    fn reply(status: u16, body: usize, delay_ms: u64) -> SpeedReply {
        SpeedReply { status, body, delay: Duration::from_millis(delay_ms), busy_delay: None, rate: None }
    }

    impl SpeedReply {
        fn when_busy(self, delay_ms: u64) -> Self {
            Self { busy_delay: Some(Duration::from_millis(delay_ms)), ..self }
        }

        fn paced(self, rate: u64) -> Self {
            Self { rate: Some(rate), ..self }
        }
    }

    /// What the connections of one fake proxy share.
    #[derive(Default)]
    struct FakeLine {
        /// Bodies on their way.
        busy: AtomicUsize,
        /// When the line has delivered everything it was given so far.
        free_at: Mutex<Option<Instant>>,
    }

    /// Copy a body at `rate`, counting as busy meanwhile.
    fn copy_paced(
        from: &mut impl Read,
        to: &mut impl Write,
        rate: Option<u64>,
        line: &FakeLine,
    ) -> std::io::Result<u64> {
        let Some(rate) = rate else { return std::io::copy(from, to) };
        line.busy.fetch_add(1, Ordering::SeqCst);
        let mut copied = 0u64;
        let outcome = loop {
            let read = match std::io::copy(&mut from.take(32 * 1024), to) {
                Ok(0) => break Ok(copied),
                Ok(read) => read,
                Err(error) => break Err(error),
            };
            copied += read;
            let now = Instant::now();
            let due = {
                let mut free_at = line.free_at.lock().unwrap();
                let due = free_at.map_or(now, |at| at.max(now - Duration::from_millis(20)))
                    + Duration::from_secs_f64(read as f64 / rate as f64);
                *free_at = Some(due);
                due
            };
            std::thread::sleep(due.saturating_duration_since(now));
        };
        line.busy.fetch_sub(1, Ordering::SeqCst);
        outcome
    }

    /// `(method, url, request body length, connection number)`
    type SpeedRequests = Arc<Mutex<Vec<(String, String, u64, usize)>>>;

    /// An HTTP proxy that keeps connections alive, answers inside `CONNECT`
    /// tunnels itself, reads whole request bodies and records what it saw.
    fn spawn_speed_proxy(
        answer: impl Fn(&str, &str) -> SpeedReply + Send + Sync + 'static,
    ) -> (u16, SpeedRequests) {
        spawn_slow_connect_proxy(0, answer)
    }

    fn spawn_slow_connect_proxy(
        connect_ms: u64,
        answer: impl Fn(&str, &str) -> SpeedReply + Send + Sync + 'static,
    ) -> (u16, SpeedRequests) {
        use std::io::{BufRead, BufReader};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: SpeedRequests = Arc::default();
        let (answer, seen_bg) = (Arc::new(answer), Arc::clone(&seen));
        let line_state = Arc::new(FakeLine::default());
        std::thread::spawn(move || {
            for (connection, stream) in listener.incoming().enumerate() {
                let Ok(mut stream) = stream else { break };
                let (answer, seen, line_state) = (Arc::clone(&answer), Arc::clone(&seen_bg), Arc::clone(&line_state));
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let mut parts = line.split_whitespace();
                        let method = parts.next().unwrap_or("").to_string();
                        let url = parts.next().unwrap_or("").to_string();
                        let mut length = 0u64;
                        let mut referer = false;
                        loop {
                            let mut header = String::new();
                            if reader.read_line(&mut header).unwrap_or(0) == 0 {
                                return;
                            }
                            let header = header.trim().to_ascii_lowercase();
                            assert!(!header.starts_with("transfer-encoding"), "uploads have a fixed length");
                            if let Some(value) = header.strip_prefix("content-length:") {
                                length = value.trim().parse().unwrap();
                            }
                            referer |= header.starts_with("referer:");
                            if header.is_empty() {
                                break;
                            }
                        }
                        if method == "CONNECT" {
                            std::thread::sleep(Duration::from_millis(connect_ms));
                            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                            continue;
                        }
                        let SpeedReply { mut status, mut body, delay, busy_delay, rate } = answer(&method, &url);
                        let read = copy_paced(&mut (&mut reader).take(length), &mut std::io::sink(), rate, &line_state);
                        seen.lock().unwrap().push((method.clone(), url.clone(), read.unwrap_or(0), connection));
                        if url.contains("/__down?bytes=") && !url.ends_with("=0") && !referer {
                            // As Cloudflare does for most large sizes.
                            (status, body) = (403, 0);
                        }
                        let busy_delay = busy_delay.filter(|_| line_state.busy.load(Ordering::SeqCst) > 0);
                        std::thread::sleep(busy_delay.unwrap_or(delay));
                        let head = format!("HTTP/1.1 {status} Status\r\nContent-Length: {body}\r\n\r\n");
                        if stream.write_all(head.as_bytes()).is_err()
                            || copy_paced(&mut std::io::repeat(b'B').take(body as u64), &mut stream, rate, &line_state).is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    fn requested_bytes(url: &str) -> usize {
        url.rsplit_once("bytes=").map_or(0, |(_, bytes)| bytes.parse().unwrap())
    }

    fn three_phase_config(max_bytes: u64) -> BandwidthTestConfig {
        BandwidthTestConfig {
            url: "http://speed.invalid/__down".into(),
            sized_download: true,
            upload_url: Some("http://speed.invalid/__up".into()),
            latency_url: Some("http://speed.invalid/ping?bytes=0".into()),
            max_duration: Duration::from_secs(5),
            max_bytes,
            progress_interval: Duration::from_millis(20),
            ..BandwidthTestConfig::default()
        }
    }

    fn run_speed_test(
        port: u16,
        config: &BandwidthTestConfig,
        cancel: &AtomicBool,
    ) -> (Result<BandwidthTestResult, String>, Vec<BandwidthTestProgress>) {
        let mut updates = Vec::new();
        let proxy = format!("http://127.0.0.1:{port}");
        let result = run_bandwidth_test_inner(&proxy, config, cancel, &mut |p| updates.push(p.clone()));
        (result, updates)
    }

    #[test]
    fn speed_test_measures_latency_download_and_upload_within_one_traffic_cap() {
        let (port, seen) = spawn_speed_proxy(|method, url| match method {
            "POST" => reply(200, 2, 0).paced(1024 * 1024),
            _ if url.contains("/ping") => reply(200, 0, 10),
            _ => reply(200, requested_bytes(url), 0).paced(2 * 1024 * 1024),
        });
        let config = three_phase_config(4 * 1024 * 1024);
        let (result, updates) = run_speed_test(port, &config, &AtomicBool::new(false));
        let result = result.unwrap();
        let measured = &result.measured;

        assert_eq!(result.stop_reason, BandwidthStopReason::MaxBytes);
        assert_eq!(measured.download_stop_reason, Some(BandwidthStopReason::MaxBytes));
        assert!(measured.idle_latency_ms.unwrap() >= 10.0);
        assert!(measured.jitter_ms.is_some());
        assert!(measured.download_latency_ms.unwrap() >= 10.0);
        assert!(measured.upload_latency_ms.unwrap() >= 10.0);
        assert_eq!((&measured.latency_error, &measured.download_error, &measured.upload_error), (&None, &None, &None));

        let seen = seen.lock().unwrap();
        let posted: Vec<_> = seen.iter().filter(|(method, ..)| method == "POST").collect();
        let upload = measured.upload.as_ref().unwrap();
        assert_eq!(posted.iter().map(|(_, _, length, _)| length).sum::<u64>(), upload.bytes_sent);
        let connections: BTreeSet<_> = posted.iter().map(|(.., connection)| connection).collect();
        assert_eq!(connections.len(), UPLOAD_LANES);
        // Every connection opens before the first sample.
        let opening: BTreeSet<_> = seen.iter().take(LATENCY_LINES).map(|(.., connection)| connection).collect();
        assert_eq!(opening.len(), LATENCY_LINES);
        let idle: Vec<_> = seen.iter().skip(LATENCY_LINES).take(IDLE_LATENCY_SAMPLES).collect();
        assert!(seen.iter().take(LATENCY_LINES).chain(idle.iter().copied()).all(|(_, url, ..)| url.contains("/ping")));
        assert!(idle.iter().all(|(.., connection)| *connection == idle[0].3));
        assert!(upload.avg_bps > 0 && upload.peak_bps >= upload.avg_bps);
        assert!(result.bytes_received > upload.bytes_sent, "the download gets the larger share");
        assert!(measured.total_bytes <= config.max_bytes);
        assert!(measured.total_bytes > result.bytes_received + upload.bytes_sent);

        let phases: Vec<_> = updates.iter().map(|update| update.phase).collect();
        assert_eq!(phases[0], BandwidthPhase::Latency);
        assert!(phases.contains(&BandwidthPhase::Download));
        assert_eq!(*phases.last().unwrap(), BandwidthPhase::Upload);
        assert_eq!(updates.iter().filter(|update| update.done).count(), 1);
        let last = updates.last().unwrap();
        assert!(last.done && last.measured == *measured && last.avg_bps == result.avg_bps);

        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["upload"]["bytes_sent"], upload.bytes_sent);
        assert_eq!(json["bytes_received"], result.bytes_received);
    }

    #[test]
    fn cloudflare_is_asked_for_the_whole_download_budget() {
        let (port, seen) = spawn_speed_proxy(|_, _| reply(200, 1024, 0));
        let cap = 50 * 1024 * 1024;
        for (download_only, share) in [(true, 1.0), (false, 0.7)] {
            seen.lock().unwrap().clear();
            let mut config = BandwidthTestConfig::for_source(Some("cloudflare"), None, download_only).unwrap();
            config.max_bytes = cap;
            config.max_duration = Duration::from_secs(1);
            // The fake proxy speaks plain HTTP.
            for url in [Some(&mut config.url), config.upload_url.as_mut(), config.latency_url.as_mut()] {
                if let Some(url) = url {
                    *url = url.replace("https://", "http://");
                }
            }
            run_speed_test(port, &config, &AtomicBool::new(false)).0.unwrap();
            let seen = seen.lock().unwrap();
            let asked = seen.iter().map(|(_, url, ..)| url).filter(|url| url.contains("__down?bytes="));
            let asked = asked.map(|url| requested_bytes(url) as u64).max().unwrap();
            assert!(asked > 25 * 1024 * 1024 && asked <= cap, "{asked}");
            assert!((asked as f64 / cap as f64 - share).abs() < 0.01, "{asked}");
        }
    }

    #[test]
    fn a_failed_phase_keeps_the_others_and_only_a_total_failure_is_an_error() {
        let run = |ping: u16, down: u16, up: u16| {
            let (port, _) = spawn_speed_proxy(move |method, url| match method {
                "POST" => reply(up, 0, 0),
                _ if url.contains("/ping") => reply(ping, 0, 0),
                _ => reply(down, if down == 200 { requested_bytes(url) } else { 0 }, 0),
            });
            run_speed_test(port, &three_phase_config(1024 * 1024), &AtomicBool::new(false)).0
        };

        let result = run(200, 200, 500).unwrap();
        assert!(result.bytes_received > 0 && result.avg_bps > 0);
        assert_eq!(result.stop_reason, BandwidthStopReason::MaxBytes);
        assert_eq!(result.measured.upload, None);
        assert_eq!(result.measured.upload_error.as_deref(), Some("http_500"));

        let result = run(200, 404, 200).unwrap();
        assert_eq!((result.bytes_received, result.avg_bps), (0, 0));
        assert_eq!(result.measured.download_error.as_deref(), Some("http_404"));
        assert_eq!(result.measured.download_stop_reason, None);
        assert!(result.measured.upload.unwrap().bytes_sent > 0);
        assert_ne!(result.stop_reason, BandwidthStopReason::Cancelled);

        let result = run(503, 200, 200).unwrap();
        assert_eq!(result.measured.latency_error.as_deref(), Some("http_503"));
        assert_eq!((result.measured.idle_latency_ms, result.measured.jitter_ms), (None, None));
        assert_eq!(result.measured.download_latency_ms, None);
        assert!(result.bytes_received > 0 && result.measured.upload.is_some());

        let result = run(200, 404, 500).unwrap();
        assert!(result.measured.idle_latency_ms.is_some());
        assert_eq!(result.measured.upload_error.as_deref(), Some("http_500"));

        assert_eq!(run(503, 404, 500).unwrap_err(), "http_404");
    }

    #[test]
    fn a_short_phase_reports_no_loaded_latency_instead_of_zero() {
        assert_eq!((median_ms(&[1.0, 2.0]), jitter_ms(&[1.0, 2.0])), (None, None));
        assert_eq!((median_ms(&[30.0, 10.0, 20.0]), jitter_ms(&[30.0, 10.0, 20.0])), (Some(20.0), Some(15.0)));
        let (port, _) = spawn_speed_proxy(|_, url| reply(200, requested_bytes(url), 0));
        let (result, _) = run_speed_test(port, &three_phase_config(256 * 1024), &AtomicBool::new(false));
        let measured = result.unwrap().measured;
        assert!(measured.idle_latency_ms.is_some());
        assert_eq!((measured.download_latency_ms, measured.upload_latency_ms), (None, None));
    }

    /// Sleeps in the fake proxy overshoot by 50 ms and more on an idle macOS CI
    /// machine. Lower bounds stay exact: they are what tells wrong samples.
    const TIMER_SLACK_MS: f64 = 100.0;

    /// Pings take 20 ms on an idle line and 120 ms while data moves.
    fn assert_loaded_latency(name: &str, idle: Option<f64>, loaded: Option<f64>) {
        assert!((20.0..20.0 + TIMER_SLACK_MS).contains(&idle.unwrap()), "{name}: idle {idle:?}");
        assert!(loaded.is_some_and(|loaded| loaded >= 115.0), "{name}: loaded {loaded:?}, idle {idle:?}");
    }

    #[test]
    fn download_latency_leaves_out_samples_from_before_the_data_flows() {
        // The default limits on a 100 Mbps line: data flows for about 1.4 seconds.
        for first_response in [0, 150, 300, 500] {
            let (port, _) = spawn_speed_proxy(move |_, url| match url.contains("/ping") {
                true => reply(200, 0, 20).when_busy(120),
                false => reply(200, requested_bytes(url), first_response).paced(12_500_000),
            });
            let config = BandwidthTestConfig {
                upload_url: None,
                max_duration: Duration::from_secs(10),
                ..three_phase_config(17_500_000)
            };
            let result = run_speed_test(port, &config, &AtomicBool::new(false)).0.unwrap();
            let measured = result.measured;
            assert_loaded_latency(&format!("{first_response} ms"), measured.idle_latency_ms, measured.download_latency_ms);
            assert!(measured.total_bytes <= config.max_bytes);
        }
    }

    #[test]
    fn upload_latency_leaves_out_samples_from_before_and_between_the_data() {
        for (first_response, later) in [(0, 0), (150, 0), (300, 0), (500, 0), (150, 150), (300, 300), (500, 500)] {
            let posts = AtomicUsize::new(0);
            let (port, _) = spawn_speed_proxy(move |method, url| match method {
                "POST" => {
                    let first = posts.fetch_add(1, Ordering::SeqCst) == 0;
                    reply(200, 0, if first { first_response } else { later }).paced(4_000_000)
                }
                _ if url.contains("/ping") => reply(200, 0, 20).when_busy(120),
                _ => reply(200, requested_bytes(url), 0),
            });
            let config = BandwidthTestConfig {
                max_duration: Duration::from_secs(10),
                ..three_phase_config(24_000_000)
            };
            let result = run_speed_test(port, &config, &AtomicBool::new(false)).0.unwrap();
            let measured = result.measured;
            assert_loaded_latency(&format!("{first_response}, then {later} ms"), measured.idle_latency_ms, measured.upload_latency_ms);
            assert!(measured.total_bytes <= config.max_bytes);
        }
    }

    #[test]
    fn a_long_round_trip_still_leaves_loaded_latency_at_the_default_limits() {
        // 100 ms idle and 120 Mbps, as through a distant node.
        for busy in [150, 250] {
            let (port, seen) = spawn_speed_proxy(move |method, url| match method {
                _ if url.contains("/ping") => reply(200, 0, 100).when_busy(busy),
                "POST" => reply(200, 0, 100).paced(15_000_000),
                _ => reply(200, requested_bytes(url), 100).paced(15_000_000),
            });
            let config = BandwidthTestConfig {
                max_duration: Duration::from_millis(DEFAULT_BANDWIDTH_MAX_DURATION_MS),
                ..three_phase_config(DEFAULT_BANDWIDTH_MAX_BYTES)
            };
            let result = run_speed_test(port, &config, &AtomicBool::new(false)).0.unwrap();
            let measured = result.measured;
            let expected = busy as f64 - 5.0..busy as f64 + TIMER_SLACK_MS;
            let idle = measured.idle_latency_ms.unwrap();
            assert!((95.0..100.0 + TIMER_SLACK_MS).contains(&idle), "{measured:?}");
            // Where sleeps overshoot, the longer round trips can leave too few samples.
            let on_time = idle < 140.0;
            for loaded in [measured.download_latency_ms, measured.upload_latency_ms] {
                assert!(loaded.map_or(!on_time, |loaded| expected.contains(&loaded)), "{busy} ms: {measured:?}");
            }
            // Parallel blocks share the line and must not add up to more.
            let upload = measured.upload.unwrap();
            assert!((8_000_000..16_500_000).contains(&upload.avg_bps), "{upload:?}");
            assert!(upload.peak_bps < 18_000_000, "{upload:?}");
            assert!(measured.total_bytes <= config.max_bytes);
            // Every ping connection was opened before the first transfer.
            let seen = seen.lock().unwrap();
            let first_transfer = seen.iter().position(|(_, url, ..)| !url.contains("/ping")).unwrap();
            let lines = |requests: &[(String, String, u64, usize)]| -> BTreeSet<usize> {
                requests.iter().filter(|(_, url, ..)| url.contains("/ping")).map(|(.., connection)| *connection).collect()
            };
            assert_eq!(lines(&seen[..first_transfer]).len(), LATENCY_LINES);
            assert_eq!(lines(&seen), lines(&seen[..first_transfer]));
        }
    }

    #[test]
    fn no_phase_exceeds_the_duration_cap_on_a_line_with_high_latency() {
        std::thread::scope(|scope| {
            for (ping, connect, stalled) in [(480, 480, false), (480, 1500, false), (700, 1400, false), (480, 480, true)] {
                scope.spawn(move || {
                    let name = format!("ping {ping}, connect {connect}, stalled {stalled}");
                    let (port, _) = spawn_slow_connect_proxy(connect, move |_, url| match url.contains("/ping") {
                        true => reply(200, 0, ping),
                        false if stalled => reply(200, requested_bytes(url), 20_000),
                        false => reply(200, requested_bytes(url), ping).paced(1_000_000),
                    });
                    let config = three_phase_config(100 * 1024 * 1024);
                    let mut phases: Vec<(BandwidthPhase, Instant)> = Vec::new();
                    let result = run_bandwidth_test_inner(
                        &format!("http://127.0.0.1:{port}"),
                        &config,
                        &AtomicBool::new(false),
                        &mut |update| {
                            if update.done || phases.last().is_none_or(|(phase, _)| *phase != update.phase) {
                                phases.push((update.phase, Instant::now()));
                            }
                        },
                    );
                    assert_eq!(phases.len(), 4, "{name}");
                    for pair in phases.windows(2) {
                        let took = pair[1].1 - pair[0].1;
                        assert!(took < config.max_duration + Duration::from_millis(200), "{name}: {:?} took {took:?}", pair[0].0);
                    }
                    let result = result.unwrap();
                    let measured = result.measured;
                    // Opening the other connections must not show in the samples.
                    let idle = measured.idle_latency_ms.unwrap();
                    assert!((ping as f64..ping as f64 + TIMER_SLACK_MS).contains(&idle), "{name}: {measured:?}");
                    assert!(measured.jitter_ms.unwrap() < TIMER_SLACK_MS, "{name}: {measured:?}");
                    if stalled {
                        assert_eq!(measured.download_error.as_deref(), Some(REASON_TIMEOUT), "{name}");
                        assert_eq!(measured.upload_error.as_deref(), Some(REASON_TIMEOUT), "{name}");
                    } else {
                        assert_eq!(measured.download_stop_reason, Some(BandwidthStopReason::MaxDuration), "{name}");
                        assert!(measured.download_latency_ms.is_some(), "{name}: {measured:?}");
                        assert!(measured.upload.is_some(), "{name}: {measured:?}");
                    }
                });
            }
        });
    }

    #[test]
    fn a_very_slow_upload_is_neither_lost_nor_understated() {
        std::thread::scope(|scope| {
            for seconds in [5, 10] {
                for rate in [10_000u64, 20_000, 25_000, 40_000] {
                    scope.spawn(move || {
                        let (port, _) = spawn_speed_proxy(move |method, url| match method {
                            "POST" => reply(200, 0, 100).paced(rate),
                            _ if url.contains("/ping") => reply(200, 0, 100),
                            _ => reply(200, requested_bytes(url), 100),
                        });
                        let config = BandwidthTestConfig {
                            max_duration: Duration::from_secs(seconds),
                            ..three_phase_config(DEFAULT_BANDWIDTH_MAX_BYTES)
                        };
                        let measured = run_speed_test(port, &config, &AtomicBool::new(false)).0.unwrap().measured;
                        let upload = measured.upload.clone().unwrap_or_else(|| panic!("{rate} B/s, {seconds} s: {measured:?}"));
                        println!("{rate} B/s, {seconds} s: {upload:?}");
                        let ratio = upload.avg_bps as f64 / rate as f64;
                        assert!((0.9..1.1).contains(&ratio), "{rate} B/s, {seconds} s: {upload:?}");
                    });
                }
            }
        });
    }

    #[test]
    fn parallel_upload_blocks_share_their_time_and_merge_into_one_span() {
        let base = Instant::now();
        let at = |ms: u64| base + Duration::from_millis(ms);
        let block = |started: u64, answered: u64| UploadBlock {
            size: 1_000_000,
            started: at(started),
            answered: at(answered),
        };
        let wait = Duration::from_millis(100);
        let blocks = [block(0, 600), block(300, 1100), block(600, 1100)];
        assert_eq!(upload_spans(&blocks, wait), [(at(0), at(1000))]);
        assert_eq!(upload_rate(&blocks, at(0), wait), 3_000_000);
        // Both wait for answers between 500 and 700.
        let apart = [block(0, 600), block(700, 1100)];
        assert_eq!(upload_spans(&apart, wait), [(at(0), at(500)), (at(700), at(1000))]);
        assert!(upload_spans(&[block(0, 90)], wait).is_empty());
    }

    #[test]
    fn waiting_for_responses_yields_no_loaded_latency() {
        // Every body moves at once, only the answers are slow.
        let (port, _) = spawn_speed_proxy(|method, url| match method {
            "POST" => reply(200, 0, 600),
            _ if url.contains("/ping") => reply(200, 0, 10),
            _ => reply(200, requested_bytes(url), 600),
        });
        let (result, _) = run_speed_test(port, &three_phase_config(1024 * 1024), &AtomicBool::new(false));
        let measured = result.unwrap().measured;
        assert!(measured.idle_latency_ms.is_some() && measured.upload.is_some());
        assert_eq!((measured.download_latency_ms, measured.upload_latency_ms), (None, None));
    }

    #[test]
    fn cancelling_takes_effect_in_every_phase_and_keeps_the_finished_ones() {
        for stalled in [BandwidthPhase::Latency, BandwidthPhase::Download, BandwidthPhase::Upload] {
            // The phase under test never gets an answer in time.
            let (port, _) = spawn_speed_proxy(move |method, url| {
                let phase = match method {
                    "POST" => BandwidthPhase::Upload,
                    _ if url.contains("/ping") => BandwidthPhase::Latency,
                    _ => BandwidthPhase::Download,
                };
                reply(200, requested_bytes(url), if phase == stalled { 20_000 } else { 0 })
            });
            let cancel = AtomicBool::new(false);
            let mut cancelled_at = None;
            let mut last = None;
            let result = run_bandwidth_test_inner(
                &format!("http://127.0.0.1:{port}"),
                &three_phase_config(1024 * 1024),
                &cancel,
                &mut |update| {
                    if update.phase == stalled && !update.done {
                        cancelled_at.get_or_insert_with(Instant::now);
                        cancel.store(true, Ordering::SeqCst);
                    }
                    last = Some(update.clone());
                },
            )
            .unwrap();
            assert!(cancelled_at.unwrap().elapsed() < Duration::from_millis(1500), "{stalled:?}");
            assert_eq!(result.stop_reason, BandwidthStopReason::Cancelled, "{stalled:?}");
            assert!(last.unwrap().done);
            let measured = &result.measured;
            assert_eq!(measured.idle_latency_ms.is_some(), stalled != BandwidthPhase::Latency);
            assert_eq!(result.bytes_received > 0, stalled == BandwidthPhase::Upload);
            assert_eq!(
                measured.download_stop_reason,
                match stalled {
                    BandwidthPhase::Latency => None,
                    BandwidthPhase::Download => Some(BandwidthStopReason::Cancelled),
                    BandwidthPhase::Upload => Some(BandwidthStopReason::MaxBytes),
                }
            );
            assert_eq!(measured.upload, None);
            assert_eq!((&measured.download_error, &measured.upload_error), (&None, &None));
        }
    }

    #[test]
    fn upload_stops_at_the_duration_cap_and_counts_confirmed_blocks_only() {
        // The first three requests are answered, nothing after that.
        let posts = AtomicUsize::new(0);
        let (port, seen) = spawn_speed_proxy(move |method, url| match method {
            "POST" if posts.fetch_add(1, Ordering::SeqCst) > 2 => reply(200, 0, 20_000),
            _ => reply(200, requested_bytes(url), 0),
        });
        let config = BandwidthTestConfig {
            max_duration: Duration::from_millis(600),
            ..three_phase_config(8 * 1024 * 1024)
        };
        let started = Instant::now();
        let result = run_speed_test(port, &config, &AtomicBool::new(false)).0.unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        let upload = result.measured.upload.unwrap();
        assert_eq!(upload.stop_reason, Some(BandwidthStopReason::MaxDuration));
        // Usually both openers and a block; a late second opener lets another block in first.
        let lengths: Vec<u64> = seen.lock().unwrap().iter().filter(|(method, ..)| method == "POST").map(|(_, _, length, _)| *length).collect();
        let three_make_up = |sum: u64| (0..lengths.len()).any(|a| (0..a).any(|b| (0..b).any(|c| lengths[a] + lengths[b] + lengths[c] == sum)));
        assert!(three_make_up(upload.bytes_sent), "{upload:?}: {lengths:?}");
        let posted: u64 = lengths.iter().sum();
        assert!(posted > upload.bytes_sent);
        assert!(result.measured.total_bytes >= result.bytes_received + posted, "unconfirmed bytes are still used traffic");
    }

    #[test]
    fn node_speed_test_keeps_one_hidden_slot_and_never_falls_back_to_the_exit() {
        let (endpoint, controller_seen) = spawn_controller_server();
        let (port, seen) = spawn_speed_proxy(|_, url| reply(200, requested_bytes(url), 0));
        let slots = vec![ProbeSlot { group: "BILLOW-PROBE".into(), port }];
        let pool = ProbeSlotPool::new();
        let source = three_phase_config(512 * 1024);
        let cancel = AtomicBool::new(false);
        assert!(run_node_bandwidth_test(&pool, &endpoint, &slots, "JP-01", &source, &cancel, &mut |_| {}).is_err());
        assert!(controller_seen.lock().unwrap().is_empty(), "invalid addresses are refused first");

        let mut free_slots = Vec::new();
        let result = run_node_bandwidth_test_inner(
            &pool,
            &endpoint,
            &slots,
            "JP-01",
            source,
            &cancel,
            &mut |_| free_slots.push(pool.try_acquire(&slots).is_some()),
        )
        .unwrap();
        assert_eq!(result.node.as_deref(), Some("JP-01"));
        assert!(result.measured.upload.is_some());
        assert!(!free_slots.contains(&true), "the slot is held for every phase");
        assert_eq!(controller_seen.lock().unwrap().len(), 1);
        assert!(controller_seen.lock().unwrap()[0].contains("/proxies/BILLOW-PROBE"));
        assert!(seen.lock().unwrap().iter().any(|(method, ..)| method == "POST"));

        let choose = |node, port, endpoint, slots| BandwidthTarget::choose(node, port, endpoint, slots);
        assert!(matches!(choose(None, Some(7890), None, vec![]), Ok(BandwidthTarget::Exit(7890))));
        assert!(matches!(choose(Some("  "), Some(7890), None, vec![]), Ok(BandwidthTarget::Exit(7890))));
        assert!(choose(Some("JP-01"), Some(7890), Some(endpoint.clone()), vec![]).is_err());
        assert!(choose(Some("JP-01"), Some(7890), None, slots.clone()).is_err());
        assert!(choose(Some("JP-01"), None, Some(endpoint.clone()), slots.clone()).is_err());
        assert!(matches!(
            choose(Some("JP-01"), Some(7890), Some(endpoint), slots),
            Ok(BandwidthTarget::Node { node, .. }) if node == "JP-01"
        ));
    }
}
