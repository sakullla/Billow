//! Network diagnostics that go beyond the exit-IP card: service availability
//! checks (R1) and DNS / IPv6 / WebRTC leak judgement (R2).
//!
//! Everything that decides an outcome is a pure function over captured
//! responses so the heuristics can be covered with fixtures. The transport
//! functions only fetch through the supplied proxy URL, never touch the
//! kernel or the user's group selection, and honour a shared cancel flag.

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
// On-demand bounded download bandwidth speed test (R8)
// ---------------------------------------------------------------------------

/// Default per-run duration cap (10 seconds).
#[allow(dead_code)]
pub const DEFAULT_BANDWIDTH_MAX_DURATION_MS: u64 = 10_000;
#[allow(dead_code)]
pub const MIN_BANDWIDTH_MAX_DURATION_MS: u64 = 200;
#[allow(dead_code)]
pub const MAX_BANDWIDTH_MAX_DURATION_MS: u64 = 30_000;

/// Default per-run download cap (25 MiB).
#[allow(dead_code)]
pub const DEFAULT_BANDWIDTH_MAX_BYTES: u64 = 25 * 1024 * 1024;
#[allow(dead_code)]
pub const MIN_BANDWIDTH_MAX_BYTES: u64 = 16 * 1024;
#[allow(dead_code)]
pub const MAX_BANDWIDTH_MAX_BYTES: u64 = 100 * 1024 * 1024;

/// One built-in public download endpoint for manual bandwidth testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BandwidthTestSource {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
}

/// Curated public HTTPS download endpoints. Only used when explicitly triggered by the user.
#[allow(dead_code)]
pub const BANDWIDTH_SOURCES: &[BandwidthTestSource] = &[
    BandwidthTestSource {
        id: "cloudflare",
        name: "Cloudflare",
        url: "https://speed.cloudflare.com/__down?bytes=26214400",
    },
    BandwidthTestSource {
        id: "hetzner",
        name: "Hetzner",
        url: "https://fsn1-speed.hetzner.com/100MB.bin",
    },
    BandwidthTestSource {
        id: "cachefly",
        name: "CacheFly",
        url: "https://cachefly.cachefly.net/100mb.test",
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

/// Resolve the effective download URL from an optional built-in `source_id`
/// and/or `custom_url`.
#[allow(dead_code)]
pub fn resolve_bandwidth_url(
    source_id: Option<&str>,
    custom_url: Option<&str>,
) -> Result<String, String> {
    if let Some(custom) = custom_url.map(str::trim).filter(|s| !s.is_empty()) {
        return validate_bandwidth_url(custom);
    }
    if let Some(id) = source_id.map(str::trim).filter(|s| !s.is_empty()) {
        let source = bandwidth_source(id)
            .ok_or_else(|| format!("未知测速源：{id}"))?;
        return Ok(source.url.to_string());
    }
    Ok(BANDWIDTH_SOURCES[0].url.to_string())
}

/// Configuration for a single manual download bandwidth test run (R8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BandwidthTestConfig {
    pub url: String,
    pub max_duration: Duration,
    pub max_bytes: u64,
    pub connect_timeout: Duration,
    pub progress_interval: Duration,
    pub run_id: Option<u64>,
    pub node: Option<String>,
}

impl Default for BandwidthTestConfig {
    fn default() -> Self {
        Self {
            url: BANDWIDTH_SOURCES[0].url.to_string(),
            max_duration: Duration::from_millis(DEFAULT_BANDWIDTH_MAX_DURATION_MS),
            max_bytes: DEFAULT_BANDWIDTH_MAX_BYTES,
            connect_timeout: Duration::from_secs(5),
            progress_interval: Duration::from_millis(150),
            run_id: None,
            node: None,
        }
    }
}

impl BandwidthTestConfig {
    /// Enforce hard safety bounds on duration and byte caps.
    pub fn clamped_limits(&self) -> (Duration, u64) {
        let max_duration_ms = (self.max_duration.as_millis() as u64)
            .clamp(MIN_BANDWIDTH_MAX_DURATION_MS, MAX_BANDWIDTH_MAX_DURATION_MS);
        let max_bytes = self
            .max_bytes
            .clamp(MIN_BANDWIDTH_MAX_BYTES, MAX_BANDWIDTH_MAX_BYTES);
        (Duration::from_millis(max_duration_ms), max_bytes)
    }
}

/// Why a bandwidth test transfer stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BandwidthStopReason {
    Completed,
    MaxBytes,
    MaxDuration,
    Cancelled,
}

/// Incremental progress event emitted during a bandwidth test (R8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BandwidthTestProgress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub url: String,
    pub bytes_received: u64,
    pub max_bytes: u64,
    pub elapsed_ms: u64,
    pub max_duration_ms: u64,
    pub current_bps: u64,
    pub avg_bps: u64,
    pub peak_bps: u64,
    pub done: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<BandwidthStopReason>,
}

/// Final summary of a completed or stopped bandwidth test run (R8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BandwidthTestResult {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub bytes_received: u64,
    pub elapsed_ms: u64,
    pub avg_bps: u64,
    pub peak_bps: u64,
    pub stop_reason: BandwidthStopReason,
}

/// Independent cancel token registry for bandwidth tests so cancelling a speed
/// test never cancels an unrelated service/leak probe (and vice versa).
static BANDWIDTH_CANCEL: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

/// Start a new bandwidth test cancellation token, cancelling any superseded one.
#[allow(dead_code)]
pub fn begin_bandwidth_test() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    let mut slot = BANDWIDTH_CANCEL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(previous) = slot.replace(Arc::clone(&flag)) {
        previous.store(true, Ordering::SeqCst);
    }
    flag
}

/// Clear the active bandwidth test cancellation token if it still matches `flag`.
#[allow(dead_code)]
pub fn end_bandwidth_test(flag: &Arc<AtomicBool>) {
    let mut slot = BANDWIDTH_CANCEL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if slot.as_ref().is_some_and(|current| Arc::ptr_eq(current, flag)) {
        *slot = None;
    }
}

/// Signal cancellation to any currently running bandwidth test.
#[allow(dead_code)]
pub fn cancel_bandwidth_test() -> bool {
    let slot = BANDWIDTH_CANCEL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match slot.as_ref() {
        Some(flag) => {
            flag.store(true, Ordering::SeqCst);
            true
        }
        None => false,
    }
}

fn calc_bps(bytes: u64, elapsed_ms: u64) -> u64 {
    if bytes == 0 {
        return 0;
    }
    let ms = elapsed_ms.max(1) as u128;
    ((bytes as u128) * 1000 / ms).min(u64::MAX as u128) as u64
}

fn cancelled_bandwidth_result(
    config: &BandwidthTestConfig,
    on_progress: &mut dyn FnMut(&BandwidthTestProgress),
) -> BandwidthTestResult {
    let (max_duration, max_bytes) = config.clamped_limits();
    let final_progress = BandwidthTestProgress {
        run_id: config.run_id,
        node: config.node.clone(),
        url: config.url.clone(),
        bytes_received: 0,
        max_bytes,
        elapsed_ms: 0,
        max_duration_ms: max_duration.as_millis() as u64,
        current_bps: 0,
        avg_bps: 0,
        peak_bps: 0,
        done: true,
        stop_reason: Some(BandwidthStopReason::Cancelled),
    };
    on_progress(&final_progress);
    BandwidthTestResult {
        url: config.url.clone(),
        node: config.node.clone(),
        bytes_received: 0,
        elapsed_ms: 0,
        avg_bps: 0,
        peak_bps: 0,
        stop_reason: BandwidthStopReason::Cancelled,
    }
}

/// Run an on-demand bounded download bandwidth test through `proxy_url`.
/// Validates `config.url` as a public HTTPS URL before making any network request.
#[allow(dead_code)]
pub fn run_bandwidth_test(
    proxy_url: &str,
    config: &BandwidthTestConfig,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(&BandwidthTestProgress),
) -> Result<BandwidthTestResult, String> {
    let validated = validate_bandwidth_url(&config.url)?;
    let mut checked = config.clone();
    checked.url = validated;
    run_bandwidth_test_inner(proxy_url, &checked, cancel, on_progress)
}

/// Run an on-demand bounded download bandwidth test through a specific node using
/// an available `BILLOW-PROBE*` slot from `pool`. Never alters user group selections.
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
    let validated = validate_bandwidth_url(&config.url)?;
    let mut checked = config.clone();
    checked.url = validated;
    if checked.node.is_none() {
        checked.node = Some(node.to_string());
    }
    if cancel.load(Ordering::SeqCst) {
        return Ok(cancelled_bandwidth_result(&checked, on_progress));
    }
    let lease = match pool.acquire(available_slots, cancel) {
        Ok(lease) => lease,
        Err(err) if err == REASON_CANCELLED => {
            return Ok(cancelled_bandwidth_result(&checked, on_progress));
        }
        Err(err) => return Err(err),
    };
    if cancel.load(Ordering::SeqCst) {
        return Ok(cancelled_bandwidth_result(&checked, on_progress));
    }
    if let Err(err) = crate::nodes::put_selection(endpoint, &lease.slot().group, node) {
        if cancel.load(Ordering::SeqCst) {
            return Ok(cancelled_bandwidth_result(&checked, on_progress));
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
    let (max_duration, max_bytes) = config.clamped_limits();
    let max_duration_ms = max_duration.as_millis() as u64;
    let progress_interval = config
        .progress_interval
        .clamp(Duration::from_millis(20), Duration::from_secs(1));
    let progress_interval_ms = progress_interval.as_millis() as u64;

    let make_progress = |bytes_received: u64,
                         elapsed_ms: u64,
                         current_bps: u64,
                         avg_bps: u64,
                         peak_bps: u64,
                         done: bool,
                         stop_reason: Option<BandwidthStopReason>| {
        BandwidthTestProgress {
            run_id: config.run_id,
            node: config.node.clone(),
            url: config.url.clone(),
            bytes_received,
            max_bytes,
            elapsed_ms,
            max_duration_ms,
            current_bps,
            avg_bps,
            peak_bps,
            done,
            stop_reason,
        }
    };

    if cancel.load(Ordering::SeqCst) {
        return Ok(cancelled_bandwidth_result(config, on_progress));
    }

    let connect_timeout = config.connect_timeout.min(max_duration).max(Duration::from_millis(200));
    let read_timeout = Duration::from_secs(3).min(max_duration).max(Duration::from_millis(200));
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(connect_timeout)
        .timeout_write(connect_timeout)
        .timeout_read(read_timeout)
        .redirects(0)
        .try_proxy_from_env(false)
        .proxy(ureq::Proxy::new(proxy_url).map_err(|err| err.to_string())?)
        .build();

    let request_started = Instant::now();
    let mut current_url = config.url.clone();
    let mut redirect_count = 0usize;
    let response = loop {
        if cancel.load(Ordering::SeqCst) {
            return Ok(cancelled_bandwidth_result(config, on_progress));
        }
        if redirect_count > 0 && request_started.elapsed() >= max_duration {
            return Err(REASON_TIMEOUT.to_string());
        }
        let resp = match agent
            .get(&current_url)
            .set("User-Agent", PROBE_USER_AGENT)
            .set("Cache-Control", "no-cache")
            .set("Accept-Encoding", "identity")
            .call()
        {
            Ok(resp) => resp,
            Err(ureq::Error::Status(status, _)) => return Err(format!("http_{status}")),
            Err(ureq::Error::Transport(transport)) => {
                if cancel.load(Ordering::SeqCst) {
                    return Ok(cancelled_bandwidth_result(config, on_progress));
                }
                return Err(transport_message(&transport));
            }
        };

        let status = resp.status();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirect_count >= MAX_BANDWIDTH_REDIRECTS {
                return Err("重定向次数过多".to_string());
            }
            let Some(location) = resp.header("location") else {
                return Err(format!("http_{status}"));
            };
            let next_url = resolve_redirect_url(&current_url, location)?;
            drop(resp);
            current_url = next_url;
            redirect_count += 1;
            continue;
        }
        break resp;
    };

    let status = response.status();
    if !(200..300).contains(&status) {
        return Err(format!("http_{status}"));
    }

    let started = Instant::now();
    let mut last_emit = started;
    let mut window_start = started;
    let mut window_bytes = 0u64;
    let mut bytes_received = 0u64;
    let mut current_bps = 0u64;
    let mut peak_bps = 0u64;

    let mut reader = response.into_reader();
    let mut buffer = [0u8; 32 * 1024];

    let stop_reason = loop {
        if cancel.load(Ordering::SeqCst) {
            break BandwidthStopReason::Cancelled;
        }
        if started.elapsed() >= max_duration {
            break BandwidthStopReason::MaxDuration;
        }
        let remaining = max_bytes.saturating_sub(bytes_received);
        if remaining == 0 {
            break BandwidthStopReason::MaxBytes;
        }
        let to_read = buffer.len().min(remaining as usize);
        match reader.read(&mut buffer[..to_read]) {
            Ok(0) => {
                break BandwidthStopReason::Completed;
            }
            Ok(n) => {
                let now = Instant::now();
                bytes_received = bytes_received.saturating_add(n as u64);
                window_bytes = window_bytes.saturating_add(n as u64);
                let elapsed_ms = now.duration_since(started).as_millis() as u64;
                let avg_bps = calc_bps(bytes_received, elapsed_ms);
                let window_ms = now.duration_since(window_start).as_millis() as u64;
                if window_ms >= progress_interval_ms {
                    current_bps = calc_bps(window_bytes, window_ms);
                    peak_bps = peak_bps.max(current_bps).max(avg_bps);
                    window_start = now;
                    window_bytes = 0;
                }

                if cancel.load(Ordering::SeqCst) {
                    break BandwidthStopReason::Cancelled;
                }
                if bytes_received >= max_bytes {
                    break BandwidthStopReason::MaxBytes;
                }
                if now.duration_since(started) >= max_duration {
                    break BandwidthStopReason::MaxDuration;
                }
                if now.duration_since(last_emit) >= progress_interval {
                    last_emit = now;
                    let emit_current = if current_bps > 0 { current_bps } else { avg_bps };
                    let progress = make_progress(
                        bytes_received,
                        elapsed_ms,
                        emit_current,
                        avg_bps,
                        peak_bps.max(avg_bps),
                        false,
                        None,
                    );
                    on_progress(&progress);
                }
            }
            Err(err) => {
                if cancel.load(Ordering::SeqCst) {
                    break BandwidthStopReason::Cancelled;
                }
                if started.elapsed() >= max_duration {
                    break BandwidthStopReason::MaxDuration;
                }
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) {
                    if bytes_received == 0 {
                        drop(reader);
                        return Err(REASON_TIMEOUT.to_string());
                    }
                    // Stalled mid-stream: abort cleanly rather than hanging past cap.
                    drop(reader);
                    return Err(REASON_TIMEOUT.to_string());
                }
                drop(reader);
                return Err(err.to_string());
            }
        }
    };

    // Drop the HTTP reader immediately to close the TCP connection and stop transfer.
    drop(reader);

    let now = Instant::now();
    let elapsed_ms = now.duration_since(started).as_millis() as u64;
    let avg_bps = calc_bps(bytes_received, elapsed_ms);
    if window_bytes > 0 {
        let window_ms = now.duration_since(window_start).as_millis() as u64;
        if window_ms >= progress_interval_ms {
            current_bps = calc_bps(window_bytes, window_ms);
            peak_bps = peak_bps.max(current_bps);
        } else if current_bps == 0 {
            current_bps = avg_bps;
        }
    } else if current_bps == 0 {
        current_bps = avg_bps;
    }
    peak_bps = peak_bps.max(avg_bps);

    let final_progress = make_progress(
        bytes_received,
        elapsed_ms,
        current_bps,
        avg_bps,
        peak_bps,
        true,
        Some(stop_reason),
    );
    on_progress(&final_progress);

    Ok(BandwidthTestResult {
        url: config.url.clone(),
        node: config.node.clone(),
        bytes_received,
        elapsed_ms,
        avg_bps,
        peak_bps,
        stop_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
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
            assert_eq!(
                resolve_bandwidth_url(Some(source.id), None).unwrap(),
                source.url
            );
        }
        assert_eq!(
            resolve_bandwidth_url(None, None).unwrap(),
            BANDWIDTH_SOURCES[0].url
        );
        assert!(resolve_bandwidth_url(Some("unknown-source"), None).is_err());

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
            node: None,
        };
        let bw_flag = begin_bandwidth_test();
        let trigger = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(90));
            assert!(cancel_bandwidth_test());
        });
        let cancel_res = run_bandwidth_test_inner(&proxy_cancel, &cancel_cfg, &bw_flag, &mut |_| {}).unwrap();
        trigger.join().unwrap();
        end_bandwidth_test(&bw_flag);
        assert!(!cancel_bandwidth_test());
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
        };
        let small_res = run_bandwidth_test_inner(&proxy_small, &small_cfg, &cancel, &mut |_| {}).unwrap();
        assert_eq!(small_res.stop_reason, BandwidthStopReason::Completed);
        assert_eq!(small_res.bytes_received, 24 * 1024);

        // 5. Non-2xx status reports HTTP error.
        let proxy_err = spawn_streaming_proxy("404 Not Found", 0, 0, Duration::ZERO);
        let err = run_bandwidth_test_inner(&proxy_err, &small_cfg, &cancel, &mut |_| {}).unwrap_err();
        assert_eq!(err, "http_404");
    }
}
