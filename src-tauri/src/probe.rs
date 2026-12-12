//! Network diagnostics that go beyond the exit-IP card: service availability
//! checks (R1) and DNS / IPv6 / WebRTC leak judgement (R2).
//!
//! Everything that decides an outcome is a pure function over captured
//! responses so the heuristics can be covered with fixtures. The transport
//! functions only fetch through the supplied proxy URL, never touch the
//! kernel or the user's group selection, and honour a shared cancel flag.

use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::diagnostics::ExitIp;

/// Concurrent service checks per run.
pub const PROBE_CONCURRENCY: usize = 4;
/// Upper bound for one response body.
pub const PROBE_BODY_LIMIT: u64 = 256 * 1024;
const PROBE_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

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
}

/// A built-in service check: the URLs fetched in order and the judgement over
/// their responses. The list is curated and updated with app releases.
#[derive(Debug, Clone, Copy)]
pub struct ServiceProbe {
    pub id: &'static str,
    pub name: &'static str,
    pub urls: &'static [&'static str],
    pub judge: fn(&[ProbeResponse]) -> ProbeVerdict,
}

pub const SERVICES: &[ServiceProbe] = &[
    ServiceProbe {
        id: "chatgpt",
        name: "ChatGPT",
        urls: &["https://chatgpt.com/cdn-cgi/trace", "https://ios.chat.openai.com/"],
        judge: judge_chatgpt,
    },
    ServiceProbe {
        id: "claude",
        name: "Claude",
        urls: &["https://claude.ai/cdn-cgi/trace", "https://claude.ai/"],
        judge: judge_claude,
    },
    ServiceProbe {
        id: "gemini",
        name: "Gemini",
        urls: &["https://gemini.google.com/"],
        judge: judge_gemini,
    },
    ServiceProbe {
        id: "netflix",
        name: "Netflix",
        // A Netflix original first, then a licensed title.
        urls: &["https://www.netflix.com/title/81280792", "https://www.netflix.com/title/70143836"],
        judge: judge_netflix,
    },
    ServiceProbe {
        id: "youtube_premium",
        name: "YouTube Premium",
        urls: &["https://www.youtube.com/premium"],
        judge: judge_youtube_premium,
    },
    ServiceProbe {
        id: "disney_plus",
        name: "Disney+",
        urls: &["https://www.disneyplus.com/"],
        judge: judge_disney_plus,
    },
    ServiceProbe {
        id: "spotify",
        name: "Spotify",
        urls: &["https://spclient.wg.spotify.com/signup/public/v1/account?validate=1&key=142b583129b2df829de3656f9eb484e6"],
        judge: judge_spotify,
    },
    ServiceProbe {
        id: "tiktok",
        name: "TikTok",
        urls: &["https://www.tiktok.com/"],
        judge: judge_tiktok,
    },
    ServiceProbe {
        id: "steam",
        name: "Steam",
        urls: &["https://store.steampowered.com/app/761830"],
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
const AI_UNSUPPORTED: &[&str] = &["CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"];

fn judge_chatgpt(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let region = trace_location(&responses[0].body);
    if let Some(app) = responses.get(1).filter(|response| response.status != 0) {
        if contains_ci(&app.body, "unsupported_country") {
            return ProbeVerdict::unavailable("unsupported_region", region);
        }
        if contains_ci(&app.body, "vpn") {
            return ProbeVerdict::restricted("vpn_blocked", region);
        }
    }
    match region {
        Some(code) if AI_UNSUPPORTED.contains(&code.as_str()) => ProbeVerdict::unavailable("unsupported_region", Some(code)),
        Some(code) => ProbeVerdict::available(Some(code)),
        None => ProbeVerdict::failed("no_region"),
    }
}

fn judge_claude(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let region = trace_location(&responses[0].body);
    if let Some(app) = responses.get(1).filter(|response| response.status != 0) {
        if contains_ci(&app.final_url, "unavailable-in-region") {
            return ProbeVerdict::unavailable("unsupported_region", region);
        }
    }
    match region {
        Some(code) if AI_UNSUPPORTED.contains(&code.as_str()) => ProbeVerdict::unavailable("unsupported_region", Some(code)),
        Some(code) => ProbeVerdict::available(Some(code)),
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
    let region = gemini_region(&page.body);
    if page.status == 200 && page.body.contains("45631641,null,true") {
        ProbeVerdict::available(region)
    } else if page.status == 200 || page.status == 403 {
        ProbeVerdict::unavailable("unsupported_region", region)
    } else {
        ProbeVerdict::failed(format!("http_{}", page.status))
    }
}

/// Region from a Netflix locale path such as `/sg-en/title/...` or `/jp/...`.
fn netflix_path_region(url: &str) -> Option<String> {
    let path = url.split("netflix.com/").nth(1)?;
    let segment = path.split('/').next()?;
    let code = segment.split('-').next()?.to_ascii_uppercase();
    (segment != "title" && is_country_code(&code)).then_some(code)
}

fn netflix_region(responses: &[ProbeResponse]) -> Option<String> {
    responses.iter().filter(|response| response.status == 200).find_map(|response| {
        netflix_path_region(&response.final_url).or_else(|| {
            response
                .body
                .find("\"requestCountry\"")
                .and_then(|index| country_value(&response.body[index..], &["id"]))
                .or_else(|| country_value(&response.body, &["countryCode"]))
        })
    })
}

fn judge_netflix(responses: &[ProbeResponse]) -> ProbeVerdict {
    let original = responses.first().map_or(0, |response| response.status);
    let licensed = responses.get(1).map_or(0, |response| response.status);
    if original == 0 && licensed == 0 {
        return transport_failure(responses.first()).unwrap_or_else(|| ProbeVerdict::failed("no_response"));
    }
    if [original, licensed].iter().any(|status| *status == 429 || *status >= 500) {
        return transport_failure(responses.iter().find(|r| r.status == 429 || r.status >= 500))
            .unwrap_or_else(|| ProbeVerdict::failed("no_response"));
    }
    let region = netflix_region(responses);
    if licensed == 200 {
        ProbeVerdict::available(region)
    } else if original == 200 {
        ProbeVerdict::restricted("originals_only", region)
    } else if matches!(original, 403 | 404) {
        ProbeVerdict::unavailable(if original == 403 { "blocked" } else { "unsupported_region" }, region)
    } else {
        ProbeVerdict::failed(format!("http_{original}"))
    }
}

fn judge_youtube_premium(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let page = &responses[0];
    if page.body.contains("www.google.cn") {
        return ProbeVerdict::unavailable("unsupported_region", Some("CN".into()));
    }
    let region = country_value(&page.body, &["countryCode", "INNERTUBE_CONTEXT_GL", "GL"]);
    if contains_ci(&page.body, "Premium is not available in your country") {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    if page.status == 200
        && (contains_ci(&page.body, "ad-free") || page.body.contains("purchaseButtonOverride") || contains_ci(&page.body, "start trial"))
    {
        return ProbeVerdict::available(region);
    }
    ProbeVerdict::failed(if page.status == 200 { "unrecognized".to_string() } else { format!("http_{}", page.status) })
}

/// Region from a Disney+ locale path such as `/en-gb/`.
fn locale_path_region(url: &str) -> Option<String> {
    let path = url.split("://").nth(1).unwrap_or(url);
    path.split('/').skip(1).find_map(|segment| {
        let (lang, country) = segment.split_once('-')?;
        let country = country.to_ascii_uppercase();
        (lang.len() == 2 && is_country_code(&country)).then_some(country)
    })
}

fn judge_disney_plus(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let page = &responses[0];
    let region = country_value(&page.body, &["region", "countryCode"]).or_else(|| locale_path_region(&page.final_url));
    if contains_ci(&page.final_url, "unavailable") || contains_ci(&page.final_url, "preview") {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    match page.status {
        200 => ProbeVerdict::available(region),
        403 => ProbeVerdict::unavailable("blocked", region),
        status => ProbeVerdict::failed(format!("http_{status}")),
    }
}

fn judge_spotify(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&responses[0].body) else {
        return ProbeVerdict::failed("unrecognized");
    };
    let region = value
        .get("country")
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_uppercase)
        .filter(|code| is_country_code(code));
    match value.get("status").and_then(serde_json::Value::as_i64) {
        Some(311) => ProbeVerdict::available(region),
        Some(120 | 320) => ProbeVerdict::unavailable("unsupported_region", region),
        _ => ProbeVerdict::failed("unrecognized"),
    }
}

fn judge_tiktok(responses: &[ProbeResponse]) -> ProbeVerdict {
    if let Some(failure) = transport_failure(responses.first()) {
        return failure;
    }
    let page = &responses[0];
    let region = country_value(&page.body, &["region"]);
    if contains_ci(&page.final_url, "notfound")
        || contains_ci(&page.body, "not available in your region")
        || contains_ci(&page.body, "unavailable in your region")
    {
        return ProbeVerdict::unavailable("unsupported_region", region);
    }
    match page.status {
        200 => ProbeVerdict::available(region),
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

#[derive(Debug, Clone, Copy)]
pub struct ProbeTimeouts {
    pub connect: Duration,
    pub per_request: Duration,
}

impl Default for ProbeTimeouts {
    fn default() -> Self {
        Self { connect: Duration::from_secs(3), per_request: Duration::from_secs(10) }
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
    } else {
        text
    }
}

fn capture(response: ureq::Response) -> ProbeResponse {
    let status = response.status();
    let final_url = response.get_url().to_string();
    let headers = response
        .headers_names()
        .into_iter()
        .filter_map(|name| response.header(&name).map(|value| (name.clone(), value.to_string())))
        .collect();
    let mut bytes = Vec::new();
    let _ = response.into_reader().take(PROBE_BODY_LIMIT).read_to_end(&mut bytes);
    ProbeResponse { status, final_url, headers, body: String::from_utf8_lossy(&bytes).into_owned(), error: None }
}

fn fetch(agent: &ureq::Agent, url: &str) -> ProbeResponse {
    let request = agent
        .get(url)
        .set("User-Agent", PROBE_USER_AGENT)
        .set("Accept-Language", "en-US,en;q=0.9");
    match request.call() {
        Ok(response) | Err(ureq::Error::Status(_, response)) => capture(response),
        Err(ureq::Error::Transport(transport)) => ProbeResponse::transport_error(&transport_message(&transport)),
    }
}

fn probe_one(agent: &ureq::Agent, service: &ServiceProbe, cancel: &AtomicBool) -> ServiceProbeResult {
    let started = Instant::now();
    let mut responses = Vec::with_capacity(service.urls.len());
    let mut cancelled = false;
    for url in service.urls {
        if cancel.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }
        let response = fetch(agent, url);
        let failed = response.status == 0;
        responses.push(response);
        // Without the first answer later URLs add nothing.
        if failed && responses.len() == 1 && service.id != "netflix" {
            break;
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
    let agent = probe_agent(Some(proxy_url), timeouts)?;
    let next = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<ServiceProbeResult>>> = Mutex::new(vec![None; services.len()]);
    let workers = services.len().min(PROBE_CONCURRENCY);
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
// Leak judgement (R2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeakLevel {
    Safe,
    Risk,
    Unknown,
}

/// One leak item. `reason` is a stable code for the UI; `suggestions` are
/// settings catalogue ids opened with `openSettings(tab, focus)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeakCheck {
    pub id: &'static str,
    pub level: LeakLevel,
    pub reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub suggestions: Vec<&'static str>,
}

impl LeakCheck {
    fn new(id: &'static str, level: LeakLevel, reason: &'static str) -> Self {
        Self { id, level, reason, detail: None, suggestions: Vec::new() }
    }
    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
    fn suggest(mut self, ids: &[&'static str]) -> Self {
        self.suggestions = ids.to_vec();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeakReport {
    pub dns: LeakCheck,
    pub ipv6: LeakCheck,
    pub webrtc: LeakCheck,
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
}

/// One DNS resolver reported by the leak-test service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolverInfo {
    pub ip: String,
    pub country_code: Option<String>,
    pub network: Option<String>,
}

/// Whether a live measurement is possible on this platform, or why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeakPlatform {
    /// Desktop: the app's own traffic follows the system proxy / TUN.
    Measurable,
    /// Android / iOS: the app is excluded from its own VPN, so live results
    /// would describe the bypass, not the user's traffic. Judged from config.
    ConfigOnly { reason: &'static str, routes_ipv6: Option<bool>, dns_hijack: Option<bool> },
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
/// country or same network). No resolver at all while FakeIP / TUN hijack is
/// active means the lookups never left the kernel.
pub fn judge_dns(exit: &ExitSide, resolvers: &[ResolverInfo], hijacked: bool) -> LeakCheck {
    if resolvers.is_empty() {
        return if hijacked {
            LeakCheck::new("dns", LeakLevel::Safe, "dns_hijacked")
        } else {
            LeakCheck::new("dns", LeakLevel::Unknown, "dns_no_resolvers")
        };
    }
    if exit.country_code.is_none() && exit.network.is_none() {
        return LeakCheck::new("dns", LeakLevel::Unknown, "exit_unknown");
    }
    let foreign: Vec<&ResolverInfo> = resolvers
        .iter()
        .filter(|resolver| {
            let same_country = matches!((&resolver.country_code, &exit.country_code), (Some(a), Some(b)) if a.eq_ignore_ascii_case(b));
            let same_net = matches!((&resolver.network, &exit.network), (Some(a), Some(b)) if same_network(a, b));
            !(same_country || same_net)
        })
        .collect();
    if foreign.is_empty() {
        return LeakCheck::new("dns", LeakLevel::Safe, "dns_exit_side");
    }
    let detail = foreign
        .iter()
        .map(|resolver| {
            let mut text = resolver.ip.clone();
            let extra: Vec<&str> = [resolver.country_code.as_deref(), resolver.network.as_deref()].into_iter().flatten().collect();
            if !extra.is_empty() {
                text.push_str(&format!(" ({})", extra.join(", ")));
            }
            text
        })
        .collect::<Vec<_>>()
        .join("; ");
    LeakCheck::new("dns", LeakLevel::Risk, "dns_resolver_outside_exit").detail(detail).suggest(DNS_SUGGESTIONS)
}

/// Result of an IPv6-only request made directly (bypassing the proxy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ipv6Direct {
    /// No IPv6 egress at all.
    Unreachable,
    /// The address the IPv6-only endpoint saw.
    Address(String),
}

/// IPv6: a direct IPv6 request that reaches the internet from an address other
/// than the exit means IPv6 traffic bypasses the proxy.
pub fn judge_ipv6(exit: &ExitSide, direct: &Ipv6Direct) -> LeakCheck {
    match direct {
        Ipv6Direct::Unreachable => LeakCheck::new("ipv6", LeakLevel::Safe, "ipv6_no_egress"),
        Ipv6Direct::Address(address) => {
            let Ok(parsed) = address.trim().parse::<std::net::Ipv6Addr>() else {
                return LeakCheck::new("ipv6", LeakLevel::Unknown, "ipv6_bad_response");
            };
            if exit.has_ip(&parsed.to_string()) {
                LeakCheck::new("ipv6", LeakLevel::Safe, "ipv6_via_exit")
            } else if exit.ips.is_empty() {
                LeakCheck::new("ipv6", LeakLevel::Unknown, "exit_unknown")
            } else {
                LeakCheck::new("ipv6", LeakLevel::Risk, "ipv6_bypasses_proxy")
                    .detail(parsed.to_string())
                    .suggest(IPV6_SUGGESTIONS)
            }
        }
    }
}

fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                // 100.64.0.0/10 carrier-grade NAT and 198.18.0.0/15 (FakeIP / TUN).
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
                || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18))
        }
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || first == 0x2001 && v6.segments()[1] == 0x0db8)
        }
    }
}

/// WebRTC: public addresses discovered via STUN must all be exit addresses.
/// `candidates` is `None` when the WebView has no `RTCPeerConnection`.
pub fn judge_webrtc(exit: &ExitSide, candidates: Option<&[String]>) -> LeakCheck {
    let Some(candidates) = candidates else {
        return LeakCheck::new("webrtc", LeakLevel::Unknown, "webrtc_unsupported");
    };
    let mut public: Vec<std::net::IpAddr> = candidates
        .iter()
        .filter_map(|candidate| candidate.trim().parse::<std::net::IpAddr>().ok())
        .filter(is_public_ip)
        .collect();
    public.sort();
    public.dedup();
    if public.is_empty() {
        return LeakCheck::new("webrtc", LeakLevel::Safe, "webrtc_no_public_candidate");
    }
    if exit.ips.is_empty() {
        return LeakCheck::new("webrtc", LeakLevel::Unknown, "exit_unknown");
    }
    let leaked: Vec<String> = public.iter().filter(|ip| !exit.has_ip(&ip.to_string())).map(ToString::to_string).collect();
    if leaked.is_empty() {
        LeakCheck::new("webrtc", LeakLevel::Safe, "webrtc_matches_exit")
    } else {
        LeakCheck::new("webrtc", LeakLevel::Risk, "webrtc_exposes_address")
            .detail(leaked.join(", "))
            .suggest(WEBRTC_SUGGESTIONS)
    }
}

/// Platforms that cannot measure report `unknown` with the reason, plus any
/// configuration gaps as suggestions.
pub fn config_only_report(reason: &'static str, routes_ipv6: Option<bool>, dns_hijack: Option<bool>) -> LeakReport {
    let mut dns = LeakCheck::new("dns", LeakLevel::Unknown, reason);
    match dns_hijack {
        Some(true) => dns = dns.detail("config_dns_hijack_on"),
        Some(false) => dns = dns.detail("config_dns_hijack_off").suggest(&["dns-override", "dns-mode"]),
        None => {}
    }
    let mut ipv6 = LeakCheck::new("ipv6", LeakLevel::Unknown, reason);
    match routes_ipv6 {
        Some(true) => ipv6 = ipv6.detail("config_ipv6_routed"),
        Some(false) => ipv6 = ipv6.detail("config_ipv6_not_routed").suggest(&["ipv6"]),
        None => {}
    }
    LeakReport { dns, ipv6, webrtc: LeakCheck::new("webrtc", LeakLevel::Unknown, reason) }
}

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

/// Endpoints used by [`leak_test_with`]; tests point them at local servers.
#[derive(Debug, Clone)]
pub struct LeakEndpoints {
    pub dnsleak_base: String,
    pub dnsleak_domain: String,
    pub ipv6_url: String,
    pub timeouts: ProbeTimeouts,
}

impl Default for LeakEndpoints {
    fn default() -> Self {
        Self {
            dnsleak_base: "https://bash.ws".into(),
            dnsleak_domain: "bash.ws".into(),
            ipv6_url: "https://api6.ipify.org/".into(),
            timeouts: ProbeTimeouts { connect: Duration::from_secs(3), per_request: Duration::from_secs(6) },
        }
    }
}

#[derive(Debug, Clone)]
pub struct LeakTestInput {
    pub proxy_url: String,
    pub exit: ExitSide,
    pub platform: LeakPlatform,
    /// FakeIP or TUN DNS hijack is active.
    pub dns_hijacked: bool,
    /// STUN candidates gathered by the WebView; `None` when unsupported.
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
    leak_test_with(input, &LeakEndpoints::default(), &|hosts| resolve_with_system(hosts, Duration::from_secs(4)), cancel)
}

/// DNS via bash.ws (id and result fetched through the proxy, probe names
/// resolved by the app through the system resolver), IPv6 via a direct
/// IPv6-only request compared with the same request through the proxy, and
/// WebRTC from the supplied candidates. Never changes any setting.
pub fn leak_test_with(
    input: &LeakTestInput,
    endpoints: &LeakEndpoints,
    resolve: &dyn Fn(Vec<String>),
    cancel: &AtomicBool,
) -> LeakReport {
    if let LeakPlatform::ConfigOnly { reason, routes_ipv6, dns_hijack } = input.platform {
        return config_only_report(reason, routes_ipv6, dns_hijack);
    }
    let cancelled = || cancel.load(Ordering::SeqCst);
    let cancelled_report = || LeakReport {
        dns: LeakCheck::new("dns", LeakLevel::Unknown, REASON_CANCELLED),
        ipv6: LeakCheck::new("ipv6", LeakLevel::Unknown, REASON_CANCELLED),
        webrtc: LeakCheck::new("webrtc", LeakLevel::Unknown, REASON_CANCELLED),
    };
    let (Ok(proxied), Ok(direct)) = (
        probe_agent(Some(&input.proxy_url), endpoints.timeouts),
        probe_agent(None, endpoints.timeouts),
    ) else {
        let failed = |id| LeakCheck::new(id, LeakLevel::Unknown, "request_failed");
        return LeakReport { dns: failed("dns"), ipv6: failed("ipv6"), webrtc: failed("webrtc") };
    };
    if cancelled() {
        return cancelled_report();
    }

    let mut exit = input.exit.clone();
    let base = endpoints.dnsleak_base.trim_end_matches('/');
    let dns = match text_body(&fetch(&proxied, &format!("{base}/id"))) {
        Some(id) if id.bytes().all(|byte| byte.is_ascii_alphanumeric()) => {
            resolve((1..=10).map(|n| format!("{n}.{id}.{}", endpoints.dnsleak_domain)).collect());
            if cancelled() {
                return cancelled_report();
            }
            let result = fetch(&proxied, &format!("{base}/dnsleak/test/{id}?json"));
            if result.status == 200 {
                let (resolvers, exits) = dnsleak_from_body(&result.body);
                if let Some(seen) = exits.first() {
                    exit.country_code = exit.country_code.or_else(|| seen.country_code.clone());
                    exit.network = exit.network.or_else(|| seen.network.clone());
                }
                judge_dns(&exit, &resolvers, input.dns_hijacked)
            } else {
                LeakCheck::new("dns", LeakLevel::Unknown, "request_failed")
            }
        }
        _ => LeakCheck::new("dns", LeakLevel::Unknown, "request_failed"),
    };
    if cancelled() {
        return cancelled_report();
    }

    // The exit's own IPv6 (if the proxy has one) is an exit address too.
    if let Some(v6) = text_body(&fetch(&proxied, &endpoints.ipv6_url)) {
        if v6.parse::<std::net::Ipv6Addr>().is_ok() && !exit.has_ip(&v6) {
            exit.ips.push(v6);
        }
    }
    if cancelled() {
        return cancelled_report();
    }
    let direct_v6 = fetch(&direct, &endpoints.ipv6_url);
    let ipv6 = match text_body(&direct_v6) {
        Some(address) => judge_ipv6(&exit, &Ipv6Direct::Address(address)),
        None if direct_v6.status == 0 => judge_ipv6(&exit, &Ipv6Direct::Unreachable),
        None => LeakCheck::new("ipv6", LeakLevel::Unknown, "request_failed"),
    };

    let webrtc = judge_webrtc(&exit, input.webrtc_candidates.as_deref());
    LeakReport { dns, ipv6, webrtc }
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
        let blocked = one("gemini", 200, "https://gemini.google.com/", "x,2,1,200,\"HKG\",z");
        assert_eq!(blocked, ProbeVerdict::unavailable("unsupported_region", Some("HKG".into())));
        assert_eq!(one("gemini", 404, "", "").status, ProbeStatus::Failed);
    }

    #[test]
    fn netflix_distinguishes_full_originals_only_and_unavailable() {
        let page = |status, url: &str, body: &str| ProbeResponse::new(status, url, &[], body);
        let full = classify(
            "netflix",
            &[page(200, "https://www.netflix.com/sg-en/title/81280792", ""), page(200, "https://www.netflix.com/sg-en/title/70143836", "")],
        );
        assert_eq!(full, ProbeVerdict::available(Some("SG".into())));
        let originals = classify(
            "netflix",
            &[
                page(200, "https://www.netflix.com/title/81280792", r#"{"requestCountry":{"id":"tw","supportedLocales":[]}}"#),
                page(404, "https://www.netflix.com/title/70143836", ""),
            ],
        );
        assert_eq!(originals, ProbeVerdict::restricted("originals_only", Some("TW".into())));
        let none = classify("netflix", &[page(404, "", ""), page(404, "", "")]);
        assert_eq!(none, ProbeVerdict::unavailable("unsupported_region", None));
        let banned = classify("netflix", &[page(403, "", ""), page(403, "", "")]);
        assert_eq!(banned, ProbeVerdict::unavailable("blocked", None));
        let us = classify("netflix", &[page(200, "https://www.netflix.com/title/81280792", ""), page(200, "https://www.netflix.com/title/70143836", "\"countryCode\":\"US\"")]);
        assert_eq!(us.region.as_deref(), Some("US"));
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
                    respond(&mut stream, &status, &body);
                    active.fetch_sub(1, Ordering::SeqCst);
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
        ServiceProbe { id, name: id, urls, judge }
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
        for _ in 0..8 {
            services.push(fake_service("ok", OK));
        }
        let cancel = AtomicBool::new(false);
        let results = run_service_probe(&proxy, &services, &cancel).unwrap();
        assert_eq!(results.len(), 10);
        assert_eq!(results[0].verdict, ProbeVerdict::failed("http_500"));
        assert_eq!(results[1].verdict.status, ProbeStatus::Unavailable);
        assert!(results[2..].iter().all(|row| row.verdict == ProbeVerdict::available(Some("SG".into()))));
        let peak = peak.load(Ordering::SeqCst);
        assert!(peak <= PROBE_CONCURRENCY && peak >= 2, "peak {peak}");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 10);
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

    #[test]
    fn dns_judgement_compares_resolvers_with_the_exit() {
        let safe = judge_dns(&exit_sg(), &[resolver("8.8.8.8", "SG", "Google LLC"), resolver("1.1.1.1", "US", "DigitalOcean LLC")], false);
        assert_eq!((safe.level, safe.reason), (LeakLevel::Safe, "dns_exit_side"));
        assert!(safe.suggestions.is_empty());

        let leak = judge_dns(&exit_sg(), &[resolver("8.8.8.8", "SG", "Google LLC"), resolver("202.96.128.86", "CN", "China Telecom")], false);
        assert_eq!((leak.level, leak.reason), (LeakLevel::Risk, "dns_resolver_outside_exit"));
        assert_eq!(leak.detail.as_deref(), Some("202.96.128.86 (CN, China Telecom)"));
        assert_eq!(leak.suggestions, DNS_SUGGESTIONS);

        assert_eq!(judge_dns(&exit_sg(), &[], true).level, LeakLevel::Safe);
        assert_eq!(judge_dns(&exit_sg(), &[], false).reason, "dns_no_resolvers");
        assert_eq!(judge_dns(&ExitSide::default(), &[resolver("8.8.8.8", "US", "Google")], false).reason, "exit_unknown");
    }

    #[test]
    fn ipv6_judgement_flags_direct_addresses_outside_the_exit() {
        assert_eq!(judge_ipv6(&exit_sg(), &Ipv6Direct::Unreachable).level, LeakLevel::Safe);
        let leak = judge_ipv6(&exit_sg(), &Ipv6Direct::Address("2408:8000::1".into()));
        assert_eq!((leak.level, leak.reason), (LeakLevel::Risk, "ipv6_bypasses_proxy"));
        assert_eq!(leak.suggestions, IPV6_SUGGESTIONS);
        let mut exit = exit_sg();
        exit.ips.push("2400:6180:0:d0::1".into());
        assert_eq!(judge_ipv6(&exit, &Ipv6Direct::Address("2400:6180:0:D0:0::1".into())).level, LeakLevel::Safe);
        assert_eq!(judge_ipv6(&exit_sg(), &Ipv6Direct::Address("garbage".into())).level, LeakLevel::Unknown);
        assert_eq!(judge_ipv6(&ExitSide::default(), &Ipv6Direct::Address("2408::1".into())).reason, "exit_unknown");
    }

    #[test]
    fn webrtc_judgement_ignores_private_candidates() {
        assert_eq!(judge_webrtc(&exit_sg(), None).reason, "webrtc_unsupported");
        let private = ["192.168.1.2".to_string(), "fe80::1".into(), "198.18.0.1".into(), "not-ip.local".into()];
        assert_eq!(judge_webrtc(&exit_sg(), Some(&private)).reason, "webrtc_no_public_candidate");
        let same = ["198.51.100.7".to_string(), "10.0.0.2".into()];
        assert_eq!(judge_webrtc(&exit_sg(), Some(&same)).level, LeakLevel::Safe);
        let leak = ["203.0.113.50".to_string(), "198.51.100.7".into()];
        let risk = judge_webrtc(&ExitSide { ips: vec!["192.0.2.1".into()], ..exit_sg() }, Some(&["8.8.4.4".to_string()]));
        assert_eq!((risk.level, risk.detail.as_deref()), (LeakLevel::Risk, Some("8.8.4.4")));
        assert_eq!(risk.suggestions, WEBRTC_SUGGESTIONS);
        // Documentation ranges are not public; the exit match keeps this safe.
        assert_eq!(judge_webrtc(&exit_sg(), Some(&leak)).level, LeakLevel::Safe);
    }

    #[test]
    fn unmeasurable_platforms_report_unknown_with_reason_and_config_hints() {
        let report = config_only_report("platform_app_excluded", Some(false), Some(true));
        for check in [&report.dns, &report.ipv6, &report.webrtc] {
            assert_eq!((check.level, check.reason), (LeakLevel::Unknown, "platform_app_excluded"));
        }
        assert_eq!(report.dns.detail.as_deref(), Some("config_dns_hijack_on"));
        assert!(report.dns.suggestions.is_empty());
        assert_eq!(report.ipv6.suggestions, ["ipv6"]);

        let input = LeakTestInput {
            proxy_url: "http://127.0.0.1:9".into(),
            exit: exit_sg(),
            platform: LeakPlatform::ConfigOnly { reason: "platform_app_excluded", routes_ipv6: None, dns_hijack: Some(false) },
            dns_hijacked: false,
            webrtc_candidates: None,
        };
        // No network access happens on config-only platforms.
        let report = leak_test_with(&input, &LeakEndpoints::default(), &|_| panic!("must not resolve"), &AtomicBool::new(false));
        assert_eq!(report.dns.suggestions, ["dns-override", "dns-mode"]);
        assert_eq!(report.webrtc.level, LeakLevel::Unknown);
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

    #[test]
    fn leak_test_fetches_through_proxy_and_judges_every_item() {
        let (proxy, seen, _) = spawn_proxy(|line| {
            let none = Duration::ZERO;
            if line.contains("/id ") {
                ("200 OK".into(), "abc123\n".into(), none)
            } else if line.contains("/dnsleak/test/abc123?json") {
                (
                    "200 OK".into(),
                    r#"[{"ip":"198.51.100.7","country":"SG","asn":"DigitalOcean, LLC","type":"ip"},{"ip":"202.96.128.86","country":"CN","asn":"China Telecom","type":"dns"}]"#.into(),
                    none,
                )
            } else {
                // The proxy has no IPv6 exit.
                ("502 Bad Gateway".into(), String::new(), none)
            }
        });
        // Direct IPv6 endpoint (no proxy) that reports a home address.
        let direct = TcpListener::bind("127.0.0.1:0").unwrap();
        let direct_url = format!("http://127.0.0.1:{}/", direct.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for stream in direct.incoming() {
                let Ok(mut stream) = stream else { break };
                let _ = read_request_line(&mut stream);
                respond(&mut stream, "200 OK", "2408:8000::1");
            }
        });
        let resolved = Mutex::new(Vec::new());
        let endpoints = LeakEndpoints {
            dnsleak_base: "http://bash.invalid".into(),
            dnsleak_domain: "bash.invalid".into(),
            ipv6_url: direct_url.clone(),
            timeouts: ProbeTimeouts { connect: Duration::from_secs(1), per_request: Duration::from_secs(2) },
        };
        let input = LeakTestInput {
            proxy_url: proxy,
            exit: ExitSide { ips: vec!["198.51.100.7".into()], ..Default::default() },
            platform: LeakPlatform::Measurable,
            dns_hijacked: false,
            webrtc_candidates: Some(vec!["198.51.100.7".into()]),
        };
        let report = leak_test_with(&input, &endpoints, &|hosts| resolved.lock().unwrap().extend(hosts), &AtomicBool::new(false));
        assert_eq!(report.dns.level, LeakLevel::Risk, "{:?}", report.dns);
        assert_eq!(report.ipv6.level, LeakLevel::Risk, "{:?}", report.ipv6);
        assert_eq!(report.webrtc.level, LeakLevel::Safe);
        let resolved = resolved.into_inner().unwrap();
        assert_eq!(resolved.len(), 10);
        assert_eq!(resolved[0], "1.abc123.bash.invalid");
        let seen = seen.lock().unwrap();
        assert!(seen.iter().any(|line| line.starts_with("GET http://bash.invalid/id ")), "{seen:?}");
        assert!(seen.iter().any(|line| line.starts_with("GET http://bash.invalid/dnsleak/test/abc123?json ")), "{seen:?}");
        assert!(seen.iter().any(|line| line.starts_with(&format!("GET {direct_url} "))), "{seen:?}");

        let cancelled = leak_test_with(&input, &endpoints, &|_| {}, &AtomicBool::new(true));
        assert_eq!(cancelled.dns.reason, REASON_CANCELLED);
    }
}
