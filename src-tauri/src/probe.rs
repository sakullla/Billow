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
    let base = endpoints.dnsleak_base.trim_end_matches('/');
    let dns = match text_body(&fetch(&proxied, &format!("{base}/id"))) {
        Some(id) if id.bytes().all(|byte| byte.is_ascii_alphanumeric()) => {
            if cancelled() {
                LeakCheck::incomplete("dns", REASON_CANCELLED)
            } else {
                let name = |n: usize| format!("{n}.{id}.{}", endpoints.dnsleak_domain);
                let kernel_names: Vec<String> = (1..=DNS_PROXIED_PROBES).map(name).collect();
                let system = matches!(input.platform, LeakPlatform::SystemProxy | LeakPlatform::Tunnel);
                let local = std::thread::scope(|scope| {
                    let local = endpoints
                        .dnsleak_direct_base
                        .as_deref()
                        .map(|direct_base| scope.spawn(|| local_network(&direct, direct_base, cancel)));
                    request_through_kernel(&proxied, &kernel_names, cancel);
                    if system && !cancelled() {
                        resolve((DNS_PROXIED_PROBES + 1..=DNS_PROXIED_PROBES + DNS_SYSTEM_PROBES).map(name).collect());
                    }
                    local.and_then(|handle| handle.join().ok().flatten())
                });
                if cancelled() {
                    LeakCheck::incomplete("dns", REASON_CANCELLED)
                } else {
                    let result = fetch(&proxied, &format!("{base}/dnsleak/test/{id}?json"));
                    if result.status == 200 {
                        let (resolvers, exits) = dnsleak_from_body(&result.body);
                        for seen in &exits {
                            exit.add_ip(&seen.ip);
                        }
                        if let Some(seen) = exits.first() {
                            exit.country_code = exit.country_code.or_else(|| seen.country_code.clone());
                            exit.network = exit.network.or_else(|| seen.network.clone());
                        }
                        let check = judge_dns(&exit, local.as_ref(), &resolvers, input.dns_hijacked);
                        if system { check.with(LeakEvidence::new(EVIDENCE_FACT, FACT_SYSTEM_RESOLVER)) } else { check }
                    } else if cancelled() {
                        LeakCheck::incomplete("dns", REASON_CANCELLED)
                    } else {
                        LeakCheck::incomplete("dns", "request_failed")
                    }
                }
            }
        }
        _ if cancelled() => LeakCheck::incomplete("dns", REASON_CANCELLED),
        _ => LeakCheck::incomplete("dns", "request_failed"),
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
    // The exit's own IPv6 (if the proxy has one) is an exit address too.
    if let Some(v6) = text_body(&fetch(&proxied, &endpoints.ipv6_url)) {
        if v6.parse::<std::net::Ipv6Addr>().is_ok() {
            exit.add_ip(&v6);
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
    let direct_v6 = fetch(&direct, &endpoints.ipv6_url);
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
                    while let Ok((size, client)) = relay.recv_from(&mut buffer) {
                        let datagram = buffer[..size].to_vec();
                        assert_eq!(&datagram[..3], &[0, 0, 0]);
                        let target = match datagram[3] {
                            0x01 => std::net::SocketAddr::from((
                                [datagram[4], datagram[5], datagram[6], datagram[7]],
                                u16::from_be_bytes([datagram[8], datagram[9]]),
                            )),
                            other => panic!("unexpected atyp {other}"),
                        };
                        seen.lock().unwrap().push(target.to_string());
                        if mode == SocksMode::Blackhole {
                            continue;
                        }
                        let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                        let _ = upstream.set_read_timeout(Some(Duration::from_secs(1)));
                        upstream.send_to(&datagram[10..], target).unwrap();
                        let mut answer = [0u8; 1500];
                        if let Ok((n, from)) = upstream.recv_from(&mut answer) {
                            let mut wrapped = vec![0, 0, 0];
                            wrapped.extend_from_slice(&socks_address(&from.ip().to_string(), from.port()));
                            wrapped.extend_from_slice(&answer[..n]);
                            let _ = relay.send_to(&wrapped, client);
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
        let outcome = stun_via_socks5(socks, &servers, Duration::from_secs(2), &AtomicBool::new(false));
        assert_eq!(outcome, StunOutcome::Mapped("198.51.100.7:40000".parse().unwrap()));
        assert!(targets.lock().unwrap().contains(&stun), "{targets:?}");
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
}
