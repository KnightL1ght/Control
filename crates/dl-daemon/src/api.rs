use chrono::Local;
use dl_core::{
    parse_website_entry, AppTarget, BlockMode, DomainTarget, HardcoreSettings, KeywordTarget,
    LocalTimeContext, MutationError, RemoteListSubscription, RepeatPattern, ScheduleRule,
    StateCommand, TimeWindow, UsageLimitRule, WebsiteEntry, WeekdayMask,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

use crate::runtime::DaemonRuntime;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLE_CSS: &str = include_str!("../ui/style.css");
const APP_JS: &str = include_str!("../ui/app.js");

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_HTTP: usize = 32;

fn generate_session_token() -> String {
    format!(
        "{:032x}{:032x}",
        Uuid::new_v4().as_u128(),
        Uuid::new_v4().as_u128()
    )
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct ActiveConnGuard(Arc<AtomicUsize>);
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    Get,
    Post,
    Put,
    Delete,
    Options,
    Head,
    Other,
}

impl Method {
    fn parse(s: &str) -> Self {
        match s {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "DELETE" => Self::Delete,
            "OPTIONS" => Self::Options,
            "HEAD" => Self::Head,
            _ => Self::Other,
        }
    }
}

struct HttpRequest {
    method: Method,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

pub fn serve_http(
    port: u16,
    runtime: Arc<Mutex<DaemonRuntime>>,
    shutdown: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr)
        .map_err(|e| anyhow::anyhow!("Failed binding HTTP API on {}: {}", addr, e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| anyhow::anyhow!("Failed setting nonblocking listener: {}", e))?;
    let session_token: Arc<str> = Arc::from(generate_session_token());
    let active_conns = Arc::new(AtomicUsize::new(0));
    tracing::info!("Control UI/API listening on http://{}", addr);

    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let prev = active_conns.fetch_add(1, Ordering::SeqCst);
                if prev >= MAX_CONCURRENT_HTTP {
                    active_conns.fetch_sub(1, Ordering::SeqCst);
                    let resp = err_response(503, "BUSY", "Too many concurrent connections");
                    write_http_response(&mut stream, &resp, false);
                    continue;
                }
                let rt = Arc::clone(&runtime);
                let tok = Arc::clone(&session_token);
                let guard = ActiveConnGuard(Arc::clone(&active_conns));
                std::thread::spawn(move || {
                    let _guard = guard;
                    handle_connection(stream, port, &rt, &tok);
                });
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                tracing::warn!("HTTP accept error: {}", e);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, u16> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(431);
        }
        match stream.read(&mut tmp) {
            Ok(0) => return Err(400),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(400),
        }
    };

    let header_text = std::str::from_utf8(&buf[..header_end]).map_err(|_| 400u16)?;
    let mut lines = header_text.split("\r\n");
    let req_line = lines.next().ok_or(400u16)?;
    let mut parts = req_line.split_whitespace();
    let method_str = parts.next().ok_or(400u16)?;
    let url = parts.next().ok_or(400u16)?.to_string();
    let method = Method::parse(method_str);

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    let mut expect_continue = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_string();
            let val = v.trim().to_string();
            if name.eq_ignore_ascii_case("Content-Length") {
                content_length = val.parse::<usize>().map_err(|_| 400u16)?;
                if content_length > MAX_BODY_BYTES {
                    return Err(413);
                }
            } else if name.eq_ignore_ascii_case("Expect")
                && val.eq_ignore_ascii_case("100-continue")
            {
                expect_continue = true;
            }
            headers.push((name, val));
        }
    }

    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    if expect_continue && body.len() < content_length {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }
    if content_length > body.len() {
        let remaining = content_length - body.len();
        let old_len = body.len();
        body.resize(old_len + remaining, 0);
        stream
            .read_exact(&mut body[old_len..])
            .map_err(|_| 400u16)?;
    } else if body.len() > content_length {
        body.truncate(content_length);
    }

    Ok(HttpRequest {
        method,
        url,
        headers,
        body,
    })
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse, head_only: bool) {
    let header = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'\r\n\
         Connection: close\r\n\r\n",
        resp.status,
        status_reason(resp.status),
        resp.content_type,
        resp.body.len(),
    );
    let _ = stream.write_all(header.as_bytes());
    if !head_only && !resp.body.is_empty() {
        let _ = stream.write_all(&resp.body);
    }
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn handle_connection(
    mut stream: TcpStream,
    port: u16,
    runtime: &Arc<Mutex<DaemonRuntime>>,
    session_token: &str,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    match read_http_request(&mut stream) {
        Ok(req) => {
            let head_only = req.method == Method::Head;
            let resp = handle_request(req, port, runtime, session_token);
            write_http_response(&mut stream, &resp, head_only);
        }
        Err(status) => {
            let resp = err_response(status, "BAD_REQUEST", "Malformed HTTP request");
            write_http_response(&mut stream, &resp, false);
        }
    }
}

fn header_value<'a>(req: &'a HttpRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn validate_security_headers(
    req: &HttpRequest,
    port: u16,
    session_token: &str,
) -> Result<(), (u16, &'static str)> {
    // 1. Strict required Host header check (blocks DNS rebinding)
    let allowed_ip = format!("127.0.0.1:{}", port);
    let allowed_lh = format!("localhost:{}", port);
    let Some(host) = header_value(req, "Host") else {
        return Err((403, "MISSING_HOST"));
    };
    let h = host.trim().to_ascii_lowercase();
    if h != allowed_ip && h != allowed_lh {
        return Err((403, "FORBIDDEN_HOST"));
    }

    // 2. Reject cross-site browser requests via Fetch Metadata
    if let Some(fetch_site) = header_value(req, "Sec-Fetch-Site") {
        let fs = fetch_site.trim().to_ascii_lowercase();
        if fs != "same-origin" && fs != "none" {
            return Err((403, "FORBIDDEN_FETCH_SITE"));
        }
    }

    // 3. CSRF + per-session token protection on all mutating endpoints
    let is_mutating = matches!(req.method, Method::Post | Method::Put | Method::Delete);
    if is_mutating {
        if let Some(origin) = header_value(req, "Origin") {
            let o = origin.trim().to_ascii_lowercase();
            let ok_origin = o == format!("http://127.0.0.1:{}", port)
                || o == format!("http://localhost:{}", port);
            if !ok_origin {
                return Err((403, "FORBIDDEN_ORIGIN"));
            }
        }
        if header_value(req, "X-DL-Client").unwrap_or("") != "ui" {
            return Err((403, "MISSING_CLIENT_HEADER"));
        }
        let provided_token = header_value(req, "X-Control-Token").unwrap_or("");
        if !constant_time_str_eq(provided_token, session_token) {
            return Err((403, "INVALID_TOKEN"));
        }
    }

    Ok(())
}

fn json_response(status: u16, body: &impl Serialize) -> HttpResponse {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    HttpResponse {
        status,
        content_type: "application/json",
        body: payload,
    }
}

fn text_response(status: u16, content_type: &'static str, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        content_type,
        body: body.as_bytes().to_vec(),
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
    detail: String,
}

fn err_response(status: u16, code: &str, detail: impl Into<String>) -> HttpResponse {
    json_response(
        status,
        &ErrorBody {
            error: code.to_string(),
            detail: detail.into(),
        },
    )
}

fn map_mutation_err(e: MutationError) -> HttpResponse {
    match e {
        MutationError::LockedImmutable(msg) => err_response(403, "LOCKED_IMMUTABLE", msg),
        MutationError::ValidationError(msg) => err_response(400, "VALIDATION_ERROR", msg),
        MutationError::NotFound(msg) => err_response(404, "NOT_FOUND", msg),
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(req: &HttpRequest) -> Result<T, String> {
    serde_json::from_slice(&req.body).map_err(|e| format!("Invalid JSON: {}", e))
}

#[derive(Deserialize)]
struct InstantLockReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    duration_minutes: Option<u64>,
    #[serde(default)]
    indefinite: bool,
    #[serde(default)]
    apps: Vec<String>,
    #[serde(default)]
    app_mode: BlockMode,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    hardcore: bool,
}

#[derive(Deserialize)]
struct ExtendLockReq {
    #[serde(default)]
    add_minutes: u64,
    #[serde(default)]
    make_indefinite: bool,
}

#[derive(Deserialize)]
struct TightenLockReq {
    #[serde(default)]
    apps: Vec<String>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    enable_hardcore: bool,
}

#[derive(Deserialize)]
struct ScheduleReq {
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    repeat: RepeatPattern,
    #[serde(default)]
    all_day: bool,
    #[serde(default = "default_all_days")]
    days_mask: u8,
    #[serde(default)]
    windows: Vec<TimeWindow>,
    #[serde(default)]
    apps: Vec<String>,
    #[serde(default)]
    app_mode: BlockMode,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    hardcore: bool,
}

fn default_all_days() -> u8 {
    WeekdayMask::ALL
}

fn normalize_repeat_anchor(repeat: RepeatPattern) -> RepeatPattern {
    match repeat {
        RepeatPattern::IntervalDays {
            every_n_days,
            anchor_epoch_day: 0,
        } => {
            let today = LocalTimeContext::from_naive(Local::now().naive_local()).epoch_day;
            RepeatPattern::IntervalDays {
                every_n_days,
                anchor_epoch_day: today,
            }
        }
        other => other,
    }
}

#[derive(Deserialize)]
struct UsageLimitReq {
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    apps: Vec<String>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    daily_limit_minutes: u64,
    #[serde(default = "default_true")]
    lock_remainder_of_day: bool,
    #[serde(default)]
    hardcore: bool,
}

#[derive(Deserialize)]
struct RemoteListReq {
    name: String,
    url: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    always_on: bool,
    #[serde(default)]
    hardcore: bool,
    #[serde(default = "default_sync_hours")]
    sync_interval_hours: u32,
}

#[derive(Deserialize)]
struct KeywordExceptionsReq {
    #[serde(default)]
    exceptions: Vec<String>,
}

fn percent_decode_segment(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn default_sync_hours() -> u32 {
    12
}

fn default_true() -> bool {
    true
}

fn parse_apps(raw: &[String]) -> Vec<AppTarget> {
    raw.iter().filter_map(AppTarget::new).collect()
}

/// Parses mixed entries from `raw_domains` (domains like `youtube.com` OR keywords like `shorts`, `*reels*`, `kw:gambling`)
/// combined with explicit `raw_keywords`, deduplicating both lists.
fn parse_websites_and_keywords(
    raw_domains: &[String],
    raw_keywords: &[String],
) -> (Vec<DomainTarget>, Vec<KeywordTarget>) {
    let mut domains = BTreeSet::new();
    let mut keywords = BTreeSet::new();

    for entry in raw_domains {
        match parse_website_entry(entry) {
            Some(WebsiteEntry::Domain(d)) => {
                domains.insert(d);
            }
            Some(WebsiteEntry::Keyword(k)) => {
                keywords.insert(k);
            }
            None => {}
        }
    }
    for kw in raw_keywords {
        if let Some(k) = KeywordTarget::new(kw) {
            keywords.insert(k);
        }
    }

    (domains.into_iter().collect(), keywords.into_iter().collect())
}

fn handle_request(
    req: HttpRequest,
    port: u16,
    runtime: &Arc<Mutex<DaemonRuntime>>,
    session_token: &str,
) -> HttpResponse {
    if let Err((code, msg)) = validate_security_headers(&req, port, session_token) {
        return err_response(code, msg, "Security header check failed");
    }

    let url = req.url.split('?').next().unwrap_or("/").to_string();
    let method = if req.method == Method::Head {
        Method::Get
    } else {
        req.method
    };

    match (method, url.as_str()) {
        // Embedded UI assets (inject per-session CSRF token into index.html)
        (Method::Get, "/") | (Method::Get, "/index.html") => {
            let meta = format!(
                "<meta name=\"control-token\" content=\"{}\" />\n</head>",
                session_token
            );
            let html = INDEX_HTML.replacen("</head>", &meta, 1);
            text_response(200, "text/html; charset=utf-8", &html)
        }
        (Method::Get, "/style.css") => text_response(200, "text/css; charset=utf-8", STYLE_CSS),
        (Method::Get, "/app.js") => {
            text_response(200, "application/javascript; charset=utf-8", APP_JS)
        }

        // Status (caps huge remote-list domain arrays in JSON preview while keeping exact counts)
        (Method::Get, "/api/status") => {
            let rt = runtime.lock().unwrap();
            let apps_count = rt.snapshot.blocked_apps.len();
            let domains_count = rt.snapshot.blocked_domains.len();
            let keywords_count = rt.snapshot.blocked_keywords.len();
            let mut snap_preview = rt.snapshot.clone();
            if snap_preview.blocked_domains.len() > 250 {
                snap_preview.blocked_domains =
                    snap_preview.blocked_domains.into_iter().take(250).collect();
            }
            json_response(
                200,
                &serde_json::json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "dev_bypass_enabled": cfg!(feature = "dev-bypass"),
                    "effective_utc": rt.effective_utc,
                    "clock_tampered": rt.state.clock_state.tamper_detected,
                    "blocked_apps_count": apps_count,
                    "blocked_domains_count": domains_count,
                    "blocked_keywords_count": keywords_count,
                    "snapshot": snap_preview,
                    "health": rt.health(),
                    "warnings": rt.last_warnings,
                }),
            )
        }

        // Full state
        (Method::Get, "/api/state") => {
            let rt = runtime.lock().unwrap();
            json_response(
                200,
                &serde_json::json!({
                    "schedules": rt.state.schedules,
                    "usage_limits": rt.state.usage_limits,
                    "instant_locks": rt.state.instant_locks,
                    "remote_lists": rt.state.remote_lists,
                    "keyword_exceptions": rt.state.keyword_exceptions,
                    "hardcore_defaults": rt.state.hardcore_defaults,
                    "usage_seconds_by_rule": rt.state.usage_seconds_by_rule,
                    "audit_log": rt.state.audit_log.iter().rev().take(100).collect::<Vec<_>>(),
                }),
            )
        }

        // Running processes picker (legacy) & installed+running searchable apps picker
        (Method::Get, "/api/processes") => {
            let rt = runtime.lock().unwrap();
            let procs = rt.backend.running_processes();
            json_response(200, &serde_json::json!({ "processes": procs }))
        }
        (Method::Get, "/api/apps") => {
            let rt = runtime.lock().unwrap();
            let apps = rt.backend.discover_apps();
            json_response(200, &serde_json::json!({ "apps": apps }))
        }

        // Start instant lock
        (Method::Post, "/api/lock/instant") => match read_json::<InstantLockReq>(&req) {
            Ok(body) => {
                let (domains, keywords) = parse_websites_and_keywords(&body.domains, &body.keywords);
                let mut rt = runtime.lock().unwrap();
                let cmd = StateCommand::StartInstantLock {
                    name: body.name,
                    duration_secs: body.duration_minutes.unwrap_or(0).saturating_mul(60),
                    indefinite: body.indefinite,
                    apps: parse_apps(&body.apps),
                    app_mode: body.app_mode,
                    domains,
                    keywords,
                    hardcore: body.hardcore,
                    lock_config: true,
                };
                match rt.mutate(cmd) {
                    Ok(()) => json_response(200, &serde_json::json!({ "ok": true, "snapshot": rt.snapshot })),
                    Err(e) => map_mutation_err(e),
                }
            }
            Err(e) => err_response(400, "BAD_REQUEST", e),
        },

        // Extend instant lock: POST /api/lock/instant/:id/extend
        (Method::Post, path)
            if path.starts_with("/api/lock/instant/") && path.ends_with("/extend") =>
        {
            let id_str = path
                .strip_prefix("/api/lock/instant/")
                .and_then(|s| s.strip_suffix("/extend"))
                .unwrap_or("");
            match (Uuid::parse_str(id_str), read_json::<ExtendLockReq>(&req)) {
                (Ok(id), Ok(body)) => {
                    let mut rt = runtime.lock().unwrap();
                    let cmd = if body.make_indefinite {
                        StateCommand::PromoteInstantLockToIndefinite { id }
                    } else {
                        StateCommand::ExtendInstantLock {
                            id,
                            add_secs: body.add_minutes.saturating_mul(60),
                        }
                    };
                    match rt.mutate(cmd) {
                        Ok(()) => {
                            let mut snap_preview = rt.snapshot.clone();
                            if snap_preview.blocked_domains.len() > 250 {
                                snap_preview.blocked_domains =
                                    snap_preview.blocked_domains.into_iter().take(250).collect();
                            }
                            json_response(
                                200,
                                &serde_json::json!({
                                    "ok": true,
                                    "snapshot": snap_preview,
                                    "instant_locks": rt.state.instant_locks,
                                }),
                            )
                        }
                        Err(e) => map_mutation_err(e),
                    }
                }
                _ => err_response(400, "BAD_REQUEST", "Invalid lock id or body"),
            }
        }

        // Tighten active/indefinite instant lock: POST /api/lock/instant/:id/tighten
        (Method::Post, path)
            if path.starts_with("/api/lock/instant/") && path.ends_with("/tighten") =>
        {
            let id_str = path
                .strip_prefix("/api/lock/instant/")
                .and_then(|s| s.strip_suffix("/tighten"))
                .unwrap_or("");
            match (Uuid::parse_str(id_str), read_json::<TightenLockReq>(&req)) {
                (Ok(id), Ok(body)) => {
                    let (add_domains, add_keywords) =
                        parse_websites_and_keywords(&body.domains, &body.keywords);
                    let mut rt = runtime.lock().unwrap();
                    match rt.mutate(StateCommand::TightenInstantLock {
                        id,
                        add_apps: parse_apps(&body.apps),
                        add_domains,
                        add_keywords,
                        enable_hardcore: body.enable_hardcore,
                    }) {
                        Ok(()) => json_response(200, &serde_json::json!({ "ok": true, "snapshot": rt.snapshot })),
                        Err(e) => map_mutation_err(e),
                    }
                }
                _ => err_response(400, "BAD_REQUEST", "Invalid lock id or body"),
            }
        }

        // Schedules CRUD
        (Method::Post, "/api/schedules") => match read_json::<ScheduleReq>(&req) {
            Ok(body) => {
                let (domains, keywords) = parse_websites_and_keywords(&body.domains, &body.keywords);
                let rule = ScheduleRule {
                    id: Uuid::new_v4(),
                    name: body.name,
                    enabled: body.enabled,
                    repeat: normalize_repeat_anchor(body.repeat),
                    all_day: body.all_day,
                    days: WeekdayMask(body.days_mask),
                    windows: body.windows,
                    apps: parse_apps(&body.apps),
                    app_mode: body.app_mode,
                    domains,
                    keywords,
                    hardcore: body.hardcore,
                };
                let id = rule.id;
                let mut rt = runtime.lock().unwrap();
                match rt.mutate(StateCommand::CreateSchedule(rule)) {
                    Ok(()) => json_response(200, &serde_json::json!({ "ok": true, "id": id })),
                    Err(e) => map_mutation_err(e),
                }
            }
            Err(e) => err_response(400, "BAD_REQUEST", e),
        },
        (Method::Put, path) if path.starts_with("/api/schedules/") => {
            let id_str = path.trim_start_matches("/api/schedules/");
            match (Uuid::parse_str(id_str), read_json::<ScheduleReq>(&req)) {
                (Ok(id), Ok(body)) => {
                    let (domains, keywords) =
                        parse_websites_and_keywords(&body.domains, &body.keywords);
                    let rule = ScheduleRule {
                        id,
                        name: body.name,
                        enabled: body.enabled,
                        repeat: normalize_repeat_anchor(body.repeat),
                        all_day: body.all_day,
                        days: WeekdayMask(body.days_mask),
                        windows: body.windows,
                        apps: parse_apps(&body.apps),
                        app_mode: body.app_mode,
                        domains,
                        keywords,
                        hardcore: body.hardcore,
                    };
                    let mut rt = runtime.lock().unwrap();
                    match rt.mutate(StateCommand::UpdateSchedule(rule)) {
                        Ok(()) => json_response(200, &serde_json::json!({ "ok": true })),
                        Err(e) => map_mutation_err(e),
                    }
                }
                _ => err_response(400, "BAD_REQUEST", "Invalid schedule id or body"),
            }
        }
        (Method::Delete, path) if path.starts_with("/api/schedules/") => {
            let id_str = path.trim_start_matches("/api/schedules/");
            match Uuid::parse_str(id_str) {
                Ok(id) => {
                    let mut rt = runtime.lock().unwrap();
                    match rt.mutate(StateCommand::DeleteSchedule(id)) {
                        Ok(()) => json_response(200, &serde_json::json!({ "ok": true })),
                        Err(e) => map_mutation_err(e),
                    }
                }
                Err(_) => err_response(400, "BAD_REQUEST", "Invalid UUID"),
            }
        }

        // Usage Limits CRUD
        (Method::Post, "/api/usage-limits") => match read_json::<UsageLimitReq>(&req) {
            Ok(body) => {
                let (domains, keywords) = parse_websites_and_keywords(&body.domains, &body.keywords);
                let rule = UsageLimitRule {
                    id: Uuid::new_v4(),
                    name: body.name,
                    enabled: body.enabled,
                    apps: parse_apps(&body.apps),
                    domains,
                    keywords,
                    daily_limit_secs: body.daily_limit_minutes.saturating_mul(60),
                    lock_remainder_of_day: body.lock_remainder_of_day,
                    hardcore: body.hardcore,
                };
                let id = rule.id;
                let mut rt = runtime.lock().unwrap();
                match rt.mutate(StateCommand::CreateUsageLimit(rule)) {
                    Ok(()) => json_response(200, &serde_json::json!({ "ok": true, "id": id })),
                    Err(e) => map_mutation_err(e),
                }
            }
            Err(e) => err_response(400, "BAD_REQUEST", e),
        },
        (Method::Put, path) if path.starts_with("/api/usage-limits/") => {
            let id_str = path.trim_start_matches("/api/usage-limits/");
            match (Uuid::parse_str(id_str), read_json::<UsageLimitReq>(&req)) {
                (Ok(id), Ok(body)) => {
                    let (domains, keywords) =
                        parse_websites_and_keywords(&body.domains, &body.keywords);
                    let rule = UsageLimitRule {
                        id,
                        name: body.name,
                        enabled: body.enabled,
                        apps: parse_apps(&body.apps),
                        domains,
                        keywords,
                        daily_limit_secs: body.daily_limit_minutes.saturating_mul(60),
                        lock_remainder_of_day: body.lock_remainder_of_day,
                        hardcore: body.hardcore,
                    };
                    let mut rt = runtime.lock().unwrap();
                    match rt.mutate(StateCommand::UpdateUsageLimit(rule)) {
                        Ok(()) => json_response(200, &serde_json::json!({ "ok": true })),
                        Err(e) => map_mutation_err(e),
                    }
                }
                _ => err_response(400, "BAD_REQUEST", "Invalid usage limit id or body"),
            }
        }
        (Method::Delete, path) if path.starts_with("/api/usage-limits/") => {
            let id_str = path.trim_start_matches("/api/usage-limits/");
            match Uuid::parse_str(id_str) {
                Ok(id) => {
                    let mut rt = runtime.lock().unwrap();
                    match rt.mutate(StateCommand::DeleteUsageLimit(id)) {
                        Ok(()) => json_response(200, &serde_json::json!({ "ok": true })),
                        Err(e) => map_mutation_err(e),
                    }
                }
                Err(_) => err_response(400, "BAD_REQUEST", "Invalid UUID"),
            }
        }

        // Community GitHub Lists CRUD + Sync
        (Method::Post, "/api/lists") => match read_json::<RemoteListReq>(&req) {
            Ok(body) => {
                let id = Uuid::new_v4();
                let sub = RemoteListSubscription {
                    id,
                    name: body.name,
                    url: body.url,
                    enabled: body.enabled,
                    always_on: body.always_on,
                    hardcore: body.hardcore,
                    sync_interval_hours: body.sync_interval_hours,
                    last_sync_utc: None,
                    last_error: None,
                    etag: None,
                    domain_count: 0,
                    keyword_count: 0,
                    content_sha256: None,
                    pending_update: None,
                };
                let mut rt = runtime.lock().unwrap();
                match rt.mutate(StateCommand::AddRemoteList(sub)) {
                    Ok(()) => {
                        let normalized_url = rt
                            .state
                            .remote_lists
                            .iter()
                            .find(|r| r.id == id)
                            .map(|r| r.url.clone())
                            .unwrap_or_default();
                        drop(rt);
                        crate::runtime::spawn_remote_sync_now(Arc::clone(runtime), id);
                        json_response(
                            200,
                            &serde_json::json!({ "ok": true, "id": id, "url": normalized_url }),
                        )
                    }
                    Err(e) => map_mutation_err(e),
                }
            }
            Err(e) => err_response(400, "BAD_REQUEST", e),
        },
        (Method::Post, path) if path.starts_with("/api/lists/") && path.ends_with("/approve") => {
            let id_str = path
                .trim_start_matches("/api/lists/")
                .trim_end_matches("/approve");
            match Uuid::parse_str(id_str) {
                Ok(id) => {
                    let mut rt = runtime.lock().unwrap();
                    match rt.approve_remote_update(id) {
                        Ok(sum) => json_response(
                            200,
                            &serde_json::json!({
                                "ok": true,
                                "status": sum.status,
                                "domain_count": sum.domain_count,
                                "keyword_count": sum.keyword_count,
                            }),
                        ),
                        Err(e) => err_response(400, "APPROVE_FAILED", e),
                    }
                }
                Err(_) => err_response(400, "BAD_REQUEST", "Invalid UUID"),
            }
        }
        (Method::Post, path) if path.starts_with("/api/lists/") && path.ends_with("/reject") => {
            let id_str = path
                .trim_start_matches("/api/lists/")
                .trim_end_matches("/reject");
            match Uuid::parse_str(id_str) {
                Ok(id) => {
                    let mut rt = runtime.lock().unwrap();
                    match rt.reject_remote_update(id) {
                        Ok(()) => json_response(200, &serde_json::json!({ "ok": true })),
                        Err(e) => err_response(400, "REJECT_FAILED", e),
                    }
                }
                Err(_) => err_response(400, "BAD_REQUEST", "Invalid UUID"),
            }
        }
        (Method::Post, path) if path.starts_with("/api/lists/") && path.ends_with("/sync") => {
            let id_str = path
                .trim_start_matches("/api/lists/")
                .trim_end_matches("/sync");
            match Uuid::parse_str(id_str) {
                Ok(id) => {
                    let target = {
                        let rt = runtime.lock().unwrap();
                        rt.state
                            .remote_lists
                            .iter()
                            .find(|r| r.id == id)
                            .map(|r| (r.url.clone(), r.etag.clone()))
                    };
                    match target {
                        Some((url, etag)) => {
                            let fetch_res =
                                crate::runtime::fetch_remote_url(&url, etag.as_deref());
                            let mut rt = runtime.lock().unwrap();
                            match rt.apply_remote_sync_result(id, fetch_res) {
                                Ok(sum) => json_response(
                                    200,
                                    &serde_json::json!({
                                        "ok": true,
                                        "status": sum.status,
                                        "domain_count": sum.domain_count,
                                        "keyword_count": sum.keyword_count,
                                    }),
                                ),
                                Err(e) => err_response(502, "SYNC_FAILED", e),
                            }
                        }
                        None => err_response(404, "NOT_FOUND", "Community list not found"),
                    }
                }
                Err(_) => err_response(400, "BAD_REQUEST", "Invalid UUID"),
            }
        }
        (Method::Put, path) if path.starts_with("/api/lists/") => {
            let id_str = path.trim_start_matches("/api/lists/");
            match (Uuid::parse_str(id_str), read_json::<RemoteListReq>(&req)) {
                (Ok(id), Ok(body)) => {
                    let mut rt = runtime.lock().unwrap();
                    let existing = rt.state.remote_lists.iter().find(|r| r.id == id).cloned();
                    let sub = RemoteListSubscription {
                        id,
                        name: body.name,
                        url: body.url,
                        enabled: body.enabled,
                        always_on: body.always_on,
                        hardcore: body.hardcore,
                        sync_interval_hours: body.sync_interval_hours,
                        last_sync_utc: existing.as_ref().and_then(|e| e.last_sync_utc),
                        last_error: existing.as_ref().and_then(|e| e.last_error.clone()),
                        etag: existing.as_ref().and_then(|e| e.etag.clone()),
                        domain_count: existing.as_ref().map(|e| e.domain_count).unwrap_or(0),
                        keyword_count: existing.as_ref().map(|e| e.keyword_count).unwrap_or(0),
                        content_sha256: existing.as_ref().and_then(|e| e.content_sha256.clone()),
                        pending_update: existing.as_ref().and_then(|e| e.pending_update.clone()),
                    };
                    match rt.mutate(StateCommand::UpdateRemoteList(sub)) {
                        Ok(()) => json_response(200, &serde_json::json!({ "ok": true })),
                        Err(e) => map_mutation_err(e),
                    }
                }
                _ => err_response(400, "BAD_REQUEST", "Invalid list id or body"),
            }
        }
        (Method::Delete, path) if path.starts_with("/api/lists/") => {
            let id_str = path.trim_start_matches("/api/lists/");
            match Uuid::parse_str(id_str) {
                Ok(id) => {
                    let mut rt = runtime.lock().unwrap();
                    match rt.mutate(StateCommand::DeleteRemoteList(id)) {
                        Ok(()) => json_response(200, &serde_json::json!({ "ok": true })),
                        Err(e) => map_mutation_err(e),
                    }
                }
                Err(_) => err_response(400, "BAD_REQUEST", "Invalid UUID"),
            }
        }

        // Keyword Exceptions (immutable to add while locked; removal allowed as tightening)
        (Method::Post, "/api/keyword-exceptions") => {
            match read_json::<KeywordExceptionsReq>(&req) {
                Ok(body) => {
                    let mut rt = runtime.lock().unwrap();
                    match rt.mutate(StateCommand::AddKeywordExceptions(body.exceptions)) {
                        Ok(()) => json_response(
                            200,
                            &serde_json::json!({
                                "ok": true,
                                "keyword_exceptions": rt.state.keyword_exceptions,
                            }),
                        ),
                        Err(e) => map_mutation_err(e),
                    }
                }
                Err(e) => err_response(400, "BAD_REQUEST", e),
            }
        }
        (Method::Delete, path) if path.starts_with("/api/keyword-exceptions/") => {
            let raw = path.trim_start_matches("/api/keyword-exceptions/");
            let word = percent_decode_segment(raw);
            let mut rt = runtime.lock().unwrap();
            match rt.mutate(StateCommand::RemoveKeywordException(word)) {
                Ok(()) => json_response(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "keyword_exceptions": rt.state.keyword_exceptions,
                    }),
                ),
                Err(e) => map_mutation_err(e),
            }
        }

        // Hardcore settings
        (Method::Put, "/api/hardcore") => match read_json::<HardcoreSettings>(&req) {
            Ok(settings) => {
                let mut rt = runtime.lock().unwrap();
                match rt.mutate(StateCommand::UpdateHardcoreDefaults(settings)) {
                    Ok(()) => json_response(200, &serde_json::json!({ "ok": true })),
                    Err(e) => map_mutation_err(e),
                }
            }
            Err(e) => err_response(400, "BAD_REQUEST", e),
        },

        // Dev-bypass unlock (ONLY compiled when `--features dev-bypass` is enabled!)
        #[cfg(feature = "dev-bypass")]
        (Method::Post, "/api/dev/unlock") => {
            let mut rt = runtime.lock().unwrap();
            rt.dev_force_unlock();
            json_response(200, &serde_json::json!({ "ok": true, "snapshot": rt.snapshot }))
        }

        _ => err_response(404, "NOT_FOUND", "Route not found"),
    }
}
