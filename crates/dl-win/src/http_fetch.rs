use std::ffi::OsStr;
use std::net::{IpAddr, ToSocketAddrs};
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetOption, WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WINHTTP_QUERY_ETAG,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

use crate::protected::is_protected_ipv4;

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024; // 8 MB safety cap

fn is_protected_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            is_protected_ipv4(v4) || (a == 100 && (64..=127).contains(&b)) || a == 0
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_protected_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

#[derive(Debug, Clone)]
pub enum FetchOutcome {
    Updated { body: String, etag: Option<String> },
    NotModified,
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Fetch an HTTPS text resource (e.g. GitHub raw blocklist) using native Windows WinHTTP (TLS 1.3 + system proxy/CA).
/// Enforces SSRF defenses: port 443 only, DNS pre-resolution rejecting all loopback/private/CGNAT/IPv6-private IPs,
/// no HTTP redirects (`WINHTTP_OPTION_REDIRECT_POLICY_NEVER`), and CRLF-free headers.
pub fn fetch_https_text(url: &str, if_none_match: Option<&str>) -> Result<FetchOutcome, String> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL contains invalid control or whitespace characters".into());
    }
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| "Only https:// URLs are supported".to_string())?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host_port.contains('@') || host_port.contains('[') || host_port.contains(']') {
        return Err("Invalid authority in URL".into());
    }
    let (host, port): (&str, u16) = match host_port.split_once(':') {
        Some((h, p)) => (h, p.parse().map_err(|_| "Invalid port")?),
        None => (host_port, 443),
    };
    if host.is_empty() || port != 443 {
        return Err("Only standard HTTPS port 443 with a valid host is allowed".into());
    }

    // SSRF DNS check: reject any host resolving to loopback, RFC1918, CGNAT, link-local, or private IPv6
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| format!("DNS resolution failed for {}", host))?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|sa| is_protected_ip(sa.ip())) {
        return Err(format!(
            "Refusing to connect to {} (resolves to private/loopback address)",
            host
        ));
    }

    let clean_etag = if_none_match.and_then(|e| {
        let t = e.trim();
        if t.is_empty() || t.chars().any(|c| c.is_control()) {
            None
        } else {
            Some(t)
        }
    });

    let agent_w = to_wide("Control/0.1.0");
    let host_w = to_wide(host);
    let verb_w = to_wide("GET");
    let path_w = to_wide(path);
    let extra_headers = clean_etag.map(|e| to_wide(&format!("If-None-Match: {}\r\n", e)));

    unsafe {
        let session = WinHttpOpen(
            agent_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen failed".into());
        }

        let _ = WinHttpSetTimeouts(session, 10_000, 10_000, 10_000, 15_000);

        let connect = WinHttpConnect(session, host_w.as_ptr(), port, 0);
        if connect.is_null() {
            WinHttpCloseHandle(session);
            return Err(format!("WinHttpConnect({}) failed", host));
        }

        let request = WinHttpOpenRequest(
            connect,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if request.is_null() {
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err("WinHttpOpenRequest failed".into());
        }

        // Disable automatic redirects so a remote host can never redirect to localhost/private IPs
        let redirect_policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        let _ = WinHttpSetOption(
            request,
            WINHTTP_OPTION_REDIRECT_POLICY,
            &redirect_policy as *const u32 as *const std::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
        );

        let (hdr_ptr, hdr_len) = match &extra_headers {
            Some(w) => (w.as_ptr(), (w.len().saturating_sub(1)) as u32),
            None => (std::ptr::null(), 0),
        };

        let sent = WinHttpSendRequest(
            request,
            hdr_ptr,
            hdr_len,
            std::ptr::null(),
            0,
            0,
            0,
        );
        if sent == 0 || WinHttpReceiveResponse(request, std::ptr::null_mut()) == 0 {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err("HTTPS request failed (offline or host unreachable)".into());
        }

        let mut status_code: u32 = 0;
        let mut status_size: u32 = std::mem::size_of::<u32>() as u32;
        let ok_status = WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            &mut status_code as *mut u32 as *mut std::ffi::c_void,
            &mut status_size,
            std::ptr::null_mut(),
        );
        if ok_status == 0 {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err("Failed reading HTTP status code".into());
        }

        if status_code == 304 {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Ok(FetchOutcome::NotModified);
        }
        if status_code != 200 {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err(format!("HTTP status {}", status_code));
        }

        // Optional ETag header
        let mut etag_buf = [0u16; 256];
        let mut etag_bytes = (etag_buf.len() * 2) as u32;
        let etag = if WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_ETAG,
            std::ptr::null(),
            etag_buf.as_mut_ptr() as *mut std::ffi::c_void,
            &mut etag_bytes,
            std::ptr::null_mut(),
        ) != 0
        {
            let chars = (etag_bytes as usize) / 2;
            let s = String::from_utf16_lossy(&etag_buf[..chars.min(etag_buf.len())])
                .trim_matches('\0')
                .trim()
                .to_string();
            if s.is_empty() { None } else { Some(s) }
        } else {
            None
        };

        // Stream response body with 8 MB safety limit
        let mut body = Vec::new();
        loop {
            let mut avail: u32 = 0;
            if WinHttpQueryDataAvailable(request, &mut avail) == 0 || avail == 0 {
                break;
            }
            if body.len().saturating_add(avail as usize) > MAX_RESPONSE_BYTES {
                WinHttpCloseHandle(request);
                WinHttpCloseHandle(connect);
                WinHttpCloseHandle(session);
                return Err("Remote list exceeds 8 MB safety cap".into());
            }
            let start = body.len();
            body.resize(start + avail as usize, 0);
            let mut read: u32 = 0;
            if WinHttpReadData(
                request,
                body[start..].as_mut_ptr() as *mut std::ffi::c_void,
                avail,
                &mut read,
            ) == 0
            {
                break;
            }
            body.truncate(start + read as usize);
            if read == 0 {
                break;
            }
        }

        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);

        let text = String::from_utf8_lossy(&body).into_owned();
        Ok(FetchOutcome::Updated { body: text, etag })
    }
}
