#![allow(clippy::missing_safety_doc)]

use std::borrow::Cow;
use std::ffi::{CStr, CString};
use std::net::UdpSocket;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::time::Duration;
use uuid::Uuid;

use crate::engine::AndroidEngine;
use crate::packet::extract_tls_sni;
use crate::protected::is_blocked_doh_ipv4;

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{}").expect("static json"))
        .into_raw()
}

/// Decodes either standard UTF-8 OR JNI Modified UTF-8 (CESU-8 6-byte surrogate pairs
/// `0xED 0xA0..0xBF ...` and `0xC0 0x80`) into a valid Rust string so emojis never
/// cause `read_c_str` to return `None` and bypass keyword/tamper checks.
pub fn decode_modified_utf8(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            out.push(b0 as char);
            i += 1;
            continue;
        }
        // Modified UTF-8 NUL (0xC0 0x80) -> skip or replace safely
        if b0 == 0xC0 && i + 1 < bytes.len() && bytes[i + 1] == 0x80 {
            out.push(' ');
            i += 2;
            continue;
        }
        // CESU-8 6-byte surrogate pair: 0xED [A0..AF] [80..BF] 0xED [B0..BF] [80..BF]
        if b0 == 0xED
            && i + 5 < bytes.len()
            && (0xA0..=0xAF).contains(&bytes[i + 1])
            && (bytes[i + 2] & 0xC0) == 0x80
            && bytes[i + 3] == 0xED
            && (0xB0..=0xBF).contains(&bytes[i + 4])
            && (bytes[i + 5] & 0xC0) == 0x80
        {
            let high = 0xD800u32
                | (((bytes[i + 1] & 0x0F) as u32) << 6)
                | ((bytes[i + 2] & 0x3F) as u32);
            let low = 0xDC00u32
                | (((bytes[i + 4] & 0x0F) as u32) << 6)
                | ((bytes[i + 5] & 0x3F) as u32);
            let cp = 0x10000u32 + (((high - 0xD800) << 10) | (low - 0xDC00));
            if let Some(ch) = char::from_u32(cp) {
                out.push(ch);
            } else {
                out.push('\u{FFFD}');
            }
            i += 6;
            continue;
        }
        // Standard 2/3/4-byte UTF-8 slice
        let mut consumed = 0usize;
        for len in [4usize, 3, 2] {
            if i + len <= bytes.len() {
                if let Ok(seg) = std::str::from_utf8(&bytes[i..i + len]) {
                    out.push_str(seg);
                    consumed = len;
                    break;
                }
            }
        }
        if consumed > 0 {
            i += consumed;
        } else {
            out.push('\u{FFFD}');
            i += 1;
        }
    }
    Cow::Owned(out)
}

unsafe fn read_c_str<'a>(ptr: *const c_char) -> Option<Cow<'a, str>> {
    if ptr.is_null() {
        return None;
    }
    Some(decode_modified_utf8(CStr::from_ptr(ptr).to_bytes()))
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_new(
    data_dir: *const c_char,
    device_salt: *const c_char,
    uptime_ms: u64,
    boot_count: u64,
) -> *mut AndroidEngine {
    catch_unwind(|| {
        let Some(dir) = read_c_str(data_dir) else {
            return std::ptr::null_mut();
        };
        let salt = read_c_str(device_salt)
            .map(|c| c.into_owned())
            .unwrap_or_else(|| "android-device".into());
        match AndroidEngine::new(Path::new(dir.as_ref()), &salt, uptime_ms, boot_count) {
            Ok(eng) => Box::into_raw(Box::new(eng)),
            Err(_) => std::ptr::null_mut(),
        }
    })
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_free(engine: *mut AndroidEngine) {
    if !engine.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            drop(Box::from_raw(engine));
        }));
    }
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_set_tz_offset(
    engine: *mut AndroidEngine,
    offset_secs: i32,
) {
    if engine.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let eng = &mut *engine;
        eng.set_tz_offset_secs(offset_secs);
    }));
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_is_locked(engine: *mut AndroidEngine) -> bool {
    if engine.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| (&*engine).is_locked())).unwrap_or(false)
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_has_web_rules(engine: *mut AndroidEngine) -> bool {
    if engine.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| (&*engine).has_web_rules())).unwrap_or(false)
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_can_uninstall(engine: *mut AndroidEngine) -> bool {
    if engine.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| (&*engine).can_uninstall())).unwrap_or(false)
}

/// Pure-Rust SNTP (UDP/123) UTC timestamp query for Android clock-tamper verification.
/// Returns UTC epoch seconds (>0) or 0 on network failure.
#[no_mangle]
pub extern "C" fn control_query_sntp_utc() -> i64 {
    catch_unwind(|| {
        const NTP_EPOCH_OFFSET: i64 = 2_208_988_800;
        let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
            return 0;
        };
        let _ = socket.set_read_timeout(Some(Duration::from_millis(1500)));
        let mut req = [0u8; 48];
        req[0] = 0x1B;
        for server in ["time.google.com:123", "time.cloudflare.com:123", "pool.ntp.org:123"] {
            if socket.send_to(&req, server).is_err() {
                continue;
            }
            let mut resp = [0u8; 48];
            if let Ok((n, _)) = socket.recv_from(&mut resp) {
                if n >= 48 {
                    let secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]) as i64;
                    if secs > NTP_EPOCH_OFFSET {
                        return secs - NTP_EPOCH_OFFSET;
                    }
                }
            }
        }
        0
    })
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_tick(
    engine: *mut AndroidEngine,
    uptime_ms: u64,
    foreground_pkg: *const c_char,
    ntp_utc: i64,
) -> *mut c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &mut *engine;
        let fg_owned = read_c_str(foreground_pkg)
            .map(|c| c.into_owned())
            .filter(|s| !s.is_empty());
        let ntp = if ntp_utc > 0 { Some(ntp_utc) } else { None };
        let res = eng.tick(uptime_ms, fg_owned.as_deref(), ntp);
        into_c_string(serde_json::to_string(&res).unwrap_or_else(|_| "{}".into()))
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_status_json(engine: *mut AndroidEngine) -> *mut c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &*engine;
        into_c_string(eng.status_json())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_state_json(engine: *mut AndroidEngine) -> *mut c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &*engine;
        into_c_string(eng.state_json())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_apply_command(
    engine: *mut AndroidEngine,
    cmd_json: *const c_char,
) -> *mut c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &mut *engine;
        let Some(cmd) = read_c_str(cmd_json) else {
            return into_c_string(
                serde_json::json!({ "ok": false, "error": "Null command" }).to_string(),
            );
        };
        match eng.apply_command_json(cmd.as_ref()) {
            Ok(ok_json) => into_c_string(ok_json),
            Err(err) => into_c_string(serde_json::json!({ "ok": false, "error": err }).to_string()),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_stage_remote_list(
    engine: *mut AndroidEngine,
    list_id: *const c_char,
    body: *const c_char,
    etag: *const c_char,
) -> *mut c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &mut *engine;
        let Some(id_str) = read_c_str(list_id) else {
            return into_c_string(
                serde_json::json!({ "ok": false, "error": "Missing list_id" }).to_string(),
            );
        };
        let Ok(id) = Uuid::parse_str(id_str.as_ref()) else {
            return into_c_string(
                serde_json::json!({ "ok": false, "error": "Invalid UUID" }).to_string(),
            );
        };
        let body_str = read_c_str(body).unwrap_or(Cow::Borrowed(""));
        let etag_opt = read_c_str(etag)
            .map(|c| c.into_owned())
            .filter(|s| !s.is_empty());
        match eng.stage_remote_list(id, body_str.as_ref(), etag_opt) {
            Ok(ok_json) => into_c_string(ok_json),
            Err(err) => into_c_string(serde_json::json!({ "ok": false, "error": err }).to_string()),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_check_package(
    engine: *mut AndroidEngine,
    pkg: *const c_char,
) -> bool {
    if engine.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &*engine;
        read_c_str(pkg).is_some_and(|p| eng.check_package(p.as_ref()))
    }))
    .unwrap_or(false)
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_check_url(
    engine: *mut AndroidEngine,
    url_or_title: *const c_char,
) -> *mut c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &*engine;
        match read_c_str(url_or_title).and_then(|u| eng.check_url(u.as_ref())) {
            Some(reason) => into_c_string(reason),
            None => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_check_domain(
    engine: *mut AndroidEngine,
    domain: *const c_char,
) -> bool {
    if engine.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &*engine;
        read_c_str(domain).is_some_and(|d| eng.check_domain(d.as_ref()))
    }))
    .unwrap_or(false)
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_check_settings_tamper(
    engine: *mut AndroidEngine,
    pkg: *const c_char,
    screen_text: *const c_char,
) -> bool {
    if engine.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &*engine;
        let p = read_c_str(pkg).unwrap_or(Cow::Borrowed(""));
        let t = read_c_str(screen_text).unwrap_or(Cow::Borrowed(""));
        eng.check_settings_tamper(p.as_ref(), t.as_ref())
    }))
    .unwrap_or(false)
}

#[no_mangle]
pub unsafe extern "C" fn control_engine_inspect_dns(
    engine: *mut AndroidEngine,
    query_ptr: *const u8,
    query_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if engine.is_null() || query_ptr.is_null() || out_buf.is_null() || query_len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let eng = &*engine;
        let query = std::slice::from_raw_parts(query_ptr, query_len);
        let Some(resp) = eng.inspect_dns_query(query) else {
            return 0;
        };
        if resp.len() > out_cap {
            return 0;
        }
        std::ptr::copy_nonoverlapping(resp.as_ptr(), out_buf, resp.len());
        resp.len()
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn control_extract_tls_sni(
    payload_ptr: *const u8,
    payload_len: usize,
) -> *mut c_char {
    if payload_ptr.is_null() || payload_len == 0 {
        return std::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let slice = std::slice::from_raw_parts(payload_ptr, payload_len);
        match extract_tls_sni(slice) {
            Some(sni) => into_c_string(sni),
            None => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn control_is_blocked_doh_ipv4(a: u8, b: u8, c: u8, d: u8) -> bool {
    is_blocked_doh_ipv4([a, b, c, d])
}

#[no_mangle]
pub unsafe extern "C" fn control_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            drop(CString::from_raw(ptr));
        }));
    }
}
