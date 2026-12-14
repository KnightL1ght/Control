#![allow(clippy::missing_safety_doc)]

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use uuid::Uuid;

use crate::engine::AndroidEngine;
use crate::packet::extract_tls_sni;
use crate::protected::is_blocked_doh_ipv4;

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{}").expect("static json"))
        .into_raw()
}

unsafe fn read_c_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

/// Creates a new `AndroidEngine` handle backed by HMAC-signed state in `data_dir`.
/// Returns null on error. Caller must free with `control_engine_free`.
#[no_mangle]
pub unsafe extern "C" fn control_engine_new(
    data_dir: *const c_char,
    device_salt: *const c_char,
    uptime_ms: u64,
) -> *mut AndroidEngine {
    catch_unwind(|| {
        let Some(dir) = read_c_str(data_dir) else {
            return std::ptr::null_mut();
        };
        let salt = read_c_str(device_salt).unwrap_or("android-device");
        match AndroidEngine::new(Path::new(dir), salt, uptime_ms) {
            Ok(eng) => Box::into_raw(Box::new(eng)),
            Err(_) => std::ptr::null_mut(),
        }
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Frees an `AndroidEngine` handle previously returned by `control_engine_new`.
#[no_mangle]
pub unsafe extern "C" fn control_engine_free(engine: *mut AndroidEngine) {
    if !engine.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            drop(Box::from_raw(engine));
        }));
    }
}

/// Advances monotonic clock, countdowns, usage tracking, and snapshot evaluation.
/// Pass `ntp_utc <= 0` when no fresh NTP reading is available.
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
        let fg = read_c_str(foreground_pkg).filter(|s| !s.is_empty());
        let ntp = if ntp_utc > 0 { Some(ntp_utc) } else { None };
        let res = eng.tick(uptime_ms, fg, ntp);
        into_c_string(serde_json::to_string(&res).unwrap_or_else(|_| "{}".into()))
    }))
    .unwrap_or(std::ptr::null_mut())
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
        match eng.apply_command_json(cmd) {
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
        let Ok(id) = Uuid::parse_str(id_str) else {
            return into_c_string(
                serde_json::json!({ "ok": false, "error": "Invalid UUID" }).to_string(),
            );
        };
        let body_str = read_c_str(body).unwrap_or("");
        let etag_opt = read_c_str(etag)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        match eng.stage_remote_list(id, body_str, etag_opt) {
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
        read_c_str(pkg).is_some_and(|p| eng.check_package(p))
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
        match read_c_str(url_or_title).and_then(|u| eng.check_url(u)) {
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
        read_c_str(domain).is_some_and(|d| eng.check_domain(d))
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
        let p = read_c_str(pkg).unwrap_or("");
        let t = read_c_str(screen_text).unwrap_or("");
        eng.check_settings_tamper(p, t)
    }))
    .unwrap_or(false)
}

/// Inspects a raw DNS UDP payload. Returns 0 if allowed, or the number of NXDOMAIN
/// response bytes written to `out_buf` if blocked.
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

/// Extracts TLS ClientHello SNI hostname. Returns null if not a ClientHello or no SNI present.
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
