use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::net::{Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};

pub use crate::protected::{
    build_browser_blocklist_patterns, build_browser_blocklist_patterns_with_exceptions,
    build_browser_exception_patterns, build_browser_keyword_patterns, is_protected_ipv4,
    splice_hosts_content,
};

const CHROMIUM_POLICY_KEYS: &[&str] = &[
    r"SOFTWARE\Policies\Google\Chrome",
    r"SOFTWARE\Policies\Microsoft\Edge",
    r"SOFTWARE\Policies\BraveSoftware\Brave",
];
const FIREFOX_DOH_POLICY_KEY: &str = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn hosts_file_path() -> PathBuf {
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(windir)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

/// Apply or clear managed domain blocks in Windows `hosts` file and flush DNS cache.
pub fn sync_hosts_file(domains: &BTreeSet<String>) -> Result<usize, String> {
    let path = hosts_file_path();
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let updated = splice_hosts_content(&existing, domains);

    if updated != existing {
        // Atomic write in same directory if possible, fallback to direct write
        let tmp = path.with_extension("ctrl.tmp");
        if fs::write(&tmp, &updated).is_ok() {
            if fs::rename(&tmp, &path).is_err() {
                let _ = fs::remove_file(&tmp);
                fs::write(&path, &updated).map_err(|e| format!("Failed writing hosts: {}", e))?;
            }
        } else {
            fs::write(&path, &updated).map_err(|e| format!("Failed writing hosts: {}", e))?;
        }
        flush_dns_cache();
    }

    Ok(domains.len())
}

/// Flush Windows DNS resolver cache via `dnsapi.dll!DnsFlushResolverCache`.
pub fn flush_dns_cache() {
    unsafe {
        let dll = to_wide("dnsapi.dll");
        let module = LoadLibraryExW(dll.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if !module.is_null() {
            if let Some(proc_addr) = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) {
                let func: extern "system" fn() -> i32 = std::mem::transmute(proc_addr);
                let _ = func();
            }
        }
    }
}

/// Disable or restore browser DNS-over-HTTPS (DoH) via Windows enterprise policy registry keys.
pub fn sync_browser_doh_policies(disable_doh: bool) -> Result<(), String> {
    let val_name = to_wide("DnsOverHttpsMode");
    let val_off = to_wide("off");

    for key_path in CHROMIUM_POLICY_KEYS {
        let key_w = to_wide(key_path);
        unsafe {
            let mut hkey: HKEY = std::ptr::null_mut();
            if disable_doh {
                let st = RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    key_w.as_ptr(),
                    0,
                    std::ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    std::ptr::null(),
                    &mut hkey,
                    std::ptr::null_mut(),
                );
                if st == ERROR_SUCCESS {
                    let _ = RegSetValueExW(
                        hkey,
                        val_name.as_ptr(),
                        0,
                        REG_SZ,
                        val_off.as_ptr() as *const u8,
                        (val_off.len() * 2) as u32,
                    );
                    RegCloseKey(hkey);
                }
            } else {
                let st = RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    key_w.as_ptr(),
                    0,
                    KEY_WRITE,
                    &mut hkey,
                );
                if st == ERROR_SUCCESS {
                    let _ = RegDeleteValueW(hkey, val_name.as_ptr());
                    RegCloseKey(hkey);
                }
            }
        }
    }

    // Firefox DNSOverHTTPS policy
    let ff_key_w = to_wide(FIREFOX_DOH_POLICY_KEY);
    let enabled_w = to_wide("Enabled");
    let locked_w = to_wide("Locked");
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if disable_doh {
            let st = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                ff_key_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if st == ERROR_SUCCESS {
                let zero: u32 = 0;
                let one: u32 = 1;
                let _ = RegSetValueExW(
                    hkey,
                    enabled_w.as_ptr(),
                    0,
                    REG_DWORD,
                    &zero as *const u32 as *const u8,
                    4,
                );
                let _ = RegSetValueExW(
                    hkey,
                    locked_w.as_ptr(),
                    0,
                    REG_DWORD,
                    &one as *const u32 as *const u8,
                    4,
                );
                RegCloseKey(hkey);
            }
        } else {
            let st = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                ff_key_w.as_ptr(),
                0,
                KEY_WRITE,
                &mut hkey,
            );
            if st == ERROR_SUCCESS {
                let _ = RegDeleteValueW(hkey, enabled_w.as_ptr());
                let _ = RegDeleteValueW(hkey, locked_w.as_ptr());
                RegCloseKey(hkey);
            }
        }
    }

    Ok(())
}

const POLICY_STATE_KEY: &str = r"SOFTWARE\Control\PolicyState";

/// Sync Chromium/Edge/Brave `URLBlocklist` enterprise policy entries for blocked domains & keywords.
/// Keeps `URLBlocklist` 100% pure `REG_SZ` values (`1`, `2`, ...) as required by Chromium's policy
/// parser, storing our managed count separately in `HKLM\SOFTWARE\Control\PolicyState`.
pub fn sync_browser_url_blocklist_policies(
    domains: &BTreeSet<String>,
    keywords: &BTreeSet<String>,
    exceptions: &BTreeSet<String>,
) -> Result<usize, String> {
    let patterns = build_browser_blocklist_patterns_with_exceptions(domains, keywords, exceptions);
    let legacy_marker_1 = to_wide("ControlManagedCount");
    let legacy_marker_2 = to_wide("DopamineLevelManagedCount");
    let state_key_w = to_wide(POLICY_STATE_KEY);

    for (browser_idx, base_key) in CHROMIUM_POLICY_KEYS.iter().enumerate() {
        let list_key = format!(r"{}\URLBlocklist", base_key);
        let list_key_w = to_wide(&list_key);
        let count_val_w = to_wide(&format!("UrlBlocklistCount_{}", browser_idx));

        unsafe {
            let mut hkey: HKEY = std::ptr::null_mut();
            let st = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                list_key_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if st != ERROR_SUCCESS {
                continue;
            }

            // Clean up any legacy DWORD markers inside URLBlocklist
            let _ = RegDeleteValueW(hkey, legacy_marker_1.as_ptr());
            let _ = RegDeleteValueW(hkey, legacy_marker_2.as_ptr());

            let mut prev_count: u32 = 0;
            let mut state_hkey: HKEY = std::ptr::null_mut();
            if RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                state_key_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                std::ptr::null(),
                &mut state_hkey,
                std::ptr::null_mut(),
            ) == ERROR_SUCCESS
            {
                let mut size: u32 = std::mem::size_of::<u32>() as u32;
                let mut ty: u32 = 0;
                let _ = RegQueryValueExW(
                    state_hkey,
                    count_val_w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut ty,
                    &mut prev_count as *mut u32 as *mut u8,
                    &mut size,
                );
            }

            // Write current patterns as 1-indexed REG_SZ values
            for (idx, pat) in patterns.iter().enumerate() {
                let name_w = to_wide(&(idx + 1).to_string());
                let val_w = to_wide(pat);
                let _ = RegSetValueExW(
                    hkey,
                    name_w.as_ptr(),
                    0,
                    REG_SZ,
                    val_w.as_ptr() as *const u8,
                    (val_w.len() * 2) as u32,
                );
            }

            // Delete any stale numbered entries we previously wrote
            let new_count = patterns.len() as u32;
            if prev_count > new_count {
                for idx in (new_count + 1)..=prev_count {
                    let name_w = to_wide(&idx.to_string());
                    let _ = RegDeleteValueW(hkey, name_w.as_ptr());
                }
            }

            if !state_hkey.is_null() {
                if new_count > 0 {
                    let _ = RegSetValueExW(
                        state_hkey,
                        count_val_w.as_ptr(),
                        0,
                        REG_DWORD,
                        &new_count as *const u32 as *const u8,
                        4,
                    );
                } else {
                    let _ = RegDeleteValueW(state_hkey, count_val_w.as_ptr());
                }
                RegCloseKey(state_hkey);
            }

            RegCloseKey(hkey);
        }
    }

    Ok(patterns.len())
}

/// Sync Chromium/Edge/Brave `URLAllowlist` enterprise policy entries for keyword exceptions.
/// Keeps `URLAllowlist` 100% pure `REG_SZ` values (`1`, `2`, ...) with count tracked in
/// `HKLM\SOFTWARE\Control\PolicyState`.
pub fn sync_browser_url_allowlist_policies(exceptions: &BTreeSet<String>) -> Result<usize, String> {
    let patterns = build_browser_exception_patterns(exceptions);
    let state_key_w = to_wide(POLICY_STATE_KEY);

    for (browser_idx, base_key) in CHROMIUM_POLICY_KEYS.iter().enumerate() {
        let list_key = format!(r"{}\URLAllowlist", base_key);
        let list_key_w = to_wide(&list_key);
        let count_val_w = to_wide(&format!("UrlAllowlistCount_{}", browser_idx));

        unsafe {
            let mut hkey: HKEY = std::ptr::null_mut();
            let st = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                list_key_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if st != ERROR_SUCCESS {
                continue;
            }

            let mut prev_count: u32 = 0;
            let mut state_hkey: HKEY = std::ptr::null_mut();
            if RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                state_key_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                std::ptr::null(),
                &mut state_hkey,
                std::ptr::null_mut(),
            ) == ERROR_SUCCESS
            {
                let mut size: u32 = std::mem::size_of::<u32>() as u32;
                let mut ty: u32 = 0;
                let _ = RegQueryValueExW(
                    state_hkey,
                    count_val_w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut ty,
                    &mut prev_count as *mut u32 as *mut u8,
                    &mut size,
                );
            }

            for (idx, pat) in patterns.iter().enumerate() {
                let name_w = to_wide(&(idx + 1).to_string());
                let val_w = to_wide(pat);
                let _ = RegSetValueExW(
                    hkey,
                    name_w.as_ptr(),
                    0,
                    REG_SZ,
                    val_w.as_ptr() as *const u8,
                    (val_w.len() * 2) as u32,
                );
            }

            let new_count = patterns.len() as u32;
            if prev_count > new_count {
                for idx in (new_count + 1)..=prev_count {
                    let name_w = to_wide(&idx.to_string());
                    let _ = RegDeleteValueW(hkey, name_w.as_ptr());
                }
            }

            if !state_hkey.is_null() {
                if new_count > 0 {
                    let _ = RegSetValueExW(
                        state_hkey,
                        count_val_w.as_ptr(),
                        0,
                        REG_DWORD,
                        &new_count as *const u32 as *const u8,
                        4,
                    );
                } else {
                    let _ = RegDeleteValueW(state_hkey, count_val_w.as_ptr());
                }
                RegCloseKey(state_hkey);
            }

            RegCloseKey(hkey);
        }
    }

    Ok(patterns.len())
}

/// Resolve public IPv4 addresses for up to 200 domains (prevents stalling on huge community lists).
pub fn resolve_domain_ipv4s(domains: &BTreeSet<String>) -> BTreeSet<Ipv4Addr> {
    let mut ips = BTreeSet::new();
    for domain in domains.iter().take(200) {
        if let Ok(addrs) = (domain.as_str(), 443).to_socket_addrs() {
            for addr in addrs {
                if let std::net::IpAddr::V4(v4) = addr.ip() {
                    if !is_protected_ipv4(v4) {
                        ips.insert(v4);
                    }
                }
            }
        }
    }
    ips
}

/// Pure-Rust SNTP (RFC 4330) client to verify wall clock against trusted NTP servers.
pub fn query_ntp_utc() -> Option<i64> {
    const NTP_EPOCH_OFFSET: i64 = 2_208_988_800; // 1900 -> 1970
    let servers = ["time.windows.com:123", "pool.ntp.org:123"];

    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .ok()?;
    socket
        .set_write_timeout(Some(Duration::from_millis(1500)))
        .ok()?;

    let mut req = [0u8; 48];
    req[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)

    for server in servers {
        if socket.send_to(&req, server).is_err() {
            continue;
        }
        let mut resp = [0u8; 48];
        if let Ok((n, _)) = socket.recv_from(&mut resp) {
            if n >= 48 {
                let secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]) as i64;
                if secs > NTP_EPOCH_OFFSET {
                    return Some(secs - NTP_EPOCH_OFFSET);
                }
            }
        }
    }
    None
}
