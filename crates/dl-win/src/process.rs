use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, TerminateProcess, PROCESS_TERMINATE,
};

use crate::protected::is_protected_exe;

const IFEO_BASE: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const IFEO_MARKER_VALUE: &str = "ControlManaged";
const LEGACY_IFEO_MARKER_VALUE: &str = "DopamineLevelManaged";

fn ifeo_block_debugger_path() -> String {
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    format!(r"{}\System32\systray.exe", windir.trim_end_matches('\\'))
}

fn is_valid_ifeo_exe(exe: &str) -> bool {
    !exe.is_empty()
        && exe.len() <= 128
        && exe.ends_with(".exe")
        && !exe.contains("..")
        && exe
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Enumerate all running processes as `(pid, lowercase_exe_name)`.
pub fn list_running_processes() -> Vec<(u32, String)> {
    let mut results = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return results;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if !name.is_empty() {
                    results.push((entry.th32ProcessID, name));
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    results
}

/// Terminate running processes matching blocklist (or not in allowlist), strictly skipping critical OS & self processes.
pub fn terminate_matching(
    blocked_exes: &BTreeSet<String>,
    allowlist_only: Option<&BTreeSet<String>>,
) -> Vec<String> {
    let mut terminated = Vec::new();
    let self_pid = unsafe { GetCurrentProcessId() };

    for (pid, name) in list_running_processes() {
        if pid <= 4 || pid == self_pid || is_protected_exe(&name) {
            continue;
        }
        let should_kill = if let Some(allowed) = allowlist_only {
            !allowed.contains(&name)
        } else {
            blocked_exes.contains(&name)
        };

        if should_kill {
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !handle.is_null() {
                    if TerminateProcess(handle, 1) != 0 {
                        terminated.push(name);
                    }
                    CloseHandle(handle);
                }
            }
        }
    }

    terminated
}

/// Synchronize IFEO launch blocks for blocked executables.
/// Only removes IFEO keys that carry our `DopamineLevelManaged = 1` marker.
pub fn sync_ifeo_blocks(
    desired_blocked: &BTreeSet<String>,
    previously_managed: &mut BTreeSet<String>,
) -> Result<usize, String> {
    let mut applied = 0usize;

    // 1. Remove stale managed entries
    let stale: Vec<String> = previously_managed
        .iter()
        .filter(|exe| !desired_blocked.contains(*exe))
        .cloned()
        .collect();
    for exe in stale {
        let _ = remove_ifeo_if_managed(&exe);
        previously_managed.remove(&exe);
    }

    // 2. Apply desired entries (strictly skipping protected OS & self exes and invalid names)
    for exe in desired_blocked {
        if is_protected_exe(exe) || !is_valid_ifeo_exe(exe) {
            continue;
        }
        if !previously_managed.contains(exe) {
            set_ifeo_block(exe)?;
            previously_managed.insert(exe.clone());
        }
        applied += 1;
    }

    Ok(applied)
}

/// Discover all IFEO subkeys currently carrying our `ControlManaged = 1` (or legacy
/// `DopamineLevelManaged = 1`) marker directly from the Windows Registry so stale keys
/// left behind by a crash, restart, or prior default setting are always cleaned up.
pub fn discover_managed_ifeo_keys() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let base_w = to_wide(IFEO_BASE);
    unsafe {
        let mut hbase: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            base_w.as_ptr(),
            0,
            KEY_READ,
            &mut hbase,
        ) != ERROR_SUCCESS
        {
            return found;
        }
        let mut index: u32 = 0;
        loop {
            let mut name_buf = [0u16; 260];
            let mut name_len: u32 = name_buf.len() as u32;
            let status = RegEnumKeyExW(
                hbase,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if status != ERROR_SUCCESS {
                break;
            }
            let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let lower_sub = sub_name.to_ascii_lowercase();
            if is_valid_ifeo_exe(&lower_sub) && is_ifeo_subkey_managed(&lower_sub) {
                found.insert(lower_sub);
            }
            index += 1;
        }
        RegCloseKey(hbase);
    }
    found
}

fn has_dword_one(hkey: HKEY, value_name: &str) -> bool {
    let name_w = to_wide(value_name);
    let mut val: u32 = 0;
    let mut val_size: u32 = std::mem::size_of::<u32>() as u32;
    let mut val_type: u32 = 0;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            &mut val as *mut u32 as *mut u8,
            &mut val_size,
        )
    };
    q == ERROR_SUCCESS && val == 1
}

fn is_ifeo_subkey_managed(exe: &str) -> bool {
    let subkey = format!(r"{}\{}", IFEO_BASE, exe);
    let subkey_w = to_wide(&subkey);
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let managed =
            has_dword_one(hkey, IFEO_MARKER_VALUE) || has_dword_one(hkey, LEGACY_IFEO_MARKER_VALUE);
        RegCloseKey(hkey);
        managed
    }
}

pub fn clear_all_ifeo(previously_managed: &mut BTreeSet<String>) {
    let mut all: BTreeSet<String> = previously_managed.iter().cloned().collect();
    all.extend(discover_managed_ifeo_keys());
    for exe in all {
        let _ = remove_ifeo_if_managed(&exe);
    }
    previously_managed.clear();
}

fn set_ifeo_block(exe: &str) -> Result<(), String> {
    if !is_valid_ifeo_exe(exe) {
        return Err(format!("Invalid executable name for IFEO: {}", exe));
    }
    let subkey = format!(r"{}\{}", IFEO_BASE, exe);
    let subkey_w = to_wide(&subkey);
    let dbg_name_w = to_wide("Debugger");
    let dbg_val_str = ifeo_block_debugger_path();
    let dbg_val_w = to_wide(&dbg_val_str);
    let marker_name_w = to_wide(IFEO_MARKER_VALUE);
    let marker_val: u32 = 1;

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        let status = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        );
        if status != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW({}) failed: {}", subkey, status));
        }

        let s1 = RegSetValueExW(
            hkey,
            dbg_name_w.as_ptr(),
            0,
            REG_SZ,
            dbg_val_w.as_ptr() as *const u8,
            (dbg_val_w.len() * 2) as u32,
        );
        let s2 = RegSetValueExW(
            hkey,
            marker_name_w.as_ptr(),
            0,
            REG_DWORD,
            &marker_val as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        );
        RegCloseKey(hkey);

        if s1 != ERROR_SUCCESS || s2 != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW({}) failed: {}/{}", exe, s1, s2));
        }
    }
    Ok(())
}

fn remove_ifeo_if_managed(exe: &str) -> Result<(), String> {
    if !is_valid_ifeo_exe(exe) || !is_ifeo_subkey_managed(exe) {
        return Ok(());
    }
    let subkey = format!(r"{}\{}", IFEO_BASE, exe);
    let subkey_w = to_wide(&subkey);
    unsafe {
        let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr());
    }
    Ok(())
}
