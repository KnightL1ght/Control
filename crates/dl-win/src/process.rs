use dl_core::DiscoverableApp;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

use crate::protected::{
    extract_exe_from_icon_or_cmd, is_protected_exe, pe_identity_matches_blocked, PeAppIdentity,
};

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

/// Query full executable path for a running PID (`QueryFullProcessImageNameW`).
fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok != 0 && len > 0 {
            Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
        } else {
            None
        }
    }
}

fn is_windows_system_binary_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains(r"\windows\system32\")
        || lower.contains(r"\windows\syswow64\")
        || lower.contains(r"\windows\winsxs\")
}

unsafe fn query_ver_string(data: &[u8], subblock: &str) -> Option<String> {
    let sub_w = to_wide(subblock);
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    if VerQueryValueW(
        data.as_ptr() as *const c_void,
        sub_w.as_ptr(),
        &mut ptr,
        &mut len,
    ) != 0
        && !ptr.is_null()
        && len > 0
    {
        let slice = std::slice::from_raw_parts(ptr as *const u16, len as usize);
        let s = String::from_utf16_lossy(slice)
            .trim_matches('\0')
            .trim()
            .to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

fn read_pe_identity_uncached(path: &Path) -> PeAppIdentity {
    let path_w = to_wide(&path.to_string_lossy());
    unsafe {
        let mut handle: u32 = 0;
        let size = GetFileVersionInfoSizeW(path_w.as_ptr(), &mut handle);
        if size == 0 || size > 4 * 1024 * 1024 {
            return PeAppIdentity::default();
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(path_w.as_ptr(), 0, size, data.as_mut_ptr() as *mut c_void) == 0 {
            return PeAppIdentity::default();
        }

        // Query translation table (lang_id, code_page) with English fallbacks
        let mut lang_codes: Vec<String> = Vec::new();
        let trans_w = to_wide(r"\VarFileInfo\Translation");
        let mut t_ptr: *mut c_void = std::ptr::null_mut();
        let mut t_len: u32 = 0;
        if VerQueryValueW(
            data.as_ptr() as *const c_void,
            trans_w.as_ptr(),
            &mut t_ptr,
            &mut t_len,
        ) != 0
            && !t_ptr.is_null()
            && t_len >= 4
        {
            let pairs = std::slice::from_raw_parts(t_ptr as *const u16, 2);
            lang_codes.push(format!("{:04x}{:04x}", pairs[0], pairs[1]));
        }
        lang_codes.push("040904b0".to_string());
        lang_codes.push("040904e4".to_string());

        let mut id = PeAppIdentity::default();
        for lc in &lang_codes {
            if id.original_filename.is_none() {
                id.original_filename =
                    query_ver_string(&data, &format!(r"\StringFileInfo\{}\OriginalFilename", lc));
            }
            if id.product_name.is_none() {
                id.product_name =
                    query_ver_string(&data, &format!(r"\StringFileInfo\{}\ProductName", lc));
            }
            if id.internal_name.is_none() {
                id.internal_name =
                    query_ver_string(&data, &format!(r"\StringFileInfo\{}\InternalName", lc));
            }
            if id.original_filename.is_some()
                && id.product_name.is_some()
                && id.internal_name.is_some()
            {
                break;
            }
        }
        id
    }
}

fn read_pe_identity_cached(path: &Path) -> PeAppIdentity {
    static PE_CACHE: OnceLock<Mutex<HashMap<PathBuf, PeAppIdentity>>> = OnceLock::new();
    let cache_lock = PE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(map) = cache_lock.lock() {
        if let Some(cached) = map.get(path) {
            return cached.clone();
        }
    }
    let identity = read_pe_identity_uncached(path);
    if let Ok(mut map) = cache_lock.lock() {
        if map.len() >= 1024 {
            map.clear();
        }
        map.insert(path.to_path_buf(), identity.clone());
    }
    identity
}

/// Terminate running processes matching blocklist (or not in allowlist), strictly skipping critical OS & self processes.
/// Also checks PE `VERSIONINFO` (`OriginalFilename`, `InternalName`, `ProductName`) on non-System32 binaries so
/// uninstalling/reinstalling or renaming a blocked `.exe` cannot bypass the lock.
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
        let mut audit_label: Option<String> = None;
        if let Some(allowed) = allowlist_only {
            if !allowed.contains(&name) {
                audit_label = Some(name.clone());
            }
        } else if blocked_exes.contains(&name) {
            audit_label = Some(name.clone());
        } else if !blocked_exes.is_empty() {
            if let Some(img_path) = query_process_image_path(pid) {
                if !is_windows_system_binary_path(&img_path) {
                    let identity = read_pe_identity_cached(&img_path);
                    if let Some(matched) = pe_identity_matches_blocked(&identity, blocked_exes) {
                        audit_label = Some(format!(
                            "{} (matched '{}' via binary metadata)",
                            name, matched
                        ));
                    }
                }
            }
        }

        if let Some(label) = audit_label {
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !handle.is_null() {
                    if TerminateProcess(handle, 1) != 0 {
                        terminated.push(label);
                    }
                    CloseHandle(handle);
                }
            }
        }
    }

    terminated
}

fn read_reg_sz(hkey: HKEY, value_name: &str) -> Option<String> {
    let name_w = to_wide(value_name);
    let mut size: u32 = 0;
    let mut ty: u32 = 0;
    unsafe {
        if RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut size,
        ) != ERROR_SUCCESS
            || size == 0
            || size > 8192
        {
            return None;
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        if RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let s = String::from_utf16_lossy(&buf)
            .trim_matches('\0')
            .trim()
            .to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

fn find_primary_exe_in_dir(dir: &Path) -> Option<String> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten().take(40) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
            if let Some(exe) = extract_exe_from_icon_or_cmd(name) {
                return Some(exe);
            }
        }
    }
    None
}

fn scan_uninstall_key(root: HKEY, subkey: &str, apps: &mut BTreeMap<String, DiscoverableApp>) {
    let subkey_w = to_wide(subkey);
    unsafe {
        let mut hbase: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hbase) != ERROR_SUCCESS {
            return;
        }
        let mut index: u32 = 0;
        loop {
            let mut name_buf = [0u16; 260];
            let mut name_len = name_buf.len() as u32;
            if RegEnumKeyExW(
                hbase,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != ERROR_SUCCESS
            {
                break;
            }
            index += 1;
            let child_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let child_w = to_wide(&child_name);
            let mut hchild: HKEY = std::ptr::null_mut();
            if RegOpenKeyExW(hbase, child_w.as_ptr(), 0, KEY_READ, &mut hchild) != ERROR_SUCCESS {
                continue;
            }
            let display_name = read_reg_sz(hchild, "DisplayName");
            let display_icon = read_reg_sz(hchild, "DisplayIcon");
            let install_loc = read_reg_sz(hchild, "InstallLocation");
            RegCloseKey(hchild);

            let Some(disp_name) = display_name else {
                continue;
            };
            let exe = display_icon
                .as_deref()
                .and_then(extract_exe_from_icon_or_cmd)
                .or_else(|| {
                    install_loc
                        .as_deref()
                        .map(Path::new)
                        .and_then(find_primary_exe_in_dir)
                });
            if let Some(exe_name) = exe {
                apps.entry(exe_name.clone())
                    .and_modify(|e| {
                        e.installed = true;
                        if e.name.eq_ignore_ascii_case(&e.exe) {
                            e.name = disp_name.clone();
                        }
                    })
                    .or_insert(DiscoverableApp {
                        name: disp_name,
                        exe: exe_name,
                        running: false,
                        installed: true,
                    });
            }
        }
        RegCloseKey(hbase);
    }
}

fn scan_app_paths_key(root: HKEY, apps: &mut BTreeMap<String, DiscoverableApp>) {
    let subkey_w = to_wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths");
    unsafe {
        let mut hbase: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hbase) != ERROR_SUCCESS {
            return;
        }
        let mut index: u32 = 0;
        loop {
            let mut name_buf = [0u16; 260];
            let mut name_len = name_buf.len() as u32;
            if RegEnumKeyExW(
                hbase,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != ERROR_SUCCESS
            {
                break;
            }
            index += 1;
            let child_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let Some(exe_name) = extract_exe_from_icon_or_cmd(&child_name) else {
                continue;
            };
            if apps.contains_key(&exe_name) {
                continue;
            }
            let child_w = to_wide(&child_name);
            let mut hchild: HKEY = std::ptr::null_mut();
            let mut friendly = exe_name
                .strip_suffix(".exe")
                .unwrap_or(&exe_name)
                .to_string();
            if RegOpenKeyExW(hbase, child_w.as_ptr(), 0, KEY_READ, &mut hchild) == ERROR_SUCCESS {
                if let Some(full_path) = read_reg_sz(hchild, "") {
                    let clean_path = full_path.trim_matches('"');
                    let id = read_pe_identity_cached(Path::new(clean_path));
                    if let Some(prod) = id.product_name {
                        friendly = prod;
                    }
                }
                RegCloseKey(hchild);
            }
            apps.insert(
                exe_name.clone(),
                DiscoverableApp {
                    name: friendly,
                    exe: exe_name,
                    running: false,
                    installed: true,
                },
            );
        }
        RegCloseKey(hbase);
    }
}

/// Discover installed Windows applications (Registry Uninstall + App Paths) merged with
/// currently running processes (with PE ProductName labels), strictly excluding OS/self binaries.
pub fn discover_installed_and_running_apps() -> Vec<DiscoverableApp> {
    let mut apps: BTreeMap<String, DiscoverableApp> = BTreeMap::new();

    scan_uninstall_key(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        &mut apps,
    );
    scan_uninstall_key(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        &mut apps,
    );
    scan_uninstall_key(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        &mut apps,
    );
    scan_app_paths_key(HKEY_LOCAL_MACHINE, &mut apps);
    scan_app_paths_key(HKEY_CURRENT_USER, &mut apps);

    let mut seen_running = BTreeSet::new();
    for (pid, exe) in list_running_processes() {
        if pid <= 4 || is_protected_exe(&exe) || !exe.ends_with(".exe") {
            continue;
        }
        if !seen_running.insert(exe.clone()) {
            continue;
        }
        if let Some(existing) = apps.get_mut(&exe) {
            existing.running = true;
            continue;
        }
        let mut friendly = exe.strip_suffix(".exe").unwrap_or(&exe).to_string();
        if let Some(img_path) = query_process_image_path(pid) {
            if !is_windows_system_binary_path(&img_path) {
                let id = read_pe_identity_cached(&img_path);
                if let Some(prod) = id.product_name {
                    friendly = prod;
                }
            }
        }
        apps.insert(
            exe.clone(),
            DiscoverableApp {
                name: friendly,
                exe,
                running: true,
                installed: false,
            },
        );
    }

    let mut list: Vec<DiscoverableApp> = apps.into_values().collect();
    list.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.exe.cmp(&b.exe))
    });
    list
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
