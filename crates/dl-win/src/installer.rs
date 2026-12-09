use chrono::{Local, Utc};
use dl_core::{evaluate, LocalTimeContext, StateStore};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, StartServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_STOP,
    SERVICE_ERROR_NORMAL, SERVICE_STATUS, SERVICE_WIN32_OWN_PROCESS,
};

use crate::dns_guard;
use crate::process;
use crate::security;
use crate::watchdog::{self, PRIMARY_SERVICE_NAME, WATCHDOG_SERVICE_NAME};
use crate::wfp::WfpController;

pub fn default_install_dir() -> PathBuf {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    PathBuf::from(pf).join("Control")
}

pub fn default_data_dir() -> PathBuf {
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    PathBuf::from(pd).join("Control")
}

pub fn installed_binary_path() -> PathBuf {
    default_install_dir().join("control.exe")
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// 1-click install: copies binary to `%ProgramFiles%\DopamineLevel\`, initializes `%ProgramData%\DopamineLevel\`,
/// registers both `DopamineLevelSvc` and `DopamineLevelGuard` under LocalSystem with restart recovery, and starts them.
pub fn install_services() -> Result<(), String> {
    let current_exe =
        std::env::current_exe().map_err(|e| format!("Cannot resolve current exe: {}", e))?;
    let install_dir = default_install_dir();
    let data_dir = default_data_dir();
    let target_exe = installed_binary_path();

    fs::create_dir_all(&install_dir)
        .map_err(|e| format!("Failed creating {} (run as Administrator): {}", install_dir.display(), e))?;
    fs::create_dir_all(&data_dir)
        .map_err(|e| format!("Failed creating {}: {}", data_dir.display(), e))?;
    let _ = security::apply_data_dir_dacl(&data_dir, false);

    if current_exe != target_exe {
        fs::copy(&current_exe, &target_exe)
            .map_err(|e| format!("Failed copying binary to {}: {}", target_exe.display(), e))?;
    }

    register_and_start_service(
        PRIMARY_SERVICE_NAME,
        "Control Lockout Service",
        &target_exe,
        "primary",
    )?;
    register_and_start_service(
        WATCHDOG_SERVICE_NAME,
        "Control Guardian Watchdog",
        &target_exe,
        "watchdog",
    )?;

    Ok(())
}

/// Uninstalls services and cleans WFP/hosts/DoH policies.
/// REFUSES if any lockout is currently active (unless `force_dev_override == true`).
pub fn uninstall_services(data_dir: &Path, force_dev_override: bool) -> Result<(), String> {
    if !force_dev_override && data_dir.exists() {
        let machine_salt = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "win-host".into());
        if let Ok(store) = StateStore::new(data_dir, &machine_salt) {
            let now_utc = Utc::now().timestamp();
            if let Ok((state, _)) = store.load(now_utc) {
                let ctx = LocalTimeContext::from_naive(Local::now().naive_local());
                let snap = evaluate(&state, now_utc, &ctx);
                if snap.is_locked {
                    return Err(format!(
                        "LOCKED_IMMUTABLE: Cannot uninstall while active lockouts exist ({})",
                        snap.active_lock_names.join(", ")
                    ));
                }
            }
        }
    }

    // Restore unlocked DACLs before stopping & deleting services
    let _ = security::apply_service_dacl(WATCHDOG_SERVICE_NAME, false);
    let _ = security::apply_service_dacl(PRIMARY_SERVICE_NAME, false);
    let _ = security::apply_data_dir_dacl(data_dir, false);
    let _ = security::apply_file_dacl(&dns_guard::hosts_file_path(), false);

    stop_and_delete_service(WATCHDOG_SERVICE_NAME);
    stop_and_delete_service(PRIMARY_SERVICE_NAME);

    if let Ok(wfp) = WfpController::open() {
        let _ = wfp.clear_all_filters();
    }
    process::clear_all_ifeo(&mut BTreeSet::new());
    let _ = dns_guard::sync_hosts_file(&BTreeSet::new());
    let _ = dns_guard::sync_browser_doh_policies(false);
    let _ = dns_guard::sync_browser_url_blocklist_policies(
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
    let _ = dns_guard::sync_browser_url_allowlist_policies(&BTreeSet::new());

    Ok(())
}

fn register_and_start_service(
    name: &str,
    display: &str,
    binary_path: &Path,
    role: &str,
) -> Result<(), String> {
    let name_w = to_wide(name);
    let disp_w = to_wide(display);
    let cmd = format!("\"{}\" service {}", binary_path.display(), role);
    let cmd_w = to_wide(&cmd);

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err("OpenSCManagerW failed (Administrator privileges required)".into());
        }

        let mut svc = OpenServiceW(scm, name_w.as_ptr(), 0x000F_01FF);
        if svc.is_null() {
            svc = CreateServiceW(
                scm,
                name_w.as_ptr(),
                disp_w.as_ptr(),
                0x000F_01FF,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                cmd_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            if svc.is_null() {
                CloseServiceHandle(scm);
                return Err(format!("CreateServiceW({}) failed", name));
            }
        }

        let _ = StartServiceW(svc, 0, std::ptr::null());
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }

    let _ = watchdog::configure_service_recovery(name);
    Ok(())
}

fn stop_and_delete_service(name: &str) {
    let name_w = to_wide(name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return;
        }
        let svc = OpenServiceW(scm, name_w.as_ptr(), 0x000F_01FF);
        if !svc.is_null() {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            thread::sleep(Duration::from_millis(400));
            let _ = DeleteService(svc);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
}
