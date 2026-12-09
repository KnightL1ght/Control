use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, CreateServiceW, OpenSCManagerW, OpenServiceW,
    QueryServiceStatus, StartServiceW, SC_ACTION, SC_ACTION_RESTART, SC_MANAGER_ALL_ACCESS,
    SC_MANAGER_CONNECT, SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_WIN32_OWN_PROCESS,
};

use crate::security;

pub const PRIMARY_SERVICE_NAME: &str = "ControlSvc";
pub const WATCHDOG_SERVICE_NAME: &str = "ControlGuard";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Configure SCM failure recovery actions (restart after 1s on 1st, 2nd, and subsequent crashes).
pub fn configure_service_recovery(service_name: &str) -> Result<(), String> {
    let svc_w = to_wide(service_name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err("OpenSCManagerW failed".into());
        }
        let svc = OpenServiceW(scm, svc_w.as_ptr(), 0x0002 | 0x0010); // SERVICE_CHANGE_CONFIG | SERVICE_START
        if svc.is_null() {
            CloseServiceHandle(scm);
            return Err(format!("OpenServiceW({}) failed", service_name));
        }

        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 1000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 1000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 1000,
            },
        ];

        let mut fa: SERVICE_FAILURE_ACTIONSW = std::mem::zeroed();
        fa.dwResetPeriod = 86400;
        fa.cActions = actions.len() as u32;
        fa.lpsaActions = actions.as_mut_ptr();

        let ok = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &fa as *const _ as *const std::ffi::c_void,
        );
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);

        if ok == 0 {
            return Err(format!("ChangeServiceConfig2W({}) failed", service_name));
        }
    }
    Ok(())
}

/// Verify peer service is running. If stopped/deleted while locked, restart or recreate it and re-harden DACL.
pub fn ensure_peer_alive(
    peer_service_name: &str,
    peer_display_name: &str,
    binary_path: &Path,
    peer_arg: &str,
    locked: bool,
) -> Result<bool, String> {
    let svc_w = to_wide(peer_service_name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Ok(false);
        }
        let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_START);
        if svc.is_null() {
            CloseServiceHandle(scm);
            if locked {
                recreate_peer_service(peer_service_name, peer_display_name, binary_path, peer_arg)?;
                let _ = security::apply_service_dacl(peer_service_name, true);
                return Ok(true);
            }
            return Ok(false);
        }

        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let queried = QueryServiceStatus(svc, &mut status) != 0;
        let alive = queried
            && (status.dwCurrentState == SERVICE_RUNNING
                || status.dwCurrentState == SERVICE_START_PENDING);

        if !alive && locked {
            let _ = StartServiceW(svc, 0, std::ptr::null());
            let _ = security::apply_service_dacl(peer_service_name, true);
        }

        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        Ok(alive)
    }
}

fn recreate_peer_service(
    service_name: &str,
    display_name: &str,
    binary_path: &Path,
    role_arg: &str,
) -> Result<(), String> {
    let svc_w = to_wide(service_name);
    let disp_w = to_wide(display_name);
    let cmd = format!("\"{}\" service {}", binary_path.display(), role_arg);
    let cmd_w = to_wide(&cmd);

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err("OpenSCManagerW(ALL_ACCESS) failed".into());
        }
        let svc = CreateServiceW(
            scm,
            svc_w.as_ptr(),
            disp_w.as_ptr(),
            0x000F_01FF, // SERVICE_ALL_ACCESS
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            cmd_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(), // LocalSystem
            std::ptr::null(),
        );
        if svc.is_null() {
            CloseServiceHandle(scm);
            return Err(format!("CreateServiceW({}) failed", service_name));
        }
        let _ = StartServiceW(svc, 0, std::ptr::null());
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    let _ = configure_service_recovery(service_name);
    Ok(())
}
