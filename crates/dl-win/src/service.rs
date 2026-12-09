use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, NO_ERROR};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PAUSE, SERVICE_CONTROL_PRESHUTDOWN,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

struct ServiceContext {
    service_name: String,
    is_locked: Arc<AtomicBool>,
    shutdown_flag: Arc<AtomicBool>,
    runner: Box<dyn Fn(Arc<AtomicBool>, Arc<AtomicBool>) + Send + Sync>,
}

static ACTIVE_CTX: OnceLock<ServiceContext> = OnceLock::new();
static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Start a native Windows Service managed by SCM.
/// Refuses `SERVICE_CONTROL_STOP` and `SERVICE_CONTROL_PAUSE` with `ERROR_ACCESS_DENIED` while `is_locked == true`.
pub fn run_windows_service<F>(
    service_name: &str,
    is_locked: Arc<AtomicBool>,
    shutdown_flag: Arc<AtomicBool>,
    runner: F,
) -> Result<(), String>
where
    F: Fn(Arc<AtomicBool>, Arc<AtomicBool>) + Send + Sync + 'static,
{
    let _ = ACTIVE_CTX.set(ServiceContext {
        service_name: service_name.to_string(),
        is_locked,
        shutdown_flag,
        runner: Box::new(runner),
    });

    let mut name_w = to_wide(service_name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name_w.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];

    unsafe {
        if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
            return Err("StartServiceCtrlDispatcherW failed (must be started by SCM)".into());
        }
    }
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let Some(ctx) = ACTIVE_CTX.get() else {
        return;
    };
    let name_w = to_wide(&ctx.service_name);
    let handle = RegisterServiceCtrlHandlerExW(
        name_w.as_ptr(),
        Some(service_ctrl_handler),
        std::ptr::null(),
    );
    if handle.is_null() {
        return;
    }
    let _ = STATUS_HANDLE.set(handle as usize);

    set_status(handle, SERVICE_START_PENDING, 0);
    set_status(
        handle,
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN,
    );

    (ctx.runner)(Arc::clone(&ctx.is_locked), Arc::clone(&ctx.shutdown_flag));

    set_status(handle, SERVICE_STOPPED, 0);
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    let Some(ctx) = ACTIVE_CTX.get() else {
        return NO_ERROR;
    };
    let handle = STATUS_HANDLE
        .get()
        .map(|&h| h as SERVICE_STATUS_HANDLE)
        .unwrap_or(std::ptr::null_mut());

    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PAUSE => {
            if ctx.is_locked.load(Ordering::SeqCst) {
                // Anti-tamper: refuse stop/pause while any lockout is active!
                return ERROR_ACCESS_DENIED;
            }
            ctx.shutdown_flag.store(true, Ordering::SeqCst);
            if !handle.is_null() {
                set_status(handle, SERVICE_STOP_PENDING, 0);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
            // Allow clean OS reboot; WFP persistent filters stay enforced in kernel across reboot
            ctx.shutdown_flag.store(true, Ordering::SeqCst);
            if !handle.is_null() {
                set_status(handle, SERVICE_STOP_PENDING, 0);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => NO_ERROR,
    }
}

unsafe fn set_status(handle: SERVICE_STATUS_HANDLE, state: u32, controls_accepted: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: NO_ERROR,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 3000,
    };
    let _ = SetServiceStatus(handle, &status);
}
