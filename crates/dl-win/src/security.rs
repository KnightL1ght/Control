use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, WAIT_TIMEOUT};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_SERVICE,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::System::Console::{GetConsoleWindow, SetConsoleCtrlHandler};
use windows_sys::Win32::System::LibraryLoader::{
    SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, WaitForSingleObject};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnableMenuItem, GetSystemMenu, MF_BYCOMMAND, MF_ENABLED, MF_GRAYED, SC_CLOSE,
};

/// Locked service SDDL:
/// - Explicitly DENY Builtin Administrators (BA) STOP (WP), PAUSE (DT), DELETE (SD), WRITE_DAC (WD), WRITE_OWNER (WO), CHANGE_CONFIG (DC)
/// - ALLOW LocalSystem (SY) full control (GA)
/// - ALLOW Builtin Administrators (BA) & Interactive Users (IU) query/read only (CCLCSWLOCRRC)
pub const LOCKED_SERVICE_SDDL: &str =
    "D:P(D;;WPDTSDWDWODC;;;BA)(A;;GA;;;SY)(A;;CCLCSWLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)";

/// Unlocked service SDDL: restores full Admin management so clean uninstall works when unlocked.
pub const UNLOCKED_SERVICE_SDDL: &str =
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLOCRRC;;;IU)";

/// Locked file/directory SDDL: SYSTEM full control; Administrators & Users read-only.
pub const LOCKED_FILE_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BA)(A;OICI;FRFX;;;BU)";

/// Unlocked file/directory SDDL (used for `hosts` where Users need read-only DNS resolution).
pub const UNLOCKED_FILE_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

/// Locked data-dir SDDL (`C:\ProgramData\Control`): SYSTEM full control, Admins read-only,
/// NO standard-user (`BU`) access so unprivileged users can NEVER read `.dl_secret`.
pub const LOCKED_DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BA)";

/// Unlocked data-dir SDDL (`C:\ProgramData\Control`): SYSTEM & Admins full control, NO `BU` access.
pub const UNLOCKED_DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Restrict Windows DLL search order for this process strictly to `%SystemRoot%\System32`,
/// preventing DLL search-order hijacking when Control.exe is launched from Downloads/Desktop.
pub fn harden_process_dll_search() {
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

/// Locked process object SDDL:
/// - Explicitly DENY Everyone (WD) & Administrators (BA) terminate/suspend/write/inject/dup_handle/DACL rights (0x000D0A6B)
/// - ALLOW SYSTEM (SY) full control (GA)
/// - ALLOW Everyone (WD) query/read/synchronize (0x00121400) so Task Manager displays Control cleanly
///   while returning "Access is denied" on End Task.
pub const LOCKED_PROCESS_SDDL: &str =
    "D:P(D;;0x000D0A6B;;;WD)(D;;0x000D0A6B;;;BA)(A;;GA;;;SY)(A;;0x00121400;;;WD)";

/// Unlocked process object SDDL: restores full Admin termination/control when unlocked.
pub const UNLOCKED_PROCESS_SDDL: &str =
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00121400;;;WD)";

static CONSOLE_LOCKED_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    // CTRL_C_EVENT = 0, CTRL_BREAK_EVENT = 1, CTRL_CLOSE_EVENT = 2
    if matches!(ctrl_type, 0..=2) {
        if let Some(flag) = CONSOLE_LOCKED_FLAG.get() {
            if flag.load(Ordering::SeqCst) {
                return 1;
            }
        }
    }
    0
}

/// Register a Windows Console Ctrl handler that ignores Ctrl+C / Ctrl+Break / Close while locked.
pub fn install_console_ctrl_guard(is_locked: Arc<AtomicBool>) {
    let _ = CONSOLE_LOCKED_FLAG.set(is_locked);
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
}

/// Disable (gray out) the Close (`×`) button on the console window while locked, and restore on unlock.
pub fn protect_console_window(locked: bool) {
    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd.is_null() {
            return;
        }
        let hmenu = GetSystemMenu(hwnd, 0);
        if hmenu.is_null() {
            return;
        }
        let flags = MF_BYCOMMAND | if locked { MF_GRAYED } else { MF_ENABLED };
        let _ = EnableMenuItem(hmenu, SC_CLOSE, flags);
    }
}

/// Apply `LOCKED_PROCESS_SDDL` or `UNLOCKED_PROCESS_SDDL` to the current process kernel object.
pub fn apply_process_dacl(locked: bool) -> Result<(), String> {
    let sddl = if locked {
        LOCKED_PROCESS_SDDL
    } else {
        UNLOCKED_PROCESS_SDDL
    };
    let sddl_w = to_wide(sddl);

    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        );
        if ok == 0 || sd.is_null() {
            return Err("ConvertStringSecurityDescriptor failed for process DACL".into());
        }

        let mut dacl_present: i32 = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        let got_dacl =
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted);

        let status = if got_dacl != 0 && dacl_present != 0 {
            SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        } else {
            1
        };

        LocalFree(sd);

        if status != ERROR_SUCCESS {
            return Err(format!("SetSecurityInfo(process) failed with code {}", status));
        }
    }
    Ok(())
}

/// Returns true if the process with the given PID is still running.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    const SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe {
        let h = OpenProcess(SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return false;
        }
        let alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
        let _ = CloseHandle(h);
        alive
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Returns true when the current process is running as `NT AUTHORITY\SYSTEM` (Windows Service).
/// Standalone elevated Administrators should NOT strip `BA` write permissions from their own data dir/hosts.
pub fn is_running_as_system() -> bool {
    let user = std::env::var("USERNAME").unwrap_or_default();
    if user.eq_ignore_ascii_case("SYSTEM") {
        return true;
    }
    let profile = std::env::var("USERPROFILE").unwrap_or_default().to_ascii_lowercase();
    profile.ends_with(r"\system32\config\systemprofile")
}

/// Apply an SDDL DACL to a Windows Service (`SE_SERVICE`).
pub fn apply_service_dacl(service_name: &str, locked: bool) -> Result<(), String> {
    let sddl = if locked {
        LOCKED_SERVICE_SDDL
    } else {
        UNLOCKED_SERVICE_SDDL
    };
    apply_named_sddl(service_name, SE_SERVICE, sddl)
}

/// Apply an SDDL DACL to a file or directory (`SE_FILE_OBJECT`) keeping `BU` read-only (e.g. `hosts`).
pub fn apply_file_dacl(path: &Path, locked: bool) -> Result<(), String> {
    let sddl = if locked {
        LOCKED_FILE_SDDL
    } else {
        UNLOCKED_FILE_SDDL
    };
    apply_named_sddl(&path.to_string_lossy(), SE_FILE_OBJECT, sddl)
}

/// Apply a strict SYSTEM/Admin-only DACL (no `BU` read access) to Control's data directory.
pub fn apply_data_dir_dacl(path: &Path, locked: bool) -> Result<(), String> {
    let sddl = if locked {
        LOCKED_DATA_DIR_SDDL
    } else {
        UNLOCKED_DATA_DIR_SDDL
    };
    apply_named_sddl(&path.to_string_lossy(), SE_FILE_OBJECT, sddl)
}

fn apply_named_sddl(object_name: &str, object_type: i32, sddl: &str) -> Result<(), String> {
    let mut name_w = to_wide(object_name);
    let sddl_w = to_wide(sddl);

    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        );
        if ok == 0 || sd.is_null() {
            return Err(format!("ConvertStringSecurityDescriptor failed for {}", object_name));
        }

        let mut dacl_present: i32 = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        let got_dacl =
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted);

        let status = if got_dacl != 0 && dacl_present != 0 {
            SetNamedSecurityInfoW(
                name_w.as_mut_ptr(),
                object_type,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        } else {
            1
        };

        LocalFree(sd);

        if status != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW({}) failed with code {}",
                object_name, status
            ));
        }
    }
    Ok(())
}
