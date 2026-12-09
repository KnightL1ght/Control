use dl_core::{EnforcementSnapshot, EnforcerError, KernelDriverHook};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

/// Symbolic link exposed by a future EV-signed WDK `.sys` minifilter / ObRegisterCallbacks driver.
pub const KERNEL_DRIVER_DEVICE_PATH: &str = r"\\.\ControlDrv";

/// Versioned custom IOCTL codes (FILE_DEVICE_UNKNOWN = 0x22, METHOD_BUFFERED = 0).
pub const IOCTL_DL_GET_VERSION: u32 = 0x8000_2000;
pub const IOCTL_DL_SET_POLICY: u32 = 0x8000_2004;
pub const IOCTL_DL_CLEAR_POLICY: u32 = 0x8000_2008;

/// C-ABI header struct for future Ring-0 policy sync.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KernelPolicyHeader {
    pub abi_version: u32,
    pub flags: u32,
    pub locked: u8,
    pub hardcore: u8,
    pub reserved: u16,
    pub blocked_app_count: u32,
    pub blocked_domain_count: u32,
}

impl KernelPolicyHeader {
    pub const ABI_VERSION: u32 = 1;

    pub fn from_snapshot(snapshot: &EnforcementSnapshot) -> Self {
        Self {
            abi_version: Self::ABI_VERSION,
            flags: 0,
            locked: u8::from(snapshot.is_locked),
            hardcore: u8::from(snapshot.hardcore_active),
            reserved: 0,
            blocked_app_count: snapshot.blocked_apps.len() as u32,
            blocked_domain_count: snapshot.blocked_domains.len() as u32,
        }
    }
}

pub struct WindowsKernelDriverBridge {
    present: bool,
}

impl Default for WindowsKernelDriverBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsKernelDriverBridge {
    pub fn new() -> Self {
        let present = probe_device(KERNEL_DRIVER_DEVICE_PATH);
        Self { present }
    }

    pub fn refresh(&mut self) {
        self.present = probe_device(KERNEL_DRIVER_DEVICE_PATH);
    }
}

fn probe_device(path: &str) -> bool {
    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            false
        } else {
            CloseHandle(handle);
            true
        }
    }
}

impl KernelDriverHook for WindowsKernelDriverBridge {
    fn is_driver_present(&self) -> bool {
        self.present
    }

    fn sync_policy(&self, snapshot: &EnforcementSnapshot) -> Result<(), EnforcerError> {
        if !self.present {
            return Ok(());
        }
        let _header = KernelPolicyHeader::from_snapshot(snapshot);
        // When a signed `.sys` driver is installed, send `IOCTL_DL_SET_POLICY` via DeviceIoControl.
        Ok(())
    }

    fn clear_policy(&self) -> Result<(), EnforcerError> {
        if !self.present {
            return Ok(());
        }
        Ok(())
    }

    fn driver_version(&self) -> Option<String> {
        if self.present {
            Some("1.0-ring0".to_string())
        } else {
            None
        }
    }
}
