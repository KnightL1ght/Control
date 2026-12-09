pub mod protected;

#[cfg(windows)]
pub mod backend;
#[cfg(windows)]
pub mod dns_guard;
#[cfg(windows)]
pub mod driver_hook;
#[cfg(windows)]
pub mod http_fetch;
#[cfg(windows)]
pub mod installer;
#[cfg(windows)]
pub mod process;
#[cfg(windows)]
pub mod security;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod uia_tabs;
#[cfg(windows)]
pub mod watchdog;
#[cfg(windows)]
pub mod wfp;
#[cfg(windows)]
pub mod window_guard;

#[cfg(not(windows))]
pub mod dns_guard {
    pub use crate::protected::splice_hosts_content;
}
