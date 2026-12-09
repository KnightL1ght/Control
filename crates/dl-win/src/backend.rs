use dl_core::{
    BackendHealth, EnforcementReport, EnforcementSnapshot, EnforcerBackend, EnforcerError,
    KernelDriverHook,
};
use std::collections::BTreeSet;
use std::path::PathBuf;
use windows_sys::Win32::System::SystemInformation::GetTickCount64;

use crate::dns_guard;
use crate::driver_hook::WindowsKernelDriverBridge;
use crate::installer;
use crate::process;
use crate::protected::hardcore_blocked_exes;
use crate::security;
use crate::watchdog::{self, PRIMARY_SERVICE_NAME, WATCHDOG_SERVICE_NAME};
use crate::wfp::WfpController;
use crate::window_guard;

/// Returns monotonic milliseconds since Windows boot (`GetTickCount64`).
pub fn monotonic_uptime_ms() -> u64 {
    unsafe { GetTickCount64() }
}

pub struct WindowsEnforcer {
    data_dir: PathBuf,
    wfp: Option<WfpController>,
    driver_bridge: WindowsKernelDriverBridge,
    managed_ifeo: BTreeSet<String>,
    last_dacl_locked: Option<bool>,
    last_process_dacl_locked: Option<bool>,
    last_domains: BTreeSet<String>,
    last_keywords: BTreeSet<String>,
    last_exceptions: BTreeSet<String>,
    last_doh_disabled: bool,
    last_ntp_sync_utc: Option<i64>,
    watchdog_alive: bool,
}

impl WindowsEnforcer {
    pub fn new(data_dir: PathBuf) -> Self {
        let wfp = WfpController::open().ok();
        let driver_bridge = WindowsKernelDriverBridge::new();
        Self {
            data_dir,
            wfp,
            driver_bridge,
            managed_ifeo: process::discover_managed_ifeo_keys(),
            last_dacl_locked: None,
            last_process_dacl_locked: None,
            last_domains: BTreeSet::new(),
            last_keywords: BTreeSet::new(),
            last_exceptions: BTreeSet::new(),
            last_doh_disabled: false,
            last_ntp_sync_utc: None,
            watchdog_alive: false,
        }
    }

    pub fn set_last_ntp_sync(&mut self, ts: i64) {
        self.last_ntp_sync_utc = Some(ts);
    }
}

impl EnforcerBackend for WindowsEnforcer {
    fn apply(&mut self, snapshot: &EnforcementSnapshot) -> Result<EnforcementReport, EnforcerError> {
        let mut report = EnforcementReport::default();

        // 1. Build effective blocked executable set (user blocklist + hardcore admin tools)
        let mut effective_blocked_apps = if snapshot.is_locked {
            snapshot.blocked_apps.clone()
        } else {
            BTreeSet::new()
        };

        if snapshot.is_locked && snapshot.hardcore_active {
            for exe in hardcore_blocked_exes(&snapshot.hardcore_settings) {
                effective_blocked_apps.insert(exe);
            }
        }

        // 2. Terminate running blocked apps immediately
        if snapshot.is_locked {
            report.terminated_apps = process::terminate_matching(
                &effective_blocked_apps,
                snapshot.allowed_apps_only.as_ref(),
            );
        }

        // 3. Synchronize IFEO launch blocks
        match process::sync_ifeo_blocks(&effective_blocked_apps, &mut self.managed_ifeo) {
            Ok(n) => report.ifeo_rules_applied = n,
            Err(e) => report.warnings.push(format!("IFEO: {}", e)),
        }

        // 4. Website / domain blocking (hosts + browser DoH policy + kernel WFP)
        let desired_domains = if snapshot.is_locked {
            snapshot.blocked_domains.clone()
        } else {
            BTreeSet::new()
        };
        let desired_keywords = if snapshot.is_locked {
            snapshot.blocked_keywords.clone()
        } else {
            BTreeSet::new()
        };
        let want_doh_disabled = !desired_domains.is_empty();

        let domains_changed =
            desired_domains != self.last_domains || want_doh_disabled != self.last_doh_disabled;
        let keywords_changed = desired_keywords != self.last_keywords;

        if domains_changed {
            // Temporarily unlock hosts DACL if we need to update it (only when running as SYSTEM)
            let relock_hosts = self.last_dacl_locked == Some(true) && security::is_running_as_system();
            if relock_hosts {
                let _ = security::apply_file_dacl(&dns_guard::hosts_file_path(), false);
            }

            match dns_guard::sync_hosts_file(&desired_domains) {
                Ok(n) => {
                    report.hosts_domains_applied = n;
                    self.last_domains = desired_domains.clone();
                }
                Err(e) => report.warnings.push(format!("Hosts: {}", e)),
            }

            if relock_hosts {
                let _ = security::apply_file_dacl(&dns_guard::hosts_file_path(), true);
            }

            if want_doh_disabled != self.last_doh_disabled {
                if let Err(e) = dns_guard::sync_browser_doh_policies(want_doh_disabled) {
                    report.warnings.push(format!("DoH Policy: {}", e));
                } else {
                    self.last_doh_disabled = want_doh_disabled;
                }
            }

            // Apply WFP kernel filters
            if let Some(ref wfp) = self.wfp {
                let block_doh_wfp =
                    want_doh_disabled && snapshot.hardcore_settings.block_doh_providers;
                let resolved_ips =
                    if want_doh_disabled && snapshot.hardcore_settings.strict_ip_wfp {
                        dns_guard::resolve_domain_ipv4s(&desired_domains)
                    } else {
                        BTreeSet::new()
                    };
                match wfp.sync_filters(block_doh_wfp, &resolved_ips, snapshot.is_locked) {
                    Ok(n) => report.wfp_filters_applied = n,
                    Err(e) => report.warnings.push(format!("WFP: {}", e)),
                }
            } else if want_doh_disabled {
                report
                    .warnings
                    .push("WFP unavailable (run as Administrator / SYSTEM service)".into());
            }
        }

        // 4b. Browser URLBlocklist & URLAllowlist policies (domains + keywords + exceptions) & window guard
        let desired_exceptions = if snapshot.is_locked && !desired_keywords.is_empty() {
            snapshot.keyword_exceptions.clone()
        } else {
            BTreeSet::new()
        };
        let exceptions_changed = desired_exceptions != self.last_exceptions;
        if domains_changed || keywords_changed || exceptions_changed {
            match dns_guard::sync_browser_url_blocklist_policies(
                &desired_domains,
                &desired_keywords,
                &desired_exceptions,
            ) {
                Ok(n) => {
                    report.keyword_policy_rules_applied = n;
                    self.last_keywords = desired_keywords.clone();
                }
                Err(e) => report.warnings.push(format!("URLBlocklist: {}", e)),
            }
        }
        if exceptions_changed {
            if let Err(e) = dns_guard::sync_browser_url_allowlist_policies(&desired_exceptions) {
                report.warnings.push(format!("URLAllowlist: {}", e));
            } else {
                self.last_exceptions = desired_exceptions.clone();
            }
        }
        if snapshot.is_locked && (!desired_keywords.is_empty() || !desired_domains.is_empty()) {
            report.keyword_window_hits = window_guard::enforce_browser_window_targets(
                &desired_domains,
                &desired_keywords,
                &snapshot.keyword_exceptions,
            );
        }

        // 4c. Process self-protection DACL & console close guard (BOTH standalone Admin & SYSTEM)
        if self.last_process_dacl_locked != Some(snapshot.is_locked) {
            let _ = security::apply_process_dacl(snapshot.is_locked);
            security::protect_console_window(snapshot.is_locked);
            self.last_process_dacl_locked = Some(snapshot.is_locked);
        }

        // 5. DACL hardening on services, data dir, and hosts file (ONLY when running as SYSTEM service;
        //    elevated standalone Admin processes must keep BA write access to persist state & clean up)
        if security::is_running_as_system() && self.last_dacl_locked != Some(snapshot.is_locked) {
            let locked = snapshot.is_locked;
            let _ = security::apply_service_dacl(PRIMARY_SERVICE_NAME, locked);
            let _ = security::apply_service_dacl(WATCHDOG_SERVICE_NAME, locked);
            let _ = security::apply_data_dir_dacl(&self.data_dir, locked);
            let _ = security::apply_file_dacl(&dns_guard::hosts_file_path(), locked);
            self.last_dacl_locked = Some(locked);
        }
        report.dacl_hardened = snapshot.is_locked;

        // 6. Dual-watchdog peer liveness check
        let bin = installer::installed_binary_path();
        if bin.exists() {
            if let Ok(alive) = watchdog::ensure_peer_alive(
                WATCHDOG_SERVICE_NAME,
                "Control Guardian Watchdog",
                &bin,
                "watchdog",
                snapshot.is_locked,
            ) {
                self.watchdog_alive = alive;
            }
        }

        // 7. Optional Ring-0 kernel driver hook sync
        if self.driver_bridge.is_driver_present() {
            if let Err(e) = self.driver_bridge.sync_policy(snapshot) {
                report.warnings.push(format!("KernelDriver: {}", e));
            } else {
                report.driver_synced = true;
            }
        }

        Ok(report)
    }

    fn running_processes(&self) -> Vec<String> {
        let mut names: BTreeSet<String> = process::list_running_processes()
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        names.remove("system");
        names.remove("registry");
        names.into_iter().collect()
    }

    fn discover_apps(&self) -> Vec<dl_core::DiscoverableApp> {
        process::discover_installed_and_running_apps()
    }

    fn health(&self) -> BackendHealth {
        BackendHealth {
            platform: "windows".into(),
            elevated: self.wfp.is_some(),
            dry_run: false,
            wfp_status: if self.wfp.is_some() {
                "Active (Kernel BFE/tcpip.sys)".into()
            } else {
                "Requires Admin / SYSTEM".into()
            },
            dacl_status: if security::is_running_as_system() {
                match self.last_dacl_locked {
                    Some(true) => "Locked (SYSTEM Service)".into(),
                    Some(false) => "Unlocked (Standard ACL)".into(),
                    None => "SYSTEM Ready".into(),
                }
            } else if self.last_process_dacl_locked == Some(true) {
                "Process Protected (DACL)".into()
            } else if self.wfp.is_some() {
                "Admin Standalone".into()
            } else {
                "Standby".into()
            },
            watchdog_status: if self.watchdog_alive {
                "Online (Dual-Service Active)".into()
            } else {
                "Console / Standalone".into()
            },
            kernel_driver_present: self.driver_bridge.is_driver_present(),
            kernel_driver_version: self.driver_bridge.driver_version(),
            last_ntp_sync_utc: self.last_ntp_sync_utc,
        }
    }

    fn clear_all(&mut self) -> Result<(), EnforcerError> {
        let _ = security::apply_process_dacl(false);
        security::protect_console_window(false);
        let _ = security::apply_file_dacl(&dns_guard::hosts_file_path(), false);
        let _ = security::apply_data_dir_dacl(&self.data_dir, false);
        let _ = security::apply_service_dacl(PRIMARY_SERVICE_NAME, false);
        let _ = security::apply_service_dacl(WATCHDOG_SERVICE_NAME, false);
        process::clear_all_ifeo(&mut self.managed_ifeo);
        let _ = dns_guard::sync_hosts_file(&BTreeSet::new());
        let _ = dns_guard::sync_browser_doh_policies(false);
        let _ = dns_guard::sync_browser_url_blocklist_policies(
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        );
        let _ = dns_guard::sync_browser_url_allowlist_policies(&BTreeSet::new());
        if let Some(ref wfp) = self.wfp {
            let _ = wfp.clear_all_filters();
        }
        let _ = self.driver_bridge.clear_policy();
        self.last_dacl_locked = Some(false);
        self.last_process_dacl_locked = Some(false);
        self.last_domains.clear();
        self.last_keywords.clear();
        self.last_exceptions.clear();
        self.last_doh_disabled = false;
        Ok(())
    }
}
