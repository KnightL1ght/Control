use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::EnforcementSnapshot;

#[derive(Debug, Error)]
pub enum EnforcerError {
    #[error("Insufficient privileges: {0}")]
    PrivilegeRequired(String),
    #[error("OS API error: {0}")]
    OsError(String),
    #[error("Driver error: {0}")]
    DriverError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnforcementReport {
    pub terminated_apps: Vec<String>,
    pub wfp_filters_applied: usize,
    pub hosts_domains_applied: usize,
    #[serde(default)]
    pub keyword_policy_rules_applied: usize,
    #[serde(default)]
    pub keyword_window_hits: Vec<String>,
    pub ifeo_rules_applied: usize,
    pub dacl_hardened: bool,
    pub driver_synced: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BackendHealth {
    pub platform: String,
    pub elevated: bool,
    pub dry_run: bool,
    pub wfp_status: String,
    pub dacl_status: String,
    pub watchdog_status: String,
    pub kernel_driver_present: bool,
    pub kernel_driver_version: Option<String>,
    pub last_ntp_sync_utc: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoverableApp {
    pub name: String,
    pub exe: String,
    pub running: bool,
    pub installed: bool,
}

/// Cross-platform enforcement backend trait.
/// Implemented by `dl-win` on Windows, and future `dl-linux`, `dl-macos`, `dl-android`, `dl-ios`.
pub trait EnforcerBackend: Send {
    fn apply(&mut self, snapshot: &EnforcementSnapshot) -> Result<EnforcementReport, EnforcerError>;
    fn running_processes(&self) -> Vec<String>;
    fn discover_apps(&self) -> Vec<DiscoverableApp> {
        self.running_processes()
            .into_iter()
            .map(|exe| {
                let name = exe
                    .strip_suffix(".exe")
                    .unwrap_or(&exe)
                    .to_string();
                DiscoverableApp {
                    name,
                    exe,
                    running: true,
                    installed: false,
                }
            })
            .collect()
    }
    fn health(&self) -> BackendHealth;
    fn clear_all(&mut self) -> Result<(), EnforcerError>;
}

/// Modular hook for a future EV-signed Ring-0 kernel driver (`.sys` minifilter / ObRegisterCallbacks).
pub trait KernelDriverHook: Send {
    fn is_driver_present(&self) -> bool;
    fn sync_policy(&self, snapshot: &EnforcementSnapshot) -> Result<(), EnforcerError>;
    fn clear_policy(&self) -> Result<(), EnforcerError>;
    fn driver_version(&self) -> Option<String>;
}

/// Non-destructive mock backend used by unit tests and `--dry-run` dev mode.
#[derive(Debug, Default)]
pub struct MockEnforcer {
    pub last_snapshot: Option<EnforcementSnapshot>,
    pub apply_count: usize,
    pub cleared: bool,
    pub mock_processes: Vec<String>,
}

impl MockEnforcer {
    pub fn new() -> Self {
        Self {
            mock_processes: vec![
                "explorer.exe".into(),
                "chrome.exe".into(),
                "steam.exe".into(),
                "discord.exe".into(),
            ],
            ..Default::default()
        }
    }
}

impl EnforcerBackend for MockEnforcer {
    fn apply(&mut self, snapshot: &EnforcementSnapshot) -> Result<EnforcementReport, EnforcerError> {
        self.apply_count += 1;
        self.cleared = false;
        self.last_snapshot = Some(snapshot.clone());

        let terminated_apps = if snapshot.is_locked {
            self.mock_processes
                .iter()
                .filter(|p| snapshot.blocked_apps.contains(*p))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        Ok(EnforcementReport {
            terminated_apps,
            wfp_filters_applied: if snapshot.is_locked {
                snapshot.blocked_domains.len()
            } else {
                0
            },
            hosts_domains_applied: if snapshot.is_locked {
                snapshot.blocked_domains.len()
            } else {
                0
            },
            keyword_policy_rules_applied: if snapshot.is_locked {
                snapshot.blocked_keywords.len()
            } else {
                0
            },
            keyword_window_hits: Vec::new(),
            ifeo_rules_applied: if snapshot.is_locked {
                snapshot.blocked_apps.len()
            } else {
                0
            },
            dacl_hardened: snapshot.is_locked,
            driver_synced: false,
            warnings: vec!["Running in dry-run/mock mode (no host changes applied)".into()],
        })
    }

    fn running_processes(&self) -> Vec<String> {
        self.mock_processes.clone()
    }

    fn health(&self) -> BackendHealth {
        BackendHealth {
            platform: "mock-dry-run".into(),
            elevated: false,
            dry_run: true,
            wfp_status: "Dry-Run (Simulated)".into(),
            dacl_status: "Dry-Run (Simulated)".into(),
            watchdog_status: "Dry-Run (Simulated)".into(),
            kernel_driver_present: false,
            kernel_driver_version: None,
            last_ntp_sync_utc: None,
        }
    }

    fn clear_all(&mut self) -> Result<(), EnforcerError> {
        self.cleared = true;
        self.last_snapshot = None;
        Ok(())
    }
}
