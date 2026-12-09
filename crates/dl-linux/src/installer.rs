use chrono::{Local, Utc};
use dl_core::{evaluate, LocalTimeContext, StateStore};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::protected::{render_systemd_unit, splice_hosts_content};

pub fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/control")
}

pub fn installed_binary_path() -> PathBuf {
    PathBuf::from("/usr/local/bin/control")
}

pub fn install_services() -> Result<(), String> {
    let current_exe =
        std::env::current_exe().map_err(|e| format!("Cannot resolve current exe: {}", e))?;
    let target_exe = installed_binary_path();
    let data_dir = default_data_dir();

    fs::create_dir_all(&data_dir)
        .map_err(|e| format!("Failed creating {} (run as root): {}", data_dir.display(), e))?;
    let _ = Command::new("/usr/bin/chmod")
        .args(["700", &data_dir.to_string_lossy()])
        .status();

    if current_exe != target_exe {
        fs::copy(&current_exe, &target_exe)
            .map_err(|e| format!("Failed copying binary to {}: {}", target_exe.display(), e))?;
        let _ = Command::new("/usr/bin/chmod")
            .args(["755", &target_exe.to_string_lossy()])
            .status();
    }

    let bin_str = target_exe.to_string_lossy();
    fs::write(
        "/etc/systemd/system/control.service",
        render_systemd_unit("primary", &bin_str),
    )
    .map_err(|e| format!("Failed writing control.service: {}", e))?;
    fs::write(
        "/etc/systemd/system/control-guard.service",
        render_systemd_unit("watchdog", &bin_str),
    )
    .map_err(|e| format!("Failed writing control-guard.service: {}", e))?;

    let _ = Command::new("/usr/bin/systemctl")
        .arg("daemon-reload")
        .status();
    let st = Command::new("/usr/bin/systemctl")
        .args(["enable", "--now", "control.service", "control-guard.service"])
        .status()
        .map_err(|e| format!("systemctl enable failed: {}", e))?;
    if !st.success() {
        return Err("systemctl enable --now failed".into());
    }
    Ok(())
}

pub fn uninstall_services(data_dir: &Path, force_dev_override: bool) -> Result<(), String> {
    if !force_dev_override && data_dir.exists() {
        let salt = std::env::var("HOSTNAME").unwrap_or_else(|_| "linux-host".into());
        if let Ok(store) = StateStore::new(data_dir, &salt) {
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

    let _ = Command::new("/usr/bin/systemctl")
        .args(["disable", "--now", "control-guard.service", "control.service"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = fs::remove_file("/etc/systemd/system/control-guard.service");
    let _ = fs::remove_file("/etc/systemd/system/control.service");
    let _ = Command::new("/usr/bin/systemctl").arg("daemon-reload").status();

    let _ = Command::new("/usr/bin/chattr")
        .args(["-i", "/etc/hosts"])
        .status();
    if let Ok(existing) = fs::read_to_string("/etc/hosts") {
        let _ = fs::write("/etc/hosts", splice_hosts_content(&existing, &BTreeSet::new()));
    }
    let _ = Command::new("/usr/sbin/nft")
        .args(["delete", "table", "inet", "control_lockout"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    Ok(())
}
