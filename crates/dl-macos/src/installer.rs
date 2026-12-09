use chrono::{Local, Utc};
use dl_core::{evaluate, LocalTimeContext, StateStore};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::protected::{render_launchd_plist, splice_hosts_content};

pub fn default_data_dir() -> PathBuf {
    PathBuf::from("/Library/Application Support/Control")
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
    let _ = Command::new("/bin/chmod")
        .args(["700", &data_dir.to_string_lossy()])
        .status();

    if current_exe != target_exe {
        if let Some(parent) = target_exe.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::copy(&current_exe, &target_exe)
            .map_err(|e| format!("Failed copying binary to {}: {}", target_exe.display(), e))?;
        let _ = Command::new("/bin/chmod")
            .args(["755", &target_exe.to_string_lossy()])
            .status();
    }

    let bin_str = target_exe.to_string_lossy();
    let primary_plist = "/Library/LaunchDaemons/com.control.daemon.plist";
    let guard_plist = "/Library/LaunchDaemons/com.control.guard.plist";
    fs::write(primary_plist, render_launchd_plist("primary", &bin_str))
        .map_err(|e| format!("Failed writing {}: {}", primary_plist, e))?;
    fs::write(guard_plist, render_launchd_plist("watchdog", &bin_str))
        .map_err(|e| format!("Failed writing {}: {}", guard_plist, e))?;

    for plist in [primary_plist, guard_plist] {
        let _ = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", plist])
            .status();
    }
    Ok(())
}

pub fn uninstall_services(data_dir: &Path, force_dev_override: bool) -> Result<(), String> {
    if !force_dev_override && data_dir.exists() {
        let salt = std::env::var("HOSTNAME").unwrap_or_else(|_| "macos-host".into());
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

    for label in ["system/com.control.guard", "system/com.control.daemon"] {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", label])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = fs::remove_file("/Library/LaunchDaemons/com.control.guard.plist");
    let _ = fs::remove_file("/Library/LaunchDaemons/com.control.daemon.plist");

    let _ = Command::new("/usr/bin/chflags")
        .args(["noschg", "/etc/hosts"])
        .status();
    if let Ok(existing) = fs::read_to_string("/etc/hosts") {
        let _ = fs::write("/etc/hosts", splice_hosts_content(&existing, &BTreeSet::new()));
    }
    let _ = Command::new("/sbin/pfctl")
        .args(["-a", "com.control.lockout", "-F", "all"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = fs::remove_file("/etc/pf.anchors/com.control.lockout");
    Ok(())
}
