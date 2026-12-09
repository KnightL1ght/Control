use dl_core::{
    BackendHealth, DiscoverableApp, EnforcementReport, EnforcementSnapshot, EnforcerBackend,
    EnforcerError,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::protected::{
    hardcore_blocked_procs, is_protected_ipv4, is_protected_proc, render_chromium_policy_plist,
    render_pf_anchor_rules, splice_hosts_content,
};

const HOSTS_PATH: &str = "/etc/hosts";
const PF_ANCHOR_PATH: &str = "/etc/pf.anchors/com.control.lockout";
const CHROMIUM_PLIST_PATHS: &[&str] = &[
    "/Library/Managed Preferences/com.google.Chrome.plist",
    "/Library/Managed Preferences/com.microsoft.Edge.plist",
    "/Library/Managed Preferences/com.brave.Browser.plist",
];

pub fn monotonic_uptime_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub fn query_ntp_utc() -> Option<i64> {
    const NTP_EPOCH_OFFSET: i64 = 2_208_988_800;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .ok()?;
    let mut req = [0u8; 48];
    req[0] = 0x1B;
    for server in ["time.apple.com:123", "pool.ntp.org:123"] {
        if socket.send_to(&req, server).is_err() {
            continue;
        }
        let mut resp = [0u8; 48];
        if let Ok((n, _)) = socket.recv_from(&mut resp) {
            if n >= 48 {
                let secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]) as i64;
                if secs > NTP_EPOCH_OFFSET {
                    return Some(secs - NTP_EPOCH_OFFSET);
                }
            }
        }
    }
    None
}

fn is_root() -> bool {
    Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

fn set_schg(path: &Path, locked: bool) {
    let flag = if locked { "schg" } else { "noschg" };
    let _ = Command::new("/usr/bin/chflags")
        .args([flag, &path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn list_ps_entries() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let Ok(output) = Command::new("/bin/ps").args(["-axo", "pid=,comm="]).output() else {
        return out;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        let Some((pid_s, comm)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_s.trim().parse::<u32>() else {
            continue;
        };
        let base = comm
            .trim()
            .rsplit('/')
            .next()
            .unwrap_or(comm.trim())
            .to_ascii_lowercase();
        if !base.is_empty() {
            out.push((pid, base));
        }
    }
    out
}

fn resolve_domain_ipv4s(domains: &BTreeSet<String>) -> BTreeSet<Ipv4Addr> {
    let mut ips = BTreeSet::new();
    for domain in domains.iter().take(200) {
        if let Ok(addrs) = (domain.as_str(), 443).to_socket_addrs() {
            for addr in addrs {
                if let std::net::IpAddr::V4(v4) = addr.ip() {
                    if !is_protected_ipv4(v4) {
                        ips.insert(v4);
                    }
                }
            }
        }
    }
    ips
}

pub struct MacOsEnforcer {
    data_dir: PathBuf,
    last_domains: BTreeSet<String>,
    last_keywords: BTreeSet<String>,
    last_exceptions: BTreeSet<String>,
    last_locked: Option<bool>,
    pf_active: bool,
}

impl MacOsEnforcer {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            last_domains: BTreeSet::new(),
            last_keywords: BTreeSet::new(),
            last_exceptions: BTreeSet::new(),
            last_locked: None,
            pf_active: false,
        }
    }

    fn apply_pf(
        &mut self,
        enable: bool,
        block_doh: bool,
        resolved_ips: &BTreeSet<Ipv4Addr>,
    ) -> Result<usize, String> {
        if !enable || (!block_doh && resolved_ips.is_empty()) {
            let _ = Command::new("/sbin/pfctl")
                .args(["-a", "com.control.lockout", "-F", "all"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = fs::remove_file(PF_ANCHOR_PATH);
            self.pf_active = false;
            return Ok(0);
        }

        let rules = render_pf_anchor_rules(block_doh, resolved_ips);
        fs::write(PF_ANCHOR_PATH, rules).map_err(|e| format!("Failed writing pf anchor: {}", e))?;
        let _ = Command::new("/sbin/pfctl")
            .arg("-e")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let st = Command::new("/sbin/pfctl")
            .args(["-a", "com.control.lockout", "-f", PF_ANCHOR_PATH])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("pfctl failed: {}", e))?;
        if !st.success() {
            return Err("pfctl anchor load failed (requires root)".into());
        }
        self.pf_active = true;
        Ok(resolved_ips.len() + if block_doh { 9 } else { 0 })
    }

    fn sync_browser_policies(
        &self,
        domains: &BTreeSet<String>,
        keywords: &BTreeSet<String>,
        exceptions: &BTreeSet<String>,
        disable_doh: bool,
    ) {
        let active = disable_doh || !domains.is_empty() || !keywords.is_empty();
        let plist = render_chromium_policy_plist(domains, keywords, exceptions, disable_doh);
        for p in CHROMIUM_PLIST_PATHS {
            let path = Path::new(p);
            if active {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(path, &plist);
            } else if path.exists() {
                let _ = fs::remove_file(path);
            }
        }
    }
}

impl EnforcerBackend for MacOsEnforcer {
    fn apply(&mut self, snapshot: &EnforcementSnapshot) -> Result<EnforcementReport, EnforcerError> {
        let mut report = EnforcementReport::default();

        let mut blocked_procs = if snapshot.is_locked {
            snapshot
                .blocked_apps
                .iter()
                .map(|a| a.strip_suffix(".exe").unwrap_or(a).to_string())
                .collect::<BTreeSet<_>>()
        } else {
            BTreeSet::new()
        };
        if snapshot.is_locked && snapshot.hardcore_active {
            blocked_procs.extend(hardcore_blocked_procs(&snapshot.hardcore_settings));
        }

        if snapshot.is_locked {
            let self_pid = std::process::id();
            for (pid, name) in list_ps_entries() {
                if pid <= 1 || pid == self_pid || is_protected_proc(&name) {
                    continue;
                }
                let should_kill = if let Some(ref allowed) = snapshot.allowed_apps_only {
                    !allowed.contains(&name)
                } else {
                    blocked_procs.contains(&name)
                };
                if should_kill
                    && Command::new("/bin/kill")
                        .args(["-9", &pid.to_string()])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success())
                {
                    report.terminated_apps.push(name);
                }
            }
        }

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
        let desired_exceptions = if snapshot.is_locked && !desired_keywords.is_empty() {
            snapshot.keyword_exceptions.clone()
        } else {
            BTreeSet::new()
        };

        let changed = desired_domains != self.last_domains
            || desired_keywords != self.last_keywords
            || desired_exceptions != self.last_exceptions
            || self.last_locked != Some(snapshot.is_locked);

        if changed {
            let hosts_path = Path::new(HOSTS_PATH);
            set_schg(hosts_path, false);
            let existing = fs::read_to_string(hosts_path).unwrap_or_default();
            let updated = splice_hosts_content(&existing, &desired_domains);
            if updated != existing {
                if let Err(e) = fs::write(hosts_path, &updated) {
                    report.warnings.push(format!("Hosts: {}", e));
                } else {
                    report.hosts_domains_applied = desired_domains.len();
                    let _ = Command::new("/usr/bin/dscacheutil")
                        .arg("-flushcache")
                        .status();
                }
            }
            if snapshot.is_locked && !desired_domains.is_empty() {
                set_schg(hosts_path, true);
            }

            let want_doh = snapshot.is_locked && !desired_domains.is_empty();
            let resolved = if want_doh && snapshot.hardcore_settings.strict_ip_wfp {
                resolve_domain_ipv4s(&desired_domains)
            } else {
                BTreeSet::new()
            };
            match self.apply_pf(
                want_doh,
                want_doh && snapshot.hardcore_settings.block_doh_providers,
                &resolved,
            ) {
                Ok(n) => report.wfp_filters_applied = n,
                Err(e) => report.warnings.push(format!("pf: {}", e)),
            }

            self.sync_browser_policies(
                &desired_domains,
                &desired_keywords,
                &desired_exceptions,
                want_doh,
            );

            self.last_domains = desired_domains;
            self.last_keywords = desired_keywords;
            self.last_exceptions = desired_exceptions;
            self.last_locked = Some(snapshot.is_locked);
        }

        report.dacl_hardened = is_root() && snapshot.is_locked;
        Ok(report)
    }

    fn running_processes(&self) -> Vec<String> {
        let names: BTreeSet<String> = list_ps_entries().into_iter().map(|(_, n)| n).collect();
        names.into_iter().collect()
    }

    fn discover_apps(&self) -> Vec<DiscoverableApp> {
        let mut map: BTreeMap<String, DiscoverableApp> = BTreeMap::new();
        let mut dirs = vec![PathBuf::from("/Applications")];
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(home).join("Applications"));
        }
        for dir in dirs {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|s| s.to_str()) != Some("app") {
                        continue;
                    }
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        let exe = stem.to_ascii_lowercase();
                        if !is_protected_proc(&exe) {
                            map.entry(exe.clone()).or_insert(DiscoverableApp {
                                name: stem.to_string(),
                                exe,
                                running: false,
                                installed: true,
                            });
                        }
                    }
                }
            }
        }
        for (_, exe) in list_ps_entries() {
            if is_protected_proc(&exe) {
                continue;
            }
            map.entry(exe.clone())
                .and_modify(|a| a.running = true)
                .or_insert(DiscoverableApp {
                    name: exe.clone(),
                    exe,
                    running: true,
                    installed: false,
                });
        }
        let mut list: Vec<DiscoverableApp> = map.into_values().collect();
        list.sort_by(|a, b| {
            b.running
                .cmp(&a.running)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        list
    }

    fn health(&self) -> BackendHealth {
        let root = is_root();
        BackendHealth {
            platform: "macos".into(),
            elevated: root,
            dry_run: false,
            wfp_status: if self.pf_active {
                "Active (Kernel pf)".into()
            } else if root {
                "Ready (pf)".into()
            } else {
                "Requires root / LaunchDaemon".into()
            },
            dacl_status: if root {
                "Root + chflags schg".into()
            } else {
                "Unprivileged".into()
            },
            watchdog_status: if root {
                "LaunchDaemon KeepAlive".into()
            } else {
                "Standalone".into()
            },
            kernel_driver_present: false,
            kernel_driver_version: None,
            last_ntp_sync_utc: None,
        }
    }

    fn clear_all(&mut self) -> Result<(), EnforcerError> {
        let hosts_path = Path::new(HOSTS_PATH);
        set_schg(hosts_path, false);
        set_schg(&self.data_dir, false);
        let existing = fs::read_to_string(hosts_path).unwrap_or_default();
        let cleaned = splice_hosts_content(&existing, &BTreeSet::new());
        let _ = fs::write(hosts_path, cleaned);
        let _ = self.apply_pf(false, false, &BTreeSet::new());
        self.sync_browser_policies(&BTreeSet::new(), &BTreeSet::new(), &BTreeSet::new(), false);
        self.last_domains.clear();
        self.last_keywords.clear();
        self.last_exceptions.clear();
        self.last_locked = Some(false);
        Ok(())
    }
}
