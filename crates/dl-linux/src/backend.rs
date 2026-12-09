use dl_core::{
    BackendHealth, DiscoverableApp, EnforcementReport, EnforcementSnapshot, EnforcerBackend,
    EnforcerError,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::protected::{
    hardcore_blocked_procs, is_protected_ipv4, is_protected_proc, parse_desktop_entry,
    render_chromium_policy_json, render_firefox_policy_json, render_nftables_rules,
    splice_hosts_content,
};

const HOSTS_PATH: &str = "/etc/hosts";
const CHROMIUM_POLICY_PATHS: &[&str] = &[
    "/etc/opt/chrome/policies/managed/control.json",
    "/etc/chromium/policies/managed/control.json",
    "/etc/brave/policies/managed/control.json",
    "/etc/opt/edge/policies/managed/control.json",
];
const FIREFOX_POLICY_PATH: &str = "/etc/firefox/policies/policies.json";

/// Monotonic milliseconds since boot from `/proc/uptime`.
pub fn monotonic_uptime_ms() -> u64 {
    if let Ok(raw) = fs::read_to_string("/proc/uptime") {
        if let Some(first) = raw.split_whitespace().next() {
            if let Ok(secs) = first.parse::<f64>() {
                return (secs * 1000.0) as u64;
            }
        }
    }
    0
}

/// Pure-Rust SNTP (UDP/123) wall clock verification.
pub fn query_ntp_utc() -> Option<i64> {
    const NTP_EPOCH_OFFSET: i64 = 2_208_988_800;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .ok()?;
    let mut req = [0u8; 48];
    req[0] = 0x1B;
    for server in ["pool.ntp.org:123", "time.cloudflare.com:123"] {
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
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .map(|euid| euid == "0")
        })
        .unwrap_or(false)
}

fn find_bin(candidates: &[&'static str]) -> Option<&'static str> {
    for &p in candidates {
        if Path::new(p).exists() {
            return Some(p);
        }
    }
    None
}

fn set_immutable(path: &Path, immutable: bool) {
    let Some(chattr) = find_bin(&["/usr/bin/chattr", "/bin/chattr"]) else {
        return;
    };
    let flag = if immutable { "+i" } else { "-i" };
    let _ = Command::new(chattr)
        .args([flag, &path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn list_proc_entries() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
            let name = comm.trim().to_ascii_lowercase();
            if !name.is_empty() {
                out.push((pid, name));
            }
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

pub struct LinuxEnforcer {
    data_dir: PathBuf,
    last_domains: BTreeSet<String>,
    last_keywords: BTreeSet<String>,
    last_exceptions: BTreeSet<String>,
    last_locked: Option<bool>,
    nft_active: bool,
}

impl LinuxEnforcer {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            last_domains: BTreeSet::new(),
            last_keywords: BTreeSet::new(),
            last_exceptions: BTreeSet::new(),
            last_locked: None,
            nft_active: false,
        }
    }

    fn apply_nft(&mut self, enable: bool, block_doh: bool, resolved_ips: &BTreeSet<Ipv4Addr>) -> Result<usize, String> {
        let Some(nft) = find_bin(&["/usr/sbin/nft", "/sbin/nft"]) else {
            return Err("nftables (nft) not installed".into());
        };
        // Always flush/delete existing table first cleanly
        let _ = Command::new(nft)
            .args(["delete", "table", "inet", "control_lockout"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        if !enable || (!block_doh && resolved_ips.is_empty()) {
            self.nft_active = false;
            return Ok(0);
        }

        let rules = render_nftables_rules(block_doh, resolved_ips);
        let mut child = Command::new(nft)
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed spawning nft: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(rules.as_bytes());
        }
        let status = child.wait().map_err(|e| format!("nft wait failed: {}", e))?;
        if !status.success() {
            return Err("nftables rule application failed (requires root)".into());
        }
        self.nft_active = true;
        Ok(resolved_ips.len() + if block_doh { 18 } else { 0 })
    }

    fn sync_browser_policies(
        &self,
        domains: &BTreeSet<String>,
        keywords: &BTreeSet<String>,
        exceptions: &BTreeSet<String>,
        disable_doh: bool,
    ) {
        let active = disable_doh || !domains.is_empty() || !keywords.is_empty();
        let chrome_json = render_chromium_policy_json(domains, keywords, exceptions, disable_doh);
        for p in CHROMIUM_POLICY_PATHS {
            let path = Path::new(p);
            if active {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(path, &chrome_json);
            } else if path.exists() {
                let _ = fs::remove_file(path);
            }
        }
        let ff_path = Path::new(FIREFOX_POLICY_PATH);
        if disable_doh {
            if let Some(parent) = ff_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(ff_path, render_firefox_policy_json(true));
        } else if ff_path.exists() {
            let _ = fs::remove_file(ff_path);
        }
    }
}

impl EnforcerBackend for LinuxEnforcer {
    fn apply(&mut self, snapshot: &EnforcementSnapshot) -> Result<EnforcementReport, EnforcerError> {
        let mut report = EnforcementReport::default();

        // 1. Terminate blocked processes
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
            let kill_bin = find_bin(&["/usr/bin/kill", "/bin/kill"]);
            for (pid, name) in list_proc_entries() {
                if pid <= 1 || pid == self_pid || is_protected_proc(&name) {
                    continue;
                }
                let should_kill = if let Some(ref allowed) = snapshot.allowed_apps_only {
                    !allowed.contains(&name)
                } else {
                    blocked_procs.contains(&name)
                };
                if should_kill {
                    if let Some(kb) = kill_bin {
                        if Command::new(kb)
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
            }
        }

        // 2. Sync /etc/hosts, nftables, and browser policies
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
            set_immutable(hosts_path, false);
            let existing = fs::read_to_string(hosts_path).unwrap_or_default();
            let updated = splice_hosts_content(&existing, &desired_domains);
            if updated != existing {
                if let Err(e) = fs::write(hosts_path, &updated) {
                    report.warnings.push(format!("Hosts: {}", e));
                } else {
                    report.hosts_domains_applied = desired_domains.len();
                }
            }
            if snapshot.is_locked && !desired_domains.is_empty() {
                set_immutable(hosts_path, true);
            }

            let want_doh = snapshot.is_locked && !desired_domains.is_empty();
            let resolved = if want_doh && snapshot.hardcore_settings.strict_ip_wfp {
                resolve_domain_ipv4s(&desired_domains)
            } else {
                BTreeSet::new()
            };
            match self.apply_nft(
                want_doh,
                want_doh && snapshot.hardcore_settings.block_doh_providers,
                &resolved,
            ) {
                Ok(n) => report.wfp_filters_applied = n,
                Err(e) => report.warnings.push(format!("nftables: {}", e)),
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
        let names: BTreeSet<String> = list_proc_entries().into_iter().map(|(_, n)| n).collect();
        names.into_iter().collect()
    }

    fn discover_apps(&self) -> Vec<DiscoverableApp> {
        let mut map: BTreeMap<String, DiscoverableApp> = BTreeMap::new();
        let mut dirs = vec![PathBuf::from("/usr/share/applications")];
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(home).join(".local/share/applications"));
        }
        for dir in dirs {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|s| s.to_str()) != Some("desktop") {
                        continue;
                    }
                    if let Ok(content) = fs::read_to_string(&path) {
                        if let Some((name, exe)) = parse_desktop_entry(&content) {
                            map.entry(exe.clone()).or_insert(DiscoverableApp {
                                name,
                                exe,
                                running: false,
                                installed: true,
                            });
                        }
                    }
                }
            }
        }
        for (_, exe) in list_proc_entries() {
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
            platform: "linux".into(),
            elevated: root,
            dry_run: false,
            wfp_status: if self.nft_active {
                "Active (Kernel nftables)".into()
            } else if root {
                "Ready (nftables)".into()
            } else {
                "Requires root / systemd".into()
            },
            dacl_status: if root {
                "Root + chattr +i".into()
            } else {
                "Unprivileged".into()
            },
            watchdog_status: if root {
                "systemd Dual-Unit".into()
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
        set_immutable(hosts_path, false);
        set_immutable(&self.data_dir, false);
        let existing = fs::read_to_string(hosts_path).unwrap_or_default();
        let cleaned = splice_hosts_content(&existing, &BTreeSet::new());
        let _ = fs::write(hosts_path, cleaned);
        let _ = self.apply_nft(false, false, &BTreeSet::new());
        self.sync_browser_policies(&BTreeSet::new(), &BTreeSet::new(), &BTreeSet::new(), false);
        self.last_domains.clear();
        self.last_keywords.clear();
        self.last_exceptions.clear();
        self.last_locked = Some(false);
        Ok(())
    }
}
