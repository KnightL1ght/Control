use dl_core::HardcoreSettings;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

pub const HOSTS_BEGIN_MARKER: &str = "# >>> BEGIN CONTROL MANAGED BLOCK";
pub const HOSTS_END_MARKER: &str = "# <<< END CONTROL MANAGED BLOCK";

/// Critical Linux OS & self processes that must NEVER be terminated.
pub const CRITICAL_PROTECTED_PROCS: &[&str] = &[
    "systemd",
    "init",
    "kthreadd",
    "sshd",
    "dbus-daemon",
    "dbus-broker",
    "networkmanager",
    "systemd-resolved",
    "systemd-journald",
    "systemd-udevd",
    "systemd-logind",
    "polkitd",
    "xorg",
    "xwayland",
    "wayland",
    "gnome-shell",
    "kwin_wayland",
    "kwin_x11",
    "gdm",
    "gdm3",
    "sddm",
    "lightdm",
    "pipewire",
    "pulseaudio",
    "control",
    "control-testmode",
];

pub fn is_protected_proc(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    CRITICAL_PROTECTED_PROCS.contains(&lower.as_str())
}

/// Build the set of admin/bypass processes blocked in Linux Hardcore mode.
pub fn hardcore_blocked_procs(settings: &HardcoreSettings) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if settings.block_task_manager {
        for p in ["htop", "btop", "top", "gnome-system-monitor", "ksysguard", "plasma-systemmonitor"] {
            set.insert(p.to_string());
        }
    }
    if settings.block_services_mmc {
        set.insert("systemctl".to_string());
    }
    if settings.block_settings_uninstall {
        for p in ["apt", "apt-get", "dpkg", "dnf", "pacman", "snap", "flatpak"] {
            set.insert(p.to_string());
        }
    }
    if settings.block_shells {
        for p in ["bash", "zsh", "fish", "sh", "dash"] {
            set.insert(p.to_string());
        }
    }
    set
}

/// Returns true if an IPv4 address is loopback, private, link-local, CGNAT, or multicast.
pub fn is_protected_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (a == 100 && (64..=127).contains(&b))
        || a == 0
}

/// Pure POSIX `/etc/hosts` splicer preserving user entries and cleaning up cleanly on unlock.
pub fn splice_hosts_content(existing: &str, domains: &BTreeSet<String>) -> String {
    let mut cleaned: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == HOSTS_BEGIN_MARKER {
            inside = true;
            continue;
        }
        if trimmed == HOSTS_END_MARKER {
            inside = false;
            continue;
        }
        if !inside {
            cleaned.push(line);
        }
    }
    while cleaned.last().is_some_and(|l| l.trim().is_empty()) {
        cleaned.pop();
    }

    let mut out = cleaned.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }

    if !domains.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(HOSTS_BEGIN_MARKER);
        out.push('\n');
        for domain in domains {
            if domain == "localhost" || domain == "127.0.0.1" {
                continue;
            }
            out.push_str(&format!("0.0.0.0 {}\n", domain));
            out.push_str(&format!(":: {}\n", domain));
            if !domain.starts_with("www.") {
                out.push_str(&format!("0.0.0.0 www.{}\n", domain));
                out.push_str(&format!(":: www.{}\n", domain));
            }
        }
        out.push_str(HOSTS_END_MARKER);
        out.push('\n');
    }

    out
}

/// Public DoH IPv4 resolvers blocked in `nftables` when DoH blocking is active.
pub const PUBLIC_DOH_IPV4S: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
];

/// Render an atomic `nftables` ruleset for `table inet control_lockout`.
/// Never blocks loopback, RFC1918, CGNAT, or link-local IPv4 addresses.
pub fn render_nftables_rules(block_doh: bool, resolved_ips: &BTreeSet<Ipv4Addr>) -> String {
    let mut rules = String::from(
        "table inet control_lockout {\n\
         \tchain output {\n\
         \t\ttype filter hook output priority 0; policy accept;\n",
    );
    if block_doh {
        rules.push_str("\t\ttcp dport 853 reject with tcp reset\n");
        rules.push_str("\t\tudp dport 853 drop\n");
        for ip in PUBLIC_DOH_IPV4S {
            rules.push_str(&format!("\t\tip daddr {} tcp dport 443 reject with tcp reset\n", ip));
            rules.push_str(&format!("\t\tip daddr {} udp dport 443 drop\n", ip));
        }
    }
    for ip in resolved_ips {
        if is_protected_ipv4(*ip) {
            continue;
        }
        rules.push_str(&format!("\t\tip daddr {} drop\n", ip));
    }
    rules.push_str("\t}\n}\n");
    rules
}

/// Render Chromium/Chrome/Brave/Edge managed policy JSON (`/etc/opt/chrome/policies/managed/control.json`).
/// Omits blunt wildcards for keywords covered by a configured `keyword_exception`.
pub fn render_chromium_policy_json(
    domains: &BTreeSet<String>,
    keywords: &BTreeSet<String>,
    exceptions: &BTreeSet<String>,
    disable_doh: bool,
) -> String {
    let lower_ex: Vec<String> = exceptions
        .iter()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| e.chars().count() >= 3)
        .collect();

    let mut blocklist: Vec<String> = Vec::new();
    for dom in domains.iter().take(200) {
        let clean = dom.trim().to_ascii_lowercase();
        if !clean.is_empty() && clean != "localhost" && clean != "127.0.0.1" {
            blocklist.push(clean);
        }
    }
    for kw in keywords {
        let clean = kw.trim().to_ascii_lowercase();
        if clean.chars().count() < 2 || lower_ex.iter().any(|ex| ex.contains(&clean)) {
            continue;
        }
        let url_kw = clean.replace(' ', "*");
        blocklist.push(format!("*/*{}*", url_kw));
        for param in ["q", "search_query", "query", "p", "text"] {
            blocklist.push(format!("*@{}={}*", param, url_kw));
        }
    }

    let mut obj = serde_json::Map::new();
    if disable_doh {
        obj.insert("DnsOverHttpsMode".into(), serde_json::json!("off"));
    }
    if !blocklist.is_empty() {
        obj.insert("URLBlocklist".into(), serde_json::json!(blocklist));
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(obj)).unwrap_or_else(|_| "{}".into())
}

/// Render Firefox managed policy JSON (`/etc/firefox/policies/policies.json`).
pub fn render_firefox_policy_json(disable_doh: bool) -> String {
    if !disable_doh {
        return "{}".into();
    }
    serde_json::json!({
        "policies": {
            "DNSOverHTTPS": {
                "Enabled": false,
                "Locked": true
            }
        }
    })
    .to_string()
}

/// Render a hardened `systemd` unit file for `primary` (`control.service`) or `watchdog` (`control-guard.service`).
pub fn render_systemd_unit(role: &str, binary_path: &str) -> String {
    let (desc, exec_arg) = if role == "watchdog" {
        ("Control Guardian Watchdog", "service watchdog")
    } else {
        ("Control Tamper-Resistant Lockout Daemon", "service primary")
    };
    format!(
        "[Unit]\n\
         Description={desc}\n\
         After=network.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={binary_path} {exec_arg}\n\
         Restart=always\n\
         RestartSec=1\n\
         User=root\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

/// Parse a Freedesktop `.desktop` file into `(display_name, exe_basename)` for Linux's app picker.
pub fn parse_desktop_entry(content: &str) -> Option<(String, String)> {
    let mut in_entry = false;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        if line == "NoDisplay=true" || line == "Hidden=true" {
            return None;
        }
        if name.is_none() {
            if let Some(v) = line.strip_prefix("Name=") {
                let v = v.trim();
                if !v.is_empty() {
                    name = Some(v.to_string());
                }
            }
        }
        if exec.is_none() {
            if let Some(v) = line.strip_prefix("Exec=") {
                let token = v
                    .split_whitespace()
                    .find(|t| !t.contains('=') && *t != "env")
                    .unwrap_or("")
                    .trim_matches('"');
                let base = token.rsplit('/').next().unwrap_or(token).to_ascii_lowercase();
                if !base.is_empty() && !is_protected_proc(&base) {
                    exec = Some(base);
                }
            }
        }
    }
    Some((name?, exec?))
}
