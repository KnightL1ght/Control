use dl_core::HardcoreSettings;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

pub const HOSTS_BEGIN_MARKER: &str = "# >>> BEGIN CONTROL MANAGED BLOCK";
pub const HOSTS_END_MARKER: &str = "# <<< END CONTROL MANAGED BLOCK";

/// Critical macOS system & self processes that must NEVER be terminated.
pub const CRITICAL_PROTECTED_PROCS: &[&str] = &[
    "launchd",
    "kernel_task",
    "windowserver",
    "loginwindow",
    "finder",
    "dock",
    "systemuiserver",
    "controlcenter",
    "mdnsresponder",
    "securityd",
    "trustd",
    "syslogd",
    "opendirectoryd",
    "control",
    "control-testmode",
];

pub fn is_protected_proc(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    CRITICAL_PROTECTED_PROCS.contains(&lower.as_str())
}

pub fn hardcore_blocked_procs(settings: &HardcoreSettings) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if settings.block_task_manager {
        set.insert("activity monitor".to_string());
    }
    if settings.block_shells {
        for p in ["terminal", "iterm2", "warp", "alacritty"] {
            set.insert(p.to_string());
        }
    }
    set
}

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

/// Render macOS `pf` anchor rules (`/etc/pf.anchors/com.control.lockout`).
pub fn render_pf_anchor_rules(block_doh: bool, resolved_ips: &BTreeSet<Ipv4Addr>) -> String {
    let mut out = String::from("# Managed by Control (com.control.lockout)\n");
    if block_doh {
        out.push_str("block drop out quick proto { tcp, udp } to any port 853\n");
        for ip in PUBLIC_DOH_IPV4S {
            out.push_str(&format!(
                "block drop out quick proto {{ tcp, udp }} to {} port 443\n",
                ip
            ));
        }
    }
    for ip in resolved_ips {
        if is_protected_ipv4(*ip) {
            continue;
        }
        out.push_str(&format!("block drop out quick to {}\n", ip));
    }
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Render a macOS `LaunchDaemon` XML plist for `primary` (`com.control.daemon`) or `watchdog` (`com.control.guard`).
pub fn render_launchd_plist(role: &str, binary_path: &str) -> String {
    let (label, arg) = if role == "watchdog" {
        ("com.control.guard", "watchdog")
    } else {
        ("com.control.daemon", "primary")
    };
    let bin = xml_escape(binary_path);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>Label</key>\n\
         \t<string>{label}</string>\n\
         \t<key>ProgramArguments</key>\n\
         \t<array>\n\
         \t\t<string>{bin}</string>\n\
         \t\t<string>service</string>\n\
         \t\t<string>{arg}</string>\n\
         \t</array>\n\
         \t<key>RunAtLoad</key>\n\
         \t<true/>\n\
         \t<key>KeepAlive</key>\n\
         \t<true/>\n\
         \t<key>ThrottleInterval</key>\n\
         \t<integer>1</integer>\n\
         </dict>\n\
         </plist>\n"
    )
}

/// Render macOS Managed Preferences XML plist for Chrome/Edge/Brave (`DnsOverHttpsMode` + `URLBlocklist`).
pub fn render_chromium_policy_plist(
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

    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n",
    );
    if disable_doh {
        out.push_str("\t<key>DnsOverHttpsMode</key>\n\t<string>off</string>\n");
    }
    if !blocklist.is_empty() {
        out.push_str("\t<key>URLBlocklist</key>\n\t<array>\n");
        for pat in &blocklist {
            out.push_str(&format!("\t\t<string>{}</string>\n", xml_escape(pat)));
        }
        out.push_str("\t</array>\n");
    }
    out.push_str("</dict>\n</plist>\n");
    out
}
