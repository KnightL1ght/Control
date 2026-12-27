use std::collections::BTreeSet;

/// Critical Android system & emergency packages that Control must NEVER block or suspend.
pub const PROTECTED_ANDROID_PACKAGES: &[&str] = &[
    "io.github.knightl1ght.control",
    "com.control.app",
    "android",
    "com.android.systemui",
    "com.android.settings",
    "com.google.android.settings.intelligence",
    "com.samsung.android.settings",
    "com.oplus.wirelesssettings",
    "com.coloros.safecenter",
    "com.android.phone",
    "com.android.dialer",
    "com.google.android.dialer",
    "com.samsung.android.dialer",
    "com.android.emergency",
    "com.android.contacts",
    "com.google.android.contacts",
    "com.android.providers.telephony",
    "com.android.mms",
    "com.google.android.apps.messaging",
    "com.samsung.android.messaging",
    "com.android.inputmethod.latin",
    "com.google.android.inputmethod.latin",
    "com.samsung.android.honeyboard",
    "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
];

/// Well-known public DoH / DoT resolver IPv4 endpoints blocked during active website lockouts
/// so Android Private DNS / browser DoH cannot bypass Control's local VPN DNS filter.
pub const DOH_BLOCKLIST_IPV4: &[[u8; 4]] = &[
    [1, 1, 1, 1],         // Cloudflare
    [1, 0, 0, 1],         // Cloudflare
    [8, 8, 8, 8],         // Google
    [8, 8, 4, 4],         // Google
    [9, 9, 9, 9],         // Quad9
    [149, 112, 112, 112], // Quad9
    [208, 67, 222, 222],  // OpenDNS
    [208, 67, 220, 220],  // OpenDNS
    [94, 140, 14, 14],    // AdGuard
    [94, 140, 15, 15],    // AdGuard
    [45, 90, 28, 0],      // NextDNS
    [45, 90, 30, 0],      // NextDNS
    [194, 242, 2, 2],     // Mullvad
    [76, 76, 2, 0],       // ControlD
    [76, 76, 10, 0],      // ControlD
];

/// Well-known DoH / DoT bootstrap domains blocked in DNS when website rules are active
/// so browsers (Chrome/Firefox/Brave) fall back to local DNS instead of tunneling over HTTPS.
pub const DOH_BOOTSTRAP_DOMAINS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns.adguard-dns.com",
    "dns.adguard.com",
    "dns.nextdns.io",
    "doh.opendns.com",
    "doh.cleanbrowsing.org",
    "dns.mullvad.net",
    "freedns.controld.com",
];

pub fn is_protected_package(pkg: &str) -> bool {
    let lower = pkg.trim().to_ascii_lowercase();
    lower.is_empty()
        || PROTECTED_ANDROID_PACKAGES.contains(&lower.as_str())
        || lower.starts_with("com.control.")
}

pub fn is_blocked_doh_ipv4(ip: [u8; 4]) -> bool {
    DOH_BLOCKLIST_IPV4.contains(&ip)
}

pub fn is_doh_bootstrap_domain(domain: &str) -> bool {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    DOH_BOOTSTRAP_DOMAINS
        .iter()
        .any(|d| clean == *d || clean.ends_with(&format!(".{}", d)))
}

/// Detects Android Settings / PackageInstaller tamper attempts while locked:
/// trying to disable Control's Accessibility Service, Device Admin, Force Stop, Uninstall,
/// Clear Storage/Data, VPN toggle, or Date & Time settings (English + localized).
pub fn is_settings_tamper_screen(pkg: &str, screen_text: &str, is_locked: bool) -> bool {
    if !is_locked {
        return false;
    }
    let pkg_l = pkg.trim().to_ascii_lowercase();
    let is_settings_app = pkg_l == "com.android.settings"
        || pkg_l == "com.google.android.packageinstaller"
        || pkg_l == "com.android.packageinstaller"
        || pkg_l == "com.samsung.android.packageinstaller"
        || pkg_l == "com.miui.securitycenter"
        || pkg_l == "com.oplus.appdetail"
        || pkg_l == "com.coloros.appmanager";
    if !is_settings_app {
        return false;
    }

    let text_l = screen_text.to_lowercase();
    let mentions_control = text_l.contains("io.github.knightl1ght.control")
        || text_l.contains("com.control.app")
        || text_l.contains("control lockout")
        || (text_l.contains("control")
            && (text_l.contains("force stop")
                || text_l.contains("oprire forțată")
                || text_l.contains("forțare oprire")
                || text_l.contains("uninstall")
                || text_l.contains("dezinstalare")
                || text_l.contains("clear storage")
                || text_l.contains("clear data")
                || text_l.contains("storage & cache")
                || text_l.contains("șterge datele")
                || text_l.contains("deactivate")
                || text_l.contains("accessibility")
                || text_l.contains("accesibilitate")
                || text_l.contains("device admin")));

    let is_clock_tamper = text_l.contains("set time automatically")
        || text_l.contains("date & time")
        || text_l.contains("date and time")
        || text_l.contains("dată și oră")
        || text_l.contains("time zone")
        || text_l.contains("fus orar");

    let is_vpn_tamper = text_l.contains("disconnect vpn")
        || (text_l.contains("control") && text_l.contains("vpn"));

    mentions_control || is_clock_tamper || is_vpn_tamper
}

/// Checks whether a browser URL or page title matches any blocked domain or keyword,
/// applying 2-pass URL decoding, embedded proxy URL extraction (Translate/AMP/Archive),
/// and mask-before-match keyword exceptions.
pub fn url_or_text_blocked(
    text: &str,
    domains: &BTreeSet<String>,
    keywords: &BTreeSet<String>,
    exceptions: &BTreeSet<String>,
) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();

    // Self-protection: never block Control's own UI / localhost
    if lower.contains("io.github.knightl1ght.control")
        || lower.contains("com.control.app")
        || lower.contains("127.0.0.1:47821")
        || lower.contains("localhost:47821")
    {
        return None;
    }

    // 2-pass URL decode to defeat single and double percent-encoding (%2570orn)
    let decoded1 = decode_url_for_matching(&lower);
    let decoded2 = decode_url_for_matching(&decoded1);

    // 1. Domain host matching (outer URL + embedded proxy/AMP/Translate/Archive URLs)
    if !domains.is_empty() {
        for form in [&lower, &decoded1, &decoded2] {
            if let Some(host) = extract_url_host(form) {
                if let Some(matched) = find_matching_domain(&host, domains) {
                    return Some(format!("domain:{}", matched));
                }
            }
            for embedded_host in extract_embedded_hosts(form) {
                if let Some(matched) = find_matching_domain(&embedded_host, domains) {
                    return Some(format!("domain:{}", matched));
                }
            }
        }
    }

    // 2. Mask-before-match keyword exceptions (across raw + 1-pass + 2-pass decoded forms)
    if !keywords.is_empty() {
        let mut ex_sorted: Vec<&String> = exceptions.iter().collect();
        ex_sorted.sort_by_key(|a| std::cmp::Reverse(a.len()));

        let mut forms = vec![lower.as_str()];
        if decoded1 != lower {
            forms.push(decoded1.as_str());
        }
        if decoded2 != decoded1 && decoded2 != lower {
            forms.push(decoded2.as_str());
        }

        for form in forms {
            let mut masked = form.to_string();
            for ex in &ex_sorted {
                if !ex.is_empty() {
                    masked = masked.replace(ex.as_str(), "\u{1F}");
                }
            }
            for kw in keywords {
                if !kw.is_empty() && masked.contains(kw.as_str()) {
                    return Some(format!("keyword:{}", kw));
                }
            }
        }
    }

    None
}

/// Extracts embedded target hosts from proxy/redirect URLs such as:
/// - `translate.google.com/website?u=https://tiktok.com`
/// - `google.com/amp/s/www.tiktok.com/t/123`
/// - `web.archive.org/web/2025/https://tiktok.com`
fn extract_embedded_hosts(lower: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for marker in ["https://", "http://", "/amp/s/", "/amp/"] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(marker) {
            let start = search_from + rel + marker.len();
            if start >= lower.len() {
                break;
            }
            if rel > 0 || marker.starts_with("/amp/") {
                if let Some(h) = extract_url_host(&lower[start..]) {
                    hosts.push(h);
                }
            }
            search_from = start;
        }
    }
    hosts
}

fn decode_url_for_matching(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_url_host(lower: &str) -> Option<String> {
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(lower);
    let host_port = without_scheme
        .split(['/', '?', '#', ' ', '&'])
        .next()
        .unwrap_or("");
    let host = host_port
        .split('@')
        .next_back()
        .unwrap_or(host_port)
        .split(':')
        .next()
        .unwrap_or("")
        .trim_matches('.');
    let host = host.strip_prefix("www.").unwrap_or(host);
    if host.contains('.') && host.len() <= 253 {
        Some(host.to_string())
    } else {
        None
    }
}

fn find_matching_domain<'a>(host: &str, domains: &'a BTreeSet<String>) -> Option<&'a str> {
    if let Some(d) = domains.get(host) {
        return Some(d.as_str());
    }
    let mut rest = host;
    while let Some(idx) = rest.find('.') {
        rest = &rest[idx + 1..];
        if let Some(d) = domains.get(rest) {
            return Some(d.as_str());
        }
    }
    None
}
