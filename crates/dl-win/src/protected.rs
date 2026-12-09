use dl_core::HardcoreSettings;
use std::collections::BTreeSet;

/// Critical Windows OS and self executables that must NEVER be terminated or blocked via IFEO.
pub const CRITICAL_PROTECTED_EXES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "explorer.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "sihost.exe",
    "ctfmon.exe",
    "audiodg.exe",
    "lsaiso.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "control.exe",
    "control-testmode.exe",
    "dopamine-level.exe",
];

pub fn is_protected_exe(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    CRITICAL_PROTECTED_EXES.contains(&lower.as_str())
}

/// Build the set of OS admin/bypass tools to block when Hardcore mode is active.
pub fn hardcore_blocked_exes(settings: &HardcoreSettings) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if settings.block_task_manager {
        for exe in [
            "taskmgr.exe",
            "procexp.exe",
            "procexp64.exe",
            "processhacker.exe",
            "systeminformer.exe",
            "perfmon.exe",
            "resmon.exe",
        ] {
            set.insert(exe.to_string());
        }
    }
    if settings.block_regedit {
        set.insert("regedit.exe".to_string());
        set.insert("reg.exe".to_string());
    }
    if settings.block_services_mmc {
        set.insert("mmc.exe".to_string());
        set.insert("msconfig.exe".to_string());
        set.insert("sc.exe".to_string());
    }
    if settings.block_settings_uninstall {
        set.insert("systemsettings.exe".to_string());
        set.insert("control.exe".to_string());
        set.insert("msiexec.exe".to_string());
    }
    if settings.block_shells {
        for exe in ["cmd.exe", "powershell.exe", "pwsh.exe", "wt.exe"] {
            set.insert(exe.to_string());
        }
    }
    set
}

pub const HOSTS_BEGIN_MARKER: &str = "# >>> BEGIN CONTROL MANAGED BLOCK";
pub const HOSTS_END_MARKER: &str = "# <<< END CONTROL MANAGED BLOCK";
const LEGACY_HOSTS_BEGIN_MARKER: &str = "# >>> BEGIN DOPAMINELEVEL MANAGED BLOCK";
const LEGACY_HOSTS_END_MARKER: &str = "# <<< END DOPAMINELEVEL MANAGED BLOCK";

/// Pure function to splice or remove the Control managed block inside a hosts file.
pub fn splice_hosts_content(existing: &str, domains: &BTreeSet<String>) -> String {
    let mut cleaned_lines: Vec<&str> = Vec::new();
    let mut inside_block = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == HOSTS_BEGIN_MARKER || trimmed == LEGACY_HOSTS_BEGIN_MARKER {
            inside_block = true;
            continue;
        }
        if trimmed == HOSTS_END_MARKER || trimmed == LEGACY_HOSTS_END_MARKER {
            inside_block = false;
            continue;
        }
        if !inside_block {
            cleaned_lines.push(line);
        }
    }

    // Trim trailing blank lines cleanly
    while cleaned_lines.last().is_some_and(|l| l.trim().is_empty()) {
        cleaned_lines.pop();
    }

    let mut out = cleaned_lines.join("\r\n");
    if !out.is_empty() {
        out.push_str("\r\n");
    }

    if !domains.is_empty() {
        if !out.is_empty() {
            out.push_str("\r\n");
        }
        out.push_str(HOSTS_BEGIN_MARKER);
        out.push_str("\r\n");
        for domain in domains {
            if domain == "localhost" || domain == "127.0.0.1" {
                continue;
            }
            out.push_str(&format!("0.0.0.0 {}\r\n", domain));
            out.push_str(&format!(":: {}\r\n", domain));
            if !domain.starts_with("www.") {
                out.push_str(&format!("0.0.0.0 www.{}\r\n", domain));
                out.push_str(&format!(":: www.{}\r\n", domain));
            }
        }
        out.push_str(HOSTS_END_MARKER);
        out.push_str("\r\n");
    }

    out
}

/// Returns true if an IPv4 address is loopback, private, or link-local (never block via WFP).
pub fn is_protected_ipv4(ip: std::net::Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
}

/// Known web browser executables inspected by the window-title keyword guard.
pub const KNOWN_BROWSER_EXES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "zen.exe",
    "arc.exe",
    "waterfox.exe",
    "librewolf.exe",
    "tor.exe",
    "thorium.exe",
    "chromium.exe",
    "floorp.exe",
    "yandex.exe",
    "helium.exe",
    "comet.exe",
    "dia.exe",
    "duckduckgo.exe",
    "maxthon.exe",
    "slimjet.exe",
    "iron.exe",
    "palemoon.exe",
    "seamonkey.exe",
    "basilisk.exe",
    "whale.exe",
    "browser.exe",
];

pub fn is_known_browser_exe(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    KNOWN_BROWSER_EXES.contains(&lower.as_str())
}

/// Auto-detect Chromium-based (`Chrome_WidgetWin_1`) and Gecko-based (`MozillaWindowClass`)
/// browsers by Win32 window class name even if the `.exe` name is uncommon.
pub fn is_known_browser_class(class_name: &str) -> bool {
    let lower = class_name.trim().to_ascii_lowercase();
    lower == "chrome_widgetwin_1" || lower == "mozillawindowclass"
}

/// Build Chromium/Edge/Brave `URLBlocklist` patterns combining up to 200 blocked domains
/// and valid Chromium path (`*/*<kw>*`) + `@query` patterns, while omitting blunt Chromium
/// wildcards for any keyword covered by a configured `keyword_exception` (e.g. `porn` when
/// `spornic` is an exception) so Chromium does not false-block benign URLs before our exact
/// mask-before-match UIA/window guard evaluates them.
pub fn build_browser_blocklist_patterns_with_exceptions(
    domains: &BTreeSet<String>,
    keywords: &BTreeSet<String>,
    exceptions: &BTreeSet<String>,
) -> Vec<String> {
    let mut patterns = Vec::new();
    for dom in domains.iter().take(200) {
        let clean = dom.trim().to_ascii_lowercase();
        if !clean.is_empty() && clean != "localhost" && clean != "127.0.0.1" {
            patterns.push(clean);
        }
    }
    let lower_ex: Vec<String> = exceptions
        .iter()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| e.chars().count() >= 3)
        .collect();
    for kw in keywords {
        let clean = kw.trim().to_ascii_lowercase();
        if clean.chars().count() < 2 {
            continue;
        }
        if lower_ex.iter().any(|ex| ex.contains(&clean)) {
            continue;
        }
        // URLBlocklist cannot contain spaces; replace spaces with wildcard `*`
        let url_kw = clean.replace(' ', "*");
        patterns.push(format!("*/*{}*", url_kw));
        for param in ["q", "search_query", "query", "p", "text"] {
            patterns.push(format!("*@{}={}*", param, url_kw));
        }
    }
    patterns
}

/// Build Chromium/Edge/Brave `URLBlocklist` patterns without keyword exceptions.
pub fn build_browser_blocklist_patterns(
    domains: &BTreeSet<String>,
    keywords: &BTreeSet<String>,
) -> Vec<String> {
    build_browser_blocklist_patterns_with_exceptions(domains, keywords, &BTreeSet::new())
}

/// Build Chromium/Edge/Brave `URLAllowlist` patterns for keyword exceptions
/// so benign URLs/queries like `spornic` or `class` are not blocked by `URLBlocklist`.
pub fn build_browser_exception_patterns(exceptions: &BTreeSet<String>) -> Vec<String> {
    let mut patterns = Vec::new();
    for ex in exceptions {
        let clean = ex.trim().to_ascii_lowercase();
        if clean.chars().count() < 3 {
            continue;
        }
        let url_ex = clean.replace(' ', "*");
        patterns.push(format!("*/*{}*", url_ex));
        for param in ["q", "search_query", "query"] {
            patterns.push(format!("*@{}={}*", param, url_ex));
        }
    }
    patterns
}

/// Build Chromium/Edge/Brave `URLBlocklist` wildcard patterns for website keywords only.
pub fn build_browser_keyword_patterns(keywords: &BTreeSet<String>) -> Vec<String> {
    build_browser_blocklist_patterns(&BTreeSet::new(), keywords)
}

fn decode_url_like(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn compact_alnum(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).collect()
}

fn compact_alnum_preserving_sentinel(s: &str) -> String {
    s.chars()
        .filter(|&c| c.is_alphanumeric() || c == '\u{1F}')
        .collect()
}

fn contains_word_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let before_ok = haystack[..abs]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.len().min(1);
        while start < haystack.len() && !haystack.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

const GENERIC_DOMAIN_LABELS: &[&str] = &[
    "news", "mail", "shop", "blog", "live", "home", "play", "game", "chat", "free", "video",
    "music", "search", "login", "cloud", "store", "media", "watch", "world", "local", "admin",
    "index", "about", "portal", "online", "mobile", "secure", "signin", "signup", "account",
];

const TWO_PART_PUBLIC_SUFFIXES: &[(&str, &str)] = &[
    ("co", "uk"),
    ("com", "au"),
    ("co", "jp"),
    ("com", "br"),
    ("co", "in"),
    ("org", "uk"),
    ("net", "au"),
    ("com", "mx"),
    ("co", "nz"),
    ("com", "ro"),
];

/// Extract the registrable brand label from a normalized domain (e.g. `youtube.com` -> `youtube`,
/// `old.reddit.com` -> `reddit`, `bbc.co.uk` -> `bbc`) for word-boundary tab-title matching.
pub fn domain_brand_label(domain: &str) -> Option<&str> {
    let trimmed = domain.trim().trim_end_matches('.');
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let is_two_part_tld = parts.len() >= 3
        && TWO_PART_PUBLIC_SUFFIXES
            .iter()
            .any(|&(a, b)| parts[parts.len() - 2] == a && parts[parts.len() - 1] == b);
    let label = if is_two_part_tld {
        parts[parts.len() - 3]
    } else {
        parts[parts.len() - 2]
    };
    if label.len() < 4 || GENERIC_DOMAIN_LABELS.contains(&label) {
        return None;
    }
    Some(label)
}

/// Case-insensitive browser window title matcher for blocked keywords (including attached words,
/// URL-encoded terms, and separator evasion like `p.o.r.n` or `sportsbetting`) and blocked domain
/// strings/brand labels (up to 200 domains), with unbypassable mask-before-match keyword exceptions
/// and strict self-protection so the Control dashboard tab is NEVER closed.
pub fn window_title_matches_target_with_exceptions(
    title: &str,
    blocked_domains: &BTreeSet<String>,
    blocked_keywords: &BTreeSet<String>,
    keyword_exceptions: &BTreeSet<String>,
) -> Option<String> {
    if (blocked_keywords.is_empty() && blocked_domains.is_empty()) || title.trim().is_empty() {
        return None;
    }
    let decoded = decode_url_like(title);
    let lower = decoded.to_lowercase();
    if lower.contains("control — tamper-resistant lockout")
        || lower.contains("dopaminelevel")
        || lower.contains("127.0.0.1:")
        || lower.contains("localhost:")
    {
        return None;
    }

    // Mask out benign exception words FIRST (longest first) using a boundary sentinel (\u{1F}).
    // This allows "Ulei Spornic" while still blocking bypass attempts like "spornic hotporn",
    // and prevents surrounding letters from fusing into a false match.
    let mut masked = lower.clone();
    if !keyword_exceptions.is_empty() {
        let mut sorted_ex: Vec<String> = keyword_exceptions
            .iter()
            .map(|e| e.trim().to_lowercase())
            .filter(|e| e.chars().count() >= 3)
            .collect();
        sorted_ex.sort_by_key(|a| std::cmp::Reverse(a.len()));
        for ex in sorted_ex {
            masked = masked.replace(&ex, "\u{1F}");
        }
    }
    let compact = compact_alnum_preserving_sentinel(&masked);

    for kw in blocked_keywords {
        let kw_lower = kw.to_lowercase();
        if kw_lower.chars().count() < 2 {
            continue;
        }
        if masked.contains(&kw_lower) {
            return Some(kw.clone());
        }
        let kw_compact = compact_alnum(&kw_lower);
        if kw_compact.chars().count() >= 3 && compact.contains(&kw_compact) {
            return Some(kw.clone());
        }
    }
    for dom in blocked_domains.iter().take(200) {
        if dom.len() >= 4 && dom != "localhost" && dom != "127.0.0.1" {
            if lower.contains(dom.as_str()) {
                return Some(dom.clone());
            }
            if let Some(label) = domain_brand_label(dom) {
                if contains_word_boundary(&masked, label) {
                    return Some(dom.clone());
                }
            }
        }
    }
    None
}

/// Match a browser address-bar URL against ALL blocked domains (O(log N) exact & subdomain lookup)
/// and blocked keywords (with mask-before-match keyword exceptions). Strictly protects localhost /
/// 127.0.0.1 and blank/newtab pages so Control's UI tab is NEVER closed.
pub fn url_matches_target_with_exceptions(
    url: &str,
    blocked_domains: &BTreeSet<String>,
    blocked_keywords: &BTreeSet<String>,
    keyword_exceptions: &BTreeSet<String>,
) -> Option<String> {
    if blocked_domains.is_empty() && blocked_keywords.is_empty() {
        return None;
    }
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();
    if lower.contains("127.0.0.1")
        || lower.contains("localhost")
        || lower.starts_with("about:blank")
        || lower.starts_with("about:newtab")
        || lower.starts_with("chrome://newtab")
        || lower.starts_with("edge://newtab")
    {
        return None;
    }

    // Extract host cleanly from either `https://www.youtube.com/watch?v=1` or `youtube.com/watch?v=1`
    let after_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.');

    if !blocked_domains.is_empty() && host.contains('.') && host != "localhost" && host != "127.0.0.1"
    {
        let mut cur = host;
        loop {
            if blocked_domains.contains(cur) {
                return Some(cur.to_string());
            }
            match cur.find('.') {
                Some(idx) if idx + 1 < cur.len() => cur = &cur[idx + 1..],
                _ => break,
            }
        }
    }

    if !blocked_keywords.is_empty() {
        return window_title_matches_target_with_exceptions(
            trimmed,
            &BTreeSet::new(),
            blocked_keywords,
            keyword_exceptions,
        );
    }

    None
}

/// Case-insensitive browser window title matcher without keyword exceptions.
pub fn window_title_matches_target(
    title: &str,
    blocked_domains: &BTreeSet<String>,
    blocked_keywords: &BTreeSet<String>,
) -> Option<String> {
    window_title_matches_target_with_exceptions(
        title,
        blocked_domains,
        blocked_keywords,
        &BTreeSet::new(),
    )
}

/// Case-insensitive browser window title keyword matcher with strict self-protection.
/// NEVER matches the Control dashboard tab itself.
pub fn window_title_matches_keyword(
    title: &str,
    blocked_keywords: &BTreeSet<String>,
) -> Option<String> {
    window_title_matches_target(title, &BTreeSet::new(), blocked_keywords)
}

/// PE `VERSIONINFO` identity extracted from a Windows executable.
/// Survives copying/renaming the `.exe` and uninstalling/reinstalling to another directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeAppIdentity {
    pub original_filename: Option<String>,
    pub product_name: Option<String>,
    pub internal_name: Option<String>,
}

const GENERIC_APP_STEMS: &[&str] = &[
    "code", "main", "game", "play", "app", "apps", "chat", "mail", "work", "docs", "host", "sync",
    "tool", "test", "java", "node", "python", "updater", "launcher", "client", "server", "service",
    "browser", "helper", "player", "viewer", "editor", "studio", "reader", "writer", "office",
    "system", "window", "windows", "update", "setup", "install", "installer", "microsoft",
];

/// Match a running binary's PE `VERSIONINFO` metadata against `blocked_exes` to defeat
/// rename (`discord.exe` -> `homework.exe`) and reinstall (`DiscordSetup.exe`, `DiscordPTB.exe`) bypasses.
pub fn pe_identity_matches_blocked(
    identity: &PeAppIdentity,
    blocked_exes: &BTreeSet<String>,
) -> Option<String> {
    if blocked_exes.is_empty() {
        return None;
    }

    // 1. Exact OriginalFilename match (100% precision; defeats renaming .exe copies)
    if let Some(orig_raw) = &identity.original_filename {
        let orig = orig_raw
            .trim()
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !orig.is_empty() {
            if blocked_exes.contains(&orig) {
                return Some(orig);
            }
            if !orig.ends_with(".exe") {
                let with_ext = format!("{}.exe", orig);
                if blocked_exes.contains(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }

    // 2. Exact InternalName match
    if let Some(int_raw) = &identity.internal_name {
        let internal = int_raw.trim().to_ascii_lowercase();
        if !internal.is_empty() {
            if blocked_exes.contains(&internal) {
                return Some(internal);
            }
            if !internal.ends_with(".exe") {
                let with_ext = format!("{}.exe", internal);
                if blocked_exes.contains(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }

    // 3. Word-boundary ProductName match against non-generic blocked exe stems (defeats reinstallers & alt builds)
    if let Some(prod_raw) = &identity.product_name {
        let prod = prod_raw.trim().to_lowercase();
        if !prod.is_empty() {
            for blocked in blocked_exes {
                let stem = blocked.strip_suffix(".exe").unwrap_or(blocked.as_str());
                if stem.len() < 4 || GENERIC_APP_STEMS.contains(&stem) {
                    continue;
                }
                if prod == stem || contains_word_boundary(&prod, stem) {
                    return Some(blocked.clone());
                }
            }
        }
    }

    None
}

/// Extract a clean lowercase `.exe` basename from a Windows Registry `DisplayIcon` or command string
/// (e.g. `"C:\Program Files (x86)\Steam\steam.exe",0` -> `Some("steam.exe")`), skipping installers
/// and protected OS binaries.
pub fn extract_exe_from_icon_or_cmd(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_part = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        trimmed.split(',').next().unwrap_or("")
    };
    let lower = path_part.trim().to_ascii_lowercase();
    let exe_end = lower.find(".exe")?;
    let up_to_exe = &lower[..exe_end + 4];
    let base = up_to_exe
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(up_to_exe)
        .trim();
    if base.is_empty()
        || base.len() > 128
        || base.contains("..")
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b' '))
    {
        return None;
    }
    if is_protected_exe(base)
        || matches!(
            base,
            "msiexec.exe" | "rundll32.exe" | "cmd.exe" | "powershell.exe" | "pwsh.exe"
        )
        || base.starts_with("unins")
        || base.starts_with("uninstall")
        || base.starts_with("setup")
        || base.starts_with("update")
        || base.starts_with("crash")
        || base.starts_with("redist")
    {
        return None;
    }
    Some(base.to_string())
}
