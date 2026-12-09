use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::model::{normalize_domain, normalize_keyword};

pub const MAX_REMOTE_DOMAINS: usize = 100_000;
pub const MAX_REMOTE_KEYWORDS: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRemoteUpdate {
    pub fetched_at_utc: i64,
    #[serde(default)]
    pub etag: Option<String>,
    pub content_sha256: String,
    pub total_domains: usize,
    pub total_keywords: usize,
    pub added_domains_count: usize,
    pub removed_domains_count: usize,
    pub added_keywords_count: usize,
    pub removed_keywords_count: usize,
    #[serde(default)]
    pub added_domains_sample: Vec<String>,
    #[serde(default)]
    pub added_keywords_sample: Vec<String>,
    #[serde(default)]
    pub skipped_protected_count: usize,
    #[serde(default)]
    pub skipped_protected_sample: Vec<String>,
    #[serde(default)]
    pub is_initial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteListSubscription {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    /// When true, enforces this list 24/7 indefinitely (cannot be removed/disabled once active).
    #[serde(default)]
    pub always_on: bool,
    #[serde(default)]
    pub hardcore: bool,
    #[serde(default = "default_sync_hours")]
    pub sync_interval_hours: u32,
    #[serde(default)]
    pub last_sync_utc: Option<i64>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub domain_count: usize,
    #[serde(default)]
    pub keyword_count: usize,
    #[serde(default)]
    pub content_sha256: Option<String>,
    /// Staged upstream fetch awaiting explicit user diff-review & approval (never auto-applied).
    #[serde(default)]
    pub pending_update: Option<PendingRemoteUpdate>,
}

fn default_sync_hours() -> u32 {
    12
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CachedRemoteList {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
}

/// Normalize & validate a remote GitHub / HTTPS blocklist URL.
/// - Requires `https://`
/// - Converts `https://github.com/<owner>/<repo>/blob/<branch>/<path>` into `https://raw.githubusercontent.com/<owner>/<repo>/<branch>/<path>`
/// - Rejects loopback / RFC1918 / link-local hosts.
pub fn normalize_github_raw_url(raw: &str) -> Result<String, String> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Community list URL cannot contain whitespace or control characters".into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL cannot be empty".into());
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("Community list URL must use https://".into());
    };
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host_port.contains('@') || host_port.contains('[') || host_port.contains(']') {
        return Err("Userinfo and IPv6 literals are not allowed in community list URLs".into());
    }
    let (host_raw, port_opt) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if let Some(p) = port_opt {
        if p != "443" {
            return Err("Only standard HTTPS port 443 is allowed".into());
        }
    }
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') {
        return Err("Invalid HTTPS host".into());
    }
    let is_private_v4 = if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        let [a, b, _, _] = v4.octets();
        v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_broadcast()
            || v4.is_multicast()
            || (a == 100 && (64..=127).contains(&b))
            || a == 0
    } else {
        false
    };
    if is_private_v4
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("169.254.")
        || host.starts_with("0.")
    {
        return Err("Loopback and private network URLs are not allowed".into());
    }

    // Auto-convert GitHub blob URL -> raw.githubusercontent.com
    if host == "github.com" || host == "www.github.com" {
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        if segs.len() >= 5 && segs[2] == "blob" {
            let owner = segs[0];
            let repo = segs[1];
            let branch_and_path = segs[3..].join("/");
            return Ok(format!(
                "https://raw.githubusercontent.com/{}/{}/{}",
                owner, repo, branch_and_path
            ));
        }
    }

    Ok(trimmed.to_string())
}

/// Essential OS, update, email, cloud, developer, and payment/auth domains that third-party
/// GitHub blocklists are NEVER allowed to inject (prevents upstream vandalism from bricking a PC).
/// Users can still block any of these manually in their own Lockout/Schedule rules.
pub const REMOTE_LIST_PROTECTED_DOMAINS: &[&str] = &[
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "live.com",
    "office.com",
    "office365.com",
    "outlook.com",
    "apple.com",
    "icloud.com",
    "ubuntu.com",
    "debian.org",
    "google.com",
    "gmail.com",
    "googleapis.com",
    "gstatic.com",
    "duckduckgo.com",
    "proton.me",
    "protonmail.com",
    "yahoo.com",
    "cloudflare.com",
    "amazonaws.com",
    "akamai.net",
    "fastly.net",
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "stackoverflow.com",
    "wikipedia.org",
    "mozilla.org",
    "paypal.com",
    "stripe.com",
    "visa.com",
    "mastercard.com",
    "revolut.com",
    "wise.com",
    "auth0.com",
    "okta.com",
    "duo.com",
];

pub const REMOTE_LIST_PROTECTED_KEYWORDS: &[&str] = &[
    "bank",
    "banking",
    "login",
    "signin",
    "auth",
    "mail",
    "email",
    "gmail",
    "outlook",
    "google",
    "windows",
    "microsoft",
    "github",
    "paypal",
    "doctor",
    "hospital",
    "emergency",
    "police",
    "settings",
    "update",
    "security",
    "password",
    "verify",
    "payment",
    "checkout",
    "invoice",
    "tax",
    "gov",
];

pub fn is_protected_remote_domain(domain: &str) -> bool {
    REMOTE_LIST_PROTECTED_DOMAINS.iter().any(|&p| {
        domain == p
            || (domain.len() > p.len()
                && domain.ends_with(p)
                && domain.as_bytes()[domain.len() - p.len() - 1] == b'.')
    })
}

pub fn is_protected_remote_keyword(kw: &str) -> bool {
    kw.chars().count() < 4 || REMOTE_LIST_PROTECTED_KEYWORDS.contains(&kw)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedCommunityList {
    pub list: CachedRemoteList,
    pub skipped_protected_count: usize,
    pub skipped_protected_sample: Vec<String>,
}

fn record_skipped(sample: &mut Vec<String>, count: &mut usize, item: &str) {
    *count += 1;
    if sample.len() < 10 && !sample.iter().any(|x| x == item) {
        sample.push(item.to_string());
    }
}

/// Parse a community blocklist with anti-brick filtering against essential domains and broad/dangerous keywords.
pub fn parse_community_list_safe(text: &str) -> ParsedCommunityList {
    let mut domains = BTreeSet::new();
    let mut keywords = BTreeSet::new();
    let mut skipped_protected_count = 0usize;
    let mut skipped_protected_sample = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with("//")
            || line.starts_with("@@")
        {
            continue;
        }
        // Strip inline `#` comment
        let line = match line.find('#') {
            Some(idx) => line[..idx].trim(),
            None => line,
        };
        if line.is_empty() {
            continue;
        }

        // Explicit Control keyword syntax (`kw:...`, `keyword:...`, `*...*`)
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("kw:")
            || lower.starts_with("keyword:")
            || (lower.starts_with('*') && lower.ends_with('*') && lower.len() > 2)
        {
            if keywords.len() < MAX_REMOTE_KEYWORDS {
                if let Some(kw) = normalize_keyword(&lower) {
                    if is_protected_remote_keyword(&kw) {
                        record_skipped(
                            &mut skipped_protected_sample,
                            &mut skipped_protected_count,
                            &format!("kw:{}", kw),
                        );
                    } else {
                        keywords.insert(kw);
                    }
                }
            }
            continue;
        }

        // Adblock syntax: `||example.com^` or `||example.com^$options`
        if let Some(rest) = lower.strip_prefix("||") {
            let candidate = rest
                .split(['^', '/', '$', '*'])
                .next()
                .unwrap_or("")
                .trim();
            if domains.len() < MAX_REMOTE_DOMAINS {
                if let Some(dom) = normalize_domain(candidate) {
                    if is_protected_remote_domain(&dom) {
                        record_skipped(
                            &mut skipped_protected_sample,
                            &mut skipped_protected_count,
                            &dom,
                        );
                    } else if !is_ignored_hosts_entry(&dom) {
                        domains.insert(dom);
                    }
                }
            }
            continue;
        }

        // Hosts-file syntax: `<ip> <domain> [domain2 ...]`
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        if is_hosts_ip_prefix(first) {
            for token in parts {
                if domains.len() >= MAX_REMOTE_DOMAINS {
                    break;
                }
                if let Some(dom) = normalize_domain(token) {
                    if is_protected_remote_domain(&dom) {
                        record_skipped(
                            &mut skipped_protected_sample,
                            &mut skipped_protected_count,
                            &dom,
                        );
                    } else if !is_ignored_hosts_entry(&dom) {
                        domains.insert(dom);
                    }
                }
            }
            continue;
        }

        // Plain domain line
        if domains.len() < MAX_REMOTE_DOMAINS {
            if let Some(dom) = normalize_domain(first) {
                if is_protected_remote_domain(&dom) {
                    record_skipped(
                        &mut skipped_protected_sample,
                        &mut skipped_protected_count,
                        &dom,
                    );
                } else if !is_ignored_hosts_entry(&dom) {
                    domains.insert(dom);
                }
            }
        }
    }

    ParsedCommunityList {
        list: CachedRemoteList {
            domains: domains.into_iter().collect(),
            keywords: keywords.into_iter().collect(),
        },
        skipped_protected_count,
        skipped_protected_sample,
    }
}

/// Parse a community blocklist supporting hosts, Adblock, plain domains, and Control keywords.
pub fn parse_community_list(text: &str) -> CachedRemoteList {
    parse_community_list_safe(text).list
}

/// Compute a human-reviewable diff between the currently active cached list (if any) and a newly
/// fetched candidate list so upstream changes are never applied blindly.
pub fn compute_pending_diff(
    active: Option<&CachedRemoteList>,
    candidate: &ParsedCommunityList,
    fetched_at_utc: i64,
    etag: Option<String>,
    content_sha256: String,
) -> PendingRemoteUpdate {
    let active_doms: BTreeSet<&str> = active
        .map(|a| a.domains.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let active_kws: BTreeSet<&str> = active
        .map(|a| a.keywords.iter().map(String::as_str).collect())
        .unwrap_or_default();

    let cand_doms: BTreeSet<&str> = candidate.list.domains.iter().map(String::as_str).collect();
    let cand_kws: BTreeSet<&str> = candidate.list.keywords.iter().map(String::as_str).collect();

    let mut added_domains_count = 0usize;
    let mut added_domains_sample = Vec::new();
    for &d in cand_doms.difference(&active_doms) {
        added_domains_count += 1;
        if added_domains_sample.len() < 40 {
            added_domains_sample.push(d.to_string());
        }
    }
    let removed_domains_count = active_doms.difference(&cand_doms).count();

    let mut added_keywords_count = 0usize;
    let mut added_keywords_sample = Vec::new();
    for &k in cand_kws.difference(&active_kws) {
        added_keywords_count += 1;
        if added_keywords_sample.len() < 40 {
            added_keywords_sample.push(k.to_string());
        }
    }
    let removed_keywords_count = active_kws.difference(&cand_kws).count();

    PendingRemoteUpdate {
        fetched_at_utc,
        etag,
        content_sha256,
        total_domains: candidate.list.domains.len(),
        total_keywords: candidate.list.keywords.len(),
        added_domains_count,
        removed_domains_count,
        added_keywords_count,
        removed_keywords_count,
        added_domains_sample,
        added_keywords_sample,
        skipped_protected_count: candidate.skipped_protected_count,
        skipped_protected_sample: candidate.skipped_protected_sample.clone(),
        is_initial: active.is_none(),
    }
}

/// Monotonic union of `active` and `incoming` lists (used when approving an update while locked
/// so a compromised upstream list can never wipe already-enforced entries).
pub fn merge_monotonic_union(
    active: &CachedRemoteList,
    incoming: &CachedRemoteList,
) -> CachedRemoteList {
    let mut doms: BTreeSet<String> = active.domains.iter().cloned().collect();
    for d in &incoming.domains {
        if doms.len() >= MAX_REMOTE_DOMAINS {
            break;
        }
        doms.insert(d.clone());
    }
    let mut kws: BTreeSet<String> = active.keywords.iter().cloned().collect();
    for k in &incoming.keywords {
        if kws.len() >= MAX_REMOTE_KEYWORDS {
            break;
        }
        kws.insert(k.clone());
    }
    CachedRemoteList {
        domains: doms.into_iter().collect(),
        keywords: kws.into_iter().collect(),
    }
}

fn is_hosts_ip_prefix(token: &str) -> bool {
    token == "0.0.0.0" || token == "127.0.0.1" || token == "::" || token == "::1"
}

fn is_ignored_hosts_entry(domain: &str) -> bool {
    matches!(
        domain,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-localnet"
            | "ip6-mcastprefix"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "ip6-allhosts"
            | "0.0.0.0"
    )
}

pub fn compute_list_sha256(list: &CachedRemoteList) -> String {
    let mut hasher = Sha256::new();
    for d in &list.domains {
        hasher.update(d.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"--KW--\n");
    for k in &list.keywords {
        hasher.update(k.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Manages per-subscription cached lists in `<data_dir>/lists/<id>.json`.
pub struct RemoteListCache {
    dir: PathBuf,
}

impl RemoteListCache {
    pub fn new(data_dir: impl AsRef<Path>) -> Result<Self, std::io::Error> {
        let dir = data_dir.as_ref().join("lists");
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn path_for(&self, id: Uuid) -> PathBuf {
        self.dir.join(format!("{}.json", id))
    }

    fn pending_path_for(&self, id: Uuid) -> PathBuf {
        self.dir.join(format!("{}.pending.json", id))
    }

    pub fn load(&self, id: Uuid, expected_sha256: Option<&str>) -> Option<CachedRemoteList> {
        self.load_from_path(&self.path_for(id), expected_sha256)
    }

    pub fn load_pending(&self, id: Uuid, expected_sha256: Option<&str>) -> Option<CachedRemoteList> {
        self.load_from_path(&self.pending_path_for(id), expected_sha256)
    }

    fn load_from_path(&self, path: &Path, expected_sha256: Option<&str>) -> Option<CachedRemoteList> {
        let raw = fs::read_to_string(path).ok()?;
        let parsed: CachedRemoteList = serde_json::from_str(&raw).ok()?;
        if let Some(expected) = expected_sha256 {
            if compute_list_sha256(&parsed) != expected {
                return None;
            }
        }
        Some(parsed)
    }

    pub fn save(&self, id: Uuid, list: &CachedRemoteList) -> Result<String, std::io::Error> {
        self.save_to_path(&self.path_for(id), list)
    }

    pub fn save_pending(&self, id: Uuid, list: &CachedRemoteList) -> Result<String, std::io::Error> {
        self.save_to_path(&self.pending_path_for(id), list)
    }

    fn save_to_path(&self, path: &Path, list: &CachedRemoteList) -> Result<String, std::io::Error> {
        let sha = compute_list_sha256(list);
        let encoded = serde_json::to_string(list).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, encoded)?;
        fs::rename(&tmp, path)?;
        Ok(sha)
    }

    pub fn remove_pending(&self, id: Uuid) {
        let _ = fs::remove_file(self.pending_path_for(id));
    }

    pub fn remove(&self, id: Uuid) {
        let _ = fs::remove_file(self.path_for(id));
        let _ = fs::remove_file(self.pending_path_for(id));
    }
}
