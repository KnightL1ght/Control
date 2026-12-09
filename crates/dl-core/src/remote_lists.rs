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
pub struct RemoteListSubscription {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    /// When true, enforces this list 24/7 indefinitely (cannot be removed/disabled once active).
    #[serde(default = "default_true")]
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
}

fn default_true() -> bool {
    true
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

/// Parse a community blocklist supporting:
/// - Hosts files (`0.0.0.0 example.com`, `127.0.0.1 example.com`, `:: example.com`)
/// - Adblock / Pi-hole syntax (`||example.com^`, `||example.com^$important`)
/// - Plain domain lists (`example.com`)
/// - Control keywords (`kw:shorts`, `keyword:gambling`, `*reels*`)
/// - Comments (`#`, `!`, `//`, and inline `# ...`)
pub fn parse_community_list(text: &str) -> CachedRemoteList {
    let mut domains = BTreeSet::new();
    let mut keywords = BTreeSet::new();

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
                    keywords.insert(kw);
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
                    if !is_ignored_hosts_entry(&dom) {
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
                    if !is_ignored_hosts_entry(&dom) {
                        domains.insert(dom);
                    }
                }
            }
            continue;
        }

        // Plain domain line
        if domains.len() < MAX_REMOTE_DOMAINS {
            if let Some(dom) = normalize_domain(first) {
                if !is_ignored_hosts_entry(&dom) {
                    domains.insert(dom);
                }
            }
        }
    }

    CachedRemoteList {
        domains: domains.into_iter().collect(),
        keywords: keywords.into_iter().collect(),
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

    pub fn load(&self, id: Uuid, expected_sha256: Option<&str>) -> Option<CachedRemoteList> {
        let path = self.path_for(id);
        let raw = fs::read_to_string(&path).ok()?;
        let parsed: CachedRemoteList = serde_json::from_str(&raw).ok()?;
        if let Some(expected) = expected_sha256 {
            if compute_list_sha256(&parsed) != expected {
                return None;
            }
        }
        Some(parsed)
    }

    pub fn save(&self, id: Uuid, list: &CachedRemoteList) -> Result<String, std::io::Error> {
        let sha = compute_list_sha256(list);
        let encoded = serde_json::to_string(list).map_err(std::io::Error::other)?;
        let path = self.path_for(id);
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, encoded)?;
        fs::rename(&tmp, &path)?;
        Ok(sha)
    }

    pub fn remove(&self, id: Uuid) {
        let _ = fs::remove_file(self.path_for(id));
    }
}
