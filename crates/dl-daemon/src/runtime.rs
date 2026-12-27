use chrono::{DateTime, FixedOffset, Local, Utc};
use dl_core::{
    apply_mutation, compute_list_sha256, compute_pending_diff, evaluate_with_remote,
    merge_monotonic_union, parse_community_list_safe, prune_expired_instant_locks,
    tick_instant_locks, AppState, AuditKind, BackendHealth, CachedRemoteList, ClockGuard,
    EnforcementSnapshot, EnforcerBackend, LocalTimeContext, MutationError, RemoteListCache,
    StateCommand, StateStore, UsageTracker,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};
use uuid::Uuid;

pub struct SyncSummary {
    pub domain_count: usize,
    pub keyword_count: usize,
    pub status: &'static str,
}

pub struct DaemonRuntime {
    pub state: AppState,
    pub store: StateStore,
    pub remote_cache: RemoteListCache,
    pub remote_entries: BTreeMap<Uuid, CachedRemoteList>,
    pub backend: Box<dyn EnforcerBackend>,
    pub snapshot: EnforcementSnapshot,
    pub effective_utc: i64,
    pub boot_id: u64,
    pub last_persist: Instant,
    pub last_ntp_check: Option<Instant>,
    pub last_ntp_utc: Option<i64>,
    pub is_locked_flag: Arc<AtomicBool>,
    pub last_warnings: Vec<String>,
    pub local_tz_offset_secs: i32,
}

impl DaemonRuntime {
    pub fn new(
        data_dir: &Path,
        backend: Box<dyn EnforcerBackend>,
        is_locked_flag: Arc<AtomicBool>,
    ) -> anyhow::Result<Self> {
        let machine_salt = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "local-machine".to_string());
        let store = StateStore::new(data_dir, &machine_salt)?;
        let now_utc = Utc::now().timestamp();
        let (mut state, tampered) = store.load(now_utc)?;
        if tampered {
            warn!("State store tamper detected and recovered from shadow copy");
        }

        let boot_id = compute_boot_id();
        let mono_ms = current_monotonic_ms();
        let reading = ClockGuard::evaluate(&mut state.clock_state, now_utc, mono_ms, boot_id, None);
        if let Some(msg) = reading.tamper_event {
            state.push_audit(reading.effective_utc, AuditKind::ClockTamper, msg);
        }
        tick_instant_locks(&mut state, reading.verified_elapsed_secs);
        let _ = prune_expired_instant_locks(&mut state, reading.effective_utc);

        let remote_cache = RemoteListCache::new(data_dir)?;
        let mut remote_entries = BTreeMap::new();
        for sub in &state.remote_lists {
            if let Some(cached) = remote_cache.load(sub.id, sub.content_sha256.as_deref()) {
                remote_entries.insert(sub.id, cached);
            }
        }

        let local_tz_offset_secs = Local::now().offset().local_minus_utc();
        let ctx = local_time_ctx_from_utc(reading.effective_utc, local_tz_offset_secs);
        let snapshot = evaluate_with_remote(&state, reading.effective_utc, &ctx, &remote_entries);
        is_locked_flag.store(snapshot.is_locked, Ordering::SeqCst);

        let mut rt = Self {
            state,
            store,
            remote_cache,
            remote_entries,
            backend,
            snapshot,
            effective_utc: reading.effective_utc,
            boot_id,
            last_persist: Instant::now(),
            last_ntp_check: None,
            last_ntp_utc: None,
            is_locked_flag,
            last_warnings: Vec::new(),
            local_tz_offset_secs,
        };
        let _ = rt.persist_now();
        Ok(rt)
    }

    pub fn tick(&mut self, check_ntp: bool) {
        let wall_now = Utc::now().timestamp();
        let mono_ms = current_monotonic_ms();

        let ntp_utc = if check_ntp {
            self.last_ntp_check = Some(Instant::now());
            let ts = query_ntp_platform();
            if ts.is_some() {
                self.last_ntp_utc = ts;
            }
            ts
        } else {
            None
        };

        let reading = ClockGuard::evaluate(
            &mut self.state.clock_state,
            wall_now,
            mono_ms,
            self.boot_id,
            ntp_utc,
        );
        self.effective_utc = reading.effective_utc;

        if let Some(msg) = reading.tamper_event {
            warn!("Clock tamper: {}", msg);
            self.state
                .push_audit(self.effective_utc, AuditKind::ClockTamper, msg);
        }

        // Advance instant-lock monotonic countdowns & prune truly expired locks
        tick_instant_locks(&mut self.state, reading.verified_elapsed_secs);
        let expired = prune_expired_instant_locks(&mut self.state, self.effective_utc);
        let had_expiry = !expired.is_empty();

        // Update daily usage counters using ClockGuard effective_utc + pinned timezone offset
        let running = self.backend.running_processes();
        let local_day = local_day_from_utc(self.effective_utc, self.local_tz_offset_secs);
        UsageTracker::tick(
            &mut self.state,
            &local_day,
            &running,
            reading.verified_elapsed_secs,
            reading.is_tampered,
            self.effective_utc,
        );

        let ctx = local_time_ctx_from_utc(self.effective_utc, self.local_tz_offset_secs);
        let prev_locked = self.snapshot.is_locked;
        self.snapshot =
            evaluate_with_remote(&self.state, self.effective_utc, &ctx, &self.remote_entries);
        self.is_locked_flag
            .store(self.snapshot.is_locked, Ordering::SeqCst);

        match self.backend.apply(&self.snapshot) {
            Ok(report) => {
                for app in report.terminated_apps {
                    self.state.push_audit(
                        self.effective_utc,
                        AuditKind::AppTerminated,
                        format!("Terminated blocked app '{}'", app),
                    );
                }
                for hit in report.keyword_window_hits {
                    self.state.push_audit(
                        self.effective_utc,
                        AuditKind::KeywordBlocked,
                        hit,
                    );
                }
                self.last_warnings = report.warnings;
            }
            Err(e) => {
                warn!("Enforcer apply error: {}", e);
                self.last_warnings = vec![e.to_string()];
            }
        }

        if had_expiry
            || prev_locked != self.snapshot.is_locked
            || self.last_persist.elapsed() >= Duration::from_secs(15)
        {
            let _ = self.persist_now();
        }
    }

    pub fn mutate(&mut self, cmd: StateCommand) -> Result<(), MutationError> {
        let deleted_list_id = match &cmd {
            StateCommand::DeleteRemoteList(id) => Some(*id),
            _ => None,
        };
        let ctx = local_time_ctx_from_utc(self.effective_utc, self.local_tz_offset_secs);
        self.snapshot =
            evaluate_with_remote(&self.state, self.effective_utc, &ctx, &self.remote_entries);

        apply_mutation(&mut self.state, &self.snapshot, self.effective_utc, cmd)?;

        if let Some(id) = deleted_list_id {
            self.remote_entries.remove(&id);
            self.remote_cache.remove(id);
        }

        // Re-evaluate and enforce immediately
        self.snapshot =
            evaluate_with_remote(&self.state, self.effective_utc, &ctx, &self.remote_entries);
        self.is_locked_flag
            .store(self.snapshot.is_locked, Ordering::SeqCst);
        if let Ok(report) = self.backend.apply(&self.snapshot) {
            self.last_warnings = report.warnings;
        }
        let _ = self.persist_now();
        Ok(())
    }

    pub fn due_remote_list_targets(&self) -> Vec<(Uuid, String, Option<String>)> {
        let now = self.effective_utc;
        self.state
            .remote_lists
            .iter()
            .filter(|sub| {
                if !sub.enabled {
                    return false;
                }
                match sub.last_sync_utc {
                    None => true,
                    Some(ts) => {
                        now.saturating_sub(ts) >= (sub.sync_interval_hours as i64).saturating_mul(3600)
                    }
                }
            })
            .map(|sub| (sub.id, sub.url.clone(), sub.etag.clone()))
            .collect()
    }

    pub fn apply_remote_sync_result(
        &mut self,
        id: Uuid,
        fetch_res: Result<RemoteFetchData, String>,
    ) -> Result<SyncSummary, String> {
        let now = self.effective_utc;
        let idx = self
            .state
            .remote_lists
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| "Community list not found".to_string())?;

        match fetch_res {
            Ok(RemoteFetchData::NotModified) => {
                self.state.remote_lists[idx].last_sync_utc = Some(now);
                self.state.remote_lists[idx].last_error = None;
                let dom_c = self.state.remote_lists[idx].domain_count;
                let kw_c = self.state.remote_lists[idx].keyword_count;
                let _ = self.persist_now();
                Ok(SyncSummary {
                    domain_count: dom_c,
                    keyword_count: kw_c,
                    status: "not_modified",
                })
            }
            Ok(RemoteFetchData::Updated { body, etag }) => {
                let parsed = parse_community_list_safe(&body);
                let prev_non_empty = self.state.remote_lists[idx].domain_count > 0
                    || self.state.remote_lists[idx].keyword_count > 0;
                // Fail-closed guard: never wipe an active list if upstream returns empty
                if parsed.list.domains.is_empty()
                    && parsed.list.keywords.is_empty()
                    && prev_non_empty
                {
                    let msg = "Upstream list returned 0 entries; keeping cached list (fail-closed)"
                        .to_string();
                    self.state.remote_lists[idx].last_error = Some(msg.clone());
                    let _ = self.persist_now();
                    return Err(msg);
                }

                let sha = compute_list_sha256(&parsed.list);
                let dom_c = parsed.list.domains.len();
                let kw_c = parsed.list.keywords.len();

                // Already identical to active approved list -> clear any stale pending state
                if self.state.remote_lists[idx].content_sha256.as_deref() == Some(sha.as_str()) {
                    self.remote_cache.remove_pending(id);
                    self.state.remote_lists[idx].pending_update = None;
                    self.state.remote_lists[idx].last_sync_utc = Some(now);
                    self.state.remote_lists[idx].last_error = None;
                    let _ = self.persist_now();
                    return Ok(SyncSummary {
                        domain_count: dom_c,
                        keyword_count: kw_c,
                        status: "up_to_date",
                    });
                }

                // NEVER auto-apply upstream changes blindly: stage to <id>.pending.json for user diff-review!
                let pending_sha = self
                    .remote_cache
                    .save_pending(id, &parsed.list)
                    .map_err(|e| format!("Failed saving staged list preview: {}", e))?;
                let active_list = self.remote_entries.get(&id);
                let diff = compute_pending_diff(active_list, &parsed, now, etag, pending_sha);
                let added_d = diff.added_domains_count;
                let added_k = diff.added_keywords_count;
                let skipped = diff.skipped_protected_count;

                let name = self.state.remote_lists[idx].name.clone();
                self.state.remote_lists[idx].pending_update = Some(diff);
                self.state.remote_lists[idx].last_sync_utc = Some(now);
                self.state.remote_lists[idx].last_error = None;
                self.state.push_audit(
                    now,
                    AuditKind::RemoteListSynced,
                    format!(
                        "Staged pending update for '{}' (+{} domains, +{} keywords, {} protected stripped) — awaiting manual approval",
                        name, added_d, added_k, skipped
                    ),
                );
                let _ = self.persist_now();

                Ok(SyncSummary {
                    domain_count: dom_c,
                    keyword_count: kw_c,
                    status: "pending_review",
                })
            }
            Err(err) => {
                // Fail-closed: preserve cached entries, record last_error
                self.state.remote_lists[idx].last_error = Some(err.clone());
                let _ = self.persist_now();
                Err(err)
            }
        }
    }

    /// Explicitly approve & activate a staged GitHub list update after user review.
    /// While locked, merges via monotonic union so an upstream update can never weaken active blocks.
    pub fn approve_remote_update(&mut self, id: Uuid) -> Result<SyncSummary, String> {
        let now = self.effective_utc;
        let idx = self
            .state
            .remote_lists
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| "Community list not found".to_string())?;
        let pending = self.state.remote_lists[idx]
            .pending_update
            .clone()
            .ok_or_else(|| "No pending update to approve for this list".to_string())?;

        let incoming = self
            .remote_cache
            .load_pending(id, Some(&pending.content_sha256))
            .ok_or_else(|| "Staged pending list missing or failed SHA-256 verification".to_string())?;

        let final_list = if self.snapshot.is_locked {
            if let Some(active) = self.remote_entries.get(&id) {
                merge_monotonic_union(active, &incoming)
            } else {
                incoming
            }
        } else {
            incoming
        };

        let sha = self
            .remote_cache
            .save(id, &final_list)
            .map_err(|e| format!("Failed saving approved list: {}", e))?;
        self.remote_cache.remove_pending(id);

        let dom_c = final_list.domains.len();
        let kw_c = final_list.keywords.len();
        self.remote_entries.insert(id, final_list);

        let name = self.state.remote_lists[idx].name.clone();
        self.state.remote_lists[idx].domain_count = dom_c;
        self.state.remote_lists[idx].keyword_count = kw_c;
        self.state.remote_lists[idx].content_sha256 = Some(sha);
        self.state.remote_lists[idx].etag = pending.etag;
        self.state.remote_lists[idx].pending_update = None;
        self.state.remote_lists[idx].last_error = None;
        self.state.push_audit(
            now,
            AuditKind::RemoteListSynced,
            format!("Approved update for '{}' ({} domains, {} keywords)", name, dom_c, kw_c),
        );

        let ctx = local_time_ctx_from_utc(self.effective_utc, self.local_tz_offset_secs);
        self.snapshot = evaluate_with_remote(
            &self.state,
            self.effective_utc,
            &ctx,
            &self.remote_entries,
        );
        self.is_locked_flag
            .store(self.snapshot.is_locked, Ordering::SeqCst);
        let _ = self.backend.apply(&self.snapshot);
        let _ = self.persist_now();

        Ok(SyncSummary {
            domain_count: dom_c,
            keyword_count: kw_c,
            status: "approved",
        })
    }

    /// Reject a staged GitHub list update, keeping the currently active list completely unchanged.
    /// Allowed even while locked because it preserves all active blocks (zero weakening).
    pub fn reject_remote_update(&mut self, id: Uuid) -> Result<(), String> {
        let now = self.effective_utc;
        let idx = self
            .state
            .remote_lists
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| "Community list not found".to_string())?;
        self.remote_cache.remove_pending(id);
        let name = self.state.remote_lists[idx].name.clone();
        self.state.remote_lists[idx].pending_update = None;
        self.state.push_audit(
            now,
            AuditKind::RemoteListSynced,
            format!("Rejected pending upstream update for '{}' (active list kept)", name),
        );
        let _ = self.persist_now();
        Ok(())
    }

    #[cfg(feature = "dev-bypass")]
    pub fn dev_force_unlock(&mut self) {
        self.state.instant_locks.clear();
        for s in &mut self.state.schedules {
            s.enabled = false;
        }
        for u in &mut self.state.usage_limits {
            u.enabled = false;
        }
        for r in &mut self.state.remote_lists {
            r.enabled = false;
        }
        self.state.usage_seconds_by_rule.clear();
        self.state.clock_state.tamper_detected = false;
        self.state.hardcore_defaults.block_task_manager = false;
        self.state.push_audit(
            self.effective_utc,
            AuditKind::SystemEvent,
            "[DEV-BYPASS] Forced unlock executed",
        );
        let ctx = local_time_ctx_from_utc(self.effective_utc, self.local_tz_offset_secs);
        self.snapshot =
            evaluate_with_remote(&self.state, self.effective_utc, &ctx, &self.remote_entries);
        self.is_locked_flag.store(false, Ordering::SeqCst);
        let _ = self.backend.clear_all();
        let _ = self.persist_now();
        info!("DEV-BYPASS: unlocked all active lockouts");
    }

    pub fn health(&self) -> BackendHealth {
        let mut h = self.backend.health();
        if h.last_ntp_sync_utc.is_none() {
            h.last_ntp_sync_utc = self.last_ntp_utc;
        }
        h
    }

    pub fn persist_now(&mut self) -> Result<(), dl_core::StoreError> {
        self.last_persist = Instant::now();
        self.store.save(&self.state)
    }
}

pub enum RemoteFetchData {
    Updated { body: String, etag: Option<String> },
    NotModified,
}

pub fn fetch_remote_url(url: &str, etag: Option<&str>) -> Result<RemoteFetchData, String> {
    #[cfg(windows)]
    {
        match dl_win::http_fetch::fetch_https_text(url, etag)? {
            dl_win::http_fetch::FetchOutcome::Updated { body, etag } => {
                Ok(RemoteFetchData::Updated { body, etag })
            }
            dl_win::http_fetch::FetchOutcome::NotModified => Ok(RemoteFetchData::NotModified),
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        fetch_remote_url_unix(url, etag)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (url, etag);
        Err("Remote HTTPS fetch not implemented on this OS".into())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fetch_remote_url_unix(url: &str, etag: Option<&str>) -> Result<RemoteFetchData, String> {
    use std::net::{IpAddr, ToSocketAddrs};
    use std::process::Command;

    if !url.starts_with("https://") || url.contains(['\r', '\n', '\0']) {
        return Err("Only clean https:// URLs are permitted".into());
    }
    let after = &url["https://".len()..];
    let host_port = after.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    if host.is_empty() || host.contains('@') {
        return Err("Invalid HTTPS host".into());
    }

    // SSRF guard: pre-resolve DNS and reject private/loopback/link-local/CGNAT IPs
    let addrs = (host, 443)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}: {}", host, e))?;
    let mut has_public = false;
    for sock in addrs {
        let blocked = match sock.ip() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || (o[0] == 100 && (64..=127).contains(&o[1]))
            }
            IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (seg0 & 0xfe00) == 0xfc00
                    || (seg0 & 0xffc0) == 0xfe80
            }
        };
        if blocked {
            return Err(format!("Blocked private/non-public IP for host {}", host));
        }
        has_public = true;
    }
    if !has_public {
        return Err(format!("No public IP resolved for {}", host));
    }

    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--max-redirs",
        "0",
        "--max-filesize",
        "8388608",
        "--max-time",
        "15",
        "--write-out",
        "\nCONTROL_HTTP_STATUS:%{http_code}",
    ]);
    if let Some(tag) = etag {
        if !tag.contains(['\r', '\n', '\0']) && tag.len() <= 256 {
            cmd.args(["-H", &format!("If-None-Match: {}", tag)]);
        }
    }
    cmd.arg(url);

    let out = cmd
        .output()
        .map_err(|e| format!("Failed invoking /usr/bin/curl: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "curl failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code_str) = text
        .rsplit_once("\nCONTROL_HTTP_STATUS:")
        .ok_or_else(|| "Malformed curl status trailer".to_string())?;
    let status: u16 = code_str.trim().parse().unwrap_or(0);
    match status {
        304 => Ok(RemoteFetchData::NotModified),
        200 => Ok(RemoteFetchData::Updated {
            body: body.to_string(),
            etag: None,
        }),
        other => Err(format!("Upstream HTTP error {}", other)),
    }
}

pub fn spawn_remote_sync_now(runtime: Arc<Mutex<DaemonRuntime>>, id: Uuid) {
    let target = {
        let rt = runtime.lock().unwrap();
        rt.state
            .remote_lists
            .iter()
            .find(|r| r.id == id)
            .map(|r| (r.url.clone(), r.etag.clone()))
    };
    if let Some((url, etag)) = target {
        std::thread::spawn(move || {
            let res = fetch_remote_url(&url, etag.as_deref());
            if let Ok(mut rt) = runtime.lock() {
                let _ = rt.apply_remote_sync_result(id, res);
            }
        });
    }
}

pub fn spawn_enforcement_loop(
    runtime: Arc<Mutex<DaemonRuntime>>,
    shutdown: Arc<AtomicBool>,
    dry_run: bool,
    guardian_cfg: Option<(u16, PathBuf)>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut tick_count: u64 = 0;
        let syncing = Arc::new(AtomicBool::new(false));
        #[cfg(windows)]
        let mut guardian_child: Option<std::process::Child> = None;
        #[cfg(not(windows))]
        let _ = &guardian_cfg;
        while !shutdown.load(Ordering::SeqCst) {
            let do_ntp = !dry_run && tick_count.is_multiple_of(1200);
            let mut is_locked_now = false;
            if let Ok(mut rt) = runtime.lock() {
                rt.tick(do_ntp);
                is_locked_now = rt.snapshot.is_locked;
            }
            // Standalone self-healing peer guardian: keeps Control alive if elevated Task Manager
            // force-kills the daemon while locked, and exits cleanly the moment it unlocks.
            #[cfg(windows)]
            if let Some((port, ref data_dir)) = guardian_cfg {
                if is_locked_now {
                    let need_spawn = match guardian_child.as_mut() {
                        None => true,
                        Some(child) => matches!(child.try_wait(), Ok(Some(_)) | Err(_)),
                    };
                    if need_spawn {
                        if let Ok(exe) = std::env::current_exe() {
                            use std::os::windows::process::CommandExt;
                            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
                            if let Ok(child) = std::process::Command::new(exe)
                                .args([
                                    "guardian",
                                    "--parent-pid",
                                    &std::process::id().to_string(),
                                    "--port",
                                    &port.to_string(),
                                    "--data-dir",
                                    &data_dir.to_string_lossy(),
                                ])
                                .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
                                .spawn()
                            {
                                guardian_child = Some(child);
                            }
                        }
                    }
                } else {
                    guardian_child = None;
                }
            }
            #[cfg(not(windows))]
            let _ = is_locked_now;
            // Check every 60s for due community GitHub list syncs (runs off-thread)
            if tick_count.is_multiple_of(120) && !syncing.load(Ordering::SeqCst) {
                let due = runtime
                    .lock()
                    .map(|rt| rt.due_remote_list_targets())
                    .unwrap_or_default();
                if !due.is_empty() {
                    syncing.store(true, Ordering::SeqCst);
                    let rt_clone = Arc::clone(&runtime);
                    let flag_clone = Arc::clone(&syncing);
                    std::thread::spawn(move || {
                        for (id, url, etag) in due {
                            let res = fetch_remote_url(&url, etag.as_deref());
                            if let Ok(mut rt) = rt_clone.lock() {
                                let _ = rt.apply_remote_sync_result(id, res);
                            }
                        }
                        flag_clone.store(false, Ordering::SeqCst);
                    });
                }
            }
            tick_count = tick_count.wrapping_add(1);
            std::thread::sleep(Duration::from_millis(500));
        }
        if let Ok(mut rt) = runtime.lock() {
            let _ = rt.persist_now();
        }
        info!("Enforcement loop exited cleanly");
    })
}

fn local_time_ctx_from_utc(utc_secs: i64, tz_offset_secs: i32) -> LocalTimeContext {
    let offset = FixedOffset::east_opt(tz_offset_secs)
        .unwrap_or_else(|| FixedOffset::east_opt(0).expect("utc"));
    let dt = DateTime::<Utc>::from_timestamp(utc_secs, 0)
        .unwrap_or_else(Utc::now)
        .with_timezone(&offset)
        .naive_local();
    LocalTimeContext::from_naive(dt)
}

fn local_day_from_utc(utc_secs: i64, tz_offset_secs: i32) -> String {
    let offset = FixedOffset::east_opt(tz_offset_secs)
        .unwrap_or_else(|| FixedOffset::east_opt(0).expect("utc"));
    DateTime::<Utc>::from_timestamp(utc_secs, 0)
        .unwrap_or_else(Utc::now)
        .with_timezone(&offset)
        .format("%Y-%m-%d")
        .to_string()
}

fn current_monotonic_ms() -> u64 {
    #[cfg(windows)]
    {
        dl_win::backend::monotonic_uptime_ms()
    }
    #[cfg(target_os = "linux")]
    {
        dl_linux::backend::monotonic_uptime_ms()
    }
    #[cfg(target_os = "macos")]
    {
        dl_macos::backend::monotonic_uptime_ms()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        use std::sync::OnceLock;
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }
}

fn compute_boot_id() -> u64 {
    let wall_ms = Utc::now().timestamp_millis().max(0) as u64;
    let up_ms = current_monotonic_ms();
    // Quantize boot timestamp to 10-second buckets so minor drift yields same boot_id
    wall_ms.saturating_sub(up_ms) / 10_000
}

fn query_ntp_platform() -> Option<i64> {
    #[cfg(windows)]
    {
        dl_win::dns_guard::query_ntp_utc()
    }
    #[cfg(target_os = "linux")]
    {
        dl_linux::backend::query_ntp_utc()
    }
    #[cfg(target_os = "macos")]
    {
        dl_macos::backend::query_ntp_utc()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        None
    }
}
