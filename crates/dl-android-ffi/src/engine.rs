use chrono::{DateTime, FixedOffset, Local, Utc};
use dl_core::{
    apply_mutation, compute_list_sha256, compute_pending_diff, evaluate_with_remote,
    merge_monotonic_union, parse_community_list_safe, parse_website_entry,
    prune_expired_instant_locks, tick_instant_locks, AppState, AppTarget, AuditKind, BlockMode,
    CachedRemoteList, ClockGuard, DomainTarget, EnforcementSnapshot, HardcoreSettings,
    KeywordTarget, LocalTimeContext, RemoteListCache, RemoteListSubscription, RepeatPattern,
    ScheduleRule, StateCommand, StateStore, TimeWindow, UsageLimitRule, UsageTracker, WebsiteEntry,
    WeekdayMask,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::packet::{
    build_dns_nxdomain_response, domain_matches_blocklist, parse_dns_query_domain,
};
use crate::protected::{
    is_doh_bootstrap_domain, is_protected_package, is_settings_tamper_screen, url_or_text_blocked,
};

#[derive(Debug, Clone, Serialize)]
pub struct AndroidTickResult {
    pub is_locked: bool,
    pub effective_utc: i64,
    pub clock_tampered: bool,
    pub hardcore_active: bool,
    pub foreground_blocked: bool,
    pub blocked_packages: Vec<String>,
    pub has_blocked_domains: bool,
    pub active_lock_names: Vec<String>,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum AndroidCommand {
    StartInstantLock {
        #[serde(default)]
        name: String,
        #[serde(default)]
        duration_minutes: u64,
        #[serde(default)]
        indefinite: bool,
        #[serde(default)]
        apps: Vec<String>,
        #[serde(default)]
        app_mode: BlockMode,
        #[serde(default)]
        domains: Vec<String>,
        #[serde(default)]
        keywords: Vec<String>,
        #[serde(default)]
        hardcore: bool,
    },
    ExtendInstantLock {
        id: Uuid,
        #[serde(default)]
        add_minutes: u64,
        #[serde(default)]
        make_indefinite: bool,
    },
    TightenInstantLock {
        id: Uuid,
        #[serde(default)]
        apps: Vec<String>,
        #[serde(default)]
        domains: Vec<String>,
        #[serde(default)]
        keywords: Vec<String>,
        #[serde(default)]
        enable_hardcore: bool,
    },
    TightenSchedule {
        id: Uuid,
        #[serde(default)]
        apps: Vec<String>,
        #[serde(default)]
        domains: Vec<String>,
        #[serde(default)]
        keywords: Vec<String>,
        #[serde(default)]
        enable_hardcore: bool,
    },
    AddKeywordException {
        word: String,
    },
    RemoveKeywordException {
        word: String,
    },
    UpsertSchedule {
        rule: ScheduleRule,
    },
    SaveSchedule {
        #[serde(default)]
        id: Option<Uuid>,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        days_mask: u8,
        start_minute: u16,
        end_minute: u16,
        #[serde(default)]
        all_day: bool,
        #[serde(default)]
        apps: Vec<String>,
        #[serde(default)]
        domains: Vec<String>,
        #[serde(default)]
        keywords: Vec<String>,
        #[serde(default)]
        hardcore: bool,
    },
    DeleteSchedule {
        id: Uuid,
    },
    UpsertUsageLimit {
        rule: UsageLimitRule,
    },
    DeleteUsageLimit {
        id: Uuid,
    },
    UpsertRemoteList {
        sub: RemoteListSubscription,
    },
    DeleteRemoteList {
        id: Uuid,
    },
    UpdateHardcore {
        settings: HardcoreSettings,
    },
    ApproveRemoteList {
        id: Uuid,
    },
    RejectRemoteList {
        id: Uuid,
    },
    RequestUninstall,
}

pub struct AndroidEngine {
    pub state: AppState,
    pub store: StateStore,
    pub remote_cache: RemoteListCache,
    pub remote_entries: BTreeMap<Uuid, CachedRemoteList>,
    pub snapshot: EnforcementSnapshot,
    pub effective_utc: i64,
    pub boot_id: u64,
    pub last_persist: Instant,
    pub last_ntp_utc: Option<i64>,
    pub tz_offset_secs: i32,
}

impl AndroidEngine {
    pub fn new(
        data_dir: &Path,
        device_salt: &str,
        uptime_ms: u64,
        boot_count: u64,
    ) -> Result<Self, String> {
        let salt = if device_salt.trim().is_empty() {
            "android-device"
        } else {
            device_salt.trim()
        };
        let store = StateStore::new(data_dir, salt)
            .map_err(|e| format!("Failed opening Android StateStore: {}", e))?;
        let now_utc = Utc::now().timestamp();
        let (mut state, _tampered) = store
            .load(now_utc)
            .map_err(|e| format!("Failed loading state: {}", e))?;

        let boot_id = if boot_count > 0 {
            boot_count
        } else {
            let wall_ms = Utc::now().timestamp_millis().max(0) as u64;
            wall_ms.saturating_sub(uptime_ms) / 10_000
        };
        let reading =
            ClockGuard::evaluate(&mut state.clock_state, now_utc, uptime_ms, boot_id, None);
        if let Some(msg) = reading.tamper_event {
            state.push_audit(reading.effective_utc, AuditKind::ClockTamper, msg);
        }
        tick_instant_locks(&mut state, reading.verified_elapsed_secs);
        let _ = prune_expired_instant_locks(&mut state, reading.effective_utc);

        let remote_cache = RemoteListCache::new(data_dir)
            .map_err(|e| format!("Failed opening remote list cache: {}", e))?;
        let mut remote_entries = BTreeMap::new();
        for sub in &state.remote_lists {
            if let Some(cached) = remote_cache.load(sub.id, sub.content_sha256.as_deref()) {
                remote_entries.insert(sub.id, cached);
            }
        }

        let tz_offset_secs = Local::now().offset().local_minus_utc();
        let ctx = local_time_ctx_from_utc(reading.effective_utc, tz_offset_secs);
        let snapshot = evaluate_with_remote(&state, reading.effective_utc, &ctx, &remote_entries);

        let mut eng = Self {
            state,
            store,
            remote_cache,
            remote_entries,
            snapshot,
            effective_utc: reading.effective_utc,
            boot_id,
            last_persist: Instant::now(),
            last_ntp_utc: None,
            tz_offset_secs,
        };
        let _ = eng.persist_now();
        Ok(eng)
    }

    /// Updates timezone offset ONLY while unlocked so changing device timezone cannot
    /// shift local time outside active Work Hours schedules.
    pub fn set_tz_offset_secs(&mut self, offset_secs: i32) {
        if self.snapshot.is_locked {
            return;
        }
        self.tz_offset_secs = offset_secs.clamp(-43_200, 50_400);
        let ctx = self.local_time_ctx();
        self.snapshot =
            evaluate_with_remote(&self.state, self.effective_utc, &ctx, &self.remote_entries);
    }

    pub fn is_locked(&self) -> bool {
        self.snapshot.is_locked
    }

    pub fn has_web_rules(&self) -> bool {
        self.snapshot.is_locked
            && (!self.snapshot.blocked_domains.is_empty()
                || !self.snapshot.blocked_keywords.is_empty())
    }

    pub fn can_uninstall(&self) -> bool {
        !self.snapshot.is_locked
    }

    fn local_time_ctx(&self) -> LocalTimeContext {
        local_time_ctx_from_utc(self.effective_utc, self.tz_offset_secs)
    }

    pub fn tick(
        &mut self,
        uptime_ms: u64,
        foreground_pkg: Option<&str>,
        ntp_utc: Option<i64>,
    ) -> AndroidTickResult {
        let wall_now = Utc::now().timestamp();
        if ntp_utc.is_some() {
            self.last_ntp_utc = ntp_utc;
        }
        let reading = ClockGuard::evaluate(
            &mut self.state.clock_state,
            wall_now,
            uptime_ms,
            self.boot_id,
            ntp_utc,
        );
        self.effective_utc = reading.effective_utc;
        if let Some(msg) = reading.tamper_event {
            self.state
                .push_audit(self.effective_utc, AuditKind::ClockTamper, msg);
        }

        tick_instant_locks(&mut self.state, reading.verified_elapsed_secs);
        let expired = prune_expired_instant_locks(&mut self.state, self.effective_utc);
        let had_expiry = !expired.is_empty();

        let running: Vec<String> = foreground_pkg
            .map(|p| vec![p.trim().to_ascii_lowercase()])
            .unwrap_or_default();
        let local_day = local_day_string(self.effective_utc, self.tz_offset_secs);
        UsageTracker::tick(
            &mut self.state,
            &local_day,
            &running,
            reading.verified_elapsed_secs,
            reading.is_tampered,
            self.effective_utc,
        );

        let ctx = self.local_time_ctx();
        let prev_locked = self.snapshot.is_locked;
        self.snapshot =
            evaluate_with_remote(&self.state, self.effective_utc, &ctx, &self.remote_entries);

        if had_expiry
            || prev_locked != self.snapshot.is_locked
            || self.last_persist.elapsed() >= Duration::from_secs(15)
        {
            let _ = self.persist_now();
        }

        let foreground_blocked = foreground_pkg.is_some_and(|p| self.check_package(p));
        let blocked_packages: Vec<String> = if self.snapshot.is_locked {
            self.snapshot
                .blocked_apps
                .iter()
                .filter(|p| !is_protected_package(p))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        AndroidTickResult {
            is_locked: self.snapshot.is_locked,
            effective_utc: self.effective_utc,
            clock_tampered: self.state.clock_state.tamper_detected,
            hardcore_active: self.snapshot.hardcore_active,
            foreground_blocked,
            blocked_packages,
            has_blocked_domains: self.snapshot.is_locked && !self.snapshot.blocked_domains.is_empty(),
            active_lock_names: self.snapshot.active_lock_names.clone(),
        }
    }

    pub fn check_package(&self, pkg: &str) -> bool {
        if !self.snapshot.is_locked {
            return false;
        }
        let lower = pkg.trim().to_ascii_lowercase();
        if is_protected_package(&lower) {
            return false;
        }
        if let Some(ref allowed) = self.snapshot.allowed_apps_only {
            !allowed.contains(&lower)
        } else {
            self.snapshot.blocked_apps.contains(&lower)
        }
    }

    pub fn check_url(&self, url_or_title: &str) -> Option<String> {
        if !self.snapshot.is_locked {
            return None;
        }
        url_or_text_blocked(
            url_or_title,
            &self.snapshot.blocked_domains,
            &self.snapshot.blocked_keywords,
            &self.snapshot.keyword_exceptions,
        )
    }

    pub fn check_domain(&self, domain: &str) -> bool {
        if !self.snapshot.is_locked {
            return false;
        }
        domain_matches_blocklist(domain, &self.snapshot.blocked_domains)
    }

    pub fn check_settings_tamper(&self, pkg: &str, screen_text: &str) -> bool {
        is_settings_tamper_screen(pkg, screen_text, self.snapshot.is_locked)
    }

    /// Inspects a raw UDP/53 DNS query payload. Returns `Some(nxdomain_bytes)` if locked
    /// and the queried domain is blocked OR is a public DoH/DoT bootstrap domain.
    pub fn inspect_dns_query(&self, query: &[u8]) -> Option<Vec<u8>> {
        if !self.snapshot.is_locked || self.snapshot.blocked_domains.is_empty() {
            return None;
        }
        let domain = parse_dns_query_domain(query)?;
        if domain_matches_blocklist(&domain, &self.snapshot.blocked_domains)
            || is_doh_bootstrap_domain(&domain)
        {
            build_dns_nxdomain_response(query)
        } else {
            None
        }
    }

    pub fn status_json(&self) -> String {
        let pending_updates_count = self
            .state
            .remote_lists
            .iter()
            .filter(|r| r.pending_update.is_some())
            .count();
        let max_remaining_secs = self
            .state
            .instant_locks
            .iter()
            .filter(|l| !l.indefinite)
            .map(|l| l.remaining_secs)
            .max()
            .unwrap_or(0);
        let blocked_domains_preview: Vec<&String> =
            self.snapshot.blocked_domains.iter().take(12).collect();
        let blocked_keywords_preview: Vec<&String> =
            self.snapshot.blocked_keywords.iter().take(12).collect();
        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "platform": "android",
            "is_locked": self.snapshot.is_locked,
            "has_indefinite_lock": self.snapshot.has_indefinite_lock,
            "has_web_rules": self.has_web_rules(),
            "max_remaining_secs": max_remaining_secs,
            "effective_utc": self.effective_utc,
            "clock_tampered": self.state.clock_state.tamper_detected,
            "hardcore_active": self.snapshot.hardcore_active,
            "active_lock_names": self.snapshot.active_lock_names,
            "active_schedule_ids": self.snapshot.active_schedule_ids,
            "blocked_apps": self.snapshot.blocked_apps,
            "blocked_domains_count": self.snapshot.blocked_domains.len(),
            "blocked_keywords_count": self.snapshot.blocked_keywords.len(),
            "blocked_domains_preview": blocked_domains_preview,
            "blocked_keywords_preview": blocked_keywords_preview,
            "keyword_exceptions": self.snapshot.keyword_exceptions,
            "instant_locks": self.state.instant_locks,
            "pending_updates_count": pending_updates_count,
            "last_ntp_sync_utc": self.last_ntp_utc,
        })
        .to_string()
    }

    pub fn state_json(&self) -> String {
        serde_json::json!({
            "schedules": self.state.schedules,
            "usage_limits": self.state.usage_limits,
            "instant_locks": self.state.instant_locks,
            "remote_lists": self.state.remote_lists,
            "keyword_exceptions": self.state.keyword_exceptions,
            "hardcore_defaults": self.state.hardcore_defaults,
            "usage_seconds_by_rule": self.state.usage_seconds_by_rule,
            "audit_log": self.state.audit_log.iter().rev().take(100).collect::<Vec<_>>(),
        })
        .to_string()
    }

    pub fn apply_command_json(&mut self, cmd_json: &str) -> Result<String, String> {
        let parsed: AndroidCommand =
            serde_json::from_str(cmd_json).map_err(|e| format!("Invalid command JSON: {}", e))?;

        match parsed {
            AndroidCommand::ApproveRemoteList { id } => {
                let summary = self.approve_remote_update(id)?;
                return Ok(summary);
            }
            AndroidCommand::RejectRemoteList { id } => {
                self.reject_remote_update(id)?;
                return Ok(serde_json::json!({ "ok": true, "status": "rejected" }).to_string());
            }
            _ => {}
        }

        let mut deleted_list_id = None;
        let state_cmd = match parsed {
            AndroidCommand::StartInstantLock {
                name,
                duration_minutes,
                indefinite,
                apps,
                app_mode,
                domains,
                keywords,
                hardcore,
            } => {
                let (doms, kws) = parse_domains_and_keywords(&domains, &keywords);
                StateCommand::StartInstantLock {
                    name,
                    duration_secs: duration_minutes.saturating_mul(60),
                    indefinite,
                    apps: apps.iter().filter_map(AppTarget::new).collect(),
                    app_mode,
                    domains: doms,
                    keywords: kws,
                    hardcore,
                    lock_config: true,
                }
            }
            AndroidCommand::ExtendInstantLock {
                id,
                add_minutes,
                make_indefinite,
            } => {
                if make_indefinite {
                    StateCommand::PromoteInstantLockToIndefinite { id }
                } else {
                    StateCommand::ExtendInstantLock {
                        id,
                        add_secs: add_minutes.saturating_mul(60),
                    }
                }
            }
            AndroidCommand::TightenInstantLock {
                id,
                apps,
                domains,
                keywords,
                enable_hardcore,
            } => {
                let (doms, kws) = parse_domains_and_keywords(&domains, &keywords);
                StateCommand::TightenInstantLock {
                    id,
                    add_apps: apps.iter().filter_map(AppTarget::new).collect(),
                    add_domains: doms,
                    add_keywords: kws,
                    enable_hardcore,
                }
            }
            AndroidCommand::TightenSchedule {
                id,
                apps,
                domains,
                keywords,
                enable_hardcore,
            } => {
                let existing = self
                    .state
                    .schedules
                    .iter()
                    .find(|s| s.id == id)
                    .ok_or_else(|| "Schedule not found".to_string())?;
                let (doms, kws) = parse_domains_and_keywords(&domains, &keywords);
                let new_apps: Vec<AppTarget> = apps.iter().filter_map(AppTarget::new).collect();
                if new_apps.is_empty() && doms.is_empty() && kws.is_empty() && !enable_hardcore {
                    return Err(
                        "Provide at least one valid app, website/link, or keyword to add".into(),
                    );
                }
                let mut updated = existing.clone();
                for a in new_apps {
                    if !updated.apps.iter().any(|x| x.exe_name == a.exe_name) {
                        updated.apps.push(a);
                    }
                }
                for d in doms {
                    if !updated.domains.iter().any(|x| x.domain == d.domain) {
                        updated.domains.push(d);
                    }
                }
                for k in kws {
                    if !updated.keywords.iter().any(|x| x.keyword == k.keyword) {
                        updated.keywords.push(k);
                    }
                }
                if enable_hardcore {
                    updated.hardcore = true;
                }
                StateCommand::UpdateSchedule(updated)
            }
            AndroidCommand::AddKeywordException { word } => {
                StateCommand::AddKeywordExceptions(vec![word])
            }
            AndroidCommand::RemoveKeywordException { word } => {
                StateCommand::RemoveKeywordException(word)
            }
            AndroidCommand::UpsertSchedule { rule } => {
                if self.state.schedules.iter().any(|s| s.id == rule.id) {
                    StateCommand::UpdateSchedule(rule)
                } else {
                    StateCommand::CreateSchedule(rule)
                }
            }
            AndroidCommand::SaveSchedule {
                id,
                name,
                enabled,
                days_mask,
                start_minute,
                end_minute,
                all_day,
                apps,
                domains,
                keywords,
                hardcore,
            } => {
                let mask = WeekdayMask(days_mask & WeekdayMask::ALL);
                if mask.0 == 0 {
                    return Err("Select at least one day of the week".into());
                }
                let windows = if all_day {
                    Vec::new()
                } else {
                    let Some(w) = TimeWindow::new(start_minute, end_minute) else {
                        return Err("Start and end time must be different valid times".into());
                    };
                    vec![w]
                };
                let (doms, kws) = parse_domains_and_keywords(&domains, &keywords);
                let rule_id = id.unwrap_or_else(Uuid::new_v4);
                let rule = ScheduleRule {
                    id: rule_id,
                    name: if name.trim().is_empty() {
                        "Scheduled Lockout".into()
                    } else {
                        name.trim().to_string()
                    },
                    enabled,
                    repeat: RepeatPattern::Weekly,
                    all_day,
                    days: mask,
                    windows,
                    apps: apps.iter().filter_map(AppTarget::new).collect(),
                    app_mode: BlockMode::Blocklist,
                    domains: doms,
                    keywords: kws,
                    hardcore,
                };
                if self.state.schedules.iter().any(|s| s.id == rule.id) {
                    StateCommand::UpdateSchedule(rule)
                } else {
                    StateCommand::CreateSchedule(rule)
                }
            }
            AndroidCommand::DeleteSchedule { id } => StateCommand::DeleteSchedule(id),
            AndroidCommand::UpsertUsageLimit { rule } => {
                if self.state.usage_limits.iter().any(|u| u.id == rule.id) {
                    StateCommand::UpdateUsageLimit(rule)
                } else {
                    StateCommand::CreateUsageLimit(rule)
                }
            }
            AndroidCommand::DeleteUsageLimit { id } => StateCommand::DeleteUsageLimit(id),
            AndroidCommand::UpsertRemoteList { sub } => {
                if self.state.remote_lists.iter().any(|r| r.id == sub.id) {
                    StateCommand::UpdateRemoteList(sub)
                } else {
                    StateCommand::AddRemoteList(sub)
                }
            }
            AndroidCommand::DeleteRemoteList { id } => {
                deleted_list_id = Some(id);
                StateCommand::DeleteRemoteList(id)
            }
            AndroidCommand::UpdateHardcore { settings } => {
                StateCommand::UpdateHardcoreDefaults(settings)
            }
            AndroidCommand::RequestUninstall => StateCommand::RequestUninstall,
            AndroidCommand::ApproveRemoteList { .. } | AndroidCommand::RejectRemoteList { .. } => {
                unreachable!()
            }
        };

        let ctx = self.local_time_ctx();
        self.snapshot =
            evaluate_with_remote(&self.state, self.effective_utc, &ctx, &self.remote_entries);
        apply_mutation(&mut self.state, &self.snapshot, self.effective_utc, state_cmd)
            .map_err(|e| e.to_string())?;

        if let Some(id) = deleted_list_id {
            self.remote_entries.remove(&id);
            self.remote_cache.remove(id);
        }

        self.snapshot =
            evaluate_with_remote(&self.state, self.effective_utc, &ctx, &self.remote_entries);
        let _ = self.persist_now();
        Ok(serde_json::json!({ "ok": true, "is_locked": self.snapshot.is_locked }).to_string())
    }

    pub fn stage_remote_list(
        &mut self,
        id: Uuid,
        body: &str,
        etag: Option<String>,
    ) -> Result<String, String> {
        let now = self.effective_utc;
        let idx = self
            .state
            .remote_lists
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| "Community list not found".to_string())?;

        let parsed = parse_community_list_safe(body);
        let prev_non_empty = self.state.remote_lists[idx].domain_count > 0
            || self.state.remote_lists[idx].keyword_count > 0;
        if parsed.list.domains.is_empty() && parsed.list.keywords.is_empty() && prev_non_empty {
            let msg = "Upstream list returned 0 entries; keeping cached list (fail-closed)".into();
            self.state.remote_lists[idx].last_error = Some(msg);
            let _ = self.persist_now();
            return Err("Upstream list returned 0 entries".into());
        }

        let sha = compute_list_sha256(&parsed.list);
        if self.state.remote_lists[idx].content_sha256.as_deref() == Some(sha.as_str()) {
            self.remote_cache.remove_pending(id);
            self.state.remote_lists[idx].pending_update = None;
            self.state.remote_lists[idx].last_sync_utc = Some(now);
            self.state.remote_lists[idx].last_error = None;
            let _ = self.persist_now();
            return Ok(serde_json::json!({ "ok": true, "status": "up_to_date" }).to_string());
        }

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
                "Staged pending update for '{}' (+{} domains, +{} keywords, {} protected stripped)",
                name, added_d, added_k, skipped
            ),
        );
        let _ = self.persist_now();
        Ok(serde_json::json!({
            "ok": true,
            "status": "pending_review",
            "added_domains": added_d,
            "added_keywords": added_k,
            "skipped_protected": skipped,
        })
        .to_string())
    }

    fn approve_remote_update(&mut self, id: Uuid) -> Result<String, String> {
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
            .ok_or_else(|| "No pending update for this list".to_string())?;
        let incoming = self
            .remote_cache
            .load_pending(id, Some(&pending.content_sha256))
            .ok_or_else(|| "Staged pending list missing or SHA-256 mismatch".to_string())?;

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
        self.state.remote_lists[idx].domain_count = dom_c;
        self.state.remote_lists[idx].keyword_count = kw_c;
        self.state.remote_lists[idx].content_sha256 = Some(sha);
        self.state.remote_lists[idx].etag = pending.etag;
        self.state.remote_lists[idx].pending_update = None;
        self.state.remote_lists[idx].last_error = None;
        let name = self.state.remote_lists[idx].name.clone();
        self.state.push_audit(
            now,
            AuditKind::RemoteListSynced,
            format!("Approved update for '{}' ({} domains, {} keywords)", name, dom_c, kw_c),
        );

        let ctx = self.local_time_ctx();
        self.snapshot =
            evaluate_with_remote(&self.state, self.effective_utc, &ctx, &self.remote_entries);
        let _ = self.persist_now();
        Ok(serde_json::json!({
            "ok": true,
            "status": "approved",
            "domain_count": dom_c,
            "keyword_count": kw_c,
        })
        .to_string())
    }

    fn reject_remote_update(&mut self, id: Uuid) -> Result<(), String> {
        let idx = self
            .state
            .remote_lists
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| "Community list not found".to_string())?;
        self.remote_cache.remove_pending(id);
        self.state.remote_lists[idx].pending_update = None;
        let _ = self.persist_now();
        Ok(())
    }

    fn persist_now(&mut self) -> Result<(), dl_core::StoreError> {
        self.last_persist = Instant::now();
        self.store.save(&self.state)
    }
}

fn default_true() -> bool {
    true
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

fn local_day_string(utc_secs: i64, tz_offset_secs: i32) -> String {
    let offset = FixedOffset::east_opt(tz_offset_secs)
        .unwrap_or_else(|| FixedOffset::east_opt(0).expect("utc"));
    DateTime::<Utc>::from_timestamp(utc_secs, 0)
        .unwrap_or_else(Utc::now)
        .with_timezone(&offset)
        .format("%Y-%m-%d")
        .to_string()
}

fn parse_domains_and_keywords(
    raw_domains: &[String],
    raw_keywords: &[String],
) -> (Vec<DomainTarget>, Vec<KeywordTarget>) {
    let mut domains = Vec::new();
    let mut keywords = Vec::new();
    for raw in raw_domains {
        match parse_website_entry(raw) {
            Some(WebsiteEntry::Domain(d)) => domains.push(d),
            Some(WebsiteEntry::Keyword(k)) => keywords.push(k),
            None => {}
        }
    }
    for raw in raw_keywords {
        if let Some(k) = KeywordTarget::new(raw) {
            keywords.push(k);
        }
    }
    (domains, keywords)
}
