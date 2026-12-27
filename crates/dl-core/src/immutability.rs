use std::collections::BTreeSet;
use thiserror::Error;
use uuid::Uuid;

use crate::model::{
    normalize_exception, AppState, AppTarget, AuditKind, BlockMode, DomainTarget,
    EnforcementSnapshot, HardcoreSettings, InstantLock, KeywordTarget, RepeatPattern, ScheduleRule,
    UsageLimitRule,
};
use crate::remote_lists::{normalize_github_raw_url, RemoteListSubscription};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MutationError {
    #[error("LOCKED_IMMUTABLE: {0}")]
    LockedImmutable(String),
    #[error("VALIDATION_ERROR: {0}")]
    ValidationError(String),
    #[error("NOT_FOUND: {0}")]
    NotFound(String),
}

/// All legal state mutations. Notice: NO snooze, pause, or temporary unlock command exists.
#[derive(Debug, Clone)]
pub enum StateCommand {
    StartInstantLock {
        name: String,
        duration_secs: u64,
        indefinite: bool,
        apps: Vec<AppTarget>,
        app_mode: BlockMode,
        domains: Vec<DomainTarget>,
        keywords: Vec<KeywordTarget>,
        hardcore: bool,
        lock_config: bool,
    },
    ExtendInstantLock {
        id: Uuid,
        add_secs: u64,
    },
    PromoteInstantLockToIndefinite {
        id: Uuid,
    },
    TightenInstantLock {
        id: Uuid,
        add_apps: Vec<AppTarget>,
        add_domains: Vec<DomainTarget>,
        add_keywords: Vec<KeywordTarget>,
        enable_hardcore: bool,
    },
    CreateSchedule(ScheduleRule),
    UpdateSchedule(ScheduleRule),
    DeleteSchedule(Uuid),
    CreateUsageLimit(UsageLimitRule),
    UpdateUsageLimit(UsageLimitRule),
    DeleteUsageLimit(Uuid),
    AddRemoteList(RemoteListSubscription),
    UpdateRemoteList(RemoteListSubscription),
    DeleteRemoteList(Uuid),
    AddKeywordExceptions(Vec<String>),
    RemoveKeywordException(String),
    UpdateHardcoreDefaults(HardcoreSettings),
    RequestUninstall,
}

fn validate_schedule(rule: &ScheduleRule) -> Result<(), MutationError> {
    if rule.name.trim().is_empty() {
        return Err(MutationError::ValidationError(
            "Schedule name cannot be empty".into(),
        ));
    }
    match &rule.repeat {
        RepeatPattern::IntervalDays { every_n_days, .. } => {
            if *every_n_days < 1 {
                return Err(MutationError::ValidationError(
                    "Interval repeat must be at least every 1 day".into(),
                ));
            }
        }
        RepeatPattern::Monthly { days_of_month } => {
            if days_of_month.is_empty() || days_of_month.iter().any(|&d| d == 0 || d > 31) {
                return Err(MutationError::ValidationError(
                    "Monthly repeat requires days of month in 1..=31".into(),
                ));
            }
        }
        RepeatPattern::Always | RepeatPattern::Daily | RepeatPattern::Weekly => {}
    }
    if !rule.all_day && !matches!(rule.repeat, RepeatPattern::Always) {
        if rule.windows.is_empty() {
            return Err(MutationError::ValidationError(
                "Schedule must have at least one time window (or enable All Day / Always)".into(),
            ));
        }
        for w in &rule.windows {
            if w.start_minute >= 1440 || w.end_minute >= 1440 || w.start_minute == w.end_minute {
                return Err(MutationError::ValidationError(
                    "Invalid time window bounds".into(),
                ));
            }
        }
    }
    if rule.apps.is_empty() && rule.domains.is_empty() && rule.keywords.is_empty() {
        return Err(MutationError::ValidationError(
            "Schedule must target at least one app, domain, or keyword".into(),
        ));
    }
    Ok(())
}

fn repeat_is_at_least_as_strict(existing: &ScheduleRule, updated: &ScheduleRule) -> bool {
    match (&existing.repeat, &updated.repeat) {
        (_, RepeatPattern::Always) => true,
        (RepeatPattern::Always, _) => false,
        (RepeatPattern::Daily, RepeatPattern::Daily) => true,
        (RepeatPattern::Daily, _) => false,
        (RepeatPattern::Weekly, RepeatPattern::Daily) => true,
        (RepeatPattern::Weekly, RepeatPattern::Weekly) => {
            updated.days.is_superset_of(&existing.days)
        }
        (RepeatPattern::Weekly, _) => false,
        (
            RepeatPattern::IntervalDays {
                every_n_days: old_n,
                ..
            },
            RepeatPattern::Daily,
        ) => *old_n >= 1,
        (
            RepeatPattern::IntervalDays {
                every_n_days: old_n,
                anchor_epoch_day: old_a,
            },
            RepeatPattern::IntervalDays {
                every_n_days: new_n,
                anchor_epoch_day: new_a,
            },
        ) => *new_n >= 1 && *new_n <= *old_n && (*old_n % *new_n == 0) && old_a == new_a,
        (RepeatPattern::IntervalDays { .. }, _) => false,
        (RepeatPattern::Monthly { .. }, RepeatPattern::Daily) => true,
        (
            RepeatPattern::Monthly {
                days_of_month: old_d,
            },
            RepeatPattern::Monthly {
                days_of_month: new_d,
            },
        ) => old_d.iter().all(|d| new_d.contains(d)),
        (RepeatPattern::Monthly { .. }, _) => false,
    }
}

fn validate_usage_limit(rule: &UsageLimitRule) -> Result<(), MutationError> {
    if rule.name.trim().is_empty() {
        return Err(MutationError::ValidationError(
            "Usage limit name cannot be empty".into(),
        ));
    }
    if rule.daily_limit_secs < 60 {
        return Err(MutationError::ValidationError(
            "Daily usage limit must be at least 60 seconds".into(),
        ));
    }
    if rule.apps.is_empty() {
        return Err(MutationError::ValidationError(
            "Usage limit must target at least one app".into(),
        ));
    }
    Ok(())
}

fn validate_remote_list(sub: &mut RemoteListSubscription) -> Result<(), MutationError> {
    if sub.name.trim().is_empty() {
        return Err(MutationError::ValidationError(
            "Community list name cannot be empty".into(),
        ));
    }
    sub.url = normalize_github_raw_url(&sub.url).map_err(MutationError::ValidationError)?;
    if sub.sync_interval_hours < 1 || sub.sync_interval_hours > 168 {
        return Err(MutationError::ValidationError(
            "Sync interval must be between 1 and 168 hours".into(),
        ));
    }
    Ok(())
}

fn app_set(apps: &[AppTarget]) -> BTreeSet<&str> {
    apps.iter().map(|a| a.exe_name.as_str()).collect()
}

fn domain_set(domains: &[DomainTarget]) -> BTreeSet<&str> {
    domains.iter().map(|d| d.domain.as_str()).collect()
}

fn keyword_set(keywords: &[KeywordTarget]) -> BTreeSet<&str> {
    keywords.iter().map(|k| k.keyword.as_str()).collect()
}

/// Enforce strict one-way immutability on every mutation.
/// While `snapshot.is_locked` is true (or target rule is active), weakening/deleting/disabling is DENIED.
pub fn apply_mutation(
    state: &mut AppState,
    snapshot: &EnforcementSnapshot,
    now_utc: i64,
    cmd: StateCommand,
) -> Result<(), MutationError> {
    let config_locked = snapshot.is_locked;

    match cmd {
        StateCommand::StartInstantLock {
            name,
            duration_secs,
            indefinite,
            apps,
            app_mode,
            domains,
            keywords,
            hardcore,
            lock_config,
        } => {
            if indefinite {
                return Err(MutationError::ValidationError(
                    "New locks must start on a timer first to test rules safely. Promote the active lock to ∞ Indefinite once verified.".into(),
                ));
            }
            if duration_secs < 60 {
                return Err(MutationError::ValidationError(
                    "Instant lock duration must be at least 60 seconds".into(),
                ));
            }
            if apps.is_empty() && domains.is_empty() && keywords.is_empty() && !hardcore {
                return Err(MutationError::ValidationError(
                    "Instant lock must specify at least one app, domain, keyword, or hardcore mode".into(),
                ));
            }
            let lock_name = if name.trim().is_empty() {
                "Instant Lock".to_string()
            } else {
                name.trim().to_string()
            };
            let ends_at_utc = now_utc.saturating_add(duration_secs as i64);
            let lock = InstantLock {
                id: Uuid::new_v4(),
                name: lock_name.clone(),
                started_at_utc: now_utc,
                ends_at_utc,
                remaining_secs: duration_secs,
                indefinite: false,
                apps,
                app_mode,
                domains,
                keywords,
                hardcore,
                lock_config,
            };
            state.instant_locks.push(lock);
            state.push_audit(
                now_utc,
                AuditKind::LockStarted,
                format!("Started instant lock '{}' for {}s", lock_name, duration_secs),
            );
            Ok(())
        }

        StateCommand::ExtendInstantLock { id, add_secs } => {
            if add_secs < 60 {
                return Err(MutationError::ValidationError(
                    "Extension must be at least 60 seconds".into(),
                ));
            }
            let lock = state
                .instant_locks
                .iter_mut()
                .find(|l| l.id == id)
                .ok_or_else(|| MutationError::NotFound("Instant lock not found".into()))?;
            if lock.indefinite {
                return Ok(());
            }
            lock.ends_at_utc = lock.ends_at_utc.saturating_add(add_secs as i64);
            lock.remaining_secs = lock.remaining_secs.saturating_add(add_secs);
            let name = lock.name.clone();
            state.push_audit(
                now_utc,
                AuditKind::LockExtended,
                format!("Extended instant lock '{}' by +{}s", name, add_secs),
            );
            Ok(())
        }

        StateCommand::PromoteInstantLockToIndefinite { id } => {
            let lock = state
                .instant_locks
                .iter_mut()
                .find(|l| l.id == id)
                .ok_or_else(|| MutationError::NotFound("Instant lock not found".into()))?;
            if lock.indefinite {
                return Ok(());
            }
            lock.indefinite = true;
            lock.ends_at_utc = i64::MAX;
            lock.remaining_secs = u64::MAX;
            let name = lock.name.clone();
            state.push_audit(
                now_utc,
                AuditKind::LockExtended,
                format!("Promoted active lock '{}' to INDEFINITE (∞)", name),
            );
            Ok(())
        }

        StateCommand::TightenInstantLock {
            id,
            add_apps,
            add_domains,
            add_keywords,
            enable_hardcore,
        } => {
            if add_apps.is_empty()
                && add_domains.is_empty()
                && add_keywords.is_empty()
                && !enable_hardcore
            {
                return Err(MutationError::ValidationError(
                    "Provide at least one valid app, website/link, or keyword to add".into(),
                ));
            }
            let lock = state
                .instant_locks
                .iter_mut()
                .find(|l| l.id == id)
                .ok_or_else(|| MutationError::NotFound("Instant lock not found".into()))?;
            if lock.app_mode == BlockMode::Allowlist && !add_apps.is_empty() {
                return Err(MutationError::LockedImmutable(
                    "Cannot add apps to an active allowlist lock".into(),
                ));
            }
            for app in add_apps {
                if !lock.apps.iter().any(|a| a.exe_name == app.exe_name) {
                    lock.apps.push(app);
                }
            }
            for dom in add_domains {
                if !lock.domains.iter().any(|d| d.domain == dom.domain) {
                    lock.domains.push(dom);
                }
            }
            for kw in add_keywords {
                if !lock.keywords.iter().any(|k| k.keyword == kw.keyword) {
                    lock.keywords.push(kw);
                }
            }
            if enable_hardcore {
                lock.hardcore = true;
            }
            let name = lock.name.clone();
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Tightened active instant lock '{}'", name),
            );
            Ok(())
        }

        StateCommand::CreateSchedule(rule) => {
            validate_schedule(&rule)?;
            let name = rule.name.clone();
            state.schedules.push(rule);
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Created schedule '{}'", name),
            );
            Ok(())
        }

        StateCommand::UpdateSchedule(updated) => {
            validate_schedule(&updated)?;
            let idx = state
                .schedules
                .iter()
                .position(|s| s.id == updated.id)
                .ok_or_else(|| MutationError::NotFound("Schedule not found".into()))?;
            let existing = &state.schedules[idx];
            let rule_locked = config_locked || snapshot.active_schedule_ids.contains(&existing.id);

            if rule_locked {
                // Only strictly tightening changes are permitted while locked
                if existing.enabled && !updated.enabled {
                    state.push_audit(
                        now_utc,
                        AuditKind::MutationDenied,
                        format!("Denied disabling schedule '{}' while locked", existing.name),
                    );
                    return Err(MutationError::LockedImmutable(
                        "Cannot disable schedule while lockout is active".into(),
                    ));
                }
                if existing.hardcore && !updated.hardcore {
                    return Err(MutationError::LockedImmutable(
                        "Cannot disable hardcore mode on schedule while locked".into(),
                    ));
                }
                if existing.app_mode != updated.app_mode {
                    return Err(MutationError::LockedImmutable(
                        "Cannot change app block/allow mode while locked".into(),
                    ));
                }
                if !repeat_is_at_least_as_strict(existing, &updated) {
                    return Err(MutationError::LockedImmutable(
                        "Cannot weaken schedule repeat pattern while locked".into(),
                    ));
                }
                if existing.all_day && !updated.all_day && !matches!(updated.repeat, RepeatPattern::Always) {
                    return Err(MutationError::LockedImmutable(
                        "Cannot disable All Day on schedule while locked".into(),
                    ));
                }
                if !updated.all_day && !matches!(updated.repeat, RepeatPattern::Always) && updated.windows != existing.windows {
                    // Reject removing or shortening existing windows; only allow adding windows
                    let all_existing_kept = existing
                        .windows
                        .iter()
                        .all(|w| updated.windows.contains(w));
                    if !all_existing_kept {
                        return Err(MutationError::LockedImmutable(
                            "Cannot shorten or remove schedule time windows while locked".into(),
                        ));
                    }
                }
                match existing.app_mode {
                    BlockMode::Blocklist => {
                        let old_apps = app_set(&existing.apps);
                        let new_apps = app_set(&updated.apps);
                        if !old_apps.is_subset(&new_apps) {
                            return Err(MutationError::LockedImmutable(
                                "Cannot remove apps from blocklist while locked".into(),
                            ));
                        }
                    }
                    BlockMode::Allowlist => {
                        let old_apps = app_set(&existing.apps);
                        let new_apps = app_set(&updated.apps);
                        if !new_apps.is_subset(&old_apps) {
                            return Err(MutationError::LockedImmutable(
                                "Cannot add apps to allowlist while locked".into(),
                            ));
                        }
                    }
                }
                let old_doms = domain_set(&existing.domains);
                let new_doms = domain_set(&updated.domains);
                if !old_doms.is_subset(&new_doms) {
                    return Err(MutationError::LockedImmutable(
                        "Cannot remove blocked domains while locked".into(),
                    ));
                }
                let old_kws = keyword_set(&existing.keywords);
                let new_kws = keyword_set(&updated.keywords);
                if !old_kws.is_subset(&new_kws) {
                    return Err(MutationError::LockedImmutable(
                        "Cannot remove blocked keywords while locked".into(),
                    ));
                }
            }

            let name = updated.name.clone();
            state.schedules[idx] = updated;
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Updated schedule '{}'", name),
            );
            Ok(())
        }

        StateCommand::DeleteSchedule(id) => {
            if config_locked || snapshot.active_schedule_ids.contains(&id) {
                state.push_audit(
                    now_utc,
                    AuditKind::MutationDenied,
                    format!("Denied deleting schedule {} while locked", id),
                );
                return Err(MutationError::LockedImmutable(
                    "Cannot delete schedules while a lockout is active".into(),
                ));
            }
            let len_before = state.schedules.len();
            state.schedules.retain(|s| s.id != id);
            if state.schedules.len() == len_before {
                return Err(MutationError::NotFound("Schedule not found".into()));
            }
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Deleted schedule {}", id),
            );
            Ok(())
        }

        StateCommand::CreateUsageLimit(rule) => {
            validate_usage_limit(&rule)?;
            let name = rule.name.clone();
            state.usage_limits.push(rule);
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Created usage limit '{}'", name),
            );
            Ok(())
        }

        StateCommand::UpdateUsageLimit(updated) => {
            validate_usage_limit(&updated)?;
            let idx = state
                .usage_limits
                .iter()
                .position(|u| u.id == updated.id)
                .ok_or_else(|| MutationError::NotFound("Usage limit not found".into()))?;
            let existing = &state.usage_limits[idx];
            let rule_locked =
                config_locked || snapshot.active_usage_limit_ids.contains(&existing.id);

            if rule_locked {
                if existing.enabled && !updated.enabled {
                    return Err(MutationError::LockedImmutable(
                        "Cannot disable usage limit while locked".into(),
                    ));
                }
                if existing.lock_remainder_of_day && !updated.lock_remainder_of_day {
                    return Err(MutationError::LockedImmutable(
                        "Cannot disable lock_remainder_of_day while locked".into(),
                    ));
                }
                if updated.daily_limit_secs > existing.daily_limit_secs {
                    return Err(MutationError::LockedImmutable(
                        "Cannot increase daily usage limit while locked".into(),
                    ));
                }
                if existing.hardcore && !updated.hardcore {
                    return Err(MutationError::LockedImmutable(
                        "Cannot disable hardcore mode on usage limit while locked".into(),
                    ));
                }
                let old_apps = app_set(&existing.apps);
                let new_apps = app_set(&updated.apps);
                if !old_apps.is_subset(&new_apps) {
                    return Err(MutationError::LockedImmutable(
                        "Cannot remove apps from usage limit while locked".into(),
                    ));
                }
                let old_doms = domain_set(&existing.domains);
                let new_doms = domain_set(&updated.domains);
                if !old_doms.is_subset(&new_doms) {
                    return Err(MutationError::LockedImmutable(
                        "Cannot remove domains from usage limit while locked".into(),
                    ));
                }
                let old_kws = keyword_set(&existing.keywords);
                let new_kws = keyword_set(&updated.keywords);
                if !old_kws.is_subset(&new_kws) {
                    return Err(MutationError::LockedImmutable(
                        "Cannot remove keywords from usage limit while locked".into(),
                    ));
                }
            }

            let name = updated.name.clone();
            state.usage_limits[idx] = updated;
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Updated usage limit '{}'", name),
            );
            Ok(())
        }

        StateCommand::DeleteUsageLimit(id) => {
            if config_locked || snapshot.active_usage_limit_ids.contains(&id) {
                state.push_audit(
                    now_utc,
                    AuditKind::MutationDenied,
                    format!("Denied deleting usage limit {} while locked", id),
                );
                return Err(MutationError::LockedImmutable(
                    "Cannot delete usage limits while a lockout is active".into(),
                ));
            }
            let len_before = state.usage_limits.len();
            state.usage_limits.retain(|u| u.id != id);
            if state.usage_limits.len() == len_before {
                return Err(MutationError::NotFound("Usage limit not found".into()));
            }
            state.usage_seconds_by_rule.remove(&id);
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Deleted usage limit {}", id),
            );
            Ok(())
        }

        StateCommand::AddRemoteList(mut sub) => {
            validate_remote_list(&mut sub)?;
            let name = sub.name.clone();
            state.remote_lists.push(sub);
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Subscribed to community list '{}'", name),
            );
            Ok(())
        }

        StateCommand::UpdateRemoteList(mut updated) => {
            validate_remote_list(&mut updated)?;
            let idx = state
                .remote_lists
                .iter()
                .position(|r| r.id == updated.id)
                .ok_or_else(|| MutationError::NotFound("Community list not found".into()))?;
            let existing = &state.remote_lists[idx];
            let list_locked = config_locked
                || (existing.enabled && existing.always_on && existing.content_sha256.is_some())
                || snapshot.active_remote_list_ids.contains(&existing.id);

            if list_locked {
                if existing.enabled && !updated.enabled {
                    return Err(MutationError::LockedImmutable(
                        "Cannot disable community list while locked".into(),
                    ));
                }
                if existing.always_on && !updated.always_on {
                    return Err(MutationError::LockedImmutable(
                        "Cannot disable Always-On on community list while locked".into(),
                    ));
                }
                if existing.hardcore && !updated.hardcore {
                    return Err(MutationError::LockedImmutable(
                        "Cannot disable hardcore mode on community list while locked".into(),
                    ));
                }
                if existing.url != updated.url {
                    return Err(MutationError::LockedImmutable(
                        "Cannot change community list URL while locked".into(),
                    ));
                }
            }

            // Preserve internal sync metadata so callers cannot tamper with SHA-256 or counts
            updated.content_sha256 = existing.content_sha256.clone();
            updated.domain_count = existing.domain_count;
            updated.keyword_count = existing.keyword_count;
            updated.etag = existing.etag.clone();
            updated.last_sync_utc = existing.last_sync_utc;
            updated.last_error = existing.last_error.clone();
            updated.pending_update = existing.pending_update.clone();

            let name = updated.name.clone();
            state.remote_lists[idx] = updated;
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Updated community list '{}'", name),
            );
            Ok(())
        }

        StateCommand::DeleteRemoteList(id) => {
            let existing_always_on = state
                .remote_lists
                .iter()
                .any(|r| r.id == id && r.enabled && r.always_on && r.content_sha256.is_some());
            if config_locked
                || existing_always_on
                || snapshot.active_remote_list_ids.contains(&id)
            {
                state.push_audit(
                    now_utc,
                    AuditKind::MutationDenied,
                    format!("Denied deleting community list {} while locked", id),
                );
                return Err(MutationError::LockedImmutable(
                    "Cannot delete community list while locked or always-on".into(),
                ));
            }
            let len_before = state.remote_lists.len();
            state.remote_lists.retain(|r| r.id != id);
            if state.remote_lists.len() == len_before {
                return Err(MutationError::NotFound("Community list not found".into()));
            }
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Deleted community list {}", id),
            );
            Ok(())
        }

        StateCommand::AddKeywordExceptions(raw_items) => {
            if config_locked {
                state.push_audit(
                    now_utc,
                    AuditKind::MutationDenied,
                    "Denied adding keyword exceptions while lockout is active",
                );
                return Err(MutationError::LockedImmutable(
                    "Cannot add keyword exceptions while a lockout is active".into(),
                ));
            }
            let normalized: Vec<String> = raw_items
                .iter()
                .filter_map(|s| normalize_exception(s))
                .collect();
            if normalized.is_empty() {
                return Err(MutationError::ValidationError(
                    "Provide at least one exception word (minimum 3 characters)".into(),
                ));
            }
            let mut set: BTreeSet<String> = state.keyword_exceptions.iter().cloned().collect();
            for ex in &normalized {
                set.insert(ex.clone());
            }
            state.keyword_exceptions = set.into_iter().collect();
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Added keyword exception(s): {}", normalized.join(", ")),
            );
            Ok(())
        }

        StateCommand::RemoveKeywordException(word) => {
            let needle = word.trim().to_lowercase();
            let before = state.keyword_exceptions.len();
            state.keyword_exceptions.retain(|e| e != &needle);
            if state.keyword_exceptions.len() == before {
                return Err(MutationError::NotFound("Keyword exception not found".into()));
            }
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                format!("Removed keyword exception '{}'", needle),
            );
            Ok(())
        }

        StateCommand::UpdateHardcoreDefaults(updated) => {
            if config_locked && !updated.is_at_least_as_strict_as(&state.hardcore_defaults) {
                state.push_audit(
                    now_utc,
                    AuditKind::MutationDenied,
                    "Denied weakening hardcore settings while locked",
                );
                return Err(MutationError::LockedImmutable(
                    "Cannot weaken hardcore settings while locked".into(),
                ));
            }
            state.hardcore_defaults = updated;
            state.push_audit(
                now_utc,
                AuditKind::RuleMutated,
                "Updated hardcore settings",
            );
            Ok(())
        }

        StateCommand::RequestUninstall => {
            if config_locked {
                state.push_audit(
                    now_utc,
                    AuditKind::MutationDenied,
                    "Denied uninstall request while lockout is active",
                );
                return Err(MutationError::LockedImmutable(
                    "Uninstall is blocked while a lockout is active".into(),
                ));
            }
            Ok(())
        }
    }
}
