use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

use crate::model::{
    AppState, AuditKind, BlockMode, EnforcementSnapshot, LocalTimeContext, RepeatPattern,
};
use crate::remote_lists::CachedRemoteList;

/// Decrement `remaining_secs` on active instant locks using strictly verified monotonic elapsed seconds.
/// Indefinite locks are never decremented.
pub fn tick_instant_locks(state: &mut AppState, verified_elapsed_secs: u64) {
    if verified_elapsed_secs == 0 {
        return;
    }
    for lock in &mut state.instant_locks {
        if lock.indefinite {
            continue;
        }
        lock.remaining_secs = lock.remaining_secs.saturating_sub(verified_elapsed_secs);
    }
}

/// Remove instant locks ONLY when NOT indefinite AND BOTH `remaining_secs == 0` AND `effective_utc >= ends_at_utc`.
/// This guarantees that jumping system wall clock forward CANNOT expire an active instant lock.
pub fn prune_expired_instant_locks(state: &mut AppState, effective_utc: i64) -> Vec<String> {
    let mut expired_names = Vec::new();
    state.instant_locks.retain(|lock| {
        if lock.indefinite {
            return true;
        }
        let expired = lock.remaining_secs == 0 && effective_utc >= lock.ends_at_utc;
        if expired {
            expired_names.push(lock.name.clone());
            false
        } else {
            true
        }
    });
    for name in &expired_names {
        state.push_audit(
            effective_utc,
            AuditKind::LockEnded,
            format!("Instant lock '{}' expired", name),
        );
    }
    expired_names
}

/// Pure deterministic evaluation of all active locks, schedules, and exhausted usage limits.
pub fn evaluate(
    state: &AppState,
    effective_utc: i64,
    ctx: &LocalTimeContext,
) -> EnforcementSnapshot {
    evaluate_with_remote(state, effective_utc, ctx, &BTreeMap::new())
}

/// Pure deterministic evaluation including cached GitHub community blocklists.
pub fn evaluate_with_remote(
    state: &AppState,
    effective_utc: i64,
    ctx: &LocalTimeContext,
    remote_entries: &BTreeMap<Uuid, CachedRemoteList>,
) -> EnforcementSnapshot {
    let mut snap = EnforcementSnapshot {
        hardcore_settings: state.hardcore_defaults.clone(),
        clock_tampered: state.clock_state.tamper_detected,
        ..Default::default()
    };

    let mut allowlist_intersection: Option<BTreeSet<String>> = None;

    // 1. Instant locks
    for lock in &state.instant_locks {
        let still_active =
            lock.indefinite || lock.remaining_secs > 0 || effective_utc < lock.ends_at_utc;
        if !still_active {
            continue;
        }
        snap.is_locked = true;
        snap.active_instant_lock_ids.insert(lock.id);
        snap.active_lock_names.push(lock.name.clone());

        if lock.indefinite {
            snap.has_indefinite_lock = true;
        } else {
            let wall_rem = lock.ends_at_utc.saturating_sub(effective_utc).max(0) as u64;
            let rem = lock.remaining_secs.max(wall_rem);
            snap.max_remaining_secs = snap.max_remaining_secs.max(rem);
            let projected_end = effective_utc.saturating_add(rem as i64);
            snap.locked_until_utc = Some(match snap.locked_until_utc {
                Some(prev) => prev.max(projected_end),
                None => projected_end,
            });
        }

        match lock.app_mode {
            BlockMode::Blocklist => {
                for a in &lock.apps {
                    snap.blocked_apps.insert(a.exe_name.clone());
                }
            }
            BlockMode::Allowlist => {
                let set: BTreeSet<String> = lock.apps.iter().map(|a| a.exe_name.clone()).collect();
                allowlist_intersection = Some(match allowlist_intersection {
                    Some(prev) => prev.intersection(&set).cloned().collect(),
                    None => set,
                });
            }
        }

        for d in &lock.domains {
            snap.blocked_domains.insert(d.domain.clone());
        }
        for k in &lock.keywords {
            snap.blocked_keywords.insert(k.keyword.clone());
        }
        if lock.hardcore {
            snap.hardcore_active = true;
        }
    }

    // 2. Schedule rules (supports Always, Daily, Weekly, IntervalDays, Monthly)
    for sched in &state.schedules {
        if !sched.is_active_at(ctx) {
            continue;
        }
        snap.is_locked = true;
        if matches!(sched.repeat, RepeatPattern::Always) {
            snap.has_indefinite_lock = true;
        }
        snap.active_schedule_ids.insert(sched.id);
        snap.active_lock_names.push(sched.name.clone());

        match sched.app_mode {
            BlockMode::Blocklist => {
                for a in &sched.apps {
                    snap.blocked_apps.insert(a.exe_name.clone());
                }
            }
            BlockMode::Allowlist => {
                let set: BTreeSet<String> = sched.apps.iter().map(|a| a.exe_name.clone()).collect();
                allowlist_intersection = Some(match allowlist_intersection {
                    Some(prev) => prev.intersection(&set).cloned().collect(),
                    None => set,
                });
            }
        }

        for d in &sched.domains {
            snap.blocked_domains.insert(d.domain.clone());
        }
        for k in &sched.keywords {
            snap.blocked_keywords.insert(k.keyword.clone());
        }
        if sched.hardcore {
            snap.hardcore_active = true;
        }
    }

    // 3. Exhausted daily usage limits
    for rule in &state.usage_limits {
        if !rule.enabled {
            continue;
        }
        let used = *state.usage_seconds_by_rule.get(&rule.id).unwrap_or(&0);
        if used >= rule.daily_limit_secs && rule.lock_remainder_of_day {
            snap.is_locked = true;
            snap.active_usage_limit_ids.insert(rule.id);
            snap.active_lock_names
                .push(format!("{} (daily limit reached)", rule.name));
            for a in &rule.apps {
                snap.blocked_apps.insert(a.exe_name.clone());
            }
            for d in &rule.domains {
                snap.blocked_domains.insert(d.domain.clone());
            }
            for k in &rule.keywords {
                snap.blocked_keywords.insert(k.keyword.clone());
            }
            if rule.hardcore {
                snap.hardcore_active = true;
            }
        }
    }

    // 4. Community GitHub remote blocklists
    for sub in &state.remote_lists {
        if !sub.enabled {
            continue;
        }
        let cached_opt = remote_entries.get(&sub.id);
        let has_approved_entries = sub.content_sha256.is_some()
            || cached_opt.is_some_and(|c| !c.domains.is_empty() || !c.keywords.is_empty());
        // Never let an unapproved/empty always-on remote list brick the device before manual approval
        let always_on_active = sub.always_on && has_approved_entries;
        let active = always_on_active || snap.is_locked;
        if !active {
            continue;
        }
        snap.is_locked = true;
        if always_on_active {
            snap.has_indefinite_lock = true;
        }
        snap.active_remote_list_ids.insert(sub.id);
        snap.active_lock_names.push(format!("List: {}", sub.name));
        if sub.hardcore {
            snap.hardcore_active = true;
        }
        if let Some(cached) = cached_opt {
            for d in &cached.domains {
                snap.blocked_domains.insert(d.clone());
            }
            for k in &cached.keywords {
                snap.blocked_keywords.insert(k.clone());
            }
        }
    }

    for ex in &state.keyword_exceptions {
        snap.keyword_exceptions.insert(ex.clone());
    }

    snap.allowed_apps_only = allowlist_intersection;
    snap
}
