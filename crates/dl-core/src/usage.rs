use std::collections::BTreeSet;

use crate::model::{AppState, AuditKind};

pub struct UsageTracker;

impl UsageTracker {
    /// Update daily usage counters for enabled `UsageLimitRule`s.
    /// Resets daily usage counters ONLY when `local_day_key` advances forward and clock is not tampered.
    pub fn tick(
        state: &mut AppState,
        local_day_key: &str,
        running_exes: &[String],
        elapsed_secs: u64,
        clock_tampered: bool,
        now_utc: i64,
    ) {
        if state.usage_day_key.is_empty() {
            state.usage_day_key = local_day_key.to_string();
        } else if local_day_key > state.usage_day_key.as_str() && !clock_tampered {
            state.usage_day_key = local_day_key.to_string();
            state.usage_seconds_by_rule.clear();
            state.push_audit(
                now_utc,
                AuditKind::SystemEvent,
                format!("Daily usage counters reset for {}", local_day_key),
            );
        }

        if elapsed_secs == 0 {
            return;
        }

        let running_set: BTreeSet<String> = running_exes
            .iter()
            .map(|e| e.to_ascii_lowercase())
            .collect();

        for rule in &state.usage_limits {
            if !rule.enabled {
                continue;
            }
            let used = *state.usage_seconds_by_rule.get(&rule.id).unwrap_or(&0);
            if used >= rule.daily_limit_secs {
                // Already exhausted — enforcer will terminate the app
                continue;
            }
            let any_running = rule
                .apps
                .iter()
                .any(|app| running_set.contains(&app.exe_name));
            if any_running {
                let next = used.saturating_add(elapsed_secs);
                state.usage_seconds_by_rule.insert(rule.id, next);
            }
        }
    }
}
