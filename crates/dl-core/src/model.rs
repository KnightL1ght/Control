use chrono::{Datelike, NaiveDate, NaiveDateTime, Timelike, Weekday};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

use crate::clock::ClockState;
use crate::remote_lists::RemoteListSubscription;

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_AUDIT_ENTRIES: usize = 500;

/// Normalize an executable name (lowercase, trimmed, basename only).
/// Rejects control chars, path traversal (`..`), excessive length, or unsafe characters.
pub fn normalize_exe_name(raw: &str) -> String {
    if raw.chars().any(|c| c.is_control()) {
        return String::new();
    }
    let trimmed = raw.trim().trim_matches('"');
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    let lower = base.to_ascii_lowercase();
    if lower.is_empty()
        || lower.len() > 128
        || lower.contains("..")
        || !lower
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b' '))
    {
        return String::new();
    }
    lower
}

/// Normalize a domain target (lowercase, strips scheme, path, port, leading www.).
/// Enforces strict RFC-1035 hostname characters so `hosts` / registry injection is impossible.
pub fn normalize_domain(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c.is_control()) {
        return None;
    }
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some(idx) = s.find(['/', '?', '#']) {
        s.truncate(idx);
    }
    if let Some(idx) = s.find(':') {
        s.truncate(idx);
    }
    s = s.trim_matches('.').to_string();
    if let Some(rest) = s.strip_prefix("www.") {
        s = rest.to_string();
    }
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    if s.split('.')
        .any(|lbl| lbl.is_empty() || lbl.len() > 63 || lbl.starts_with('-') || lbl.ends_with('-'))
    {
        return None;
    }
    // Never allow blocking localhost / loopback domains
    if s == "localhost" || s.ends_with(".localhost") || s == "127.0.0.1" {
        return None;
    }
    Some(s)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AppTarget {
    pub exe_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
}

impl AppTarget {
    pub fn new(exe_name: impl AsRef<str>) -> Option<Self> {
        let norm = normalize_exe_name(exe_name.as_ref());
        if norm.is_empty() {
            return None;
        }
        Some(Self {
            exe_name: norm,
            path_prefix: None,
        })
    }
}

/// Normalize a keyword exception word (trimmed, lowercase, strips optional `kw:`/`*`, min 3 chars, max 100 chars, no control chars).
pub fn normalize_exception(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c.is_control()) {
        return None;
    }
    let mut s = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_lowercase();
    if let Some(rest) = s.strip_prefix("keyword:") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("kw:") {
        s = rest.to_string();
    }
    s = s.trim().trim_matches('*').trim().to_string();
    let len = s.chars().count();
    if !(3..=100).contains(&len) {
        return None;
    }
    Some(s)
}

/// Normalize a website keyword target.
/// Strips optional `keyword:` / `kw:` prefix and surrounding `*` wildcards.
/// Rejects strings shorter than 2 chars, longer than 100 chars, control chars, or self-protection terms.
pub fn normalize_keyword(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c.is_control()) {
        return None;
    }
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("keyword:") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("kw:") {
        s = rest.to_string();
    }
    s = s.trim().trim_matches('*').trim().to_string();
    let len = s.chars().count();
    if !(2..=100).contains(&len) {
        return None;
    }
    if s == "dopaminelevel"
        || s == "control — tamper-resistant lockout"
        || s == "localhost"
        || s == "127.0.0.1"
    {
        return None;
    }
    Some(s)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeywordTarget {
    pub keyword: String,
}

impl KeywordTarget {
    pub fn new(raw: impl AsRef<str>) -> Option<Self> {
        normalize_keyword(raw.as_ref()).map(|keyword| Self { keyword })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebsiteEntry {
    Domain(DomainTarget),
    Keyword(KeywordTarget),
}

/// Parse an entry from the unified Websites & Keywords list.
/// - Explicit `keyword:` / `kw:` or `*...*` -> `WebsiteEntry::Keyword`
/// - Valid domain (`youtube.com`, `https://reddit.com/r/all`) -> `WebsiteEntry::Domain`
/// - Plain word/phrase (`shorts`, `gambling`, `sports betting`) -> `WebsiteEntry::Keyword`
pub fn parse_website_entry(raw: &str) -> Option<WebsiteEntry> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("keyword:")
        || trimmed.starts_with("kw:")
        || trimmed.starts_with('*')
        || trimmed.ends_with('*')
    {
        return KeywordTarget::new(&trimmed).map(WebsiteEntry::Keyword);
    }
    if let Some(dom) = DomainTarget::new(&trimmed) {
        return Some(WebsiteEntry::Domain(dom));
    }
    KeywordTarget::new(&trimmed).map(WebsiteEntry::Keyword)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DomainTarget {
    pub domain: String,
}

impl DomainTarget {
    pub fn new(raw: impl AsRef<str>) -> Option<Self> {
        normalize_domain(raw.as_ref()).map(|domain| Self { domain })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockMode {
    #[default]
    Blocklist,
    Allowlist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeekdayMask(pub u8);

impl WeekdayMask {
    pub const MON: u8 = 1 << 0;
    pub const TUE: u8 = 1 << 1;
    pub const WED: u8 = 1 << 2;
    pub const THU: u8 = 1 << 3;
    pub const FRI: u8 = 1 << 4;
    pub const SAT: u8 = 1 << 5;
    pub const SUN: u8 = 1 << 6;
    pub const ALL: u8 = 0b0111_1111;

    pub fn all() -> Self {
        Self(Self::ALL)
    }

    pub fn bit_for(day: Weekday) -> u8 {
        match day {
            Weekday::Mon => Self::MON,
            Weekday::Tue => Self::TUE,
            Weekday::Wed => Self::WED,
            Weekday::Thu => Self::THU,
            Weekday::Fri => Self::FRI,
            Weekday::Sat => Self::SAT,
            Weekday::Sun => Self::SUN,
        }
    }

    pub fn contains(&self, day: Weekday) -> bool {
        (self.0 & Self::bit_for(day)) != 0
    }

    pub fn prev_day(day: Weekday) -> Weekday {
        match day {
            Weekday::Mon => Weekday::Sun,
            Weekday::Tue => Weekday::Mon,
            Weekday::Wed => Weekday::Tue,
            Weekday::Thu => Weekday::Wed,
            Weekday::Fri => Weekday::Thu,
            Weekday::Sat => Weekday::Fri,
            Weekday::Sun => Weekday::Sat,
        }
    }

    pub fn is_superset_of(&self, other: &Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl Default for WeekdayMask {
    fn default() -> Self {
        Self::all()
    }
}

/// Time window within a day in minutes from midnight [0, 1439].
/// Supports overnight windows where `end_minute < start_minute` (e.g. 22:00 -> 07:00).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    pub start_minute: u16,
    pub end_minute: u16,
}

impl TimeWindow {
    pub fn new(start_minute: u16, end_minute: u16) -> Option<Self> {
        if start_minute >= 1440 || end_minute >= 1440 || start_minute == end_minute {
            return None;
        }
        Some(Self {
            start_minute,
            end_minute,
        })
    }

    pub fn is_overnight(&self) -> bool {
        self.end_minute < self.start_minute
    }

    /// Check whether `(day, minute_of_day)` falls inside this window given `days`.
    pub fn matches(&self, days: WeekdayMask, day: Weekday, minute_of_day: u16) -> bool {
        if !self.is_overnight() {
            days.contains(day) && minute_of_day >= self.start_minute && minute_of_day < self.end_minute
        } else {
            // Evening portion on `day` OR early morning portion spilled over from `prev_day`
            (days.contains(day) && minute_of_day >= self.start_minute)
                || (days.contains(WeekdayMask::prev_day(day)) && minute_of_day < self.end_minute)
        }
    }

    pub fn duration_minutes(&self) -> u16 {
        if !self.is_overnight() {
            self.end_minute - self.start_minute
        } else {
            (1440 - self.start_minute) + self.end_minute
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RepeatPattern {
    /// Active 24/7 indefinitely (never expires).
    Always,
    /// Repeats every day during configured time windows (or all-day).
    Daily,
    /// Repeats on specific weekdays (`ScheduleRule.days`).
    #[default]
    Weekly,
    /// Repeats every N days starting from `anchor_epoch_day`.
    IntervalDays {
        every_n_days: u16,
        anchor_epoch_day: i64,
    },
    /// Repeats on specific calendar days of the month (1..=31).
    Monthly { days_of_month: Vec<u8> },
}

fn default_repeat_weekly() -> RepeatPattern {
    RepeatPattern::Weekly
}

/// Deterministic local time context passed to `evaluate()` for schedule/repeat matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTimeContext {
    pub weekday: Weekday,
    pub day_of_month: u8,
    pub prev_day_of_month: u8,
    pub epoch_day: i64,
    pub minute_of_day: u16,
}

impl LocalTimeContext {
    pub fn from_naive(dt: NaiveDateTime) -> Self {
        let date = dt.date();
        let unix_epoch = NaiveDate::from_ymd_opt(1970, 1, 1).expect("valid epoch");
        let epoch_day = (date - unix_epoch).num_days();
        let prev_day_of_month = date
            .pred_opt()
            .map(|d| d.day() as u8)
            .unwrap_or(1);
        Self {
            weekday: date.weekday(),
            day_of_month: date.day() as u8,
            prev_day_of_month,
            epoch_day,
            minute_of_day: (dt.time().hour() * 60 + dt.time().minute()) as u16,
        }
    }

    pub fn from_date_and_minute(date: NaiveDate, minute_of_day: u16) -> Self {
        let unix_epoch = NaiveDate::from_ymd_opt(1970, 1, 1).expect("valid epoch");
        let epoch_day = (date - unix_epoch).num_days();
        let prev_day_of_month = date
            .pred_opt()
            .map(|d| d.day() as u8)
            .unwrap_or(1);
        Self {
            weekday: date.weekday(),
            day_of_month: date.day() as u8,
            prev_day_of_month,
            epoch_day,
            minute_of_day,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleRule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    #[serde(default = "default_repeat_weekly")]
    pub repeat: RepeatPattern,
    #[serde(default)]
    pub all_day: bool,
    #[serde(default)]
    pub days: WeekdayMask,
    #[serde(default)]
    pub windows: Vec<TimeWindow>,
    #[serde(default)]
    pub apps: Vec<AppTarget>,
    #[serde(default)]
    pub app_mode: BlockMode,
    #[serde(default)]
    pub domains: Vec<DomainTarget>,
    #[serde(default)]
    pub keywords: Vec<KeywordTarget>,
    #[serde(default)]
    pub hardcore: bool,
}

impl ScheduleRule {
    fn matches_day(
        repeat: &RepeatPattern,
        days: WeekdayMask,
        weekday: Weekday,
        day_of_month: u8,
        epoch_day: i64,
    ) -> bool {
        match repeat {
            RepeatPattern::Always | RepeatPattern::Daily => true,
            RepeatPattern::Weekly => days.contains(weekday),
            RepeatPattern::IntervalDays {
                every_n_days,
                anchor_epoch_day,
            } => {
                *every_n_days >= 1
                    && (epoch_day - *anchor_epoch_day).rem_euclid(*every_n_days as i64) == 0
            }
            RepeatPattern::Monthly { days_of_month } => days_of_month.contains(&day_of_month),
        }
    }

    pub fn is_active_at(&self, ctx: &LocalTimeContext) -> bool {
        if !self.enabled {
            return false;
        }
        if matches!(self.repeat, RepeatPattern::Always) {
            return true;
        }
        let today_matches = Self::matches_day(
            &self.repeat,
            self.days,
            ctx.weekday,
            ctx.day_of_month,
            ctx.epoch_day,
        );
        if self.all_day {
            return today_matches;
        }
        let yesterday_matches = Self::matches_day(
            &self.repeat,
            self.days,
            WeekdayMask::prev_day(ctx.weekday),
            ctx.prev_day_of_month,
            ctx.epoch_day - 1,
        );
        self.windows.iter().any(|w| {
            if !w.is_overnight() {
                today_matches
                    && ctx.minute_of_day >= w.start_minute
                    && ctx.minute_of_day < w.end_minute
            } else {
                (today_matches && ctx.minute_of_day >= w.start_minute)
                    || (yesterday_matches && ctx.minute_of_day < w.end_minute)
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageLimitRule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub apps: Vec<AppTarget>,
    #[serde(default)]
    pub domains: Vec<DomainTarget>,
    #[serde(default)]
    pub keywords: Vec<KeywordTarget>,
    pub daily_limit_secs: u64,
    #[serde(default = "default_true")]
    pub lock_remainder_of_day: bool,
    #[serde(default)]
    pub hardcore: bool,
}

fn default_true() -> bool {
    true
}

/// Immutable one-way instant lockout. No pause or snooze fields exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstantLock {
    pub id: Uuid,
    pub name: String,
    pub started_at_utc: i64,
    pub ends_at_utc: i64,
    /// Remaining monotonic seconds; decremented strictly by verified elapsed monotonic time.
    /// Prevents bypassing the lock by jumping system wall clock forward.
    pub remaining_secs: u64,
    /// When true, this lock never expires (indefinite / permanent block).
    #[serde(default)]
    pub indefinite: bool,
    #[serde(default)]
    pub apps: Vec<AppTarget>,
    #[serde(default)]
    pub app_mode: BlockMode,
    #[serde(default)]
    pub domains: Vec<DomainTarget>,
    #[serde(default)]
    pub keywords: Vec<KeywordTarget>,
    #[serde(default)]
    pub hardcore: bool,
    #[serde(default = "default_true")]
    pub lock_config: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardcoreSettings {
    pub block_task_manager: bool,
    pub block_regedit: bool,
    pub block_services_mmc: bool,
    pub block_settings_uninstall: bool,
    pub block_shells: bool,
    pub block_doh_providers: bool,
    pub strict_ip_wfp: bool,
}

impl Default for HardcoreSettings {
    fn default() -> Self {
        Self {
            block_task_manager: false,
            block_regedit: true,
            block_services_mmc: true,
            block_settings_uninstall: true,
            block_shells: false,
            block_doh_providers: true,
            strict_ip_wfp: false,
        }
    }
}

impl HardcoreSettings {
    /// Returns true if `self` is at least as strict as `other` on every flag.
    pub fn is_at_least_as_strict_as(&self, other: &Self) -> bool {
        (!other.block_task_manager || self.block_task_manager)
            && (!other.block_regedit || self.block_regedit)
            && (!other.block_services_mmc || self.block_services_mmc)
            && (!other.block_settings_uninstall || self.block_settings_uninstall)
            && (!other.block_shells || self.block_shells)
            && (!other.block_doh_providers || self.block_doh_providers)
            && (!other.strict_ip_wfp || self.strict_ip_wfp)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    LockStarted,
    LockExtended,
    LockEnded,
    RuleMutated,
    MutationDenied,
    AppTerminated,
    KeywordBlocked,
    RemoteListSynced,
    ClockTamper,
    StoreTamper,
    SystemEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp_utc: i64,
    pub kind: AuditKind,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppState {
    pub schema_version: u32,
    #[serde(default)]
    pub schedules: Vec<ScheduleRule>,
    #[serde(default)]
    pub usage_limits: Vec<UsageLimitRule>,
    #[serde(default)]
    pub instant_locks: Vec<InstantLock>,
    #[serde(default)]
    pub remote_lists: Vec<RemoteListSubscription>,
    #[serde(default)]
    pub keyword_exceptions: Vec<String>,
    #[serde(default)]
    pub hardcore_defaults: HardcoreSettings,
    #[serde(default)]
    pub usage_day_key: String,
    #[serde(default)]
    pub usage_seconds_by_rule: BTreeMap<Uuid, u64>,
    #[serde(default)]
    pub clock_state: ClockState,
    #[serde(default)]
    pub audit_log: Vec<AuditEntry>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            schedules: Vec::new(),
            usage_limits: Vec::new(),
            instant_locks: Vec::new(),
            remote_lists: Vec::new(),
            keyword_exceptions: Vec::new(),
            hardcore_defaults: HardcoreSettings::default(),
            usage_day_key: String::new(),
            usage_seconds_by_rule: BTreeMap::new(),
            clock_state: ClockState::default(),
            audit_log: Vec::new(),
        }
    }
}

impl AppState {
    pub fn push_audit(&mut self, timestamp_utc: i64, kind: AuditKind, message: impl Into<String>) {
        self.audit_log.push(AuditEntry {
            timestamp_utc,
            kind,
            message: message.into(),
        });
        if self.audit_log.len() > MAX_AUDIT_ENTRIES {
            let overflow = self.audit_log.len() - MAX_AUDIT_ENTRIES;
            self.audit_log.drain(0..overflow);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EnforcementSnapshot {
    pub is_locked: bool,
    #[serde(default)]
    pub has_indefinite_lock: bool,
    pub locked_until_utc: Option<i64>,
    pub max_remaining_secs: u64,
    pub active_lock_names: Vec<String>,
    pub active_schedule_ids: BTreeSet<Uuid>,
    pub active_usage_limit_ids: BTreeSet<Uuid>,
    pub active_instant_lock_ids: BTreeSet<Uuid>,
    #[serde(default)]
    pub active_remote_list_ids: BTreeSet<Uuid>,
    pub blocked_apps: BTreeSet<String>,
    pub allowed_apps_only: Option<BTreeSet<String>>,
    pub blocked_domains: BTreeSet<String>,
    #[serde(default)]
    pub blocked_keywords: BTreeSet<String>,
    #[serde(default)]
    pub keyword_exceptions: BTreeSet<String>,
    pub hardcore_active: bool,
    pub hardcore_settings: HardcoreSettings,
    pub clock_tampered: bool,
}
