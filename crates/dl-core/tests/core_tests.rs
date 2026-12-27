use chrono::{NaiveDate, Weekday};
use dl_core::{
    apply_mutation, evaluate, evaluate_with_remote, normalize_github_raw_url, parse_community_list,
    parse_website_entry, prune_expired_instant_locks, tick_instant_locks, AppState, AppTarget,
    BlockMode, CachedRemoteList, ClockGuard, ClockState, DomainTarget, HardcoreSettings,
    KeywordTarget, LocalTimeContext, MutationError, RemoteListSubscription, RepeatPattern,
    ScheduleRule, StateCommand, StateStore, TimeWindow, UsageLimitRule, UsageTracker,
    WebsiteEntry, WeekdayMask,
};
use std::collections::BTreeMap;
use std::fs;
use uuid::Uuid;

fn ctx_on(y: i32, m: u32, d: u32, minute: u16) -> LocalTimeContext {
    LocalTimeContext::from_date_and_minute(NaiveDate::from_ymd_opt(y, m, d).unwrap(), minute)
}

#[test]
fn overnight_schedule_matches_correctly() {
    let win = TimeWindow::new(22 * 60, 7 * 60).unwrap();
    assert!(win.is_overnight());
    let mask = WeekdayMask(WeekdayMask::MON);

    // Monday 23:00 -> active
    assert!(win.matches(mask, Weekday::Mon, 23 * 60));
    // Tuesday 06:30 -> spilled over from Monday -> active
    assert!(win.matches(mask, Weekday::Tue, 6 * 60 + 30));
    // Tuesday 07:00 -> ended -> inactive
    assert!(!win.matches(mask, Weekday::Tue, 7 * 60));
    // Monday 06:30 -> Sunday not enabled -> inactive
    assert!(!win.matches(mask, Weekday::Mon, 6 * 60 + 30));
}

#[test]
fn immutability_denies_weakening_and_allows_tightening() {
    let mut state = AppState::default();
    let sched_id = Uuid::new_v4();
    let sched = ScheduleRule {
        id: sched_id,
        name: "Deep Work".into(),
        enabled: true,
        repeat: RepeatPattern::Weekly,
        all_day: false,
        days: WeekdayMask(WeekdayMask::MON),
        windows: vec![TimeWindow::new(9 * 60, 17 * 60).unwrap()],
        apps: vec![AppTarget::new("steam.exe").unwrap()],
        app_mode: BlockMode::Blocklist,
        domains: vec![DomainTarget::new("youtube.com").unwrap()],
        keywords: vec![KeywordTarget::new("shorts").unwrap()],
        hardcore: true,
    };

    let mon_morning = ctx_on(2026, 12, 7, 8 * 60); // Monday
    let empty_snap = evaluate(&state, 1_700_000_000, &mon_morning);
    apply_mutation(
        &mut state,
        &empty_snap,
        1_700_000_000,
        StateCommand::CreateSchedule(sched.clone()),
    )
    .unwrap();

    // Start instant lock -> now system is locked
    apply_mutation(
        &mut state,
        &empty_snap,
        1_700_000_000,
        StateCommand::StartInstantLock {
            name: "Focus".into(),
            duration_secs: 600,
            indefinite: false,
            apps: vec![AppTarget::new("discord.exe").unwrap()],
            app_mode: BlockMode::Blocklist,
            domains: vec![DomainTarget::new("reddit.com").unwrap()],
            keywords: vec![KeywordTarget::new("reels").unwrap()],
            hardcore: true,
            lock_config: true,
        },
    )
    .unwrap();

    let mon_work = ctx_on(2026, 12, 7, 10 * 60);
    let locked_snap = evaluate(&state, 1_700_000_010, &mon_work);
    assert!(locked_snap.is_locked);

    // 1. Delete schedule -> DENIED
    assert!(matches!(
        apply_mutation(
            &mut state,
            &locked_snap,
            1_700_000_010,
            StateCommand::DeleteSchedule(sched_id)
        ),
        Err(MutationError::LockedImmutable(_))
    ));

    // 2. Disable schedule -> DENIED
    let mut disabled = sched.clone();
    disabled.enabled = false;
    assert!(matches!(
        apply_mutation(
            &mut state,
            &locked_snap,
            1_700_000_010,
            StateCommand::UpdateSchedule(disabled)
        ),
        Err(MutationError::LockedImmutable(_))
    ));

    // 3. Remove domain from schedule -> DENIED
    let mut removed_dom = sched.clone();
    removed_dom.domains.clear();
    assert!(matches!(
        apply_mutation(
            &mut state,
            &locked_snap,
            1_700_000_010,
            StateCommand::UpdateSchedule(removed_dom)
        ),
        Err(MutationError::LockedImmutable(_))
    ));

    // 3b. Remove keyword from schedule -> DENIED
    let mut removed_kw = sched.clone();
    removed_kw.keywords.clear();
    assert!(matches!(
        apply_mutation(
            &mut state,
            &locked_snap,
            1_700_000_010,
            StateCommand::UpdateSchedule(removed_kw)
        ),
        Err(MutationError::LockedImmutable(_))
    ));

    // 4. Weaken hardcore settings -> DENIED
    let weakened_hc = HardcoreSettings {
        block_regedit: false,
        ..HardcoreSettings::default()
    };
    assert!(matches!(
        apply_mutation(
            &mut state,
            &locked_snap,
            1_700_000_010,
            StateCommand::UpdateHardcoreDefaults(weakened_hc)
        ),
        Err(MutationError::LockedImmutable(_))
    ));

    // 5. Uninstall while locked -> DENIED
    assert!(matches!(
        apply_mutation(
            &mut state,
            &locked_snap,
            1_700_000_010,
            StateCommand::RequestUninstall
        ),
        Err(MutationError::LockedImmutable(_))
    ));

    // 6. Tightening schedule (adding domain + keyword) -> ALLOWED
    let mut tightened = sched.clone();
    tightened.domains.push(DomainTarget::new("x.com").unwrap());
    tightened.keywords.push(KeywordTarget::new("gambling").unwrap());
    apply_mutation(
        &mut state,
        &locked_snap,
        1_700_000_010,
        StateCommand::UpdateSchedule(tightened),
    )
    .unwrap();

    // 7. Extending instant lock -> ALLOWED
    let lock_id = state.instant_locks[0].id;
    apply_mutation(
        &mut state,
        &locked_snap,
        1_700_000_010,
        StateCommand::ExtendInstantLock {
            id: lock_id,
            add_secs: 300,
        },
    )
    .unwrap();
    assert_eq!(state.instant_locks[0].remaining_secs, 900);
}

#[test]
fn clock_guard_blocks_forward_and_backward_tampering() {
    let mut state = AppState::default();
    let boot_id = 42u64;
    let t0 = 1_700_000_000i64;

    let r0 = ClockGuard::evaluate(&mut state.clock_state, t0, 10_000, boot_id, None);
    assert!(!r0.is_tampered);

    // Start 1-hour instant lock
    let snap0 = evaluate(&state, t0, &ctx_on(2026, 12, 7, 12 * 60));
    apply_mutation(
        &mut state,
        &snap0,
        t0,
        StateCommand::StartInstantLock {
            name: "NoCheat".into(),
            duration_secs: 3600,
            indefinite: false,
            apps: vec![AppTarget::new("steam.exe").unwrap()],
            app_mode: BlockMode::Blocklist,
            domains: vec![],
            keywords: vec![],
            hardcore: false,
            lock_config: true,
        },
    )
    .unwrap();

    // Attack 1: User jumps Windows clock FORWARD by +5 hours after only 10 real seconds!
    let r_fwd = ClockGuard::evaluate(
        &mut state.clock_state,
        t0 + 5 * 3600,
        20_000, // only +10s monotonic elapsed
        boot_id,
        None,
    );
    assert!(r_fwd.is_tampered);
    assert_eq!(r_fwd.verified_elapsed_secs, 10);
    tick_instant_locks(&mut state, r_fwd.verified_elapsed_secs);
    let expired = prune_expired_instant_locks(&mut state, r_fwd.effective_utc);
    assert!(expired.is_empty(), "Forward clock jump must NOT expire lock!");
    assert_eq!(state.instant_locks[0].remaining_secs, 3590);

    // Attack 2: User jumps Windows clock BACKWARD by -5 hours!
    let r_back = ClockGuard::evaluate(
        &mut state.clock_state,
        t0 - 5 * 3600,
        30_000, // +10s monotonic elapsed
        boot_id,
        None,
    );
    assert!(r_back.is_tampered);
    assert!(r_back.effective_utc >= t0 + 20);
    assert_eq!(r_back.verified_elapsed_secs, 10);
    tick_instant_locks(&mut state, r_back.verified_elapsed_secs);
    assert_eq!(state.instant_locks[0].remaining_secs, 3580);
}

#[test]
fn usage_limit_exhaustion_and_daily_reset() {
    let mut state = AppState::default();
    let rule_id = Uuid::new_v4();
    state.usage_limits.push(UsageLimitRule {
        id: rule_id,
        name: "Gaming Budget".into(),
        enabled: true,
        apps: vec![AppTarget::new("steam.exe").unwrap()],
        domains: vec![],
        keywords: vec![],
        daily_limit_secs: 120,
        lock_remainder_of_day: true,
        hardcore: false,
    });

    UsageTracker::tick(
        &mut state,
        "2026-12-08",
        &["steam.exe".into()],
        60,
        false,
        1_700_000_060,
    );
    let snap1 = evaluate(&state, 1_700_000_060, &ctx_on(2026, 12, 8, 12 * 60));
    assert!(!snap1.is_locked);

    UsageTracker::tick(
        &mut state,
        "2026-12-08",
        &["steam.exe".into()],
        60,
        false,
        1_700_000_120,
    );
    let snap2 = evaluate(&state, 1_700_000_120, &ctx_on(2026, 12, 8, 12 * 60));
    assert!(snap2.is_locked);
    assert!(snap2.blocked_apps.contains("steam.exe"));

    // Tampered clock advancing day must NOT reset counters
    UsageTracker::tick(
        &mut state,
        "2026-12-09",
        &[],
        10,
        true,
        1_700_090_000,
    );
    assert_eq!(*state.usage_seconds_by_rule.get(&rule_id).unwrap(), 120);

    // Legitimate next day resets counters
    UsageTracker::tick(
        &mut state,
        "2026-12-09",
        &[],
        10,
        false,
        1_700_090_010,
    );
    assert!(state.usage_seconds_by_rule.is_empty());
}

#[test]
fn store_hmac_tamper_detection_and_shadow_recovery() {
    let tmp = std::env::temp_dir().join(format!("dl_store_test_{}", Uuid::new_v4()));
    let store = StateStore::new(&tmp, "test-machine-salt").unwrap();

    let state = AppState {
        clock_state: ClockState {
            high_water_utc: 1_700_000_500,
            ..Default::default()
        },
        ..Default::default()
    };
    store.save(&state).unwrap();

    // Corrupt primary state file (simulating manual edit)
    fs::write(store.primary_path(), "{\"payload_json\":\"{}\",\"hmac_hex\":\"deadbeef\"}").unwrap();

    let (recovered, tampered) = store.load(1_700_000_600).unwrap();
    assert!(tampered);
    assert_eq!(recovered.clock_state.high_water_utc, 1_700_000_500);
    assert!(!recovered.audit_log.is_empty());

    // Delete primary state file completely -> shadow recovers it
    fs::remove_file(store.primary_path()).unwrap();
    let (recovered2, tampered2) = store.load(1_700_000_700).unwrap();
    assert!(tampered2);
    assert_eq!(recovered2.clock_state.high_water_utc, 1_700_000_500);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn website_entry_parser_distinguishes_domains_and_keywords() {
    assert_eq!(
        parse_website_entry("https://www.YouTube.com/watch?v=1"),
        Some(WebsiteEntry::Domain(DomainTarget {
            domain: "youtube.com".into()
        }))
    );
    assert_eq!(
        parse_website_entry("shorts"),
        Some(WebsiteEntry::Keyword(KeywordTarget {
            keyword: "shorts".into()
        }))
    );
    assert_eq!(
        parse_website_entry("*Reels*"),
        Some(WebsiteEntry::Keyword(KeywordTarget {
            keyword: "reels".into()
        }))
    );
    assert_eq!(
        parse_website_entry("kw:gambling"),
        Some(WebsiteEntry::Keyword(KeywordTarget {
            keyword: "gambling".into()
        }))
    );
    assert_eq!(
        parse_website_entry("keyword:youtube.com"),
        Some(WebsiteEntry::Keyword(KeywordTarget {
            keyword: "youtube.com".into()
        }))
    );
    // Reject 1-char & self-protection terms
    assert_eq!(parse_website_entry("a"), None);
    assert_eq!(parse_website_entry("dopaminelevel"), None);
    assert_eq!(parse_website_entry("localhost"), None);
}

#[test]
fn keyword_only_instant_lock_evaluates_into_snapshot() {
    let mut state = AppState::default();
    let t0 = 1_700_000_000i64;
    let snap0 = evaluate(&state, t0, &ctx_on(2026, 12, 9, 600));
    apply_mutation(
        &mut state,
        &snap0,
        t0,
        StateCommand::StartInstantLock {
            name: "No Shorts".into(),
            duration_secs: 300,
            indefinite: false,
            apps: vec![],
            app_mode: BlockMode::Blocklist,
            domains: vec![],
            keywords: vec![KeywordTarget::new("shorts").unwrap()],
            hardcore: false,
            lock_config: true,
        },
    )
    .unwrap();

    let snap1 = evaluate(&state, t0 + 10, &ctx_on(2026, 12, 9, 600));
    assert!(snap1.is_locked);
    assert!(snap1.blocked_keywords.contains("shorts"));
}

#[test]
fn indefinite_lock_never_expires_and_can_only_tighten() {
    let mut state = AppState::default();
    let t0 = 1_700_000_000i64;
    let ctx = ctx_on(2026, 12, 9, 600);
    let snap0 = evaluate(&state, t0, &ctx);

    // 1. Test-first safety guardrail: cannot start a brand new lock directly as indefinite
    assert!(matches!(
        apply_mutation(
            &mut state,
            &snap0,
            t0,
            StateCommand::StartInstantLock {
                name: "Forever Block".into(),
                duration_secs: 0,
                indefinite: true,
                apps: vec![],
                app_mode: BlockMode::Blocklist,
                domains: vec![DomainTarget::new("tiktok.com").unwrap()],
                keywords: vec![KeywordTarget::new("shorts").unwrap()],
                hardcore: false,
                lock_config: true,
            },
        ),
        Err(MutationError::ValidationError(_))
    ));

    // 2. Start on a timed test run first -> succeeds
    apply_mutation(
        &mut state,
        &snap0,
        t0,
        StateCommand::StartInstantLock {
            name: "Forever Block".into(),
            duration_secs: 300,
            indefinite: false,
            apps: vec![],
            app_mode: BlockMode::Blocklist,
            domains: vec![DomainTarget::new("tiktok.com").unwrap()],
            keywords: vec![KeywordTarget::new("shorts").unwrap()],
            hardcore: false,
            lock_config: true,
        },
    )
    .unwrap();

    let lock_id = state.instant_locks[0].id;
    let snap_timed = evaluate(&state, t0 + 10, &ctx);
    assert!(snap_timed.is_locked);
    assert!(!snap_timed.has_indefinite_lock);

    // 3. Promote ongoing timed lock to ∞ Indefinite -> succeeds
    apply_mutation(
        &mut state,
        &snap_timed,
        t0 + 10,
        StateCommand::PromoteInstantLockToIndefinite { id: lock_id },
    )
    .unwrap();

    // Even after 10 years of ticks, indefinite lock MUST NOT expire
    tick_instant_locks(&mut state, 315_360_000);
    let expired = prune_expired_instant_locks(&mut state, t0 + 315_360_000);
    assert!(expired.is_empty());

    let snap1 = evaluate(&state, t0 + 315_360_000, &ctx);
    assert!(snap1.is_locked);
    assert!(snap1.has_indefinite_lock);
    assert!(snap1.blocked_domains.contains("tiktok.com"));
    assert!(snap1.blocked_keywords.contains("shorts"));

    // Tightening (adding another keyword) is allowed
    apply_mutation(
        &mut state,
        &snap1,
        t0 + 100,
        StateCommand::TightenInstantLock {
            id: lock_id,
            add_apps: vec![],
            add_domains: vec![],
            add_keywords: vec![KeywordTarget::new("gambling").unwrap()],
            enable_hardcore: true,
        },
    )
    .unwrap();

    let snap2 = evaluate(&state, t0 + 101, &ctx);
    assert!(snap2.blocked_keywords.contains("gambling"));
    assert!(snap2.hardcore_active);
}

#[test]
fn repeat_patterns_always_daily_interval_and_monthly_work() {
    let mut state = AppState::default();
    let t0 = 1_700_000_000i64;

    // 1. IntervalDays: every 3 days anchored at 2026-12-01, overnight 22:00 -> 06:00
    let anchor = ctx_on(2026, 12, 1, 0).epoch_day;
    let interval_rule = ScheduleRule {
        id: Uuid::new_v4(),
        name: "Every 3 Days Night".into(),
        enabled: true,
        repeat: RepeatPattern::IntervalDays {
            every_n_days: 3,
            anchor_epoch_day: anchor,
        },
        all_day: false,
        days: WeekdayMask::all(),
        windows: vec![TimeWindow::new(22 * 60, 6 * 60).unwrap()],
        apps: vec![],
        app_mode: BlockMode::Blocklist,
        domains: vec![DomainTarget::new("reddit.com").unwrap()],
        keywords: vec![],
        hardcore: false,
    };
    assert!(interval_rule.is_active_at(&ctx_on(2026, 12, 1, 23 * 60))); // Day 0 evening
    assert!(interval_rule.is_active_at(&ctx_on(2026, 12, 2, 5 * 60)));  // Spillover from Day 0
    assert!(!interval_rule.is_active_at(&ctx_on(2026, 12, 2, 23 * 60))); // Day 1 evening -> off
    assert!(interval_rule.is_active_at(&ctx_on(2026, 12, 4, 22 * 60)));  // Day 3 evening -> on

    // 2. Monthly: 1st and 15th all-day
    let monthly_rule = ScheduleRule {
        id: Uuid::new_v4(),
        name: "Payday Guard".into(),
        enabled: true,
        repeat: RepeatPattern::Monthly {
            days_of_month: vec![1, 15],
        },
        all_day: true,
        days: WeekdayMask::all(),
        windows: vec![],
        apps: vec![],
        app_mode: BlockMode::Blocklist,
        domains: vec![],
        keywords: vec![KeywordTarget::new("casino").unwrap()],
        hardcore: false,
    };
    assert!(monthly_rule.is_active_at(&ctx_on(2026, 12, 15, 14 * 60)));
    assert!(!monthly_rule.is_active_at(&ctx_on(2026, 12, 16, 14 * 60)));

    // 3. Always (24/7 indefinite) + cannot be downgraded while locked
    let always_id = Uuid::new_v4();
    let always_rule = ScheduleRule {
        id: always_id,
        name: "Permanent Keyword Shield".into(),
        enabled: true,
        repeat: RepeatPattern::Always,
        all_day: true,
        days: WeekdayMask::all(),
        windows: vec![],
        apps: vec![],
        app_mode: BlockMode::Blocklist,
        domains: vec![],
        keywords: vec![KeywordTarget::new("shorts").unwrap()],
        hardcore: false,
    };
    let snap0 = evaluate(&state, t0, &ctx_on(2026, 12, 9, 12 * 60));
    apply_mutation(&mut state, &snap0, t0, StateCommand::CreateSchedule(always_rule.clone())).unwrap();
    let snap1 = evaluate(&state, t0, &ctx_on(2026, 12, 9, 12 * 60));
    assert!(snap1.is_locked);
    assert!(snap1.has_indefinite_lock);
    assert!(snap1.blocked_keywords.contains("shorts"));

    let mut downgraded = always_rule;
    downgraded.repeat = RepeatPattern::Daily;
    assert!(matches!(
        apply_mutation(&mut state, &snap1, t0, StateCommand::UpdateSchedule(downgraded)),
        Err(MutationError::LockedImmutable(_))
    ));
}

#[test]
fn github_community_list_url_parser_and_immutability_work() {
    // Blob URL -> raw.githubusercontent.com
    let raw = normalize_github_raw_url(
        "https://github.com/StevenBlack/hosts/blob/master/alternates/porn-only/hosts",
    )
    .unwrap();
    assert_eq!(
        raw,
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts"
    );
    assert!(normalize_github_raw_url("http://example.com/list.txt").is_err());
    assert!(normalize_github_raw_url("https://localhost/list.txt").is_err());

    // Multi-format community list parsing
    let sample = r#"
        # Community adult + distraction list
        0.0.0.0 localhost
        0.0.0.0 badsite.example # inline comment
        127.0.0.1 another.example
        ||adblock-domain.example^$important
        plain-domain.example
        kw:shorts
        *gambling*
    "#;
    let parsed = parse_community_list(sample);
    assert!(parsed.domains.contains(&"badsite.example".to_string()));
    assert!(parsed.domains.contains(&"another.example".to_string()));
    assert!(parsed.domains.contains(&"adblock-domain.example".to_string()));
    assert!(parsed.domains.contains(&"plain-domain.example".to_string()));
    assert!(!parsed.domains.contains(&"localhost".to_string()));
    assert!(parsed.keywords.contains(&"shorts".to_string()));
    assert!(parsed.keywords.contains(&"gambling".to_string()));

    // Always-on remote list locks indefinitely and resists deletion
    let mut state = AppState::default();
    let list_id = Uuid::new_v4();
    let sub = RemoteListSubscription {
        id: list_id,
        name: "Community Porn List".into(),
        url: raw,
        enabled: true,
        always_on: true,
        hardcore: false,
        sync_interval_hours: 12,
        last_sync_utc: None,
        last_error: None,
        etag: None,
        domain_count: parsed.domains.len(),
        keyword_count: parsed.keywords.len(),
        content_sha256: None,
        pending_update: None,
    };

    let ctx = ctx_on(2026, 12, 9, 600);
    let snap0 = evaluate(&state, 1_700_000_000, &ctx);
    apply_mutation(&mut state, &snap0, 1_700_000_000, StateCommand::AddRemoteList(sub)).unwrap();

    let mut cache_map: BTreeMap<Uuid, CachedRemoteList> = BTreeMap::new();
    cache_map.insert(list_id, parsed);
    let snap1 = evaluate_with_remote(&state, 1_700_000_010, &ctx, &cache_map);
    assert!(snap1.is_locked);
    assert!(snap1.has_indefinite_lock);
    assert!(snap1.blocked_domains.contains("badsite.example"));
    assert!(snap1.blocked_keywords.contains("shorts"));

    assert!(matches!(
        apply_mutation(&mut state, &snap1, 1_700_000_010, StateCommand::DeleteRemoteList(list_id)),
        Err(MutationError::LockedImmutable(_))
    ));
}

#[test]
fn clock_guard_counts_down_on_500ms_ticks() {
    let mut state = AppState::default();
    let boot_id = 77u64;
    let t0 = 1_700_000_000i64;
    let mut mono_ms = 5_000u64;

    ClockGuard::evaluate(&mut state.clock_state, t0, mono_ms, boot_id, None);
    let ctx = ctx_on(2026, 12, 9, 600);
    let snap0 = evaluate(&state, t0, &ctx);

    apply_mutation(
        &mut state,
        &snap0,
        t0,
        StateCommand::StartInstantLock {
            name: "Countdown Test".into(),
            duration_secs: 300,
            indefinite: false,
            apps: vec![],
            app_mode: BlockMode::Blocklist,
            domains: vec![DomainTarget::new("reddit.com").unwrap()],
            keywords: vec![],
            hardcore: false,
            lock_config: true,
        },
    )
    .unwrap();

    // Simulate 20 ticks of 500ms each (10 real seconds)
    let mut total_elapsed = 0u64;
    for step in 1..=20 {
        mono_ms += 500;
        let wall = t0 + (step / 2) as i64;
        let reading = ClockGuard::evaluate(&mut state.clock_state, wall, mono_ms, boot_id, None);
        total_elapsed += reading.verified_elapsed_secs;
        tick_instant_locks(&mut state, reading.verified_elapsed_secs);
    }

    assert_eq!(total_elapsed, 10);
    assert_eq!(state.instant_locks[0].remaining_secs, 290);
}

#[test]
fn keyword_exceptions_immutable_while_locked() {
    let mut state = AppState::default();
    let t0 = 1_700_000_000i64;
    let ctx = ctx_on(2026, 12, 9, 600);
    let snap0 = evaluate(&state, t0, &ctx);

    // Unlocked: adding exceptions succeeds
    apply_mutation(
        &mut state,
        &snap0,
        t0,
        StateCommand::AddKeywordExceptions(vec!["Spornic".into(), "class".into()]),
    )
    .unwrap();
    assert_eq!(state.keyword_exceptions, vec!["class", "spornic"]);

    // Start timed lock
    apply_mutation(
        &mut state,
        &snap0,
        t0,
        StateCommand::StartInstantLock {
            name: "Lock".into(),
            duration_secs: 300,
            indefinite: false,
            apps: vec![],
            app_mode: BlockMode::Blocklist,
            domains: vec![],
            keywords: vec![KeywordTarget::new("porn").unwrap()],
            hardcore: false,
            lock_config: true,
        },
    )
    .unwrap();

    let snap1 = evaluate(&state, t0 + 10, &ctx);
    assert!(snap1.is_locked);
    assert!(snap1.keyword_exceptions.contains("spornic"));

    // Locked: adding a new exception MUST be denied (prevents bypass during relapse)
    assert!(matches!(
        apply_mutation(
            &mut state,
            &snap1,
            t0 + 10,
            StateCommand::AddKeywordExceptions(vec!["pornhub".into()]),
        ),
        Err(MutationError::LockedImmutable(_))
    ));

    // Locked: removing an exception IS allowed (tightening)
    apply_mutation(
        &mut state,
        &snap1,
        t0 + 10,
        StateCommand::RemoveKeywordException("class".into()),
    )
    .unwrap();
    assert_eq!(state.keyword_exceptions, vec!["spornic"]);
}

#[test]
fn security_input_validation_blocks_injection_and_ssrf() {
    use dl_core::{normalize_domain, normalize_exe_name, normalize_github_raw_url};

    // Hosts-file / CRLF / tab / malformed domain injection MUST be rejected
    assert_eq!(normalize_domain("evil.com\n1.2.3.4 bank.com"), None);
    assert_eq!(normalize_domain("evil.com\r\n1.2.3.4 bank.com"), None);
    assert_eq!(normalize_domain("evil.com\tbank.com"), None);
    assert_eq!(normalize_domain("evil..com"), None);
    assert_eq!(normalize_domain("-evil.com"), None);
    assert_eq!(normalize_domain("evil-.com"), None);
    assert_eq!(normalize_domain("youtube.com"), Some("youtube.com".into()));

    // Executable name control chars & traversal rejected
    assert_eq!(normalize_exe_name("app.exe\r\n"), "");
    assert_eq!(normalize_exe_name("foo..bar.exe"), "");
    assert_eq!(normalize_exe_name(r"C:\Games\steam.exe"), "steam.exe");

    // SSRF / private IP / CGNAT / IPv6 / userinfo / non-443 / CRLF URLs MUST be rejected
    for bad in [
        "https://172.16.0.1/list.txt",
        "https://172.31.255.1/list.txt",
        "https://100.64.0.1/list.txt",
        "https://0.0.0.0/list.txt",
        "https://[::1]/list.txt",
        "https://github.com@evil.com/owner/repo/blob/main/list.txt",
        "https://raw.githubusercontent.com:8443/owner/repo/main/list.txt",
        "https://raw.githubusercontent.com/owner/repo\r\nX-Injected: 1",
        "https://internal.local/list.txt",
    ] {
        assert!(
            normalize_github_raw_url(bad).is_err(),
            "Expected SSRF/invalid URL to be rejected: {}",
            bad
        );
    }
}

#[test]
fn remote_list_anti_brick_filter_and_staged_diff_work() {
    use dl_core::{
        compute_list_sha256, compute_pending_diff, merge_monotonic_union,
        parse_community_list_safe, RemoteListCache,
    };

    // Upstream list vandalized with essential sites & broad/short keywords
    let vandalized = "\
        0.0.0.0 google.com\n\
        0.0.0.0 mail.google.com\n\
        0.0.0.0 github.com\n\
        0.0.0.0 windowsupdate.com\n\
        0.0.0.0 paypal.com\n\
        0.0.0.0 badsite.example\n\
        kw:bank\n\
        kw:login\n\
        kw:abc\n\
        kw:gambling\n";

    let parsed = parse_community_list_safe(vandalized);
    assert_eq!(parsed.list.domains, vec!["badsite.example"]);
    assert_eq!(parsed.list.keywords, vec!["gambling"]);
    assert_eq!(parsed.skipped_protected_count, 8);
    assert!(parsed.skipped_protected_sample.contains(&"google.com".to_string()));
    assert!(parsed.skipped_protected_sample.contains(&"kw:bank".to_string()));

    // Diff staging between existing active list and newly fetched list
    let active = dl_core::CachedRemoteList {
        domains: vec!["oldbad.example".into()],
        keywords: vec!["shorts".into()],
    };
    let sha = compute_list_sha256(&parsed.list);
    let diff = compute_pending_diff(Some(&active), &parsed, 1_700_000_000, None, sha.clone());
    assert!(!diff.is_initial);
    assert_eq!(diff.added_domains_count, 1);
    assert_eq!(diff.removed_domains_count, 1);
    assert_eq!(diff.added_keywords_count, 1);
    assert_eq!(diff.removed_keywords_count, 1);
    assert_eq!(diff.added_domains_sample, vec!["badsite.example"]);
    assert_eq!(diff.added_keywords_sample, vec!["gambling"]);
    assert_eq!(diff.skipped_protected_count, 8);

    // Monotonic union while locked preserves existing blocked entries even if upstream removed them
    let merged = merge_monotonic_union(&active, &parsed.list);
    assert!(merged.domains.contains(&"oldbad.example".to_string()));
    assert!(merged.domains.contains(&"badsite.example".to_string()));
    assert!(merged.keywords.contains(&"shorts".to_string()));
    assert!(merged.keywords.contains(&"gambling".to_string()));

    // Pending cache file stays completely isolated from active cache file
    let tmp = std::env::temp_dir().join(format!("ctrl_pending_test_{}", Uuid::new_v4()));
    let cache = RemoteListCache::new(&tmp).unwrap();
    let id = Uuid::new_v4();
    let active_sha = cache.save(id, &active).unwrap();
    let pending_sha = cache.save_pending(id, &parsed.list).unwrap();
    assert_eq!(cache.load(id, Some(&active_sha)).unwrap(), active);
    assert_eq!(cache.load_pending(id, Some(&pending_sha)).unwrap(), parsed.list);
    cache.remove_pending(id);
    assert!(cache.load_pending(id, None).is_none());
    assert_eq!(cache.load(id, Some(&active_sha)).unwrap(), active);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn audit_p0_immutability_unapproved_list_and_reboot_clock_guards() {
    let ctx = ctx_on(2026, 12, 9, 600);
    let t0 = 1_700_000_000i64;

    // 1. UpdateUsageLimit denies disabling lock_remainder_of_day while locked
    let mut state = AppState::default();
    let rule_id = Uuid::new_v4();
    let rule = UsageLimitRule {
        id: rule_id,
        name: "YouTube 10m".into(),
        enabled: true,
        apps: vec![AppTarget::new("youtube.exe").unwrap()],
        domains: vec![],
        keywords: vec![],
        daily_limit_secs: 600,
        lock_remainder_of_day: true,
        hardcore: false,
    };
    let snap0 = evaluate(&state, t0, &ctx);
    apply_mutation(&mut state, &snap0, t0, StateCommand::CreateUsageLimit(rule.clone())).unwrap();
    UsageTracker::tick(&mut state, "2026-12-09", &["youtube.exe".into()], 600, false, t0 + 600);
    let snap_locked = evaluate(&state, t0 + 600, &ctx);
    assert!(snap_locked.is_locked);

    let mut bypassed = rule.clone();
    bypassed.lock_remainder_of_day = false;
    assert!(matches!(
        apply_mutation(&mut state, &snap_locked, t0 + 600, StateCommand::UpdateUsageLimit(bypassed)),
        Err(MutationError::LockedImmutable(_))
    ));

    // 2. Unapproved empty always_on remote list does NOT brick/lock the device
    let mut state2 = AppState::default();
    let list_id = Uuid::new_v4();
    let unapproved_sub = RemoteListSubscription {
        id: list_id,
        name: "Typo 404 List".into(),
        url: "https://raw.githubusercontent.com/org/repo/main/404.txt".into(),
        enabled: true,
        always_on: true,
        hardcore: false,
        sync_interval_hours: 12,
        last_sync_utc: None,
        last_error: None,
        etag: None,
        domain_count: 0,
        keyword_count: 0,
        content_sha256: None,
        pending_update: None,
    };
    let snap_empty = evaluate(&state2, t0, &ctx);
    apply_mutation(&mut state2, &snap_empty, t0, StateCommand::AddRemoteList(unapproved_sub.clone())).unwrap();
    let snap_after = evaluate_with_remote(&state2, t0, &ctx, &BTreeMap::new());
    assert!(!snap_after.is_locked, "Unapproved empty always_on list must not lock device");

    // 3. UpdateRemoteList preserves internal content_sha256 & counts against caller overwrite
    state2.remote_lists[0].content_sha256 = Some("real_sha256_hash".into());
    state2.remote_lists[0].domain_count = 42;
    let mut cache_map = BTreeMap::new();
    cache_map.insert(
        list_id,
        CachedRemoteList {
            domains: vec!["bad.example".into()],
            keywords: vec![],
        },
    );
    let snap_active = evaluate_with_remote(&state2, t0, &ctx, &cache_map);
    assert!(snap_active.is_locked);
    let mut overwrite_attempt = unapproved_sub;
    overwrite_attempt.content_sha256 = Some("00_bogus".into());
    overwrite_attempt.domain_count = 0;
    apply_mutation(&mut state2, &snap_active, t0, StateCommand::UpdateRemoteList(overwrite_attempt)).unwrap();
    assert_eq!(state2.remote_lists[0].content_sha256.as_deref(), Some("real_sha256_hash"));
    assert_eq!(state2.remote_lists[0].domain_count, 42);

    // 4. Offline reboot forward-clock jump (+5 years) is rejected & does not poison high_water_utc
    let mut clk = ClockState::default();
    ClockGuard::evaluate(&mut clk, t0, 10_000, 1, None);
    let jump_reading = ClockGuard::evaluate(&mut clk, t0 + 5 * 365 * 86_400, 1_000, 2, None);
    assert!(jump_reading.is_tampered);
    assert_eq!(jump_reading.verified_elapsed_secs, 0);
    assert_eq!(clk.high_water_utc, t0);
    // Normal offline reboot (+1000s, <24h) caps unverified elapsed to 300s
    let mut clk2 = ClockState::default();
    ClockGuard::evaluate(&mut clk2, t0, 10_000, 1, None);
    let small_reboot = ClockGuard::evaluate(&mut clk2, t0 + 1000, 1_000, 2, None);
    assert_eq!(small_reboot.verified_elapsed_secs, 300);
}

#[test]
fn add_words_and_links_during_lockout_without_deleting() {
    use dl_core::{normalize_domain, parse_website_entry, WebsiteEntry};

    // 1. normalize_domain strips ?query and #fragment URLs cleanly
    assert_eq!(normalize_domain("https://example.com?foo=bar"), Some("example.com".into()));
    assert_eq!(normalize_domain("https://www.reddit.com#top"), Some("reddit.com".into()));
    assert!(matches!(
        parse_website_entry("https://x.com/home?tab=1"),
        Some(WebsiteEntry::Domain(d)) if d.domain == "x.com"
    ));

    let ctx = ctx_on(2026, 12, 9, 600);
    let t0 = 1_700_000_000i64;
    let mut state = AppState::default();
    let snap0 = evaluate(&state, t0, &ctx);

    // 2. Start instant lock & schedule
    apply_mutation(
        &mut state,
        &snap0,
        t0,
        StateCommand::StartInstantLock {
            name: "Focus".into(),
            duration_secs: 600,
            indefinite: false,
            apps: vec![],
            app_mode: BlockMode::Blocklist,
            domains: vec![DomainTarget::new("tiktok.com").unwrap()],
            keywords: vec![],
            hardcore: false,
            lock_config: true,
        },
    )
    .unwrap();
    let lock_id = state.instant_locks[0].id;
    let sched_id = Uuid::new_v4();
    let sched = ScheduleRule {
        id: sched_id,
        name: "Work".into(),
        enabled: true,
        repeat: RepeatPattern::Weekly,
        all_day: false,
        days: WeekdayMask::all(),
        windows: vec![TimeWindow::new(0, 1439).unwrap()],
        apps: vec![],
        app_mode: BlockMode::Blocklist,
        domains: vec![DomainTarget::new("instagram.com").unwrap()],
        keywords: vec![],
        hardcore: false,
    };
    apply_mutation(&mut state, &snap0, t0, StateCommand::CreateSchedule(sched.clone())).unwrap();

    let snap_locked = evaluate(&state, t0 + 1, &ctx);
    assert!(snap_locked.is_locked);

    // 3. Empty tighten is rejected with ValidationError
    assert!(matches!(
        apply_mutation(
            &mut state,
            &snap_locked,
            t0 + 1,
            StateCommand::TightenInstantLock {
                id: lock_id,
                add_apps: vec![],
                add_domains: vec![],
                add_keywords: vec![],
                enable_hardcore: false,
            },
        ),
        Err(MutationError::ValidationError(_))
    ));

    // 4. Adding new link & keyword during lockout succeeds
    apply_mutation(
        &mut state,
        &snap_locked,
        t0 + 1,
        StateCommand::TightenInstantLock {
            id: lock_id,
            add_apps: vec![],
            add_domains: vec![DomainTarget::new("https://x.com?s=20").unwrap()],
            add_keywords: vec![KeywordTarget::new("shorts").unwrap()],
            enable_hardcore: false,
        },
    )
    .unwrap();
    let mut tightened_sched = sched.clone();
    tightened_sched.domains.push(DomainTarget::new("reddit.com").unwrap());
    tightened_sched.keywords.push(KeywordTarget::new("reels").unwrap());
    apply_mutation(&mut state, &snap_locked, t0 + 1, StateCommand::UpdateSchedule(tightened_sched)).unwrap();

    let snap_after = evaluate(&state, t0 + 2, &ctx);
    assert!(snap_after.blocked_domains.contains("x.com"));
    assert!(snap_after.blocked_domains.contains("reddit.com"));
    assert!(snap_after.blocked_keywords.contains("shorts"));
    assert!(snap_after.blocked_keywords.contains("reels"));

    // 5. Removing any existing domain/keyword or deleting schedule while locked is DENIED
    let mut weakened = sched;
    weakened.domains.clear();
    weakened.keywords.push(KeywordTarget::new("reels").unwrap());
    assert!(matches!(
        apply_mutation(&mut state, &snap_after, t0 + 2, StateCommand::UpdateSchedule(weakened)),
        Err(MutationError::LockedImmutable(_))
    ));
    assert!(matches!(
        apply_mutation(&mut state, &snap_after, t0 + 2, StateCommand::DeleteSchedule(sched_id)),
        Err(MutationError::LockedImmutable(_))
    ));
}
