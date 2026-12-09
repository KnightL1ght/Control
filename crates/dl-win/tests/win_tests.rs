use dl_core::HardcoreSettings;
use dl_win::protected::{
    build_browser_blocklist_patterns, build_browser_blocklist_patterns_with_exceptions,
    build_browser_exception_patterns, build_browser_keyword_patterns, domain_brand_label,
    extract_exe_from_icon_or_cmd, hardcore_blocked_exes, is_protected_exe, is_protected_ipv4,
    pe_identity_matches_blocked, splice_hosts_content, url_matches_target_with_exceptions,
    window_title_matches_keyword, window_title_matches_target,
    window_title_matches_target_with_exceptions, PeAppIdentity, HOSTS_BEGIN_MARKER,
    HOSTS_END_MARKER,
};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

#[test]
fn critical_os_and_self_exes_are_protected() {
    for exe in [
        "explorer.exe",
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "winlogon.exe",
        "control.exe",
        "CONTROL.EXE",
        "control-testmode.exe",
        "dopamine-level.exe",
    ] {
        assert!(is_protected_exe(exe), "{} must be protected", exe);
    }
    assert!(!is_protected_exe("steam.exe"));
    assert!(!is_protected_exe("discord.exe"));
}

#[test]
fn hardcore_blocked_exes_respect_settings() {
    let mut cfg = HardcoreSettings {
        block_shells: false,
        ..HardcoreSettings::default()
    };
    let set = hardcore_blocked_exes(&cfg);
    // Task Manager is allowed to open by default while Control resists termination via process DACL + guardian
    assert!(!set.contains("taskmgr.exe"));
    assert!(set.contains("regedit.exe"));
    assert!(set.contains("mmc.exe"));
    assert!(!set.contains("powershell.exe"));

    cfg.block_task_manager = true;
    cfg.block_shells = true;
    let set2 = hardcore_blocked_exes(&cfg);
    assert!(set2.contains("taskmgr.exe"));
    assert!(set2.contains("powershell.exe"));
    assert!(set2.contains("cmd.exe"));
}

#[test]
fn hosts_splicing_preserves_user_entries_and_cleans_up() {
    let original = "# Existing comment\r\n127.0.0.1 my-dev.local\r\n";
    let mut domains = BTreeSet::new();
    domains.insert("youtube.com".to_string());
    domains.insert("reddit.com".to_string());

    let locked = splice_hosts_content(original, &domains);
    assert!(locked.contains("127.0.0.1 my-dev.local"));
    assert!(locked.contains(HOSTS_BEGIN_MARKER));
    assert!(locked.contains("0.0.0.0 youtube.com"));
    assert!(locked.contains("0.0.0.0 www.youtube.com"));
    assert!(locked.contains(":: reddit.com"));
    assert!(locked.contains(HOSTS_END_MARKER));

    // Idempotent re-splice with updated list
    let mut domains2 = BTreeSet::new();
    domains2.insert("x.com".to_string());
    let updated = splice_hosts_content(&locked, &domains2);
    assert!(updated.contains("0.0.0.0 x.com"));
    assert!(!updated.contains("youtube.com"));

    // Clean removal when unlocked
    let unlocked = splice_hosts_content(&updated, &BTreeSet::new());
    assert!(unlocked.contains("127.0.0.1 my-dev.local"));
    assert!(!unlocked.contains(HOSTS_BEGIN_MARKER));
    assert!(!unlocked.contains("x.com"));
}

#[test]
fn protected_ipv4_never_blocks_loopback_or_rfc1918() {
    assert!(is_protected_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
    assert!(is_protected_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
    assert!(is_protected_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
    assert!(is_protected_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
    assert!(!is_protected_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
    assert!(!is_protected_ipv4(Ipv4Addr::new(142, 250, 190, 78)));
}

#[test]
fn browser_keyword_patterns_and_window_title_guard_work_safely() {
    let mut kws = BTreeSet::new();
    kws.insert("shorts".to_string());
    kws.insert("porn".to_string());
    kws.insert("sports betting".to_string());

    let pats = build_browser_keyword_patterns(&kws);
    assert!(pats.contains(&"*/*shorts*".to_string()));
    assert!(pats.contains(&"*@q=shorts*".to_string()));
    assert!(pats.contains(&"*@search_query=shorts*".to_string()));
    assert!(pats.contains(&"*/*sports*betting*".to_string()));
    assert!(!pats.iter().any(|p| p.contains('?')));

    let mut doms = BTreeSet::new();
    doms.insert("youtube.com".to_string());
    let combined = build_browser_blocklist_patterns(&doms, &kws);
    assert!(combined.contains(&"youtube.com".to_string()));
    assert!(combined.contains(&"*/*shorts*".to_string()));

    // Matches offending browser page titles case-insensitively, incl. attached words & evasion
    assert_eq!(
        window_title_matches_keyword("Funny Clips - YouTube Shorts - Google Chrome", &kws),
        Some("shorts".to_string())
    );
    assert_eq!(
        window_title_matches_keyword("hotporn - Google Search - Google Chrome", &kws),
        Some("porn".to_string())
    );
    assert_eq!(
        window_title_matches_keyword("pornvideo123 - Microsoft Edge", &kws),
        Some("porn".to_string())
    );
    assert_eq!(
        window_title_matches_keyword("catshorts - YouTube - Brave", &kws),
        Some("shorts".to_string())
    );
    assert_eq!(
        window_title_matches_keyword("free+porn%20videos - DuckDuckGo", &kws),
        Some("porn".to_string())
    );
    assert_eq!(
        window_title_matches_keyword("p.o.r.n - Google Search", &kws),
        Some("porn".to_string())
    );
    assert_eq!(
        window_title_matches_keyword("sportsbetting odds - Mozilla Firefox", &kws),
        Some("sports betting".to_string())
    );
    // Benign page -> no match
    assert_eq!(
        window_title_matches_keyword("Rust Documentation - Google Chrome", &kws),
        None
    );
    // Strict self-protection: Control UI tab must NEVER match even if keyword appears
    assert_eq!(
        window_title_matches_keyword("Control — Tamper-Resistant Lockout (hotporn)", &kws),
        None
    );
    assert_eq!(
        window_title_matches_keyword("http://127.0.0.1:47821/?shorts", &kws),
        None
    );

    // Domain string match in tab title closes offending tab, never Control UI
    assert_eq!(
        window_title_matches_target("youtube.com - Google Chrome", &doms, &kws),
        Some("youtube.com".to_string())
    );
    assert_eq!(
        window_title_matches_target("Control — Tamper-Resistant Lockout (youtube.com)", &doms, &kws),
        None
    );
}

#[test]
fn keyword_exceptions_allow_scunthorpe_words_without_bypass() {
    let doms = BTreeSet::new();
    let mut kws = BTreeSet::new();
    kws.insert("porn".to_string());
    kws.insert("ass".to_string());

    let mut ex = BTreeSet::new();
    ex.insert("spornic".to_string());
    ex.insert("class".to_string());
    ex.insert("assistant".to_string());
    ex.insert("password".to_string());

    // Browser URLAllowlist patterns generated cleanly
    let allow_pats = build_browser_exception_patterns(&ex);
    assert!(allow_pats.contains(&"*/*spornic*".to_string()));
    assert!(allow_pats.contains(&"*@q=spornic*".to_string()));

    // URLBlocklist omits blunt wildcards for keywords covered by exceptions (`porn` / `ass`),
    // while keeping non-conflicting keywords (`gambling`) and blocked domains (`youtube.com`).
    let mut mixed_doms = BTreeSet::new();
    mixed_doms.insert("youtube.com".to_string());
    let mut mixed_kws = kws.clone();
    mixed_kws.insert("gambling".to_string());
    let smart_block = build_browser_blocklist_patterns_with_exceptions(&mixed_doms, &mixed_kws, &ex);
    assert!(smart_block.contains(&"youtube.com".to_string()));
    assert!(smart_block.contains(&"*/*gambling*".to_string()));
    assert!(!smart_block.iter().any(|p| p.contains("porn")));
    assert!(!smart_block.iter().any(|p| p.contains("ass")));

    // Benign Scunthorpe words allowed
    assert_eq!(
        window_title_matches_target_with_exceptions(
            "Ulei Spornic 1L - eMAG - Google Chrome",
            &doms,
            &kws,
            &ex,
        ),
        None
    );
    assert_eq!(
        window_title_matches_target_with_exceptions(
            "Rust class assistant password guide - Edge",
            &doms,
            &kws,
            &ex,
        ),
        None
    );
    // Sentinel prevents removed word from fusing surrounding letters into a false positive
    assert_eq!(
        window_title_matches_target_with_exceptions("po spornic rn - Chrome", &doms, &kws, &ex),
        None
    );

    // Bypass attempts combining an exception word + banned word MUST STILL BLOCK
    assert_eq!(
        window_title_matches_target_with_exceptions(
            "spornic hotporn - Google Search - Google Chrome",
            &doms,
            &kws,
            &ex,
        ),
        Some("porn".to_string())
    );
    assert_eq!(
        window_title_matches_target_with_exceptions(
            "class badword ass - Brave",
            &doms,
            &kws,
            &ex,
        ),
        Some("ass".to_string())
    );
}

#[test]
fn existing_domain_tab_titles_and_urls_match_safely() {
    assert_eq!(domain_brand_label("youtube.com"), Some("youtube"));
    assert_eq!(domain_brand_label("old.reddit.com"), Some("reddit"));
    assert_eq!(domain_brand_label("bbc.co.uk"), None); // len 3 < 4
    assert_eq!(domain_brand_label("pornhub.co.uk"), Some("pornhub"));
    assert_eq!(domain_brand_label("x.com"), None);
    assert_eq!(domain_brand_label("news.com"), None); // generic word skipped

    let mut doms = BTreeSet::new();
    doms.insert("youtube.com".to_string());
    doms.insert("reddit.com".to_string());
    doms.insert("pornhub.com".to_string());
    doms.insert("x.com".to_string());
    doms.insert("news.com".to_string());

    let mut kws = BTreeSet::new();
    kws.insert("porn".to_string());

    let mut ex = BTreeSet::new();
    ex.insert("spornic".to_string());

    // Already-open tabs whose titles have brand name instead of `.com`
    assert_eq!(
        window_title_matches_target_with_exceptions(
            "Rick Astley - Never Gonna Give You Up - YouTube - Google Chrome",
            &doms,
            &BTreeSet::new(),
            &ex,
        ),
        Some("youtube.com".to_string())
    );
    assert_eq!(
        window_title_matches_target_with_exceptions(
            "r/rust - Reddit",
            &doms,
            &BTreeSet::new(),
            &ex,
        ),
        Some("reddit.com".to_string())
    );
    assert_eq!(
        window_title_matches_target_with_exceptions(
            "Pornhub - Free Videos",
            &doms,
            &BTreeSet::new(),
            &ex,
        ),
        Some("pornhub.com".to_string())
    );
    // Short / generic domains do not false-positive on ordinary titles
    assert_eq!(
        window_title_matches_target_with_exceptions(
            "Fix bug in Daily News - Google Chrome",
            &doms,
            &BTreeSet::new(),
            &ex,
        ),
        None
    );
    // Control UI tab NEVER matches
    assert_eq!(
        window_title_matches_target_with_exceptions(
            "Control — Tamper-Resistant Lockout (YouTube)",
            &doms,
            &kws,
            &ex,
        ),
        None
    );

    // Address bar URL matching (O(log N) exact/subdomain + keyword + exception + self-protection)
    assert_eq!(
        url_matches_target_with_exceptions("https://www.youtube.com/watch?v=123", &doms, &kws, &ex),
        Some("youtube.com".to_string())
    );
    assert_eq!(
        url_matches_target_with_exceptions("youtube.com/shorts/abc", &doms, &kws, &ex),
        Some("youtube.com".to_string())
    );
    assert_eq!(
        url_matches_target_with_exceptions("https://x.com/home", &doms, &kws, &ex),
        Some("x.com".to_string())
    );
    assert_eq!(
        url_matches_target_with_exceptions(
            "https://www.google.com/search?q=hotporn",
            &doms,
            &kws,
            &ex,
        ),
        Some("porn".to_string())
    );
    assert_eq!(
        url_matches_target_with_exceptions(
            "https://www.google.com/search?q=ulei+spornic",
            &doms,
            &kws,
            &ex,
        ),
        None
    );
    assert_eq!(
        url_matches_target_with_exceptions(
            "http://127.0.0.1:47821/?youtube.com&porn",
            &doms,
            &kws,
            &ex,
        ),
        None
    );
    assert_eq!(
        url_matches_target_with_exceptions("http://localhost:47821/", &doms, &kws, &ex),
        None
    );
}

#[cfg(windows)]
#[test]
fn sddl_strings_are_valid_windows_descriptors() {
    use dl_win::security::{
        LOCKED_DATA_DIR_SDDL, LOCKED_FILE_SDDL, LOCKED_PROCESS_SDDL, LOCKED_SERVICE_SDDL,
        UNLOCKED_DATA_DIR_SDDL, UNLOCKED_FILE_SDDL, UNLOCKED_PROCESS_SDDL, UNLOCKED_SERVICE_SDDL,
    };
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;

    for sddl in [
        LOCKED_SERVICE_SDDL,
        UNLOCKED_SERVICE_SDDL,
        LOCKED_FILE_SDDL,
        UNLOCKED_FILE_SDDL,
        LOCKED_DATA_DIR_SDDL,
        UNLOCKED_DATA_DIR_SDDL,
        LOCKED_PROCESS_SDDL,
        UNLOCKED_PROCESS_SDDL,
    ] {
        let wide: Vec<u16> = OsStr::new(sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "Invalid SDDL: {}", sddl);
        assert!(!sd.is_null());
        unsafe { LocalFree(sd) };
    }
}

#[cfg(windows)]
#[test]
fn locked_process_dacl_blocks_terminate_but_allows_direct_tcp_http() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetCurrentProcessId, OpenProcess};

    struct RestoreGuard;
    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            let _ = dl_win::security::apply_process_dacl(false);
        }
    }

    dl_win::security::apply_process_dacl(true).expect("apply locked process DACL");
    let _guard = RestoreGuard;

    // 1. Direct TcpListener accept + Read/Write (no WSADuplicateSocketW / try_clone) MUST succeed
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let mut client = TcpStream::connect(addr).expect("connect loopback");
    client
        .write_all(b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .expect("write request");
    let (mut accepted, _) = listener.accept().expect("accept loopback");
    let mut req_buf = [0u8; 128];
    let n = accepted.read(&mut req_buf).expect("read request");
    assert!(n > 0);
    accepted
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        .expect("write response");
    drop(accepted);
    let mut resp_str = String::new();
    client
        .read_to_string(&mut resp_str)
        .expect("read response");
    assert!(resp_str.ends_with("OK"));

    // 2. OpenProcess(PROCESS_TERMINATE) MUST be denied while locked (unless running under
    //    elevated CI runner with SeDebugPrivilege, which Windows kernel allows past DACLs).
    const PROCESS_TERMINATE: u32 = 0x0001;
    let pid = unsafe { GetCurrentProcessId() };
    let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if !h.is_null() {
        unsafe { CloseHandle(h) };
        let in_ci = std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true");
        if !in_ci {
            panic!(
                "OpenProcess(PROCESS_TERMINATE) unexpectedly succeeded under LOCKED_PROCESS_SDDL"
            );
        }
    }
}

#[test]
fn pe_identity_blocks_renamed_and_reinstalled_apps_safely() {
    let mut blocked = BTreeSet::new();
    blocked.insert("discord.exe".to_string());
    blocked.insert("steam.exe".to_string());
    blocked.insert("code.exe".to_string());

    // Renamed copy (homework.exe) still carries OriginalFilename = Discord.exe
    let renamed_discord = PeAppIdentity {
        original_filename: Some("Discord.exe".into()),
        product_name: Some("Discord".into()),
        internal_name: Some("Discord".into()),
    };
    assert_eq!(
        pe_identity_matches_blocked(&renamed_discord, &blocked),
        Some("discord.exe".into())
    );

    // Reinstaller (DiscordSetup.exe) or alt build (Discord Canary) matched via ProductName
    let discord_canary = PeAppIdentity {
        original_filename: Some("DiscordCanary.exe".into()),
        product_name: Some("Discord Canary".into()),
        internal_name: Some("DiscordCanary".into()),
    };
    assert_eq!(
        pe_identity_matches_blocked(&discord_canary, &blocked),
        Some("discord.exe".into())
    );

    // InternalName match (Steam)
    let steam_renamed = PeAppIdentity {
        original_filename: None,
        product_name: None,
        internal_name: Some("Steam".into()),
    };
    assert_eq!(
        pe_identity_matches_blocked(&steam_renamed, &blocked),
        Some("steam.exe".into())
    );

    // Generic stem ("code") must NOT false-match unrelated apps via ProductName
    let unrelated = PeAppIdentity {
        original_filename: Some("other.exe".into()),
        product_name: Some("Barcode Scanner".into()),
        internal_name: Some("other".into()),
    };
    assert_eq!(pe_identity_matches_blocked(&unrelated, &blocked), None);

    // DisplayIcon / command exe extraction for searchable app picker
    assert_eq!(
        extract_exe_from_icon_or_cmd(r#""C:\Program Files (x86)\Steam\steam.exe",0"#),
        Some("steam.exe".into())
    );
    assert_eq!(
        extract_exe_from_icon_or_cmd(r"C:\Program Files\App\unins000.exe"),
        None
    );
    assert_eq!(
        extract_exe_from_icon_or_cmd(r"C:\Windows\System32\msiexec.exe /x {123}"),
        None
    );
}
