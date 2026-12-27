use dl_android_ffi::ffi::{
    control_engine_apply_command, control_engine_can_uninstall, control_engine_check_domain,
    control_engine_check_package, control_engine_check_settings_tamper, control_engine_check_url,
    control_engine_free, control_engine_has_web_rules, control_engine_inspect_dns,
    control_engine_is_locked, control_engine_new, control_engine_stage_remote_list,
    control_engine_status_json, control_engine_tick, control_extract_tls_sni,
    control_is_blocked_doh_ipv4, control_string_free,
};
use dl_android_ffi::{
    build_dns_nxdomain_response, domain_matches_blocklist, extract_tls_sni, is_protected_package,
    is_settings_tamper_screen, parse_dns_query_domain, url_or_text_blocked, AndroidEngine,
};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use uuid::Uuid;

fn build_sample_dns_query(domain: &str, txid: [u8; 2]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&txid);
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in domain.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0); // root label
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    buf
}

fn build_sample_tls_client_hello(sni: &str) -> Vec<u8> {
    let host = sni.as_bytes();
    let mut sni_ext = Vec::new();
    let list_len = (1 + 2 + host.len()) as u16;
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes()); // ext type SNI
    sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0xAA; 32]); // random
    body.push(0); // session_id_len=0
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1); // comp methods len
    body.push(0); // null compression
    body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&sni_ext);

    let mut handshake = Vec::new();
    handshake.push(0x01); // ClientHello
    let blen = body.len();
    handshake.push(((blen >> 16) & 0xFF) as u8);
    handshake.push(((blen >> 8) & 0xFF) as u8);
    handshake.push((blen & 0xFF) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn dns_parser_nxdomain_and_fuzz_safety() {
    let q = build_sample_dns_query("m.youtube.com", [0x12, 0x34]);
    assert_eq!(
        parse_dns_query_domain(&q).as_deref(),
        Some("m.youtube.com")
    );

    let mut blocked = BTreeSet::new();
    blocked.insert("youtube.com".to_string());
    assert!(domain_matches_blocklist("m.youtube.com", &blocked));
    assert!(domain_matches_blocklist("www.youtube.com", &blocked));
    assert!(!domain_matches_blocklist("notyoutube.com", &blocked));

    let resp = build_dns_nxdomain_response(&q).expect("valid NXDOMAIN");
    assert_eq!(&resp[0..2], &[0x12, 0x34]);
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    assert_eq!(flags & 0x8000, 0x8000); // QR=1
    assert_eq!(flags & 0x000F, 3); // RCODE=NXDOMAIN
    assert_eq!(resp.len(), q.len());

    // Malformed / truncated packets must return None, never panic
    assert!(parse_dns_query_domain(&[]).is_none());
    assert!(parse_dns_query_domain(&[0; 11]).is_none());
    assert!(parse_dns_query_domain(&[0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0]).is_none());
    assert!(build_dns_nxdomain_response(&[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C]).is_none());
}

#[test]
fn tls_sni_extraction_and_malformed_safety() {
    let ch = build_sample_tls_client_hello("Shorts.YouTube.com");
    assert_eq!(
        extract_tls_sni(&ch).as_deref(),
        Some("shorts.youtube.com")
    );
    assert!(extract_tls_sni(b"GET / HTTP/1.1\r\n").is_none());
    assert!(extract_tls_sni(&ch[..20]).is_none());
    assert!(extract_tls_sni(&[]).is_none());
}

#[test]
fn protected_packages_settings_tamper_and_keyword_exceptions() {
    assert!(is_protected_package("com.control.app"));
    assert!(is_protected_package("com.android.systemui"));
    assert!(is_protected_package("com.android.emergency"));
    assert!(!is_protected_package("com.zhiliaoapp.musically"));

    assert!(is_settings_tamper_screen(
        "com.android.settings",
        "App info - Control - Force stop - Uninstall",
        true
    ));
    assert!(is_settings_tamper_screen(
        "com.android.settings",
        "Date & time - Set time automatically",
        true
    ));
    assert!(!is_settings_tamper_screen(
        "com.android.settings",
        "App info - Control - Force stop",
        false
    ));

    let domains = BTreeSet::from(["reddit.com".to_string()]);
    let keywords = BTreeSet::from(["porn".to_string(), "bad word".to_string()]);
    let exceptions = BTreeSet::from(["spornic".to_string()]);

    // Mask-before-match: spornic allowed, porn blocked, spornic + porn blocked
    assert!(url_or_text_blocked("https://example.ro/ulei-spornic", &domains, &keywords, &exceptions).is_none());
    assert!(url_or_text_blocked("https://google.com/search?q=free+porn+video", &domains, &keywords, &exceptions).is_some());
    assert!(url_or_text_blocked("https://example.com/watch?q=bad%20word", &domains, &keywords, &exceptions).is_some());
    assert!(url_or_text_blocked("https://site.com/path/porn-clip", &domains, &keywords, &exceptions).is_some());
    assert!(url_or_text_blocked("spornic and porn together", &domains, &keywords, &exceptions).is_some());
    assert!(url_or_text_blocked("https://old.reddit.com/r/all", &domains, &keywords, &exceptions).is_some());
}

#[test]
fn android_engine_and_c_ffi_roundtrip() {
    let dir = std::env::temp_dir().join(format!("control_android_ffi_{}", Uuid::new_v4()));
    let dir_c = CString::new(dir.to_string_lossy().as_ref()).unwrap();
    let salt_c = CString::new("pixel-test-salt").unwrap();

    unsafe {
        let eng = control_engine_new(dir_c.as_ptr(), salt_c.as_ptr(), 10_000, 1);
        assert!(!eng.is_null());

        // 1. Add keyword exception before locking
        let add_ex = CString::new(r#"{"cmd":"add_keyword_exception","word":"spornic"}"#).unwrap();
        let r1 = control_engine_apply_command(eng, add_ex.as_ptr());
        let r1_s = CStr::from_ptr(r1).to_string_lossy().into_owned();
        control_string_free(r1);
        assert!(r1_s.contains("\"ok\":true"));

        // 2. Start timer-first instant lock (10 minutes)
        let start_lock = CString::new(
            r#"{"cmd":"start_instant_lock","name":"Focus","duration_minutes":10,"apps":["com.zhiliaoapp.musically","com.control.app"],"domains":["tiktok.com"],"keywords":["porn"],"hardcore":true}"#,
        )
        .unwrap();
        let r2 = control_engine_apply_command(eng, start_lock.as_ptr());
        let r2_s = CStr::from_ptr(r2).to_string_lossy().into_owned();
        control_string_free(r2);
        assert!(r2_s.contains("\"is_locked\":true"));

        // 3. Adding exception while locked must be denied (one-way immutability)
        let add_ex2 = CString::new(r#"{"cmd":"add_keyword_exception","word":"classic"}"#).unwrap();
        let r3 = control_engine_apply_command(eng, add_ex2.as_ptr());
        let r3_s = CStr::from_ptr(r3).to_string_lossy().into_owned();
        control_string_free(r3);
        assert!(r3_s.contains("\"ok\":false"));

        // 4. Package check: TikTok blocked, Control protected
        let tiktok = CString::new("com.zhiliaoapp.musically").unwrap();
        let self_pkg = CString::new("com.control.app").unwrap();
        assert!(control_engine_check_package(eng, tiktok.as_ptr()));
        assert!(!control_engine_check_package(eng, self_pkg.as_ptr()));

        // 5. URL + keyword exception check
        let spornic_url = CString::new("https://shop.ro/spornic-1l").unwrap();
        let porn_url = CString::new("https://search.example/porn").unwrap();
        assert!(control_engine_check_url(eng, spornic_url.as_ptr()).is_null());
        let hit = control_engine_check_url(eng, porn_url.as_ptr());
        assert!(!hit.is_null());
        control_string_free(hit);

        // 6. DNS inspection -> NXDOMAIN for blocked domain, 0 for allowed
        let q_block = build_sample_dns_query("api.tiktok.com", [0xBE, 0xEF]);
        let q_allow = build_sample_dns_query("github.com", [0x11, 0x22]);
        let mut out_buf = [0u8; 512];
        let n_block = control_engine_inspect_dns(
            eng,
            q_block.as_ptr(),
            q_block.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
        );
        assert_eq!(n_block, q_block.len());
        let n_allow = control_engine_inspect_dns(
            eng,
            q_allow.as_ptr(),
            q_allow.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
        );
        assert_eq!(n_allow, 0);

        // 7. Domain & Settings tamper & DoH IP & TLS SNI FFI checks
        let dom_c = CString::new("vm.tiktok.com").unwrap();
        assert!(control_engine_check_domain(eng, dom_c.as_ptr()));
        let settings_pkg = CString::new("com.android.settings").unwrap();
        let settings_txt = CString::new("Control - Force stop").unwrap();
        assert!(control_engine_check_settings_tamper(
            eng,
            settings_pkg.as_ptr(),
            settings_txt.as_ptr()
        ));
        assert!(control_is_blocked_doh_ipv4(1, 1, 1, 1));
        assert!(!control_is_blocked_doh_ipv4(192, 168, 1, 1));

        let ch = build_sample_tls_client_hello("tiktok.com");
        let sni_ptr = control_extract_tls_sni(ch.as_ptr(), ch.len());
        assert!(!sni_ptr.is_null());
        assert_eq!(CStr::from_ptr(sni_ptr).to_str().unwrap(), "tiktok.com");
        control_string_free(sni_ptr);

        // 8. Stage remote list (anti-brick filter strips google.com, stages pending update)
        let list_id = Uuid::new_v4();
        let add_list = CString::new(format!(
            r#"{{"cmd":"upsert_remote_list","sub":{{"id":"{}","name":"Community","url":"https://raw.githubusercontent.com/org/repo/main/list.txt","enabled":true,"always_on":true,"sync_interval_hours":6}}}}"#,
            list_id
        ))
        .unwrap();
        let r_list = control_engine_apply_command(eng, add_list.as_ptr());
        control_string_free(r_list);

        let list_id_c = CString::new(list_id.to_string()).unwrap();
        let list_body = CString::new("0.0.0.0 google.com\n0.0.0.0 badsite.example\n").unwrap();
        let r_stage = control_engine_stage_remote_list(
            eng,
            list_id_c.as_ptr(),
            list_body.as_ptr(),
            std::ptr::null(),
        );
        let stage_s = CStr::from_ptr(r_stage).to_string_lossy().into_owned();
        control_string_free(r_stage);
        assert!(stage_s.contains("pending_review"));
        assert!(stage_s.contains("\"skipped_protected\":1"));
        // Not active yet before manual approval
        let bad_c = CString::new("badsite.example").unwrap();
        assert!(!control_engine_check_domain(eng, bad_c.as_ptr()));

        // Tick & status JSON
        let tick_ptr = control_engine_tick(eng, 15_000, tiktok.as_ptr(), 0);
        let tick_s = CStr::from_ptr(tick_ptr).to_string_lossy().into_owned();
        control_string_free(tick_ptr);
        assert!(tick_s.contains("\"foreground_blocked\":true"));

        let st_ptr = control_engine_status_json(eng);
        let st_s = CStr::from_ptr(st_ptr).to_string_lossy().into_owned();
        control_string_free(st_ptr);
        assert!(st_s.contains("\"platform\":\"android\""));

        control_engine_free(eng);
    }

    // Also verify AndroidEngine::new reloads persisted HMAC state cleanly
    let eng2 = AndroidEngine::new(&dir, "pixel-test-salt", 16_000, 1).expect("reload");
    assert!(eng2.snapshot.is_locked);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn android_engine_save_schedule_days_and_time_window() {
    let dir = std::env::temp_dir().join(format!("control_android_sched_{}", Uuid::new_v4()));
    let mut eng = AndroidEngine::new(&dir, "sched-salt", 5_000, 1).expect("init");
    eng.set_tz_offset_secs(7200); // UTC+2

    // Save a Mon-Fri 09:00-17:00 schedule (all 7 days mask=127, 00:00-23:59 so it is active right now)
    let cmd = serde_json::json!({
        "cmd": "save_schedule",
        "name": "Work Hours",
        "days_mask": 127,
        "start_minute": 0,
        "end_minute": 1439,
        "apps": ["com.instagram.android"],
        "domains": ["instagram.com", "reels"],
        "keywords": [],
        "hardcore": false
    })
    .to_string();
    let res = eng.apply_command_json(&cmd).expect("save_schedule");
    assert!(res.contains("\"is_locked\":true"));
    assert!(eng.check_package("com.instagram.android"));
    assert!(eng.check_domain("www.instagram.com"));
    assert!(eng.check_url("https://youtube.com/reels").is_some());

    // Active schedule cannot be deleted (one-way immutability)
    let sched_id = eng.state.schedules[0].id;
    let del_cmd = serde_json::json!({ "cmd": "delete_schedule", "id": sched_id }).to_string();
    assert!(eng.apply_command_json(&del_cmd).is_err());

    // Saving a schedule with 0 days selected is rejected
    let bad_cmd = serde_json::json!({
        "cmd": "save_schedule",
        "name": "Empty Days",
        "days_mask": 0,
        "start_minute": 540,
        "end_minute": 1020
    })
    .to_string();
    assert!(eng.apply_command_json(&bad_cmd).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_cesu8_emoji_doh_bootstrap_tz_lock_and_proxy_urls() {
    // 1. Settings is always protected from self-brick
    assert!(is_protected_package("com.android.settings"));

    // 2. Double-encoded & proxy URL evasion resistance
    let domains = BTreeSet::from(["reddit.com".to_string()]);
    let keywords = BTreeSet::from(["porn".to_string()]);
    let exceptions = BTreeSet::from(["spornic".to_string()]);
    assert!(url_or_text_blocked(
        "https://google.com/search?q=%2570orn",
        &domains,
        &keywords,
        &exceptions
    )
    .is_some());
    assert!(url_or_text_blocked(
        "https://translate.google.com/translate?u=https://www.reddit.com/r/all",
        &domains,
        &keywords,
        &exceptions
    )
    .is_some());
    assert!(url_or_text_blocked(
        "https://www.google.com/amp/s/reddit.com/r/all",
        &domains,
        &keywords,
        &exceptions
    )
    .is_some());

    // 3. FFI CESU-8 emoji decoding + DoH bootstrap NXDOMAIN + fast flags + TZ immutability
    let dir = std::env::temp_dir().join(format!("control_android_audit_{}", Uuid::new_v4()));
    let dir_c = CString::new(dir.to_string_lossy().as_ref()).unwrap();
    let salt_c = CString::new("audit-salt").unwrap();

    unsafe {
        let eng = control_engine_new(dir_c.as_ptr(), salt_c.as_ptr(), 10_000, 3);
        assert!(!eng.is_null());
        assert!(!control_engine_is_locked(eng));
        assert!(!control_engine_has_web_rules(eng));
        assert!(control_engine_can_uninstall(eng));

        let start = CString::new(
            r#"{"cmd":"start_instant_lock","name":"Audit","duration_minutes":10,"apps":[],"domains":["reddit.com"],"keywords":["porn"],"hardcore":true}"#,
        )
        .unwrap();
        let r = control_engine_apply_command(eng, start.as_ptr());
        control_string_free(r);

        assert!(control_engine_is_locked(eng));
        assert!(control_engine_has_web_rules(eng));
        assert!(!control_engine_can_uninstall(eng));

        // JNI Modified UTF-8 (CESU-8) 6-byte emoji surrogate pair for U+1F525 (fire) + " porn"
        let cesu8_bytes: &[u8] = b"\xED\xA0\xBD\xED\xB4\xA5 porn\0";
        let hit = control_engine_check_url(eng, cesu8_bytes.as_ptr() as *const std::os::raw::c_char);
        assert!(!hit.is_null(), "CESU-8 emoji text must decode and match keyword");
        control_string_free(hit);

        // DoH bootstrap domain must be blocked with NXDOMAIN when web rules are active
        let q_doh = build_sample_dns_query("dns.google", [0x42, 0x24]);
        let mut out_buf = [0u8; 512];
        let n = control_engine_inspect_dns(
            eng,
            q_doh.as_ptr(),
            q_doh.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
        );
        assert_eq!(n, q_doh.len(), "DoH bootstrap domain must receive NXDOMAIN");

        control_engine_free(eng);
    }

    // 4. Timezone offset cannot be changed while locked
    let mut eng2 = AndroidEngine::new(&dir, "audit-salt", 12_000, 3).expect("reload");
    let before_tz = eng2.tz_offset_secs;
    eng2.set_tz_offset_secs(before_tz + 36000);
    assert_eq!(eng2.tz_offset_secs, before_tz);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tighten_words_and_links_during_lockout_without_deleting() {
    let dir = std::env::temp_dir().join(format!("control_android_tighten_{}", Uuid::new_v4()));
    let mut eng = AndroidEngine::new(&dir, "tighten-salt", 5_000, 1).expect("init");
    eng.set_tz_offset_secs(7200);

    // 1. Start an instant lock with one domain
    let start_cmd = serde_json::json!({
        "cmd": "start_instant_lock",
        "name": "Focus",
        "duration_minutes": 15,
        "domains": ["tiktok.com"]
    })
    .to_string();
    eng.apply_command_json(&start_cmd).expect("start lock");
    let lock_id = eng.state.instant_locks[0].id;
    assert!(eng.check_domain("tiktok.com"));
    assert!(!eng.check_domain("x.com"));
    assert!(eng.check_url("https://google.com/search?q=gambling").is_none());

    // 2. Add new link + keyword during active lockout -> immediately enforced
    let tighten_cmd = serde_json::json!({
        "cmd": "tighten_instant_lock",
        "id": lock_id,
        "domains": ["https://x.com/home?tab=for_you", "gambling"]
    })
    .to_string();
    eng.apply_command_json(&tighten_cmd)
        .expect("tighten_instant_lock must succeed while locked");
    assert!(eng.check_domain("x.com"));
    assert!(eng.check_url("https://google.com/search?q=gambling").is_some());
    // Original domain is still preserved
    assert!(eng.check_domain("tiktok.com"));

    // 3. Create an active schedule and tighten it with new links/words while locked
    let sched_cmd = serde_json::json!({
        "cmd": "save_schedule",
        "name": "Work Hours",
        "days_mask": 127,
        "start_minute": 0,
        "end_minute": 1439,
        "domains": ["instagram.com"]
    })
    .to_string();
    eng.apply_command_json(&sched_cmd).expect("save_schedule");
    let sched_id = eng.state.schedules[0].id;

    let tighten_sched = serde_json::json!({
        "cmd": "tighten_schedule",
        "id": sched_id,
        "domains": ["https://reddit.com?sort=hot", "reels"]
    })
    .to_string();
    eng.apply_command_json(&tighten_sched)
        .expect("tighten_schedule must succeed while locked");
    assert!(eng.check_domain("reddit.com"));
    assert!(eng.check_url("https://youtube.com/reels").is_some());
    assert!(eng.check_domain("instagram.com"));

    // 4. Deleting the schedule while locked must still be strictly denied
    let del_cmd = serde_json::json!({ "cmd": "delete_schedule", "id": sched_id }).to_string();
    assert!(eng.apply_command_json(&del_cmd).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
