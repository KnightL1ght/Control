use dl_core::HardcoreSettings;
use dl_macos::protected::{
    hardcore_blocked_procs, is_protected_ipv4, is_protected_proc, render_chromium_policy_plist,
    render_launchd_plist, render_pf_anchor_rules, splice_hosts_content, HOSTS_BEGIN_MARKER,
    HOSTS_END_MARKER,
};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

#[test]
fn macos_protected_procs_and_hardcore_settings() {
    assert!(is_protected_proc("launchd"));
    assert!(is_protected_proc("WindowServer"));
    assert!(is_protected_proc("control"));
    assert!(!is_protected_proc("discord"));

    let mut hc = HardcoreSettings::default();
    assert!(!hardcore_blocked_procs(&hc).contains("activity monitor"));
    hc.block_task_manager = true;
    hc.block_shells = true;
    let procs = hardcore_blocked_procs(&hc);
    assert!(procs.contains("activity monitor"));
    assert!(procs.contains("terminal"));
}

#[test]
fn macos_pf_anchor_never_blocks_private_ips() {
    assert!(is_protected_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
    assert!(is_protected_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
    assert!(!is_protected_ipv4(Ipv4Addr::new(93, 184, 216, 34)));

    let mut ips = BTreeSet::new();
    ips.insert(Ipv4Addr::new(127, 0, 0, 1));
    ips.insert(Ipv4Addr::new(93, 184, 216, 34));

    let pf = render_pf_anchor_rules(true, &ips);
    assert!(pf.contains("to any port 853"));
    assert!(pf.contains("to 1.1.1.1 port 443"));
    assert!(pf.contains("block drop out quick to 93.184.216.34"));
    assert!(!pf.contains("127.0.0.1"));
}

#[test]
fn macos_hosts_launchd_and_chrome_policy_plist() {
    let mut doms = BTreeSet::new();
    doms.insert("reddit.com".to_string());
    let spliced = splice_hosts_content("127.0.0.1 localhost\n", &doms);
    assert!(spliced.contains(HOSTS_BEGIN_MARKER));
    assert!(spliced.contains("0.0.0.0 reddit.com\n"));
    assert!(spliced.contains(HOSTS_END_MARKER));
    let cleaned = splice_hosts_content(&spliced, &BTreeSet::new());
    assert!(!cleaned.contains("reddit.com"));

    let plist = render_launchd_plist("primary", "/usr/local/bin/control");
    assert!(plist.contains("<string>com.control.daemon</string>"));
    assert!(plist.contains("<key>KeepAlive</key>"));

    let mut kws = BTreeSet::new();
    kws.insert("porn".to_string());
    kws.insert("gambling".to_string());
    let mut ex = BTreeSet::new();
    ex.insert("spornic".to_string());
    let chrome = render_chromium_policy_plist(&doms, &kws, &ex, true);
    assert!(chrome.contains("<key>DnsOverHttpsMode</key>"));
    assert!(chrome.contains("<string>reddit.com</string>"));
    assert!(chrome.contains("<string>*/*gambling*</string>"));
    assert!(!chrome.contains("porn"));
}
