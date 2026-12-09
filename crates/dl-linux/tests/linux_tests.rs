use dl_core::HardcoreSettings;
use dl_linux::protected::{
    hardcore_blocked_procs, is_protected_ipv4, is_protected_proc, parse_desktop_entry,
    render_chromium_policy_json, render_firefox_policy_json, render_nftables_rules,
    render_systemd_unit, splice_hosts_content, HOSTS_BEGIN_MARKER, HOSTS_END_MARKER,
};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

#[test]
fn linux_protected_procs_and_hardcore_settings() {
    assert!(is_protected_proc("systemd"));
    assert!(is_protected_proc("sshd"));
    assert!(is_protected_proc("control"));
    assert!(!is_protected_proc("steam"));

    let mut hc = HardcoreSettings::default();
    let procs = hardcore_blocked_procs(&hc);
    assert!(!procs.contains("htop"));
    assert!(procs.contains("systemctl"));

    hc.block_task_manager = true;
    hc.block_shells = true;
    let procs2 = hardcore_blocked_procs(&hc);
    assert!(procs2.contains("htop"));
    assert!(procs2.contains("bash"));
}

#[test]
fn linux_nftables_never_blocks_private_ips() {
    assert!(is_protected_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
    assert!(is_protected_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
    assert!(!is_protected_ipv4(Ipv4Addr::new(93, 184, 216, 34)));

    let mut ips = BTreeSet::new();
    ips.insert(Ipv4Addr::new(127, 0, 0, 1));
    ips.insert(Ipv4Addr::new(192, 168, 1, 1));
    ips.insert(Ipv4Addr::new(93, 184, 216, 34));

    let nft = render_nftables_rules(true, &ips);
    assert!(nft.contains("table inet control_lockout"));
    assert!(nft.contains("tcp dport 853 reject"));
    assert!(nft.contains("ip daddr 1.1.1.1 tcp dport 443"));
    assert!(nft.contains("ip daddr 93.184.216.34 drop"));
    assert!(!nft.contains("127.0.0.1"));
    assert!(!nft.contains("192.168.1.1"));
}

#[test]
fn linux_hosts_browser_policy_systemd_and_desktop_entries() {
    let mut doms = BTreeSet::new();
    doms.insert("youtube.com".to_string());
    let spliced = splice_hosts_content("127.0.0.1 localhost\n", &doms);
    assert!(spliced.contains(HOSTS_BEGIN_MARKER));
    assert!(spliced.contains("0.0.0.0 youtube.com\n"));
    assert!(spliced.contains(HOSTS_END_MARKER));
    let cleaned = splice_hosts_content(&spliced, &BTreeSet::new());
    assert!(!cleaned.contains("youtube.com"));

    let mut kws = BTreeSet::new();
    kws.insert("porn".to_string());
    kws.insert("gambling".to_string());
    let mut ex = BTreeSet::new();
    ex.insert("spornic".to_string());
    let json = render_chromium_policy_json(&doms, &kws, &ex, true);
    assert!(json.contains("DnsOverHttpsMode"));
    assert!(json.contains("youtube.com"));
    assert!(json.contains("*/*gambling*"));
    assert!(!json.contains("porn"));

    assert!(render_firefox_policy_json(true).contains("DNSOverHTTPS"));

    let unit = render_systemd_unit("primary", "/usr/local/bin/control");
    assert!(unit.contains("ExecStart=/usr/local/bin/control service primary"));
    assert!(unit.contains("Restart=always"));

    let desktop = "[Desktop Entry]\nName=Steam\nExec=/usr/bin/steam %U\n";
    assert_eq!(
        parse_desktop_entry(desktop),
        Some(("Steam".into(), "steam".into()))
    );
}
