use std::fs;
use std::path::PathBuf;

use kidobo_adapters::limited_io::read_to_string_with_limit;

use super::native_firewall::Fixture;

fn legacy_path(fixture: &Fixture, family: &str, chain: &str) -> PathBuf {
    fixture
        .root
        .path()
        .join("cache")
        .join(format!("test-{family}"))
        .join(chain)
}

fn seed_unrelated_legacy_chain(fixture: &Fixture, family: &str) {
    let chain = legacy_path(fixture, family, "UNRELATED");
    fs::create_dir_all(chain.parent().expect("legacy family directory"))
        .expect("create legacy state");
    fs::write(chain, "-A UNRELATED -j RETURN\n").expect("seed unrelated legacy chain");
}

fn assert_legacy_wiring(fixture: &Fixture, family: &str, present: bool) {
    let managed = legacy_path(fixture, family, "kidobo-input");
    let input = read_to_string_with_limit(&legacy_path(fixture, family, "INPUT"), 64 * 1024)
        .expect("read INPUT");
    assert_eq!(managed.exists(), present, "{family}");
    assert_eq!(input.contains("-A INPUT -j kidobo-input\n"), present);
    if present {
        let rules = read_to_string_with_limit(&managed, 64 * 1024).expect("read managed chain");
        assert!(rules.contains("--ctdir REPLY"), "{rules}");
        assert!(rules.contains("--match-set kidobo"), "{rules}");
    }
    assert_eq!(
        read_to_string_with_limit(&legacy_path(fixture, family, "UNRELATED"), 64 * 1024)
            .expect("read unrelated chain"),
        "-A UNRELATED -j RETURN\n"
    );
}

fn assert_iptables_sets(fixture: &Fixture, present: bool) {
    for (name, member) in [("kidobo", "203.0.113.0/24"), ("kidobo-v6", "2001:db8::/64")] {
        let set = fixture
            .root
            .path()
            .join("firewall")
            .join(format!("set-{name}"));
        assert_eq!(set.exists(), present, "{name}");
        if present {
            let contents = read_to_string_with_limit(&set, 64 * 1024).expect("read ipset state");
            assert!(contents.contains(member), "{contents}");
        }
    }
}

fn assert_native_receipt(fixture: &Fixture, pending: bool) {
    let path = fixture.root.path().join("kidobo-firewall-backend.json");
    let contents = read_to_string_with_limit(&path, 64 * 1024).expect("read receipt");
    let receipt: serde_json::Value = serde_json::from_str(&contents).expect("parse receipt");
    assert_eq!(receipt["version"], 2);
    assert_eq!(receipt["native"], true);
    assert_eq!(receipt["pending"], pending);
}

#[test]
fn native_reconciliation_cleans_reversed_switches_and_old_completed_receipts() {
    for old_receipt in [false, true] {
        for flush in [false, true] {
            let fixture = Fixture::new("nftables", true);
            assert!(fixture.sync(None).status.success());
            for family in ["iptables", "ip6tables"] {
                seed_unrelated_legacy_chain(&fixture, family);
            }
            fixture.configure("iptables", true);
            let interrupted = fixture.sync(Some("verify-legacy-ip6"));
            assert_eq!(interrupted.status.code(), Some(1), "{interrupted:?}");
            assert_iptables_sets(&fixture, true);
            fixture.configure("nftables", true);
            let path = fixture.root.path().join("kidobo-firewall-backend.json");
            if old_receipt {
                // A previous release could mark the reversal complete while both paths remained.
                fs::write(
                    &path,
                    r#"{"version":1,"native":true,"pending":false,"legacy":[]}"#,
                )
                .expect("old receipt");
            }
            if flush {
                let output = fixture.run(&["flush", "--yes"], None);
                assert!(output.status.success(), "{output:?}");
                assert_native_state(&fixture, None, None);
                assert!(!path.try_exists().expect("removed receipt"));
            } else {
                let output = fixture.sync(None);
                assert!(output.status.success(), "{output:?}");
                assert_native_receipt(&fixture, false);
                let repeat = fixture.sync(Some("discover-ip"));
                assert!(repeat.status.success(), "{repeat:?}");
            }
            for family in ["iptables", "ip6tables"] {
                assert_legacy_wiring(&fixture, family, false);
            }
            assert_iptables_sets(&fixture, false);
            fixture.assert_saved_bans();
        }
    }
}

#[test]
fn native_upgrade_requires_discovery_and_verification_even_without_legacy_rules() {
    let fixture = Fixture::new("nftables", true);
    assert!(fixture.sync(None).status.success());
    let path = fixture.root.path().join("kidobo-firewall-backend.json");
    let old = r#"{"version":1,"native":true,"pending":false,"legacy":[]}"#;
    fs::write(&path, old).expect("previous version");
    fixture.clear_events();
    let failed = fixture.sync(Some("discover-ip"));
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_eq!(
        read_to_string_with_limit(&path, 1024).expect("old receipt"),
        old
    );
    assert!(fixture.batch_events().is_empty(), "{:?}", fixture.events());
    let failed = fixture.sync(Some("verify-native-ip6"));
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_eq!(fixture.batch_events(), ["apply ip6", "apply ip"]);
    assert_native_receipt(&fixture, true);
    assert!(fixture.sync(None).status.success());
    assert_native_receipt(&fixture, false);
    assert!(fixture.sync(Some("discover-ip")).status.success());
}

#[test]
fn native_switch_is_pending_before_iptables_artifacts_can_be_left_behind() {
    let fixture = Fixture::new("nftables", true);
    assert!(fixture.sync(None).status.success());
    fixture.configure("iptables", true);
    fs::write(fixture.root.path().join("data/blocklist.txt"), "invalid\n").expect("bad source");
    let failed = fixture.sync(None);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_native_receipt(&fixture, true);
}

fn assert_native_state(fixture: &Fixture, ipv4: Option<&str>, ipv6: Option<&str>) {
    assert_eq!(fixture.native_batch("ip").as_deref(), ipv4);
    assert_eq!(fixture.native_batch("ip6").as_deref(), ipv6);
    for family in ["ip", "ip6"] {
        assert!(fixture.has_unrelated_table(family), "{family}");
    }
}

#[test]
fn flush_preflight_checks_backend_tools_without_removing_any_state() {
    for (backend, tool) in [("iptables", "ip6tables"), ("nftables", "nft")] {
        let fixture = Fixture::new(backend, true);
        for family in ["iptables", "ip6tables"] {
            seed_unrelated_legacy_chain(&fixture, family);
        }
        let initial = fixture.sync(None);
        assert!(initial.status.success(), "{initial:?}");
        let ipv4 = fixture.native_batch("ip");
        let ipv6 = fixture.native_batch("ip6");
        let config = fixture.root.path().join("config/config.toml");
        let original = read_to_string_with_limit(&config, 1024).expect("initial config");
        let cache = fixture.root.path().join("cache/remote/feed.iplist");
        fs::write(&cache, "192.0.2.0/24\n").expect("seed cache");

        let missing = format!("missing-{tool}");
        for fault in [Some(missing.as_str()), None] {
            let output = fixture.run(&["flush", "--preflight"], fault);
            if fault.is_some() {
                assert_eq!(output.status.code(), Some(1), "{output:?}");
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    stderr.contains(&format!("full flush requires {tool}")),
                    "{stderr}"
                );
            } else {
                assert!(output.status.success(), "{output:?}");
            }
            assert_native_state(&fixture, ipv4.as_deref(), ipv6.as_deref());
            if backend == "iptables" {
                assert_legacy_wiring(&fixture, "iptables", true);
                assert_legacy_wiring(&fixture, "ip6tables", true);
                assert_iptables_sets(&fixture, true);
            } else {
                assert_native_receipt(&fixture, false);
            }
            fixture.assert_saved_bans();
            assert_eq!(
                read_to_string_with_limit(&config, 1024).expect("retained config"),
                original
            );
            assert_eq!(
                read_to_string_with_limit(&cache, 1024).expect("retained cache"),
                "192.0.2.0/24\n"
            );
        }
    }
}

#[test]
fn migration_to_native_preserves_legacy_until_both_native_families_verify() {
    for (fault, reason) in [
        (
            "verify-native-ip6",
            "table activation or identity could not be verified",
        ),
        (
            "wrong-action-ip6",
            "active rules do not match desired enforcement",
        ),
        (
            "wrong-timeout-ip6",
            "active rules do not match desired enforcement",
        ),
    ] {
        assert_native_migration_retry(fault, reason);
    }
}

fn assert_native_migration_retry(fault: &str, reason: &str) {
    let fixture = Fixture::new("iptables", true);
    for family in ["iptables", "ip6tables"] {
        seed_unrelated_legacy_chain(&fixture, family);
    }
    let initial = fixture.sync(None);
    assert!(initial.status.success(), "{initial:?}");
    fixture.configure("nftables", true);
    fixture.clear_events();

    let failed = fixture.sync(Some(fault));
    assert_eq!(failed.status.code(), Some(1), "{fault}: {failed:?}");
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains(reason), "{fault}: {failed:?}");
    let events = fixture.events();
    assert!(
        events.ends_with(&["verify ip".into(), "verify ip6".into()]),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .all(|e| !e.starts_with("cleanup-legacy ") && !e.starts_with("destroy-set ")),
        "{events:?}"
    );
    assert_legacy_wiring(&fixture, "iptables", true);
    assert_legacy_wiring(&fixture, "ip6tables", true);
    assert_iptables_sets(&fixture, true);
    fixture.assert_saved_bans();
    assert_native_receipt(&fixture, true);

    fixture.clear_events();
    let retry = fixture.sync(None);
    assert!(retry.status.success(), "{retry:?}");
    let events = fixture.events();
    let first_cleanup = events
        .iter()
        .position(|event| event.starts_with("cleanup-legacy ") || event.starts_with("destroy-set "))
        .expect("old chains removed on retry");
    let before_cleanup = &events[..first_cleanup];
    assert!(before_cleanup.iter().any(|event| event == "verify ip"));
    assert!(before_cleanup.iter().any(|event| event == "verify ip6"));
    assert_legacy_wiring(&fixture, "iptables", false);
    assert_legacy_wiring(&fixture, "ip6tables", false);
    assert_iptables_sets(&fixture, false);
    fixture.assert_saved_bans();
    assert_native_receipt(&fixture, false);
    for (family, member) in [("ip", "203.0.113.0/24"), ("ip6", "2001:db8::/64")] {
        let batch = fixture.native_batch(family).expect("active native table");
        assert!(batch.contains(member), "{batch}");
        assert!(fixture.has_unrelated_table(family), "{family}");
    }
}

#[test]
fn migration_to_iptables_preserves_native_until_both_legacy_families_verify() {
    let fixture = Fixture::new("nftables", true);
    let initial = fixture.sync(None);
    assert!(initial.status.success(), "{initial:?}");
    let ipv4 = fixture.native_batch("ip").expect("active native IPv4");
    let ipv6 = fixture.native_batch("ip6").expect("active native IPv6");
    for family in ["iptables", "ip6tables"] {
        seed_unrelated_legacy_chain(&fixture, family);
    }
    fixture.configure("iptables", true);
    fixture.clear_events();

    let failed = fixture.sync(Some("verify-legacy-ip6"));
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("could not verify new Kidobo input wiring for backend handoff"),
        "{failed:?}"
    );
    assert!(fixture.events().iter().all(|e| !e.starts_with("delete ")));
    assert_native_state(&fixture, Some(&ipv4), Some(&ipv6));
    fixture.assert_saved_bans();
    assert_native_receipt(&fixture, true);

    fixture.clear_events();
    let retry = fixture.sync(None);
    assert!(retry.status.success(), "{retry:?}");
    let events = fixture.events();
    let first_delete = events
        .iter()
        .position(|event| event.starts_with("delete "))
        .expect("native tables removed on retry");
    // On retry wiring is already canonical. The handoff reads both completed legacy
    // families after wiring normalization and before the first native delete.
    assert!(
        events[..first_delete].ends_with(&["list-legacy ip".into(), "list-legacy ip6".into()]),
        "{events:?}"
    );
    assert_native_state(&fixture, None, None);
    assert_legacy_wiring(&fixture, "iptables", true);
    assert_legacy_wiring(&fixture, "ip6tables", true);
    assert_iptables_sets(&fixture, true);
    fixture.assert_saved_bans();
    assert!(
        !fixture
            .root
            .path()
            .join("kidobo-firewall-backend.json")
            .try_exists()
            .expect("inspect completed rollback receipt")
    );
}
