use std::fs;

use kidobo_adapters::limited_io::read_to_string_with_limit;

use super::native_firewall::Fixture;

fn seed_unrelated_legacy_chain(fixture: &Fixture, family: &str) {
    let chain = fixture.iptables_path(family, "UNRELATED");
    fs::write(chain, "-A UNRELATED -j RETURN\n").expect("seed unrelated legacy chain");
}

fn assert_legacy_wiring(fixture: &Fixture, family: &str, present: bool) {
    assert_legacy_wiring_for_set(fixture, family, present.then_some("kidobo"));
}

fn assert_legacy_wiring_for_set(fixture: &Fixture, family: &str, set: Option<&str>) {
    let managed = fixture.iptables_path(family, "kidobo-input");
    let input = read_to_string_with_limit(&fixture.iptables_path(family, "INPUT"), 64 * 1024)
        .expect("read INPUT");
    assert_eq!(managed.exists(), set.is_some(), "{family}");
    assert_eq!(input.contains("-A INPUT -j kidobo-input\n"), set.is_some());
    if let Some(set) = set {
        let rules = read_to_string_with_limit(&managed, 64 * 1024).expect("read managed chain");
        assert!(rules.contains("--ctdir REPLY"), "{rules}");
        assert!(rules.contains(&format!("--match-set {set} src")), "{rules}");
    }
    assert_eq!(
        read_to_string_with_limit(&fixture.iptables_path(family, "UNRELATED"), 64 * 1024)
            .expect("read unrelated chain"),
        "-A UNRELATED -j RETURN\n"
    );
}

fn assert_iptables_sets(fixture: &Fixture, present: bool) {
    assert_named_iptables_sets(fixture, "kidobo", present);
}

fn assert_named_iptables_sets(fixture: &Fixture, name: &str, present: bool) {
    for (name, member) in [
        (name.to_owned(), "203.0.113.0/24"),
        (format!("{name}-v6"), "2001:db8::/64"),
    ] {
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

fn seed_legacy_wiring(fixture: &Fixture, tool: &str, set: &str, family: &str) {
    seed_unrelated_legacy_chain(fixture, tool);
    fs::write(
        fixture.iptables_path(tool, "INPUT"),
        "-A INPUT -j kidobo-input\n",
    )
    .expect("restore old input jump");
    fs::write(
        fixture.iptables_path(tool, "kidobo-input"),
        format!("-A kidobo-input -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN\n-A kidobo-input -m set --match-set {set} src -j DROP\n"),
    )
    .expect("restore old managed rules");
    fs::write(
        fixture.root.path().join(format!("firewall/set-{set}")),
        format!("{family}\n"),
    )
    .expect("restore old set");
}

fn assert_native_receipt(fixture: &Fixture, pending: bool) {
    let receipt = native_receipt(fixture);
    assert_eq!(receipt["version"], 2);
    assert_eq!(receipt["native"], true);
    assert_eq!(receipt["pending"], pending);
}

fn native_receipt(fixture: &Fixture) -> serde_json::Value {
    let path = fixture.root.path().join("kidobo-firewall-backend.json");
    let contents = read_to_string_with_limit(&path, 64 * 1024).expect("read receipt");
    serde_json::from_str(&contents).expect("parse receipt")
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
                let repeat = fixture.sync(None);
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
    fixture.clear_events();
    let failed = fixture.sync(Some("discover-ip"));
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert!(fixture.batch_events().is_empty(), "{:?}", fixture.events());
    assert_native_receipt(&fixture, false);
}

#[test]
fn reversing_to_iptables_with_invalid_sources_leaves_no_new_sets() {
    let fixture = Fixture::new("nftables", true);
    assert!(fixture.sync(None).status.success());
    let ipv4 = fixture.native_batch("ip");
    let ipv6 = fixture.native_batch("ip6");
    fixture.configure("iptables", true);
    fs::write(fixture.root.path().join("data/blocklist.txt"), "invalid\n").expect("bad source");
    fixture.clear_events();
    let failed = fixture.sync(None);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_iptables_sets(&fixture, false);
    assert!(
        !fixture
            .events()
            .iter()
            .any(|event| event.starts_with("create-set "))
    );
    assert_native_receipt(&fixture, true);
    assert_native_state(&fixture, ipv4.as_deref(), ipv6.as_deref());
}

#[test]
fn reversing_an_early_iptables_failure_cleans_only_the_set_created_by_the_switch() {
    for (preexisting, flush) in [(false, false), (false, true), (true, false), (true, true)] {
        let fixture = Fixture::new("nftables", true);
        assert!(fixture.sync(None).status.success());
        let ipv4 = fixture.root.path().join("firewall/set-kidobo");
        let ipv6 = fixture.root.path().join("firewall/set-kidobo-v6");
        if preexisting {
            fs::write(&ipv4, "inet\n").expect("seed unreferenced destination set");
        }

        fixture.configure("iptables", true);
        let failed = fixture.sync(Some("create-set-kidobo-v6"));
        assert_eq!(failed.status.code(), Some(1), "{failed:?}");
        assert!(
            String::from_utf8_lossy(&failed.stderr).contains("injected ipset creation failure")
        );
        let receipt = native_receipt(&fixture);
        assert_eq!(receipt["pending"], true);
        if preexisting {
            assert_eq!(receipt["version"], 2);
            assert!(receipt["created_sets"].is_null());
        } else {
            assert_eq!(receipt["version"], 3);
            assert_eq!(
                receipt["created_sets"],
                serde_json::json!([{"name":"kidobo","set_type":"hash:net","ipv6":false}])
            );
        }
        assert!(ipv4.is_file());
        assert!(!ipv6.exists());

        fixture.configure("nftables", true);
        let output = if flush {
            fixture.run(&["flush", "--yes"], None)
        } else {
            fixture.sync(None)
        };
        assert!(output.status.success(), "{output:?}");
        assert_eq!(ipv4.exists(), preexisting);
        if preexisting {
            assert_eq!(
                read_to_string_with_limit(&ipv4, 16).expect("preexisting set"),
                "inet\n"
            );
        }
        assert!(!ipv6.exists());
        if flush {
            assert!(
                !fixture
                    .root
                    .path()
                    .join("kidobo-firewall-backend.json")
                    .exists()
            );
            assert_native_state(&fixture, None, None);
        } else {
            assert_native_receipt(&fixture, false);
        }
        fixture.assert_saved_bans();
    }
}

#[test]
fn iptables_flush_after_a_failed_activation_preserves_preexisting_unreferenced_sets() {
    let fixture = Fixture::new("nftables", true);
    let initial = fixture.sync(None);
    assert!(initial.status.success(), "{initial:?}");
    let ipv4 = fixture.root.path().join("firewall/set-kidobo");
    let ipv6 = fixture.root.path().join("firewall/set-kidobo-v6");
    fs::write(&ipv6, "inet6\n").expect("seed preexisting IPv6 destination");

    fixture.configure("iptables", true);
    let failed = fixture.sync(Some("restore-set-kidobo-v6"));
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert!(String::from_utf8_lossy(&failed.stderr).contains("injected ipset restore failure"));
    let receipt = native_receipt(&fixture);
    assert_eq!(receipt["pending"], true);
    assert_eq!(
        receipt["created_sets"],
        serde_json::json!([{"name":"kidobo","set_type":"hash:net","ipv6":false}])
    );
    assert!(ipv4.exists());
    assert!(ipv6.exists());

    // The pending receipt, not a later config edit, identifies what was created.
    fs::write(
        fixture.root.path().join("config/config.toml"),
        "[ipset]\nset_name = 'changed'\nset_type = 'hash:ip'\n",
    )
    .expect("change destination configuration");
    let flush = fixture.run(&["flush", "--yes"], None);
    assert!(flush.status.success(), "{flush:?}");
    assert_native_state(&fixture, None, None);
    assert!(!ipv4.exists());
    assert_eq!(
        read_to_string_with_limit(&ipv6, 16).expect("preexisting set"),
        "inet6\n"
    );
    assert!(
        !fixture
            .root
            .path()
            .join("kidobo-firewall-backend.json")
            .exists()
    );
    fixture.assert_saved_bans();
}

#[test]
fn completed_native_receipt_does_not_hide_restored_rules_from_sync_or_flush() {
    for flush in [false, true] {
        let fixture = Fixture::new("nftables", true);
        let initial = fixture.sync(None);
        assert!(initial.status.success(), "{initial:?}");
        let receipt = fixture.root.path().join("kidobo-firewall-backend.json");
        let completed_v2 = r#"{"version":2,"native":true,"pending":false,"legacy":[]}"#;
        fs::write(&receipt, completed_v2).expect("seed completed v2 receipt");
        seed_legacy_wiring(&fixture, "iptables-nft", "restored-v4", "inet");
        seed_legacy_wiring(&fixture, "ip6tables-legacy", "restored-v6", "inet6");
        fs::write(fixture.root.path().join("ip6_tables_names"), "filter\n")
            .expect("restore legacy filter");

        let before = (fixture.native_batch("ip"), fixture.native_batch("ip6"));
        if flush {
            fixture.clear_events();
            let missing = fixture.run(&["flush", "--preflight"], Some("missing-ip6tables-legacy"));
            assert_eq!(missing.status.code(), Some(1), "{missing:?}");
            assert!(
                String::from_utf8_lossy(&missing.stderr).contains("ip6tables-legacy unavailable")
            );
            let preflight = fixture.run(&["flush", "--preflight"], None);
            assert!(preflight.status.success(), "{preflight:?}");
            let events = fixture.events();
            assert!(
                events
                    .iter()
                    .any(|event| event == "list-legacy ip iptables-nft")
            );
            assert!(
                events
                    .iter()
                    .any(|event| event == "list-legacy ip6 ip6tables-legacy")
            );
            assert_eq!(
                read_to_string_with_limit(&receipt, 1024).expect("unchanged receipt"),
                completed_v2
            );
            assert_native_state(&fixture, before.0.as_deref(), before.1.as_deref());
            assert_legacy_wiring_for_set(&fixture, "iptables-nft", Some("restored-v4"));
            assert_legacy_wiring_for_set(&fixture, "ip6tables-legacy", Some("restored-v6"));
        }
        let args: &[&str] = if flush {
            &["flush", "--yes"]
        } else {
            &["sync"]
        };
        let failed = fixture.run(args, Some("cleanup-nft-ip"));
        assert_eq!(failed.status.code(), Some(1), "{failed:?}");
        assert!(String::from_utf8_lossy(&failed.stderr).contains("injected nft cleanup failure"));
        assert_native_receipt(&fixture, true);
        assert_legacy_wiring_for_set(&fixture, "iptables-nft", Some("restored-v4"));
        assert_legacy_wiring_for_set(&fixture, "ip6tables-legacy", None);
        assert!(
            fixture
                .root
                .path()
                .join("firewall/set-restored-v4")
                .is_file()
        );
        assert!(
            !fixture
                .root
                .path()
                .join("firewall/set-restored-v6")
                .exists()
        );

        let retry = fixture.run(args, None);
        assert!(retry.status.success(), "{retry:?}");
        assert_legacy_wiring_for_set(&fixture, "iptables-nft", None);
        assert_legacy_wiring_for_set(&fixture, "ip6tables-legacy", None);
        assert!(
            !fixture
                .root
                .path()
                .join("firewall/set-restored-v4")
                .exists()
        );
        if flush {
            assert!(!receipt.exists());
            assert_native_state(&fixture, None, None);
        } else {
            assert_native_receipt(&fixture, false);
            for family in ["ip", "ip6"] {
                assert!(fixture.native_batch(family).is_some());
                assert!(fixture.has_unrelated_table(family));
            }
        }
        fixture.assert_saved_bans();
    }
}

#[test]
fn ordinary_alias_changes_reconcile_both_variants_without_native_receipts() {
    for (start_legacy, rename, flush) in [
        (false, true, false),
        (true, false, false),
        (true, true, true),
        (false, false, true),
    ] {
        let fixture = Fixture::new("iptables", true);
        let variants = if start_legacy {
            fixture.use_legacy_aliases();
            ["legacy", "nft"]
        } else {
            ["nft", "legacy"]
        };
        for variant in variants {
            for family in ["iptables", "ip6tables"] {
                let tool = format!("{family}-{variant}");
                seed_unrelated_legacy_chain(&fixture, &tool);
                fs::write(fixture.iptables_path(&tool, "INPUT"), "").expect("empty INPUT");
            }
        }
        let initial = fixture.sync(None);
        assert!(initial.status.success(), "{initial:?}");
        if start_legacy {
            fixture.use_nft_aliases();
        } else {
            fixture.use_legacy_aliases();
        }
        let name = if rename { "updated" } else { "kidobo" };
        fixture.configure_set("iptables", true, name);
        let result = if flush {
            fixture.run(&["flush", "--yes"], None)
        } else {
            fixture.sync(None)
        };
        assert!(result.status.success(), "{result:?}");
        for (tool, suffix) in [("iptables", ""), ("ip6tables", "-v6")] {
            assert_legacy_wiring_for_set(&fixture, &format!("{tool}-{}", variants[0]), None);
            let set = format!("{name}{suffix}");
            assert_legacy_wiring_for_set(
                &fixture,
                &format!("{tool}-{}", variants[1]),
                (!flush).then_some(&set),
            );
        }
        assert_named_iptables_sets(&fixture, "kidobo", !rename && !flush);
        if rename {
            assert_named_iptables_sets(&fixture, name, !flush);
        }
        if !flush {
            let cleanup = fixture.run(&["flush", "--yes"], None);
            assert!(cleanup.status.success(), "{cleanup:?}");
            assert_named_iptables_sets(&fixture, name, false);
        }
        fixture.assert_saved_bans();
    }
}

#[test]
fn ordinary_flush_preserves_configured_type_checks_after_an_alias_change() {
    let fixture = Fixture::new("iptables", false);
    assert!(fixture.sync(None).status.success());
    fixture.use_legacy_aliases();
    fs::write(
        fixture.root.path().join("config/config.toml"),
        "[ipset]\nset_name='kidobo'\nset_type='hash:ip'\nenable_ipv6=false\n",
    )
    .expect("incompatible configured set type");
    let result = fixture.run(&["flush", "--yes"], None);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("hash:ip"),
        "{result:?}"
    );
    let set = fixture.root.path().join("firewall/set-kidobo");
    assert!(set.exists());
    fixture.configure("iptables", false);
    let retry = fixture.run(&["flush", "--yes"], None);
    assert!(retry.status.success(), "{retry:?}");
    assert!(!set.exists());
}

#[test]
fn ordinary_alias_changes_retire_disabled_ipv6_with_retryable_warnings() {
    let fixture = Fixture::new("iptables", true);
    seed_unrelated_legacy_chain(&fixture, "ip6tables-nft");
    assert!(fixture.sync(None).status.success());
    fixture.use_legacy_aliases();
    fixture.configure_set("iptables", false, "updated");
    for fault in [
        "missing-ip6tables-nft",
        "destroy-set-kidobo-v6",
        "destroy-set-kidobo-v6",
    ] {
        let failed = fixture.sync(Some(fault));
        assert!(failed.status.success(), "{failed:?}");
        assert!(
            String::from_utf8_lossy(&failed.stderr).contains("disabled IPv6"),
            "{failed:?}"
        );
        assert!(fixture.root.path().join("firewall/set-kidobo-v6").is_file());
    }
    let retry = fixture.sync(None);
    assert!(retry.status.success(), "{retry:?}");
    assert_legacy_wiring_for_set(&fixture, "ip6tables-nft", None);
    assert_iptables_sets(&fixture, false);
    assert!(fixture.root.path().join("firewall/set-updated").is_file());
    assert!(
        !fixture
            .root
            .path()
            .join("kidobo-firewall-backend.json")
            .exists()
    );
}

#[test]
fn ordinary_alias_cleanup_retries_preserve_old_sets_and_verify_both_families() {
    let fixture = Fixture::new("iptables", true);
    seed_unrelated_legacy_chain(&fixture, "iptables-nft");
    seed_unrelated_legacy_chain(&fixture, "ip6tables-nft");
    assert!(fixture.sync(None).status.success());
    fixture.use_legacy_aliases();
    fs::write(fixture.root.path().join("firewall/alias-ip6"), "nft\n").expect("keep IPv6");
    fixture.configure_set("iptables", true, "updated");
    for args in [
        &["sync"][..],
        &["flush", "--preflight"],
        &["flush", "--yes"],
    ] {
        let missing = fixture.run(args, Some("missing-iptables-nft"));
        assert_eq!(missing.status.code(), Some(1), "{missing:?}");
        assert!(String::from_utf8_lossy(&missing.stderr).contains("iptables-nft"));
        assert_legacy_wiring(&fixture, "iptables-nft", true);
        assert_named_iptables_sets(&fixture, "updated", false);
    }
    let failed = fixture.sync(Some("verify-renamed-ip6"));
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert!(
        String::from_utf8_lossy(&failed.stderr)
            .contains("could not verify new Kidobo input wiring"),
        "{failed:?}"
    );
    assert_legacy_wiring(&fixture, "iptables-nft", true);
    assert_iptables_sets(&fixture, true);
    let busy = fixture.sync(Some("destroy-set-kidobo"));
    assert_eq!(busy.status.code(), Some(1), "{busy:?}");
    assert_legacy_wiring(&fixture, "iptables-nft", false);
    assert_eq!(native_receipt(&fixture)["pending"], true);
    let retry = fixture.sync(None);
    assert!(retry.status.success(), "{retry:?}");
    assert_iptables_sets(&fixture, false);
    assert_named_iptables_sets(&fixture, "updated", true);
    assert_legacy_wiring_for_set(&fixture, "ip6tables-nft", Some("updated-v6"));
}

#[test]
fn reversing_with_changed_iptables_aliases_and_set_names_cleans_saved_residue() {
    for flush in [false, true] {
        let fixture = Fixture::new("iptables", true);
        fixture.use_legacy_aliases();
        fixture.configure_set("iptables", true, "old-set");
        for tool in [
            "iptables-legacy",
            "ip6tables-legacy",
            "iptables-nft",
            "ip6tables-nft",
        ] {
            seed_unrelated_legacy_chain(&fixture, tool);
            fs::write(fixture.iptables_path(tool, "INPUT"), "").expect("seed input chain");
        }
        let initial = fixture.sync(None);
        assert!(initial.status.success(), "{initial:?}");
        assert_named_iptables_sets(&fixture, "old-set", true);

        fixture.configure("nftables", true);
        fixture.clear_events();
        let failed = fixture.sync(Some("verify-native-ip6"));
        assert_eq!(failed.status.code(), Some(1), "{failed:?}");
        assert_native_receipt(&fixture, true);
        assert_legacy_wiring_for_set(&fixture, "iptables-legacy", Some("old-set"));
        assert_legacy_wiring_for_set(&fixture, "ip6tables-legacy", Some("old-set-v6"));

        fixture.use_nft_aliases();
        fixture.configure_set("iptables", true, "new-set");
        let result = if flush {
            let busy = fixture.run(&["flush", "--yes"], Some("destroy-set-old-set"));
            assert_eq!(busy.status.code(), Some(1), "{busy:?}");
            assert!(
                String::from_utf8_lossy(&busy.stderr)
                    .contains("injected ipset destruction failure")
            );
            assert_native_receipt(&fixture, true);
            assert_legacy_wiring_for_set(&fixture, "iptables-legacy", None);
            assert!(fixture.root.path().join("firewall/set-old-set").exists());
            assert!(!fixture.root.path().join("firewall/set-old-set-v6").exists());
            fixture.run(&["flush", "--yes"], None)
        } else {
            let unknown = fixture.sync(Some("unknown-variant-ip6tables"));
            assert_eq!(unknown.status.code(), Some(1), "{unknown:?}");
            assert!(
                String::from_utf8_lossy(&unknown.stderr)
                    .contains("cannot identify the selected ip6tables variant")
            );
            assert_native_receipt(&fixture, true);
            assert_named_iptables_sets(&fixture, "old-set", true);
            assert_named_iptables_sets(&fixture, "new-set", false);
            fixture.sync(None)
        };
        assert!(result.status.success(), "{result:?}");
        assert_native_state(&fixture, None, None);
        assert_legacy_wiring_for_set(&fixture, "iptables-legacy", None);
        assert_legacy_wiring_for_set(&fixture, "ip6tables-legacy", None);
        assert_legacy_wiring_for_set(&fixture, "iptables-nft", (!flush).then_some("new-set"));
        assert_legacy_wiring_for_set(&fixture, "ip6tables-nft", (!flush).then_some("new-set-v6"));
        assert_named_iptables_sets(&fixture, "old-set", false);
        assert_named_iptables_sets(&fixture, "new-set", !flush);
        assert!(
            !fixture
                .root
                .path()
                .join("kidobo-firewall-backend.json")
                .exists()
        );
        fixture.assert_saved_bans();
    }
}

#[test]
fn retrying_a_reversed_switch_recognizes_its_own_renamed_set_references() {
    let fixture = Fixture::new("iptables", true);
    fixture.configure_set("iptables", true, "old-set");
    for tool in ["iptables-nft", "ip6tables-nft"] {
        seed_unrelated_legacy_chain(&fixture, tool);
    }
    let initial = fixture.sync(None);
    assert!(initial.status.success(), "{initial:?}");

    fixture.configure("nftables", true);
    fixture.clear_events();
    let failed = fixture.sync(Some("verify-native-ip6"));
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_native_receipt(&fixture, true);

    fixture.configure_set("iptables", true, "new-set");
    let rollback = fixture.sync(Some("delete-ip"));
    assert_eq!(rollback.status.code(), Some(1), "{rollback:?}");
    assert!(String::from_utf8_lossy(&rollback.stderr).contains("injected nft delete failure"));
    assert_eq!(native_receipt(&fixture)["pending"], true);
    assert_legacy_wiring_for_set(&fixture, "iptables-nft", Some("new-set"));
    assert_legacy_wiring_for_set(&fixture, "ip6tables-nft", Some("new-set-v6"));
    assert_named_iptables_sets(&fixture, "new-set", true);
    assert!(fixture.native_batch("ip").is_some());

    let retry = fixture.sync(None);
    assert!(retry.status.success(), "{retry:?}");
    assert_native_state(&fixture, None, None);
    assert_legacy_wiring_for_set(&fixture, "iptables-nft", Some("new-set"));
    assert_legacy_wiring_for_set(&fixture, "ip6tables-nft", Some("new-set-v6"));
    assert_named_iptables_sets(&fixture, "new-set", true);
    assert_named_iptables_sets(&fixture, "old-set", false);
    assert!(
        !fixture
            .root
            .path()
            .join("kidobo-firewall-backend.json")
            .exists()
    );
    fixture.assert_saved_bans();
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
                assert_legacy_wiring_for_set(&fixture, "ip6tables", Some("kidobo-v6"));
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
    assert_legacy_wiring_for_set(&fixture, "ip6tables", Some("kidobo-v6"));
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
    for fault in [
        "verify-legacy-ip6",
        "verify-shadowed-jump-ip6",
        "verify-residual-stage-ip6",
    ] {
        assert_iptables_migration_retry(fault);
    }
}

fn assert_iptables_migration_retry(fault: &str) {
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

    let failed = fixture.sync(Some(fault));
    assert_eq!(failed.status.code(), Some(1), "{fault}: {failed:?}");
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("could not verify new Kidobo input wiring for backend handoff"),
        "{fault}: {failed:?}"
    );
    assert!(fixture.events().iter().all(|e| !e.starts_with("delete ")));
    assert_native_state(&fixture, Some(&ipv4), Some(&ipv6));
    fixture.assert_saved_bans();
    let receipt = native_receipt(&fixture);
    assert_eq!(receipt["version"], 3);
    assert_eq!(receipt["native"], true);
    assert_eq!(receipt["pending"], true);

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
        events[..first_delete]
            .iter()
            .filter(|event| event.starts_with("list-legacy "))
            .map(String::as_str)
            .collect::<Vec<_>>()
            .ends_with(&["list-legacy ip iptables", "list-legacy ip6 ip6tables"]),
        "{events:?}"
    );
    assert_native_state(&fixture, None, None);
    assert_legacy_wiring(&fixture, "iptables", true);
    assert_legacy_wiring_for_set(&fixture, "ip6tables", Some("kidobo-v6"));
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
