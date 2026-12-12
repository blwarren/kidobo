use std::fs;

use super::native_firewall::{Fixture, assert_batch_entries};

fn dual_stack_fixture() -> Fixture {
    let fixture = Fixture::new("nftables", true);
    let output = fixture.sync(None);
    assert!(output.status.success(), "{output:?}");
    assert_ipv4_enforced(&fixture);
    assert_batch_entries(
        &fixture.native_batch("ip6").expect("active IPv6 table"),
        &["2001:db8::/64", "2002:c000:207::/48", "2002:cb00:7100::/40"],
    );
    fixture.clear_events();
    fixture
}

fn assert_ipv4_enforced(fixture: &Fixture) {
    let batch = fixture.native_batch("ip").expect("active IPv4 table");
    assert_batch_entries(&batch, &["203.0.113.0/24", "192.0.2.7"]);
    assert!(
        batch.contains("ip saddr @blocked_sources counter drop"),
        "{batch}"
    );
}

fn assert_unrelated_state_preserved(fixture: &Fixture) {
    assert!(fixture.has_unrelated_table("ip"));
    assert!(fixture.has_unrelated_table("ip6"));
    fixture.assert_saved_bans();
}

#[test]
fn disabling_native_ipv6_warns_on_failed_deletion_and_retries() {
    let fixture = dual_stack_fixture();
    let original_ipv6 = fixture.native_batch("ip6");
    fixture.configure("nftables", false);
    let output = fixture.sync(Some("delete-ip6"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{output:?}");
    assert!(
        stderr.contains("disabled IPv6 firewall cleanup failed softly"),
        "{stderr}"
    );
    assert!(
        stderr.contains("injected nft delete failure for ip6"),
        "{stderr}"
    );
    assert_eq!(fixture.native_batch("ip6"), original_ipv6);
    assert_ipv4_enforced(&fixture);
    assert_unrelated_state_preserved(&fixture);

    fixture.clear_events();
    let retry = fixture.sync(None);
    assert!(retry.status.success(), "{retry:?}");
    assert_eq!(fixture.events(), ["verify ip", "apply ip", "delete ip6"]);
    assert!(fixture.native_batch("ip6").is_none());
    assert_ipv4_enforced(&fixture);
    assert_unrelated_state_preserved(&fixture);
}

#[test]
fn wrong_family_ipset_survives_disabled_ipv6_cleanup_and_full_flush() {
    let fixture = Fixture::new("iptables", false);
    let unrelated = fixture.root.path().join("firewall/set-kidobo-v6");
    fs::write(&unrelated, "inet\n").expect("unrelated IPv4 set");
    let output = fixture.sync(None);
    assert!(output.status.success(), "{output:?}");
    assert!(unrelated.is_file());
    assert!(String::from_utf8_lossy(&output.stderr).contains("kidobo-v6"));
    let flush = fixture.run(&["flush", "--yes"], None);
    assert_eq!(flush.status.code(), Some(1), "{flush:?}");
    assert!(unrelated.is_file());
    assert!(!fixture.root.path().join("firewall/set-kidobo").exists());
    assert!(
        !fixture
            .events()
            .iter()
            .any(|event| event == "destroy-set kidobo-v6")
    );
}

#[test]
fn partial_native_flush_preserves_receipt_and_finishes_on_retry() {
    let fixture = dual_stack_fixture();
    let receipt = fixture.root.path().join("kidobo-firewall-backend.json");
    assert!(receipt.is_file(), "native sync should establish a receipt");
    let remote = fixture.root.path().join("cache/remote");
    fs::write(remote.join("cached.iplist"), "198.51.100.0/24\n").expect("seed cache");
    let output = fixture.run(&["flush", "--yes"], Some("delete-ip"));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("injected nft delete failure for ip"),
        "{stderr}"
    );
    assert!(
        receipt.is_file(),
        "partial flush must retain the native receipt"
    );
    assert!(fixture.native_batch("ip6").is_none());
    assert_ipv4_enforced(&fixture);
    assert_eq!(fs::read_dir(&remote).expect("remote cache").count(), 0);
    assert_unrelated_state_preserved(&fixture);

    let retry = fixture.run(&["flush", "--yes"], None);
    assert!(retry.status.success(), "{retry:?}");
    assert!(!receipt.try_exists().expect("inspect receipt"));
    assert!(fixture.native_batch("ip").is_none());
    assert!(fixture.native_batch("ip6").is_none());
    assert_unrelated_state_preserved(&fixture);
}
