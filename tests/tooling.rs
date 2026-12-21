#![cfg(unix)]

#[path = "support/validation_fixture.rs"]
mod validation_fixture;

use validation_fixture::{Fixture, assert_dependency_checks};

#[test]
fn update_refreshes_notices_before_checking_and_testing() {
    let fixture = Fixture::new();
    let output = fixture.recipe("update");
    assert!(output.status.success(), "{output:?}");
    let commands = fixture.commands();
    assert_eq!(commands[1][..3], ["cargo", "cooldown", "update"]);
    assert_eq!(commands[3], ["python3", "scripts/licenses.py", "--refresh"]);
    assert_dependency_checks(&commands[4..6]);
    assert_eq!(commands[6][..2], ["cargo", "test"]);
}

#[test]
fn update_stops_before_tests_when_notice_refresh_fails() {
    let fixture = Fixture::new();
    let output = fixture
        .command("just")
        .arg("update")
        .env("VALIDATION_FAIL", "python3")
        .output()
        .expect("run guarded update with fake tools");
    assert!(!output.status.success(), "{output:?}");
    let commands = fixture.commands();
    assert_eq!(commands.len(), 4);
    assert_eq!(commands[0][..2], ["cargo", "install"]);
    assert_eq!(commands[1][..3], ["cargo", "cooldown", "update"]);
    assert_eq!(commands[2][..2], ["cargo", "deny"]);
    assert_eq!(commands[3], ["python3", "scripts/licenses.py", "--refresh"]);
}

#[test]
fn developer_lint_propagates_shellcheck_failure() {
    let fixture = Fixture::new();
    let output = fixture
        .command("just")
        .arg("lint")
        .env("VALIDATION_FAIL", "shellcheck")
        .output()
        .expect("run developer lint with failing ShellCheck");
    assert!(!output.status.success(), "{output:?}");
    let commands = fixture.commands();
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0][..2], ["cargo", "clippy"]);
    assert_eq!(commands[1][0], "shellcheck");
}
