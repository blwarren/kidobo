#![cfg(unix)]

#[path = "support/validation_fixture.rs"]
mod validation_fixture;

use validation_fixture::{Fixture, assert_dependency_checks};

fn install<'a>(name: &'a str, version: &'a str) -> [&'a str; 8] {
    [
        "cargo",
        "install",
        "--config",
        ".cargo/config.toml",
        "--locked",
        name,
        "--version",
        version,
    ]
}

#[test]
fn setup_installs_only_the_requested_tools_and_leaves_hooks_alone() {
    let fixture = Fixture::new();
    let output = fixture.recipe("setup");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        fixture.commands(),
        [
            install("cargo-cooldown", "0.3.4"),
            install("cargo-deny", "0.19.0"),
            install("cargo-audit", "0.22.1"),
        ]
    );

    let fixture = Fixture::new();
    let output = fixture
        .command("just")
        .args(["setup", "coverage"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let commands = fixture.commands();
    assert_eq!(commands.len(), 2);
    assert_eq!(
        commands[0],
        ["rustup", "component", "add", "llvm-tools-preview"]
    );
    assert_eq!(commands[1], install("cargo-llvm-cov", "0.8.4"));

    let fixture = Fixture::new();
    let output = fixture
        .command("just")
        .args(["setup", "udeps"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fixture.commands(), [install("cargo-udeps", "0.1.60")]);
    assert_eq!(fixture.text("trace.bootstrap"), "");
}

#[test]
fn setup_rejects_unknown_components_and_propagates_installation_failure() {
    for args in [vec!["setup", "release"], vec!["setup", "coverage", "udeps"]] {
        let fixture = Fixture::new();
        let output = fixture.command("just").args(args).output().unwrap();
        assert!(!output.status.success());
        assert_eq!(fixture.text("trace"), "");
    }
    let fixture = Fixture::new();
    let output = fixture
        .command("just")
        .args(["setup", "udeps"])
        .env("CARGO_UDEPS_VERSION", "0.1.61")
        .env("VALIDATION_FAIL", "cargo:install")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fixture.commands(), [install("cargo-udeps", "0.1.61")]);
}

#[test]
fn udeps_uses_the_installed_tool_and_limits_bootstrap_to_the_audit() {
    let fixture = Fixture::new();
    let output = fixture
        .command("just")
        .args(["udeps", "audit"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let commands = fixture.commands();
    assert_eq!(commands.len(), 2);
    assert_eq!(
        commands[0],
        [
            "cargo",
            "udeps",
            "--locked",
            "--workspace",
            "--all-targets",
            "--all-features"
        ]
    );
    assert_eq!(commands[1], ["cargo", "audit"]);
    assert_eq!(fixture.text("trace.bootstrap"), "cargo udeps 1\n");
}

#[test]
fn update_refreshes_notices_before_checking_and_testing() {
    let fixture = Fixture::new();
    let output = fixture.recipe("update");
    assert!(output.status.success(), "{output:?}");
    let commands = fixture.commands();
    assert_eq!(commands[0], install("cargo-cooldown", "0.3.4"));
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
