#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

fn resolver_fixture() -> TempDir {
    let root = TempDir::new().expect("fixture");
    for directory in ["config", "data", "bin"] {
        fs::create_dir(root.path().join(directory)).expect("fixture directory");
    }
    fs::write(root.path().join("data/blocklist.txt"), "").expect("blocklist");
    for tool in ["sudo", "ipset", "iptables", "ip6tables"] {
        let path = root.path().join("bin").join(tool);
        fs::write(&path, "#!/bin/sh\nexit 0\n").expect("fake tool");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("permissions");
    }
    root
}

fn isolated_command(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kidobo"));
    command
        .env_clear()
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|value| ("LLVM_PROFILE_FILE", value)))
        .env("KIDOBO_ROOT", root)
        .env("PATH", root.join("bin"));
    command
}

fn doctor_report(root: &Path, status: i32) -> serde_json::Value {
    let output = isolated_command(root)
        .args(["doctor", "--format", "json"])
        .output()
        .expect("doctor");
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("doctor JSON")
}

fn check<'a>(report: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["name"] == name)
        .expect("check")
}

#[test]
fn missing_bgpq4_fails_only_when_it_is_the_sole_provider() {
    let temp = resolver_fixture();
    let root = temp.path();
    for (settings, status) in [
        ("", 0),
        ("providers = ['ripe']", 0),
        ("providers = ['bgpq4', 'ripe']", 0),
        ("providers = ['bgpq4']", 1),
    ] {
        fs::write(
            root.join("config/config.toml"),
            format!("[ipset]\nset_name='kidobo'\n[asn]\n{settings}\n"),
        )
        .expect("config");
        let report = doctor_report(root, status);
        assert_eq!(
            check(&report, "binary_bgpq4")["status"],
            if status == 1 { "FAIL" } else { "SKIP" }
        );
        assert_eq!(check(&report, "asn_usage_history")["status"], "SKIP");
        assert!(!root.join("cache").exists());
    }
}

#[test]
fn doctor_records_missing_bgpq4_as_failed_attempt_without_a_subprocess() {
    let temp = resolver_fixture();
    let root = temp.path();
    fs::write(
        root.join("config/config.toml"),
        "[ipset]\nset_name='kidobo'\n[asn]\nproviders = ['bgpq4']\n",
    )
    .expect("config");
    let output = isolated_command(root)
        .args(["ban", "--asn", "64496", "--no-apply"])
        .output()
        .expect("ban");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to spawn command `bgpq4"));

    let report = doctor_report(root, 1);
    assert_eq!(check(&report, "binary_bgpq4")["status"], "FAIL");
    let resolver = check(&report, "asn_usage_bgpq4");
    assert_eq!(resolver["status"], "OK");
    let detail = resolver["detail"].as_str().expect("usage summary");
    assert!(
        detail.contains("Last 30 days subprocesses 0, attempts 1, failures 1"),
        "{detail}"
    );
}

#[test]
fn doctor_reports_successful_and_failed_attempts_without_changing_history() {
    let temp = resolver_fixture();
    let root = temp.path();
    let usage = root.join("cache/asn/usage.json");
    let bgpq4 = root.join("bin/bgpq4");
    fs::write(
        root.join("config/config.toml"),
        "[ipset]\nset_name='kidobo'\n[asn]\nproviders = ['bgpq4']\n",
    )
    .expect("config");
    for (asn, script, status) in [
        (
            "64496",
            "#!/bin/sh\nif [ \"$1\" = '-4' ]; then echo '192.0.2.0/24'; fi\n",
            0,
        ),
        ("64497", "#!/bin/sh\nexit 1\n", 1),
    ] {
        fs::write(&bgpq4, script).expect("fake resolver");
        fs::set_permissions(&bgpq4, fs::Permissions::from_mode(0o755)).expect("permissions");
        let output = isolated_command(root)
            .args(["ban", "--asn", asn, "--no-apply"])
            .output()
            .expect("ban");
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("ASN provider=bgpq4 attempts=1"));
    }
    let before =
        kidobo_adapters::limited_io::read_bytes_with_limit(&usage, 65_536).expect("history");
    let report = doctor_report(root, 0);
    let resolver = check(&report, "asn_usage_bgpq4");
    assert_eq!(resolver["status"], "OK");
    let detail = resolver["detail"].as_str().expect("usage summary");
    assert!(detail.contains("Today (UTC)"), "{detail}");
    assert!(
        detail.contains("Last 30 days subprocesses 3, attempts 2, failures 1"),
        "{detail}"
    );
    let human = isolated_command(root)
        .args(["doctor", "--format", "human"])
        .output()
        .expect("human report");
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("ASN resolver usage"));
    assert_eq!(
        kidobo_adapters::limited_io::read_bytes_with_limit(&usage, 65_536).expect("history"),
        before
    );

    fs::write(&usage, "invalid").expect("bad history");
    let report = doctor_report(root, 0);
    let history = check(&report, "asn_usage_history");
    assert_eq!(history["status"], "SKIP");
    assert!(
        history["detail"]
            .as_str()
            .expect("diagnostic")
            .contains("malformed ASN usage history")
    );
    assert_eq!(
        kidobo_adapters::limited_io::read_bytes_with_limit(&usage, 65_536).expect("unchanged"),
        b"invalid"
    );
}

fn assert_doctor_redacts_configuration_error(arguments: &[&str], json_output: bool, scheme: &str) {
    let config = format!(
        "[ipset]\nset_name='kidobo'\n[remote]\nurls=['{scheme}://reviewuser:reviewpass@feed.example/list?token=reviewquery#reviewfragment'] INVALID\n"
    );
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("root");
    let bin = temp.path().join("empty-bin");
    fs::create_dir_all(&bin).expect("empty command path");
    for directory in ["config", "data"] {
        fs::create_dir_all(root.join(directory)).expect("fixture directory");
    }
    let sources = [
        ("config/config.toml", config.as_str()),
        ("data/blocklist.txt", "203.0.113.7\n"),
        ("data/temporary-bans.toml", "version = 1\n"),
    ];
    for (path, contents) in sources {
        fs::write(root.join(path), contents).expect("saved source fixture");
    }

    let output = Command::new(env!("CARGO_BIN_EXE_kidobo"))
        .args(arguments)
        .env_clear()
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|value| ("LLVM_PROFILE_FILE", value)))
        .env("KIDOBO_ROOT", &root)
        .env("PATH", &bin)
        .output()
        .expect("doctor with no available system commands");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
    let unwrapped = stdout.split_whitespace().collect::<String>();
    for secret in ["reviewuser", "reviewpass", "reviewquery", "reviewfragment"] {
        assert!(!unwrapped.contains(secret), "stdout exposed {secret}");
        assert!(!stderr.contains(secret), "stderr exposed {secret}");
    }

    if json_output {
        let report: serde_json::Value = serde_json::from_str(&stdout).expect("doctor JSON");
        assert_eq!(report.as_object().expect("report object").len(), 2);
        assert_eq!(report["overall"], "FAIL");
        let checks = report["checks"].as_array().expect("checks array");
        for check in checks {
            assert_eq!(check.as_object().expect("check object").len(), 3);
            assert!(check["name"].is_string());
            assert!(check["status"].is_string());
            assert!(check["detail"].is_string());
        }
        let failed_config = checks
            .iter()
            .find(|check| check["name"] == "config_parse")
            .expect("configuration check");
        assert_eq!(failed_config["status"], "FAIL");
        let detail = failed_config["detail"].as_str().expect("failure detail");
        assert!(detail.contains("TOML parse error at line 4"));
        assert!(detail.contains("unexpected key or value"));
        assert!(detail.contains("https://REDACTED@feed.example/list?REDACTED#REDACTED"));
    } else {
        assert!(unwrapped.contains("[FAIL]configparse"));
        assert!(unwrapped.contains("TOMLparseerroratline4"));
        assert!(unwrapped.contains("unexpectedkeyorvalue"));
        assert!(unwrapped.contains("https://REDACTED@feed.example/list?REDACTED#REDACTED"));
    }
    for (path, contents) in sources {
        assert_eq!(
            kidobo_adapters::limited_io::read_to_string_with_limit(&root.join(path), 65_536)
                .expect("saved source remains readable"),
            contents
        );
    }
    assert!(!root.join("cache").exists());
    assert!(!root.join("systemd").exists());
}

#[test]
fn doctor_explicit_json_redacts_configuration_errors() {
    for scheme in ["https", "ht\ttps"] {
        assert_doctor_redacts_configuration_error(&["doctor", "--format", "json"], true, scheme);
    }
}

#[test]
fn doctor_redirected_default_redacts_configuration_errors() {
    for scheme in ["https", "ht\ttps"] {
        assert_doctor_redacts_configuration_error(&["doctor"], true, scheme);
    }
}

#[test]
fn doctor_human_redacts_configuration_errors() {
    for scheme in ["https", "ht\ttps"] {
        assert_doctor_redacts_configuration_error(&["doctor", "--format", "human"], false, scheme);
    }
}
