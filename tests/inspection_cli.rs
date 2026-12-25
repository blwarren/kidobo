#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use kidobo_adapters::limited_io::read_to_string_with_limit;
use tempfile::TempDir;

const TOOL_LOG_LIMIT: usize = 16 * 1024;
const IPSET_MEMBERSHIP: &str = "203.0.113.7";

struct Fixture {
    temp: TempDir,
    root: PathBuf,
    bin: PathBuf,
}

impl Fixture {
    fn new(config: Option<&str>, blocklist: Option<&str>, temporary: Option<&str>) -> Self {
        let temp = TempDir::new().expect("fixture directory");
        let root = temp.path().join("root");
        let bin = temp.path().join("bin");
        fs::create_dir_all(&root).expect("root directory");
        fs::create_dir_all(&bin).expect("binary directory");
        if let Some(config) = config {
            fs::create_dir_all(root.join("config")).expect("config directory");
            fs::write(root.join("config/config.toml"), config).expect("config file");
        }
        if let Some(blocklist) = blocklist {
            fs::create_dir_all(root.join("data")).expect("data directory");
            fs::write(root.join("data/blocklist.txt"), blocklist).expect("blocklist file");
        }
        if let Some(temporary) = temporary {
            fs::create_dir_all(root.join("data")).expect("data directory");
            fs::write(root.join("data/temporary-bans.toml"), temporary)
                .expect("temporary-bans file");
        }
        let fixture = Self { temp, root, bin };
        fixture.install_tools();
        fixture
    }

    fn run(&self, args: &[&str], extra_environment: &[(&str, &str)]) -> Output {
        let binary = std::env::var_os("KIDOBO_TEST_BINARY").map_or_else(
            || PathBuf::from(env!("CARGO_BIN_EXE_kidobo")),
            PathBuf::from,
        );
        let mut command = Command::new(binary);
        command
            .args(args)
            .current_dir(&self.root)
            .env_clear()
            // Keep instrumentation output outside the state whose immutability is tested.
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|value| ("LLVM_PROFILE_FILE", value)))
            .env("KIDOBO_ROOT", &self.root)
            .env("KIDOBO_TEST_SANDBOX", "1")
            .env("TMPDIR", self.temp.path())
            .env("PATH", &self.bin)
            .env("KIDOBO_TEST_TOOL_LOG", self.temp.path().join("tool.log"))
            .env("KIDOBO_LOG_FORMAT", "journal")
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .env("LANG", "C.UTF-8")
            .envs(extra_environment.iter().copied());
        command.output().expect("run Kidobo with fake system tools")
    }

    fn tool_log(&self) -> String {
        read_to_string_with_limit(&self.temp.path().join("tool.log"), TOOL_LOG_LIMIT)
            .unwrap_or_else(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    String::new()
                } else {
                    panic!("read fake tool log: {error}");
                }
            })
    }

    fn install_tools(&self) {
        self.write_tool(
            "sudo",
            "printf 'sudo %s\\n' \"$*\" >> \"$KIDOBO_TEST_TOOL_LOG\"\nexit 99\n",
        );
        self.write_tool(
            "ipset",
            r#"case "$1" in
    list)
        if [ "$2" = "-name" ]; then
            if [ "${KIDOBO_TEST_SET_NAMES+x}" = x ]; then
                printf '%s\n' "$KIDOBO_TEST_SET_NAMES"
            else
                printf 'kidobo\nkidobo-v6\n'
            fi
        else
            case "${KIDOBO_TEST_IPSET_HEADER:-modern}:$#:${3:-}" in
                modern:3:-terse|dangling:3:-terse) ;;
                legacy:3:-terse|malformed:3:-terse|oversized:3:-terse) echo "Unknown option: -terse" >&2; exit 2 ;;
                denied:3:-terse) echo 'Operation not permitted' >&2; exit 1 ;;
                legacy:2:|malformed:2:|oversized:2:) ;;
                *) exit 92 ;;
            esac
            case "$2" in
                kidobo) family=inet; count=7 ;;
                kidobo-v6) family=inet6; count=9 ;;
                *) exit 91 ;;
            esac
            header="family $family hashsize 64 maxelem 500000 timeout 0"
            if [ "${KIDOBO_TEST_IPSET_HEADER:-}" = dangling ]; then
                header="family $family family"
            fi
            printf 'Name: %s\nType: hash:net\nRevision: 7\nHeader: %s\n' "$2" "$header"
            if [ "${KIDOBO_TEST_IPSET_HEADER:-}" = malformed ]; then
                printf 'Members:\nNumber of entries: %s\n' "$count"
                exit 0
            fi
            printf 'Number of entries: %s\n' "$count"
            if [ "$#" -eq 2 ]; then
                printf 'Members:\n'
                if [ "${KIDOBO_TEST_IPSET_HEADER:-}" = oversized ]; then
                    /usr/bin/head -c 16777217 /dev/zero
                fi
            fi
        fi
        ;;
    test)
        case "${KIDOBO_TEST_MEMBERSHIP:-present}" in
            present) exit 0 ;;
            absent) printf '%s is NOT in set %s.\n' "$3" "$2" >&2; exit 1 ;;
            *) echo 'Operation not permitted' >&2; exit 2 ;;
        esac
        ;;
    *) exit 93 ;;
esac
"#,
        );
        self.write_tool(
            "iptables",
            r#"[ "$1" = "-S" ] || exit 94
printf '%s\n' '-P INPUT ACCEPT' '-N kidobo-input' '-A INPUT -j kidobo-input' '-A kidobo-input -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN' '-A kidobo-input -m set --match-set kidobo src -j DROP'
"#,
        );
        self.write_tool(
            "ip6tables",
            r#"[ "$1" = "-S" ] || exit 95
printf '%s\n' '-P INPUT ACCEPT' '-N kidobo-input' '-A INPUT -j kidobo-input' '-A kidobo-input -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN' '-A kidobo-input -m set --match-set kidobo-v6 src -j DROP'
"#,
        );
        self.write_tool("systemctl", "exit 98\n");
        self.write_tool("bgpq4", "exit 97\n");
        self.write_tool("curl", "exit 96\n");
    }

    fn write_tool(&self, name: &str, body: &str) {
        let path = self.bin.join(name);
        let version = if matches!(name, "iptables" | "ip6tables") {
            r#"if [ "$*" = "-V" ]; then echo "iptables v1.8.10 (${KIDOBO_TEST_ALIAS:-nf_tables})"; exit 0; fi"#
        } else {
            ""
        };
        let contents = format!(
            "#!/bin/sh\nprintf '%s %s\\n' '{name}' \"$*\" >> \"$KIDOBO_TEST_TOOL_LOG\"\n{version}\n{body}"
        );
        fs::write(&path, contents).expect("write fake command");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod fake command");
    }
}

fn config(enable_ipv6: bool) -> String {
    format!(
        "[ipset]\nset_name = 'kidobo'\nenable_ipv6 = {enable_ipv6}\n[safe]\n[remote]\nurls = ['https://feed-one.example/list', 'https://feed-two.example/list']\n[asn]\nbanned = [64512, 64513]\n"
    )
}

fn json_output(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("JSON command output")
}

fn install_native_tool(fixture: &Fixture) {
    fixture.write_tool(
        "nft",
        r#"case "$*" in
"-j -t -s -a list table ip kidobo"|"-j -t -s -a list table ip6 kidobo")
    family=$7
    case "$family" in
        ip) type=ipv4_addr; table_handle=1; set_handle=2 ;;
        ip6) type=ipv6_addr; table_handle=7; set_handle=8 ;;
    esac
    printf '%s\n' '{"nftables":[
        {"table":{"family":"'"$family"'","name":"kidobo","handle":'"$table_handle"'}},
        {"set":{"family":"'"$family"'","table":"kidobo","name":"blocked_sources","type":"'"$type"'","flags":["interval"],"handle":'"$set_handle"'}},
        {"chain":{"family":"'"$family"'","table":"kidobo","name":"INPUT","type":"filter","hook":"input","prio":-1,"policy":"accept"}},
        {"chain":{"family":"'"$family"'","table":"kidobo","name":"kidobo_input"}},
        {"rule":{"family":"'"$family"'","table":"kidobo","chain":"INPUT","expr":[{"jump":{"target":"kidobo_input"}}],"comment":"kidobo:managed-input:v1"}},
        {"rule":{"family":"'"$family"'","table":"kidobo","chain":"kidobo_input","expr":[
            {"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["related","established"]}},
            {"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}},
            {"return":null}]}},
        {"rule":{"family":"'"$family"'","table":"kidobo","chain":"kidobo_input","expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"'"$family"'","field":"saddr"}},"right":"@blocked_sources"}},
            {"counter":null},{"drop":null}]}}
    ]}' ;;
"-t -s -a list table ip kidobo")
    printf '%s\n' 'table ip kidobo { # handle 1' '    chain INPUT {' '    }' '}' ;;
"-t -s -a list table ip6 kidobo")
    printf '%s\n' 'table ip6 kidobo { # handle 7' '    chain INPUT {' '    }' '}' ;;
"-j -a list set ip kidobo blocked_sources")
    printf '%s\n' '{"nftables":[{"set":{"family":"ip","table":"kidobo","name":"blocked_sources",
        "handle":'"${KIDOBO_TEST_NATIVE_COUNT_HANDLE:-2}"',"elem":["192.0.2.7","203.0.113.0/24"]}}]}' ;;
"-j -a list set ip6 kidobo blocked_sources")
    printf '%s\n' '{"nftables":[{"set":{"family":"ip6","table":"kidobo","name":"blocked_sources","handle":8}}]}' ;;
"get element ip kidobo blocked_sources { 203.0.113.7 }"|"get element ip kidobo blocked_sources { 192.0.2.8 }")
    case "${KIDOBO_TEST_NATIVE_LOOKUP:-}" in
        slow) /bin/sleep 3 ;;
        denied)
            echo 'Error: Operation not permitted https://fixture.example/nft?token=private-fixture-value' >&2
            exit 1 ;;
    esac
    if [ "$7" = 192.0.2.8 ]; then
        echo 'Error: Could not process rule: No such file or directory' >&2
        exit 1
    fi
    printf '%s\n' 'table ip kidobo {' '    set blocked_sources {' '        type ipv4_addr' \
        '        flags interval' '        elements = { 203.0.113.0/24 }' '    }' '}' ;;
"-j list chains ip")
    if [ "${KIDOBO_TEST_NATIVE_OVERLAP:-0}" = '1' ]; then
        printf '%s\n' '{"nftables":[{"chain":{"family":"ip","table":"filter","name":"kidobo-input"}}]}'
    else
        printf '%s\n' '{"nftables":[]}'
    fi ;;
"-j list chains ip6")
    printf '%s\n' '{"nftables":[]}' ;;
*) exit 95 ;;
esac
"#,
    );
}

fn native_check_fixture() -> Fixture {
    let config = format!("{}\n[firewall]\nbackend = 'nftables'\n", config(false));
    let fixture = Fixture::new(Some(&config), Some(""), Some("version = 1\n"));
    install_native_tool(&fixture);
    fixture
}

#[test]
fn inspection_requires_verifiable_migration_state_on_both_backends() {
    for fixture in [
        Fixture::new(Some(&config(false)), None, None),
        native_check_fixture(),
    ] {
        let path = fixture.temp.path().join("kidobo-firewall-backend.json");
        let check = || {
            fixture.run(
                &["check", "192.0.2.8", "--format", "json"],
                &[("KIDOBO_TEST_MEMBERSHIP", "absent")],
            )
        };
        let clean = check();
        assert_eq!(clean.status.code(), Some(0), "{clean:?}");
        assert_eq!(json_output(&clean)["verdict"], "not_blocked");
        for (contents, mode) in [
            ("{", 0o600),
            (
                r#"{"version":99,"native":true,"pending":false,"legacy":[]}"#,
                0o600,
            ),
            (
                r#"{"version":2,"native":true,"pending":false,"legacy":[]}"#,
                0o644,
            ),
            (
                r#"{"version":2,"native":true,"pending":true,"legacy":[]}"#,
                0o600,
            ),
            (
                r#"{"version":1,"native":true,"pending":false,"legacy":[]}"#,
                0o600,
            ),
        ] {
            fs::write(&path, contents).expect("write receipt");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set mode");
            let output = check();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let report = json_output(&output);
            assert_eq!(report["verdict"], "unknown");
            assert_eq!(report["family"]["enforcement"], "unknown");
            let status = fixture.run(&["status", "--format", "json"], &[]);
            assert_eq!(json_output(&status)["ipv4"]["enforcement"], "unknown");
            assert_eq!(
                read_to_string_with_limit(&path, 1024).expect("receipt"),
                contents
            );
        }
    }
}

#[test]
fn skipped_offline_caches_are_reported_once_without_changing_verdict_or_tsv() {
    let fixture = Fixture::new(
        Some(
            "[ipset]\nset_name='kidobo'\n[safe]\ninclude_github_meta=true\ngithub_meta_categories=['api']\n[asn]\nbanned=[64512]\n",
        ),
        Some("203.0.113.7\n"),
        Some("version=1\n[[asns]]\nasn=64513\nexpires_at=4102444800\n"),
    );
    let cache = fixture.root.join("cache/remote");
    fs::create_dir_all(&cache).expect("old cache");
    fs::write(
        cache.join("github-meta.raw.json"),
        r#"{"api":["203.0.113.0/24"]}"#,
    )
    .expect("old safelist");
    fs::write(
        cache.join("github-meta.categories.json"),
        r#"{"mode":"selected","categories":["api"]}"#,
    )
    .expect("old categories");
    let json = fixture.run(&["check", IPSET_MEMBERSHIP, "--format", "json"], &[]);
    assert!(json.status.success(), "{json:?}");
    let report = json_output(&json);
    assert_eq!(report["verdict"], "blocked");
    assert_eq!(
        report["offline_matches"],
        serde_json::json!([
            {"source": "internal:blocklist", "entry": IPSET_MEMBERSHIP}
        ])
    );
    let notices = report["offline_notices"].as_array().expect("notices");
    assert_eq!(notices.len(), 2, "{report}");
    let human = fixture.run(&["check", IPSET_MEMBERSHIP], &[]);
    let tsv = fixture.run(&["lookup", IPSET_MEMBERSHIP, "--format", "tsv"], &[]);
    assert!(human.status.success() && tsv.status.success());
    assert_eq!(
        tsv.stdout,
        b"203.0.113.7\tinternal:blocklist\t203.0.113.7\n"
    );
    for source in ["AS64512", "AS64513"] {
        assert!(
            notices
                .iter()
                .any(|notice| notice.as_str().unwrap().contains(source))
        );
        for output in [&human.stdout, &tsv.stderr] {
            assert_eq!(String::from_utf8_lossy(output).matches(source).count(), 1);
        }
        for stderr in [&human.stderr, &json.stderr] {
            assert!(!String::from_utf8_lossy(stderr).contains(source));
        }
    }
}

#[test]
fn native_check_uses_nft_and_reports_an_overlap_as_unknown() {
    let fixture = native_check_fixture();
    for (overlap, code, verdict) in [("0", 0, "blocked"), ("1", 1, "unknown")] {
        let output = fixture.run(
            &["check", IPSET_MEMBERSHIP, "--format", "json"],
            &[("KIDOBO_TEST_NATIVE_OVERLAP", overlap)],
        );
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let report = json_output(&output);
        assert_eq!(report["verdict"], verdict);
        assert_eq!(report["family"]["set_name"], "blocked_sources");
        assert_eq!(report["family"]["entries"], serde_json::Value::Null);
    }
    let log = fixture.tool_log();
    assert!(log.contains("nft get element ip kidobo blocked_sources { 203.0.113.7 }"));
    assert!(log.lines().all(|line| line.starts_with("nft ")), "{log}");
}

#[test]
fn ordinary_alias_changes_make_unverified_iptables_verdicts_unknown() {
    for (alias, alternate) in [("nf_tables", "iptables-legacy"), ("legacy", "iptables-nft")] {
        let fixture = Fixture::new(Some(&config(false)), None, None);
        fixture.write_tool("iptables", "echo '-P INPUT ACCEPT'");
        fs::write(fixture.temp.path().join("ip_tables_names"), "filter\n").expect("legacy table");
        let env = [("KIDOBO_TEST_ALIAS", alias)];
        let check = || fixture.run(&["check", "203.0.113.5", "--format", "json"], &env);
        for body in [
            "exit 1",
            "printf '%s\\n' '-P INPUT ACCEPT' 'malformed listing'",
            "printf '%s\\n' '-P INPUT ACCEPT' '-A INPUT -j kidobo-input'",
            "printf '%s\\n' '-P INPUT ACCEPT' '-N kidobo-input' '-A INPUT -j kidobo-input'",
        ] {
            fixture.write_tool(alternate, body);
            let result = check();
            assert_eq!(result.status.code(), Some(1), "{result:?}");
            assert_eq!(json_output(&result)["verdict"], "unknown");
            let status = fixture.run(&["status", "--format", "json"], &env);
            assert_eq!(json_output(&status)["ipv4"]["enforcement"], "unknown");
        }
        fixture.write_tool(alternate, "echo '-P INPUT ACCEPT'");
        assert_eq!(json_output(&check())["verdict"], "not_blocked");
        assert!(
            !fixture
                .temp
                .path()
                .join("kidobo-firewall-backend.json")
                .exists()
        );
        assert!(!fixture.tool_log().contains("sudo "));
    }
}

#[test]
fn native_inspection_detects_legacy_rules_restored_after_a_completed_switch() {
    let fixture = native_check_fixture();
    let receipt_path = fixture.temp.path().join("kidobo-firewall-backend.json");
    let receipt = r#"{"version":2,"native":true,"pending":false,"legacy":[]}"#;
    fs::write(&receipt_path, receipt).expect("seed completed receipt");
    fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o600))
        .expect("make receipt private");
    fixture.write_tool(
        "iptables-legacy",
        r#"[ "$*" = "-S" ] || exit 95
printf '%s\n' '-P INPUT ACCEPT' '-N kidobo-input' '-A INPUT -j kidobo-input'"#,
    );
    let check = || fixture.run(&["check", IPSET_MEMBERSHIP, "--format", "json"], &[]);
    let before = check();
    assert!(before.status.success(), "{before:?}");
    assert_eq!(json_output(&before)["verdict"], "blocked");
    assert!(!fixture.tool_log().contains("iptables-legacy"));

    fs::write(fixture.temp.path().join("ip_tables_names"), "filter\n")
        .expect("restore legacy filter");
    let after = check();
    assert_eq!(after.status.code(), Some(1), "{after:?}");
    let report = json_output(&after);
    assert_eq!(report["verdict"], "unknown");
    assert_eq!(report["family"]["enforcement"], "unknown");
    assert!(fixture.tool_log().contains("iptables-legacy -S"));
    assert_eq!(
        read_to_string_with_limit(&receipt_path, 1024).expect("receipt"),
        receipt
    );
}

#[test]
fn native_check_waits_for_slow_membership_verdicts() {
    let fixture = native_check_fixture();

    for (address, verdict) in [(IPSET_MEMBERSHIP, "blocked"), ("192.0.2.8", "not_blocked")] {
        let output = fixture.run(
            &["check", address, "--format", "json"],
            &[("KIDOBO_TEST_NATIVE_LOOKUP", "slow")],
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(json_output(&output)["verdict"], verdict, "{output:?}");
    }
}

#[test]
fn native_check_reports_the_membership_failure_in_both_formats() {
    let fixture = native_check_fixture();

    for format in ["json", "human"] {
        let output = fixture.run(
            &["check", IPSET_MEMBERSHIP, "--format", format],
            &[("KIDOBO_TEST_NATIVE_LOOKUP", "denied")],
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stdout = String::from_utf8(output.stdout).expect("check output");
        assert!(!stdout.contains("private-fixture-value"), "{stdout}");
        if format == "json" {
            let report: serde_json::Value = serde_json::from_str(&stdout).expect("JSON report");
            assert_eq!(report["verdict"], "unknown");
            let family = &report["family"];
            assert_eq!(family["wiring"], "verified");
            assert_eq!(family["set_state"], "verified");
            assert_eq!(family["membership"], "unknown");
            let detail = family["detail"].as_str().expect("failure detail");
            assert!(detail.contains("membership"), "{detail}");
            assert!(detail.contains("Operation not permitted"), "{detail}");
        } else {
            assert_eq!(stdout.lines().next(), Some("[UNKNOWN] UNKNOWN"), "{stdout}");
            let stdout = stdout.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(stdout.contains("membership"), "{stdout}");
            assert!(stdout.contains("Operation not permitted"), "{stdout}");
        }
    }
}

#[test]
fn native_status_counts_only_the_verified_set_in_each_family() {
    let config = format!("{}\n[firewall]\nbackend = 'nftables'\n", config(true));
    let blocklist = "192.0.2.77\n";
    let temporary = "version = 1\n";
    let fixture = Fixture::new(Some(&config), Some(blocklist), Some(temporary));
    install_native_tool(&fixture);

    for (count_handle, entries) in [("2", serde_json::json!(2)), ("99", serde_json::Value::Null)] {
        let output = fixture.run(
            &["status", "--format", "json"],
            &[("KIDOBO_TEST_NATIVE_COUNT_HANDLE", count_handle)],
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report = json_output(&output);
        assert_eq!(report["ipv4"]["set_name"], "blocked_sources");
        assert_eq!(report["ipv4"].get("entries"), Some(&entries));
        assert_eq!(report["ipv6"]["set_name"], "blocked_sources");
        assert_eq!(report["ipv6"]["entries"], 0);
    }

    let log = fixture.tool_log();
    let mut allowed_commands = Vec::new();
    for family in ["ip", "ip6"] {
        let count_command = format!("nft -j -a list set {family} kidobo blocked_sources");
        assert!(log.lines().any(|line| line == count_command), "{log}");
        allowed_commands.extend([
            count_command,
            format!("nft -j list chains {family}"),
            format!("nft -j -t -s -a list table {family} kidobo"),
            format!("nft -t -s -a list table {family} kidobo"),
        ]);
    }
    assert!(
        log.lines()
            .all(|line| allowed_commands.iter().any(|command| command == line)),
        "{log}"
    );
    for (path, before) in [
        ("config/config.toml", config.as_str()),
        ("data/blocklist.txt", blocklist),
        ("data/temporary-bans.toml", temporary),
    ] {
        assert_eq!(
            read_to_string_with_limit(&fixture.root.join(path), 65_536).expect("saved bytes"),
            before,
            "status changed {path}"
        );
    }
}

#[test]
fn bare_uninitialized_status_succeeds_without_creating_files_or_running_tools() {
    let fixture = Fixture::new(None, None, None);

    let output = fixture.run(&[], &[]);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("Welcome"));
    assert_eq!(
        fs::read_dir(&fixture.root)
            .expect("root after status")
            .count(),
        0,
        "status must not initialize missing state"
    );
    assert_eq!(fixture.tool_log(), "");
}

#[test]
fn status_supports_native_non_utf8_configuration_paths() {
    let mut fixture = Fixture::new(None, None, None);
    let root = fixture
        .temp
        .path()
        .join(std::ffi::OsString::from_vec(b"root-\xff".to_vec()));
    fs::rename(&fixture.root, &root).expect("non-UTF-8 runtime root");
    fixture.root = root;
    let configuration_path = fixture.root.join("config/config.toml");

    let output = fixture.run(&["status", "--format", "json"], &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_output(&output);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(
        report["configuration_path"],
        configuration_path.to_string_lossy().as_ref()
    );
    assert_eq!(
        report["configuration_path_bytes"],
        serde_json::json!(configuration_path.as_os_str().as_bytes())
    );
    assert!(output.stdout.ends_with(b"}\n"), "{output:?}");

    let bare = fixture.run(&[], &[]);
    let explicit = fixture.run(&["status"], &[]);
    assert_eq!(bare.status.code(), Some(0));
    assert_eq!(explicit.status.code(), Some(0));
    assert_eq!(bare.stdout, explicit.stdout);
}

#[test]
fn status_json_separates_kernel_header_counts_from_configured_feed_count() {
    let fixture = Fixture::new(Some(&config(true)), Some(""), Some("version = 1\n"));

    let output = fixture.run(&["status", "--format", "json"], &[]);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_output(&output);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(
        report["configuration_path"],
        fixture
            .root
            .join("config/config.toml")
            .to_string_lossy()
            .as_ref(),
    );
    assert!(report.get("configuration_path_bytes").is_none());
    assert_eq!(report["configured_feeds"], 2);
    assert_eq!(report["ipv4"]["entries"], 7);
    assert_eq!(report["ipv6"]["entries"], 9);
    assert_eq!(
        report.get("last_successful_sync"),
        Some(&serde_json::Value::Null)
    );
    let tool_log = fixture.tool_log();
    assert!(tool_log.contains("ipset list -name\n"), "{tool_log}");
    assert!(
        tool_log.contains("ipset list kidobo -terse\n"),
        "{tool_log}"
    );
    assert!(
        tool_log.contains("ipset list kidobo-v6 -terse\n"),
        "{tool_log}"
    );
    assert!(
        !tool_log.contains("sudo "),
        "status must use direct probes: {tool_log}"
    );
    assert!(
        !tool_log.contains("systemctl "),
        "alternate roots have no host timer: {tool_log}"
    );
    assert!(
        !tool_log.contains("bgpq4 "),
        "status must not enumerate remote AS sources: {tool_log}"
    );
    assert!(
        !tool_log.contains("curl "),
        "status must not fetch remote sources: {tool_log}"
    );
}

#[test]
fn six_to_four_sources_are_independent_by_default() {
    let target = "2002:b280:d04d::1";
    let fixture = Fixture::new(
        Some("[ipset]\nset_name='kidobo'\n[safe]\nips=['178.128.208.77']\n"),
        Some("178.128.208.77\n2002::/16\n"),
        None,
    );
    let lookup = fixture.run(&["lookup", target, "--format", "tsv"], &[]);
    assert!(lookup.status.success(), "{lookup:?}");
    assert_eq!(
        String::from_utf8(lookup.stdout).unwrap(),
        format!("{target}\tinternal:blocklist\t2002::/16\n")
    );
    let check = fixture.run(
        &["check", target, "--format", "json"],
        &[("KIDOBO_TEST_MEMBERSHIP", "absent")],
    );
    assert!(check.status.success(), "{check:?}");
    assert_eq!(
        json_output(&check)["offline_matches"],
        serde_json::json!([
            {"source": "internal:blocklist", "entry": "2002::/16"}
        ])
    );
    for command in ["lookup", "check"] {
        let human = fixture.run(&[command, target], &[("KIDOBO_TEST_MEMBERSHIP", "absent")]);
        assert!(human.status.success(), "{human:?}");
        assert!(!String::from_utf8_lossy(&human.stdout).contains("6to4 IPv4 range"));
    }
}

#[test]
fn six_to_four_lookup_requires_ipv6_and_an_explicit_opt_in() {
    for config in [
        None,
        Some("[ipset]\nset_name='kidobo'\nenable_ipv6=false\n[firewall]\nenable_6to4=true\n"),
    ] {
        let fixture = Fixture::new(config, Some("178.128.208.77\n"), None);
        let output = fixture.run(&["lookup", "2002:b280:d04d::1", "--format", "tsv"], &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, Vec::<u8>::new(), "{output:?}");
    }
}

#[test]
fn six_to_four_lookup_and_check_preserve_original_sources_and_live_verdict() {
    let target = "2002:b280:d04d::b280:d04d";
    let fixture = Fixture::new(
        Some(
            "[ipset]\nset_name = 'kidobo'\n[firewall]\nenable_6to4 = true\n[safe]\nips = ['178.128.208.77']\n",
        ),
        Some("178.128.208.77\n178.128.208.78\n2002:b280:d04d::/48\n"),
        None,
    );
    let tsv = fixture.run(&["lookup", target, "--format", "tsv"], &[]);
    assert!(tsv.status.success(), "{tsv:?}");
    assert_eq!(
        String::from_utf8(tsv.stdout).expect("lookup TSV"),
        format!(
            "{target}\tinternal:blocklist\t178.128.208.77\n\
             {target}\tinternal:blocklist\t2002:b280:d04d::/48\n\
             {target}\tsafelist:config\t178.128.208.77/32\n"
        ),
    );
    let absent = [("KIDOBO_TEST_MEMBERSHIP", "absent")];
    let check = fixture.run(&["check", target, "--format", "json"], &absent);
    assert!(check.status.success(), "{check:?}");
    let report = json_output(&check);
    assert_eq!(report["verdict"], "not_blocked");
    assert_eq!(
        report["offline_matches"],
        serde_json::json!([
            {"source": "internal:blocklist", "entry": "178.128.208.77"},
            {"source": "internal:blocklist", "entry": "2002:b280:d04d::/48"},
            {"source": "safelist:config", "entry": "178.128.208.77/32"},
        ])
    );
    assert!(
        fixture
            .tool_log()
            .contains(&format!("ipset test kidobo-v6 {target}"))
    );
    for command in ["lookup", "check"] {
        let human = fixture.run(&[command, target], &absent);
        assert!(human.status.success(), "{human:?}");
        let stdout = String::from_utf8(human.stdout).expect("human output");
        assert!(
            stdout.contains("6to4 IPv4 range: 178.128.208.77/32"),
            "{stdout}"
        );
    }
}

#[test]
fn check_verifies_membership_and_keeps_offline_matches_separate() {
    let fixture = Fixture::new(
        Some(&config(true)),
        Some("203.0.113.7\n"),
        Some("version = 1\n"),
    );

    let not_blocked = fixture.run(
        &["check", IPSET_MEMBERSHIP, "--format", "json"],
        &[("KIDOBO_TEST_MEMBERSHIP", "absent")],
    );
    assert_eq!(not_blocked.status.code(), Some(0), "{not_blocked:?}");
    let report = json_output(&not_blocked);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["verdict"], "not_blocked");
    assert_eq!(report["family"]["membership"], "absent");
    assert_eq!(report["offline_matches"][0]["entry"], "203.0.113.7");
    assert_ne!(
        report["offline_matches"].as_array().expect("matches").len(),
        0
    );
    assert!(!fixture.tool_log().contains("sudo "));

    let blocked = fixture.run(
        &["check", IPSET_MEMBERSHIP, "--format", "json"],
        &[("KIDOBO_TEST_MEMBERSHIP", "present")],
    );
    assert_eq!(blocked.status.code(), Some(0), "{blocked:?}");
    let report = json_output(&blocked);
    assert_eq!(report["verdict"], "blocked");
    assert_eq!(report["family"]["membership"], "present");
    assert_eq!(report["notices"], serde_json::json!([]));
    let evidence = report["family"]["evidence"]
        .as_array()
        .expect("probe evidence");
    assert_eq!(evidence.len(), 3);
    assert!(
        evidence[0]
            .as_str()
            .expect("set evidence")
            .contains("Verified hash:net inet set kidobo: 7 kernel entries")
    );
    assert!(
        evidence[1]
            .as_str()
            .expect("wiring evidence")
            .contains("Verified first INPUT jump")
    );
    assert!(
        evidence[2]
            .as_str()
            .expect("membership evidence")
            .contains("Live ipset test verified membership")
    );
    assert_ne!(
        report["offline_matches"].as_array().expect("matches").len(),
        0
    );
}

#[test]
fn check_keeps_verified_verdict_when_saved_source_evidence_fails() {
    let fixture = Fixture::new(
        Some(&config(true)),
        Some("203.0.113.7\ninvalid-entry\n"),
        Some("version = 1\n"),
    );

    let output = fixture.run(&["check", IPSET_MEMBERSHIP, "--format", "json"], &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_output(&output);
    assert_eq!(report["verdict"], "blocked");
    assert_eq!(report["family"]["membership"], "present");
    assert_eq!(report["offline_matches"], serde_json::json!([]));
    let offline_notices = report["offline_notices"]
        .as_array()
        .expect("offline notices");
    assert_eq!(offline_notices.len(), 1);
    let notice = offline_notices[0].as_str().expect("offline notice text");
    assert!(
        notice.starts_with("Offline evidence unavailable: "),
        "{notice}"
    );
    assert!(notice.contains("invalid-entry"), "{notice}");
}

#[test]
fn human_check_reports_one_verdict_one_live_summary_and_source_matches() {
    let fixture = Fixture::new(
        Some(&config(true)),
        Some("203.0.113.7\n2001:db8::7\n"),
        Some("version = 1\n"),
    );
    for (address, summary) in [
        ("203.0.113.7", "IPv4: kidobo; 7 entries."),
        ("2001:db8::7", "IPv6: kidobo-v6; 9 entries."),
    ] {
        for (membership, verdict) in [
            ("present", "[PASS] BLOCKED BY KIDOBO"),
            ("absent", "[PASS] NOT BLOCKED BY KIDOBO"),
        ] {
            let output = fixture.run(
                &["check", address],
                &[("KIDOBO_TEST_MEMBERSHIP", membership)],
            );
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(
                stdout
                    .lines()
                    .filter(|line| line.starts_with("[PASS]"))
                    .collect::<Vec<_>>(),
                [verdict],
                "{stdout}"
            );
            assert_eq!(stdout.matches(summary).count(), 1, "{stdout}");
            assert_eq!(stdout.matches("Source matches").count(), 1, "{stdout}");
            assert!(stdout.contains(address), "{stdout}");
            assert!(stdout.contains("internal:blocklist"), "{stdout}");
            assert_eq!(
                stdout.contains("tracked replies"),
                membership == "present",
                "{stdout}"
            );
            for removed in [
                "Verified hash:net",
                "INPUT jump",
                "Live ipset test",
                "This assess",
                "may be stale",
                "does not establish",
                "Next:",
            ] {
                assert!(!stdout.contains(removed), "{stdout}");
            }
        }
    }
}

#[test]
fn legacy_firewall_wiring_is_unknown_with_sync_guidance() {
    let fixture = Fixture::new(Some(&config(true)), Some(""), Some("version = 1\n"));
    for (binary, address, set_name) in [
        ("iptables", "203.0.113.7", "kidobo"),
        ("ip6tables", "2001:db8::7", "kidobo-v6"),
    ] {
        fixture.write_tool(binary, &format!(
            "[ \"$1\" = \"-S\" ] || exit 94\nprintf '%s\\n' '-P INPUT ACCEPT' '-N kidobo-input' '-A INPUT -j kidobo-input' '-A kidobo-input -m set --match-set {set_name} src -j DROP'\n"
        ));
        let human = fixture.run(&["check", address], &[]);
        assert_eq!(human.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&human.stdout);
        assert_eq!(stdout.lines().next(), Some("[UNKNOWN] UNKNOWN"), "{stdout}");
        assert!(stdout.contains("Legacy strict"), "{stdout}");
        let normalized = stdout.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(normalized.contains("sudo kidobo sync"), "{stdout}");
        let json = fixture.run(&["check", address, "--format", "json"], &[]);
        assert_eq!(json.status.code(), Some(1));
        let report: serde_json::Value = serde_json::from_slice(&json.stdout).expect("check JSON");
        assert_eq!(report["schema_version"], 1);
        assert_eq!(report["verdict"], "unknown");
        assert_eq!(report["family"]["wiring"], "unknown");
    }
    assert!(!fixture.tool_log().contains("sudo"));
}

#[test]
fn human_unknown_check_keeps_the_probe_failure_and_one_recovery_hint() {
    let fixture = Fixture::new(Some(&config(true)), Some(""), Some("version = 1\n"));
    let output = fixture.run(
        &["check", IPSET_MEMBERSHIP],
        &[("KIDOBO_TEST_MEMBERSHIP", "unknown")],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout
            .lines()
            .filter(|line| *line == "[UNKNOWN] UNKNOWN")
            .count(),
        1,
        "{stdout}"
    );
    assert_eq!(
        stdout.matches("Operation not permitted").count(),
        1,
        "{stdout}"
    );
    assert_eq!(stdout.matches("Next:").count(), 1, "{stdout}");
    assert!(
        stdout.contains("Unable to verify selected-address membership"),
        "{stdout}"
    );
    assert!(!stdout.contains("This assess"), "{stdout}");
}

#[test]
fn human_status_omits_boilerplate_and_repeated_unknown_reasons() {
    let fixture = Fixture::new(Some(&config(false)), Some(""), Some("version = 1\n"));
    let output = fixture.run(&["status"], &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.matches("IPv6 is disabled in configuration").count(),
        1,
        "{stdout}"
    );
    assert!(!stdout.contains("Saved bans may await sync"), "{stdout}");
    assert!(!stdout.contains("kidobo help;"), "{stdout}");
    assert_eq!(stdout.matches("Next:").count(), 1, "{stdout}");
}

#[test]
fn legacy_ipset_reports_family_counts_and_uses_direct_membership_tests() {
    let fixture = Fixture::new(Some(&config(true)), Some(""), Some("version = 1\n"));
    let legacy = ("KIDOBO_TEST_IPSET_HEADER", "legacy");
    let status = fixture.run(&["status", "--format", "json"], &[legacy]);
    assert_eq!(status.status.code(), Some(0), "{status:?}");
    let report = json_output(&status);
    assert_eq!(report["ipv4"]["entries"], 7);
    assert_eq!(report["ipv6"]["entries"], 9);
    for (address, set, membership, verdict) in [
        (IPSET_MEMBERSHIP, "kidobo", "present", "blocked"),
        ("2001:db8::7", "kidobo-v6", "absent", "not_blocked"),
    ] {
        let check = fixture.run(
            &["check", address, "--format", "json"],
            &[legacy, ("KIDOBO_TEST_MEMBERSHIP", membership)],
        );
        assert_eq!(check.status.code(), Some(0), "{check:?}");
        let report = json_output(&check);
        assert_eq!(report["verdict"], verdict);
        assert_eq!(report["family"]["membership"], membership);
        let log = fixture.tool_log();
        assert!(log.contains(&format!("ipset list {set} -terse\nipset list {set}\n")));
        assert!(
            log.lines()
                .any(|line| line == format!("ipset test {set} {address}"))
        );
    }
}

#[test]
fn ipset_probe_failures_leave_membership_unknown() {
    for (mode, expect_retry, diagnostic) in [
        ("denied", false, "Operation not permitted"),
        ("dangling", false, "address family differs"),
        ("malformed", true, "lacks an entry count"),
        ("oversized", true, "byte limit"),
    ] {
        let fixture = Fixture::new(Some(&config(false)), Some(""), Some("version = 1\n"));
        let check = fixture.run(
            &["check", IPSET_MEMBERSHIP, "--format", "json"],
            &[("KIDOBO_TEST_IPSET_HEADER", mode)],
        );
        assert_eq!(check.status.code(), Some(1), "{check:?}");
        let report = json_output(&check);
        assert_eq!(report["verdict"], "unknown");
        assert_eq!(report["family"]["set_state"], "unknown");
        assert!(
            report["family"]["evidence"][0]
                .as_str()
                .unwrap()
                .contains(diagnostic),
            "{report}"
        );
        let log = fixture.tool_log();
        assert_eq!(
            log.lines().any(|line| line == "ipset list kidobo"),
            expect_retry
        );
        assert!(!log.contains("ipset test "), "{log}");
    }
}

#[test]
fn unrelated_set_names_do_not_change_status_or_membership_verdicts() {
    let fixture = Fixture::new(Some(&config(true)), Some(""), Some("version = 1\n"));
    let names = "other:valid\nkidobo\nother+valid\nkidobo-v6\nkidobo:shadow\nkidobo-v6:shadow";
    let status = fixture.run(
        &["status", "--format", "json"],
        &[("KIDOBO_TEST_SET_NAMES", names)],
    );
    assert_eq!(status.status.code(), Some(0), "{status:?}");
    let report = json_output(&status);
    for (family, entries) in [("ipv4", 7), ("ipv6", 9)] {
        assert_eq!(report[family]["set_state"], "verified");
        assert_eq!(report[family]["enforcement"], "verified");
        assert_eq!(report[family]["entries"], entries);
        assert_eq!(report[family]["stable"], true);
    }

    for (address, family) in [("203.0.113.7", "ipv4"), ("2001:db8::7", "ipv6")] {
        for (membership, verdict) in [("present", "blocked"), ("absent", "not_blocked")] {
            let output = fixture.run(
                &["check", address, "--format", "json"],
                &[
                    ("KIDOBO_TEST_SET_NAMES", names),
                    ("KIDOBO_TEST_MEMBERSHIP", membership),
                ],
            );
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let report = json_output(&output);
            assert_eq!(report["verdict"], verdict);
            assert_eq!(report["family"]["family"], family);
            assert_eq!(report["family"]["set_state"], "verified");
            assert_eq!(report["family"]["membership"], membership);
            assert_eq!(report["family"]["stable"], true);
        }
    }
    let log = fixture.tool_log();
    assert!(!log.contains("sudo "), "{log}");
    assert!(!log.contains("other:valid -terse"), "{log}");
    assert!(!log.contains("other+valid -terse"), "{log}");
}

#[test]
fn unrelated_set_names_do_not_hide_managed_set_absence() {
    let fixture = Fixture::new(Some(&config(true)), Some(""), Some("version = 1\n"));
    for program in ["iptables", "ip6tables"] {
        fixture.write_tool(
            program,
            "[ \"$*\" = '-S' ] || exit 94\nprintf '%s\\n' '-P INPUT ACCEPT'\n",
        );
    }
    let environment = [(
        "KIDOBO_TEST_SET_NAMES",
        "kidobo:shadow\nkidobo-v6:shadow\nother+valid",
    )];
    let status = fixture.run(&["status", "--format", "json"], &environment);
    assert_eq!(status.status.code(), Some(0), "{status:?}");
    let report = json_output(&status);
    for family in ["ipv4", "ipv6"] {
        assert_eq!(report[family]["set_state"], "absent");
        assert_eq!(report[family]["enforcement"], "absent");
        assert_eq!(
            report[family].get("entries"),
            Some(&serde_json::Value::Null)
        );
    }
    for address in ["203.0.113.7", "2001:db8::7"] {
        let output = fixture.run(&["check", address, "--format", "json"], &environment);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report = json_output(&output);
        assert_eq!(report["verdict"], "not_blocked");
        assert_eq!(report["family"]["set_state"], "absent");
        assert_eq!(report["family"]["stable"], true);
    }
    let log = fixture.tool_log();
    assert!(!log.contains("-terse"), "{log}");
    assert!(!log.contains("ipset test"), "{log}");
}

#[test]
fn check_unknown_and_invalid_cidr_have_distinct_exit_statuses() {
    let fixture = Fixture::new(Some(&config(true)), Some(""), Some("version = 1\n"));

    let unknown = fixture.run(
        &["check", IPSET_MEMBERSHIP, "--format", "json"],
        &[("KIDOBO_TEST_MEMBERSHIP", "unknown")],
    );
    assert_eq!(unknown.status.code(), Some(1), "{unknown:?}");
    assert_eq!(json_output(&unknown)["verdict"], "unknown");
    let before_usage = fixture.tool_log();

    let invalid = fixture.run(&["check", "203.0.113.0/24"], &[]);
    assert_eq!(invalid.status.code(), Some(2), "{invalid:?}");
    assert_eq!(
        fixture.tool_log(),
        before_usage,
        "usage errors must not probe tools"
    );
}

#[test]
fn disabled_ipv6_with_residual_managed_wiring_is_unknown() {
    let fixture = Fixture::new(Some(&config(false)), Some(""), Some("version = 1\n"));

    let output = fixture.run(&["check", "2001:db8::7", "--format", "json"], &[]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_output(&output);
    assert_eq!(report["verdict"], "unknown");
    assert_eq!(report["family"]["configured_enabled"], false);
    assert_eq!(report["family"]["wiring"], "verified");
    assert_eq!(report["family"]["enforcement"], "unknown");
    assert!(
        report["family"]["detail"]
            .as_str()
            .expect("family detail")
            .contains("disabled in configuration")
    );
}

#[test]
fn bans_apply_default_limit_filters_and_expiry_utc_format() {
    let mut blocklist = String::new();
    for octet in 0..51 {
        writeln!(blocklist, "198.51.100.{octet}").expect("write blocklist fixture");
    }
    let temporary = "version = 1\n\
        [[ips]]\n\
        cidr = '192.0.2.1'\n\
        expires_at = 2000000000\n\
        [[ips]]\n\
        cidr = '192.0.2.2'\n\
        expires_at = 1\n\
        [[asns]]\n\
        asn = 64496\n\
        expires_at = 2000000000\n";
    let fixture = Fixture::new(Some(&config(true)), Some(&blocklist), Some(temporary));

    let default = fixture.run(&["bans"], &[]);
    assert_eq!(default.status.code(), Some(0), "{default:?}");
    let default_stdout = String::from_utf8_lossy(&default.stdout);
    assert!(default_stdout.contains("50 of 56 bans shown; 6 omitted."));
    assert_eq!(default_stdout.matches("Next:").count(), 1);
    assert!(default_stdout.contains("kidobo bans --all"));
    assert!(!default_stdout.contains("not necessarily"));

    let all = fixture.run(&["bans", "--all"], &[]);
    assert_eq!(all.status.code(), Some(0), "{all:?}");
    let all_stdout = String::from_utf8_lossy(&all.stdout);
    assert!(all_stdout.contains("56 bans."));
    assert!(!all_stdout.contains("omitted"));
    assert!(!all_stdout.contains("Next:"));

    let temporary = fixture.run(&["bans", "--temporary"], &[]);
    assert_eq!(temporary.status.code(), Some(0), "{temporary:?}");
    let temporary_stdout = String::from_utf8_lossy(&temporary.stdout);
    assert!(temporary_stdout.contains("3 bans."));
    assert!(temporary_stdout.contains("1970-01-01 00:00:01 UTC"));
    assert!(temporary_stdout.contains("2033-05-18 03:33:20 UTC"));
    assert!(temporary_stdout.contains("expired"));
    assert!(temporary_stdout.contains("remaining"));

    let permanent_asns = fixture.run(&["bans", "--permanent", "--asn"], &[]);
    assert_eq!(permanent_asns.status.code(), Some(0), "{permanent_asns:?}");
    let permanent_stdout = String::from_utf8_lossy(&permanent_asns.stdout);
    assert!(permanent_stdout.contains("2 bans."));
    assert!(permanent_stdout.contains("Remaining"));
    assert!(permanent_stdout.contains("Permanent"));
    assert!(permanent_stdout.contains('—'));
    assert!(!permanent_stdout.contains("Saved lifetime"));
    assert!(permanent_stdout.contains("AS64512"));
    assert!(permanent_stdout.contains("AS64513"));
    assert!(!permanent_stdout.contains("198.51.100."));

    let temporary_asns = fixture.run(&["bans", "--temporary", "--asn"], &[]);
    assert_eq!(temporary_asns.status.code(), Some(0), "{temporary_asns:?}");
    let temporary_asn_stdout = String::from_utf8_lossy(&temporary_asns.stdout);
    assert!(temporary_asn_stdout.contains("1 ban."));
    assert!(temporary_asn_stdout.contains("AS64496"));
    assert_eq!(
        fixture.tool_log(),
        "",
        "saved bans must not inspect live commands"
    );
}

#[test]
fn empty_saved_ban_inventory_needs_no_sync_or_repeated_zero_summary() {
    let fixture = Fixture::new(
        Some("[ipset]\nset_name='kidobo'\n"),
        Some(""),
        Some("version = 1\n"),
    );
    let output = fixture.run(&["bans"], &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "Saved operator bans\nNo saved bans match these filters.\n"
    );
    assert_eq!(fixture.tool_log(), "");
}

#[test]
fn truncated_ban_inventory_preserves_filters_in_the_all_hint() {
    let fixture = Fixture::new(Some(&config(true)), Some(""), Some("version = 1\n"));
    let output = fixture.run(&["bans", "--permanent", "--asn", "--limit", "1"], &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("1 of 2 bans shown; 1 omitted."), "{stdout}");
    assert!(
        stdout.contains("Next: kidobo bans --permanent --asn --all"),
        "{stdout}"
    );
    assert!(!stdout.contains("sync"), "{stdout}");
}
