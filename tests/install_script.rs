#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};
use tempfile::TempDir;

#[path = "support/pty.rs"]
mod pty;

use pty::{OutputDestination, PtyCommand};

const TEST_VERSION: &str = "v9.8.7";
const FIXTURE_FILE_READ_LIMIT: usize = 16 * 1024 * 1024;

fn read_bytes_with_limit(path: &Path, limit: usize) -> Vec<u8> {
    let file = fs::File::open(path).expect("open bounded fixture file");
    assert!(
        file.metadata().expect("fixture metadata").len()
            <= u64::try_from(limit).expect("read limit fits u64"),
        "fixture exceeds {limit} byte read limit: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(u64::try_from(limit).expect("read limit fits u64"))
        .read_to_end(&mut bytes)
        .expect("read bounded fixture file");
    bytes
}

fn read_to_string_with_limit(path: &Path, limit: usize) -> String {
    String::from_utf8(read_bytes_with_limit(path, limit)).expect("fixture is UTF-8")
}

fn installer_path() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scripts/install.sh")
        .display()
        .to_string()
}

fn write_executable(path: &Path, contents: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, contents).expect("write executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn path_with_prefix(path: &Path) -> String {
    match std::env::var("PATH") {
        Ok(existing) if !existing.is_empty() => format!("{}:{existing}", path.display()),
        _ => path.display().to_string(),
    }
}

fn prepare_release_fixture(temp: &TempDir, binary_script: &str) -> PathBuf {
    let release_dir = temp.path().join("release");
    let archive_root = temp
        .path()
        .join(format!("kidobo-{TEST_VERSION}-linux-x86_64"));
    fs::create_dir_all(&release_dir).expect("mkdir release");
    write_executable(&archive_root.join("kidobo"), binary_script);

    let archive_name = format!("kidobo-{TEST_VERSION}-linux-x86_64.tar.gz");
    let archive = release_dir.join(&archive_name);
    let status = Command::new("tar")
        .args(["-czf"])
        .arg(&archive)
        .arg("-C")
        .arg(temp.path())
        .arg(archive_root.file_name().expect("archive root name"))
        .status()
        .expect("create release archive");
    assert!(status.success());
    write_checksum_file(&release_dir, &archive_name);

    let fake_bin = temp.path().join("fake-bin");
    write_executable(
        &fake_bin.join("curl"),
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${KIDOBO_TEST_CURL_FAIL:-0}" == "1" ]]; then
  exit 22
fi
output=""
url=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then
    output="$2"
    shift 2
    continue
  fi
  url="$1"
  shift
done
if [[ -n "${KIDOBO_TEST_CURL_LOG:-}" ]]; then
  printf '%s\n' "${url}" >> "${KIDOBO_TEST_CURL_LOG}"
fi
cp "${KIDOBO_TEST_RELEASE_DIR}/${url##*/}" "${output}"
"#,
    );
    release_dir
}

fn write_checksum_file(release_dir: &Path, archive_name: &str) {
    let archive = read_bytes_with_limit(&release_dir.join(archive_name), FIXTURE_FILE_READ_LIMIT);
    let mut checksum = String::with_capacity(64);
    for byte in Sha256::digest(&archive) {
        let _write_result = write!(&mut checksum, "{byte:02x}");
    }
    fs::write(
        release_dir.join("SHA256SUMS"),
        format!("{checksum}  {archive_name}\n"),
    )
    .expect("write checksums");
}

fn installer_command(temp: &TempDir, release_dir: &Path, install_dir: &Path) -> Command {
    let mut command = Command::new(installer_path());
    command
        .args(["--version", TEST_VERSION])
        .env("KIDOBO_INSTALL_DIR", install_dir)
        .env("KIDOBO_TEST_RELEASE_DIR", release_dir)
        .env("PATH", path_with_prefix(&temp.path().join("fake-bin")));
    command
}

fn install_old_binary(install_dir: &Path) -> Vec<u8> {
    let old_binary = install_dir.join("kidobo");
    write_executable(&old_binary, "#!/usr/bin/env bash\nprintf 'kidobo old\\n'\n");
    read_bytes_with_limit(&old_binary, FIXTURE_FILE_READ_LIMIT)
}

fn assert_old_binary_and_no_staging_files(install_dir: &Path, expected: &[u8]) {
    assert_eq!(
        read_bytes_with_limit(&install_dir.join("kidobo"), FIXTURE_FILE_READ_LIMIT),
        expected
    );
    let names = fs::read_dir(install_dir)
        .expect("read install dir")
        .map(|entry| {
            entry
                .expect("install entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["kidobo"]);
}

fn write_cleanup_fakes(temp: &TempDir) -> PathBuf {
    let fake_bin = temp.path().join("cleanup-bin");
    let command_script = r#"#!/usr/bin/env bash
set -euo pipefail
name="${0##*/}"
printf '%s %s\n' "${name}" "$*" >> "${KIDOBO_TEST_CLEANUP_LOG}"
if [[ "$name" == ipset && "$1" == list ]]; then
  family=inet
  if [[ "$2" == kidobo-v6 ]]; then family=inet6; fi
  printf 'Name: %s\nType: hash:net\nHeader: family %s\n' "$2" "$family"
elif [[ "$name" == ipset && "$1" == destroy && ${#2} -gt 31 ]]; then
  echo "Syntax error: invalid setname '${2}'" >&2
  exit 2
elif [[ "${name}" == "iptables" || "${name}" == "ip6tables" ]]; then
  args=" $* "
  if [[ "$1" == -V ]]; then printf '%s v1.8.10 (nf_tables)\n' "$name"; fi
  if [[ "${args}" == *" -S " ]]; then printf '%s\n' '-P INPUT ACCEPT'; fi
  if [[ "${args}" == *" -D INPUT "* ]]; then
    echo "Bad rule (does a matching rule exist in that chain?)." >&2
    exit 1
  fi
  if [[ "${KIDOBO_TEST_FAIL_CLEANUP:-}" == "${name}" && "${args}" == *" -F "* ]]; then
    echo "injected cleanup failure" >&2
    exit 42
  fi
fi
exit 0
"#;
    for binary in ["iptables", "ip6tables", "ipset", "systemctl"] {
        write_executable(&fake_bin.join(binary), command_script);
    }
    write_executable(
        &fake_bin.join("sudo"),
        "#!/usr/bin/env bash\nset -euo pipefail\n[[ \"${1:-}\" == \"-n\" ]]\nshift\nexec \"$@\"\n",
    );
    fake_bin
}

struct DefaultUninstallFixture {
    temp: TempDir,
    root: PathBuf,
    install_dir: PathBuf,
    log: PathBuf,
}

impl DefaultUninstallFixture {
    fn new() -> Self {
        let temp = TempDir::new().expect("tempdir");
        let root = temp.path().join("root");
        let install_dir = temp.path().join("bin");
        let log = temp.path().join("events");
        for artifact in [
            "config/config.toml",
            "data/blocklist.txt",
            "cache/remote.cache",
            "systemd/system/kidobo-sync.service",
            "systemd/system/kidobo-sync.timer",
        ] {
            let path = root.join(artifact);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, "preserve").expect("write artifact");
        }
        write_executable(
            &install_dir.join("kidobo"),
            r#"#!/bin/bash
if [[ "$*" == "flush --preflight" ]]; then
    case "${KIDOBO_TEST_PREFLIGHT:-legacy}" in
        legacy) printf "%s\n" "error: unexpected argument '--preflight' found" >&2; exit 2 ;;
        success) exit 0 ;;
        unavailable) printf '%s\n' "full flush requires nft" >&2; exit 1 ;;
    esac
fi
printf 'flush\n' >> "$KIDOBO_TEST_EVENTS"
exit "${KIDOBO_TEST_FLUSH_STATUS:-0}"
"#,
        );
        let fake_bin = temp.path().join("fake-bin");
        for binary in ["ipset", "iptables", "ip6tables"] {
            write_executable(
                &fake_bin.join(binary),
                "#!/bin/bash\n[[ ( \"$*\" == -V || \"$*\" == version ) && \"${KIDOBO_TEST_MISSING_TOOL:-}\" != \"${0##*/}\" ]]\n",
            );
        }
        write_executable(
            &fake_bin.join("systemctl"),
            r#"#!/bin/bash
set -euo pipefail
action="$1"
unit="${@: -1}"
printf '%s %s\n' "$action" "$unit" >> "$KIDOBO_TEST_EVENTS"
interrupt_at() {
    if [[ "${KIDOBO_TEST_INTERRUPT_AT:-}" == "$1" ]]; then
        kill -s "$KIDOBO_TEST_SIGNAL" "$KIDOBO_TEST_INSTALLER_PID"
    fi
}
case "$action" in
  show)
    if [[ "$unit" == "kidobo-sync.timer" ]]; then
      [[ "${KIDOBO_TEST_TIMER_QUERY_FAIL:-0}" == 0 ]] || exit 1
      printf 'LoadState=%s\nActiveState=%s\nJob=%s\nUnitFileState=%s\n' "${KIDOBO_TEST_TIMER_LOAD:-loaded}" "$(<"$KIDOBO_TEST_ROOT/active")" "${KIDOBO_TEST_TIMER_JOB-}" "$(<"$KIDOBO_TEST_ROOT/enablement")"
    else
      [[ "${KIDOBO_TEST_SERVICE_QUERY_FAIL:-0}" == 0 ]] || exit 1
      printf 'LoadState=%s\nActiveState=%s\nJob=%s\n' "${KIDOBO_TEST_SERVICE_LOAD:-loaded}" "${KIDOBO_TEST_SERVICE_ACTIVE:-inactive}" "${KIDOBO_TEST_SERVICE_JOB-}"
    fi ;;
  stop)
    echo inactive > "$KIDOBO_TEST_ROOT/active"
    interrupt_at stop
    exit "${KIDOBO_TEST_STOP_STATUS:-0}" ;;
  start)
    [[ "${KIDOBO_TEST_START_STATUS:-0}" == 0 ]] || exit "$KIDOBO_TEST_START_STATUS"
    echo active > "$KIDOBO_TEST_ROOT/active" ;;
  disable)
    echo disabled > "$KIDOBO_TEST_ROOT/enablement"
    interrupt_at disable
    exit "${KIDOBO_TEST_DISABLE_STATUS:-0}" ;;
  enable)
    [[ "${KIDOBO_TEST_ENABLE_STATUS:-0}" == 0 ]] || exit "$KIDOBO_TEST_ENABLE_STATUS"
    if [[ "$2" == --runtime ]]; then state=enabled-runtime; else state=enabled; fi
    echo "$state" > "$KIDOBO_TEST_ROOT/enablement" ;;
  daemon-reload) exit 0 ;;
  *) echo "unexpected systemctl action" >&2; exit 99 ;;
esac
"#,
        );
        write_executable(
            &fake_bin.join("rm"),
            r#"#!/bin/bash
printf 'remove\n' >> "$KIDOBO_TEST_EVENTS"
if [[ "${KIDOBO_TEST_FAIL_REMOVE:-}" == "${!#}" ]]; then exit 1; fi
/bin/rm "$@" || exit 1
if [[ "${KIDOBO_TEST_SIGNAL_AFTER_REMOVE:-}" == "${!#}" ]]; then
    kill -TERM "$KIDOBO_TEST_INSTALLER_PID"
fi
"#,
        );
        Self {
            temp,
            root,
            install_dir,
            log,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new("bash");
        command
            .args([
                "-c",
                r#"
source "$INSTALLER"
export KIDOBO_TEST_INSTALLER_PID="$BASHPID"
echo "${KIDOBO_TEST_TIMER_ACTIVE:-active}" > "$KIDOBO_TEST_ROOT/active"
echo "${KIDOBO_TEST_TIMER_ENABLEMENT-enabled}" > "$KIDOBO_TEST_ROOT/enablement"
run_with_optional_sudo() { "$@"; }
sudo() { [[ "$1" == "-n" ]]; shift; "$@"; }
resolve_uninstall_paths() {
    CONFIG_DIR="$KIDOBO_TEST_ROOT/config"
    DATA_DIR="$KIDOBO_TEST_ROOT/data"
    CACHE_DIR="$KIDOBO_TEST_ROOT/cache"
    SYSTEMD_DIR="$KIDOBO_TEST_ROOT/systemd/system"
    RUNTIME_DIR="$KIDOBO_TEST_ROOT/run"
    PID1_COMM="$KIDOBO_TEST_ROOT/init-name"
    mkdir -p "$RUNTIME_DIR"
    printf '%s\n' "${KIDOBO_TEST_BOOT:-systemd}" > "$PID1_COMM"
    OFFLINE_UNIT_DIRS=("$SYSTEMD_DIR")
    SYSTEMD_SERVICE_PATH="$SYSTEMD_DIR/kidobo-sync.service"
    SYSTEMD_TIMER_PATH="$SYSTEMD_DIR/kidobo-sync.timer"
}
uninstall_artifacts
"#,
            ])
            .env("INSTALLER", installer_path())
            .env_remove("KIDOBO_ROOT")
            .env("KIDOBO_INSTALL_DIR", &self.install_dir)
            .env("KIDOBO_TEST_ROOT", &self.root)
            .env("KIDOBO_TEST_EVENTS", &self.log)
            .env("PATH", path_with_prefix(&self.temp.path().join("fake-bin")));
        command
    }

    fn use_current_binary(&self) -> Command {
        fs::write(
            self.root.join("config/config.toml"),
            "[ipset]\nset_name='kidobo'\n",
        )
        .expect("valid config");
        fs::write(self.root.join("data/blocklist.txt"), "203.0.113.7\n").expect("saved ban");
        write_executable(
            &self.install_dir.join("kidobo"),
            r#"#!/bin/bash
set -euo pipefail
if [[ "$*" == 'flush --preflight' ]]; then
    KIDOBO_ROOT="$KIDOBO_TEST_ROOT" exec "$KIDOBO_TEST_BINARY" "$@"
fi
[[ "$#" == 1 && "$1" == flush ]]
printf 'flush\n' >> "$KIDOBO_TEST_EVENTS"
KIDOBO_ROOT="$KIDOBO_TEST_ROOT" "$KIDOBO_TEST_BINARY" "$@"
printf 'flush-complete\n' >> "$KIDOBO_TEST_EVENTS"
"#,
        );
        let cleanup_bin = write_cleanup_fakes(&self.temp);
        for tool in ["sudo", "ipset", "iptables", "ip6tables"] {
            fs::copy(
                cleanup_bin.join(tool),
                self.temp.path().join("fake-bin").join(tool),
            )
            .expect("install fake firewall command");
        }
        let mut command = self.command();
        command
            .env("KIDOBO_TEST_BINARY", env!("CARGO_BIN_EXE_kidobo"))
            .env("KIDOBO_TEST_SANDBOX", "1")
            .env("TMPDIR", self.temp.path())
            .env("KIDOBO_TEST_CLEANUP_LOG", &self.log)
            .env_remove("INVOCATION_ID")
            .env_remove("JOURNAL_STREAM");
        command
    }

    fn events(&self) -> Vec<String> {
        read_to_string_with_limit(&self.log, FIXTURE_FILE_READ_LIMIT)
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn assert_preserved(&self) {
        for artifact in [
            "config/config.toml",
            "data/blocklist.txt",
            "cache/remote.cache",
            "systemd/system/kidobo-sync.service",
            "systemd/system/kidobo-sync.timer",
        ] {
            assert_eq!(
                read_to_string_with_limit(&self.root.join(artifact), FIXTURE_FILE_READ_LIMIT),
                "preserve"
            );
        }
        assert!(self.install_dir.join("kidobo").exists());
    }
}

#[test]
fn terminal_uninstall_completes_real_flush_before_removing_artifacts() {
    let fixture = DefaultUninstallFixture::new();
    let output = PtyCommand::spawn(
        fixture.use_current_binary(),
        80,
        OutputDestination::Terminal,
    )
    .respond_after("running kidobo flush", "n\n");

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(!output.stdout.contains("[y/N]"), "{output:?}");
    assert!(output.stderr.contains("Warning: full flush"), "{output:?}");
    let events = fixture.events();
    let inspected = events
        .iter()
        .position(|event| event == "ipset list kidobo -terse")
        .expect("inspect set identity before cleanup");
    let destroyed = events
        .iter()
        .position(|event| event == "ipset destroy kidobo")
        .expect("actual CLI must invoke the fake cleanup backend");
    let flushed = events
        .iter()
        .position(|event| event == "flush-complete")
        .expect("flush completed");
    let disabled = events
        .iter()
        .position(|event| event == "disable kidobo-sync.timer")
        .expect("timer disabled");
    let removed = events
        .iter()
        .position(|event| event == "remove")
        .expect("artifact removal");
    assert!(
        inspected < destroyed && destroyed < flushed && flushed < disabled && disabled < removed,
        "{events:?}"
    );
    for path in ["config", "data", "cache"] {
        assert!(!fixture.root.join(path).exists(), "retained {path}");
    }
    assert!(!fixture.install_dir.join("kidobo").exists());
}

#[test]
fn terminal_uninstall_retains_saved_state_and_restores_timer_when_flush_clears_cache() {
    let fixture = DefaultUninstallFixture::new();
    let remote_cache = fixture.root.join("cache/remote");
    fs::create_dir(&remote_cache).expect("remote cache directory");
    let cached_feed = remote_cache.join("cached-feed");
    fs::write(&cached_feed, "203.0.113.7\n").expect("cached feed");
    let mut command = fixture.use_current_binary();
    command.env("KIDOBO_TEST_FAIL_CLEANUP", "iptables");
    let output = PtyCommand::spawn(command, 80, OutputDestination::Terminal)
        .respond_after("running kidobo flush", "n\n");

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!output.stdout.contains("[y/N]"), "{output:?}");
    assert!(
        output.stderr.contains("config-aware flush failed"),
        "{output:?}"
    );
    assert!(
        output.stderr.contains(
            "Firewall rules or source caches, including ASN prefixes, may already have been removed"
        ),
        "{output:?}"
    );
    let events = fixture.events();
    assert!(
        events
            .iter()
            .any(|event| event.starts_with("iptables -w 5 -F ")),
        "{events:?}"
    );
    assert_eq!(
        events.last().map(String::as_str),
        Some("start kidobo-sync.timer")
    );
    assert!(
        !events.iter().any(|event| event == "remove"
            || event == "flush-complete"
            || event.starts_with("disable ")),
        "{events:?}"
    );
    assert!(fixture.install_dir.join("kidobo").exists());
    assert!(remote_cache.is_dir());
    assert!(!cached_feed.exists(), "flush should clear the remote cache");
    for artifact in [
        "config/config.toml",
        "data/blocklist.txt",
        "cache/remote.cache",
        "systemd/system/kidobo-sync.service",
        "systemd/system/kidobo-sync.timer",
    ] {
        assert!(fixture.root.join(artifact).is_file(), "removed {artifact}");
    }
    assert_eq!(
        read_to_string_with_limit(&fixture.root.join("data/blocklist.txt"), 1024),
        "203.0.113.7\n"
    );
}

#[test]
fn terminal_uninstall_flush_supports_legacy_binary_with_direct_and_sudo_invocation() {
    for root_override in [true, false] {
        let temp = TempDir::new().expect("tempdir");
        let binary = temp.path().join("kidobo");
        write_executable(
            &binary,
            r#"#!/bin/bash
set -euo pipefail
[[ "$#" == 1 && "$1" == flush ]] || exit 91
[[ ! -t 0 && -t 1 ]] || exit 92
if read -r unexpected; then exit 93; fi
printf 'legacy-cleanup-complete\n'
"#,
        );
        let mut command = Command::new("bash");
        command
            .args([
                "-c",
                r#"
source "$INSTALLER"
sudo() { [[ "$1" == -n ]]; shift; printf 'fake-sudo\n'; "$@"; }
run_config_aware_flush
if [[ -z "$KIDOBO_ROOT_OVERRIDE" && "$EUID" -ne 0 ]]; then
    printf 'sudo-branch-selected\n'
fi
"#,
            ])
            .env("INSTALLER", installer_path())
            .env("KIDOBO_INSTALL_DIR", temp.path())
            .env_remove("KIDOBO_ROOT");
        if root_override {
            command.env("KIDOBO_ROOT", temp.path());
        }
        let output = PtyCommand::spawn(command, 80, OutputDestination::Terminal)
            .respond_after("running kidobo flush", "n\n");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(
            output.stdout.contains("legacy-cleanup-complete"),
            "{output:?}"
        );
        assert!(output.stderr.is_empty(), "{output:?}");
        if output.stdout.contains("sudo-branch-selected") {
            assert!(output.stdout.contains("fake-sudo"), "{output:?}");
        } else {
            assert!(!output.stdout.contains("fake-sudo"), "{output:?}");
        }
    }
}

#[test]
fn uninstall_stops_scheduling_before_flush_and_disables_only_after_success() {
    let fixture = DefaultUninstallFixture::new();
    let output = fixture.command().output().expect("uninstall");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fixture.events(),
        [
            "show kidobo-sync.timer",
            "stop kidobo-sync.timer",
            "show kidobo-sync.service",
            "flush",
            "disable kidobo-sync.timer",
            "remove",
            "remove",
            "daemon-reload daemon-reload",
            "remove",
            "remove",
            "remove",
            "remove",
        ]
    );
    assert!(!fixture.install_dir.join("kidobo").exists());
    assert!(!fixture.root.join("config").exists());
}

#[test]
fn uninstall_rejects_active_pending_or_unverifiable_service_and_restores_timer() {
    for (key, value) in [
        ("KIDOBO_TEST_SERVICE_ACTIVE", "active"),
        ("KIDOBO_TEST_SERVICE_ACTIVE", "activating"),
        ("KIDOBO_TEST_SERVICE_ACTIVE", "deactivating"),
        ("KIDOBO_TEST_SERVICE_JOB", "42"),
        ("KIDOBO_TEST_SERVICE_JOB", "unknown"),
        ("KIDOBO_TEST_SERVICE_QUERY_FAIL", "1"),
    ] {
        let fixture = DefaultUninstallFixture::new();
        let output = fixture
            .command()
            .env(key, value)
            .output()
            .expect("uninstall");
        assert_eq!(output.status.code(), Some(1), "{key}={value}");
        assert_eq!(
            fixture.events(),
            [
                "show kidobo-sync.timer",
                "stop kidobo-sync.timer",
                "show kidobo-sync.service",
                "start kidobo-sync.timer"
            ]
        );
        fixture.assert_preserved();
    }
}

#[test]
fn uninstall_rejects_unknown_timer_state_before_stopping_it() {
    for (key, value) in [
        ("KIDOBO_TEST_TIMER_QUERY_FAIL", "1"),
        ("KIDOBO_TEST_TIMER_ACTIVE", "unknown"),
        ("KIDOBO_TEST_TIMER_ENABLEMENT", ""),
        ("KIDOBO_TEST_TIMER_ENABLEMENT", "linked"),
        ("KIDOBO_TEST_TIMER_ENABLEMENT", "linked-runtime"),
        ("KIDOBO_TEST_TIMER_ENABLEMENT", "unrecognized"),
        ("KIDOBO_TEST_TIMER_JOB", "42"),
    ] {
        let fixture = DefaultUninstallFixture::new();
        let output = fixture
            .command()
            .env(key, value)
            .output()
            .expect("uninstall");
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(fixture.events(), ["show kidobo-sync.timer"]);
        fixture.assert_preserved();
    }
}

#[test]
fn uninstall_removes_disabled_and_static_timers_without_changing_enablement() {
    for state in ["disabled", "static"] {
        let fixture = DefaultUninstallFixture::new();
        let output = fixture
            .command()
            .env("KIDOBO_TEST_TIMER_ENABLEMENT", state)
            .output()
            .expect("uninstall stopped timer");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            read_to_string_with_limit(&fixture.root.join("enablement"), 64).trim(),
            state
        );
        assert!(
            !fixture
                .events()
                .iter()
                .any(|event| event.starts_with("disable "))
        );
        assert!(!fixture.install_dir.join("kidobo").exists());
    }
}

#[test]
fn uninstall_restores_active_timer_after_stop_flush_or_disable_failure() {
    for (key, middle) in [
        ("KIDOBO_TEST_STOP_STATUS", vec![]),
        (
            "KIDOBO_TEST_FLUSH_STATUS",
            vec!["show kidobo-sync.service", "flush"],
        ),
        (
            "KIDOBO_TEST_DISABLE_STATUS",
            vec![
                "show kidobo-sync.service",
                "flush",
                "disable kidobo-sync.timer",
                "enable kidobo-sync.timer",
            ],
        ),
    ] {
        let fixture = DefaultUninstallFixture::new();
        let output = fixture.command().env(key, "1").output().expect("uninstall");
        assert_eq!(output.status.code(), Some(1));
        let mut expected = vec!["show kidobo-sync.timer", "stop kidobo-sync.timer"];
        expected.extend(middle);
        expected.push("start kidobo-sync.timer");
        assert_eq!(fixture.events(), expected);
        fixture.assert_preserved();
    }
}

#[test]
fn interrupted_uninstall_restores_activity_and_enablement_before_removal() {
    for (stage, signal, exit, active, enablement) in [
        ("stop", "INT", 130, "active", "disabled"),
        ("disable", "TERM", 143, "active", "enabled"),
        ("disable", "INT", 130, "inactive", "enabled-runtime"),
        ("stop", "HUP", 129, "active", "static"),
    ] {
        let fixture = DefaultUninstallFixture::new();
        let output = fixture
            .command()
            .env("KIDOBO_TEST_INTERRUPT_AT", stage)
            .env("KIDOBO_TEST_SIGNAL", signal)
            .env("KIDOBO_TEST_TIMER_ACTIVE", active)
            .env("KIDOBO_TEST_TIMER_ENABLEMENT", enablement)
            .output()
            .expect("uninstall interrupted by fake systemctl");
        assert_eq!(output.status.code(), Some(exit), "{output:?}");
        for (file, expected) in [("active", active), ("enablement", enablement)] {
            assert_eq!(
                read_to_string_with_limit(&fixture.root.join(file), 64).trim(),
                expected,
                "{stage} {signal} {active} {enablement}"
            );
        }
        fixture.assert_preserved();
    }
}

#[test]
fn timer_recovery_ends_on_actual_artifact_removal() {
    for remove_first_unit in [false, true] {
        let fixture = DefaultUninstallFixture::new();
        let timer = fixture.root.join("systemd/system/kidobo-sync.timer");
        let service = fixture.root.join("systemd/system/kidobo-sync.service");
        let failed_path = if remove_first_unit {
            fs::remove_file(&timer).expect("timer installed outside the managed unit directory");
            &service
        } else {
            &timer
        };
        let output = fixture
            .command()
            .env("KIDOBO_TEST_FAIL_REMOVE", failed_path)
            .output()
            .expect("fail first unit removal");
        assert_eq!(output.status.code(), Some(1));
        assert!(fixture.events().ends_with(&[
            "remove".to_string(),
            "enable kidobo-sync.timer".to_string(),
            "start kidobo-sync.timer".to_string(),
        ]));
        assert!(service.is_file());
        assert!(fixture.install_dir.join("kidobo").is_file());
    }
    let fixture = DefaultUninstallFixture::new();
    let timer = fixture.root.join("systemd/system/kidobo-sync.timer");
    let output = fixture
        .command()
        .env("KIDOBO_TEST_SIGNAL_AFTER_REMOVE", &timer)
        .output()
        .expect("signal after unlinking the timer");
    assert_eq!(output.status.code(), Some(143));
    assert!(!timer.exists());
    assert_eq!(fixture.events().last().map(String::as_str), Some("remove"));
}

#[test]
fn uninstall_reports_timer_restoration_failure() {
    let fixture = DefaultUninstallFixture::new();
    let output = fixture
        .command()
        .env("KIDOBO_TEST_FLUSH_STATUS", "1")
        .env("KIDOBO_TEST_START_STATUS", "1")
        .output()
        .expect("uninstall");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("failed to restore previously active kidobo-sync.timer")
    );
    assert_eq!(
        fixture.events().last().map(String::as_str),
        Some("start kidobo-sync.timer")
    );
    fixture.assert_preserved();
}

#[test]
fn interrupted_uninstall_still_restarts_timer_if_reenabling_fails() {
    let fixture = DefaultUninstallFixture::new();
    let output = fixture
        .command()
        .env("KIDOBO_TEST_INTERRUPT_AT", "disable")
        .env("KIDOBO_TEST_SIGNAL", "TERM")
        .env("KIDOBO_TEST_ENABLE_STATUS", "1")
        .output()
        .expect("interrupted uninstall");
    assert_eq!(output.status.code(), Some(143));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("failed to restore previous enabled state for kidobo-sync.timer")
    );
    assert_eq!(
        read_to_string_with_limit(&fixture.root.join("active"), 64).trim(),
        "active"
    );
    fixture.assert_preserved();
}

#[test]
fn uninstall_does_not_start_a_previously_inactive_timer_after_failure() {
    let fixture = DefaultUninstallFixture::new();
    let output = fixture
        .command()
        .env("KIDOBO_TEST_TIMER_ACTIVE", "inactive")
        .env("KIDOBO_TEST_FLUSH_STATUS", "1")
        .output()
        .expect("uninstall");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        fixture.events(),
        [
            "show kidobo-sync.timer",
            "stop kidobo-sync.timer",
            "show kidobo-sync.service",
            "flush"
        ]
    );
    fixture.assert_preserved();
}

#[test]
fn uninstall_accepts_absent_timer_and_service_without_changing_scheduling() {
    let fixture = DefaultUninstallFixture::new();
    let output = fixture
        .command()
        .env("KIDOBO_TEST_TIMER_LOAD", "not-found")
        .env("KIDOBO_TEST_TIMER_ACTIVE", "inactive")
        .env("KIDOBO_TEST_SERVICE_LOAD", "not-found")
        .output()
        .expect("uninstall");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fixture.events(),
        [
            "show kidobo-sync.timer",
            "show kidobo-sync.service",
            "flush",
            "remove",
            "remove",
            "daemon-reload daemon-reload",
            "remove",
            "remove",
            "remove",
            "remove"
        ]
    );
}

#[test]
fn default_uninstall_preserves_scheduling_and_files_when_cleanup_tools_are_missing() {
    for missing in ["ipset", "iptables", "ip6tables"] {
        let fixture = DefaultUninstallFixture::new();
        let output = fixture
            .command()
            .env("KIDOBO_TEST_MISSING_TOOL", missing)
            .output()
            .expect("uninstall");
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("requires {missing}")));
        assert!(
            !fixture.log.exists(),
            "destructive steps or systemd were called"
        );
        fixture.assert_preserved();
    }
}

#[test]
fn default_uninstall_uses_backend_aware_preflight_before_scheduling_or_removal() {
    let native = DefaultUninstallFixture::new();
    let output = native
        .command()
        .env("KIDOBO_TEST_PREFLIGHT", "success")
        .env("KIDOBO_TEST_MISSING_TOOL", "ipset")
        .output()
        .expect("native uninstall");
    assert!(output.status.success(), "{output:?}");
    assert!(native.events().iter().any(|event| event == "flush"));
    assert!(!native.install_dir.join("kidobo").exists());

    let unavailable = DefaultUninstallFixture::new();
    let output = unavailable
        .command()
        .env("KIDOBO_TEST_PREFLIGHT", "unavailable")
        .output()
        .expect("missing native prerequisite");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires nft"));
    assert!(!unavailable.log.exists());
    unavailable.assert_preserved();
}

#[test]
fn non_systemd_uninstall_requires_absent_timer_enablement_and_never_contacts_a_manager() {
    let fixture = DefaultUninstallFixture::new();
    let wants = fixture.root.join("systemd/system/timers.target.wants");
    let dependency_dir = fixture.temp.path().join("dependencies");
    fs::create_dir(&dependency_dir).expect("timer wants");
    std::os::unix::fs::symlink(dependency_dir, &wants).expect("linked dependency directory");
    let link = wants.join("kidobo-sync.timer");
    std::os::unix::fs::symlink("../kidobo-sync.timer", &link).expect("timer enablement");
    let run = || {
        fixture
            .command()
            .env("KIDOBO_TEST_BOOT", "other")
            .output()
            .expect("uninstall")
    };
    let rejected = run();
    assert_eq!(rejected.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("enablement link"));
    assert!(!fixture.log.exists());
    fixture.assert_preserved();
    fs::remove_file(link).expect("remove fixture enablement");
    let permitted = run();
    assert!(permitted.status.success(), "{permitted:?}");
    let events = fixture.events();
    assert_eq!(events.first().map(String::as_str), Some("flush"));
    assert!(events.iter().skip(1).all(|event| event == "remove"));
    assert!(!fixture.root.join("config").exists());
}

#[test]
fn installer_validates_checksum_and_installs_the_verified_binary() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    install_old_binary(&install_dir);
    let release_dir = prepare_release_fixture(
        &temp,
        "#!/usr/bin/env bash\n[[ \"${1:-}\" == \"--version\" ]]\nprintf 'kidobo 9.8.7\\n'\n",
    );

    let output = installer_command(&temp, &release_dir, &install_dir)
        .output()
        .expect("run installer");

    assert!(
        output.status.success(),
        "installer failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let installed_version = Command::new(install_dir.join("kidobo"))
        .arg("--version")
        .output()
        .expect("run installed binary");
    assert!(installed_version.status.success());
    assert_eq!(installed_version.stdout, b"kidobo 9.8.7\n");
}

#[test]
fn installer_refuses_to_place_staged_binary_inside_destination_directory() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    let destination = install_dir.join("kidobo");
    fs::create_dir_all(&destination).expect("create destination directory");
    fs::write(destination.join("sentinel"), "existing contents").expect("write sentinel");
    let release_dir =
        prepare_release_fixture(&temp, "#!/usr/bin/env bash\nprintf 'kidobo 9.8.7\\n'\n");
    write_executable(&temp.path().join("fake-bin/sudo"), "#!/bin/sh\nexit 1\n");

    let output = installer_command(&temp, &release_dir, &install_dir)
        .output()
        .expect("run installer");

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to atomically install"));
    assert_eq!(fs::read_dir(&install_dir).expect("install dir").count(), 1);
    assert_eq!(fs::read_dir(&destination).expect("destination").count(), 1);
    assert_eq!(
        read_to_string_with_limit(&destination.join("sentinel"), FIXTURE_FILE_READ_LIMIT),
        "existing contents"
    );
}

#[test]
fn installer_replaces_destination_symlink_without_writing_into_referent() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    let destination = install_dir.join("kidobo");
    let referent = temp.path().join("outside");
    fs::create_dir(&install_dir).expect("create install dir");
    fs::create_dir(&referent).expect("create symlink referent");
    std::os::unix::fs::symlink(&referent, &destination).expect("link destination");
    let binary_script = "#!/usr/bin/env bash\nprintf 'kidobo 9.8.7\\n'\n";
    let release_dir = prepare_release_fixture(&temp, binary_script);

    let output = installer_command(&temp, &release_dir, &install_dir)
        .output()
        .expect("run installer");

    assert!(output.status.success(), "{output:?}");
    assert!(
        fs::symlink_metadata(&destination)
            .expect("destination metadata")
            .is_file()
    );
    assert_eq!(
        read_to_string_with_limit(&destination, FIXTURE_FILE_READ_LIMIT),
        binary_script
    );
    assert_eq!(fs::read_dir(&referent).expect("referent").count(), 0);
    assert_eq!(fs::read_dir(&install_dir).expect("install dir").count(), 1);
}

#[test]
fn installer_uses_explicit_release_base_url_for_assets() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    let release_dir = prepare_release_fixture(
        &temp,
        r#"#!/usr/bin/env bash
[[ "${1:-}" == "--version" ]]
printf 'kidobo 9.8.7\n'
"#,
    );
    let request_log = temp.path().join("curl-requests");
    let base_url = "http://127.0.0.1:8765/releases/v9.8.7/";

    let output = installer_command(&temp, &release_dir, &install_dir)
        .env("KIDOBO_RELEASE_BASE_URL", base_url)
        .env("KIDOBO_TEST_CURL_LOG", &request_log)
        .output()
        .expect("run installer");

    assert!(
        output.status.success(),
        "installer failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        read_to_string_with_limit(&request_log, FIXTURE_FILE_READ_LIMIT),
        format!(
            "http://127.0.0.1:8765/releases/v9.8.7/kidobo-{TEST_VERSION}-linux-x86_64.tar.gz\nhttp://127.0.0.1:8765/releases/v9.8.7/SHA256SUMS\n"
        )
    );
}

#[test]
fn installer_requires_explicit_version_with_release_base_url() {
    let temp = TempDir::new().expect("tempdir");
    let release_dir =
        prepare_release_fixture(&temp, "#!/usr/bin/env bash\nprintf 'kidobo 9.8.7\\n'\n");
    let install_dir = temp.path().join("bin");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    let request_log = temp.path().join("curl-requests");
    let mut command = Command::new(installer_path());
    command
        .env(
            "KIDOBO_RELEASE_BASE_URL",
            "http://127.0.0.1:8765/releases/latest",
        )
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .env("KIDOBO_TEST_RELEASE_DIR", &release_dir)
        .env("KIDOBO_TEST_CURL_LOG", &request_log)
        .env("PATH", path_with_prefix(&temp.path().join("fake-bin")));

    let output = command.output().expect("run installer");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("KIDOBO_RELEASE_BASE_URL requires --version")
    );
    assert!(!request_log.exists());
}

#[test]
fn installer_rejects_wrong_missing_and_ambiguous_checksums_without_replacement() {
    for checksum_case in ["wrong", "missing", "ambiguous"] {
        let temp = TempDir::new().expect("tempdir");
        let install_dir = temp.path().join("bin");
        fs::create_dir_all(&install_dir).expect("mkdir install");
        let old_binary = install_old_binary(&install_dir);
        let release_dir =
            prepare_release_fixture(&temp, "#!/usr/bin/env bash\nprintf 'kidobo 9.8.7\\n'\n");
        let checksum_path = release_dir.join("SHA256SUMS");
        let valid = read_to_string_with_limit(&checksum_path, FIXTURE_FILE_READ_LIMIT);
        match checksum_case {
            "wrong" => fs::write(
                &checksum_path,
                format!(
                    "{}  kidobo-{TEST_VERSION}-linux-x86_64.tar.gz\n",
                    "0".repeat(64)
                ),
            )
            .expect("write wrong checksum"),
            "missing" => fs::write(&checksum_path, "unrelated  other.tar.gz\n")
                .expect("write missing checksum"),
            "ambiguous" => fs::write(&checksum_path, format!("{valid}{valid}"))
                .expect("write ambiguous checksum"),
            _ => unreachable!(),
        }

        let output = installer_command(&temp, &release_dir, &install_dir)
            .output()
            .expect("run installer");

        assert!(
            !output.status.success(),
            "{checksum_case} checksum succeeded"
        );
        assert_old_binary_and_no_staging_files(&install_dir, &old_binary);
    }
}

#[test]
fn installer_rejects_partial_checksum_output_without_replacement() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    let old_binary = install_old_binary(&install_dir);
    let release_dir =
        prepare_release_fixture(&temp, "#!/usr/bin/env bash\nprintf 'kidobo 9.8.7\\n'\n");
    write_executable(
        &temp.path().join("fake-bin/awk"),
        "#!/usr/bin/env bash\nset -e\ncat -- SHA256SUMS\nexit 42\n",
    );

    let output = installer_command(&temp, &release_dir, &install_dir)
        .output()
        .expect("run installer");

    assert!(
        !output.status.success(),
        "installer accepted a failed checksum extractor"
    );
    assert_old_binary_and_no_staging_files(&install_dir, &old_binary);
}

#[test]
fn installer_download_failure_preserves_the_existing_binary() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    let old_binary = install_old_binary(&install_dir);
    let release_dir =
        prepare_release_fixture(&temp, "#!/usr/bin/env bash\nprintf 'kidobo 9.8.7\\n'\n");

    let output = installer_command(&temp, &release_dir, &install_dir)
        .env("KIDOBO_TEST_CURL_FAIL", "1")
        .output()
        .expect("run installer");

    assert!(!output.status.success());
    assert_old_binary_and_no_staging_files(&install_dir, &old_binary);
}

#[test]
fn installer_extract_failure_preserves_the_existing_binary() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    let old_binary = install_old_binary(&install_dir);
    let release_dir =
        prepare_release_fixture(&temp, "#!/usr/bin/env bash\nprintf 'kidobo 9.8.7\\n'\n");
    let archive_name = format!("kidobo-{TEST_VERSION}-linux-x86_64.tar.gz");
    fs::write(release_dir.join(&archive_name), "not an archive").expect("corrupt archive");
    write_checksum_file(&release_dir, &archive_name);

    let output = installer_command(&temp, &release_dir, &install_dir)
        .output()
        .expect("run installer");

    assert!(!output.status.success());
    assert_old_binary_and_no_staging_files(&install_dir, &old_binary);
}

#[test]
fn installer_staging_failure_preserves_the_existing_binary() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    let old_binary = install_old_binary(&install_dir);
    let release_dir =
        prepare_release_fixture(&temp, "#!/usr/bin/env bash\nprintf 'kidobo 9.8.7\\n'\n");
    write_executable(
        &temp.path().join("fake-bin/install"),
        "#!/usr/bin/env bash\nexit 41\n",
    );
    write_executable(
        &temp.path().join("fake-bin/sudo"),
        "#!/usr/bin/env bash\nexit 42\n",
    );

    let output = installer_command(&temp, &release_dir, &install_dir)
        .output()
        .expect("run installer");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("failed to stage kidobo for installation")
    );
    assert_old_binary_and_no_staging_files(&install_dir, &old_binary);
}

#[test]
fn installer_version_verification_failure_preserves_the_existing_binary() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    let old_binary = install_old_binary(&install_dir);
    let release_dir =
        prepare_release_fixture(&temp, "#!/usr/bin/env bash\nprintf 'kidobo 1.0.0\\n'\n");

    let output = installer_command(&temp, &release_dir, &install_dir)
        .output()
        .expect("run installer");

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unexpected version"));
    assert_old_binary_and_no_staging_files(&install_dir, &old_binary);
}

#[test]
fn installer_runs_when_read_from_standard_input() {
    let temp = TempDir::new().expect("tempdir");
    let binary_script = "#!/bin/bash\nprintf 'kidobo 9.8.7\\n'\n";
    let release_dir = prepare_release_fixture(&temp, binary_script);
    let install_dir = temp.path().join("installed");
    fs::create_dir(&install_dir).expect("temporary install directory");
    let privileged = temp.path().join("fake-bin/sudo");
    write_executable(
        &privileged,
        "#!/bin/bash\necho 'unexpected privilege fallback' >&2\nexit 99\n",
    );
    let output = Command::new("bash")
        .args(["-s", "--", "--version", TEST_VERSION])
        .stdin(Stdio::from(
            fs::File::open(installer_path()).expect("open installer"),
        ))
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .env("KIDOBO_ROOT", temp.path().join("runtime"))
        .env("KIDOBO_TEST_RELEASE_DIR", &release_dir)
        .env("PATH", path_with_prefix(&temp.path().join("fake-bin")))
        .output()
        .expect("install through stdin using isolated release assets");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        read_bytes_with_limit(&install_dir.join("kidobo"), FIXTURE_FILE_READ_LIMIT),
        binary_script.as_bytes()
    );
}

#[test]
fn run_init_after_install_propagates_target_failure_status() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    write_executable(
        &install_dir.join("kidobo"),
        "#!/usr/bin/env bash\nexit 23\n",
    );
    let init_log = temp.path().join("init.log");

    let status = Command::new("bash")
        .arg("-c")
        .arg("source \"$INSTALLER\"; sudo() { \"$@\"; }; run_init_after_install \"$INIT_LOG\"")
        .env("INSTALLER", installer_path())
        .env("INIT_LOG", &init_log)
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .status()
        .expect("run bash");

    assert_eq!(status.code(), Some(23));
}

#[test]
fn init_recovery_requires_successful_capture_and_timer_setup() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    let init_log = temp.path().join("init.log");
    let recovery_log = temp.path().join("recovery.log");
    write_executable(
        &install_dir.join("kidobo"),
        r#"#!/bin/bash
echo 'systemctl reset-failed kidobo-sync.service'
echo 'Unit kidobo-sync.service not loaded' >&2
exit "$INIT_STATUS"
"#,
    );
    let fixture = r#"
source "$INSTALLER"
sudo() { "$@"; }
systemctl() {
    printf '%s\n' "$*" >> "$RECOVERY_LOG"
    if [[ "$1" == daemon-reload ]]; then
        return "$RELOAD_STATUS"
    fi
}
tee() {
    local captured
    captured="$(cat)"
    sleep 0.1
    printf '%s\n' "$captured" >> "$INIT_LOG"
    return "$TEE_STATUS"
}
run_init_after_install "$INIT_LOG"
"#;

    for (init_status, tee_status, reload_status, expected_status, recovery, diagnostic) in [
        (
            "23",
            "0",
            "0",
            0,
            Some(
                "daemon-reload\nreset-failed kidobo-sync.service\nenable --now kidobo-sync.timer\n",
            ),
            "",
        ),
        (
            "23",
            "0",
            "17",
            23,
            Some("daemon-reload\n"),
            "failed to reload systemd daemon during init recovery",
        ),
        ("23", "42", "0", 23, None, "failed to capture"),
        ("0", "42", "0", 42, None, "failed to capture"),
    ] {
        let output = Command::new("bash")
            .args(["-c", fixture])
            .env("INSTALLER", installer_path())
            .env("INIT_LOG", &init_log)
            .env("RECOVERY_LOG", &recovery_log)
            .env("INIT_STATUS", init_status)
            .env("TEE_STATUS", tee_status)
            .env("RELOAD_STATUS", reload_status)
            .env("KIDOBO_INSTALL_DIR", &install_dir)
            .env_remove("KIDOBO_ROOT")
            .output()
            .expect("run bash");

        assert_eq!(output.status.code(), Some(expected_status), "{output:?}");
        if let Some(expected) = recovery {
            assert_eq!(
                read_to_string_with_limit(&recovery_log, FIXTURE_FILE_READ_LIMIT),
                expected
            );
            fs::remove_file(&recovery_log).expect("remove recovery log");
        } else {
            assert!(!recovery_log.exists());
        }
        if !diagnostic.is_empty() {
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(diagnostic),
                "{output:?}"
            );
        }
    }
}

#[test]
fn custom_root_init_uses_direct_path_without_sudo() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    let root = temp.path().join("root with spaces");
    let observed_root = temp.path().join("observed-root");
    let sudo_marker = temp.path().join("sudo-called");
    write_executable(
        &install_dir.join("kidobo"),
        "#!/usr/bin/env bash\nset -euo pipefail\n[[ \"${1:-}\" == \"init\" ]]\nprintf '%s' \"${KIDOBO_ROOT-}\" > \"${KIDOBO_TEST_OBSERVED_ROOT}\"\n",
    );
    let init_log = temp.path().join("init.log");

    let status = Command::new("bash")
        .arg("-c")
        .arg(
            "source \"$INSTALLER\"; \
             sudo() { : > \"$SUDO_MARKER\"; return 99; }; \
             run_init_after_install \"$INIT_LOG\"",
        )
        .env("INSTALLER", installer_path())
        .env("INIT_LOG", &init_log)
        .env("SUDO_MARKER", &sudo_marker)
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .env("KIDOBO_ROOT", &root)
        .env("KIDOBO_TEST_OBSERVED_ROOT", &observed_root)
        .status()
        .expect("run bash");

    assert!(status.success());
    assert_eq!(
        read_to_string_with_limit(&observed_root, FIXTURE_FILE_READ_LIMIT),
        root.display().to_string()
    );
    assert!(!sudo_marker.exists());
}

#[test]
fn custom_root_init_provisions_the_running_binary_and_preserves_existing_units() {
    let temp = TempDir::new().expect("tempdir");
    let binary = temp.path().join("installed tools/kidobo");
    fs::create_dir(binary.parent().expect("install directory")).expect("mkdir");
    fs::hard_link(env!("CARGO_BIN_EXE_kidobo"), &binary)
        .or_else(|_| fs::copy(env!("CARGO_BIN_EXE_kidobo"), &binary).map(|_| ()))
        .expect("fixture binary");
    let root = temp.path().join("isolated");
    let initialize = || {
        Command::new(&binary)
            .arg("init")
            .env("KIDOBO_ROOT", &root)
            .env("PATH", temp.path())
            .output()
            .expect("local init")
    };
    let initialized = initialize();
    assert!(initialized.status.success(), "{initialized:?}");
    let service = root.join("systemd/system/kidobo-sync.service");
    let contents = read_to_string_with_limit(&service, FIXTURE_FILE_READ_LIMIT);
    assert!(
        contents
            .lines()
            .any(|line| line == format!("ExecStart=\"{}\" sync", binary.display()))
    );
    fs::write(&service, "# customized unit").expect("customize");
    assert!(initialize().status.success());
    assert_eq!(
        read_to_string_with_limit(&service, FIXTURE_FILE_READ_LIMIT),
        "# customized unit"
    );
}

#[test]
fn host_init_rejects_a_custom_destination_before_replacing_an_install() {
    let temp = TempDir::new().expect("tempdir");
    let directory = temp.path().join("custom");
    let old = install_old_binary(&directory);
    let release = prepare_release_fixture(&temp, "#!/bin/sh\necho 'kidobo 9.8.7'\n");
    let output = installer_command(&temp, &release, &directory)
        .arg("--init")
        .env_remove("KIDOBO_ROOT")
        .output()
        .expect("installer fixture");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("omit --init"));
    assert_old_binary_and_no_staging_files(&directory, &old);
}

#[test]
fn host_init_destination_requires_the_executable_selected_by_host_init() {
    let temp = TempDir::new().expect("tempdir");
    let preferred = temp.path().join("local/bin/kidobo");
    let fallback = temp.path().join("usr/bin/kidobo");
    let check = |target: &Path| {
        Command::new("bash")
            .arg("-c")
            .arg(r#"source "$INSTALLER"; check_host_init_destination "$1" "$2" "$3""#)
            .arg("fixture")
            .arg(target)
            .arg(&preferred)
            .arg(&fallback)
            .env("INSTALLER", installer_path())
            .output()
            .expect("check target")
    };
    assert!(
        check(&preferred).status.success(),
        "fresh preferred location"
    );
    assert!(check(&fallback).status.success(), "fresh fallback location");
    write_executable(&preferred, "#!/bin/sh\nexit 0\n");
    assert!(check(&preferred).status.success());
    let shadowed = check(&fallback);
    assert_eq!(shadowed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&shadowed.stderr).contains("would schedule"));
}

#[test]
fn custom_root_init_preserves_exact_value_through_sudo_env() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    let root = temp.path().join("root with spaces");
    let observed_root = temp.path().join("observed-root");
    write_executable(
        &install_dir.join("kidobo"),
        "#!/usr/bin/env bash\nset -euo pipefail\nif [[ \"${KIDOBO_TEST_ELEVATED:-0}\" != \"1\" ]]; then echo direct >&2; exit 23; fi\necho elevated\n[[ \"${1:-}\" == \"init\" ]]\nprintf '%s' \"${KIDOBO_ROOT-}\" > \"${KIDOBO_TEST_OBSERVED_ROOT}\"\n",
    );
    let init_log = temp.path().join("init.log");

    let status = Command::new("bash")
        .arg("-c")
        .arg(
            "source \"$INSTALLER\"; \
             sudo() { env -i PATH=\"$PATH\" KIDOBO_TEST_ELEVATED=1 KIDOBO_TEST_OBSERVED_ROOT=\"$KIDOBO_TEST_OBSERVED_ROOT\" \"$@\"; }; \
             run_init_after_install \"$INIT_LOG\"",
        )
        .env("INSTALLER", installer_path())
        .env("INIT_LOG", &init_log)
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .env("KIDOBO_ROOT", &root)
        .env("KIDOBO_TEST_OBSERVED_ROOT", &observed_root)
        .status()
        .expect("run bash");

    assert!(status.success());
    assert_eq!(
        read_to_string_with_limit(&observed_root, FIXTURE_FILE_READ_LIMIT),
        root.display().to_string()
    );
    assert_eq!(
        read_to_string_with_limit(&init_log, FIXTURE_FILE_READ_LIMIT),
        "direct\nelevated\n"
    );
}

#[test]
fn custom_root_init_rejects_explicit_empty_value_before_execution() {
    let temp = TempDir::new().expect("tempdir");
    let install_dir = temp.path().join("bin");
    let marker = temp.path().join("target-called");
    write_executable(
        &install_dir.join("kidobo"),
        "#!/usr/bin/env bash\n: > \"${KIDOBO_TEST_MARKER}\"\n",
    );

    let status = Command::new("bash")
        .arg("-c")
        .arg("source \"$INSTALLER\"; run_init_after_install \"$INIT_LOG\"")
        .env("INSTALLER", installer_path())
        .env("INIT_LOG", temp.path().join("init.log"))
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .env("KIDOBO_ROOT", "")
        .env("KIDOBO_TEST_MARKER", &marker)
        .status()
        .expect("run bash");

    assert_eq!(status.code(), Some(1));
    assert!(!marker.exists());

    let old_binary = install_old_binary(&install_dir);
    let release = prepare_release_fixture(&temp, "#!/bin/sh\necho 'kidobo 9.8.7'\n");
    let result = installer_command(&temp, &release, &install_dir)
        .arg("--init")
        .env("KIDOBO_ROOT", "")
        .output()
        .expect("installer fixture");
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("KIDOBO_ROOT must not be empty"));
    assert_old_binary_and_no_staging_files(&install_dir, &old_binary);
}

#[test]
fn uninstall_succeeds_with_disabled_ipv6_and_overlong_derived_set_name() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("root");
    let install_dir = temp.path().join("bin");
    let ipv4_set = "a".repeat(31);
    fs::create_dir_all(&install_dir).expect("mkdir install");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_kidobo"), install_dir.join("kidobo"))
        .expect("link current binary");
    fs::create_dir_all(root.join("config")).expect("mkdir config");
    fs::create_dir_all(root.join("cache")).expect("mkdir cache");
    fs::write(
        root.join("config/config.toml"),
        format!("[ipset]\nset_name='{ipv4_set}'\nenable_ipv6=false\n"),
    )
    .expect("write IPv4-only config");
    fs::write(root.join("cache/sync.lock"), "").expect("create sync lock");
    for directory in ["data", "systemd/system"] {
        fs::create_dir_all(root.join(directory)).expect("mkdir artifact");
    }
    for unit in ["kidobo-sync.service", "kidobo-sync.timer", "other.service"] {
        fs::write(root.join("systemd/system").join(unit), "unit fixture")
            .expect("write unit fixture");
    }

    let cleanup_log = temp.path().join("cleanup.log");
    let fake_bin = write_cleanup_fakes(&temp);

    let output = Command::new("bash")
        .arg("-c")
        .arg("source \"$INSTALLER\"; uninstall_artifacts")
        .env("INSTALLER", installer_path())
        .env("KIDOBO_ROOT", &root)
        .env("KIDOBO_TEST_SANDBOX", "1")
        .env("TMPDIR", temp.path())
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .env("KIDOBO_TEST_CLEANUP_LOG", &cleanup_log)
        .env("PATH", path_with_prefix(&fake_bin))
        .output()
        .expect("run isolated uninstall");

    let log = read_to_string_with_limit(&cleanup_log, FIXTURE_FILE_READ_LIMIT);
    let derived_ipv6_set = format!("{ipv4_set}-v6");
    assert!(
        output.status.success(),
        "uninstall failed: stdout={} stderr={} cleanup log={log}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        log.lines()
            .any(|line| line == format!("ipset destroy {ipv4_set}"))
    );
    assert!(
        log.lines()
            .any(|line| line == "ip6tables -w 5 -F kidobo-input"),
        "IPv6 firewall cleanup missing: {log}"
    );
    assert!(!log.lines().any(|line| line.contains(&derived_ipv6_set)));
    assert!(!install_dir.join("kidobo").exists());
    for artifact in [
        "config",
        "data",
        "cache",
        "systemd/system/kidobo-sync.service",
        "systemd/system/kidobo-sync.timer",
    ] {
        assert!(
            !root.join(artifact).exists(),
            "artifact remains: {artifact}"
        );
    }
    assert_eq!(
        read_to_string_with_limit(
            &root.join("systemd/system/other.service"),
            FIXTURE_FILE_READ_LIMIT
        ),
        "unit fixture"
    );
}

#[test]
fn uninstall_removes_scoped_artifacts_after_successful_flush() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("root");
    let install_dir = temp.path().join("bin");
    let binary = install_dir.join("kidobo");
    write_executable(
        &binary,
        "#!/bin/sh\nprintf 'flush\\n' >> \"$KIDOBO_TEST_CLEANUP_LOG\"\n",
    );
    let cleanup_log = temp.path().join("cleanup.log");
    let fake_bin = write_cleanup_fakes(&temp);
    for directory in ["config", "data", "cache", "systemd/system"] {
        fs::create_dir_all(root.join(directory)).expect("mkdir artifact");
    }

    let status = Command::new("bash")
        .arg("-c")
        .arg("source \"$INSTALLER\"; uninstall_artifacts")
        .env("INSTALLER", installer_path())
        .env("KIDOBO_ROOT", &root)
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .env("KIDOBO_TEST_CLEANUP_LOG", &cleanup_log)
        .env("PATH", path_with_prefix(&fake_bin))
        .status()
        .expect("run bash");

    assert!(status.success());
    assert!(!binary.exists());
    assert!(!root.join("config").exists());
    assert!(!root.join("data").exists());
    assert!(!root.join("cache").exists());
    assert_eq!(
        read_to_string_with_limit(&cleanup_log, FIXTURE_FILE_READ_LIMIT),
        "flush\n"
    );
}

#[test]
fn uninstall_canonicalizes_scoped_root_without_touching_siblings() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("root");
    let root_alias = root.join("unused").join("..");
    let sibling = temp.path().join("keep");
    let install_dir = temp.path().join("bin");
    let binary = install_dir.join("kidobo");
    write_executable(&binary, "#!/usr/bin/env bash\nexit 0\n");
    for directory in ["config", "data", "cache", "systemd/system"] {
        fs::create_dir_all(root.join(directory)).expect("mkdir artifact");
    }
    fs::create_dir_all(&sibling).expect("mkdir sibling");
    fs::write(sibling.join("sentinel"), "preserve").expect("write sentinel");

    let status = Command::new("bash")
        .arg("-c")
        .arg("source \"$INSTALLER\"; run_config_aware_flush() { return 0; }; uninstall_artifacts")
        .env("INSTALLER", installer_path())
        .env("KIDOBO_ROOT", &root_alias)
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .status()
        .expect("run bash");

    assert!(status.success());
    assert!(!binary.exists());
    assert!(!root.join("config").exists());
    assert!(!root.join("data").exists());
    assert!(!root.join("cache").exists());
    assert_eq!(
        read_to_string_with_limit(&sibling.join("sentinel"), FIXTURE_FILE_READ_LIMIT),
        "preserve"
    );
}

struct ScopedUninstallFixture {
    temp: TempDir,
    root: PathBuf,
    outside: PathBuf,
    binary: PathBuf,
}

impl ScopedUninstallFixture {
    fn new() -> Self {
        let temp = TempDir::new().expect("tempdir");
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        for parent in [&root, &outside] {
            for name in [
                "config/config.toml",
                "data/blocklist.txt",
                "cache/remote/cache",
                "systemd/system/kidobo-sync.service",
                "systemd/system/kidobo-sync.timer",
                "systemd/system/other.service",
            ] {
                let path = parent.join(name);
                fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
                fs::write(path, "preserve").expect("write sentinel");
            }
        }
        let binary = temp.path().join("bin/kidobo");
        write_executable(&binary, "#!/bin/bash\nexit 0\n");
        Self {
            temp,
            root,
            outside,
            binary,
        }
    }

    fn command(&self, script: &str) -> Command {
        let mut command = Command::new("bash");
        command
            .arg("-c")
            .arg(script)
            .current_dir(self.temp.path())
            .env("INSTALLER", installer_path())
            .env("KIDOBO_ROOT", &self.root)
            .env("KIDOBO_TEST_ROOT", &self.root)
            .env("KIDOBO_TEST_OUTSIDE", &self.outside)
            .env(
                "KIDOBO_TEST_MOVED_ROOT",
                self.temp.path().join("moved-root"),
            )
            .env("KIDOBO_INSTALL_DIR", "bin");
        command
    }

    fn assert_outside_preserved(&self) {
        for name in [
            "config/config.toml",
            "data/blocklist.txt",
            "cache/remote/cache",
            "systemd/system/kidobo-sync.service",
            "systemd/system/kidobo-sync.timer",
            "systemd/system/other.service",
        ] {
            assert_eq!(
                read_to_string_with_limit(&self.outside.join(name), 1024),
                "preserve",
                "outside artifact changed: {name}"
            );
        }
    }
}

#[test]
fn scoped_uninstall_rejects_intermediate_runtime_symlinks_before_flush() {
    for component in ["systemd", "systemd/system", "cache"] {
        for dangling in [false, true] {
            let fixture = ScopedUninstallFixture::new();
            let path = fixture.root.join(component);
            fs::remove_dir_all(&path).expect("remove unit directory");
            let target = if dangling {
                fixture.outside.join("missing")
            } else {
                fixture.outside.join(component)
            };
            std::os::unix::fs::symlink(target, &path).expect("symlink directory");
            let output = fixture
                .command(
                    "source \"$INSTALLER\"; \
                     run_config_aware_flush() { touch \"$KIDOBO_TEST_ROOT/flushed\"; }; \
                     uninstall_artifacts",
                )
                .output()
                .expect("isolated uninstall");
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(!fixture.root.join("flushed").exists());
            assert!(fixture.root.join("config/config.toml").is_file());
            assert!(fixture.binary.is_file());
            fixture.assert_outside_preserved();
        }
    }
}

#[test]
fn scoped_uninstall_rejects_a_nondirectory_cache_before_legacy_flush() {
    let fixture = ScopedUninstallFixture::new();
    fs::remove_dir_all(fixture.root.join("cache")).expect("remove cache fixture");
    fs::write(fixture.root.join("cache"), "preserve").expect("cache file");
    let output = fixture
        .command(
            "source \"$INSTALLER\"; \
             run_config_aware_flush() { touch \"$KIDOBO_TEST_ROOT/flushed\"; }; \
             uninstall_artifacts",
        )
        .output()
        .expect("isolated uninstall");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!fixture.root.join("flushed").exists());
    assert!(fixture.binary.is_file());
    assert_eq!(
        read_to_string_with_limit(&fixture.root.join("cache"), 1024),
        "preserve"
    );
    fixture.assert_outside_preserved();
}

#[test]
fn scoped_uninstall_protects_outside_cache_before_running_the_current_binary() {
    let fixture = ScopedUninstallFixture::new();
    fs::write(
        fixture.root.join("config/config.toml"),
        "[ipset]\nset_name='kidobo'\n",
    )
    .expect("valid config");
    fs::write(fixture.outside.join("cache/sync.lock"), "").expect("outside lock");
    fs::remove_dir_all(fixture.root.join("cache")).expect("remove cache fixture");
    std::os::unix::fs::symlink(fixture.outside.join("cache"), fixture.root.join("cache"))
        .expect("outside cache link");
    fs::remove_file(&fixture.binary).expect("remove fake binary");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_kidobo"), &fixture.binary)
        .expect("current binary");
    let fake_bin = write_cleanup_fakes(&fixture.temp);
    let cleanup_log = fixture.temp.path().join("cleanup.log");
    let output = fixture
        .command("source \"$INSTALLER\"; uninstall_artifacts")
        .env("PATH", path_with_prefix(&fake_bin))
        .env("KIDOBO_TEST_CLEANUP_LOG", &cleanup_log)
        .output()
        .expect("isolated uninstall");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("unsafe runtime directory: ./cache"));
    assert!(
        !cleanup_log.exists(),
        "cleanup began before cache validation"
    );
    assert!(fixture.binary.is_symlink());
    assert!(fixture.root.join("config/config.toml").is_file());
    fixture.assert_outside_preserved();
}

#[test]
fn scoped_uninstall_accepts_missing_runtime_directories() {
    for missing in ["systemd", "systemd/system", "cache"] {
        let fixture = ScopedUninstallFixture::new();
        fs::remove_dir_all(fixture.root.join(missing)).expect("remove missing directory fixture");
        let output = fixture
            .command("source \"$INSTALLER\"; uninstall_artifacts")
            .output()
            .expect("isolated uninstall");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(!fixture.binary.exists());
        assert!(!fixture.root.join("config").exists());
        fixture.assert_outside_preserved();
    }
}

#[test]
fn scoped_uninstall_accepts_a_root_symlink_alias() {
    let fixture = ScopedUninstallFixture::new();
    let alias = fixture.temp.path().join("root-alias");
    std::os::unix::fs::symlink(&fixture.root, &alias).expect("root alias");
    let output = fixture
        .command("source \"$INSTALLER\"; uninstall_artifacts")
        .env("KIDOBO_ROOT", alias)
        .output()
        .expect("isolated uninstall");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(!fixture.binary.exists());
    assert!(!fixture.root.join("config").exists());
    fixture.assert_outside_preserved();
}

#[test]
fn scoped_uninstall_rejects_runtime_directory_replacement_during_flush() {
    for component in ["systemd", "systemd/system", "cache"] {
        let fixture = ScopedUninstallFixture::new();
        let script = format!(
            "#!/bin/bash\nset -euo pipefail\n\
             mv \"$KIDOBO_TEST_ROOT/{component}\" \"$KIDOBO_TEST_ROOT/retained-units\"\n\
             ln -s \"$KIDOBO_TEST_OUTSIDE/{component}\" \"$KIDOBO_TEST_ROOT/{component}\"\n"
        );
        write_executable(&fixture.binary, &script);
        let output = fixture
            .command("source \"$INSTALLER\"; uninstall_artifacts")
            .output()
            .expect("isolated uninstall");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(fixture.root.join("retained-units").is_dir());
        assert!(fixture.root.join("config/config.toml").is_file());
        assert!(fixture.binary.is_file());
        fixture.assert_outside_preserved();
    }
}

#[test]
fn scoped_uninstall_does_not_block_when_a_directory_becomes_a_fifo_before_pinning() {
    let fixture = ScopedUninstallFixture::new();
    let command = fixture.command(
        r#"source "$INSTALLER"
set -T
trap 'if [[ "$BASH_COMMAND" == "exec {unit_directory_fd}"* && ! -e "$KIDOBO_TEST_ROOT/fifo-swap" ]]; then
    : > "$KIDOBO_TEST_ROOT/fifo-swap"
    mv "$KIDOBO_TEST_ROOT/systemd/system" "$KIDOBO_TEST_ROOT/systemd/retained"
    mkfifo "$KIDOBO_TEST_ROOT/systemd/system"
fi' DEBUG
uninstall_artifacts
"#,
    );
    let output = PtyCommand::spawn(command, 80, OutputDestination::Pipe).wait();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(fixture.root.join("fifo-swap").exists());
    assert!(fixture.root.join("config/config.toml").is_file());
    assert!(fixture.binary.is_file());
    fixture.assert_outside_preserved();
}

#[test]
fn scoped_uninstall_rejects_root_replacement_during_flush() {
    let fixture = ScopedUninstallFixture::new();
    write_executable(
        &fixture.binary,
        "#!/bin/bash\nset -euo pipefail\n\
         mv \"$KIDOBO_TEST_ROOT\" \"$KIDOBO_TEST_MOVED_ROOT\"\n\
         ln -s \"$KIDOBO_TEST_OUTSIDE\" \"$KIDOBO_TEST_ROOT\"\n",
    );
    let output = fixture
        .command("source \"$INSTALLER\"; uninstall_artifacts")
        .output()
        .expect("isolated uninstall");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(fixture.binary.is_file());
    assert!(
        fixture
            .temp
            .path()
            .join("moved-root/config/config.toml")
            .is_file()
    );
    fixture.assert_outside_preserved();
}

#[test]
fn scoped_uninstall_removes_final_symlinks_without_removing_their_targets() {
    let fixture = ScopedUninstallFixture::new();
    for name in [
        "data",
        "config",
        "systemd/system/kidobo-sync.service",
        "systemd/system/kidobo-sync.timer",
    ] {
        let path = fixture.root.join(name);
        if path.is_dir() {
            fs::remove_dir_all(&path).expect("remove directory fixture");
        } else {
            fs::remove_file(&path).expect("remove file fixture");
        }
        std::os::unix::fs::symlink(fixture.outside.join(name), &path).expect("leaf symlink");
    }
    let output = fixture
        .command("source \"$INSTALLER\"; uninstall_artifacts")
        .output()
        .expect("isolated uninstall");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(!fixture.binary.exists());
    assert!(!fixture.root.join("config").is_symlink());
    assert!(
        !fixture
            .root
            .join("systemd/system/kidobo-sync.timer")
            .is_symlink()
    );
    assert!(fixture.root.join("systemd/system/other.service").is_file());
    fixture.assert_outside_preserved();
}

#[test]
fn scoped_uninstall_pins_directories_through_root_replacement_at_deletion() {
    let fixture = ScopedUninstallFixture::new();
    let output = fixture
        .command(
            "source \"$INSTALLER\"; \
             remove_path() { \
               if [[ \"$1\" == ./kidobo-sync.timer ]]; then \
                 mv \"$KIDOBO_TEST_ROOT\" \"$KIDOBO_TEST_MOVED_ROOT\"; \
                 ln -s \"$KIDOBO_TEST_OUTSIDE\" \"$KIDOBO_TEST_ROOT\"; \
               fi; \
               rm -rf -- \"$1\"; \
             }; \
             uninstall_artifacts",
        )
        .output()
        .expect("isolated uninstall");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(!fixture.binary.exists());
    let moved_root = fixture.temp.path().join("moved-root");
    assert!(!moved_root.join("config").exists());
    assert!(!moved_root.join("systemd/system/kidobo-sync.timer").exists());
    assert!(moved_root.join("systemd/system/other.service").is_file());
    fixture.assert_outside_preserved();
}

#[test]
fn uninstall_rejects_root_aliases_before_cleanup() {
    let temp = TempDir::new().expect("tempdir");
    let root_symlink = temp.path().join("root-alias");
    std::os::unix::fs::symlink("/", &root_symlink).expect("symlink to root");
    let cleanup_marker = temp.path().join("cleanup-started");

    let roots = [
        "/.".to_string(),
        "//".to_string(),
        "/tmp/..".to_string(),
        root_symlink.display().to_string(),
    ];

    for root in roots {
        let _remove_result = fs::remove_file(&cleanup_marker);
        let status = Command::new("bash")
            .arg("-c")
            .arg(
                "source \"$INSTALLER\"; \
                 run_config_aware_flush() { : > \"$CLEANUP_MARKER\"; return 0; }; \
                 remove_path() { : > \"$CLEANUP_MARKER\"; }; \
                 uninstall_artifacts",
            )
            .env("INSTALLER", installer_path())
            .env("CLEANUP_MARKER", &cleanup_marker)
            .env("KIDOBO_ROOT", &root)
            .env("KIDOBO_INSTALL_DIR", temp.path().join("bin"))
            .status()
            .expect("run bash");

        assert_eq!(status.code(), Some(1), "root alias was accepted: {root}");
        assert!(
            !cleanup_marker.exists(),
            "cleanup began for rejected root alias: {root}"
        );
    }
}

#[test]
fn uninstall_rejects_explicit_empty_root_before_cleanup() {
    let temp = TempDir::new().expect("tempdir");
    let cleanup_marker = temp.path().join("cleanup-started");

    let status = Command::new("bash")
        .arg("-c")
        .arg(
            "source \"$INSTALLER\"; \
             run_config_aware_flush() { : > \"$CLEANUP_MARKER\"; return 0; }; \
             remove_path() { : > \"$CLEANUP_MARKER\"; }; \
             uninstall_artifacts",
        )
        .env("INSTALLER", installer_path())
        .env("CLEANUP_MARKER", &cleanup_marker)
        .env("KIDOBO_ROOT", "")
        .env("KIDOBO_INSTALL_DIR", temp.path().join("bin"))
        .status()
        .expect("run bash");

    assert_eq!(status.code(), Some(1));
    assert!(!cleanup_marker.exists());
}

#[test]
fn uninstall_rejects_override_when_realpath_is_unavailable() {
    let temp = TempDir::new().expect("tempdir");
    let fake_bin = temp.path().join("fake-bin");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    std::os::unix::fs::symlink("/usr/bin/rm", fake_bin.join("rm")).expect("link rm");
    let cleanup_marker = temp.path().join("cleanup-started");

    let status = Command::new("/bin/bash")
        .arg("-c")
        .arg(
            "source \"$INSTALLER\"; \
             run_config_aware_flush() { : > \"$CLEANUP_MARKER\"; return 0; }; \
             remove_path() { : > \"$CLEANUP_MARKER\"; }; \
             uninstall_artifacts",
        )
        .env("INSTALLER", installer_path())
        .env("CLEANUP_MARKER", &cleanup_marker)
        .env("KIDOBO_ROOT", temp.path().join("root"))
        .env("KIDOBO_INSTALL_DIR", temp.path().join("bin"))
        .env("PATH", &fake_bin)
        .status()
        .expect("run bash");

    assert_eq!(status.code(), Some(1));
    assert!(!cleanup_marker.exists());
}

#[test]
fn failed_config_aware_uninstall_preserves_artifacts_without_direct_cleanup() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("root");
    let install_dir = temp.path().join("bin");
    let binary = install_dir.join("kidobo");
    write_executable(&binary, "#!/usr/bin/env bash\nexit 1\n");
    for directory in ["config", "data", "cache", "systemd/system"] {
        fs::create_dir_all(root.join(directory)).expect("mkdir artifact");
    }
    for artifact in [
        "config/config.toml",
        "data/blocklist.txt",
        "cache/remote.cache",
        "systemd/system/kidobo-sync.service",
        "systemd/system/kidobo-sync.timer",
    ] {
        fs::write(root.join(artifact), "preserve").expect("write artifact");
    }
    let cleanup_log = temp.path().join("cleanup.log");
    let fake_bin = write_cleanup_fakes(&temp);

    let status = Command::new("bash")
        .arg("-c")
        .arg("source \"$INSTALLER\"; uninstall_artifacts")
        .env("INSTALLER", installer_path())
        .env("KIDOBO_ROOT", &root)
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .env("KIDOBO_TEST_CLEANUP_LOG", &cleanup_log)
        .env("PATH", path_with_prefix(&fake_bin))
        .status()
        .expect("run bash");

    assert_eq!(status.code(), Some(1));
    assert!(
        !cleanup_log.exists(),
        "failed flush must not bypass its lock"
    );
    assert!(binary.exists());
    assert!(root.join("config").exists());
    assert!(root.join("data").exists());
    assert!(root.join("cache").exists());
    assert!(root.join("systemd/system").exists());
    for artifact in [
        "config/config.toml",
        "data/blocklist.txt",
        "cache/remote.cache",
        "systemd/system/kidobo-sync.service",
        "systemd/system/kidobo-sync.timer",
    ] {
        assert!(root.join(artifact).exists(), "removed {artifact}");
    }
}

#[test]
fn uninstall_respects_a_lock_held_by_another_kidobo_command() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("root");
    let install_dir = temp.path().join("bin");
    let binary = install_dir.join("kidobo");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_kidobo"), &binary).expect("link current binary");
    for directory in ["config", "data", "cache", "systemd/system"] {
        fs::create_dir_all(root.join(directory)).expect("mkdir artifact");
    }
    fs::write(
        root.join("config/config.toml"),
        "[ipset]\nset_name='kidobo'\n",
    )
    .expect("write config");
    let lock = fs::File::create(root.join("cache/sync.lock")).expect("create lock");
    lock.lock().expect("hold process lock");
    let cleanup_log = temp.path().join("cleanup.log");
    let fake_bin = write_cleanup_fakes(&temp);

    let status = Command::new("bash")
        .arg("-c")
        .arg("source \"$INSTALLER\"; uninstall_artifacts")
        .env("INSTALLER", installer_path())
        .env("KIDOBO_ROOT", &root)
        .env("KIDOBO_INSTALL_DIR", &install_dir)
        .env("KIDOBO_TEST_CLEANUP_LOG", &cleanup_log)
        .env("PATH", path_with_prefix(&fake_bin))
        .output()
        .expect("run bash");

    assert_eq!(status.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&status.stderr).contains("lock already held"));
    assert!(
        !cleanup_log.exists(),
        "lock contention must not run firewall commands"
    );
    assert!(binary.exists());
    assert!(root.join("config/config.toml").exists());
    assert!(root.join("data").exists());
    assert!(root.join("cache").exists());
}
