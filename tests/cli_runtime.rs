use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kidobo_adapters::limited_io::read_to_string_with_limit;
use kidobo_adapters::temporary_bans::{FileTemporaryBanRepository, TEMPORARY_BANS_READ_LIMIT};
use kidobo_app::temporary_bans::TemporaryBanReader;
use tempfile::TempDir;

const BLOCKLIST_READ_LIMIT: usize = 16 * 1024 * 1024;

#[path = "support/native_cleanup.rs"]
mod native_cleanup;
#[path = "support/native_firewall.rs"]
mod native_firewall;
#[path = "support/native_migration.rs"]
mod native_migration;
#[path = "support/native_transactions.rs"]
mod native_transactions;

fn kidobo_binary() -> PathBuf {
    env::var_os("KIDOBO_TEST_BINARY").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_kidobo")),
        PathBuf::from,
    )
}

fn run_kidobo(args: &[&str]) -> Output {
    Command::new(kidobo_binary())
        .args(args)
        .output()
        .expect("run kidobo")
}

fn kidobo_with_root_command(root: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(kidobo_binary());
    command
        .args(args)
        .env("KIDOBO_ROOT", root)
        .env("KIDOBO_TEST_SANDBOX", "1")
        .env("TMPDIR", root)
        .env_remove("KIDOBO_DISABLE_TEST_SANDBOX");
    command
}

fn run_kidobo_with_root(root: &Path, args: &[&str]) -> Output {
    kidobo_with_root_command(root, args)
        .output()
        .expect("run kidobo with root")
}

fn wait_child_with_deadline(
    mut child: std::process::Child,
    timeout: Duration,
) -> Result<Output, Output> {
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait().expect("poll kidobo").is_some() {
            return Ok(child.wait_with_output().expect("collect kidobo output"));
        }
        if Instant::now() >= deadline {
            child.kill().expect("kill stalled kidobo");
            return Err(child.wait_with_output().expect("reap stalled kidobo"));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn create_fifo(path: &Path) {
    nix::unistd::mkfifo(
        path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap_or_else(|error| panic!("create FIFO {}: {error}", path.display()));
}

#[cfg(unix)]
fn open_idle_fifo_writer(path: &Path) -> std::os::fd::OwnedFd {
    nix::fcntl::open(
        path,
        nix::fcntl::OFlag::O_RDWR | nix::fcntl::OFlag::O_NONBLOCK | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .unwrap_or_else(|error| panic!("open idle FIFO {}: {error}", path.display()))
}

#[cfg(unix)]
#[path = "support/pty.rs"]
mod pty;

#[cfg(unix)]
fn run_interactive_kidobo<F>(
    root: &Path,
    args: &[&str],
    response: &str,
    after_prompt: F,
) -> (Option<i32>, String, String)
where
    F: FnOnce(&mut std::process::Child, &mut fs::File),
{
    let mut command = kidobo_with_root_command(root, args);
    command
        .arg("--no-apply")
        .env_remove("INVOCATION_ID")
        .env_remove("JOURNAL_STREAM");
    let output = pty::PtyCommand::spawn(command, 120, pty::OutputDestination::Terminal)
        .respond_after_with(
            "Remove these entries as well? [y/N]: ",
            response,
            after_prompt,
        );
    (output.status.code(), output.stdout, output.stderr)
}

fn create_root(config_contents: &str, blocklist_contents: &str) -> TempDir {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path();

    fs::create_dir_all(root.join("config")).expect("create config dir");
    fs::create_dir_all(root.join("data")).expect("create data dir");
    fs::create_dir_all(root.join("cache/remote")).expect("create remote cache dir");

    fs::write(root.join("config/config.toml"), config_contents).expect("write config");
    fs::write(root.join("data/blocklist.txt"), blocklist_contents).expect("write blocklist");

    temp
}

fn create_lookup_root(blocklist_contents: &str) -> TempDir {
    create_root("[ipset]\nset_name='kidobo'\n", blocklist_contents)
}

fn create_lookup_root_without_config(blocklist_contents: &str) -> TempDir {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path();

    fs::create_dir_all(root.join("data")).expect("create data dir");
    fs::create_dir_all(root.join("cache/remote")).expect("create remote cache dir");
    fs::write(root.join("data/blocklist.txt"), blocklist_contents).expect("write blocklist");

    temp
}

fn create_sync_root(config_contents: &str) -> TempDir {
    create_root(config_contents, "")
}

fn temporary_bans_path(root: &Path) -> PathBuf {
    root.join("data/temporary-bans.toml")
}

fn future_expiry(seconds: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after Unix epoch")
        .as_secs()
        .checked_add(seconds)
        .expect("expiry fits")
}

fn hold_lock(lock_path: &Path) -> std::fs::File {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).expect("create lock parent");
    }

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .expect("open lock file");

    file.try_lock().expect("hold lock");
    file
}

fn path_with_bin_prefix(bin_dir: &Path) -> String {
    match env::var("PATH") {
        Ok(path) if !path.is_empty() => format!("{}:{path}", bin_dir.display()),
        _ => bin_dir.display().to_string(),
    }
}

fn write_fake_sudo_script(temp: &TempDir) -> PathBuf {
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).expect("create fake bin dir");
    let script_path = bin_dir.join("sudo");
    fs::write(&script_path, include_str!("support/iptables_fixture.sh")).expect("write fake sudo");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut perms = fs::metadata(&script_path).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod fake sudo");
    }

    script_path
}

#[cfg(unix)]
fn write_doctor_tools() -> TempDir {
    use std::os::unix::fs::PermissionsExt;

    let bin = TempDir::new().expect("doctor command directory");
    let probe = bin.path().join("sudo");
    fs::write(
        &probe,
        r#"#!/bin/sh
printf '%s\n' "${0##*/} $*" >> "${0%/*}/probes.log"
"#,
    )
    .expect("write recording probe");
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).expect("executable probe");
    for name in ["bgpq4", "ipset", "iptables", "ip6tables"] {
        fs::hard_link(&probe, bin.path().join(name)).expect("isolated doctor tool");
    }
    bin
}

fn write_fake_bgpq4_script(temp: &TempDir) -> PathBuf {
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).expect("create fake bin dir");
    let script_path = bin_dir.join("bgpq4");
    fs::write(
        &script_path,
        r#"#!/usr/bin/env bash
set -euo pipefail

if [[ -n "${KIDOBO_TEST_BGPQ4_TOUCHED:-}" ]]; then
  : > "${KIDOBO_TEST_BGPQ4_TOUCHED}"
fi

family="${1:-}"

case "${family}" in
  -4)
    printf '203.0.113.0/24\n'
    ;;
  -6)
    printf '2001:db8::/64\n'
    ;;
  *)
    echo "unexpected family flag: ${family}" >&2
    exit 1
    ;;
esac
"#,
    )
    .expect("write fake bgpq4");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut perms = fs::metadata(&script_path).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod fake bgpq4");
    }

    script_path
}

#[cfg(unix)]
#[test]
fn flush_clears_all_source_data_but_keeps_history_lock_and_saved_bans() {
    use std::os::unix::fs::MetadataExt;

    for args in [["flush", "--cache-only"], ["flush", "--yes"]] {
        let config = "[ipset]\nset_name='kidobo'\n[asn]\nbanned=[64512]\n";
        let root = create_root(config, "203.0.113.7\n");
        let fake = write_fake_sudo_script(&root);
        let cache = root.path().join("cache");
        let lock = cache.join("sync.lock");
        let usage = cache.join("asn/usage.json");
        let history = r#"{"version":1,"days":{}}"#;
        fs::create_dir_all(cache.join("asn")).expect("ASN directory");
        fs::write(&usage, history).expect("usage");
        let usage_inode = fs::metadata(&usage).expect("history").ino();
        let lock_file = fs::File::create(&lock).expect("original lock");
        let files = [
            "remote/github-meta.raw.json",
            "remote/v2/github-meta/current.json",
            "remote/v2/remote/old/staging/payload",
            "remote/old.iplist",
            "asn/as64512.iplist",
            "asn/as64513.iplist",
            "asn/.as64512.iplist.tmp",
            "blocklist-normalize.fast-state",
        ];
        for file in files {
            let path = cache.join(file);
            fs::create_dir_all(path.parent().expect("parent")).expect("cache directory");
            fs::write(path, "203.0.113.0/24\n").expect("old cache");
        }
        for _ in 0..2 {
            let output = kidobo_with_root_command(root.path(), &args)
                .env("PATH", path_with_bin_prefix(fake.parent().expect("bin")))
                .output()
                .expect("flush");
            assert!(output.status.success(), "{output:?}");
            for file in files {
                assert!(!cache.join(file).exists(), "{args:?} retained {file}");
            }
            let stdout = String::from_utf8(output.stdout).expect("cleanup summary");
            assert!(stdout.contains("[PASS] Remote source cache"), "{stdout}");
            assert!(stdout.contains("[PASS] ASN cache"), "{stdout}");
            assert_eq!(
                fs::metadata(&lock).expect("lock").ino(),
                lock_file.metadata().expect("original lock").ino()
            );
            assert_eq!(fs::metadata(&usage).expect("usage").ino(), usage_inode);
            assert_eq!(
                read_to_string_with_limit(&usage, 1024).expect("history"),
                history
            );
            assert_eq!(
                read_to_string_with_limit(&root.path().join("config/config.toml"), 1024)
                    .expect("config"),
                config
            );
            assert_eq!(
                read_to_string_with_limit(&root.path().join("data/blocklist.txt"), 1024)
                    .expect("local ban"),
                "203.0.113.7\n"
            );
        }
    }
}

#[test]
fn cache_only_flush_reports_independent_failures_and_finishes_other_cleanup() {
    for (broken, label, working) in [
        ("remote", "Remote source cache", "asn"),
        ("asn", "ASN cache", "remote"),
    ] {
        let root = TempDir::new().expect("root");
        let cache = root.path().join("cache");
        fs::create_dir_all(cache.join(working)).expect("cache directory");
        let cached = cache.join(working).join("as64512.iplist");
        fs::write(&cached, "203.0.113.0/24\n").expect("cached source");
        fs::write(cache.join(broken), "not a directory").expect("invalid cache");
        let legacy = cache.join("blocklist-normalize.fast-state");
        fs::create_dir(&legacy).expect("invalid legacy file");

        let output = run_kidobo_with_root(root.path(), &["flush", "--cache-only"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(!cached.exists());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(&format!("[FAIL] {label}")), "{stdout}");
        assert!(stdout.contains("[FAIL] Legacy blocklist cache"), "{stdout}");
        assert!(
            stdout.contains("1 cleanup step completed; 2 incomplete."),
            "{stdout}"
        );
        assert!(!stdout.contains("Next:"));
    }
}

#[test]
fn sync_after_flush_requires_new_asn_prefixes_before_replacing_either_set() {
    let root = create_sync_root(
        "[ipset]\nset_name='kidobo'\nenable_ipv6=true\n[asn]\nproviders=['bgpq4']\nbanned=[64512]\n",
    );
    let bin = write_fake_sudo_script(&root);
    let resolver = write_fake_bgpq4_script(&root);
    let restore = root.path().join("restore.log");
    let sync = || {
        kidobo_with_root_command(root.path(), &["sync"])
            .env("PATH", path_with_bin_prefix(bin.parent().expect("bin")))
            .env("KIDOBO_TEST_RESTORE_LOG", &restore)
            .output()
            .expect("sync")
    };
    let prefixes = root.path().join("cache/asn/as64512.iplist");
    fs::create_dir_all(prefixes.parent().expect("ASN directory")).expect("cache");
    fs::write(&prefixes, "198.51.100.0/24\n").expect("fresh old data");
    let flushed = run_kidobo_with_root(root.path(), &["flush", "--cache-only"]);
    assert!(flushed.status.success(), "{flushed:?}");
    fs::write(resolver, "#!/bin/sh\nexit 1\n").expect("offline resolver");
    let failed = sync();
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("64512"),
        "{failed:?}"
    );
    assert!(!restore.exists());
    assert!(!prefixes.exists());

    write_fake_bgpq4_script(&root);
    let recovered = sync();
    assert!(recovered.status.success(), "{recovered:?}");
    let restored = read_to_string_with_limit(&restore, 65_536).expect("restored sets");
    assert!(restored.contains("203.0.113.0/24"), "{restored}");
    assert!(restored.contains("2001:db8::/64"), "{restored}");
    assert!(!restored.contains("198.51.100.0/24"));
    assert!(prefixes.is_file());
}

#[test]
fn flush_cache_only_succeeds_without_config_and_never_invokes_sudo() {
    let root = TempDir::new().expect("tempdir");
    let remote_cache = root.path().join("cache/remote");
    fs::create_dir_all(&remote_cache).expect("mkdir remote cache");
    fs::write(remote_cache.join("cached.iplist"), "198.51.100.0/24\n").expect("write cache");
    fs::create_dir_all(root.path().join("data")).expect("mkdir data directory");
    let temporary_bans = temporary_bans_path(root.path());
    fs::write(&temporary_bans, "version = 1\n").expect("write temporary-ban state");
    let fake_sudo = write_fake_sudo_script(&root);
    let sudo_marker = root.path().join("sudo-touched");

    let mut command = kidobo_with_root_command(root.path(), &["flush", "--cache-only"]);
    command
        .env(
            "PATH",
            path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
        )
        .env("KIDOBO_TEST_SUDO_TOUCHED", &sudo_marker);
    let output = command.output().expect("run cache-only flush");

    assert_eq!(output.status.code(), Some(0));
    assert!(!sudo_marker.exists());
    assert_eq!(
        read_to_string_with_limit(&temporary_bans, TEMPORARY_BANS_READ_LIMIT)
            .expect("temporary-ban state preserved"),
        "version = 1\n"
    );
    assert!(
        fs::read_dir(&remote_cache)
            .expect("read remote cache")
            .next()
            .is_none()
    );
}

#[test]
fn flush_cache_only_ignores_invalid_config() {
    let root = create_root("this is not toml", "");
    let remote_cache = root.path().join("cache/remote");
    fs::write(remote_cache.join("cached.raw"), "raw").expect("write cache");

    let output = run_kidobo_with_root(root.path(), &["flush", "--cache-only"]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "cache-only flush unexpectedly parsed config: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        fs::read_dir(&remote_cache)
            .expect("read remote cache")
            .next()
            .is_none()
    );
}

#[test]
fn flush_cache_only_respects_the_nonblocking_lock() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let remote_cache = root.path().join("cache/remote");
    let cached = remote_cache.join("cached.iplist");
    fs::write(&cached, "198.51.100.0/24\n").expect("write cache");
    let _lock = hold_lock(&root.path().join("cache/sync.lock"));

    let output = run_kidobo_with_root(root.path(), &["flush", "--cache-only"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(cached.exists(), "lock failure must leave cache untouched");
}

#[test]
fn flush_succeeds_when_transient_firewall_chain_is_absent() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let temporary_bans = temporary_bans_path(root.path());
    fs::write(&temporary_bans, "version = 1\n").expect("write temporary-ban state");
    let fake_sudo = write_fake_sudo_script(&root);

    let mut command = kidobo_with_root_command(root.path(), &["flush"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );
    let output = command.output().expect("run flush");

    assert_eq!(
        output.status.code(),
        Some(0),
        "flush rejected already-absent transient chains: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        read_to_string_with_limit(&temporary_bans, TEMPORARY_BANS_READ_LIMIT)
            .expect("temporary-ban state preserved"),
        "version = 1\n"
    );
}

#[test]
fn flush_command_failure_maps_to_one_after_attempting_cache_cleanup() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let remote_cache = root.path().join("cache/remote");
    fs::write(remote_cache.join("cached.iplist"), "198.51.100.0/24\n").expect("write cache");
    let fake_sudo = write_fake_sudo_script(&root);
    let sudo_marker = root.path().join("sudo-touched");

    let mut command = kidobo_with_root_command(root.path(), &["flush"]);
    command
        .env(
            "PATH",
            path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
        )
        .env("KIDOBO_TEST_SUDO_TOUCHED", &sudo_marker)
        .env("KIDOBO_TEST_FAIL_FLUSH", "1");
    let output = command.output().expect("run flush");

    assert_eq!(output.status.code(), Some(1));
    assert!(sudo_marker.exists());
    assert!(String::from_utf8_lossy(&output.stderr).contains("injected chain flush failure"));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("flush cleanup incomplete"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        fs::read_dir(&remote_cache)
            .expect("read remote cache")
            .next()
            .is_none()
    );
}

#[test]
fn full_flush_checks_every_cleanup_tool_before_removing_ipv4_only_state() {
    for missing in ["ipset", "iptables", "ip6tables"] {
        let root = create_root("[ipset]\nset_name='kidobo'\nenable_ipv6=false\n", "");
        let cached = root.path().join("cache/remote/preserved");
        fs::write(&cached, "cached data").expect("cache fixture");
        let fake = write_fake_sudo_script(&root);
        let log = root.path().join("commands");
        let output = kidobo_with_root_command(root.path(), &["flush", "--yes"])
            .env(
                "PATH",
                path_with_bin_prefix(fake.parent().expect("fake bin")),
            )
            .env("KIDOBO_TEST_SUDO_LOG", &log)
            .env("KIDOBO_TEST_MISSING_TOOL", missing)
            .output()
            .expect("fixture flush");
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("requires {missing}")));
        let commands = read_to_string_with_limit(&log, 1024).expect("logged commands");
        assert!(
            commands.lines().all(|line| matches!(
                line,
                "-n ipset version" | "-n iptables -V" | "-n ip6tables -V"
            )),
            "{commands}"
        );
        assert!(cached.is_file());
    }
}

#[test]
fn version_exits_with_zero() {
    let output = run_kidobo(&["--version"]);
    assert_eq!(output.status.code(), Some(0));

    assert_eq!(
        output.stdout,
        concat!("kidobo ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );
}

#[test]
fn usage_error_exits_with_two() {
    let output = run_kidobo(&["lookup"]);
    assert_eq!(output.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn lookup_ignores_unrelated_non_unicode_environment_values() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let root = create_lookup_root("203.0.113.7\n");
    let output =
        kidobo_with_root_command(root.path(), &["lookup", "203.0.113.7", "--format", "tsv"])
            .env(
                "KIDOBO_TEST_UNRELATED_NON_UNICODE",
                OsString::from_vec(vec![0xff]),
            )
            .output()
            .expect("run lookup with non-Unicode environment value");

    assert_eq!(
        output.status.code(),
        Some(0),
        "lookup panicked: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("203.0.113.7\tinternal:blocklist\t203.0.113.7")
    );
}

#[cfg(unix)]
#[test]
fn lookup_preserves_a_non_unicode_root_path() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join(OsString::from_vec(b"root-\xff".to_vec()));
    fs::create_dir_all(root.join("data")).expect("create data dir");
    fs::create_dir_all(root.join("cache/remote")).expect("create remote cache dir");
    fs::write(root.join("data/blocklist.txt"), "203.0.113.7\n").expect("write blocklist");

    let output = run_kidobo_with_root(&root, &["lookup", "203.0.113.7", "--format", "tsv"]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "lookup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("203.0.113.7\tinternal:blocklist\t203.0.113.7")
    );
}

#[cfg(unix)]
#[test]
fn ban_lookup_and_unban_preserve_non_unicode_target_file_paths() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let root = create_lookup_root("");
    let targets = root.path().join(OsStr::from_bytes(b"targets-\xff"));
    fs::write(&targets, "203.0.113.0/24\n").expect("write targets");
    let run = |args: &[&str]| {
        let output = kidobo_with_root_command(root.path(), args)
            .arg("--file")
            .arg(&targets)
            .output()
            .expect("run file command");
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).expect("CLI output")
    };
    let blocklist = root.path().join("data/blocklist.txt");
    run(&["ban", "--no-apply"]);
    assert_eq!(
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("saved ban"),
        "203.0.113.0/24\n"
    );
    let lookup = run(&["lookup", "--format", "tsv"]);
    assert!(
        lookup
            .lines()
            .any(|line| line == "203.0.113.0/24\tinternal:blocklist\t203.0.113.0/24"),
        "{lookup}"
    );
    run(&["unban", "--no-apply"]);
    assert_eq!(fs::metadata(blocklist).expect("updated blocklist").len(), 0);
}

#[test]
fn lookup_tsv_single_no_match_preserves_empty_legacy_output() {
    let root = create_lookup_root("");
    let output = run_kidobo_with_root(root.path(), &["lookup", "198.51.100.9", "--format", "tsv"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty(), "legacy stdout changed");
}

#[test]
fn lookup_escapes_legacy_cache_labels_in_both_formats() {
    let root = create_lookup_root("");
    fs::write(
        root.path().join("cache/remote/feed.iplist"),
        "203.0.113.7\n",
    )
    .expect("write cache");
    fs::write(
        root.path().join("cache/remote/feed.meta.json"),
        serde_json::json!({"url": "feed\t\u{1b}\\label"}).to_string(),
    )
    .expect("write metadata");
    for format in ["tsv", "human"] {
        let output =
            run_kidobo_with_root(root.path(), &["lookup", "203.0.113.7", "--format", format]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 output");
        assert!(
            stdout.contains(r"feed\t\x1B\\label"),
            "unescaped label: {stdout:?}"
        );
        assert!(!stdout.contains('\u{1b}'));
        if format == "tsv" {
            assert_eq!(stdout, "203.0.113.7\tfeed\\t\\x1B\\\\label\t203.0.113.7\n");
        }
    }
}

#[test]
fn lookup_escapes_validated_generation_labels_in_both_formats() {
    let root = create_lookup_root("");
    write_lookup_generation(root.path(), "https://feed.test/\t\u{1b}\\");
    for format in ["tsv", "human"] {
        let output =
            run_kidobo_with_root(root.path(), &["lookup", "203.0.113.7", "--format", format]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8(output.stdout).expect("UTF-8");
        assert!(
            stdout.contains(r"https://feed.test/\t\x1B\\"),
            "missing escaped generation label: {stdout:?}"
        );
        assert!(!stdout.contains('\u{1b}'));
        if format == "tsv" {
            assert_eq!(
                stdout,
                "203.0.113.7\thttps://feed.test/\\t\\x1B\\\\\t203.0.113.7/32\n"
            );
        }
    }
}

fn write_lookup_generation(root: &Path, url: &str) {
    use sha2::{Digest, Sha256};
    let payload = "203.0.113.7/32\n";
    let checksum = kidobo_adapters::hash::sha256_hex(payload.as_bytes());
    let metadata = serde_json::json!({
        "url": url, "etag": null, "last_modified": null,
        "sha256_raw": checksum, "sha256_iplist": checksum,
    })
    .to_string();
    let files = [
        ("iplist", payload),
        ("meta.json", metadata.as_str()),
        ("raw", payload),
    ];
    let mut hasher = Sha256::new();
    for (name, contents) in files {
        hasher.update(name.len().to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(contents.len().to_le_bytes());
        hasher.update(contents.as_bytes());
    }
    let generation = kidobo_adapters::hash::hex_lower(&hasher.finalize());
    let store = root
        .join("cache/remote/v2/remote")
        .join(kidobo_adapters::http_cache::url_hash_prefix(url));
    let directory = store.join("generations").join(&generation);
    fs::create_dir_all(&directory).expect("create generation");
    for (name, contents) in files {
        fs::write(directory.join(name), contents).expect("generation member");
    }
    fs::write(
        store.join("current.json"),
        serde_json::json!({
            "version": 2, "current": generation, "previous": null,
        })
        .to_string(),
    )
    .expect("manifest");
}

#[test]
fn lookup_tsv_redacts_private_urls_for_both_cache_layouts() {
    let root = create_lookup_root("");
    let remote = root.path().join("cache/remote");
    let legacy =
        "https://name'USER_MARKER:private@legacy.test/feed?fixture'QUERY_MARKER#FRAGMENT_MARKER";
    fs::write(remote.join("feed.iplist"), "203.0.113.7/32\n").expect("legacy list");
    fs::write(
        remote.join("feed.meta.json"),
        serde_json::json!({"url":legacy}).to_string(),
    )
    .expect("legacy metadata");
    write_lookup_generation(root.path(), &legacy.replace("legacy.test", "v2.test"));
    let output = run_kidobo_with_root(root.path(), &["lookup", "203.0.113.7", "--format", "tsv"]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).expect("UTF-8");
    assert_eq!(
        stdout,
        concat!(
            "203.0.113.7\thttps://REDACTED@legacy.test/feed?REDACTED#REDACTED\t203.0.113.7/32\n",
            "203.0.113.7\thttps://REDACTED@v2.test/feed?REDACTED#REDACTED\t203.0.113.7/32\n"
        )
    );
}

#[test]
fn lookup_source_loading_failure_emits_no_human_table() {
    let root = create_lookup_root("");
    fs::remove_file(root.path().join("data/blocklist.txt")).expect("remove file");
    fs::create_dir(root.path().join("data/blocklist.txt")).expect("unreadable source");
    let output = run_kidobo_with_root(root.path(), &["lookup", "203.0.113.7"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
}

#[test]
fn lookup_rejects_invalid_local_lines_before_emitting_any_matches() {
    let root = create_lookup_root("# blocklist\n203.0.113.7\n203.0.113.8 # invalid suffix\n");
    for format in ["human", "tsv"] {
        let output =
            run_kidobo_with_root(root.path(), &["lookup", "203.0.113.7", "--format", format]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(output.stdout, b"", "{output:?}");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 error message");
        assert!(stderr.contains("blocklist.txt at line 3"), "{stderr}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn lookup_streams_two_million_matches_within_192_mib() {
    use std::fmt::Write as _;
    let mut entries = String::new();
    for index in 0..1_000 {
        writeln!(entries, "10.0.{}.{}/32", index / 256, index % 256).expect("entry");
    }
    let blank_lines = kidobo_adapters::blocklist_file::BLOCKLIST_READ_LIMIT - entries.len();
    entries.extend(std::iter::repeat_n('\n', blank_lines));
    let root = create_lookup_root(&entries);
    let mut targets = String::new();
    for index in 0..2_000 {
        writeln!(targets, "192.0.{}.{}/0", index / 256, index % 256).expect("target");
    }
    let target_path = root.path().join("targets.txt");
    fs::write(&target_path, targets).expect("write targets");
    let mut child = Command::new("bash")
        .args(["-c", "ulimit -v 196608; exec \"$@\"", "lookup-memory-test"])
        .arg(kidobo_binary())
        .args(["lookup", "--file"])
        .arg(target_path)
        .args(["--format", "tsv"])
        .env("KIDOBO_ROOT", root.path())
        .env_remove("KIDOBO_TEST_SANDBOX")
        .env_remove("KIDOBO_DISABLE_TEST_SANDBOX")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn capped lookup");
    let stdout = child.stdout.take().expect("lookup stdout");
    let (completed, received) = mpsc::channel();
    let rows = thread::spawn(move || {
        let mut reader = io::BufReader::new(stdout);
        let mut line = String::new();
        let mut matches = 0;
        let mut summary = None;
        while reader.read_line(&mut line).expect("read streamed row") != 0 {
            if line.starts_with("summary:") {
                assert!(summary.replace(line.trim_end().to_owned()).is_none());
            } else {
                assert_eq!(line.bytes().filter(|byte| *byte == b'\t').count(), 2);
                matches += 1;
            }
            line.clear();
        }
        completed
            .send((matches, summary))
            .expect("report streamed rows");
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().expect("poll capped lookup").is_none() {
        if Instant::now() >= deadline {
            child.kill().expect("kill stalled lookup");
            let _status = child.wait();
            panic!("capped lookup exceeded 60 seconds");
        }
        thread::sleep(Duration::from_millis(50));
    }
    let (matches, summary) = received
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .expect("stdout must finish before the test deadline");
    rows.join().expect("stream reader");
    let output = child.wait_with_output().expect("wait capped lookup");
    assert!(
        output.status.success(),
        "capped lookup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(matches, 2_000_000);
    assert_eq!(
        summary.as_deref(),
        Some("summary: total_ips=2000 matched_ips=2000 matched_pct=100%")
    );
}

#[test]
fn lookup_reports_every_matching_source_without_refreshing_caches() {
    let root = create_root(
        "[ipset]\n\
         set_name = 'kidobo'\n\
         [safe]\n\
         ips = ['198.51.100.0/24', '203.0.113.0/26']\n\
         include_github_meta = true\n\
         github_meta_categories = ['api']\n\
         [asn]\n\
         banned = [64512, 64513]\n",
        "203.0.113.7\n",
    );
    fs::write(
        root.path().join("cache/remote/feed.iplist"),
        "203.0.113.0/25\n",
    )
    .expect("write remote cache");
    fs::write(
        root.path().join("cache/remote/feed.meta.json"),
        r#"{"url":"https://example.com/feed.txt"}"#,
    )
    .expect("write remote metadata");
    fs::write(
        root.path().join("cache/remote/github-meta.raw.json"),
        r#"{"api":["203.0.113.0/27"]}"#,
    )
    .expect("write GitHub cache");
    fs::write(
        root.path().join("cache/remote/github-meta.categories.json"),
        r#"{"mode":"selected","categories":["api"]}"#,
    )
    .expect("write GitHub category cache");
    fs::create_dir_all(root.path().join("cache/asn")).expect("create ASN cache dir");
    fs::write(
        root.path().join("cache/asn/as64513.iplist"),
        "# kidobo-asn-cache-v1\n203.0.113.0/28\n",
    )
    .expect("write ASN cache");

    let fake_bgpq4 = write_fake_bgpq4_script(&root);
    let marker = root.path().join("bgpq4-touched");
    let output =
        kidobo_with_root_command(root.path(), &["lookup", "203.0.113.7", "--format", "tsv"])
            .env(
                "PATH",
                path_with_bin_prefix(fake_bgpq4.parent().expect("fake binary parent")),
            )
            .env("KIDOBO_TEST_BGPQ4_TOUCHED", &marker)
            .output()
            .expect("run lookup");

    assert_eq!(output.status.code(), Some(0));
    assert!(!marker.exists(), "lookup must not invoke bgpq4");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lookup ASN cache unavailable for AS64512"),
        "missing incomplete ASN coverage warning: {stderr}"
    );
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        vec![
            "203.0.113.7\tasn:AS64513\t203.0.113.0/28",
            "203.0.113.7\thttps://example.com/feed.txt\t203.0.113.0/25",
            "203.0.113.7\tinternal:blocklist\t203.0.113.7",
            "203.0.113.7\tsafelist:config\t203.0.113.0/26",
        ]
    );
}

#[test]
fn lookup_file_mode_uses_local_sources_and_exits_zero() {
    let root = create_lookup_root("203.0.113.7\n");
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "203.0.113.7\n198.51.100.9\n").expect("write lookup targets");
    let target_path = targets.display().to_string();
    let args = vec!["lookup", "--file", target_path.as_str(), "--format", "tsv"];
    let output = run_kidobo_with_root(root.path(), &args);

    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        vec![
            "203.0.113.7\tinternal:blocklist\t203.0.113.7",
            "198.51.100.9\tNO_MATCH",
            "summary: total_ips=2 matched_ips=1 matched_pct=50%",
        ],
        "file lookup ordering changed: {stdout}"
    );
}

#[cfg(unix)]
#[test]
fn nonregular_storage_lock_stops_a_ban_before_saving() {
    let original = "192.0.2.0/28\n";
    let root = create_lookup_root(original);
    create_fifo(&root.path().join("cache/sync.lock"));
    let child = kidobo_with_root_command(root.path(), &["ban", "--no-apply", "203.0.113.7"])
        .stderr(Stdio::piped())
        .spawn()
        .expect("run ban");
    let output = wait_child_with_deadline(child, Duration::from_secs(2)).expect("prompt failure");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be a regular file"));
    assert_eq!(
        read_to_string_with_limit(&root.path().join("data/blocklist.txt"), 1024)
            .expect("original blocklist"),
        original
    );
}

#[cfg(unix)]
#[test]
fn lookup_and_ban_file_inputs_reject_fifos_without_blocking() {
    for idle_writer in [false, true] {
        for command_name in ["lookup", "ban"] {
            let initial = "198.51.100.0/24\n";
            let root = create_root("[ipset]\nset_name='kidobo'\n", initial);
            let fifo = root.path().join("targets.fifo");
            create_fifo(&fifo);
            let temporary_state = temporary_bans_path(root.path());
            let temporary_contents = format!(
                "version = 1\n\n[[ips]]\ncidr = '192.0.2.7/32'\nexpires_at = {}\n",
                future_expiry(3600)
            );
            fs::write(&temporary_state, &temporary_contents).expect("write temporary state");
            let target_path = fifo.to_str().expect("UTF-8 FIFO path");
            let args = if command_name == "lookup" {
                vec!["lookup", "--file", target_path, "--format", "tsv"]
            } else {
                vec!["ban", "--file", target_path, "--no-apply"]
            };
            let fake_sudo = write_fake_sudo_script(&root);
            let sudo_log = root.path().join("sudo.log");
            let mut command = kidobo_with_root_command(root.path(), &args);
            command
                .env(
                    "PATH",
                    path_with_bin_prefix(fake_sudo.parent().expect("fake sudo parent")),
                )
                .env("KIDOBO_TEST_SUDO_LOG", &sudo_log)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let child = command.spawn().expect("spawn file command");
            let _idle_writer = idle_writer.then(|| open_idle_fifo_writer(&fifo));
            let result = wait_child_with_deadline(child, Duration::from_secs(2));

            let output = result.unwrap_or_else(|stalled| {
                panic!(
                    "{command_name} --file with {} FIFO writer blocked; child was killed/reaped; stdout={:?}, stderr={:?}",
                    if idle_writer { "an idle" } else { "no" },
                    String::from_utf8_lossy(&stalled.stdout),
                    String::from_utf8_lossy(&stalled.stderr),
                )
            });
            assert_eq!(
                output.status.code(),
                Some(1),
                "{command_name} should reject a FIFO: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("input must be a regular file"),
                "missing regular-file rejection diagnostic: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            if command_name == "ban" {
                assert_eq!(
                    read_to_string_with_limit(
                        &root.path().join("data/blocklist.txt"),
                        BLOCKLIST_READ_LIMIT
                    )
                    .expect("read unchanged blocklist"),
                    initial,
                    "a rejected FIFO must not change the saved blocklist"
                );
                assert_eq!(
                    read_to_string_with_limit(&temporary_state, TEMPORARY_BANS_READ_LIMIT)
                        .expect("read preserved temporary state"),
                    temporary_contents,
                    "a rejected FIFO must not change temporary source state"
                );
                let lock = hold_lock(&root.path().join("cache/sync.lock"));
                drop(lock);
                assert!(!sudo_log.exists(), "file rejection must precede sudo");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn lookup_and_ban_file_inputs_reject_directories_and_accept_file_symlinks() {
    for command_name in ["lookup", "ban"] {
        let initial = if command_name == "lookup" {
            "203.0.113.7\n"
        } else {
            ""
        };
        let root = create_root("[ipset]\nset_name='kidobo'\n", initial);
        let directory = root.path().join("targets-directory");
        fs::create_dir(&directory).expect("create target directory");
        let directory_arg = directory.to_str().expect("UTF-8 directory path");
        let args = if command_name == "lookup" {
            vec!["lookup", "--file", directory_arg, "--format", "tsv"]
        } else {
            vec!["ban", "--file", directory_arg, "--no-apply"]
        };
        let directory_output = run_kidobo_with_root(root.path(), &args);
        assert_eq!(
            directory_output.status.code(),
            Some(1),
            "{command_name} must reject a directory target file"
        );

        let regular = root.path().join("targets.txt");
        let link = root.path().join("targets-link.txt");
        fs::write(&regular, "203.0.113.7\n").expect("write target file");
        std::os::unix::fs::symlink(&regular, &link).expect("symlink target file");
        let link_arg = link.to_str().expect("UTF-8 symlink path");
        let args = if command_name == "lookup" {
            vec!["lookup", "--file", link_arg, "--format", "tsv"]
        } else {
            vec!["ban", "--file", link_arg, "--no-apply"]
        };
        let linked_output = run_kidobo_with_root(root.path(), &args);
        assert_eq!(
            linked_output.status.code(),
            Some(0),
            "{command_name} should follow a symlink to a regular file: {}",
            String::from_utf8_lossy(&linked_output.stderr)
        );
        if command_name == "lookup" {
            assert_eq!(
                String::from_utf8_lossy(&linked_output.stdout)
                    .lines()
                    .collect::<Vec<_>>(),
                vec![
                    "203.0.113.7\tinternal:blocklist\t203.0.113.7",
                    "summary: total_ips=1 matched_ips=1 matched_pct=100%",
                ]
            );
        } else {
            assert_eq!(
                read_to_string_with_limit(
                    &root.path().join("data/blocklist.txt"),
                    BLOCKLIST_READ_LIMIT
                )
                .expect("read ban result"),
                "203.0.113.7/32\n"
            );
        }
    }
}

#[test]
fn lookup_file_mode_counts_safelist_and_asn_matches() {
    let root = create_root(
        "[ipset]\n\
         set_name = 'kidobo'\n\
         [safe]\n\
         ips = ['192.0.2.0/24', '198.51.100.0/25']\n\
         [asn]\n\
         banned = [64512]\n",
        "",
    );
    fs::create_dir_all(root.path().join("cache/asn")).expect("create ASN cache dir");
    fs::write(
        root.path().join("cache/asn/as64512.iplist"),
        "# kidobo-asn-cache-v1\n198.51.100.0/24\n",
    )
    .expect("write ASN cache");
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "192.0.2.7\n198.51.100.9\n203.0.113.11\n").expect("write lookup targets");
    let target_path = targets.display().to_string();
    let output = run_kidobo_with_root(
        root.path(),
        &["lookup", "--file", target_path.as_str(), "--format", "tsv"],
    );

    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        vec![
            "192.0.2.7\tsafelist:config\t192.0.2.0/24",
            "198.51.100.9\tasn:AS64512\t198.51.100.0/24",
            "198.51.100.9\tsafelist:config\t198.51.100.0/25",
            "203.0.113.11\tNO_MATCH",
            "summary: total_ips=3 matched_ips=2 matched_pct=66%",
        ]
    );
}

#[test]
fn lookup_human_output_shows_matches_no_matches_and_summary() {
    let root = create_lookup_root("203.0.113.7\n");
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "203.0.113.7\n198.51.100.9\n").expect("write lookup targets");
    let target_path = targets.display().to_string();
    let output = run_kidobo_with_root(root.path(), &["lookup", "--file", &target_path]);

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout,
        concat!(
            "Target: 198.51.100.9\n",
            "Status: NO MATCH\n",
            "\n",
            "Target: 203.0.113.7\n",
            "Status: MATCH\n",
            "  Source:        internal:blocklist\n",
            "  Matched Entry: 203.0.113.7\n",
            "\n",
            "2 targets: 1 matched, 1 unmatched.\n",
        )
    );
}

#[test]
fn lookup_human_single_no_match_is_explicit() {
    let root = create_lookup_root("");
    let output = run_kidobo_with_root(root.path(), &["lookup", "198.51.100.9"]);

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout,
        concat!("Target: 198.51.100.9\n", "Status: NO MATCH\n", "\n",)
    );
}

#[test]
fn lookup_human_wraps_long_source_without_losing_it() {
    let root = create_lookup_root("");
    let source_url = "https://example.com/a/very/long/path/to/a/blocklist/source/feed.txt";
    fs::write(
        root.path().join("cache/remote/feed.iplist"),
        "203.0.113.0/24\n",
    )
    .expect("write remote cache");
    fs::write(
        root.path().join("cache/remote/feed.meta.json"),
        format!(r#"{{"url":"{source_url}"}}"#),
    )
    .expect("write remote metadata");

    let output = run_kidobo_with_root(root.path(), &["lookup", "203.0.113.7"]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("https://example.com/a/very/long/path/to/a/blocklist/source/feed\n")
            && stdout.contains("                 .txt"),
        "wrapped source must remain complete: {stdout}"
    );
}

#[test]
fn lookup_invalid_target_exits_with_one() {
    let root = create_lookup_root("203.0.113.7\n");
    let output = run_kidobo_with_root(root.path(), &["lookup", "not-an-ip"]);

    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid target: not-an-ip"),
        "missing invalid-target message: {stderr}"
    );
    assert!(
        stderr.contains("lookup failed for 1 invalid target"),
        "missing final lookup error message: {stderr}"
    );
}

#[test]
fn lookup_tsv_escapes_target_controls_without_changing_structure() {
    let root = create_lookup_root("203.0.113.7\n");
    let target = "\t203.0.113.7\n";
    let output = run_kidobo_with_root(root.path(), &["lookup", target, "--format", "tsv"]);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "\\t203.0.113.7\\n\tinternal:blocklist\t203.0.113.7\n"
    );
    assert!(!output.stdout.contains(&0x1b));
}

#[test]
fn lookup_invalid_target_escapes_terminal_control_sequences() {
    let root = create_lookup_root("");
    let target = "bad\x1b]0;owned\x07";
    let output = run_kidobo_with_root(root.path(), &["lookup", target]);

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid target: bad\\x1B]0;owned\\x07"),
        "escaped invalid target missing: {stderr:?}"
    );
    assert!(!output.stderr.contains(&0x1b));
    assert!(!output.stderr.contains(&0x07));
}

#[test]
fn lookup_succeeds_without_config_file() {
    let root = create_lookup_root_without_config("203.0.113.7\n");
    let output = run_kidobo_with_root(root.path(), &["lookup", "203.0.113.7", "--format", "tsv"]);

    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lookup config-backed sources unavailable"),
        "missing config coverage warning: {stderr}"
    );
    assert!(
        stdout.contains("203.0.113.7\tinternal:blocklist\t203.0.113.7"),
        "unexpected lookup output: {stdout}"
    );
}

#[test]
fn lookup_succeeds_when_config_is_invalid() {
    let root = create_root("not valid = [", "203.0.113.7\n");
    fs::write(
        root.path().join("cache/remote/feed.iplist"),
        "203.0.113.0/25\n",
    )
    .expect("write remote cache");
    fs::write(
        root.path().join("cache/remote/feed.meta.json"),
        r#"{"url":"https://example.com/feed.txt"}"#,
    )
    .expect("write remote metadata");
    fs::create_dir_all(root.path().join("cache/asn")).expect("create ASN cache dir");
    fs::write(
        root.path().join("cache/asn/as64512.iplist"),
        "203.0.113.0/28\n",
    )
    .expect("write ASN cache");

    let output = run_kidobo_with_root(root.path(), &["lookup", "203.0.113.7", "--format", "tsv"]);

    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lookup config-backed sources unavailable"),
        "missing config coverage warning: {stderr}"
    );
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        vec![
            "203.0.113.7\thttps://example.com/feed.txt\t203.0.113.0/25",
            "203.0.113.7\tinternal:blocklist\t203.0.113.7",
        ],
        "invalid config must not gate legacy sources or activate config-backed caches"
    );
}

#[test]
fn analyze_umbrella_is_rejected_as_a_usage_error() {
    let output = run_kidobo(&["analyze", "overlap"]);
    assert_eq!(output.status.code(), Some(2));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unrecognized subcommand 'analyze'"),
        "unexpected usage error: {stderr}"
    );
}

#[test]
fn sync_reports_config_parse_error_before_lock_check() {
    let root = create_sync_root("not valid = [");
    let _held_lock = hold_lock(&root.path().join("cache/sync.lock"));

    let output = run_kidobo_with_root(root.path(), &["sync"]);
    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("config parse/validation failed"),
        "missing config parse failure in stderr: {stderr}"
    );
    assert!(
        !stderr.contains("lock already held"),
        "sync acquired lock before config parse: {stderr}"
    );
}

#[test]
fn sync_lock_held_fails_before_invoking_sudo() {
    let root = create_sync_root("[ipset]\nset_name='kidobo'\nenable_ipv6=false\n");
    let _held_lock = hold_lock(&root.path().join("cache/sync.lock"));
    let fake_sudo = write_fake_sudo_script(&root);
    let touched = root.path().join("sudo-touched");

    let mut command = kidobo_with_root_command(root.path(), &["sync"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );
    command.env("KIDOBO_TEST_SUDO_TOUCHED", &touched);
    let output = command.output().expect("run sync with held lock");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lock already held"),
        "missing lock-held error message: {stderr}"
    );
    assert!(
        !touched.exists(),
        "side-effect command runner was invoked before lock failure"
    );
}

#[test]
fn invalid_configuration_prevents_all_blocklist_mutations() {
    for config in [
        "not valid = [",
        "unknown_key = true",
        "[ipset]\nmaxelem=0\n",
    ] {
        for command in [
            vec!["ban", "203.0.113.7"],
            vec!["unban", "203.0.113.7"],
            vec!["ban", "--file"],
            vec!["unban", "--file"],
            vec!["unban", "--asn", "64500"],
        ] {
            let initial = "203.0.113.0/24\n";
            let root = create_root(config, initial);
            let targets = root.path().join("targets.txt");
            fs::write(&targets, "203.0.113.7\n").expect("targets");
            let asn_cache = root.path().join("cache/asn/64500.iplist");
            fs::create_dir_all(asn_cache.parent().expect("parent")).expect("asn dir");
            fs::write(&asn_cache, initial).expect("asn cache");
            let mut args = command;
            if args.last() == Some(&"--file") {
                args.push(targets.to_str().expect("UTF-8 fixture"));
            }
            let output = run_kidobo_with_root(root.path(), &args);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("config parse/validation failed")
            );
            assert!(!String::from_utf8_lossy(&output.stdout).contains("[y/N]"));
            assert_eq!(
                read_to_string_with_limit(
                    &root.path().join("data/blocklist.txt"),
                    BLOCKLIST_READ_LIMIT
                )
                .expect("blocklist"),
                initial
            );
            assert_eq!(
                read_to_string_with_limit(&root.path().join("config/config.toml"), 65536)
                    .expect("config"),
                config
            );
            assert_eq!(
                read_to_string_with_limit(&asn_cache, 1024).expect("cache"),
                initial
            );
        }
    }
}

#[test]
fn ipset_set_names_reject_option_like_values_before_privileged_commands() {
    for ipv6_enabled in [false, true] {
        for (field, value) in [
            ("ipset.set_name", "-q"),
            ("ipset.set_name", "-exist"),
            ("ipset.set_name", "--help"),
            ("ipset.set_name_v6", "-q"),
            ("ipset.set_name_v6", "-exist"),
            ("ipset.set_name_v6", "--help"),
        ] {
            let (ipv4, ipv6) = if field == "ipset.set_name" {
                (value, "kidobo-v6")
            } else {
                ("kidobo", value)
            };
            let root = create_root(
                &format!(
                    "[ipset]\nset_name='{ipv4}'\nset_name_v6='{ipv6}'\nenable_ipv6={ipv6_enabled}\n"
                ),
                "",
            );
            let fake_sudo = write_fake_sudo_script(&root);
            let touched = root.path().join("sudo-touched");
            let sudo_log = root.path().join("sudo.log");
            let mut command = kidobo_with_root_command(root.path(), &["flush", "--yes"]);
            command
                .env(
                    "PATH",
                    path_with_bin_prefix(fake_sudo.parent().expect("fake sudo parent")),
                )
                .env("KIDOBO_TEST_SUDO_TOUCHED", &touched)
                .env("KIDOBO_TEST_SUDO_LOG", &sudo_log);
            let output = command.output().expect("run config validation command");

            assert_eq!(
                output.status.code(),
                Some(1),
                "{field}={value:?}, IPv6 enabled={ipv6_enabled} should fail: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(field),
                "missing field name {field}: {stderr}"
            );
            assert!(
                stderr.contains("must not start with '-'"),
                "missing option-like-name explanation: {stderr}"
            );
            assert!(
                !touched.exists(),
                "invalid config reached fake sudo: {field}={value}"
            );
            assert!(!sudo_log.exists(), "invalid config logged privileged calls");
        }
    }
}

#[test]
fn unban_revalidates_configuration_after_the_prompt() {
    let initial = "203.0.113.0/24\n";
    let root = create_lookup_root(initial);
    let (code, _, stderr) =
        run_interactive_kidobo(root.path(), &["unban", "203.0.113.7"], "yes\n", |_, _| {
            fs::write(
                root.path().join("config/config.toml"),
                "[ipset]\nmaxelem=0\n",
            )
            .expect("invalidate config");
        });
    assert_eq!(code, Some(1));
    assert!(stderr.contains("config parse/validation failed"));
    assert_eq!(
        read_to_string_with_limit(
            &root.path().join("data/blocklist.txt"),
            BLOCKLIST_READ_LIMIT
        )
        .expect("blocklist"),
        initial
    );
}

#[test]
fn sigint_cancels_idle_and_partial_unban_prompts_without_mutating() {
    for partial in ["", "y"] {
        let initial = "203.0.113.0/24\n203.0.113.7\n";
        let root = create_lookup_root(initial);
        let (code, stdout, stderr) = run_interactive_kidobo(
            root.path(),
            &["unban", "203.0.113.7"],
            "",
            |child, terminal| {
                terminal
                    .write_all(partial.as_bytes())
                    .expect("partial response");
                assert!(
                    Command::new("kill")
                        .args(["-INT", &child.id().to_string()])
                        .status()
                        .expect("SIGINT")
                        .success()
                );
                let deadline = Instant::now() + Duration::from_secs(2);
                while child.try_wait().expect("poll child").is_none() {
                    if Instant::now() >= deadline {
                        child.kill().expect("kill hung fixture");
                        child.wait().expect("reap fixture");
                        panic!("SIGINT did not cancel the prompt while stdin remained open");
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            },
        );
        assert_eq!(code, Some(130), "{stderr}");
        assert!(!stdout.contains("removed "));
        assert_eq!(
            read_to_string_with_limit(
                &root.path().join("data/blocklist.txt"),
                BLOCKLIST_READ_LIMIT
            )
            .expect("blocklist"),
            initial
        );
    }
}

#[test]
fn sync_timer_reports_asn_provider_activity_and_cache_hits() {
    let root = create_sync_root(
        "[ipset]\nset_name='kidobo'\nenable_ipv6=false\n[asn]\nproviders=['bgpq4']\nbanned=[64496]\n",
    );
    let fake_bin = write_fake_sudo_script(&root);
    write_fake_bgpq4_script(&root);
    let marker = root.path().join("bgpq4-touched");
    let run_sync = |args: &[&str]| {
        let output = kidobo_with_root_command(root.path(), args)
            .env(
                "PATH",
                path_with_bin_prefix(fake_bin.parent().expect("bin")),
            )
            .env("KIDOBO_TEST_BGPQ4_TOUCHED", &marker)
            .output()
            .expect("run sync");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
        assert!(output.status.success(), "{stderr}");
        stderr
    };

    for (bgpq4_attempts, cache_hits) in [(1, 0), (0, 1)] {
        let stderr = run_sync(&["sync", "--timer"]);
        let mut summaries = stderr
            .lines()
            .filter_map(|line| line.split_once("ASN resolution ").map(|(_, fields)| fields));
        let fields = summaries
            .next()
            .unwrap_or_else(|| panic!("missing ASN resolution timer summary: {stderr}"));
        assert!(summaries.next().is_none(), "{stderr}");
        let expected = [
            ("wall_ms", None),
            ("ripe_attempts", Some(0)),
            ("ripe_elapsed_ms", Some(0)),
            ("bgpq4_attempts", Some(bgpq4_attempts)),
            ("bgpq4_elapsed_ms", (cache_hits == 1).then_some(0)),
            ("cache_hits", Some(cache_hits)),
            ("stale_hits", Some(0)),
            ("fallbacks", Some(0)),
        ];
        let fields: Vec<_> = fields.split_whitespace().collect();
        assert_eq!(fields.len(), expected.len(), "{stderr}");
        for (field, (expected_key, expected_value)) in fields.into_iter().zip(expected) {
            let (key, value) = field.split_once('=').expect("timer key and value");
            assert_eq!(key, expected_key, "{stderr}");
            let value = value.parse::<u128>().expect("numeric timer value");
            if let Some(expected_value) = expected_value {
                assert_eq!(value, expected_value, "{field}: {stderr}");
            }
        }
        let stages: Vec<_> = stderr
            .lines()
            .filter_map(|line| line.split_once("sync timer: stage="))
            .map(|(_, fields)| fields.split_whitespace().next().expect("stage name"))
            .collect();
        assert_eq!(
            stages,
            [
                "resolve_paths",
                "load_config",
                "acquire_lock",
                "ensure_ipset_artifacts",
                "load_sources",
                "compute_effective_blocklists",
                "promote_source_caches",
                "apply_ipv4_ipset",
                "ensure_firewall_wiring",
                "sync_pipeline_complete",
            ]
        );
        if cache_hits == 0 {
            fs::remove_file(&marker).expect("bgpq4 ran for the cold sync");
        } else {
            assert!(!marker.exists(), "cached sync invoked bgpq4");
        }
    }

    for args in [
        &["sync"][..],
        &["sync", "--timer", "--log-level", "warn"][..],
    ] {
        let stderr = run_sync(args);
        assert!(!stderr.contains("ASN resolution "), "{stderr}");
        assert!(!stderr.contains("sync timer: stage="), "{stderr}");
    }
}

#[test]
fn retired_github_settings_never_fetch_or_exempt_and_warn_only_for_explicit_true() {
    let endpoint = TcpListener::bind("127.0.0.1:0").expect("bind metadata sentinel");
    endpoint
        .set_nonblocking(true)
        .expect("nonblocking sentinel");
    let url = format!(
        "http://{}/meta?token=private-token",
        endpoint.local_addr().unwrap()
    );
    for (switch, warnings) in [
        ("include_github_meta=true", 1),
        ("include_github_meta=false", 0),
        ("", 0),
    ] {
        let config = format!(
            "[ipset]\nset_name='kidobo'\n[safe]\nips=['192.0.2.0/25']\n{switch}\n\
             github_meta_url='{url}'\ngithub_meta_categories=['hooks']\n[remote]\ntimeout_secs=1\n"
        );
        let root = create_root(&config, "192.0.2.0/24\n2001:db8::/64\n");
        let fake = write_fake_sudo_script(&root);
        let restore = root.path().join("restore.log");
        let cache = root.path().join("cache/remote");
        let raw = br#"{"hooks":["192.0.2.128/26","2001:db8::/65"]}"#;
        fs::write(cache.join("github-meta.raw.json"), raw).expect("old metadata");
        fs::write(
            cache.join("github-meta.categories.json"),
            br#"{"mode":"selected","categories":["hooks"]}"#,
        )
        .expect("old categories");
        fs::write(
            cache.join("github-meta.meta.json"),
            serde_json::json!({
                "url": url, "sha256_raw": kidobo_adapters::hash::sha256_hex(raw)
            })
            .to_string(),
        )
        .expect("old metadata checksum");
        fs::write(root.path().join("cache/sync.lock"), "").expect("preview lock");

        for args in [&["sync", "--dry-run", "--allow-network"][..], &["sync"]] {
            let output = kidobo_with_root_command(root.path(), args)
                .env(
                    "PATH",
                    path_with_bin_prefix(fake.parent().expect("fake binary directory")),
                )
                .env("NO_PROXY", "127.0.0.1")
                .env("no_proxy", "127.0.0.1")
                .env("KIDOBO_TEST_RESTORE_LOG", &restore)
                .output()
                .expect("sync with legacy settings");
            assert!(output.status.success(), "{args:?}: {output:?}");
            assert_eq!(
                endpoint
                    .accept()
                    .expect_err("retired endpoint was contacted")
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            let rendered = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                rendered
                    .matches("GitHub metadata safelisting has been removed")
                    .count(),
                warnings,
                "{rendered}"
            );
            assert!(!rendered.contains("private-token"));
            assert!(!rendered.contains("github-metadata"));
        }
        let kernel = read_to_string_with_limit(&restore, 65_536).expect("restore input");
        let entries: Vec<_> = kernel
            .lines()
            .filter(|line| line.starts_with("add "))
            .map(|line| line.split_whitespace().nth(2).unwrap())
            .collect();
        assert_eq!(entries, ["2001:db8::/64", "192.0.2.128/25"]);
        assert_eq!(
            read_to_string_with_limit(&root.path().join("config/config.toml"), 65_536).unwrap(),
            config
        );
        assert_eq!(
            read_to_string_with_limit(&cache.join("github-meta.raw.json"), 1024)
                .unwrap()
                .as_bytes(),
            raw
        );
    }
}

#[test]
fn sync_logs_submitted_entries_separately_from_normalized_networks() {
    for (backend, label) in [("iptables", "ipset"), ("nftables", "nftables")] {
        for enabled in [true, false] {
            let fixture = native_firewall::Fixture::new(backend, enabled);
            fs::write(
                fixture.root.path().join("data/blocklist.txt"),
                "0.0.0.0/0\n::/0\n",
            )
            .expect("write default routes");
            let result = fixture.sync(None);
            let log = String::from_utf8_lossy(&result.stderr);
            assert!(result.status.success(), "{result:?}");
            let v6 = usize::from(enabled);
            assert!(
                log.contains(&format!(
                    "sync final {label} counts: ipv4=2 ipv6={}",
                    2 * v6
                )),
                "{log}"
            );
            assert!(
                log.contains(&format!("sync completed: ipv4_entries=1 ipv6_entries={v6}")),
                "{log}"
            );
        }
    }
}

#[test]
fn sync_full_families_emit_supported_restore_entries() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\nenable_ipv6=true\nmaxelem=2\n",
        "0.0.0.0/1\n128.0.0.0/1\n::/1\n8000::/1\n",
    );
    let fake_sudo = write_fake_sudo_script(&root);
    let restore_log = root.path().join("restore.log");
    let command_log = root.path().join("commands.log");
    let output = kidobo_with_root_command(root.path(), &["sync"])
        .env("KIDOBO_TEST_SUDO_LOG", &command_log)
        .env(
            "PATH",
            path_with_bin_prefix(fake_sudo.parent().expect("bin")),
        )
        .env("KIDOBO_TEST_RESTORE_LOG", &restore_log)
        .output()
        .expect("sync");
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let scripts = read_to_string_with_limit(&restore_log, 65536).expect("restore scripts");
    let entries: Vec<_> = scripts
        .lines()
        .filter_map(|line| {
            line.strip_prefix("add ")
                .map(|entry| entry.split_once(' ').expect("set and network").1)
        })
        .collect();
    assert_eq!(
        entries,
        vec!["::/1", "8000::/1", "0.0.0.0/1", "128.0.0.0/1"]
    );
    let commands = read_to_string_with_limit(&command_log, 65536).expect("ipset commands");
    let swaps: Vec<_> = scripts
        .lines()
        .filter_map(|line| line.strip_prefix("swap "))
        .collect();
    assert_eq!(swaps.len(), 2);
    for (swap, family) in swaps.iter().zip(["inet6", "inet"]) {
        let (temporary, _) = swap.split_once(' ').expect("temporary and managed names");
        assert!(
            commands.contains(&format!(
                "ipset create {temporary} hash:net family {family} "
            )),
            "{commands}"
        );
    }
}

#[cfg(unix)]
#[test]
fn source_add_with_closed_stdout_reports_the_saved_edit_and_pending_sync() {
    let root = create_lookup_root("");
    let url = "https://feeds.example/test.txt";
    let (reader, writer) = io::pipe().expect("stdout pipe");
    drop(reader);
    let output = kidobo_with_root_command(root.path(), &["sources", "add", url])
        .stdout(writer)
        .output()
        .expect("save source with closed stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    for detail in [
        "Source change saved",
        "live firewall update was not started",
        "source output failed",
        "Broken pipe",
        "sudo kidobo sync",
    ] {
        assert!(stderr.contains(detail), "{stderr}");
    }
    let config =
        kidobo_adapters::config::load_config_from_file(&root.path().join("config/config.toml"))
            .expect("saved config");
    assert_eq!(config.remote.urls, [url]);
}

#[cfg(unix)]
#[test]
fn explicit_apply_reaches_the_fake_backend_even_when_stdout_is_closed() {
    for (args, changed, blocklist, banned) in [
        (&["ban", "203.0.113.7"][..], true, "", "[]"),
        (&["ban", "203.0.113.7"][..], false, "203.0.113.7/32\n", "[]"),
        (
            &["unban", "203.0.113.7"][..],
            true,
            "203.0.113.7/32\n",
            "[]",
        ),
        (&["unban", "203.0.113.7"][..], false, "", "[]"),
        (&["ban", "--asn", "AS398324"][..], true, "", "[]"),
        (&["ban", "--asn", "AS398324"][..], false, "", "[398324]"),
        (&["unban", "--asn", "AS398324"][..], true, "", "[398324]"),
        (&["unban", "--asn", "AS398324"][..], false, "", "[]"),
    ] {
        let root = create_root(
            &format!(
                "[ipset]\nset_name='kidobo'\nenable_ipv6=false\n[asn]\nproviders=['bgpq4']\nbanned={banned}\n"
            ),
            blocklist,
        );
        let cache = root.path().join("cache/asn");
        fs::create_dir_all(&cache).expect("ASN cache directory");
        fs::write(cache.join("as398324.iplist"), "198.51.100.0/24\n").expect("ASN cache");
        let fake_sudo = write_fake_sudo_script(&root);
        let sudo_log = root.path().join("sudo.log");
        let (reader, writer) = io::pipe().expect("stdout pipe");
        drop(reader);
        let output = kidobo_with_root_command(root.path(), args)
            .arg("--apply")
            .env(
                "PATH",
                path_with_bin_prefix(fake_sudo.parent().expect("bin")),
            )
            .env("KIDOBO_TEST_SUDO_LOG", &sudo_log)
            .stdout(writer)
            .output()
            .expect("ban/unban with closed stdout");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        let source_state = if changed {
            "Source change saved"
        } else {
            "Source state unchanged"
        };
        assert!(
            stderr.contains(&format!("{source_state}; live firewall update completed")),
            "{args:?}: {stderr}"
        );
        assert!(stderr.contains("Broken pipe"), "{args:?}: {stderr}");
        let log = read_to_string_with_limit(&sudo_log, 65536)
            .expect("fake backend ran after lock release");
        assert_eq!(log.matches("ipset restore ").count(), 1, "{args:?}: {log}");
    }
}

#[cfg(unix)]
#[test]
fn explicit_apply_preserves_sync_failure_and_sigint_with_closed_stdout() {
    for (fail, interrupted, exit, message) in [
        (true, false, 1, "injected sudo failure"),
        (true, true, 130, "injected interrupted restore failure"),
        (
            false,
            true,
            130,
            "Live firewall update completed after SIGINT",
        ),
    ] {
        let root = create_root("[ipset]\nset_name='kidobo'\nenable_ipv6=false\n", "");
        let fake_sudo = write_fake_sudo_script(&root);
        let (reader, writer) = io::pipe().expect("stdout pipe");
        drop(reader);
        let output = kidobo_with_root_command(root.path(), &["ban", "203.0.113.7", "--apply"])
            .env(
                "PATH",
                path_with_bin_prefix(fake_sudo.parent().expect("bin")),
            )
            .env(
                "KIDOBO_TEST_FAIL_SUDO",
                if fail && !interrupted { "1" } else { "0" },
            )
            .env(
                "KIDOBO_TEST_INTERRUPT_AT_RESTORE",
                if interrupted { "1" } else { "0" },
            )
            .env(
                "KIDOBO_TEST_FAIL_INTERRUPTED_RESTORE",
                if fail { "1" } else { "0" },
            )
            .stdout(writer)
            .output()
            .expect("ban with closed stdout");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(exit), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
        assert!(stderr.contains("Broken pipe"), "{stderr}");
        assert_eq!(
            stderr.contains("live firewall update failed"),
            fail,
            "{stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn sync_preserves_non_unicode_restore_paths() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let root = create_root(
        "[ipset]\nset_name='kidobo'\nenable_ipv6=true\n",
        "203.0.113.0/24\n2001:db8::/64\n",
    );
    let temporary = root.path().join(OsString::from_vec(b"tmp-\xff".to_vec()));
    fs::create_dir(&temporary).expect("create non-Unicode temporary directory");
    let fake_sudo = write_fake_sudo_script(&root);
    let restore_log = root.path().join("restore.log");
    let output = kidobo_with_root_command(root.path(), &["sync"])
        .env("TMPDIR", &temporary)
        .env(
            "PATH",
            path_with_bin_prefix(fake_sudo.parent().expect("bin")),
        )
        .env("KIDOBO_TEST_RESTORE_LOG", &restore_log)
        .output()
        .expect("sync with non-Unicode temporary directory");
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let scripts = read_to_string_with_limit(&restore_log, 65536).expect("restore scripts");
    let entries: Vec<_> = scripts
        .lines()
        .filter_map(|line| {
            line.strip_prefix("add ")
                .map(|entry| entry.split_once(' ').expect("set and CIDR").1)
        })
        .collect();
    assert_eq!(entries, ["2001:db8::/64", "203.0.113.0/24"]);
    assert_eq!(
        scripts
            .lines()
            .filter(|line| line.starts_with("swap "))
            .count(),
        2
    );
    assert_eq!(
        fs::read_dir(&temporary)
            .expect("read temporary directory")
            .count(),
        0
    );
}

#[test]
fn sigint_during_first_replacement_finishes_enforcement_and_preserves_failures() {
    for fail in [false, true] {
        let root = create_root(
            "[ipset]\nset_name='kidobo'\nenable_ipv6=true\n",
            "203.0.113.0/24\n2001:db8::/64\n",
        );
        let fake_sudo = write_fake_sudo_script(&root);
        let log = root.path().join("sudo.log");
        let output = kidobo_with_root_command(root.path(), &["sync"])
            .env(
                "PATH",
                path_with_bin_prefix(fake_sudo.parent().expect("parent")),
            )
            .env("KIDOBO_TEST_SUDO_LOG", &log)
            .env("KIDOBO_TEST_INTERRUPT_AT_RESTORE", "1")
            .env(
                "KIDOBO_TEST_FAIL_INTERRUPTED_RESTORE",
                if fail { "1" } else { "0" },
            )
            .output()
            .expect("fixture sync");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(130), "{stderr}");
        assert!(!stderr.contains("sync completed:"));
        let log = read_to_string_with_limit(&log, 65536).expect("command log");
        if fail {
            assert!(
                stderr.contains("injected interrupted restore failure"),
                "{stderr}"
            );
            assert_eq!(
                log.lines()
                    .filter(|line| line.contains("ipset restore"))
                    .count(),
                1
            );
        } else {
            assert_eq!(
                log.lines()
                    .filter(|line| line.contains("ipset restore"))
                    .count(),
                2
            );
            for family in ["iptables", "ip6tables"] {
                let state = root.path().join(format!("cache/test-{family}/INPUT"));
                assert_eq!(
                    read_to_string_with_limit(&state, 65536).expect("INPUT"),
                    "-A INPUT -j kidobo-input\n"
                );
            }
        }
    }
}

#[test]
fn independent_storage_roots_serialize_operations_on_one_firewall() {
    let config = "[ipset]\nset_name='kidobo'\nenable_ipv6=false\n";
    let first = create_sync_root(config);
    let second = create_sync_root(config);
    let namespace = TempDir::new().expect("fake firewall namespace");
    let fake_sudo = write_fake_sudo_script(&first);
    let path = path_with_bin_prefix(fake_sudo.parent().expect("fixture bin"));
    let marker = first.path().join("entered");
    let release = first.path().join("resume");
    let command = |root: &Path, args: &[&str]| {
        let mut command = kidobo_with_root_command(root, args);
        command.env("TMPDIR", namespace.path()).env("PATH", &path);
        command
    };
    let child = command(first.path(), &["sync"])
        .env("KIDOBO_TEST_SLEEP_ONCE", "1")
        .env("KIDOBO_TEST_SLEEP_MARKER", &marker)
        .env("KIDOBO_TEST_SUDO_RELEASE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start sync");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !marker.exists() {
        assert!(
            Instant::now() < deadline,
            "first sync did not enter fake firewall"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let touched = second.path().join("firewall-touched");
    for args in [&["sync"][..], &["flush", "--yes"]] {
        let output = command(second.path(), args)
            .env("KIDOBO_TEST_SUDO_TOUCHED", &touched)
            .output()
            .expect("attempt concurrent operation");
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("lock"),
            "{output:?}"
        );
        assert!(!touched.exists(), "contender reached firewall");
    }
    fs::write(&release, "").expect("resume sync");
    let result = child.wait_with_output().expect("finish sync");
    assert!(result.status.success(), "{result:?}");
    let result = command(second.path(), &["sync"]).output().expect("retry");
    assert!(result.status.success(), "{result:?}");
}

#[test]
fn sync_sigint_exits_with_130() {
    let root = create_sync_root("[ipset]\nset_name='kidobo'\nenable_ipv6=false\n");
    let fake_sudo = write_fake_sudo_script(&root);
    let touched = root.path().join("sudo-touched");
    let sleep_marker = root.path().join("sudo-sleep-once.marker");
    let release = root.path().join("sudo-release");
    let command_log = root.path().join("sudo.log");

    let mut command = kidobo_with_root_command(root.path(), &["sync"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );
    command.env("KIDOBO_TEST_SUDO_TOUCHED", &touched);
    command.env("KIDOBO_TEST_SLEEP_ONCE", "1");
    command.env("KIDOBO_TEST_SUDO_RELEASE", &release);
    command.env("KIDOBO_TEST_SLEEP_MARKER", &sleep_marker);
    command.env("KIDOBO_TEST_SUDO_LOG", &command_log);
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());

    let child = command.spawn().expect("spawn sync");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sleep_marker.exists() {
        assert!(
            Instant::now() < deadline,
            "sync did not enter the fake runner"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let signal_status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("send SIGINT");
    assert!(signal_status.success(), "failed to deliver SIGINT");

    fs::write(&release, b"release").expect("release fake command after SIGINT");
    let output = child.wait_with_output().expect("wait for sync");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(130),
        "expected SIGINT exit code 130, stderr:\n{stderr}"
    );
    assert!(
        touched.exists(),
        "test did not reach command execution before SIGINT"
    );
    let commands = read_to_string_with_limit(&command_log, 65536).expect("command log");
    assert!(!commands.contains("ipset restore"));
    assert!(!commands.contains("-I INPUT"));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the feed, bounded child wait, and warning assertions in one deadlock regression"
)]
fn sync_remote_worker_warning_does_not_deadlock() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind remote feed listener");
    listener
        .set_nonblocking(true)
        .expect("set remote feed listener nonblocking");
    let address = listener.local_addr().expect("remote feed listener address");
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut socket, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for remote feed request"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept remote feed request: {error}"),
            }
        };
        let mut request = [0_u8; 1024];
        let _bytes_read = socket.read(&mut request).expect("read remote feed request");
        let body = b"ip,score\n161.117.138.100,0.164985\n";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket
            .write_all(response.as_bytes())
            .and_then(|()| socket.write_all(body))
            .expect("write remote feed response");
    });
    let root = create_sync_root(&format!(
        "[ipset]\n\
         set_name='kidobo'\n\
         enable_ipv6=false\n\
         [remote]\n\
         urls=[\"http://fixture'USER_MARKER:fixture'PASSWORD_MARKER@{address}/feed.csv?fixture'QUERY_MARKER#fixture'FRAGMENT_MARKER\"]\n\
         timeout_secs=5\n"
    ));
    let fake_sudo = write_fake_sudo_script(&root);

    let mut command = kidobo_with_root_command(root.path(), &["sync"]);
    command
        .env(
            "PATH",
            path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn sync with warning feed");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child
            .try_wait()
            .expect("poll sync with warning feed")
            .is_some()
        {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().expect("kill deadlocked sync");
            let output = child.wait_with_output().expect("reap deadlocked sync");
            panic!(
                "sync did not finish within five seconds: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(10));
    }

    let output = child.wait_with_output().expect("collect warning-feed sync");
    server.join().expect("join remote feed server");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "warning-feed sync failed: {stderr}"
    );
    assert!(
        stderr.contains("ignored 1 invalid line"),
        "missing remote parser warning: {stderr}"
    );
    for marker in [
        "USER_MARKER",
        "PASSWORD_MARKER",
        "QUERY_MARKER",
        "FRAGMENT_MARKER",
    ] {
        assert!(
            !stderr.contains(marker),
            "credential marker in feed warning"
        );
    }
    assert!(
        !stderr.contains("line(s)"),
        "incorrect warning grammar: {stderr}"
    );
    assert!(
        stderr.contains("sync completed: ipv4_entries=1 ipv6_entries=0"),
        "missing sync completion: {stderr}"
    );

    let remote_cache = root.path().join("cache/remote");
    let cached_sources = kidobo_adapters::cached_sources::load_remote_sources(&remote_cache)
        .expect("load cached remote sources");
    assert_eq!(cached_sources.len(), 1);
    assert!(
        cached_sources[0]
            .path
            .starts_with(remote_cache.join("v2/remote"))
    );
    assert_eq!(cached_sources[0].entries.len(), 1);
    assert_eq!(
        cached_sources[0].entries[0].cidr.to_string(),
        "161.117.138.100/32"
    );
}

#[test]
fn sync_preserves_operator_entries_for_subsequent_exact_unban() {
    let original = "# header  \r\n192.0.2.4\r\n\r\n192.0.2.5\n# comments stay here\n192.0.2.4\n2001:db8::4\n2001:db8::5";
    let root = create_root("[ipset]\nset_name='kidobo'\n", original);
    let fake_sudo = write_fake_sudo_script(&root);
    let blocklist = root.path().join("data/blocklist.txt");
    let sidecar = root.path().join("cache/blocklist-normalize.fast-state");
    let restore_log = root.path().join("restore.log");

    let sync = || {
        let output = kidobo_with_root_command(root.path(), &["sync"])
            .env(
                "PATH",
                path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
            )
            .env("KIDOBO_TEST_RESTORE_LOG", &restore_log)
            .output()
            .expect("sync");
        assert!(output.status.success(), "{output:?}");
    };
    sync();
    assert_eq!(
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("saved entries"),
        original
    );
    assert!(!sidecar.exists());
    let kernel = read_to_string_with_limit(&restore_log, 65_536).expect("restore input");
    assert!(kernel.contains("192.0.2.4/31"), "{kernel}");
    assert!(kernel.contains("2001:db8::4/127"), "{kernel}");

    fs::write(&sidecar, "obsolete state").expect("old state");
    sync();
    assert_eq!(
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("saved entries"),
        original
    );
    assert_eq!(
        read_to_string_with_limit(&sidecar, 1024).expect("original sidecar"),
        "obsolete state"
    );

    for host in ["192.0.2.4", "2001:db8::4"] {
        let output = run_kidobo_with_root(root.path(), &["unban", host, "--no-apply"]);
        assert!(output.status.success(), "{output:?}");
    }
    assert_eq!(
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("remaining entries"),
        "# header  \r\n\r\n192.0.2.5\n# comments stay here\n2001:db8::5"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn blank_heavy_blocklist_stays_within_memory_budget_during_preview_and_edit() {
    let entry = "192.0.2.4\n";
    let original = format!("{}{entry}", "\n".repeat(4 * 1024 * 1024));
    let root = create_root("[ipset]\nset_name='kidobo'\n", &original);
    fs::write(root.path().join("cache/sync.lock"), "").expect("existing preview lock");
    for args in [
        &["sync", "--dry-run"][..],
        &["unban", "192.0.2.4", "--no-apply"],
    ] {
        let output = Command::new("bash")
            .args([
                "-c",
                "ulimit -v 196608; exec \"$@\"",
                "blocklist-memory-test",
            ])
            .arg(kidobo_binary())
            .args(args)
            .env("KIDOBO_ROOT", root.path())
            .env("KIDOBO_TEST_SANDBOX", "1")
            .output()
            .expect("run bounded subprocess");
        assert!(output.status.success(), "{args:?}: {output:?}");
    }
    assert_eq!(
        fs::metadata(root.path().join("data/blocklist.txt"))
            .unwrap()
            .len(),
        4 * 1024 * 1024
    );
}

#[test]
fn sync_rejects_invalid_local_blocklist_without_rewriting_file() {
    let original = "# header comment\n203.0.113.7 trailing-junk\n";
    let root = create_root("[ipset]\nset_name='kidobo'\nenable_ipv6=false\n", original);
    let fake_sudo = write_fake_sudo_script(&root);
    let blocklist = root.path().join("data/blocklist.txt");

    let mut command = kidobo_with_root_command(root.path(), &["sync"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );
    let output = command.output().expect("run sync");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid blocklist entry in"),
        "missing invalid blocklist error: {stderr}"
    );
    assert!(stderr.contains("line 2"), "missing line number: {stderr}");
    assert!(
        stderr.contains("203.0.113.7 trailing-junk"),
        "missing offending line: {stderr}"
    );

    let after =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert_eq!(after, original);
}

#[test]
fn sync_oversized_blocklist_fails_with_read_error() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\nenable_ipv6=false\n",
        &"1".repeat(BLOCKLIST_READ_LIMIT + 1),
    );
    let fake_sudo = write_fake_sudo_script(&root);

    let mut command = kidobo_with_root_command(root.path(), &["sync"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );
    let output = command.output().expect("run sync");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to read blocklist file"),
        "missing blocklist read error: {stderr}"
    );
    assert!(
        stderr.contains("file exceeds 16777216 byte limit"),
        "missing size-limit detail: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn sync_unreadable_blocklist_stops_before_enforcement() {
    let root = create_sync_root("[ipset]\nset_name='kidobo'\n");
    let blocklist = root.path().join("data/blocklist.txt");
    fs::remove_file(&blocklist).expect("remove blocklist");
    std::os::unix::fs::symlink("blocklist.txt", &blocklist).expect("blocklist loop");
    let fake_sudo = write_fake_sudo_script(&root);
    let log = root.path().join("sudo.log");
    let mut command = kidobo_with_root_command(root.path(), &["sync"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );
    command.env("KIDOBO_TEST_SUDO_LOG", &log);

    let output = command.output().expect("run isolated sync");

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to read blocklist file"));
    let commands = read_to_string_with_limit(&log, 64 * 1024).expect("commands");
    for command in commands.lines() {
        let args = command.split_whitespace().collect::<Vec<_>>();
        assert!(
            !args.contains(&"restore") && !args.contains(&"swap") && !args.contains(&"destroy"),
            "unexpected replacement: {command}"
        );
        assert!(
            !["-A", "-I", "-D", "-F", "-X", "-R"]
                .iter()
                .any(|operation| args.contains(operation)),
            "unexpected activation: {command}"
        );
    }
    assert_eq!(
        fs::read_link(&blocklist).expect("preserved blocklist"),
        Path::new("blocklist.txt")
    );
    assert!(!root.path().join("cache/remote/v2").exists());
}

#[cfg(unix)]
#[test]
fn optional_config_inspection_failure_keeps_lookup_and_cache_only_flush_usable() {
    let root = create_lookup_root("203.0.113.7\n");
    let config = root.path().join("config/config.toml");
    fs::remove_file(&config).expect("remove config");
    std::os::unix::fs::symlink("config.toml", &config).expect("config loop");
    let fake_sudo = write_fake_sudo_script(&root);
    let touched = root.path().join("sudo-touched");
    let mut command = kidobo_with_root_command(root.path(), &["lookup", "203.0.113.7"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );
    command.env("KIDOBO_TEST_SUDO_TOUCHED", &touched);
    let output = command.output().expect("offline lookup");
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "Status: MATCH",
        "Source: internal:blocklist",
        "Matched Entry: 203.0.113.7",
    ] {
        assert!(
            stdout
                .lines()
                .any(|line| line.split_whitespace().eq(expected.split_whitespace())),
            "{stdout}"
        );
    }
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to read config file"));

    let cached = root.path().join("cache/remote/cached.iplist");
    fs::write(&cached, "198.51.100.0/24\n").expect("seed remote cache");
    let mut command = kidobo_with_root_command(root.path(), &["flush", "--cache-only"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );
    command.env("KIDOBO_TEST_SUDO_TOUCHED", &touched);
    let output = command.output().expect("cache-only flush");
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!cached.try_exists().expect("inspect cleared cache"));
    assert!(
        !touched.exists(),
        "offline operations must not execute sudo"
    );
    assert_eq!(
        fs::read_link(&config).expect("preserved config"),
        Path::new("config.toml")
    );
}

#[cfg(unix)]
#[test]
fn doctor_checks_local_blocklist_contents_and_file_type() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path();
    fs::create_dir(root.join("config")).expect("config directory");
    fs::create_dir(root.join("data")).expect("data directory");
    let bin = write_doctor_tools();
    fs::write(
        root.join("config/config.toml"),
        "[ipset]\nset_name='kidobo'\n",
    )
    .expect("config");
    let blocklist = root.join("data/blocklist.txt");
    let check = |exit_code: i32, status: &str, detail: &str| {
        let child = kidobo_with_root_command(root, &["doctor", "--format", "json"])
            .env("PATH", bin.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("doctor with isolated command probes");
        let output =
            wait_child_with_deadline(child, Duration::from_secs(5)).expect("doctor must not block");
        assert_eq!(output.status.code(), Some(exit_code), "{output:?}");
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("doctor JSON");
        assert_eq!(report["overall"], status);
        let check = report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|check| check["name"] == "file_blocklist")
            .expect("blocklist check");
        assert_eq!(check["status"], status);
        assert!(
            check["detail"].as_str().expect("detail").contains(detail),
            "{check}"
        );
    };

    check(1, "FAIL", "missing");
    fs::write(&blocklist, "# comment\n192.0.2.1\n2001:db8::/64\n").expect("valid entries");
    check(0, "OK", "blocklist.txt");
    fs::write(&blocklist, "# comment\n192.0.2.1\ninvalid address\n").expect("malformed entry");
    check(1, "FAIL", "line 3");
    fs::File::create(&blocklist).expect("empty blocklist");
    check(0, "OK", "blocklist.txt");
    fs::File::options()
        .write(true)
        .open(&blocklist)
        .expect("open blocklist")
        .set_len(u64::try_from(BLOCKLIST_READ_LIMIT + 1).expect("fixture size"))
        .expect("oversized file");
    check(1, "FAIL", "byte limit");
    fs::remove_file(&blocklist).expect("replace fixture file");
    create_fifo(&blocklist);
    check(1, "FAIL", "regular file");
    fs::remove_file(&blocklist).expect("replace FIFO");
    fs::create_dir(&blocklist).expect("directory in place of blocklist");
    check(1, "FAIL", "regular file");
    assert!(blocklist.is_dir());
    assert!(!root.join("cache").exists());
}

#[cfg(unix)]
#[test]
fn doctor_reports_path_inspection_failure_without_mutating_it() {
    let root = create_lookup_root("203.0.113.7\n");
    let blocklist = root.path().join("data/blocklist.txt");
    fs::remove_file(&blocklist).expect("remove blocklist");
    std::os::unix::fs::symlink("blocklist.txt", &blocklist).expect("blocklist loop");
    let fake_sudo = write_fake_sudo_script(&root);
    let mut command = kidobo_with_root_command(root.path(), &["doctor"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );

    let output = command.output().expect("isolated doctor");

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("doctor JSON");
    assert_eq!(report["overall"], "FAIL");
    let check = report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["name"] == "file_blocklist")
        .expect("blocklist check");
    assert_eq!(check["status"], "FAIL");
    assert!(
        check["detail"]
            .as_str()
            .expect("detail")
            .starts_with("failed to inspect ")
    );
    assert_eq!(
        fs::read_link(&blocklist).expect("preserved blocklist"),
        Path::new("blocklist.txt")
    );
}

#[cfg(unix)]
#[test]
fn doctor_json_format_keeps_report_shape_on_stdout_without_mutating_root() {
    let root = create_lookup_root("203.0.113.7\n");
    let config_path = root.path().join("config/config.toml");
    let blocklist_path = root.path().join("data/blocklist.txt");
    let config_before = kidobo_adapters::limited_io::read_bytes_with_limit(&config_path, 65_536)
        .expect("read config");
    let blocklist_before =
        kidobo_adapters::limited_io::read_bytes_with_limit(&blocklist_path, BLOCKLIST_READ_LIMIT)
            .expect("read blocklist");
    let mut command = kidobo_with_root_command(root.path(), &["doctor", "--format", "json"]);
    let tools = write_doctor_tools();
    command.env("PATH", tools.path());

    let output = command.output().expect("run doctor as JSON");

    assert_eq!(
        output.status.code(),
        Some(0),
        "doctor failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("doctor JSON");
    assert_eq!(
        report
            .as_object()
            .expect("report object")
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["checks", "overall"]
    );
    assert_eq!(report["overall"], "OK");
    let checks = report["checks"].as_array().expect("check array");
    let ipset = checks
        .iter()
        .find(|check| check["name"] == "sudo_probe_ipset")
        .expect("ipset check");
    assert_eq!(ipset["status"], "OK");
    assert_eq!(ipset["detail"], "sudo -n ipset list -name succeeded");
    let cache = checks
        .iter()
        .find(|check| check["name"] == "cache_writable")
        .expect("read-only cache check");
    assert_eq!(cache["status"], "SKIP");
    for check in checks {
        assert_eq!(
            check
                .as_object()
                .expect("check object")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["detail", "name", "status"]
        );
    }
    assert_eq!(
        kidobo_adapters::limited_io::read_bytes_with_limit(&config_path, 65_536)
            .expect("config after doctor"),
        config_before
    );
    assert_eq!(
        kidobo_adapters::limited_io::read_bytes_with_limit(&blocklist_path, BLOCKLIST_READ_LIMIT)
            .expect("blocklist after doctor"),
        blocklist_before
    );
    assert!(
        !root.path().join("data/temporary-bans.toml").exists(),
        "doctor must not create temporary-ban state"
    );
    let probes = read_to_string_with_limit(&tools.path().join("probes.log"), 4096)
        .expect("attempted probes");
    assert_eq!(
        probes.lines().collect::<std::collections::BTreeSet<_>>(),
        [
            "sudo -n ipset list -name",
            "sudo -n iptables -S",
            "sudo -n ip6tables -S"
        ]
        .into_iter()
        .collect(),
        "doctor must probe names and rules without enumerating members or mutating the firewall"
    );
}

#[cfg(unix)]
#[test]
fn doctor_human_format_groups_checks_and_keeps_them_on_stdout() {
    let root = create_lookup_root("203.0.113.7\n");
    let mut command = kidobo_with_root_command(root.path(), &["doctor", "--format", "human"]);
    let tools = write_doctor_tools();
    command.env("PATH", tools.path());

    let output = command.output().expect("run doctor as human text");

    assert_eq!(
        output.status.code(),
        Some(0),
        "doctor failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 doctor output");
    for group in [
        "Configuration",
        "Required tools",
        "Local files and cache",
        "Cache access",
        "Firewall permissions",
        "Summary",
    ] {
        assert!(stdout.contains(group), "missing {group:?}: {stdout}");
    }
    assert!(
        !stdout.starts_with('{'),
        "human output must not be JSON: {stdout}"
    );
}

#[test]
fn help_describes_doctor_formats_and_terminal_examples() {
    let root_help = run_kidobo(&["--help"]);
    assert_eq!(root_help.status.code(), Some(0));
    let root_stdout = String::from_utf8_lossy(&root_help.stdout);
    assert!(root_stdout.contains("Everyday:"));
    assert!(root_stdout.contains("Inspect and troubleshoot:"));
    assert!(root_stdout.contains("Configuration and advanced:"));
    assert!(root_stdout.contains("doctor    Check configuration and prerequisites"));

    let doctor_help = run_kidobo(&["doctor", "--help"]);
    assert_eq!(doctor_help.status.code(), Some(0));
    let doctor_stdout = String::from_utf8_lossy(&doctor_help.stdout);
    assert!(doctor_stdout.contains("--format <FORMAT>"));
    assert!(doctor_stdout.contains("kidobo doctor --format human"));
    assert!(doctor_stdout.contains("kidobo doctor --format json"));
}

#[test]
fn doctor_forced_human_color_emits_ansi_level_label() {
    let root = create_lookup_root("203.0.113.7\n");
    let mut command = kidobo_with_root_command(root.path(), &["doctor"]);
    command
        .env("PATH", root.path())
        .env("KIDOBO_LOG_FORMAT", "human")
        .env("KIDOBO_LOG_COLOR", "always")
        .env_remove("NO_COLOR");
    let output = command.output().expect("run doctor with forced color");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        stderr.contains("\u{1b}[32mINFO\u{1b}[0m: doctor summary: overall="),
        "missing ANSI-colored INFO label in stderr (status {:?}): {stderr}",
        output.status.code()
    );
}

#[test]
fn ban_and_unban_target_flow_is_idempotent_and_updates_blocklist() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let blocklist = root.path().join("data/blocklist.txt");

    let first_ban = run_kidobo_with_root(root.path(), &["ban", "203.0.113.7"]);
    assert_eq!(
        first_ban.status.code(),
        Some(0),
        "first ban failed: {}",
        String::from_utf8_lossy(&first_ban.stderr)
    );
    let first_stdout = String::from_utf8_lossy(&first_ban.stdout);
    assert!(
        first_stdout.contains("added blocklist entry 203.0.113.7/32"),
        "unexpected first ban output: {first_stdout}"
    );

    let second_ban = run_kidobo_with_root(root.path(), &["ban", "203.0.113.7"]);
    assert_eq!(
        second_ban.status.code(),
        Some(0),
        "second ban failed: {}",
        String::from_utf8_lossy(&second_ban.stderr)
    );
    let second_stdout = String::from_utf8_lossy(&second_ban.stdout);
    assert!(
        second_stdout.contains("blocklist already contains 203.0.113.7/32"),
        "unexpected second ban output: {second_stdout}"
    );

    let unban = run_kidobo_with_root(root.path(), &["unban", "203.0.113.7"]);
    assert_eq!(
        unban.status.code(),
        Some(0),
        "unban failed: {}",
        String::from_utf8_lossy(&unban.stderr)
    );
    let unban_stdout = String::from_utf8_lossy(&unban.stdout);
    assert!(
        unban_stdout.contains("removed 1 blocklist entry for 203.0.113.7/32"),
        "unexpected unban output: {unban_stdout}"
    );

    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert!(contents.is_empty(), "blocklist should be empty: {contents}");
}

#[test]
fn ban_rejects_target_with_trailing_junk() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let blocklist = root.path().join("data/blocklist.txt");

    let output = run_kidobo_with_root(root.path(), &["ban", "203.0.113.7 trailing-junk"]);
    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to parse blocklist target 203.0.113.7 trailing-junk"),
        "missing parse error: {stderr}"
    );

    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert!(
        contents.is_empty(),
        "blocklist should remain empty: {contents}"
    );
}

#[test]
fn unban_rejects_target_with_trailing_junk() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "203.0.113.7/32\n");
    let blocklist = root.path().join("data/blocklist.txt");

    let output = run_kidobo_with_root(root.path(), &["unban", "203.0.113.7 trailing-junk"]);
    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to parse blocklist target 203.0.113.7 trailing-junk"),
        "missing parse error: {stderr}"
    );

    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert_eq!(contents, "203.0.113.7/32\n");
}

#[test]
fn ban_file_mode_updates_blocklist_and_preserves_per_target_results() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let blocklist = root.path().join("data/blocklist.txt");
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "203.0.113.7\n198.51.100.0/24\n203.0.113.7\n").expect("write targets");
    let target_path = targets.display().to_string();
    let args = vec!["ban", "--file", target_path.as_str()];

    let output = run_kidobo_with_root(root.path(), &args);
    assert_eq!(
        output.status.code(),
        Some(0),
        "ban --file failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("added blocklist entry 203.0.113.7/32"),
        "missing first add output: {stdout}"
    );
    assert!(
        stdout.contains("added blocklist entry 198.51.100.0/24"),
        "missing second add output: {stdout}"
    );
    assert!(
        stdout.contains("blocklist already contains 203.0.113.7/32"),
        "missing duplicate output: {stdout}"
    );

    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert_eq!(contents, "203.0.113.7/32\n198.51.100.0/24\n");
}

#[test]
fn ban_file_mode_invalid_target_fails_without_writes() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let blocklist = root.path().join("data/blocklist.txt");
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "203.0.113.7\nnot-an-ip\n").expect("write targets");
    let target_path = targets.display().to_string();
    let args = vec!["ban", "--file", target_path.as_str()];

    let output = run_kidobo_with_root(root.path(), &args);
    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid target: not-an-ip"),
        "missing invalid-target output: {stderr}"
    );
    assert!(
        stderr.contains("blocklist update failed for 1 invalid target"),
        "missing final invalid-target error: {stderr}"
    );

    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert!(
        contents.is_empty(),
        "blocklist should remain unchanged: {contents}"
    );
}

#[test]
fn ban_file_mode_rejects_target_with_trailing_junk() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let blocklist = root.path().join("data/blocklist.txt");
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "203.0.113.7 trailing-junk\n").expect("write targets");
    let target_path = targets.display().to_string();
    let args = vec!["ban", "--file", target_path.as_str()];

    let output = run_kidobo_with_root(root.path(), &args);
    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid target: 203.0.113.7 trailing-junk"),
        "missing invalid-target output: {stderr}"
    );
    assert!(
        stderr.contains("blocklist update failed for 1 invalid target"),
        "missing final invalid-target error: {stderr}"
    );

    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert!(
        contents.is_empty(),
        "blocklist should remain empty: {contents}"
    );
}

#[test]
fn ban_fails_when_lock_is_held() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let blocklist = root.path().join("data/blocklist.txt");
    let _held_lock = hold_lock(&root.path().join("cache/sync.lock"));

    let output = run_kidobo_with_root(root.path(), &["ban", "203.0.113.7"]);
    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lock already held"),
        "missing lock-held error message: {stderr}"
    );
    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert!(
        contents.is_empty(),
        "blocklist should remain unchanged: {contents}"
    );
}

#[test]
fn ban_asn_lock_failure_does_not_resolve_prefixes() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\n[asn]\nproviders=['bgpq4']\n",
        "",
    );
    let _held_lock = hold_lock(&root.path().join("cache/sync.lock"));
    let fake_bgpq4 = write_fake_bgpq4_script(&root);
    let touched = root.path().join("bgpq4-touched");

    let mut command = kidobo_with_root_command(root.path(), &["ban", "--asn", "64512"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_bgpq4.parent().expect("bgpq4 parent")),
    );
    command.env("KIDOBO_TEST_BGPQ4_TOUCHED", &touched);
    let output = command.output().expect("run ban --asn");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lock already held"),
        "missing lock-held error message: {stderr}"
    );
    assert!(
        !touched.exists(),
        "ASN resolution should not run after lock acquisition fails"
    );
}

#[test]
fn inline_asn_ban_and_unban_preserve_configuration() {
    let root = create_root(
        "asn = { banned = [64512], providers = ['bgpq4'], cache_stale_after_secs = 123 }\n# keep\n[ipset]\nset_name='kidobo'\n",
        "",
    );
    let fake_bgpq4 = write_fake_bgpq4_script(&root);
    for (args, expected) in [
        (vec!["ban", "--asn", "64513"], vec![64512, 64513]),
        (vec!["unban", "--asn", "64512"], vec![64513]),
    ] {
        let mut command = kidobo_with_root_command(root.path(), &args);
        command.env(
            "PATH",
            path_with_bin_prefix(fake_bgpq4.parent().expect("bin")),
        );
        let output = command.output().expect("command");
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rendered = read_to_string_with_limit(&root.path().join("config/config.toml"), 65536)
            .expect("config");
        assert!(rendered.starts_with("asn = {"));
        assert!(rendered.contains("providers = ['bgpq4']"));
        assert!(rendered.contains("# keep\n[ipset]\nset_name='kidobo'"));
        let config = kidobo_core::config::Config::from_toml_str(&rendered).expect("valid config");
        assert_eq!(config.asn.banned, expected);
    }
}

#[test]
fn ban_asn_empty_resolution_leaves_configuration_unchanged() {
    let initial_config = "[ipset]\nset_name='kidobo'\n[asn]\nproviders=['bgpq4']\nbanned=[]\n";
    let root = create_root(initial_config, "");
    let bin_dir = root.path().join("bin");
    fs::create_dir_all(&bin_dir).expect("create fake bin dir");
    let fake_bgpq4 = bin_dir.join("bgpq4");
    fs::write(&fake_bgpq4, "#!/bin/bash\nexit 0\n").expect("write fake bgpq4");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut permissions = fs::metadata(&fake_bgpq4)
            .expect("fake bgpq4 metadata")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&fake_bgpq4, permissions).expect("chmod fake bgpq4");
    }

    let mut command = kidobo_with_root_command(root.path(), &["ban", "--asn", "64512"]);
    command.env("PATH", path_with_bin_prefix(&bin_dir));
    let output = command.output().expect("run ban --asn");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("bgpq4 returned no IPv4 or IPv6 prefixes"),
        "missing empty-result diagnostic: {stderr}"
    );
    let config_text = read_to_string_with_limit(
        &root.path().join("config/config.toml"),
        BLOCKLIST_READ_LIMIT,
    )
    .expect("read config");
    assert_eq!(config_text, initial_config);
}

#[test]
fn ban_asn_oversized_resolution_preserves_configuration() {
    use std::fmt::Write as _;

    let initial_config = "[ipset]\nset_name='kidobo'\n[asn]\nproviders=['bgpq4']\nbanned=[]\n";
    let blocklist = "203.0.113.0/24\n";
    let root = create_root(initial_config, blocklist);
    let mut response = String::new();
    for index in 0..250_000 {
        writeln!(
            response,
            "2001:db8:1111:2222:3333:4444:{:x}:{:x}/128",
            index / 65_536,
            index % 65_536
        )
        .expect("write fake resolver response");
    }
    assert!(response.len() > 8 * 1024 * 1024);
    assert!(response.len() < 16 * 1024 * 1024);
    fs::write(root.path().join("asn-response"), response).expect("resolver fixture");
    let fake_bgpq4 = write_fake_bgpq4_script(&root);
    fs::write(&fake_bgpq4, "#!/bin/bash\nset -euo pipefail\nif [[ \"$1\" == '-4' ]]; then\n  printf '203.0.113.0/24\\n'\nelse\n  cat \"${KIDOBO_ROOT}/asn-response\"\nfi\n")
        .expect("write oversized fake resolver");
    let mut command = kidobo_with_root_command(root.path(), &["ban", "--asn", "64512"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_bgpq4.parent().expect("fake bin")),
    );
    let output = command.output().expect("run ban --asn");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ASN cache write failed"), "{stderr}");
    assert!(
        stderr.contains("file exceeds 8388608 byte limit"),
        "{stderr}"
    );
    assert_eq!(
        read_to_string_with_limit(&root.path().join("config/config.toml"), 1024).expect("config"),
        initial_config
    );
    assert_eq!(
        read_to_string_with_limit(&root.path().join("data/blocklist.txt"), 1024)
            .expect("blocklist"),
        blocklist
    );
    assert!(
        !root
            .path()
            .join("cache/asn/as64512.iplist")
            .try_exists()
            .expect("cache inspection")
    );
}

#[test]
fn ban_asn_cleanup_failure_warns_without_reverting_config_update() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\n[asn]\nproviders=['bgpq4']\n",
        "",
    );
    let fake_bgpq4 = write_fake_bgpq4_script(&root);
    let blocklist = root.path().join("data/blocklist.txt");
    fs::remove_file(&blocklist).expect("remove blocklist file");
    fs::create_dir(&blocklist).expect("create blocking directory");

    let mut command = kidobo_with_root_command(root.path(), &["ban", "--asn", "64512"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_bgpq4.parent().expect("bgpq4 parent")),
    );
    let output = command.output().expect("run ban --asn");

    assert_eq!(
        output.status.code(),
        Some(0),
        "ban --asn should succeed despite cleanup warning: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ASN ban duplicate cleanup failed after config update"),
        "missing cleanup warning: {stderr}"
    );

    let config_text = read_to_string_with_limit(
        &root.path().join("config/config.toml"),
        BLOCKLIST_READ_LIMIT,
    )
    .expect("read config");
    let config = kidobo_core::config::Config::from_toml_str(&config_text).expect("parse config");
    assert_eq!(config.asn.banned, vec![64512], "config was not updated");
}

#[test]
fn unban_asn_cleanup_failure_warns_without_reverting_config_update() {
    let root = create_root("[ipset]\nset_name='kidobo'\n[asn]\nbanned=[64512]\n", "");
    let asn_cache_file = root.path().join("cache/asn/as64512.iplist");
    fs::create_dir_all(asn_cache_file.parent().expect("asn cache parent")).expect("mkdir asn");
    fs::create_dir(&asn_cache_file).expect("create blocking cache directory");

    let output = run_kidobo_with_root(root.path(), &["unban", "--asn", "64512"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "unban --asn should succeed despite cleanup warning: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ASN cache cleanup failed for AS64512"),
        "missing cleanup warning: {stderr}"
    );

    let config_text = read_to_string_with_limit(
        &root.path().join("config/config.toml"),
        BLOCKLIST_READ_LIMIT,
    )
    .expect("read config");
    let config = kidobo_core::config::Config::from_toml_str(&config_text).expect("parse config");
    assert!(
        config.asn.banned.is_empty(),
        "config update was reverted or not written: {config_text}"
    );
}

#[test]
fn piped_unban_requires_yes_for_partial_permanent_and_temporary_matches() {
    for file_mode in [false, true] {
        for approve_partial in [false, true] {
            let root = create_root(
                "[ipset]\nset_name='kidobo'\n",
                "203.0.113.7/32\n203.0.113.0/24\n198.51.100.0/24\n",
            );
            let temporary = temporary_bans_path(root.path());
            fs::write(
                &temporary,
                "version = 1\n[[ips]]\ncidr = '203.0.113.7/32'\nexpires_at = 4102444800\n[[ips]]\ncidr = '203.0.113.0/24'\nexpires_at = 4102444800\n",
            )
            .expect("temporary source");
            let targets = root.path().join("targets.txt");
            fs::write(&targets, "203.0.113.7\n").expect("file targets");
            let mut command = kidobo_with_root_command(root.path(), &["unban"]);
            if file_mode {
                command.arg("--file").arg(&targets);
            } else {
                command.arg("203.0.113.7");
            }
            if approve_partial {
                command.arg("--yes");
            }
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("piped unban");
            let mut input = child.stdin.take().expect("piped input");
            input.write_all(b"yes\n").expect("affirmative input");
            let output = wait_child_with_deadline(child, Duration::from_secs(5))
                .expect("unban must not wait for pipe closure");
            drop(input);
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let stdout = String::from_utf8(output.stdout).expect("stdout");
            assert!(!stdout.contains("Remove these entries as well?"));
            assert_eq!(stdout.contains("use --yes"), !approve_partial);
            assert_eq!(
                read_to_string_with_limit(
                    &root.path().join("data/blocklist.txt"),
                    BLOCKLIST_READ_LIMIT,
                )
                .expect("saved permanent source"),
                if approve_partial {
                    "198.51.100.0/24\n"
                } else {
                    "203.0.113.0/24\n198.51.100.0/24\n"
                }
            );
            let saved = FileTemporaryBanRepository
                .load(&temporary)
                .expect("temporary source");
            let entries = saved
                .ips
                .keys()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            assert_eq!(
                entries,
                if approve_partial {
                    Vec::<String>::new()
                } else {
                    vec!["203.0.113.0/24".to_string()]
                }
            );
        }
    }
}

#[test]
fn noninteractive_unban_does_not_wait_for_input_from_an_open_pipe() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\n",
        "203.0.113.7/32\n203.0.113.0/24\n",
    );
    let mut child = kidobo_with_root_command(root.path(), &["unban", "203.0.113.7"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("unban with open stdin");
    let input = child.stdin.take().expect("keep stdin open");
    let output = wait_child_with_deadline(child, Duration::from_secs(5))
        .expect("noninteractive unban must not read stdin");
    drop(input);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        read_to_string_with_limit(
            &root.path().join("data/blocklist.txt"),
            BLOCKLIST_READ_LIMIT
        )
        .expect("saved source"),
        "203.0.113.0/24\n"
    );
}

#[test]
fn unban_yes_removes_overlapping_entries_without_prompt() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\n",
        "203.0.113.0/24\n198.51.100.0/24\n",
    );
    let blocklist = root.path().join("data/blocklist.txt");

    let output = run_kidobo_with_root(root.path(), &["unban", "203.0.113.7", "--yes"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "unban --yes failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("auto-approving removal of partial matches"),
        "missing auto-approve message: {stdout}"
    );
    assert!(
        stdout.contains("removed 1 blocklist entry for 203.0.113.7/32"),
        "unexpected unban --yes output: {stdout}"
    );

    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert_eq!(contents, "198.51.100.0/24\n");
}

#[test]
fn interactive_unban_decline_removes_exact_but_preserves_partial_matches() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\n",
        "203.0.113.7/32\n203.0.113.0/24\n198.51.100.0/24\n",
    );
    let blocklist = root.path().join("data/blocklist.txt");

    let (code, stdout, stderr) =
        run_interactive_kidobo(root.path(), &["unban", "203.0.113.7"], "n\n", |_, _| {});

    assert_eq!(code, Some(0), "interactive unban failed: {stderr}");
    assert!(stdout.contains("removed 1 blocklist entry for 203.0.113.7/32"));
    assert_eq!(
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist"),
        "203.0.113.0/24\n198.51.100.0/24\n"
    );
}

#[test]
fn interactive_unban_accept_removes_exact_and_partial_matches() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\n",
        "203.0.113.7/32\n203.0.113.0/24\n198.51.100.0/24\n",
    );
    let blocklist = root.path().join("data/blocklist.txt");

    let (code, stdout, stderr) =
        run_interactive_kidobo(root.path(), &["unban", "203.0.113.7"], "yes\n", |_, _| {});

    assert_eq!(code, Some(0), "interactive unban failed: {stderr}");
    assert!(stdout.contains("removed 2 blocklist entries for 203.0.113.7/32"));
    assert_eq!(
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist"),
        "198.51.100.0/24\n"
    );
}

#[test]
fn interactive_unban_target_detects_blocklist_change_after_preview() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "203.0.113.0/24\n");
    let blocklist = root.path().join("data/blocklist.txt");
    let externally_updated = "203.0.112.0/23\n198.51.100.0/24\n";

    let (code, _stdout, stderr) =
        run_interactive_kidobo(root.path(), &["unban", "203.0.113.7"], "y\n", |_, _| {
            fs::write(&blocklist, externally_updated).expect("external blocklist update");
        });

    assert_eq!(code, Some(1));
    assert!(stderr.contains("blocklist changed while preparing the update"));
    assert_eq!(
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist"),
        externally_updated
    );
}

#[test]
fn interactive_unban_file_detects_blocklist_change_after_preview() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\n",
        "203.0.113.0/24\n198.51.100.0/24\n",
    );
    let blocklist = root.path().join("data/blocklist.txt");
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "203.0.113.7\n198.51.100.0/24\n").expect("write targets");
    let target_path = targets.display().to_string();
    let externally_updated = "203.0.112.0/23\n198.51.100.0/24\n192.0.2.0/24\n";

    let (code, _stdout, stderr) = run_interactive_kidobo(
        root.path(),
        &["unban", "--file", target_path.as_str()],
        "y\n",
        |_, _| {
            fs::write(&blocklist, externally_updated).expect("external blocklist update");
        },
    );

    assert_eq!(code, Some(1));
    assert!(stderr.contains("blocklist changed while preparing the update"));
    assert_eq!(
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist"),
        externally_updated
    );
}

#[test]
fn unban_file_mode_yes_removes_exact_and_partial_matches() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\n",
        "203.0.113.0/24\n198.51.100.0/24\n",
    );
    let blocklist = root.path().join("data/blocklist.txt");
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "203.0.113.7\n198.51.100.0/24\n").expect("write targets");
    let target_path = targets.display().to_string();
    let args = vec!["unban", "--file", target_path.as_str(), "--yes"];

    let output = run_kidobo_with_root(root.path(), &args);
    assert_eq!(
        output.status.code(),
        Some(0),
        "unban --file --yes failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("file targets also match the following blocklist entries:"),
        "missing partial-match heading: {stdout}"
    );
    assert!(
        stdout.contains("203.0.113.0/24"),
        "missing partial-match entry: {stdout}"
    );
    assert!(
        stdout.contains("auto-approving removal of partial matches"),
        "missing auto-approve output: {stdout}"
    );
    assert!(
        stdout.contains("removed 2 blocklist entries for 2 file targets"),
        "unexpected removal summary: {stdout}"
    );

    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert!(contents.is_empty(), "blocklist should be empty: {contents}");
}

#[test]
fn unban_file_mode_invalid_target_fails_without_writes() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "203.0.113.0/24\n");
    let blocklist = root.path().join("data/blocklist.txt");
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "203.0.113.7\nnot-an-ip\n").expect("write targets");
    let target_path = targets.display().to_string();
    let args = vec!["unban", "--file", target_path.as_str(), "--yes"];

    let output = run_kidobo_with_root(root.path(), &args);
    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid target: not-an-ip"),
        "missing invalid-target output: {stderr}"
    );
    assert!(
        stderr.contains("blocklist update failed for 1 invalid target"),
        "missing final invalid-target error: {stderr}"
    );

    let contents =
        read_to_string_with_limit(&blocklist, BLOCKLIST_READ_LIMIT).expect("read blocklist");
    assert_eq!(contents, "203.0.113.0/24\n");
}

#[test]
fn temporary_ban_accepts_direct_ipv4_and_ipv6_with_trimmed_duration() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let temporary_file = temporary_bans_path(root.path());

    for (target, duration, expected) in [
        ("203.0.113.7", " 12H ", "203.0.113.7/32"),
        ("2001:db8::1/64", "1d", "2001:db8::/64"),
    ] {
        let output = run_kidobo_with_root(root.path(), &["ban", target, "--for", duration]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "temporary ban failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            read_to_string_with_limit(&temporary_file, TEMPORARY_BANS_READ_LIMIT)
                .expect("temporary state")
                .contains(&format!("cidr = \"{expected}\"")),
            "temporary state omitted {expected}"
        );
    }
    assert!(
        read_to_string_with_limit(
            &root.path().join("data/blocklist.txt"),
            BLOCKLIST_READ_LIMIT
        )
        .expect("permanent blocklist")
        .is_empty(),
        "temporary bans must not edit the permanent blocklist"
    );
}

#[test]
fn temporary_file_ban_uses_one_deadline_and_invalid_batch_writes_nothing() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let targets = root.path().join("targets.txt");
    let temporary_file = temporary_bans_path(root.path());
    fs::write(&targets, "203.0.113.7\n2001:db8::/64\n").expect("write valid targets");
    let target_path = targets.display().to_string();
    let output = run_kidobo_with_root(root.path(), &["ban", "--file", &target_path, "--for", "3d"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "temporary file ban failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let state = FileTemporaryBanRepository
        .load(&temporary_file)
        .expect("valid temporary state");
    assert_eq!(state.ips.len(), 2);
    assert_eq!(
        state
            .ips
            .values()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        1,
        "one file operation must use one deadline"
    );

    let invalid_root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let invalid_targets = invalid_root.path().join("targets.txt");
    fs::write(&invalid_targets, "203.0.113.7\nnot-an-ip\n").expect("write invalid targets");
    let invalid_path = invalid_targets.display().to_string();
    let invalid_output = run_kidobo_with_root(
        invalid_root.path(),
        &["ban", "--file", &invalid_path, "--for", "3d"],
    );
    assert_eq!(invalid_output.status.code(), Some(1));
    assert!(
        !temporary_bans_path(invalid_root.path()).exists(),
        "invalid file batch must not create or update temporary state"
    );
    assert_eq!(
        read_to_string_with_limit(
            &invalid_root.path().join("data/blocklist.txt"),
            BLOCKLIST_READ_LIMIT,
        )
        .expect("permanent blocklist"),
        ""
    );
}

#[test]
fn temporary_asn_ban_uses_stale_cache_without_downgrading_permanent_asn() {
    let local_blocklist = "# keep\n203.0.113.0/24\n2001:db8::/48";
    let root = create_root(
        "[ipset]\nset_name='kidobo'\n[asn]\nproviders=['bgpq4']\nbanned=[64496]\ncache_stale_after_secs=1\n",
        local_blocklist,
    );
    let fake_bgpq4 = write_fake_bgpq4_script(&root);
    fs::write(&fake_bgpq4, "#!/usr/bin/env bash\nexit 1\n").expect("make resolver fail");
    let cache_dir = root.path().join("cache/asn");
    fs::create_dir_all(&cache_dir).expect("create ASN cache");
    for (asn, prefix) in [(64496, "203.0.113.0/24"), (64497, "2001:db8::/48")] {
        let cache_path = cache_dir.join(format!("as{asn}.iplist"));
        fs::write(&cache_path, format!("# kidobo-asn-cache-v1\n{prefix}\n"))
            .expect("write stale ASN cache");
        fs::File::open(&cache_path)
            .expect("open ASN cache")
            .set_times(std::fs::FileTimes::new().set_modified(UNIX_EPOCH))
            .expect("age ASN cache");
    }

    let mut command = kidobo_with_root_command(
        root.path(),
        &["ban", "--for", "3d", "--asn", "AS64496", "64497"],
    );
    command.env(
        "PATH",
        path_with_bin_prefix(fake_bgpq4.parent().expect("bgpq4 directory")),
    );
    let output = command.output().expect("temporary ASN ban");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "ASN ban failed: {stderr}");
    assert!(stderr.contains("ASN cache stale fallback used for AS64496"));
    assert!(stderr.contains("ASN cache stale fallback used for AS64497"));

    let state = FileTemporaryBanRepository
        .load(&temporary_bans_path(root.path()))
        .expect("temporary ASN state");
    assert_eq!(state.asns.keys().copied().collect::<Vec<_>>(), [64497]);
    let config_text = read_to_string_with_limit(&root.path().join("config/config.toml"), 65_536)
        .expect("configuration unchanged");
    assert!(config_text.contains("banned=[64496]"));
    assert_eq!(
        read_to_string_with_limit(
            &root.path().join("data/blocklist.txt"),
            BLOCKLIST_READ_LIMIT
        )
        .expect("permanent blocklist"),
        local_blocklist
    );

    let unban = run_kidobo_with_root(root.path(), &["unban", "--asn", "AS64496", "64497"]);
    assert_eq!(unban.status.code(), Some(0), "ASN unban failed");
    assert!(
        FileTemporaryBanRepository
            .load(&temporary_bans_path(root.path()))
            .expect("temporary ASN state after unban")
            .asns
            .is_empty()
    );
    let config_text = read_to_string_with_limit(&root.path().join("config/config.toml"), 65_536)
        .expect("configuration after ASN unban");
    assert!(!config_text.contains("banned=[64496]"));
}

#[test]
fn temporary_deadline_can_be_shortened_and_permanent_duplicate_stays_permanent() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "203.0.113.9/32\n");
    let temporary_file = temporary_bans_path(root.path());

    let first = run_kidobo_with_root(root.path(), &["ban", "198.51.100.7", "--for", "30d"]);
    assert_eq!(first.status.code(), Some(0));
    let first_state = FileTemporaryBanRepository
        .load(&temporary_file)
        .expect("initial temporary state");
    let first_deadline = *first_state.ips.values().next().expect("first deadline");

    let shortened = run_kidobo_with_root(root.path(), &["ban", "198.51.100.7", "--for", "1h"]);
    assert_eq!(shortened.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&shortened.stdout).contains("rescheduled temporary ban"));
    let shortened_state = FileTemporaryBanRepository
        .load(&temporary_file)
        .expect("shortened temporary state");
    let shortened_deadline = *shortened_state
        .ips
        .values()
        .next()
        .expect("shortened deadline");
    assert!(shortened_deadline < first_deadline);

    let permanent = run_kidobo_with_root(root.path(), &["ban", "203.0.113.9", "--for", "1d"]);
    assert_eq!(permanent.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&permanent.stdout).contains("already permanently banned"));
    let state = FileTemporaryBanRepository
        .load(&temporary_file)
        .expect("temporary state after permanent duplicate");
    assert!(
        !state
            .ips
            .keys()
            .any(|target| target.to_string() == "203.0.113.9/32")
    );
    assert!(
        read_to_string_with_limit(
            &root.path().join("data/blocklist.txt"),
            BLOCKLIST_READ_LIMIT
        )
        .expect("permanent source")
        .contains("203.0.113.9/32")
    );

    let temporary = run_kidobo_with_root(root.path(), &["ban", "192.0.2.7", "--for", "1d"]);
    assert_eq!(temporary.status.code(), Some(0));
    let promoted_target_state = FileTemporaryBanRepository
        .load(&temporary_file)
        .expect("temporary state before promotion");
    let promoted = run_kidobo_with_root(root.path(), &["ban", "192.0.2.7"]);
    assert_eq!(promoted.status.code(), Some(0));
    assert!(
        read_to_string_with_limit(
            &root.path().join("data/blocklist.txt"),
            BLOCKLIST_READ_LIMIT
        )
        .expect("permanent source after promotion")
        .contains("192.0.2.7/32"),
        "permanent ban should promote the target into the permanent source"
    );
    assert_eq!(
        FileTemporaryBanRepository
            .load(&temporary_file)
            .expect("temporary state after promotion"),
        promoted_target_state,
        "permanent promotion preserves the temporary record until it expires"
    );
}

#[test]
fn unban_removes_temporary_only_and_mixed_permanent_temporary_matches() {
    let temporary_only = create_root("[ipset]\nset_name='kidobo'\n", "");
    fs::write(
        temporary_bans_path(temporary_only.path()),
        format!(
            "version = 1\n\n[[ips]]\ncidr = \"203.0.113.7/32\"\nexpires_at = {}\n",
            future_expiry(86_400)
        ),
    )
    .expect("write temporary-only target");
    let output = run_kidobo_with_root(temporary_only.path(), &["unban", "203.0.113.7"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        FileTemporaryBanRepository
            .load(&temporary_bans_path(temporary_only.path()))
            .expect("temporary-only state after unban")
            .ips
            .is_empty()
    );

    let mixed = create_root("[ipset]\nset_name='kidobo'\n", "198.51.100.9/32\n");
    fs::write(
        temporary_bans_path(mixed.path()),
        format!(
            "version = 1\n\n[[ips]]\ncidr = \"198.51.100.9/32\"\nexpires_at = {}\n\n[[ips]]\ncidr = \"203.0.113.0/24\"\nexpires_at = {}\n",
            future_expiry(86_400),
            future_expiry(86_400)
        ),
    )
    .expect("write mixed targets");
    let targets = mixed.path().join("targets.txt");
    fs::write(&targets, "198.51.100.9\n203.0.113.8\n").expect("write unban targets");
    let target_path = targets.display().to_string();
    let output = run_kidobo_with_root(mixed.path(), &["unban", "--file", &target_path, "--yes"]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("file targets also match the following blocklist entries:"));
    assert!(stdout.contains("auto-approving removal of partial matches"));
    assert_eq!(
        read_to_string_with_limit(
            &mixed.path().join("data/blocklist.txt"),
            BLOCKLIST_READ_LIMIT
        )
        .expect("permanent state after unban"),
        ""
    );
    assert!(
        FileTemporaryBanRepository
            .load(&temporary_bans_path(mixed.path()))
            .expect("temporary state after mixed unban")
            .ips
            .is_empty()
    );
}

#[test]
fn temporary_state_doctor_reports_bad_and_oversized_data_without_rewriting_it() {
    let root = create_root("[ipset]\nset_name='kidobo'\n", "");
    let temporary_file = temporary_bans_path(root.path());
    let fake_sudo = write_fake_sudo_script(&root);
    let path = path_with_bin_prefix(fake_sudo.parent().expect("sudo parent"));

    let missing_output = kidobo_with_root_command(root.path(), &["doctor"])
        .env("PATH", &path)
        .output()
        .expect("doctor missing optional state");
    let report: serde_json::Value =
        serde_json::from_slice(&missing_output.stdout).expect("missing-state doctor report");
    assert_eq!(
        report["checks"]
            .as_array()
            .expect("doctor checks")
            .iter()
            .find(|check| check["name"] == "file_temporary_bans")
            .expect("temporary-ban check")["status"],
        "OK"
    );
    assert!(
        !temporary_file.exists(),
        "doctor must accept a missing optional state file without creating it"
    );

    fs::write(&temporary_file, "malformed temporary state").expect("write malformed state");
    let malformed_output = kidobo_with_root_command(root.path(), &["doctor"])
        .env("PATH", &path)
        .output()
        .expect("doctor malformed state");
    assert_eq!(malformed_output.status.code(), Some(1));
    let report: serde_json::Value =
        serde_json::from_slice(&malformed_output.stdout).expect("malformed-state doctor report");
    assert_eq!(
        report["checks"]
            .as_array()
            .expect("doctor checks")
            .iter()
            .find(|check| check["name"] == "file_temporary_bans")
            .expect("temporary-ban check")["status"],
        "FAIL"
    );
    assert_eq!(
        read_to_string_with_limit(&temporary_file, TEMPORARY_BANS_READ_LIMIT)
            .expect("malformed state unchanged"),
        "malformed temporary state"
    );

    fs::write(&temporary_file, "version = 1\n").expect("write oversized-state prefix");
    fs::File::options()
        .write(true)
        .open(&temporary_file)
        .expect("open temporary state")
        .set_len(u64::try_from(TEMPORARY_BANS_READ_LIMIT + 1).expect("size fits u64"))
        .expect("make temporary state oversized");
    let oversized_output = kidobo_with_root_command(root.path(), &["doctor"])
        .env("PATH", &path)
        .output()
        .expect("doctor oversized state");
    assert_eq!(oversized_output.status.code(), Some(1));
    let report: serde_json::Value =
        serde_json::from_slice(&oversized_output.stdout).expect("oversized-state doctor report");
    assert_eq!(
        report["checks"]
            .as_array()
            .expect("doctor checks")
            .iter()
            .find(|check| check["name"] == "file_temporary_bans")
            .expect("temporary-ban check")["status"],
        "FAIL"
    );
    assert_eq!(
        fs::metadata(&temporary_file)
            .expect("oversized file metadata")
            .len(),
        u64::try_from(TEMPORARY_BANS_READ_LIMIT + 1).expect("size fits u64")
    );
}

#[test]
fn temporary_lookup_uses_active_entries_and_cached_asn_prefixes_only() {
    let root = create_root("[ipset]\nset_name='kidobo'\n[asn]\nbanned=[]\n", "");
    let temporary_file = temporary_bans_path(root.path());
    fs::write(
        &temporary_file,
        format!(
            "version = 1\n\n[[ips]]\ncidr = \"203.0.113.7/32\"\nexpires_at = {}\n\n[[ips]]\ncidr = \"198.51.100.9/32\"\nexpires_at = 1\n\n[[asns]]\nasn = 64512\nexpires_at = {}\n\n[[asns]]\nasn = 64513\nexpires_at = 1\n",
            future_expiry(86_400),
            future_expiry(86_400)
        ),
    )
    .expect("write temporary lookup state");
    let cache_dir = root.path().join("cache/asn");
    fs::create_dir_all(&cache_dir).expect("create lookup ASN cache");
    fs::write(cache_dir.join("as64512.iplist"), "192.0.2.0/24\n").expect("active ASN cache");
    fs::write(cache_dir.join("as64513.iplist"), "198.51.100.0/24\n").expect("expired ASN cache");
    let targets = root.path().join("lookup-targets.txt");
    fs::write(
        &targets,
        "203.0.113.7\n198.51.100.9\n192.0.2.7\n198.51.100.7\n",
    )
    .expect("write lookup targets");
    let fake_bgpq4 = write_fake_bgpq4_script(&root);
    let touched = root.path().join("bgpq4-touched");
    let target_path = targets.display().to_string();
    let mut command = kidobo_with_root_command(
        root.path(),
        &["lookup", "--file", &target_path, "--format", "tsv"],
    );
    command
        .env(
            "PATH",
            path_with_bin_prefix(fake_bgpq4.parent().expect("bgpq4 parent")),
        )
        .env("KIDOBO_TEST_BGPQ4_TOUCHED", &touched);
    let output = command.output().expect("offline temporary lookup");
    assert_eq!(output.status.code(), Some(0));
    assert!(!touched.exists(), "lookup must not invoke bgpq4");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("203.0.113.7\ttemporary:blocklist\t203.0.113.7/32"));
    assert!(stdout.contains("192.0.2.7\ttemporary:asn:AS64512\t192.0.2.0/24"));
    assert!(
        stdout.contains("198.51.100.9\tNO_MATCH"),
        "expired IP ban should not match: {stdout}"
    );
    assert!(
        stdout.contains("198.51.100.7\tNO_MATCH"),
        "expired ASN cache should not match: {stdout}"
    );
}

#[test]
fn temporary_timeout_warns_when_recording_and_syncing_active_bans() {
    let root = create_root(
        "[ipset]\nset_name='kidobo'\nenable_ipv6=false\ntimeout=30\n",
        "",
    );
    let ban = run_kidobo_with_root(root.path(), &["ban", "203.0.113.7", "--for", "1d"]);
    assert_eq!(ban.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ban.stderr).contains("ipset.timeout is nonzero"));

    let fake_sudo = write_fake_sudo_script(&root);
    let mut command = kidobo_with_root_command(root.path(), &["sync"]);
    command.env(
        "PATH",
        path_with_bin_prefix(fake_sudo.parent().expect("sudo parent")),
    );
    let output = command.output().expect("sync with active temporary ban");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "sync failed: {stderr}");
    assert!(stderr.contains("ipset.timeout is nonzero"));
}

#[test]
fn temporary_ban_is_restored_until_expiry_then_pruned_after_sync() {
    let permanent = "2002:cb00:7107:1::/64";
    let root = create_root(
        "[ipset]\nset_name='kidobo'\nenable_ipv6=true\nmaxelem=2\n[firewall]\nenable_6to4=true\n",
        permanent,
    );
    let target = "203.0.113.7/32";
    let temporary_file = temporary_bans_path(root.path());
    let ban = run_kidobo_with_root(root.path(), &["ban", "203.0.113.7", "--for", "1d"]);
    assert_eq!(ban.status.code(), Some(0));

    let fake_sudo = write_fake_sudo_script(&root);
    let restore_log = root.path().join("restore.log");
    let path = path_with_bin_prefix(fake_sudo.parent().expect("sudo parent"));
    let mut first_sync = kidobo_with_root_command(root.path(), &["sync"]);
    first_sync
        .env("PATH", &path)
        .env("KIDOBO_TEST_RESTORE_LOG", &restore_log);
    let first_output = first_sync.output().expect("sync active temporary ban");
    assert_eq!(
        first_output.status.code(),
        Some(0),
        "first sync failed: {}",
        String::from_utf8_lossy(&first_output.stderr)
    );
    let first_restore = read_to_string_with_limit(&restore_log, 65_536).expect("first restore");
    assert!(
        first_restore.contains(target),
        "first sync did not restore the saved temporary target: {first_restore}"
    );
    assert!(
        first_restore.contains("2002:cb00:7107::/48"),
        "{first_restore}"
    );
    assert!(!first_restore.contains(permanent), "{first_restore}");

    fs::write(
        &temporary_file,
        format!("version = 1\n\n[[ips]]\ncidr = \"{target}\"\nexpires_at = 1\n"),
    )
    .expect("expire fixture record");
    fs::write(&restore_log, "").expect("reset restore log");
    let mut second_sync = kidobo_with_root_command(root.path(), &["sync"]);
    second_sync
        .env("PATH", &path)
        .env("KIDOBO_TEST_RESTORE_LOG", &restore_log);
    let second_output = second_sync.output().expect("sync expired temporary ban");
    assert_eq!(
        second_output.status.code(),
        Some(0),
        "second sync failed: {}",
        String::from_utf8_lossy(&second_output.stderr)
    );
    let second_restore = read_to_string_with_limit(&restore_log, 65_536).expect("second restore");
    assert!(
        !second_restore.contains(target),
        "expired target remained in restore input: {second_restore}"
    );
    assert!(
        !second_restore.contains("2002:cb00:7107::/48"),
        "{second_restore}"
    );
    assert!(second_restore.contains(permanent), "{second_restore}");
    assert!(
        FileTemporaryBanRepository
            .load(&temporary_file)
            .expect("pruned temporary state")
            .ips
            .is_empty(),
        "successful sync should prune expired temporary records"
    );
    assert_eq!(
        read_to_string_with_limit(
            &root.path().join("data/blocklist.txt"),
            BLOCKLIST_READ_LIMIT
        )
        .expect("permanent source unchanged"),
        permanent,
        "temporary sync lifecycle must leave the permanent blocklist unchanged"
    );
}

#[test]
fn legacy_remote_tokens_appear_in_lookup_and_check() {
    let root = create_lookup_root("");
    let cache = root.path().join("cache/remote/feed.iplist");
    let contents = "\u{feff}203.0.113.7,description\n";
    fs::write(&cache, contents).expect("legacy cache");
    let lookup = run_kidobo_with_root(root.path(), &["lookup", "203.0.113.7", "--format", "tsv"]);
    assert_eq!(lookup.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(lookup.stdout).expect("lookup output"),
        "203.0.113.7\tremote:feed.iplist\t203.0.113.7\n"
    );
    let targets = root.path().join("targets.txt");
    fs::write(&targets, "203.0.113.7\n203.0.113.8\n").expect("targets");
    let batch = run_kidobo_with_root(
        root.path(),
        &[
            "lookup",
            "--file",
            targets.to_str().expect("path"),
            "--format",
            "tsv",
        ],
    );
    assert!(batch.status.success(), "{batch:?}");
    assert_eq!(
        String::from_utf8(batch.stdout).expect("batch"),
        "203.0.113.7\tremote:feed.iplist\t203.0.113.7\n203.0.113.8\tNO_MATCH\nsummary: total_ips=2 matched_ips=1 matched_pct=50%\n"
    );

    let empty_path = root.path().join("empty-bin");
    fs::create_dir(&empty_path).expect("empty path");
    let check =
        kidobo_with_root_command(root.path(), &["check", "203.0.113.7", "--format", "json"])
            .env("PATH", &empty_path)
            .output()
            .expect("check");
    let report: serde_json::Value = serde_json::from_slice(&check.stdout).expect("check JSON");
    assert_eq!(report["offline_matches"][0]["entry"], "203.0.113.7");
    assert_eq!(report["offline_matches"][0]["source"], "remote:feed.iplist");
    assert_eq!(
        read_to_string_with_limit(&cache, 1024).expect("preserved cache"),
        contents
    );
}
