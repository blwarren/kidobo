#![cfg(unix)]

#[path = "support/release_fixture.rs"]
mod release_fixture;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use release_fixture::{
    CommandFixture, FIXTURE_LOG_READ_LIMIT, RELEASE_TAG, RELEASE_VERSION, ReleaseFixture,
    assert_success, path_with_prefix, publisher_path, read_to_string_with_limit, run_git_at,
    run_with_confirmation, write_executable,
};
use tempfile::TempDir;

const PRERELEASE_VERSION: &str = "0.12.0-rc.1";
const PRERELEASE_TAG: &str = "v0.12.0-rc.1";

fn release_build_command(fixture: &CommandFixture) -> Command {
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("Justfile"),
        fixture.repo.join("Justfile"),
    )
    .expect("copy release recipe");
    fs::write(
        fixture.repo.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.98.0\"\n",
    )
    .expect("write fixture toolchain");
    write_executable(
        &fixture.fake_bin.join("rustup"),
        r#"#!/bin/bash
[[ "$*" == 'which --toolchain 1.98.0 rustc' ]] || exit 91
printf '%s\n' '/fixture toolchain/bin/rustc'
if [[ "$KIDOBO_TEST_RUSTUP_FAIL" == 1 ]]; then
    echo 'compiler lookup failed' >&2
    exit 42
fi
"#,
    );
    write_executable(
        &fixture.fake_bin.join("cargo"),
        r#"#!/bin/bash
printf '%s\n' "$1" "$RUSTUP_TOOLCHAIN" "$RUSTC" >> "$KIDOBO_TEST_EVENT_LOG"
"#,
    );
    let mut command = Command::new("just");
    command
        .current_dir(&fixture.repo)
        .arg("build-release")
        .env("PATH", path_with_prefix(&fixture.fake_bin))
        .env("KIDOBO_TEST_EVENT_LOG", &fixture.event_log)
        .env("KIDOBO_TEST_RUSTUP_FAIL", "0")
        .env("RUSTUP_TOOLCHAIN", "nightly")
        .env("RUSTC", "/other/bin/rustc");
    command
}

#[test]
fn release_build_overrides_inherited_toolchain_and_compiler() {
    let fixture = CommandFixture::new();
    let output = release_build_command(&fixture)
        .output()
        .expect("run release build with fake tools");
    assert_success(&output, "build with reviewed compiler");
    assert_eq!(
        read_to_string_with_limit(&fixture.event_log, FIXTURE_LOG_READ_LIMIT),
        "build\n1.98.0\n/fixture toolchain/bin/rustc\n"
    );
}

#[test]
fn release_build_stops_before_cargo_when_compiler_lookup_fails() {
    let fixture = CommandFixture::new();
    let output = release_build_command(&fixture)
        .env("KIDOBO_TEST_RUSTUP_FAIL", "1")
        .output()
        .expect("run release build with failed compiler lookup");
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("compiler lookup failed"));
    assert!(
        !fixture.event_log.exists(),
        "Cargo ran despite failed lookup"
    );
}

#[test]
fn release_documents_preserve_modes_and_unchanged_files() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let helper = "scripts/changelog/generate.sh";
    let generator = root.join(helper);
    fs::create_dir_all(generator.parent().unwrap()).unwrap();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(helper),
        &generator,
    )
    .unwrap();
    fs::create_dir(root.join("release-notes")).unwrap();
    let note = root.join("release-notes/unreleased.md");
    let changelog = root.join("CHANGELOG.md");
    fs::write(&note, "\n- Example  \n").unwrap();
    fs::write(&changelog, "old\n").unwrap();
    for file in [&note, &changelog] {
        fs::set_permissions(file, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let generate = || {
        assert_success(
            &Command::new("bash").arg(&generator).output().unwrap(),
            "regenerate documents",
        );
        [&note, &changelog].map(|file| {
            let metadata = file.metadata().unwrap();
            assert_eq!(metadata.mode() & 0o777, 0o640);
            metadata.ino()
        })
    };
    let first = generate();
    assert_eq!(read_to_string_with_limit(&note, 1024), "- Example\n");
    assert_eq!(
        read_to_string_with_limit(&changelog, 1024),
        "# Changelog\n\n## [Unreleased]\n\n- Example\n"
    );
    assert_eq!(generate(), first);
}

#[test]
fn failed_release_note_listing_preserves_the_previous_changelog() {
    let temp = TempDir::new().expect("tempdir");
    let generator = Path::new("scripts/changelog/generate.sh");
    let fixture_generator = temp.path().join(generator);
    fs::create_dir_all(fixture_generator.parent().expect("generator parent")).expect("mkdir");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(generator),
        &fixture_generator,
    )
    .expect("copy generator");
    let notes = temp.path().join("release-notes");
    fs::create_dir(&notes).expect("create release notes directory");
    fs::write(notes.join("v1.2.3.md"), "Release notes\n").expect("write release notes");
    let changelog = temp.path().join("CHANGELOG.md");
    let previous = "# Changelog\n\nPrevious content\n";
    fs::write(&changelog, previous).expect("write previous changelog");

    for tool in ["find", "sort"] {
        let bin = temp.path().join(tool);
        write_executable(
            &bin.join(tool),
            &format!(
                "#!/usr/bin/env bash\nset -e\ncommand -p {tool} \"$@\"\necho 'injected {tool} failure' >&2\nexit 42\n"
            ),
        );
        let output = Command::new("bash")
            .arg(&fixture_generator)
            .env("PATH", path_with_prefix(&bin))
            .output()
            .expect("run changelog generator");
        assert!(!output.status.success(), "changelog accepted failed {tool}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(&format!("injected {tool} failure"))
        );
        assert_eq!(read_to_string_with_limit(&changelog, 1024), previous);
    }
}

fn compatibility_script_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/check-release-compat.sh")
}

impl ReleaseFixture {
    fn git_success(&self, args: &[&str], context: &str) {
        assert_success(&self.git(args), context);
    }

    fn branch(&self) -> String {
        let output = self.git(&["branch", "--show-current"]);
        assert_success(&output, "read branch");
        String::from_utf8(output.stdout)
            .expect("UTF-8 branch")
            .trim()
            .to_string()
    }

    fn run_publisher(&self, confirmation: &str) -> Output {
        self.run_publisher_for(RELEASE_VERSION, confirmation)
    }

    fn run_publisher_for(&self, version: &str, confirmation: &str) -> Output {
        let mut publisher = self.publisher_command_for(version);
        for variable in release_fixture::REPOSITORY_LOCAL_GIT_ENV_VARS {
            assert!(
                publisher
                    .get_envs()
                    .any(|(key, value)| key == variable && value.is_none()),
                "publisher must clear {variable} before it runs Git"
            );
        }
        run_with_confirmation(&mut publisher, confirmation)
    }

    fn run_after_validation<F>(&self, action: F) -> Output
    where
        F: FnOnce(),
    {
        self.run_at_gate("KIDOBO_TEST_READY_MARKER", b"y\n", action)
    }

    fn run_at_gate(&self, marker_variable: &str, input: &[u8], action: impl FnOnce()) -> Output {
        let ready = self
            .repo
            .parent()
            .expect("fixture parent")
            .join("validation-ready");
        let mut child = self
            .publisher_command()
            .env(marker_variable, &ready)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn publisher");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            assert!(
                Instant::now() < deadline,
                "publisher did not reach {marker_variable}"
            );
            thread::sleep(Duration::from_millis(10));
        }
        action();
        child
            .stdin
            .take()
            .expect("publisher stdin")
            .write_all(input)
            .expect("resume publisher");
        child.wait_with_output().expect("wait for publisher")
    }

    fn advance_origin_main(&self, clone_name: &str) {
        let clone = self.repo.parent().expect("fixture parent").join(clone_name);
        assert_success(
            &run_git_at(
                self.repo.parent().expect("fixture parent"),
                &[
                    "clone",
                    "--quiet",
                    "--branch",
                    "main",
                    self.remote.to_str().expect("remote path"),
                    clone.to_str().expect("clone path"),
                ],
            ),
            "clone origin",
        );
        assert_success(
            &run_git_at(&clone, &["config", "user.name", "Remote Test"]),
            "configure clone name",
        );
        assert_success(
            &run_git_at(&clone, &["config", "user.email", "remote@example.test"]),
            "configure clone email",
        );
        fs::write(clone.join("remote-change"), clone_name).expect("write remote change");
        assert_success(&run_git_at(&clone, &["add", "."]), "stage remote change");
        assert_success(
            &run_git_at(&clone, &["commit", "-m", "Advance remote"]),
            "commit remote change",
        );
        assert_success(
            &run_git_at(&clone, &["push", "origin", "main"]),
            "push remote change",
        );
    }
}

#[test]
fn release_compatibility_gate_checks_both_container_baselines() {
    let temp = TempDir::new().expect("tempdir");
    let fake_bin = temp.path().join("fake-bin");
    let docker_log = temp.path().join("docker.log");
    let binary = temp.path().join("release build/kidobo");
    write_executable(&binary, "#!/usr/bin/env bash\nexit 0\n");
    write_executable(
        &fake_bin.join("readelf"),
        "#!/usr/bin/env bash\nset -euo pipefail\nexit 0\n",
    );
    write_executable(
        &fake_bin.join("docker"),
        r#"#!/usr/bin/env bash
set -euo pipefail
printf '%s\0' "$@" '' >> "${KIDOBO_TEST_DOCKER_LOG}"
if [[ "${@: -4:1}" == lookup ]]; then
  for arg in "$@"; do
    if [[ "$arg" == *:/fixture:ro ]]; then
      read -r entry < "${arg%:/fixture:ro}/root/data/blocklist.txt"
      printf '203.0.113.7\tinternal:blocklist\t%s\n' "$entry"
      exit 0
    fi
  done
  exit 1
fi
"#,
    );

    let output = Command::new(compatibility_script_path())
        .arg(&binary)
        .env("PATH", path_with_prefix(&fake_bin))
        .env("KIDOBO_TEST_DOCKER_LOG", &docker_log)
        .output()
        .expect("run compatibility gate");

    assert_success(&output, "release compatibility gate");
    let log = read_to_string_with_limit(&docker_log, FIXTURE_LOG_READ_LIMIT);
    let calls: Vec<_> = log
        .split_terminator("\0\0")
        .map(|call| call.split('\0').collect::<Vec<_>>())
        .collect();
    assert_eq!(calls.len(), 6, "Docker calls: {calls:?}");
    let executable = "/usr/local/bin/kidobo";
    let source = binary.canonicalize().expect("canonical binary path");
    let binary_mount = format!("{}:{executable}:ro", source.display());
    for image in ["debian:11-slim", "alpine:3.22"] {
        for command in [
            &[image, executable, "--version"][..],
            &[image, executable, "--help"],
            &[
                image,
                executable,
                "lookup",
                "203.0.113.7",
                "--format",
                "tsv",
            ],
        ] {
            let options = calls
                .iter()
                .find_map(|call| call.strip_suffix(command))
                .unwrap_or_else(|| panic!("missing Docker call for {command:?}: {calls:?}"));
            assert_eq!(options.first(), Some(&"run"));
            assert!(options.contains(&"--rm"), "{command:?}: {options:?}");
            assert!(options.contains(&"--read-only"), "{command:?}: {options:?}");
            for pair in [["--network", "none"], ["--volume", &binary_mount]] {
                assert!(
                    options.windows(2).any(|args| args == pair),
                    "{command:?}: {options:?}"
                );
            }
            if command[2] == "lookup" {
                assert!(
                    options
                        .windows(2)
                        .any(|args| args == ["--env", "KIDOBO_ROOT=/fixture/root"]),
                    "{command:?}: {options:?}"
                );
                assert!(
                    options
                        .windows(2)
                        .any(|args| args[0] == "--volume" && args[1].ends_with(":/fixture:ro")),
                    "{command:?}: {options:?}"
                );
            }
        }
    }
}

#[test]
fn failed_elf_inspection_stops_compatibility_and_packaging() {
    let tmp = TempDir::new().unwrap();
    let bin = tmp.path().join("bin");
    let binary = tmp.path().join("kidobo");
    write_executable(&binary, "#!/bin/bash\nexit 99\n");
    write_executable(&bin.join("docker"), "#!/bin/bash\nexit 99\n");
    write_executable(&bin.join("python3"), "#!/bin/bash\nexit 99\n");
    write_executable(
        &bin.join("readelf"),
        "#!/bin/bash\nif [[ $1 == \"$FAIL\" ]]; then exit 42; fi\n",
    );
    for flag in ["-l", "-d"] {
        for package in [false, true] {
            let mut command = if package {
                let mut cmd = Command::new("scripts/package-release.sh");
                cmd.arg(&binary).arg("v1.2.3").arg(tmp.path());
                cmd
            } else {
                let mut cmd = Command::new(compatibility_script_path());
                cmd.arg(&binary);
                cmd
            };
            let output = command
                .env("FAIL", flag)
                .env("PATH", path_with_prefix(&bin))
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(42),
                "{package} {flag}: {output:?}"
            );
        }
    }
}

#[test]
fn release_compatibility_gate_rejects_an_elf_interpreter() {
    let temp = TempDir::new().expect("tempdir");
    let fake_bin = temp.path().join("fake-bin");
    let binary = temp.path().join("kidobo");
    write_executable(&binary, "#!/usr/bin/env bash\nexit 0\n");
    write_executable(
        &fake_bin.join("readelf"),
        "#!/usr/bin/env bash\nset -euo pipefail\nif [[ \"$1\" == \"-l\" ]]; then echo 'Requesting program interpreter'; fi\n",
    );
    write_executable(&fake_bin.join("docker"), "#!/usr/bin/env bash\nexit 99\n");

    let output = Command::new(compatibility_script_path())
        .arg(&binary)
        .env("PATH", path_with_prefix(&fake_bin))
        .output()
        .expect("run compatibility gate");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("ELF interpreter"));
}

#[test]
fn publisher_requires_exactly_one_version() {
    for args in [vec![], vec![RELEASE_VERSION, RELEASE_VERSION]] {
        let output = Command::new(publisher_path())
            .args(&args)
            .output()
            .expect("reject missing or extra arguments");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("Usage:"));
    }
}

#[test]
fn publisher_rejects_invalid_version_before_repository_changes() {
    for invalid in ["release-0.11.0", "minro", "vminor"] {
        let output = Command::new(publisher_path())
            .arg(invalid)
            .output()
            .expect("run publisher with invalid version");
        assert_eq!(output.status.code(), Some(2), "{invalid}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("major, minor, patch, X.Y.Z, or vX.Y.Z"),
            "{stderr}"
        );
    }
}

#[test]
fn publisher_rejects_misnumbered_releases_before_preparing_a_candidate() {
    let fixture = ReleaseFixture::with_version("0.15.5");
    for version in [
        "16.0.0",
        "v16.0.0-rc.1",
        "0.15.7",
        "0.17.0",
        "0.16.1",
        "0.15.4",
    ] {
        let output = fixture.run_publisher_for(version, "y\n");
        assert_eq!(output.status.code(), Some(1), "{version}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("0.15.6, 0.16.0, or 1.0.0"), "{stderr}");
    }
    assert!(!fixture.repo.join("target/release-artifacts").exists());
    let events = read_to_string_with_limit(&fixture.event_log, FIXTURE_LOG_READ_LIMIT);
    assert!(!events.contains("just "));
    assert!(!events.contains("git worktree add"));
    assert!(!events.contains("gh release create"));
}

#[test]
fn publisher_accepts_patch_minor_major_and_prerelease_successors() {
    for (current, requested) in [
        ("0.15.5", "0.15.6"),
        ("0.15.5", "v0.16.0"),
        ("0.15.5", "1.0.0"),
        ("0.16.0-rc.9", "0.16.0-rc.10"),
        ("0.16.0-rc.10", "0.16.0"),
    ] {
        let fixture = ReleaseFixture::with_version(current);
        let output = fixture.run_publisher_for(requested, "n\n");
        assert_success(&output, &format!("prepare {requested} after {current}"));
        assert!(String::from_utf8_lossy(&output.stdout).contains("is ready to publish"));
    }
    let fixture = ReleaseFixture::with_version("0.16.0-rc.10");
    let output = fixture.run_publisher_for("0.16.0-rc.9", "y\n");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("prerelease order"));
}

#[test]
fn publisher_resolves_version_increments_from_local_main() {
    for (current, increment, expected) in [
        ("0.15.5", "patch", "0.15.6"),
        ("0.15.5", "minor", "0.16.0"),
        ("0.15.5", "major", "1.0.0"),
        ("1.9.3-rc.2", "patch", "1.9.4"),
    ] {
        let fixture = ReleaseFixture::with_version(current);
        let mut command = fixture.publisher_command_for(increment);
        command.env("KIDOBO_TEST_BINARY_VERSION", expected);

        let output = run_with_confirmation(&mut command, "y\n");

        assert_success(&output, &format!("publish {increment} after {current}"));
        assert!(fixture.remote_tag_exists(&format!("v{expected}")));
        let manifest =
            read_to_string_with_limit(&fixture.repo.join("Cargo.toml"), FIXTURE_LOG_READ_LIMIT);
        assert!(
            manifest.contains(&format!("version = \"{expected}\"")),
            "{manifest}"
        );
    }
}

#[test]
fn publisher_requires_main_to_match_the_published_release() {
    let fixture = ReleaseFixture::with_version("16.0.0");
    let output = fixture
        .publisher_command_for("16.0.1")
        .env("KIDOBO_TEST_PUBLISHED_TAG", "v0.15.5")
        .output()
        .expect("run publisher with misnumbered local main");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("reconcile them before publishing"));
    assert!(!fixture.repo.join("target/release-artifacts").exists());
}

#[test]
fn publisher_checks_the_first_release_against_main_only_after_a_successful_query() {
    let fixture = ReleaseFixture::with_version("0.15.5");
    let mut first_release = fixture.publisher_command_for("0.16.0");
    first_release.env("KIDOBO_TEST_PUBLISHED_TAG", "");
    let failed = first_release
        .env("KIDOBO_TEST_FAIL_RELEASE_LIST", "1")
        .output()
        .expect("run publisher with GitHub unavailable");
    assert_eq!(failed.status.code(), Some(47));
    assert!(!fixture.repo.join("target/release-artifacts").exists());

    let invalid = fixture
        .publisher_command_for("16.0.0")
        .env("KIDOBO_TEST_PUBLISHED_TAG", "")
        .output()
        .expect("reject misnumbered first release");
    assert_eq!(invalid.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid release step"));
    assert!(!fixture.repo.join("target/release-artifacts").exists());

    first_release.env_remove("KIDOBO_TEST_FAIL_RELEASE_LIST");
    let valid = run_with_confirmation(&mut first_release, "n\n");
    assert_success(&valid, "prepare first release");
    assert!(String::from_utf8_lossy(&valid.stdout).contains("is ready to publish"));
}

#[test]
fn publisher_requires_github_cli() {
    let output = Command::new("/usr/bin/bash")
        .arg(publisher_path())
        .arg(RELEASE_VERSION)
        .env("PATH", "/missing")
        .output()
        .expect("run publisher without GitHub CLI");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing required command: gh"));
}

#[test]
fn publisher_requires_github_authentication_before_repository_changes() {
    let fixture = ReleaseFixture::new();
    let output = fixture
        .publisher_command()
        .env("KIDOBO_TEST_FAIL_GH_AUTH", "1")
        .output()
        .expect("run publisher without GitHub authentication");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("gh auth login"));
    assert!(!fixture.git_log.exists());
}

#[test]
fn publisher_rejects_a_github_repository_that_does_not_match_origin() {
    let fixture = ReleaseFixture::new();
    let output = fixture
        .publisher_command()
        .env("KIDOBO_TEST_GITHUB_REPOSITORY", "someone/else")
        .output()
        .expect("run publisher with mismatched GitHub repository");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not match origin"));
    assert!(!fixture.tag_exists());
}

#[test]
fn publisher_rejects_non_x86_64_hosts_before_repository_changes() {
    let fixture = ReleaseFixture::new();
    let output = fixture
        .publisher_command()
        .env("KIDOBO_TEST_UNAME_MACHINE", "aarch64")
        .output()
        .expect("run publisher on unsupported architecture");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Linux x86_64 host"));
    assert!(!fixture.git_log.exists());
}

#[test]
fn publisher_rejects_a_dirty_worktree_before_switching_or_fetching() {
    let fixture = ReleaseFixture::new();
    fs::write(fixture.repo.join("dirty"), "dirty").expect("dirty worktree");

    let output = fixture.run_publisher("n\n");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires a clean worktree"));
    let log = read_to_string_with_limit(&fixture.git_log, FIXTURE_LOG_READ_LIMIT);
    assert!(!log.contains("switch main"));
    assert!(!log.contains("fetch --quiet"));
}

#[test]
fn publisher_stops_and_cleans_up_when_git_cannot_check_release_state() {
    for query in [
        "initial-status",
        "remote-tag",
        "candidate-untracked",
        "confirmed-candidate-untracked",
        "final-status",
    ] {
        let fixture = ReleaseFixture::new();
        fixture.git_success(&["switch", "-c", "feature"], "create feature branch");
        let original_head = fixture.head();
        let mut publisher = fixture.publisher_command();
        publisher.env("KIDOBO_TEST_FAIL_GIT_QUERY", query).env(
            "KIDOBO_TEST_READY_MARKER",
            fixture.temp.path().join("candidate-ready"),
        );

        let output = run_with_confirmation(&mut publisher, "y\n");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("injected Git query failure: {query}")),
            "{query} did not run: {stderr}"
        );
        assert!(!output.status.success(), "{query} failure was ignored");
        assert_eq!(fixture.branch(), "feature", "{query}");
        assert_eq!(fixture.head(), original_head, "{query}");
        assert!(!fixture.tag_exists(), "{query}");
        assert!(!fixture.remote_tag_exists(RELEASE_TAG), "{query}");
        assert!(!fixture.artifact_root(RELEASE_TAG).exists(), "{query}");

        let remote_main = run_git_at(&fixture.remote, &["rev-parse", "refs/heads/main"]);
        assert_success(&remote_main, "read fixture origin main");
        assert_eq!(
            String::from_utf8_lossy(&remote_main.stdout).trim(),
            original_head,
            "{query}"
        );
        let worktrees = fixture.git(&["worktree", "list", "--porcelain"]);
        assert_success(&worktrees, "list worktrees after failure");
        assert_eq!(
            String::from_utf8_lossy(&worktrees.stdout)
                .lines()
                .filter(|line| line.starts_with("worktree "))
                .count(),
            1,
            "{query} leaked a candidate worktree"
        );
        let events = read_to_string_with_limit(&fixture.event_log, FIXTURE_LOG_READ_LIMIT);
        assert!(!events.contains(" push --atomic "), "{query}");
        assert!(!events.contains("gh release create "), "{query}");
    }
}

#[test]
fn publisher_rejects_an_existing_github_release() {
    let fixture = ReleaseFixture::new();
    let output = fixture
        .publisher_command()
        .env("KIDOBO_TEST_EXISTING_RELEASE", "1")
        .output()
        .expect("run publisher with existing GitHub release");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("GitHub release already exists"));
    assert!(!fixture.tag_exists());
}

#[test]
fn publisher_cancel_restores_the_original_branch_and_leaves_no_release_state() {
    let fixture = ReleaseFixture::new();
    fixture.git_success(&["switch", "-c", "feature"], "create feature branch");
    let original_head = fixture.head();

    let output = fixture.run_publisher("n\n");

    assert!(output.status.success());
    assert_eq!(fixture.branch(), "feature");
    assert_eq!(fixture.head(), original_head);
    assert!(!fixture.tag_exists());
    assert!(!fixture.artifact_root(RELEASE_TAG).exists());
    assert_eq!(fixture.git(&["status", "--porcelain"]).stdout.len(), 0);
    let log = read_to_string_with_limit(&fixture.git_log, FIXTURE_LOG_READ_LIMIT);
    assert!(log.contains("switch main"));
    assert!(log.contains("switch --quiet feature"));
}

#[test]
fn publisher_rejects_behind_and_diverged_main() {
    for scenario in ["behind", "diverged"] {
        let fixture = ReleaseFixture::new();
        let base = fixture.head();
        fs::write(fixture.repo.join("remote-source"), scenario).expect("write remote source");
        fixture.git_success(&["add", "."], "stage remote source");
        fixture.git_success(&["commit", "-m", "Remote source"], "commit remote source");
        fixture.git_success(&["push", "origin", "main"], "push remote source");
        fixture.git_success(&["reset", "--hard", &base], "reset local main");
        if scenario == "diverged" {
            fs::write(fixture.repo.join("local-source"), scenario).expect("write local source");
            fixture.git_success(&["add", "."], "stage local source");
            fixture.git_success(&["commit", "-m", "Local source"], "commit local source");
        }

        let output = fixture.run_publisher("n\n");

        assert_eq!(
            output.status.code(),
            Some(1),
            "{scenario} main was accepted"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("must not be behind or diverged"));
        assert!(!fixture.tag_exists());
    }
}

#[test]
fn publisher_rejects_existing_local_and_remote_tags() {
    for location in ["local", "remote"] {
        let fixture = ReleaseFixture::new();
        fixture.git_success(&["tag", RELEASE_TAG], "create release tag");
        if location == "remote" {
            fixture.git_success(&["push", "origin", RELEASE_TAG], "push release tag");
            fixture.git_success(&["tag", "--delete", RELEASE_TAG], "delete local tag");
        }

        let output = fixture.run_publisher("n\n");

        assert_eq!(output.status.code(), Some(1), "{location} tag was accepted");
        assert!(String::from_utf8_lossy(&output.stderr).contains("tag already exists"));
    }
}

#[test]
fn publisher_rolls_back_the_tag_when_original_worktree_changes() {
    let fixture = ReleaseFixture::new();
    let original_head = fixture.head();
    let output = fixture.run_after_validation(|| {
        fs::write(fixture.repo.join("external-change"), "preserve").expect("external change");
    });

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("worktree changed"));
    assert_eq!(fixture.head(), original_head);
    assert!(!fixture.tag_exists());
    assert!(fixture.repo.join("external-change").exists());
}

#[test]
fn publisher_accepts_origin_staying_behind_or_reaching_the_release_base() {
    for push_base in [false, true] {
        let fixture = ReleaseFixture::new();
        fixture.git_success(
            &["commit", "--allow-empty", "-m", "Local release base"],
            "advance local main",
        );
        let base = fixture.head();

        let output = fixture.run_after_validation(|| {
            if push_base {
                fixture.git_success(&["push", "origin", "main"], "push release base");
            }
        });

        assert_success(&output, "publish from local main");
        assert!(fixture.remote_tag_exists(RELEASE_TAG));
        assert_eq!(fixture.object_id("origin/main^"), base);
    }
}

#[test]
fn publisher_rejects_origin_advancing_only_partway_to_the_release_base() {
    let fixture = ReleaseFixture::new();
    for message in ["Intermediate commit", "Release base"] {
        fixture.git_success(
            &["commit", "--allow-empty", "-m", message],
            "advance local main",
        );
    }
    let base = fixture.head();

    let output = fixture.run_after_validation(|| {
        fixture.git_success(&["push", "origin", "HEAD^:refs/heads/main"], "push parent");
    });

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("origin/main changed"));
    assert_eq!(fixture.head(), base);
    assert!(!fixture.tag_exists());
    assert!(!fixture.remote_tag_exists(RELEASE_TAG));
}

#[test]
fn publisher_rolls_back_the_tag_when_origin_changes_during_validation() {
    let fixture = ReleaseFixture::new();
    let original_head = fixture.head();
    let output = fixture.run_after_validation(|| fixture.advance_origin_main("late-origin"));

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("origin/main changed"));
    assert_eq!(fixture.head(), original_head);
    assert!(!fixture.tag_exists());
}

#[test]
fn publisher_packages_the_validated_candidate_from_each_target_directory() {
    for target_directory in [
        None,
        Some("target/custom"),
        Some("target/custom with spaces"),
        Some("absolute"),
    ] {
        let fixture = ReleaseFixture::new();
        let mut command = fixture.publisher_command();
        if let Some(directory) = target_directory {
            let path = if directory == "absolute" {
                fixture.temp.path().join("absolute build with spaces")
            } else {
                PathBuf::from(directory)
            };
            command.env("CARGO_TARGET_DIR", path);
        }
        let output = run_with_confirmation(&mut command, "y\n");
        assert_success(&output, &format!("target directory {target_directory:?}"));
        let archive = fixture
            .artifact_root(RELEASE_TAG)
            .join(format!("kidobo-{RELEASE_TAG}-linux-x86_64.tar.gz"));
        let packaged = Command::new("tar")
            .arg("-xOzf")
            .arg(archive)
            .arg(format!("kidobo-{RELEASE_TAG}-linux-x86_64/kidobo"))
            .output()
            .expect("read packaged binary");
        assert_success(&packaged, "extract candidate");
        assert_eq!(
            packaged.stdout,
            read_to_string_with_limit(
                &fixture.gh_release_dir.join("validated-candidate"),
                FIXTURE_LOG_READ_LIMIT,
            )
            .into_bytes()
        );
    }
}

#[test]
fn published_archive_readme_links_to_the_releasing_repository_and_tag() {
    let fixture = ReleaseFixture::new();
    assert_success(&fixture.run_publisher("y\n"), "publish fixture release");

    let root = format!("kidobo-{RELEASE_TAG}-linux-x86_64");
    let readme = Command::new("tar")
        .current_dir(fixture.artifact_root(RELEASE_TAG))
        .args([
            "-xOzf",
            &format!("{root}.tar.gz"),
            &format!("{root}/README.md"),
        ])
        .output()
        .expect("read archived README");
    assert_success(&readme, "read archived README");
    let release_docs = format!(
        "https://github.com/{}/blob/{RELEASE_TAG}",
        release_fixture::GITHUB_REPOSITORY
    );
    assert_eq!(
        String::from_utf8(readme.stdout).expect("UTF-8 README"),
        format!(
            "install --version {RELEASE_TAG}\n\
             [Guide]({release_docs}/docs/operations.md#scheduling) and [changes]({release_docs}/CHANGELOG.md)\n\
             [Install](#install) [License](LICENSE) [External](https://example.org/guide.md)\n"
        )
    );
}

#[test]
fn publisher_atomically_pushes_then_verifies_and_publishes_local_artifacts() {
    let fixture = ReleaseFixture::new();
    let original_head = fixture.head();

    let output = fixture.run_publisher("y\n");

    assert_success(&output, "publish fixture release");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("is ready to publish"));
    let release_head = fixture.head();
    assert_ne!(release_head, original_head);
    assert!(fixture.tag_exists());
    assert!(fixture.remote_tag_exists(RELEASE_TAG));
    let log = read_to_string_with_limit(&fixture.git_log, FIXTURE_LOG_READ_LIMIT);
    let tag = fixture.object_id(RELEASE_TAG);
    let expected_push = format!(
        "-c core.hooksPath=/dev/null push --atomic origin {release_head}:refs/heads/main {tag}:refs/tags/{RELEASE_TAG}"
    );
    assert!(
        log.lines().any(|line| line == expected_push),
        "missing exact atomic push `{expected_push}` in: {log}"
    );
    let remote_main = run_git_at(&fixture.remote, &["rev-parse", "refs/heads/main"]);
    assert_success(&remote_main, "read remote main");
    assert_eq!(
        String::from_utf8(remote_main.stdout)
            .expect("UTF-8 remote main")
            .trim(),
        release_head
    );

    let artifact_root = fixture.artifact_root(RELEASE_TAG);
    let archive_name = format!("kidobo-{RELEASE_TAG}-linux-x86_64.tar.gz");
    let archive = artifact_root.join(&archive_name);
    assert!(archive.is_file());
    assert!(artifact_root.join("SHA256SUMS").is_file());
    assert!(artifact_root.join("release-notes.md").is_file());
    let checksum = Command::new("sha256sum")
        .args(["--check", "SHA256SUMS"])
        .current_dir(&artifact_root)
        .output()
        .expect("verify retained release checksum");
    assert_success(&checksum, "verify retained release checksum");
    let listing = Command::new("tar")
        .args(["-tzf", archive.to_str().expect("archive path")])
        .output()
        .expect("list retained release archive");
    assert_success(&listing, "list retained release archive");
    let mut entries = String::from_utf8(listing.stdout)
        .expect("UTF-8 archive listing")
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    entries.sort();
    assert_eq!(
        entries,
        [
            format!("kidobo-{RELEASE_TAG}-linux-x86_64/"),
            format!("kidobo-{RELEASE_TAG}-linux-x86_64/LICENSE"),
            format!("kidobo-{RELEASE_TAG}-linux-x86_64/README.md"),
            format!("kidobo-{RELEASE_TAG}-linux-x86_64/THIRD-PARTY-NOTICES.txt"),
            format!("kidobo-{RELEASE_TAG}-linux-x86_64/kidobo"),
        ]
    );

    let gh_log = read_to_string_with_limit(&fixture.gh_log, FIXTURE_LOG_READ_LIMIT);
    let create = gh_log
        .lines()
        .find(|line| line.starts_with("release create "))
        .expect("draft release creation");
    assert!(create.contains("--draft"));
    assert!(create.contains("--verify-tag"));
    assert!(!create.contains("--prerelease"));
    let edit = gh_log
        .lines()
        .find(|line| line.starts_with("release edit "))
        .expect("release publication");
    assert!(edit.contains("--draft=false"));
    assert!(edit.contains("--latest"));

    let events = read_to_string_with_limit(&fixture.event_log, FIXTURE_LOG_READ_LIMIT);
    let exercise_position = events
        .find("just _exercise-built\n")
        .expect("release binary exercise event");
    let compatibility_position = events
        .find("just _compat-built\n")
        .expect("release compatibility event");
    let push_position = events
        .find("git -c core.hooksPath=/dev/null push --atomic ")
        .expect("atomic push event");
    let create_position = events
        .find("gh release create ")
        .expect("draft creation event");
    let download_position = events
        .find("gh release download ")
        .expect("asset download event");
    let edit_position = events
        .find("gh release edit ")
        .expect("draft publication event");
    assert!(exercise_position < compatibility_position);
    assert!(compatibility_position < push_position);
    assert!(push_position < create_position);
    assert!(create_position < download_position);
    assert!(download_position < edit_position);
    assert!(fixture.gh_release_dir.join("published").is_file());
}

#[test]
fn publisher_marks_suffixed_versions_as_prereleases_without_changing_latest() {
    let fixture = ReleaseFixture::new();

    let output = fixture.run_publisher_for(PRERELEASE_VERSION, "y\n");

    assert!(
        output.status.success(),
        "publisher failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(fixture.local_tag_exists(PRERELEASE_TAG));
    assert!(fixture.remote_tag_exists(PRERELEASE_TAG));
    let gh_log = read_to_string_with_limit(&fixture.gh_log, FIXTURE_LOG_READ_LIMIT);
    let create = gh_log
        .lines()
        .find(|line| line.starts_with("release create "))
        .expect("prerelease draft creation");
    assert!(create.contains("--prerelease"));
    let edit = gh_log
        .lines()
        .find(|line| line.starts_with("release edit "))
        .expect("prerelease publication");
    assert!(edit.contains("--draft=false"));
    assert!(!edit.contains("--latest"));
}

#[test]
fn publisher_reconciles_lost_atomic_push_reply() {
    for (reply, expected_status) in [
        ("lost", 0),
        ("unreadable", 1),
        ("wrong-main", 1),
        ("wrong-tag", 1),
        ("missing-peeled-tag", 1),
    ] {
        let fixture = ReleaseFixture::new();
        let original_head = fixture.head();
        let output = run_with_confirmation(
            fixture
                .publisher_command()
                .env("KIDOBO_TEST_PUSH_REPLY", reply),
            "y\n",
        );
        assert_eq!(
            output.status.code(),
            Some(expected_status),
            "{reply}: {output:?}"
        );
        assert!(fixture.tag_exists() && fixture.remote_tag_exists(RELEASE_TAG));
        let artifacts = fixture.artifact_root(RELEASE_TAG);
        for name in [
            format!("kidobo-{RELEASE_TAG}-linux-x86_64.tar.gz"),
            "SHA256SUMS".into(),
            "release-notes.md".into(),
        ] {
            assert!(artifacts.join(name).is_file());
        }
        let checksum = Command::new("sha256sum")
            .args(["--check", "SHA256SUMS"])
            .current_dir(&artifacts)
            .output()
            .expect("verify retained release checksum");
        assert_success(&checksum, "verify retained release checksum");
        assert!(
            read_to_string_with_limit(&artifacts.join("release-notes.md"), FIXTURE_LOG_READ_LIMIT)
                .contains("- Test release behavior.")
        );
        let confirmed = expected_status == 0;
        assert_eq!(fixture.gh_release_dir.join("published").exists(), confirmed);
        if !confirmed {
            assert_eq!(fixture.head(), original_head, "{reply}: local main changed");
            assert!(!fixture.gh_release_dir.join("draft").exists(), "{reply}");
            let events = read_to_string_with_limit(&fixture.event_log, FIXTURE_LOG_READ_LIMIT);
            assert!(!events.contains(" merge --ff-only "), "{reply}");
            assert!(!events.contains("gh release create "), "{reply}");
            assert!(!events.contains("gh release edit "), "{reply}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("Atomic push outcome uncertain"),
                "{reply}: {output:?}"
            );
        }
    }
}

#[test]
fn publisher_retains_recovery_state_after_post_push_failures() {
    for (failure_variable, failure_value, expected_status) in [
        ("KIDOBO_TEST_FAIL_GH_CREATE", "1", 41),
        ("KIDOBO_TEST_FAIL_GH_DOWNLOAD", "1", 42),
        ("KIDOBO_TEST_CORRUPT_DOWNLOAD", "1", 1),
        ("KIDOBO_TEST_BINARY_VERSION", "9.9.9", 1),
        ("KIDOBO_TEST_FAIL_GH_EDIT", "1", 43),
    ] {
        let fixture = ReleaseFixture::new();
        let output = run_with_confirmation(
            fixture
                .publisher_command()
                .env(failure_variable, failure_value),
            "y\n",
        );

        assert_eq!(
            output.status.code(),
            Some(expected_status),
            "unexpected status for {failure_variable}: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(fixture.tag_exists());
        assert!(fixture.remote_tag_exists(RELEASE_TAG));
        assert!(fixture.artifact_root(RELEASE_TAG).is_dir());
        assert!(!fixture.gh_release_dir.join("published").exists());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Local recovery artifacts were retained"));
        assert!(stderr.contains("gh release upload"));
        assert!(stderr.contains("gh release download"));
        assert!(stderr.contains("gh release edit"));

        let gh_log = read_to_string_with_limit(&fixture.gh_log, FIXTURE_LOG_READ_LIMIT);
        if failure_variable != "KIDOBO_TEST_FAIL_GH_EDIT" {
            assert!(
                !gh_log.lines().any(|line| line.starts_with("release edit ")),
                "failed validation must not attempt publication: {failure_variable}"
            );
        }
    }
}

#[test]
fn stale_notices_stop_packaging_before_publication() {
    let fixture = ReleaseFixture::new();
    let output = run_with_confirmation(
        fixture
            .publisher_command()
            .env("KIDOBO_TEST_FAIL_LICENSES", "1"),
        "y\n",
    );
    assert_eq!(output.status.code(), Some(43), "{output:?}");
    assert!(
        !fixture
            .artifact_root(RELEASE_TAG)
            .join("SHA256SUMS")
            .exists()
    );
    assert!(!fixture.gh_release_dir.join("draft").exists());
}

#[test]
fn printed_recovery_checks_archive_contents_before_publishing() {
    let fixture = ReleaseFixture::new();
    let output = run_with_confirmation(
        fixture
            .publisher_command()
            .env("KIDOBO_TEST_FAIL_GH_DOWNLOAD", "1"),
        "y\n",
    );
    assert_eq!(output.status.code(), Some(42));
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 recovery instructions");
    let (_, recovery) = stderr
        .split_once("Then run this block to verify and publish the draft:\n")
        .expect("printed recovery block");
    let mut command = Command::new("bash");
    let publisher = fixture.publisher_command();
    command
        .args(["-c", recovery])
        .current_dir(&fixture.fake_bin)
        .envs(
            publisher
                .get_envs()
                .filter_map(|(name, value)| value.map(|value| (name, value))),
        );

    let assets = &fixture.gh_release_dir;
    let archive_root = format!("kidobo-{RELEASE_TAG}-linux-x86_64");
    let archive_name = format!("{archive_root}.tar.gz");
    let archive = assets.join(&archive_name);
    let original_checksums = read_to_string_with_limit(&assets.join("SHA256SUMS"), 1024);
    let scratch = TempDir::new().expect("archive fixture scratch");
    assert_success(
        &Command::new("tar")
            .args(["-xzf"])
            .arg(&archive)
            .current_dir(scratch.path())
            .output()
            .expect("extract fixture archive"),
        "extract fixture archive",
    );
    let retained = fixture.artifact_root(RELEASE_TAG);
    let retained_checksums = retained.join("SHA256SUMS");
    // Match both checksums to the modified archive to isolate the content checks.
    let verify_rejection = |command: &mut Command, error: &str| {
        assert_success(
            &Command::new("tar")
                .arg("-czf")
                .arg(&archive)
                .arg(&archive_root)
                .current_dir(scratch.path())
                .output()
                .expect("rebuild fixture archive"),
            "rebuild fixture archive",
        );
        let checksum = Command::new("sha256sum")
            .arg(&archive_name)
            .current_dir(assets)
            .output()
            .expect("hash fixture archive");
        assert_success(&checksum, "hash fixture archive");
        fs::write(assets.join("SHA256SUMS"), &checksum.stdout).expect("write draft checksums");
        fs::write(&retained_checksums, &checksum.stdout).expect("write retained checksums");

        let failed = command.output().expect("run printed recovery");
        assert_eq!(failed.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&failed.stderr).contains(error),
            "{failed:?}"
        );
        assert!(assets.join("draft").exists());
        let gh_log = read_to_string_with_limit(&fixture.gh_log, FIXTURE_LOG_READ_LIMIT);
        assert!(!gh_log.lines().any(|line| line.starts_with("release edit ")));
    };

    let root = scratch.path().join(&archive_root);
    let notices = root.join("THIRD-PARTY-NOTICES.txt");
    fs::write(&notices, "altered\n").expect("tamper with notices");
    verify_rejection(&mut command, "third-party notices differ");
    fs::remove_file(&notices).expect("omit notices");
    verify_rejection(&mut command, "unexpected contents");
    fs::write(&notices, "fixture notices\n").expect("restore notices");
    fs::write(root.join("extra"), "extra entry\n").expect("add extra archive entry");
    verify_rejection(&mut command, "unexpected contents");

    fs::copy(retained.join(&archive_name), archive).expect("restore fixture archive");
    fs::write(assets.join("SHA256SUMS"), &original_checksums).expect("restore draft checksums");
    fs::write(retained_checksums, original_checksums).expect("restore retained checksums");
    assert_success(
        &command.output().expect("retry printed recovery"),
        "retry printed recovery",
    );
    assert!(assets.join("published").exists());
}

#[test]
fn concurrent_publisher_preserves_the_first_publishers_reservation() {
    let fixture = ReleaseFixture::new();
    let artifact_root = fixture.artifact_root(RELEASE_TAG);
    let prior_head = fixture.head();
    let output = fixture.run_at_gate("KIDOBO_TEST_CI_READY", b"continue\ny\n", || {
        assert!(artifact_root.is_dir(), "publisher must reserve before CI");
        let sentinel = artifact_root.join("reservation-owner");
        fs::write(&sentinel, b"first publisher").unwrap();
        let competing = fixture.run_publisher("y\n");
        assert_eq!(competing.status.code(), Some(1), "{competing:?}");
        assert!(String::from_utf8_lossy(&competing.stderr).contains("preserve it elsewhere"));
        assert_eq!(
            read_to_string_with_limit(&sentinel, FIXTURE_LOG_READ_LIMIT),
            "first publisher"
        );
        assert_eq!(fixture.head(), prior_head);
        assert!(!fixture.tag_exists());
    });
    assert_success(&output, "first publisher completes");
    assert!(artifact_root.join("SHA256SUMS").is_file());
    assert!(fixture.tag_exists());
}

#[test]
fn publisher_preserves_preexisting_artifact_directories() {
    let fixture = ReleaseFixture::new();
    let artifact_root = fixture.artifact_root(RELEASE_TAG);
    fs::create_dir_all(&artifact_root).expect("create prior artifacts");
    let prior = artifact_root.join("prior-candidate");
    fs::write(&prior, "retained evidence").expect("write prior artifact");
    let output = fixture
        .publisher_command()
        .output()
        .expect("reject existing artifacts");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("preserve it elsewhere"));
    assert_eq!(
        read_to_string_with_limit(&prior, FIXTURE_LOG_READ_LIMIT),
        "retained evidence"
    );
    assert!(!fixture.tag_exists());
}

#[test]
fn publisher_rejects_unknown_options_before_running_tools() {
    let fixture = CommandFixture::new();
    let output = fixture
        .publisher_command()
        .arg("--unknown-option")
        .output()
        .expect("reject misspelled option");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown option: --unknown-option"));
    assert!(!fixture.event_log.exists());
}

#[test]
fn publisher_runs_explicit_gates_without_repeating_git_hooks() {
    let fixture = ReleaseFixture::new();
    let hooks = fixture.temp.path().join("hooks");
    for hook in ["pre-commit", "pre-push"] {
        write_executable(&hooks.join(hook), "#!/bin/bash\nexit 91\n");
    }
    assert_success(
        &run_git_at(
            &fixture.repo,
            &[
                "config",
                "core.hooksPath",
                hooks.to_str().expect("hook path"),
            ],
        ),
        "configure hooks that reject unvalidated ordinary Git operations",
    );
    assert_success(
        &fixture.run_publisher("y\n"),
        "publish already validated candidate",
    );
    let events = read_to_string_with_limit(&fixture.event_log, FIXTURE_LOG_READ_LIMIT);
    for gate in [
        "rustfmt format",
        "cargo clippy",
        "just deny",
        "just audit",
        "just test-app",
        "just release-notes-check",
        "cargo llvm-cov",
        "cargo doc",
        "just build-release",
        "just _exercise-built",
        "just _compat-built",
    ] {
        assert_eq!(
            events.lines().filter(|event| *event == gate).count(),
            1,
            "{gate}"
        );
    }
    assert_eq!(
        run_git_at(
            &fixture.repo,
            &["commit", "--allow-empty", "-m", "ordinary commit"]
        )
        .status
        .code(),
        Some(1)
    );
}

#[test]
fn publisher_rejects_candidate_changes_after_validation() {
    let fixture = ReleaseFixture::new();
    let output = fixture.run_after_validation(|| {
        let worktrees = run_git_at(&fixture.repo, &["worktree", "list", "--porcelain"]);
        assert_success(&worktrees, "list candidate worktree");
        let listing = String::from_utf8(worktrees.stdout).expect("worktree paths");
        let candidate = listing
            .lines()
            .filter_map(|line| line.strip_prefix("worktree "))
            .map(PathBuf::from)
            .find(|path| path != &fixture.repo)
            .expect("candidate worktree");
        fs::write(candidate.join("LICENSE"), "changed after validation\n")
            .expect("change candidate");
        assert_success(
            &run_git_at(&candidate, &["add", "LICENSE"]),
            "restage changed candidate",
        );
    });
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("validation produced uncommitted changes")
            || stderr.contains("validated candidate changed"),
        "{stderr}"
    );
    assert!(!fixture.tag_exists());
    assert!(!fixture.remote_tag_exists(RELEASE_TAG));
}

#[test]
fn publisher_rejects_artifact_changes_while_awaiting_confirmation() {
    for name in [
        format!("kidobo-{RELEASE_TAG}-linux-x86_64.tar.gz"),
        "SHA256SUMS".to_owned(),
        "release-notes.md".to_owned(),
    ] {
        let fixture = ReleaseFixture::new();
        let output = fixture.run_after_validation(|| {
            let path = fixture.artifact_root(RELEASE_TAG).join(&name);
            fs::OpenOptions::new()
                .append(true)
                .open(path)
                .expect("open validated artifact")
                .write_all(b"changed after validation\n")
                .expect("change validated artifact");
        });
        assert_eq!(output.status.code(), Some(1), "{name}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("validated candidate changed"),
            "{name}"
        );
        assert!(!fixture.tag_exists());
        assert!(!fixture.remote_tag_exists(RELEASE_TAG));
        assert!(!fixture.artifact_root(RELEASE_TAG).exists());
    }
}
