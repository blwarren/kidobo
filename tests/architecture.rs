use std::sync::OnceLock;

use serde_json::Value;

fn packages() -> &'static [Value] {
    static METADATA: OnceLock<Value> = OnceLock::new();
    METADATA.get_or_init(|| {
        let output = std::process::Command::new(env!("CARGO"))
            .args([
                "metadata",
                "--offline",
                "--locked",
                "--no-deps",
                "--format-version",
                "1",
            ])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("read Cargo package structure");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("Cargo metadata JSON")
    })["packages"]
        .as_array()
        .expect("workspace packages")
}

fn package(name: &str) -> &'static Value {
    packages()
        .iter()
        .find(|package| package["name"] == name)
        .expect("workspace package")
}

#[test]
fn dependency_direction_points_inward() {
    for (name, required, forbidden) in [
        (
            "kidobo-core",
            vec![],
            vec!["kidobo-app", "kidobo-adapters", "clap"],
        ),
        (
            "kidobo-app",
            vec!["kidobo-core"],
            vec!["kidobo-adapters", "clap"],
        ),
        (
            "kidobo-adapters",
            vec!["kidobo-core", "kidobo-app"],
            vec!["clap"],
        ),
    ] {
        let dependencies = package(name)["dependencies"]
            .as_array()
            .expect("dependencies");
        for expected in required {
            assert!(
                dependencies
                    .iter()
                    .any(|dependency| dependency["name"] == expected),
                "{name} requires {expected}"
            );
        }
        for disallowed in forbidden {
            assert!(
                !dependencies
                    .iter()
                    .any(|dependency| dependency["name"] == disallowed),
                "{name} must not depend on {disallowed}"
            );
        }
    }
}

#[test]
fn root_owns_the_release_version_and_internal_crates_remain_private() {
    assert_ne!(package("kidobo")["version"], "0.0.0");
    for name in ["kidobo-core", "kidobo-app", "kidobo-adapters"] {
        assert_eq!(package(name)["version"], "0.0.0", "{name}");
        assert_eq!(package(name)["publish"], serde_json::json!([]), "{name}");
    }
}

#[cfg(unix)]
#[test]
fn commit_hook_selects_fast_checks_without_rewriting_files() {
    use kidobo_adapters::limited_io::read_to_string_with_limit;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    for (path, contents, checks, failure) in [
        ("README.md", "documentation\n", false, ""),
        ("src/new.rs", "fn example() {}\n", true, ""),
        ("crates/member/Cargo.toml", "# crate\n", true, ""),
        ("Cargo.lock", "# lockfile\n", true, ""),
        ("former.txt", "fn example() {}\n", true, ""),
        ("README.md", "trailing whitespace \n", false, "whitespace"),
        ("README.md", "documentation\n", false, "unstaged"),
        ("src/new.rs", "// staged\n", false, "git"),
        ("src/new.rs", "// staged\n", true, "fmt"),
        ("src/new.rs", "// staged\n", true, "test"),
    ] {
        let temp = tempfile::tempdir().expect("repository");
        let source = stage_hook_input(temp.path(), path, contents);
        let bin = temp.path().join("bin");
        fs::create_dir(&bin).expect("fake command directory");
        if failure == "unstaged" {
            fs::write(temp.path().join("README.md"), "unstaged \n").unwrap();
        }
        let tool = |name: &str, script: &str| {
            let file = bin.join(name);
            fs::write(&file, script).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        };
        tool(
            "git",
            r#"#!/bin/bash
if [[ "$FAIL" == git && "$1" == diff && "$*" != *--check* ]]; then exit 42; fi
exec /usr/bin/git "$@"
"#,
        );
        tool(
            "cargo",
            r#"#!/bin/bash
echo "$*" >> "$LOG"
if [[ "$1" == "$FAIL" ]]; then exit 43; fi
"#,
        );
        let log = temp.path().join("checks.log");
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        fs::copy(repo.join("Justfile"), temp.path().join("Justfile")).unwrap();
        let output = Command::new(repo.join(".githooks/pre-commit"))
            .current_dir(temp.path())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env(
                "PATH",
                std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
                    &std::env::var_os("PATH").expect("PATH"),
                )))
                .expect("fixture PATH"),
            )
            .env("FAIL", failure)
            .env("LOG", &log)
            .output()
            .expect("run pre-commit hook");
        assert_eq!(
            output.status.success(),
            failure.is_empty(),
            "{path} {failure}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(log.exists(), checks);
        if checks {
            let calls = read_to_string_with_limit(&log, 4096).expect("checks");
            let mut lines = calls.lines();
            assert_eq!(lines.next(), Some("fmt --all --check"));
            if failure != "fmt" {
                assert_eq!(
                    lines.next(),
                    Some("test --locked --quiet -p kidobo-core -p kidobo-app -p kidobo --lib")
                );
            }
            assert_eq!(lines.next(), None);
        }
        assert_eq!(
            read_to_string_with_limit(&source, 4096).expect("unchanged source"),
            if failure == "unstaged" {
                "unstaged \n"
            } else {
                contents
            }
        );
    }
}

#[cfg(unix)]
fn stage_hook_input(root: &std::path::Path, path: &str, contents: &str) -> std::path::PathBuf {
    use std::{fs, process::Command};
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("prepare staged fixture")
    };
    assert!(git(&["init", "--quiet"]).status.success());
    let source = root.join(path);
    fs::create_dir_all(source.parent().expect("parent")).expect("source directory");
    if path == "former.txt" {
        fs::write(root.join("before.rs"), contents).expect("original Rust source");
        assert!(git(&["add", "before.rs"]).status.success());
        assert!(
            git(&[
                "-c",
                "user.name=Kidobo Test",
                "-c",
                "user.email=kidobo@example.test",
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "--quiet",
                "-m",
                "fixture"
            ])
            .status
            .success()
        );
        assert!(git(&["mv", "before.rs", path]).status.success());
    } else {
        fs::write(&source, contents).expect("source");
        assert!(git(&["add", path]).status.success());
    }
    source
}
