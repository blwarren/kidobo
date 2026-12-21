use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

pub fn repository() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

pub fn executable(path: &Path, source: &str) {
    fs::write(path, source).expect("write fake tool");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .expect("make fake tool executable");
}

pub struct Fixture {
    pub root: TempDir,
}

impl Fixture {
    pub fn new() -> Self {
        let root = TempDir::new().expect("fixture directory");
        let bin = root.path().join("bin");
        fs::create_dir(&bin).expect("fake tool directory");
        for tool in [
            "cargo",
            "cargo-deny",
            "cargo-audit",
            "cargo-llvm-cov",
            "cargo-udeps",
            "rustfmt",
            "shellcheck",
            "python3",
            "rustup",
            "git",
        ] {
            executable(
                &bin.join(tool),
                r#"#!/bin/bash
set -eu
tool=${0##*/}
printf '%s' "$tool" >> "$VALIDATION_TRACE"
printf '\t%s' "$@" >> "$VALIDATION_TRACE"
printf '\n' >> "$VALIDATION_TRACE"
if [[ "$tool" == cargo && "${1:-}" == doc ]]; then
    printf '%s\n' "${RUSTDOCFLAGS:-}" > "$VALIDATION_RUSTDOC_FLAGS"
fi
if [[ "$tool" == cargo && "${1:-}" == test && -n "${KIDOBO_TEST_BINARY:-}" ]]; then
    printf 'exercise\t%s\n' "$KIDOBO_TEST_BINARY" >> "$VALIDATION_TRACE"
fi
if [[ -n "${RUSTC_BOOTSTRAP:-}" ]]; then
    printf '%s %s %s\n' "$tool" "$1" "$RUSTC_BOOTSTRAP" >> "$VALIDATION_TRACE.bootstrap"
fi
if [[ "${VALIDATION_FAIL:-}" == "$tool" || "${VALIDATION_FAIL:-}" == "$tool:${1:-}" ]]; then
    exit 37
fi
"#,
            );
        }
        Self { root }
    }

    pub fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(repository())
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.root.path().join("bin").display(),
                    std::env::var("PATH").expect("PATH")
                ),
            )
            .env("VALIDATION_TRACE", self.root.path().join("trace"))
            .env("VALIDATION_RUSTDOC_FLAGS", self.root.path().join("rustdoc"))
            .env_remove("KIDOBO_TEST_BINARY")
            .env_remove("RUSTC_BOOTSTRAP")
            .env_remove("VALIDATION_FAIL");
        for tool in ["DENY", "AUDIT", "LLVM_COV", "UDEPS", "COOLDOWN"] {
            command.env_remove(format!("CARGO_{tool}_VERSION"));
        }
        command
    }

    pub fn recipe(&self, name: &str) -> Output {
        self.command("just")
            .arg(name)
            .output()
            .expect("run actual Just recipe with fake tools")
    }

    pub fn text(&self, name: &str) -> String {
        let path = self.root.path().join(name);
        if !path.exists() {
            return String::new();
        }
        let file = fs::File::open(path).expect("open fixture log");
        assert!(file.metadata().unwrap().len() <= 128 * 1024);
        let mut text = String::new();
        file.take(128 * 1024)
            .read_to_string(&mut text)
            .expect("read bounded fixture log");
        text
    }

    pub fn commands(&self) -> Vec<Vec<String>> {
        self.text("trace")
            .lines()
            .map(|line| line.split('\t').map(str::to_owned).collect())
            .collect()
    }
}

pub fn invocation<'a>(commands: &'a [Vec<String>], tool: &str, action: &str) -> &'a [String] {
    commands
        .iter()
        .find(|arguments| arguments[0] == tool && arguments.get(1).is_some_and(|arg| arg == action))
        .expect("expected validation command")
}

pub fn assert_dependency_checks(commands: &[Vec<String>]) {
    assert_eq!(
        invocation(commands, "cargo", "deny"),
        [
            "cargo",
            "deny",
            "--locked",
            "--workspace",
            "check",
            "advisories",
            "bans",
            "licenses",
            "sources"
        ]
    );
    assert_eq!(
        invocation(commands, "python3", "scripts/licenses.py"),
        ["python3", "scripts/licenses.py"]
    );
}
