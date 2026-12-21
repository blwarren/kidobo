#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "support/validation_fixture.rs"]
mod validation_fixture;

use serde_json::Value;
use validation_fixture::{Fixture, assert_dependency_checks, executable, invocation, repository};

const APPLICATION_PACKAGES: [&str; 4] = ["kidobo", "kidobo-adapters", "kidobo-app", "kidobo-core"];
const RELEASE_SHELL_SCRIPTS: &[&str] = &[
    ".githooks/pre-commit",
    ".githooks/pre-push",
    "scripts/lint-shell.sh",
    "scripts/install-tools.sh",
    "scripts/test.sh",
    "scripts/test-targets.sh",
    "scripts/perf/run-benchmarks.sh",
    "scripts/perf/check-regressions.sh",
    "scripts/perf/measure-lookup-rss.sh",
    "scripts/install.sh",
    "scripts/publish-release.sh",
    "scripts/package-release.sh",
    "scripts/verify-release-assets.sh",
    "scripts/check-release-compat.sh",
    "scripts/release-validation.sh",
    "scripts/check-static-elf.sh",
    "scripts/changelog/generate.sh",
];

fn selection(arguments: &[String], flags: &[&str]) -> BTreeSet<String> {
    arguments
        .windows(2)
        .filter(|pair| flags.contains(&pair[0].as_str()))
        .map(|pair| pair[1].clone())
        .collect()
}

fn has(arguments: &[String], value: &str) -> bool {
    arguments.iter().any(|argument| argument == value)
}

fn assert_shellcheck(commands: &[Vec<String>], include_e2e: bool) {
    let shellcheck = invocation(commands, "shellcheck", "--norc");
    for flag in [
        "--enable=check-extra-masked-returns",
        "-x",
        "-a",
        "--source-path=SCRIPTDIR",
    ] {
        assert!(has(shellcheck, flag));
    }
    let mut expected: BTreeSet<_> = RELEASE_SHELL_SCRIPTS.iter().copied().collect();
    if include_e2e {
        expected.extend([
            "scripts/e2e-candidate.sh",
            "scripts/e2e-tmux.sh",
            "scripts/e2e/lifecycle.sh",
            "scripts/e2e/provision.sh",
            "scripts/e2e/bootstrap.sh",
        ]);
    }
    assert_eq!(
        shellcheck
            .iter()
            .map(String::as_str)
            .filter(|arg| arg.starts_with("scripts/") || arg.starts_with(".githooks/"))
            .collect::<BTreeSet<_>>(),
        expected
    );
}

// Exercise the actual validator and Justfile without generating documents in the checkout.
fn prepare_candidate(fixture: &Fixture) {
    let root = fixture.root.path();
    let bin = root.join("bin");
    for tool in [
        "incus",
        "tmux",
        "curl",
        "gpg",
        "qemu-img",
        "genisoimage",
        "mkisofs",
    ] {
        executable(
            &bin.join(tool),
            "#!/bin/bash\nprintf 'FORBIDDEN:%s\\n' \"${0##*/}\" >> \"$VALIDATION_TRACE\"\nexit 98\n",
        );
    }
    fs::create_dir_all(root.join("scripts/changelog")).unwrap();
    for file in [
        "Justfile",
        "scripts/release-validation.sh",
        "scripts/lint-shell.sh",
        "scripts/install-tools.sh",
        "scripts/test-targets.sh",
    ] {
        fs::copy(repository().join(file), root.join(file)).unwrap();
    }
    fs::create_dir(root.join("scripts/perf")).unwrap();
    for directory in ["tests", "benches", "examples"] {
        std::os::unix::fs::symlink(repository().join(directory), root.join(directory)).unwrap();
    }
    for file in RELEASE_SHELL_SCRIPTS {
        if file.starts_with("scripts/") && !root.join(file).exists() {
            executable(&root.join(file), "#!/bin/bash\nexit 0\n");
        }
    }
    executable(&bin.join("git"), "#!/bin/bash\n[[ $1 == diff ]]\n");
    executable(
        &root.join("scripts/check-release-compat.sh"),
        "#!/bin/bash\nprintf 'compat\\t%s\\n' \"$1\" >> \"$VALIDATION_TRACE\"\n",
    );
}

fn scoped_validation(fixture: &Fixture) -> Command {
    prepare_candidate(fixture);
    let mut command = fixture.command("bash");
    command
        .current_dir(fixture.root.path())
        .arg("scripts/release-validation.sh");
    command
}

#[test]
fn standalone_and_publication_checks_share_one_build_in_the_selected_target_directory() {
    for (args, exercise, compat) in [
        (vec!["just", "exercise-release"], true, false),
        (vec!["just", "release-compat"], false, true),
        (vec!["bash", "scripts/release-validation.sh"], true, true),
        (
            vec!["bash", "scripts/release-validation.sh", "--skip-e2e"],
            true,
            true,
        ),
    ] {
        let fixture = Fixture::new();
        prepare_candidate(&fixture);
        let output = fixture
            .command(args[0])
            .args(&args[1..])
            .current_dir(fixture.root.path())
            .env("CARGO_TARGET_DIR", "custom target")
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        let commands = fixture.commands();
        let binary = "custom target/x86_64-unknown-linux-musl/release/kidobo";
        let mut expected = vec!["build"];
        if exercise {
            expected.push("exercise");
        }
        if compat {
            expected.push("compat");
        }
        let actual = commands
            .iter()
            .filter_map(|cmd| match cmd[0].as_str() {
                "cargo" if cmd[1] == "build" => Some("build"),
                gate @ ("exercise" | "compat") => {
                    assert_eq!(cmd[1], binary);
                    Some(gate)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }
}

#[test]
fn launcher_recipes_preserve_arguments_and_default_published_tag() {
    let literal = "foo bar ' \" $(false) *";
    for (args, expected) in [
        (
            vec!["e2e-published"],
            vec!["run", "--published", "--tag", "latest"],
        ),
        (
            vec!["e2e-published", literal, "--distro", literal],
            vec!["run", "--published", "--tag", literal, "--distro", literal],
        ),
        (vec!["e2e-clean", literal], vec!["clean", literal]),
    ] {
        let fixture = Fixture::new();
        let output = fixture.command("just").args(args).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let commands = fixture.commands();
        let arguments = invocation(&commands, "cargo", "run");
        assert_eq!(arguments[6..], expected);
    }
}

struct Inventory {
    tests: BTreeSet<String>,
    roots: BTreeSet<PathBuf>,
    benches: BTreeSet<String>,
    examples: BTreeSet<String>,
}

fn inventory() -> Inventory {
    let output = Command::new(env!("CARGO"))
        .current_dir(repository())
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
            "--locked",
        ])
        .output()
        .expect("read Cargo target inventory without building");
    assert!(output.status.success(), "{output:?}");
    let metadata: Value = serde_json::from_slice(&output.stdout).expect("Cargo metadata JSON");
    let packages = metadata["packages"].as_array().expect("workspace packages");
    let names: BTreeSet<_> = packages
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        APPLICATION_PACKAGES
            .into_iter()
            .chain(["kidobo-e2e"])
            .collect(),
        "classify any new workspace package before changing the scoped release policy"
    );
    let mut inventory = Inventory {
        tests: BTreeSet::new(),
        roots: BTreeSet::new(),
        benches: BTreeSet::new(),
        examples: BTreeSet::new(),
    };
    for package in packages {
        let package_name = package["name"].as_str().unwrap();
        if package_name == "kidobo-e2e" {
            continue;
        }
        for target in package["targets"].as_array().unwrap() {
            let name = target["name"].as_str().unwrap();
            let kinds = target["kind"].as_array().unwrap();
            assert_eq!(kinds.len(), 1, "classify new target kinds explicitly");
            let kind = kinds[0].as_str().unwrap();
            if name.starts_with("e2e_") {
                assert_eq!(package_name, "kidobo");
                assert_eq!(
                    kind, "test",
                    "E2E targets belong in root e2e_* tests or kidobo-e2e"
                );
                continue;
            }
            inventory
                .roots
                .insert(PathBuf::from(target["src_path"].as_str().unwrap()));
            match kind {
                "lib" | "bin" => {}
                "test" | "bench" | "example" => {
                    assert_eq!(
                        package_name, "kidobo",
                        "extend scoped selection for new package targets"
                    );
                    match kind {
                        "test" => &mut inventory.tests,
                        "bench" => &mut inventory.benches,
                        _ => &mut inventory.examples,
                    }
                    .insert(name.to_owned());
                }
                _ => panic!("classify new target kind {kind} in the scoped release policy"),
            }
        }
    }
    inventory
}

#[test]
fn scoped_recipes_select_every_application_target_without_e2e() {
    let inventory = inventory();
    let fixture = Fixture::new();
    let output = scoped_validation(&fixture)
        .arg("--skip-e2e")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let commands = fixture.commands();
    assert_eq!(
        commands
            .iter()
            .filter(|args| args[0] == "cargo" && args[1] == "build")
            .count(),
        1
    );
    for command in &commands {
        assert!(!command[0].starts_with("FORBIDDEN:"));
        assert!(
            !command
                .iter()
                .any(|arg| arg.contains("e2e_") || arg.contains("distro-e2e")),
            "{command:?}"
        );
        for flag in ["--all-targets", "--tests"] {
            assert!(!has(command, flag), "{command:?}");
        }
    }
    let format = invocation(&commands, "rustfmt", "--check");
    assert_eq!(
        selection(format, &["--edition"]),
        BTreeSet::from(["2024".into()])
    );
    let roots = format
        .iter()
        .filter(|arg| Path::new(arg).extension().is_some_and(|ext| ext == "rs"))
        .map(|arg| repository().join(arg))
        .collect();
    assert_eq!(
        inventory.roots, roots,
        "formatter must cover exactly the non-E2E Cargo target roots"
    );
    for action in ["clippy", "llvm-cov", "doc"] {
        let arguments = invocation(&commands, "cargo", action);
        assert!(has(arguments, "--locked"));
        assert_eq!(
            selection(arguments, &["-p", "--package"]),
            APPLICATION_PACKAGES.map(str::to_owned).into()
        );
        assert!(has(arguments, "--all-features"));
        assert!(!has(arguments, "--workspace"));
        assert!(!has(arguments, "kidobo-e2e"));
        if action != "doc" {
            assert!(has(arguments, "--lib"));
            assert!(has(arguments, "--bins"));
            assert_eq!(selection(arguments, &["--test"]), inventory.tests);
        }
    }
    let lint = invocation(&commands, "cargo", "clippy");
    assert_eq!(selection(lint, &["--bench"]), inventory.benches);
    assert_eq!(selection(lint, &["--example"]), inventory.examples);
    assert!(lint.ends_with(&["--".into(), "-D".into(), "warnings".into()]));
    let coverage = invocation(&commands, "cargo", "llvm-cov");
    for threshold in [
        "--fail-under-regions",
        "--fail-under-functions",
        "--fail-under-lines",
    ] {
        assert_eq!(
            selection(coverage, &[threshold]),
            BTreeSet::from(["90".into()])
        );
    }
    assert!(has(invocation(&commands, "cargo", "doc"), "--no-deps"));
    assert_eq!(fixture.text("rustdoc"), "-D warnings\n");
    assert_shellcheck(&commands, false);
    assert_dependency_checks(&commands);
    assert_application_correctness(&commands);
}

fn assert_application_correctness(commands: &[Vec<String>]) {
    assert_eq!(invocation(commands, "cargo", "audit"), ["cargo", "audit"]);
    let tests = invocation(commands, "cargo", "test");
    assert!(has(tests, "--workspace"));
    assert!(has(tests, "--lib"));
    assert_eq!(
        selection(tests, &["--exclude"]),
        BTreeSet::from(["kidobo-e2e".into()])
    );
    let mut expected = inventory().tests;
    for tooling in [
        "architecture",
        "install_script",
        "perf_scripts",
        "release_script",
        "tooling",
    ] {
        assert!(expected.remove(tooling));
    }
    assert_eq!(selection(tests, &["--test"]), expected);
}

#[test]
fn default_tests_include_all_non_e2e_integration_targets_and_doctests() {
    let fixture = Fixture::new();
    let output = fixture.recipe("test");
    assert!(output.status.success(), "{output:?}");
    let commands = fixture.commands();
    assert_eq!(commands.len(), 2);
    for args in &commands {
        assert_eq!(args[..2], ["cargo", "test"]);
        assert!(has(args, "--workspace") && has(args, "--locked"));
        assert_eq!(
            selection(args, &["--exclude"]),
            BTreeSet::from(["kidobo-e2e".into()])
        );
    }
    assert!(has(&commands[0], "--lib") && has(&commands[0], "--bins"));
    assert_eq!(selection(&commands[0], &["--test"]), inventory().tests);
    assert!(has(&commands[1], "--doc"));
}

#[test]
fn ci_and_publication_check_the_same_application_targets() {
    for publish in [false, true] {
        let fixture = Fixture::new();
        let output = if publish {
            scoped_validation(&fixture).output().unwrap()
        } else {
            fixture.recipe("ci")
        };
        assert!(output.status.success(), "{output:?}");
        let commands = fixture.commands();
        assert_dependency_checks(&commands);
        assert_application_correctness(&commands);
        assert!(has(invocation(&commands, "cargo", "fmt"), "--check"));
        assert!(has(invocation(&commands, "cargo", "clippy"), "--workspace"));
        assert_eq!(
            commands
                .iter()
                .filter(|args| args[0] == "cargo" && args[1] == "build")
                .count(),
            usize::from(publish)
        );
    }
}

#[test]
fn scoped_checks_propagate_each_gate_failure_without_later_work() {
    for failure in [
        "rustfmt",
        "cargo:clippy",
        "shellcheck",
        "cargo:deny",
        "python3",
        "cargo:audit",
        "cargo:test",
        "cargo:doc",
        "cargo:build",
    ] {
        let fixture = Fixture::new();
        let output = scoped_validation(&fixture)
            .arg("--skip-e2e")
            .env("VALIDATION_FAIL", failure)
            .output()
            .expect("run failing validation boundary");
        assert!(!output.status.success(), "{failure}: {output:?}");
        let commands = fixture.commands();
        let last = commands.last().expect("failing tool was invoked");
        let expected: Vec<_> = failure.split(':').collect();
        assert_eq!(
            last[..expected.len()],
            expected,
            "work continued after failure"
        );
    }
}

#[test]
fn explicit_e2e_tests_and_other_developer_gates_cover_workspace() {
    let fixture = Fixture::new();
    let output = fixture
        .command("just")
        .args(["test", "--include-e2e"])
        .output()
        .expect("run full workspace tests with fake tools");
    assert!(output.status.success(), "{output:?}");
    for recipe in ["lint", "format-check", "coverage", "rustdoc"] {
        let output = fixture.recipe(recipe);
        assert!(output.status.success(), "{recipe}: {output:?}");
    }
    let commands = fixture.commands();
    assert_eq!(commands.len(), 6);
    for action in ["test", "clippy", "llvm-cov", "doc"] {
        let arguments = invocation(&commands, "cargo", action);
        assert!(has(arguments, "--locked"));
        assert!(has(arguments, "--workspace"));
        assert!(!has(arguments, "--exclude"));
        assert!(!has(arguments, "--test"));
    }
    let lint = invocation(&commands, "cargo", "clippy");
    for flag in ["--locked", "--all-targets", "--all-features"] {
        assert!(has(lint, flag));
    }
    assert!(lint.ends_with(&["--".into(), "-D".into(), "warnings".into()]));
    assert_shellcheck(&commands, true);
    assert_eq!(
        invocation(&commands, "cargo", "fmt"),
        ["cargo", "fmt", "--all", "--check"]
    );
}
