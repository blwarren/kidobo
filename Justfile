set default-list

# Install standard tools. Choose coverage or udeps to install either separately.
[group('Development')]
[positional-arguments]
setup *args:
    @bash ./scripts/install-tools.sh setup "$@"

# Format, test, and lint local changes.
[group('Development')]
check: format test lint

# Run local CI with application correctness tests.
[group('Development')]
ci: format-check lint deny audit test-app

# Check staged and unstaged whitespace, then run fast checks for staged Rust changes.
[group('Development')]
commit-check:
    #!/usr/bin/env bash
    set -euo pipefail
    git diff --cached --check
    git diff --check
    # Treat renames as deletion plus addition, including renames away from Rust.
    status=0
    git diff --cached --quiet --no-renames -- '*.rs' Cargo.toml '*/Cargo.toml' Cargo.lock 'rust-toolchain*' '.cargo/*' Justfile || status=$?
    case "$status" in
      0) exit 0 ;;
      1) exec just format-check test-fast ;;
      *) exit "$status" ;;
    esac

# Format Rust sources.
[group('Development')]
format:
    @cargo fmt --all

# Check formatting without modifying sources.
[group('Development')]
format-check:
    @cargo fmt --all --check

# Lint the Rust workspace, hooks, and shell scripts.
[group('Development')]
lint:
    @cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
    @bash ./scripts/lint-shell.sh

# Build workspace documentation with rustdoc warnings denied.
[group('Development')]
rustdoc:
    @env RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps

# Run tests and doctests. Add --include-e2e for local E2E fixtures.
[group('Testing')]
[positional-arguments]
test *args:
    @bash ./scripts/test.sh "$@"

# Run the fast domain, application, and CLI unit tests.
[group('Testing')]
test-fast:
    @cargo test --locked --quiet -p kidobo-core -p kidobo-app -p kidobo --lib

# Run application correctness tests, excluding repository tooling and installation.
[group('Testing')]
test-app:
    @cargo test --workspace --exclude kidobo-e2e --locked --quiet --lib \
        --test cli_runtime --test configuration_cli --test doctor_command \
        --test error_contracts --test inspection_cli --test mutation_cli \
        --test preview_cli --test setup_cli --test terminal_cli

# Update dependencies with the cooldown, refresh notices, check policy, and test.
[group('Dependencies')]
update: && licenses-refresh deny test
    @bash ./scripts/install-tools.sh cooldown
    @cargo cooldown update --verbose

# Check workspace dependencies, reviewed AWS-LC licenses and release notices.
[group('Dependencies')]
deny:
    @command -v cargo-deny >/dev/null || { echo "Missing cargo-deny. Run just setup." >&2; exit 1; }
    @cargo deny --locked --workspace check advisories bans licenses sources
    @python3 scripts/licenses.py

# Check locked dependencies against RustSec advisories.
[group('Dependencies')]
audit:
    @command -v cargo-audit >/dev/null || { echo "Missing cargo-audit. Run just setup." >&2; exit 1; }
    @cargo audit

# Refresh release notices for review without approving AWS-LC license changes.
[group('Dependencies')]
licenses-refresh:
    @command -v cargo-deny >/dev/null || { echo "Missing cargo-deny. Run just setup." >&2; exit 1; }
    @cargo deny --locked --workspace check licenses
    @python3 scripts/licenses.py --refresh

# Require 90% coverage of regions, functions, and lines.
[group('Diagnostics')]
coverage:
    @command -v cargo-llvm-cov >/dev/null || { echo "Missing cargo-llvm-cov. Run just setup coverage." >&2; exit 1; }
    @cargo llvm-cov --locked --workspace --all-features --fail-under-regions 90 --fail-under-functions 90 --fail-under-lines 90

# Check for unused dependencies with the installed cargo-udeps.
[group('Diagnostics')]
udeps:
    @command -v cargo-udeps >/dev/null || { echo "Missing cargo-udeps. Run just setup udeps." >&2; exit 1; }
    @env RUSTC_BOOTSTRAP=1 cargo udeps --locked --workspace --all-targets --all-features

# Run local mutation tests. Use --workspace alone for two passes. Agents must not run this recipe.
[group('Diagnostics')]
[positional-arguments]
mutants *args:
    @env CARGO_MUTANTS_JOBS="${CARGO_MUTANTS_JOBS:-4}" python3 scripts/mutants.py "$@"

# Build the release binary.
[group('Release')]
build-release:
    @channel="$(python3 -c 'import tomllib; print(tomllib.load(open("rust-toolchain.toml", "rb"))["toolchain"]["channel"])')" && \
        compiler="$(rustup which --toolchain "$channel" rustc)" && \
        env RUSTUP_TOOLCHAIN="$channel" RUSTC="$compiler" \
        CC_x86_64_unknown_linux_musl=musl-gcc CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc cargo build --release --locked --package kidobo --bin kidobo --target x86_64-unknown-linux-musl

# Exercise the locally built release binary with isolated runtime fixtures.
[group('Release')]
exercise-release: build-release _exercise-built

_exercise-built:
    @env KIDOBO_TEST_BINARY="${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/kidobo" cargo test --locked --test cli_runtime sync_remote_worker_warning_does_not_deadlock -- --exact

# Reject dynamic Linux artifacts and exercise the static binary on supported baselines.
[group('Release')]
release-compat: build-release _compat-built

_compat-built:
    @./scripts/check-release-compat.sh "${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/kidobo"

# Normalize release notes, regenerate the changelog, and verify the diff.
[group('Release')]
release-notes-check:
    #!/usr/bin/env bash
    set -euo pipefail
    ./scripts/changelog/generate.sh
    if ! git diff --quiet -- CHANGELOG.md release-notes; then
      printf '[release-notes] Release notes and/or CHANGELOG.md were rewritten; stage updates and rerun.\n'
      git --no-pager diff -- CHANGELOG.md release-notes
      exit 1
    fi

# Validate and publish the next major, minor, or patch release or an explicit version.
[group('Release')]
[positional-arguments]
publish-release version *args:
    @./scripts/publish-release.sh "$@"

# Configure suite-owned Incus infrastructure (requires an installed Incus server).
[group('E2E')]
e2e-setup:
    @cargo run --locked -p kidobo-e2e -- setup

# Report vendor-image updates and new stable distro releases without starting VMs.
[group('E2E')]
e2e-images-check:
    @cargo run --locked -p kidobo-e2e -- images check

# Verify and import vendor images and update pins for review.
[group('E2E')]
[positional-arguments]
e2e-images-refresh *args:
    @cargo run --locked -p kidobo-e2e -- images refresh "$@"

# Test the candidate with iptables and nftables in a detached tmux session.
[group('E2E')]
[positional-arguments]
e2e *args:
    @bash ./scripts/e2e-tmux.sh "$@"

# Test required targets against the exact publication archive.
[group('E2E')]
[positional-arguments]
e2e-artifact archive tag:
    @cargo run --locked -p kidobo-e2e -- run --required-only --archive "$1" --tag "$2"

# Test installation from a published GitHub release.
[group('E2E')]
[positional-arguments]
e2e-published tag="latest" *args:
    @cargo run --locked -p kidobo-e2e -- run --published --tag "$@"

# Delete only the recorded VMs belonging to an E2E run.
[group('E2E')]
[positional-arguments]
e2e-clean run_id:
    @cargo run --locked -p kidobo-e2e -- clean "$1"
