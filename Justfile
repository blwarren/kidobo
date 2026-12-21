# Show available development recipes.
default:
    @just --list

# Update dependencies with the cooldown, refresh notices, check policy, and test.
update: _install-cooldown && licenses-refresh deny test
    @cargo cooldown update --verbose

# Build the release binary.
build-release:
    @channel="$(python3 -c 'import tomllib; print(tomllib.load(open("rust-toolchain.toml", "rb"))["toolchain"]["channel"])')" && \
        compiler="$(rustup which --toolchain "$channel" rustc)" && \
        env RUSTUP_TOOLCHAIN="$channel" RUSTC="$compiler" \
        CC_x86_64_unknown_linux_musl=musl-gcc CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc cargo build --release --locked --package kidobo --bin kidobo --target x86_64-unknown-linux-musl

# Lint the Rust workspace and the installer and release scripts.
lint:
    @cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
    @bash ./scripts/lint-shell.sh

# Run non-E2E tests and doctests; add --include-e2e for E2E-system tests.
[positional-arguments]
test *args:
    @bash ./scripts/test.sh "$@"

# Run application correctness tests, excluding repository tooling and installation.
test-app:
    @cargo test --workspace --exclude kidobo-e2e --locked --quiet --lib \
        --test cli_runtime --test configuration_cli --test doctor_command \
        --test error_contracts --test inspection_cli --test mutation_cli \
        --test preview_cli --test setup_cli --test terminal_cli

# Format Rust sources.
format:
    @cargo fmt --all

# Check formatting without modifying sources.
format-check:
    @cargo fmt --all --check

# Run the fast domain, application, and CLI unit tests.
test-fast:
    @cargo test --locked --quiet -p kidobo-core -p kidobo-app -p kidobo --lib

# Check staged and unstaged whitespace, then run fast checks for staged Rust changes.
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

# Check workspace dependencies, reviewed AWS-LC licenses and release notices.
deny:
    @cargo deny --locked --workspace check advisories bans licenses sources
    @python3 scripts/licenses.py

# Refresh release notices for review without approving AWS-LC license changes.
licenses-refresh:
    @cargo deny --locked --workspace check licenses
    @python3 scripts/licenses.py --refresh

# Run cargo-audit.
audit:
    @cargo audit

# Audit dependency usage with the pinned compiler. Only udeps needs -Z binary-dep-depinfo.
udeps:
    @cargo install --locked cargo-udeps --version "${CARGO_UDEPS_VERSION:-0.1.60}"
    @env RUSTC_BOOTSTRAP=1 cargo udeps --locked --workspace --all-targets --all-features

# Format, test, and lint local changes.
check: format test lint

# Exercise the locally built release binary with isolated runtime fixtures.
exercise-release: build-release
    @env KIDOBO_TEST_BINARY="${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/kidobo" cargo test --locked --test cli_runtime sync_remote_worker_warning_does_not_deadlock -- --exact

# Reject dynamic Linux artifacts and exercise the static binary on supported baselines.
release-compat: build-release
    @./scripts/check-release-compat.sh "${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/kidobo"

# Configure suite-owned Incus infrastructure (requires an installed Incus server).
e2e-setup:
    @cargo run --locked -p kidobo-e2e -- setup

# Report vendor-image updates and new stable distro releases without starting VMs.
e2e-images-check:
    @cargo run --locked -p kidobo-e2e -- images check

# Verify/import vendor images and update their pins for review; optionally select one distro.
[positional-arguments]
e2e-images-refresh *args:
    @cargo run --locked -p kidobo-e2e -- images refresh "$@"

# Test the candidate with iptables and nftables in a detached tmux session.
[positional-arguments]
e2e *args:
    @bash ./scripts/e2e-tmux.sh "$@"

# Test an existing archive or build/package the candidate inside the persistent session.
[positional-arguments]
[private]
_e2e *args:
    @bash ./scripts/e2e-candidate.sh "$@"

# Test required targets against the exact publication archive.
[positional-arguments]
e2e-artifact archive tag:
    @cargo run --locked -p kidobo-e2e -- run --required-only --archive "$1" --tag "$2"

# Exercise genuine GitHub installation of a published release.
e2e-published tag="latest" *args:
    @cargo run --locked -p kidobo-e2e -- run --published --tag "{{ tag }}" {{ args }}

# Delete only the recorded VMs belonging to an E2E run.
e2e-clean run_id:
    @cargo run --locked -p kidobo-e2e -- clean "{{ run_id }}"

# Build workspace documentation with rustdoc warnings denied.
rustdoc:
    @env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps

# Run local CI with application correctness tests.
ci: && lint deny audit test-app
    @just format-check

# Run the stable llvm-cov region, function, and line coverage gates.
coverage:
    @cargo llvm-cov --workspace --all-features --fail-under-regions 90 --fail-under-functions 90 --fail-under-lines 90

# Publisher-only validation scopes; ordinary developer commands remain unchanged.
[private]
_release-ci-without-e2e:
    @bash ./scripts/release-validation.sh ci

[private]
_release-coverage-without-e2e:
    @bash ./scripts/release-validation.sh coverage

[private]
_release-rustdoc-without-e2e:
    @bash ./scripts/release-validation.sh rustdoc

# Run local mutation tests. Agents must not run this recipe.
mutants *args:
    @env CARGO_MUTANTS_JOBS="${CARGO_MUTANTS_JOBS:-4}" cargo mutants -vV {{ args }}

# Validate and publish the next major, minor, or patch release or an explicit version.
[positional-arguments]
publish-release version *args:
    @./scripts/publish-release.sh "$@"

# Normalize release notes, regenerate the changelog, and verify the diff.
release-notes-check:
    #!/usr/bin/env bash
    set -euo pipefail
    ./scripts/changelog/generate.sh
    if ! git diff --quiet -- CHANGELOG.md release-notes; then
      printf '[release-notes] Release notes and/or CHANGELOG.md were rewritten; stage updates and rerun.\n'
      git --no-pager diff -- CHANGELOG.md release-notes
      exit 1
    fi

# Install cargo-deny for CI and release validation.
_install-deny:
    @cargo install --locked cargo-deny --version "${CARGO_DENY_VERSION:-0.19.0}"

# Install cargo-cooldown for guarded dependency updates.
_install-cooldown:
    @cargo install --locked cargo-cooldown --version "${CARGO_COOLDOWN_VERSION:-0.3.4}"

# Install cargo-audit for CI and release validation.
_install-audit:
    @cargo install --locked cargo-audit --version "${CARGO_AUDIT_VERSION:-0.22.1}"

# Install LLVM coverage tools for standalone checks and release validation.
_install-coverage:
    @rustup component add llvm-tools-preview
    @cargo install --locked cargo-llvm-cov --version "${CARGO_LLVM_COV_VERSION:-0.8.4}"
