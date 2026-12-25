# Development workflow

Use this guide for implementation, test changes, validation, mutation-result
reviews, and release preparation. [AGENTS.md](../AGENTS.md) contains the
always-applicable safety boundaries and routes other tasks to their relevant
guides. Runtime design and ordering belong in [Architecture](architecture.md);
operator behavior belongs in [Operations](operations.md),
[Configuration](configuration.md), and the [compatibility
contract](compatibility.md).

## Toolchain and validation

Rust 1.100.1 is the workspace minimum and the toolchain for development and
releases. [rust-toolchain.toml](../rust-toolchain.toml) pins it with Clippy,
rustfmt, rust-analyzer, and the `x86_64-unknown-linux-musl` target. `just
build-release` uses Python 3.11+ to read the pin and rustup to resolve its
compiler. It overrides inherited `RUSTUP_TOOLCHAIN` and `RUSTC` for that build
so the runtime matches the reviewed notices.

[Justfile](../Justfile) is the canonical command interface. Do not duplicate its
Cargo commands in new scripts or documentation. See the [command
reference](../scripts/README.md) for prerequisites, available recipes, and
release recovery.

Keep each workflow at two recipe levels or fewer, including calls from scripts.
Use Just dependencies for fixed sequences such as `ci`. Keep conditional work in
one place. The commit hook delegates to `commit-check`, which starts the fast
checks only when needed. The publisher and candidate launcher may call
individual recipes that perform work directly.

Install a C compiler for bundled AWS-LC and Python 3.11 or later for [license
checks](#dependency-licenses) and [mutation reports](#mutation-results). Make
`python3` and ShellCheck (tested with 0.9.0) available on `PATH`. Review the
[release-age policy](dependency-release-age.md) before installing tools. If you
need Just, run `bash scripts/install-tools.sh just` from the checkout root to
install the pinned version. Then run the local checks.

```bash
just setup
just test
just ci
just release-notes-check
```

`just setup` installs cargo-cooldown, cargo-deny, and cargo-audit. Run `git
config --local core.hooksPath .githooks` separately to activate the hooks. Run
`just` to list commands by group.

For coverage, run `just setup coverage` to install cargo-llvm-cov and Rust's
`llvm-tools-preview` component, then run `just coverage`. For unused
dependencies, `just udeps` uses the installed cargo-udeps. Run `just setup
udeps` only if you want to install the repository pin, which can replace an
existing version. Some versions of cargo-udeps embed an older Cargo library and
warn about the `resolver.incompatible-publish-age` key. The audit uses the
locked graph. Use `just update` for dependency resolution.

Run the fixture suite as an unprivileged user. Firewall CLI fixtures use a
temporary lock directory and disable privilege gains before invoking fake
commands. The suite also uses injected runners, temporary storage roots, and
loopback services. Use the separate [E2E guide](e2e.md) for disposable-VM setup;
ordinary local checks do not require running the VM matrix.

Select checks according to the change:

| Change | Required validation before handoff |
| --- | --- |
| Rust, tests, or executable scripts without the broader impacts below | `just check` |
| Runtime behavior, dependencies, toolchain, CI, or release policy | `just ci` |
| Documentation only | Check affected links, anchors, and fenced-code languages; no Rust gate unless executable examples, generated artifacts, or build/release behavior are affected. Use the applicable row above for those impacts. |
| Every repository change | `just release-notes-check`, in addition to the applicable checks above. |

`just check` formats, runs the non-E2E workspace test suite, and lints. `just
ci` checks formatting, lints, dependency policy, advisories, and application
correctness through `just test-app`; it satisfies the Rust gate without
requiring a separate `just check` run. Application tests cover the core,
application, adapter, and CLI libraries plus the explicitly listed CLI
integration targets in `test-app`. Add new application integration targets to
that recipe. Classify new tooling targets in the [target inventory
test](../tests/e2e_release_validation.rs). CI excludes tests of the
installer/uninstaller, release and performance scripts, architecture/package
rules, Git hooks, and E2E infrastructure. For installer or repository-tooling
changes, also run `just test`, which includes documentation tests and all
non-E2E local fixtures. For E2E-system changes, run `just test --include-e2e` to
exercise the complete workspace suite, including the harness units and local E2E
fixtures. This flag does not launch the VM matrix. Plain `just test` excludes
the `kidobo-e2e` package and root `e2e_*` integration targets from compilation
and execution. Regardless of the editing checks above, `just ci` must pass
locally before a push or merge. The pre-commit hook runs `just commit-check`:
staged and working-tree whitespace checks, then `just format-check` and `just
test-fast` when staged Rust sources, Cargo manifests/lockfile, toolchain/Cargo
configuration, or the Justfile change. Documentation-only commits avoid Cargo.
The fast tests cover core, application, and CLI library units; pre-push runs
`just ci`, adding adapter and CLI process tests. Installer and
repository-tooling tests run through `just test` or `just check`; local E2E-tool
tests require `just test --include-e2e`. Hook checks use the working tree, so
review partial staging before committing. Formatting checks never rewrite files.
The publisher suppresses Git hooks only for its own final commit and push after
explicit candidate validation; ordinary pushes still run `just ci`.

Code coverage is advisory during publication. Strict rustdoc, the isolated
release-binary exercise, static compatibility checks, and required targets in
the [Incus distro lifecycle matrix](e2e.md) remain publication gates outside
`just ci`. Ordinary formatting, lint, coverage, and rustdoc include the harness.
Recipes that depend on `test`, including `just check` and `just update`, use its
non-E2E default. The publisher's explicit `--skip-e2e` path has a separate
validation selection; see [publication
commands](../scripts/README.md#publication). Read the [E2E scope
contract](e2e.md#scope-and-non-goals) before changing the runner, fixtures,
provisioning, images, reporting, or release integration.

CI/CD remains local. Dependabot version updates are the sole GitHub-hosted
automation exception; do not add GitHub Actions workflows without explicit
approval. Dependency changes must also follow [release-age
enforcement](dependency-release-age.md); a passing CI run does not verify
publication age.

Report which required gates actually ran, their outcomes, and any skipped gates.
Running individual checks does not establish that the aggregate recipe ran.

### Lint coverage

Every package uses `[lints] workspace = true` to inherit the shared policy in
[Cargo.toml](../Cargo.toml). This covers libraries, the binary, integration
tests, and benchmarks. The policy forbids unsafe code and denies dead code,
`clippy::all`, and uses of `dbg!`, `todo!`, and `unimplemented!`. `just lint`
runs Clippy with the committed lockfile and denies all warnings, including
`clippy::pedantic`. Keep mutations outside debug assertions, handle errors
instead of discarding them with `.ok()`, and return errors to the caller so
cleanup runs before exit.

Use bounded readers for files and HTTP responses. [clippy.toml](../clippy.toml)
disallows `std::fs::read`, `std::fs::read_to_string`, `std::io::read_to_string`,
and whole-response `bytes()` and `text()` calls on both Reqwest response types.

The same recipe runs ShellCheck on the Git hooks and the development,
performance, installation, release, and E2E scripts. It follows sourced helpers
and enables `check-extra-masked-returns` to catch commands whose output is used
after their exit status has been lost. Publication with `--skip-e2e` omits the
E2E launchers and guest scripts.

Library roots retain `missing_docs` and conditional production restrictions in
`cfg_attr(not(test), deny(...))`. Tests and benchmarks may use assertions,
`expect`, and diagnostic output. Use function-local lint expectations with a
reason (`#[expect(lint, reason = "...")]`) so obsolete exceptions produce
warnings. A cohesive scenario or embedded shell fixture can justify a length
exception; avoid extracting helpers solely to meet a line limit.

## Dependency licenses

`just deny` checks the locked workspace, including all features, build
dependencies and dev dependencies, for x86-64 and AArch64 Linux with GNU libc
and musl. This includes `kidobo-e2e` even when publication skips the VM matrix.
Dependencies used only on other platforms, such as WebAssembly, are outside this
check.

[Cargo-deny](https://embarkstudios.github.io/cargo-deny/checks/licenses/index.html)
uses the six licenses in [deny.toml](../deny.toml). An SPDX `OR` needs one
allowed choice. An `AND` requires every component. Keep the allowlist unchanged
during updates. Local exception files, including those in parent directories,
private crate exclusions and inline license overrides block validation.

### AWS-LC review

[Cargo configuration](../.cargo/config.toml) selects bundled AWS-LC on all four
targets. Unset `AWS_LC_SYS_SYSTEM_DIR` and target-specific variants if the build
reports a conflict. Review the actual crate contents because SPDX metadata can
omit bundled terms.

- [AWS-LC's relicensing change](https://github.com/aws/aws-lc/pull/3091) and the
  [bundled revision's
  license](https://github.com/aws/aws-lc/blob/cd481c207e38f06aeb5766f4a1cdfce10a4c0af8/LICENSE)
  identify OpenSSL-derived code, including files with SSLeay copyright, as
  Apache-2.0. Preserve the attribution. Reject a return to the legacy OpenSSL or
  SSLeay terms.
- Use BSD-3-Clause for Jitter Entropy and Apache-2.0 where offered for
  s2n-bignum. Accept only the documented public-domain CC0 contributions to
  Keccak and AES in this bundle. Neither CC0 nor MIT-0 is a general Cargo
  allowance.

### Reviewing updates

1. Follow the [release-age policy](dependency-release-age.md). `just update`
   runs `just licenses-refresh` before `just deny` and `just test`. Review the
   lockfile diff. Use `cargo metadata --locked --format-version 1` to locate the
   exact crate directories and compare upstream source, notices and copyright
   headers, including bundled native code.
2. For added, changed or removed AWS-LC license or notice files, stop until the
   terms have been explicitly reviewed. Verify each affected file with
   `sha256sum` and manually update
   [licenses/aws-lc.toml](../licenses/aws-lc.toml) only after approval.
   Refreshing notices cannot approve new AWS-LC hashes.
3. If the refresh failed or you changed dependencies outside `just update`,
   resolve any missing or ambiguous license texts, then run `just
   licenses-refresh`, `just deny` and `just test`.
4. Review the diff of [THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt), run
   `just ci` and check in the reviewed notices alongside the dependency changes.

The release inventory follows the binary's normal Cargo dependencies for
`x86_64-unknown-linux-musl`, excluding build tools, proc macros and dev
dependencies. It preserves additional attributions such as the Unicode data in
`regex-syntax`. The notice generator reads TOML and runtime text as UTF-8 in
every locale. Review [runtime notices](../licenses/runtime.txt) when changing
the pinned toolchain, target or linker. These cover the Rust sysroot, musl, LLVM
libunwind and [compiler-rt startup
objects](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/builtins/crtbegin.c).
File discovery and hashes cannot detect every condition embedded in source code.

Run `pytest -q scripts/test_licenses.py` when changing this policy or the notice
generator. For [performance tooling](../scripts/README.md#performance-checks),
run `pytest -q scripts/perf/test_measure.py` to verify the comparison rules.
Only the Python test modules require pytest. Normal checks use the Python
standard library.

## Safety-critical regressions

For changes to interval math, safelist subtraction, collapse, lookup, or
safety-critical runtime logic, identify plausible incorrect implementations that
existing tests might accept. This applies to bug fixes and refactors as well as
new behavior. Add the smallest observable regression case for each relevant gap.
Additional cases are unnecessary when existing tests already reject the
plausible regressions; unchanged public behavior alone is not an exemption.

Preserve coverage of these contracts:

| Area | Failure modes to consider |
| --- | --- |
| Collapse, safelist subtraction, and minimal CIDR regeneration | Ignoring later safelist entries, off-by-one carving, subset/supernet assumptions, order dependence, unsorted inputs, and adjacency errors. |
| IPv4 and IPv6 | Cross-family leakage and mutating one family before validating both enabled-family capacities. |
| 6to4 policy | Check that IPv4 bans and exemptions leave IPv6 unchanged by default, including an explicit `2002::/16` ban. With mapping enabled, check both ends of a mapped range and adjacent sites, IPv4 exemptions overriding independent IPv6 bans, one-way mapping, and IPv6 capacity after mapping. |
| Ipset replacement | Name/suffix limits, restore and swap constraints, and best-effort temporary-set destruction. |
| Native nftables updates and backend switches | Reject unrecognized tables and stale batches, preserve rule counters on routine refills, and keep previous enforcement until all enabled families verify on the new backend. |
| Firewall activation and cleanup | Fail-open replacement windows, incorrect chain/rule/jump counts or order, partial failures, repeated cleanup, and incomplete-cleanup exit behavior. |
| Paths and lookup | Relocation semantics, offline source boundaries, matching, and deterministic results. |

Use injected ports/runners, fake binaries, and temporary roots for side effects,
following the [command extension recipe](architecture.md#adding-a-command).
Operator commands in the documentation are not development-host test
instructions. Never exercise the live host's firewall or systemd; live
validation requires explicit direction and a disposable environment.

## Mutation results

Mutation execution belongs to the user. Review their reports only after the
unmutated baseline passes reliably. Prioritize `missed` and `timeout`;
`unviable` is inconclusive unless it reveals dead, over-constrained, or
confusing code. Review the [mutation exclusion guidance](mutation-triage.md) and
inspect [.cargo/mutants.toml](../.cargo/mutants.toml) when reviewing exclusions.

Use `just mutants --workspace` for the nightly workflow. This exact invocation
runs each mutation against its own package, including the local E2E harness
tests. It then checks survivors from the core, application and adapter libraries
against all four application packages, including the CLI integration tests. Each
pass runs its own baseline. Neither pass launches VMs. Other invocations,
including filtered or sharded runs, pass arguments directly to cargo-mutants and
produce a single report.

Start with `mutants.out/summary.json` and `mutants.out/confirmed-missed.txt`
under `CARGO_MUTANTS_OUTPUT` (defaulting to the checkout root). The summary
counts each mutation once, replacing library misses with their confirmation
outcomes. The original reports remain in `mutants.out/` and
`mutants.out/confirmation/mutants.out/`. The latter exists only when
confirmation is needed. The selection preview can include extra struct-field
deletions. These are listed separately and retain their first-pass results.

Exit 3 means at least one timeout, 2 means surviving mutations without timeouts
and 0 means neither. Exit 1 indicates an incomplete evaluation, such as a failed
baseline or unreliable test launch. Inspect the error and raw logs before
retrying. When confirmation is required, wait for the summary before
interpreting the results. Test the reporting workflow independently with `pytest
-q scripts/test_mutants.py`, which uses a fake Cargo executable.

For each relevant result, identify the changed contract and classify the cause:
weak assertions, missing boundary/error coverage, overly broad mocks,
redundant/unreachable code, or equivalent behavior. Focus on firewall safety,
configuration, locks, sources, cache fallback, CIDR computation, family
separation, lookup, cleanup, exit meanings, and deterministic operator output.
Boundary, Boolean, constant, parsing, ordering, `Result`, and
removed-side-effect mutations deserve scrutiny when they affect those contracts.

Improve behavioral coverage for meaningful gaps. Use a higher-level or
fixture-based test when a unit test would be artificial; state an unverified
path when only manual validation is practical. Simplify demonstrated redundant
or unreachable code within the authorized scope instead of adding tests that
exist only to increase the mutation score.

Equivalent behavior, generated/mechanical code, unreachable states,
performance-only differences, and diagnostics or cosmetic output outside the
stable contract may justify no new test. Record the evidence and rationale for
each ignored or excluded result; do not silently dismiss core gaps or exclude
behavior merely because its current test is difficult.

For timeouts, first check termination, retry, cancellation, and lock-release
risks. Add bounded coverage for real defects. Artificial nontermination may
justify a narrowly scoped `#[mutants::skip]`, `--exclude`, or `--exclude-re`
filter with a documented reason. Agents may use `cargo mutants --list` to
preview filter selection; this enumerates mutants without running mutation tests
and does not prove they are caught. User-run mutations must also use fake side
effects or a disposable environment.

## Release notes and publication

Update [release-notes/unreleased.md](../release-notes/unreleased.md) only for
user-visible production impact. Internal testing, instruction, and documentation
maintenance alone do not need release notes. [CHANGELOG.md](../CHANGELOG.md) is
generated and must not be hand-edited.

Group release-note entries under appropriate `###` headings: `Added`, `Changed`,
`Deprecated`, `Removed`, `Fixed`, or `Security`. Include only categories with
entries, and classify each entry by its user-visible impact.

After every repository change, run `just release-notes-check`. It normalizes
`release-notes/*`, regenerates `CHANGELOG.md`, then checks those paths for
unstaged differences against the Git index. A failure can reflect pre-existing
unstaged edits as well as new generator rewrites. Inspect the diff, retain
intended note edits and generated changes, and rerun after those changes are
staged. Report whether this invocation changed file contents separately from its
exit status.

Do not bump versions or create tags unless explicitly requested. When requested,
keep `Cargo.toml`, `Cargo.lock`, README install examples, and tag-named release
notes aligned.

Publication is a separate, explicitly requested operation. Authenticate GitHub
CLI with `gh auth login`, then run `just publish-release minor` for a minor
release. You can also use `patch`, `major`, or an explicit version such as
`X.Y.Z`. Start from a clean checkout with all intended release changes on local
`main`. The publisher selects local `main` as its source even when invoked from
another branch. It prepares and validates a candidate in a temporary worktree,
asks for confirmation, pushes the release commit and tag atomically, verifies
uploaded assets, and publishes the release. Every attempt runs its selected
gates; prior validation does not qualify a new attempt. See [publication
commands](../scripts/README.md#publication) for prerequisites, retained
application gates with `--skip-e2e`, and recovery before or after refs are
pushed. The [E2E guide](e2e.md) owns matrix coverage, image updates, and
retained VM evidence.

## Maintaining documentation

Write for operators first, then contributors. Keep installation and a short
working example in the README, operator tasks in Operations, accepted settings
in Configuration, and implementation and validation guidance in the developer
guides. Link to the authoritative procedure instead of repeating it across
several documents.

Document current behavior, decisions readers need to make, and recovery steps.
Keep task journals, individual test-run transcripts, scores, and one-time
dependency checks in change reviews or run artifacts. Retain enduring rationale
beside the procedure it explains; release notes record user-visible changes by
version. Check examples against the implementation and update links when moving
sections.

Keep human command output focused on results and necessary actions. Put general
limitations and interpretation guidance in Operations, avoid repeating facts,
and reserve warnings for conditions encountered by the current run. Format
counted nouns as singular for one and plural otherwise; never use parenthetical
plurals such as `entry(ies)` in application output or help.
