# Development Commands

`Justfile` is the canonical entrypoint for local validation and publication. Follow the
[development workflow](../docs/development.md) for validation requirements, test strategy, and
release-note handling.

Start with [developer setup](../docs/development.md#toolchain-and-validation) for the toolchain
and pinned validation tools. Use `just --list` to list recipes.

## Structure

- `Justfile`: local validation, release-note, udeps, publication, and mutation-test recipes.
- `cooldown.toml`: fail-closed seven-day minimum publish age for dependency updates.
- `scripts/install.sh`: public install/uninstall flow used by operators.
- `scripts/test.sh`: non-E2E test selection, with `--include-e2e` for the full workspace suite.
- `scripts/licenses.py` verifies the AWS-LC bundle and reproduces release notices.
- `scripts/publish-release.sh`: guarded, transactional release preparation and publication.
- `scripts/release-validation.sh`: internal application-only CI, coverage, and rustdoc selection
  for the publisher's `--skip-e2e` path.
- `scripts/package-release.sh`: shared static archive packaging for candidates and publication.
- `scripts/check-release-compat.sh`: static ELF and Debian/Alpine release compatibility gate.
- `scripts/changelog/*`: release-notes normalization and changelog generation.
- `scripts/perf/*`: paired CLI, disposable VM, Criterion, and lookup RSS benchmarks.
- `.cargo/mutants.toml`: cargo-mutants mutation-testing configuration.

## Common Commands

- `just commit-check` (check staged and unstaged whitespace and run fast Rust checks when staged files affect Rust)
- `just test-fast` (core, application, and CLI unit tests)
- `just test-app` (core, application, adapter, and CLI correctness tests; excludes installation and repository tooling)
- `just test` (non-E2E workspace tests, including documentation, installer, and repository tooling tests)
- `just test --include-e2e` (complete workspace tests, including E2E-system units and local fixtures; no VM matrix)
- `just lint` (locked workspace Clippy and ShellCheck for the installer and release scripts)
- `just check` (rewrite formatting, run non-E2E workspace tests, and lint the full workspace)
- `just ci` (local formatting, lint, dependency-policy, audit, and application correctness test gate)
- `just coverage` (requires 90% each for regions, functions, and lines). Run `just _install-coverage` first.
- `just exercise-release` (release-only build and isolated binary exercise)
- `just release-compat` (release-only static ELF, Debian 11, and Alpine 3.22 gate)
- `just e2e-setup` (configure suite-owned Incus infrastructure; see [distro testing](../docs/e2e.md))
- `just e2e-images-check` (report vendor-image updates and new stable distro releases; no image imports or VMs)
- `just e2e-images-refresh [DISTRO]` (verify/import one or all configured vendor sources and update pins for review; no VMs)
- `just e2e` (test one candidate archive with iptables and nftables on every distro in detached tmux session
  `kidobo-e2e`; attach with `tmux attach -t kidobo-e2e` to watch progress; the session closes
  automatically and saves output and exit status under `target/e2e/launcher-*/`)
- `just e2e --required-only` (build once and test both backends on required targets in the detached session)
- `just e2e --archive ARCHIVE --tag TAG` (run fresh VMs with an [existing archive and its checksum manifest](../docs/e2e.md#run-the-matrix))
- `just e2e-artifact ARCHIVE TAG` (test an existing archive with iptables on every required target)
- `just e2e-published [tag]` (test a published release with iptables; default latest)
- `just e2e-clean RUN_ID` (clean recorded VMs for one run)
- `just rustdoc` (workspace documentation with warnings denied)
- `just update` (apply the cooldown, refresh third-party notices, run `just deny`, then run non-E2E tests)
- `just deny` (check advisories, bans, licenses, sources, AWS-LC and release notices)
- `just licenses-refresh` (regenerate [third-party notices for review](../docs/development.md#dependency-licenses))
- `just udeps` (manual dependency-usage audit, enables unstable dependency tracking only for this command)
- `just release-notes-check` (required after repository changes and during release validation)
- `just publish-release minor` (publish the next minor release with required Incus coverage)
- `just publish-release patch --skip-e2e` (publish the next patch with the [non-E2E gates](#publication))
- `just mutants`
- `just mutants --shard 1/4`

Use `just update` rather than raw `cargo update`; stable Cargo does not enforce
the repository's publish-age policy by itself. Updates required to fix an actual
vulnerability take precedence over the seven-day rule. Document the vulnerability
and the required versions, limit the bypass to those versions, and verify the fix.
See the [dependency release-age guide](../docs/dependency-release-age.md) for the
workflow and exception handling.

## Performance checks

### Compare release binaries

Start on a quiet Linux machine with Python 3.11+, GNU `/usr/bin/time`, and support for
`pidfd_open`. From the checkout root, save the baseline **before** changing the code.
Choose a new run directory and run [benchmark-app.py](perf/benchmark-app.py) as an
**unprivileged user**. Comparing the baseline with itself first helps estimate timing noise.

```bash
run=target/perf/comparison
binary="${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/kidobo"
mkdir -p target/perf && mkdir "$run" &&
  just build-release && cp "$binary" "$run/baseline" &&
  python3 scripts/perf/benchmark-app.py \
    --baseline "$run/baseline" --candidate "$run/baseline" --output "$run/noise"
```

In the same shell, build the candidate with the same toolchain, target, lockfile, and
flags. Record the source revisions, any local changes, build settings, and lockfile
hash alongside the results.

```bash
just build-release && cp "$binary" "$run/candidate" &&
  python3 scripts/perf/benchmark-app.py \
    --baseline "$run/baseline" --candidate "$run/candidate" --output "$run/local"
```

The default local suite covers lookup, sync previews, ban edits and listings, and both
firewall backends. Use `--cases miss dual iptables nftables` for a focused comparison or
`--help` to list cases. Each build gets a temporary `KIDOBO_ROOT`. Full syncs use the
repository's fake firewall commands and need loopback HTTP access. They warm the cache
with HTTP 200 and measure HTTP 304 refreshes. Use the [VM run](#compare-live-firewall-refreshes)
to measure kernel updates.

Both Python runners accept `--frozen PATH` to add the same fixed inputs to their default
workloads. The local `frozen` case runs `sync --dry-run`. Prepare a credential-free directory
containing only these files and keep it unchanged across runs.

- `config.toml` or `config/config.toml` with only the `[safe]` table and its `ips` array.
- `data/blocklist.txt` and one or more `cache/remote/*.iplist` files with validated IP
  addresses or CIDRs, one per line. Omit private comments, URLs, and cache metadata.

### Compare live firewall refreshes

Run [benchmark-firewall.py](perf/benchmark-firewall.py) as root **inside a dedicated
disposable Ubuntu 26.04 KVM guest**. Configure one vCPU, 2 GiB RAM, and no swap. The runner
checks the exact hostname, virtualization type, guest-visible resources, OS, and nftables
1.1.6. The guest also needs iptables, ipset, iproute2, sudo, Python 3.11+, and GNU
`/usr/bin/time`. Copy the script and [measure.py](perf/measure.py) into the same directory
in the guest, along with the two release binaries and optional frozen directory.

```bash
cd /opt/kidobo-perf
python3 benchmark-firewall.py --guest kidobo-perf-vm \
  --baseline ./baseline --candidate ./candidate --frozen ./frozen --output ./results
```

Omit `--frozen` for just the small and large synthetic datasets. Use `--datasets` to
select a subset. For a targeted rerun, add e.g. `--datasets frozen --phases repeat changed --rounds 30`.
Each rerun starts with empty state and includes warm-ups. The `fresh` phase requires `--datasets frozen`.
Missing requested frozen inputs fail the run. Each build and backend
gets private storage and a separate network namespace. First population starts empty
for every pair. Refreshes measure unchanged and alternating local inputs. Frozen feeds
are served over guest loopback with verified HTTP 200 on first population, 304 during
refreshes, and 200 in a separate repeat-download phase using identical payloads.

The runner checks kernel coverage against independently merged inputs for the first and
last round of each phase. A separate diagnostic times the two native `nft --file`
submissions, IPv6 then IPv4. Keep the per-sync logs and diagnostic timings with the
results. Copy the output back to `target/perf/comparison/vm` before deleting the guest.

### Interpret paired results

Use a new `--output` directory for every run. Each runner alternates build order for
10 pairs per case, excluding warm-ups and setup. Compare matching workloads on the
same backend. Incomplete pairs or different result signatures fail the comparison.

`report.md` lists median elapsed time, CPU time, peak RSS, and full-sync stage timings.
Linux command peak RSS includes the largest waited child. It cannot isolate Kidobo's
heap or show simultaneous memory use across processes. Keep `samples.jsonl`,
`environment.json`, and `*-inputs.json` for the raw measurements and hashes.

The slowdown limit is **3% for full syncs** and **5% for other commands**, including
`sync --dry-run`. The report uses a 95% bootstrap interval for the median of paired
elapsed-time changes. A case passes when the upper bound is within the limit. If the
lower bound exceeds it, hold the change and investigate. Otherwise the result is
inconclusive. Both outcomes return a nonzero status. Repeat inconclusive cases with
`--rounds 30` and a new output directory before drawing conclusions.

### Criterion and lookup RSS

Save a Criterion baseline before changing the code, then compare the changed checkout.
Keep `KIDOBO_BENCH_FETCH_REMOTE` unset and use the same `KIDOBO_BENCH_ROOT` for both runs
(default `.local-scenarios/real`) to keep any local feed inputs fixed.

```bash
scripts/perf/run-benchmarks.sh main
# After making the change:
scripts/perf/check-regressions.sh --baseline main --max-slowdown-pct 8
```

The regression checker also runs the lookup RSS/time probe. Run the probe independently
or apply explicit limits during a comparison.

```bash
scripts/perf/measure-lookup-rss.sh
scripts/perf/check-regressions.sh --baseline main --max-rss-kib 20000 --max-elapsed-s 0.10
```

Choose limits for the workload and host. The numbers above are examples. The lookup probe
builds the release binary unless `KIDOBO_PERF_BINARY` selects an existing executable. It uses
a temporary runtime root, performs offline human/TSV lookup, and reports elapsed seconds and
maximum RSS in KiB for each format. `KIDOBO_PERF_BLOCKS` and `KIDOBO_PERF_TARGETS` select dataset
sizes. Optional `KIDOBO_PERF_CPU_CORE` pins the probe to a CPU, and `KIDOBO_PERF_MEM_LIMIT_KIB`
sets its virtual-memory limit. The probe requires `/usr/bin/time`. CPU pinning also needs `taskset`.

Criterion comparisons require Python 3 (standard library only). The scripts respect
`CARGO_TARGET_DIR`. The regression checker removes previous `new` estimates and requires fresh,
parseable results for every saved baseline case. Regenerate baselines in a fresh target directory
when benchmark case names change. Thresholds compare mean point estimates and do not establish
statistical significance. Keep datasets and machine load comparable. Use
`scripts/perf/check-regressions.sh --help` for available thresholds and `--skip-rss-probe`.

## Publication

Authenticate GitHub CLI with `gh auth login` and run the publisher from a clean checkout.
The publisher reads the package version from local `main`, even when invoked from another
branch. If GitHub already has published releases, the most recent one, including a prerelease,
must match that version. The publisher switches to local `main` and requires it to include
the current `origin/main` before preparing the candidate. If local `main` is ahead,
you can push that exact commit during validation. The publisher cancels if
`origin/main` moves to any other commit, including an intermediate one.

| Command | Result from `0.17.2` |
| --- | --- |
| `just publish-release patch` | `0.17.3` |
| `just publish-release minor` | `0.18.0` |
| `just publish-release major` | `1.0.0` |

You can also specify the next version explicitly, with or without a leading `v`, as in
`just publish-release 0.18.0` or `just publish-release v0.18.0-rc.1`.
Keywords increment the numeric version and drop any prerelease suffix. To advance a
prerelease or publish its stable version, specify the full version explicitly.
Append `--skip-e2e` to either form to skip E2E validation.

The publisher requires the pinned deny and audit tools. Code coverage is advisory in both
release modes. If coverage tool installation fails, the publisher warns and skips measurement.
If measurement fails or misses a 90% threshold, it warns and continues.
Publication requires a Linux x86_64 host with ShellCheck and Python 3.11+ on `PATH`.
Release builds require `musl-gcc` and the pinned
`x86_64-unknown-linux-musl` Rust target. The compatibility gate additionally
requires `readelf` and Docker access; it runs only offline Kidobo commands in
the containers and never invokes firewall or systemd operations.
Publication requires host `tar`. By default, it also requires configured Incus VM access and
`genisoimage` or `mkisofs` for agent configuration disks. Required distro lifecycle coverage
must pass against the exact packaged archive before refs are pushed or assets uploaded. See
[host preparation](../docs/e2e.md#host-preparation) for all VM prerequisites and
[coverage and outcomes](../docs/e2e.md#coverage-and-outcomes) for required versus advisory targets.

With `--skip-e2e`, the publisher runs application CI, shared dependency audits and policy
checks, strict application rustdoc, and advisory code coverage on non-E2E code.
It also validates release notes, builds and exercises the static binary, checks
compatibility, packages the archive, requests confirmation, and verifies the source and release
assets. It reports `E2E validation skipped` before validation and at final confirmation.
The [E2E scope contract](../docs/e2e.md#scope-and-non-goals) defines the excluded tools and checks.

Packaging reads the validated candidate binary from `CARGO_TARGET_DIR` when
set, or `target` otherwise. Relative target directories resolve inside the
candidate worktree. Packaging checks the reviewed notices before including them in the
archive. Draft verification compares those bytes with the release tag, including on recovery.
Recovery artifacts are stored under `target/release-artifacts/`
in the original checkout regardless of the build directory.

Every publication attempt reruns its validation gates and builds/packages the candidate. The
publisher checks the validated source tree and artifact hashes again before publishing.
A failure or cancellation before the push is attempted removes
newly created release artifacts but preserves E2E logs and frozen evidence. Retry with the normal
publication command after addressing the failure.

After a failed push response, the publisher reads the remote main, annotated tag, and peeled tag.
An exact match allows publication to continue. If it cannot confirm the refs, the publisher stops
and retains the tag and artifacts. Use the recovery checks below to establish the push outcome.

The publisher reserves `target/release-artifacts/<tag>/` before validation. If another publisher
is using that directory, wait for it to finish. If the directory belongs to an abandoned
pre-push attempt, preserve it by moving it aside before starting again. If
refs were already pushed, use the recovery workflow below instead of retrying publication.

## Release Recovery

The publisher retains the archive, checksum, and release notes under
`target/release-artifacts/<tag>/` when a push was attempted and publication was
not confirmed. From the original checkout root, set `RELEASE_TAG` to the reported
tag and `RELEASE_REPO` to the exact GitHub `OWNER/REPO`. If the publisher printed
no `gh release view` command, obtain the slug from `git config --get remote.origin.url`.
Drop the GitHub URL prefix and any trailing `.git`. Run these blocks in the same
Bash session.

Compare the remote refs at `origin` and every configured push destination. The
annotated tag must match the retained local tag object. The peeled tag and
`refs/heads/main` must match its commit. For an uncertain push, also compare the
IDs with those printed by the publisher. Review any mismatch or missing ref
before proceeding. If remote `main` has since advanced, verify that it contains
the release commit before continuing.

```bash
(
    set -euo pipefail
    tag_ref="refs/tags/${RELEASE_TAG:?set RELEASE_TAG to the reported tag}"
    printf 'Expected tag object and release commit\n'
    git rev-parse --verify "${tag_ref}^{tag}"
    git rev-parse --verify "${tag_ref}^{commit}"
    push_urls="$(git remote get-url --push --all origin)"
    while IFS= read -r destination; do
        git ls-remote --exit-code -- "${destination}" refs/heads/main "${tag_ref}" "${tag_ref}^{}"
    done <<< "origin"$'\n'"${push_urls}"
)
```

Once the remote refs are confirmed, reconcile local `main` from a clean worktree.
This fast-forwards to the release commit if local `main` is behind and stops on
divergence. Resolve a failed fast-forward before continuing with release recovery.

```bash
(
    set -euo pipefail
    release_commit="$(git rev-parse --verify "refs/tags/${RELEASE_TAG:?}^{commit}")"
    worktree_status="$(git status --porcelain)"
    if [[ -n "${worktree_status}" ]]; then
        echo 'Release recovery requires a clean worktree.' >&2
        exit 1
    fi
    git switch main
    git merge --ff-only "${release_commit}"
)
```

```bash
release_artifacts="target/release-artifacts/${RELEASE_TAG:?set RELEASE_TAG to the pushed tag}"
release_archive="kidobo-${RELEASE_TAG}-linux-x86_64.tar.gz"
create_flags=()
publish_flags=()
if [[ "${RELEASE_TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    publish_flags+=(--latest)
else
    create_flags+=(--prerelease)
fi
gh release view "${RELEASE_TAG:?}" --repo "${RELEASE_REPO:?set RELEASE_REPO to the verified OWNER/REPO}" --json url,isDraft
```

If the release is already published and local `main` is reconciled, recovery is
complete. If GitHub confirms that the release is absent, create the draft.
Resolve authentication or network errors before proceeding.

```bash
gh release create "${RELEASE_TAG:?}" \
    "${release_artifacts}/${release_archive}" "${release_artifacts}/SHA256SUMS" \
    --repo "${RELEASE_REPO:?}" --draft --verify-tag --title "${RELEASE_TAG}" \
    --notes-file "${release_artifacts}/release-notes.md" "${create_flags[@]}"
```

If a draft already exists, replace its assets.

```bash
if [[ "$(gh release view "${RELEASE_TAG:?}" --repo "${RELEASE_REPO:?}" --json isDraft --jq .isDraft)" == true ]]; then
    gh release upload "${RELEASE_TAG}" \
        "${release_artifacts}/${release_archive}" "${release_artifacts}/SHA256SUMS" \
        --repo "${RELEASE_REPO}" --clobber
fi
```

After a successful create or upload, run the following block when ready to publish. It downloads
the draft assets into a fresh directory under the retained artifacts and stops on any failed check.

```bash
(
    set -euo pipefail
    [[ "$(gh release view "${RELEASE_TAG:?}" --repo "${RELEASE_REPO:?}" --json isDraft --jq .isDraft)" == true ]]
    release_downloads="$(mktemp -d "${release_artifacts}/downloaded-XXXXXXXX")"
    gh release download "${RELEASE_TAG}" --repo "${RELEASE_REPO}" --dir "${release_downloads}" \
        --pattern "${release_archive}" --pattern SHA256SUMS
    ./scripts/verify-release-assets.sh "${RELEASE_TAG}" "${release_artifacts}/SHA256SUMS" "${release_downloads}"
    gh release edit "${RELEASE_TAG}" --repo "${RELEASE_REPO}" --draft=false "${publish_flags[@]}"
)
```
