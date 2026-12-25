# Distro lifecycle testing

The Incus suite tests the actual Kidobo artifact in disposable QEMU/KVM virtual
machines, including real guest firewall and systemd operations. It supplements
local application tests and static compatibility checks. Publication requires
candidate coverage on every required target before pushing refs or uploading
assets, unless the user explicitly selects `just publish-release X.Y.Z
--skip-e2e`. Published-release smoke testing is separate.

## Scope and non-goals

This section is the authoritative scope contract for E2E work. Read it before
changing the runner, guest scripts, launcher, fixtures, image
acquisition/monitoring, matrix configuration, or release integration.

E2E proves that Kidobo installs, accepts configuration, enforces IPv4/IPv6
policy, runs through systemd and reboot, preserves state through upgrade and
expected failures, flushes its own rules, and uninstalls on the configured
distributions. Supporting work is limited to ordinary guest provisioning,
deterministic fixtures, bounded execution, trustworthy results, useful
diagnostics, and cleanup of suite-owned resources.

Supporting image work is limited to acquiring verified, unmodified vendor disks,
wrapping them in Incus metadata, bootstrapping the Incus agent, and reporting
available image/distro updates. Image pins are reviewed changes. Discovery must
not automatically adopt images, add or retire targets, or change
required/advisory policy. No background monitoring service is permitted.

The publisher's explicit `--skip-e2e` flag excludes all E2E-specific validation:
compilation, formatting, linting, documentation, harness and launcher tests, E2E
integration fixtures, image operations, and VM execution. It requires no
E2E-only tools and performs no E2E cleanup. For the gates that run with this
option, see [publication validation](../scripts/README.md#publication).

Keep future E2E-specific packages and targets outside that skip path. The
harness lives in `kidobo-e2e`, and root-package E2E integration targets must be
named `e2e_*`. Dedicated E2E helpers must not be included by non-E2E fixtures or
traversed by their formatter inputs; only neutral fixture utilities may be
shared. Package and target selection must exclude E2E from compilation, not
merely filter test names or coverage reports. Local tests and publication share
root test discovery in `scripts/test-targets.sh`. Maintain the remaining package
and target selection in `scripts/release-validation.sh` and its inventory tests
when adding either. `just test` excludes E2E-system tests unless explicitly
requested with `just test --include-e2e`, which runs the full workspace suite
without launching the VM matrix.

The harness is not a general VM/image manager, distro-image or bootloader repair
tool, or duplicate of the exhaustive application unit tests. Do not add
orchestration platforms, background services, automatic repair, or fallback
systems to make an environment failure disappear. Report environment failures
separately from application failures; neither justifies weakening assertions.

Kernel compatibility is established by the running kernel's required
capabilities and Kidobo's observed behavior. Kernel freshness, version equality,
and boot-default management are non-goals. A different installed kernel or a
version change across reboot is informational, not a warning or failure. Missing
required modules, unavailable firewall backends, and broken enforcement remain
failures. Do not add kernel selection, boot repair, or fallback to hide those
failures.

For each proposed addition, identify the Kidobo behavior it proves and why
existing coverage is insufficient. New platforms, scenarios, persistent state,
reuse mechanisms, repair/fallback behavior, and release-policy changes require
explicit user scope. Ordinary fixes within the existing contract do not require
renewed permission. Prefer removing unnecessary state and failure paths over
introducing another mechanism around them.

Every selected target gets a fresh VM and repeats OS preparation and application
testing on every run. Repeated work is an accepted cost of a smaller harness.
Incus may cache upstream images normally, including the verified raw vendor
images imported into its suite project; the harness does not publish prepared
images or reuse prior test results. Keep the current matrix and
required/advisory policy unless a change is explicitly requested.

Two existing exceptions are bounded rather than precedents for expansion:

- The recognized Incus agent layout receives a guest-only service drop-in
  restoring its executable's `bin_t` label after vendor setup, allowing the
  configured SELinux-enforcing tests. Its bounded relabel/reboot and enforcement
  checks remain prerequisites; unsupported layouts fail that target rather than
  invoking a new repair path.
- The upgrade fixture recognizes the exact documented Debian 12 failure of
  baseline versions `v0.14.2`/`v0.14.3` with both iptables binaries reporting
  1.8.9/nf_tables and the known incompatible-chain diagnostic. It verifies
  preserved state and exercises the candidate afterward. This baseline recovery
  never exempts a candidate or published target from its assertions.

Agents must not run the VM matrix without an explicit and express user request.
Changes, reviews, documentation, and local fixture validation do not authorize
it. Never exercise the host's live firewall or systemd. Mutation-test execution
also remains the user's responsibility.

## Coverage and outcomes

`just e2e` tests one candidate archive on all eight configured distros with
iptables first, then native nftables. Each backend gets a fresh VM for each
selected distro (16 VM lifecycles by default). Choose either `--distro DISTRO`
or `--required-only` to apply the same filter to both backends. To test one
backend, pass `--firewall-backend iptables` or `--firewall-backend nftables`.

The required distros are Debian 12/13 and Ubuntu 24.04/26.04. Fedora 44/45 and
AlmaLinux 9/10 are advisory. Publication and `just e2e-artifact` run iptables on
the four required distros.

The [launcher log](#run-the-matrix) lists a separate results directory for each
backend. Check the session's saved `exit-status`, then read each backend's
`results.json`.

- To verify every distro you selected, require `status` to be `passed` and
  `all_selected_targets_passed` to be `true`. An advisory-only run can exit zero
  with status `passed` even when its only guest fails. The failed target appears
  in the results and warnings.
- For required release coverage, check `release_gate_passed: true` in the
  candidate iptables report for the archive being released. This requires every
  configured required distro to pass, so a single-distro run cannot satisfy that
  gate.

The [matrix configuration](../config/e2e.toml) records package prerequisites and
target security requirements. `required` defaults to `true`; advisory targets
explicitly set it to `false`. Fedora and AlmaLinux require enforcing SELinux;
other targets retain their image defaults.

A target's environment or application failure allows the other selected distros
to run. If the iptables run finishes with a required-target failure, the
launcher still starts the nftables run. A failure on any required distro makes
the session exit nonzero. Cancellation, shared infrastructure/reporting failure,
or inability to safely release a VM slot stops new work and triggers cleanup.
Required assertions, artifact-integrity checks, saving authoritative
transcripts/results, evidence-archive finalization, and cleanup are mandatory.
Failures in these boundaries cannot qualify a run. Supplemental diagnostic
failures are warnings; they neither erase application failures nor prevent an
otherwise valid target from passing.

## Host preparation

Use an x86-64 Linux host with usable `/dev/kvm` and an installed, running Incus
server with VM support. Follow the official [Incus installation
guide](https://linuxcontainers.org/incus/docs/main/installing/) and arrange
local daemon access. Setup does not install host packages, change user groups,
or initialize unrelated resources. Building and packaging a candidate requires
the [pinned Rust toolchain and target](development.md#toolchain-and-validation),
`rustup`, Python 3.11+, `musl-gcc`, `readelf`, and `just`. Install host `tar`,
plus `genisoimage` or `mkisofs` for the [agent configuration
disk](https://linuxcontainers.org/incus/docs/main/reference/devices_disk/#types-of-disk-devices).
Diagnostic capture uses GNU coreutils `head` and `stdbuf`. Candidate launcher
use requires `tmux`. Image discovery uses `curl`. Vendor targets require `gpg`
even with a cached image, and fresh vendor disk imports require `qemu-img`. The
suite never installs these host tools automatically.

Candidate runs require host HTTPS access to the GitHub releases API, raw
installer source, and release assets. Before starting VMs, the coordinator
selects an earlier stable release and downloads its installer, checksum
manifest, and archive for upgrade testing. Supplying a local candidate archive
still requires these baseline downloads.

After joining `incus-admin`, start a fresh login session. In an existing
terminal, a command can use the new group membership with:

```bash
sg incus-admin -c 'just e2e-setup'
sg incus-admin -c 'just e2e --distro debian-13'
```

Use active group membership for every suite command. The suite creates its own
resources; `incus admin init` is not a prerequisite.

```bash
just e2e-setup
```

Setup owns project/profile `kidobo-e2e`, bridge `kidoboe2e0`, and
directory-backed storage pool `kidobo-e2e`. Conflicting resources fail setup;
rerunning setup restores missing owned devices and applies changed resource
settings. The default `max_parallel_vms = 2` permits two running VMs, each with
2 vCPUs, 4 GiB memory, and a 30 GiB virtual disk; set it to `1` for diagnosis.
Preflight reserves 1 GiB of host memory, reduces concurrency when needed, and
refuses to start if one guest cannot fit. A coordinator lock prevents competing
operations from exceeding limits. Allow disk space for upstream images,
disposable guests, candidate artifacts, and retained logs.

Before a run, ownership-checked recovery removes abandoned suite-owned VMs with
valid run names and absent owner PIDs. Foreign guests, malformed names, and
existing owner PIDs block recovery with a named diagnostic. Explicitly retained
guests remain protected and are stopped if necessary.

## Image sources and reviewed updates

Debian and Ubuntu retain their configured Incus aliases. Fedora and AlmaLinux
use the exact vendor cloud images pinned in [the image
manifest](../config/e2e-images.toml). Each target in the matrix has either
`image` or `vendor_image`, never both. Vendor pins record the download URL,
SHA-256, architecture, publication date, signing identity, and deterministic
Incus fingerprint.

The runner verifies the vendor-signed checksum for each target. When the pinned
fingerprint is absent locally, it downloads the pinned disk, verifies its hash
and qcow2 format, and imports it with deterministic metadata. The vendor disk is
not mounted, converted, provisioned, or repaired during import. A missing or
invalid artifact fails that target; the runner does not substitute another
image. Completed imports remain in Incus for reuse as source images. Every
target still creates a fresh VM and repeats all provisioning.

```bash
just e2e-images-check
just e2e-images-refresh
just e2e-images-refresh almalinux-10
```

`e2e-images-check` reports newer vendor builds and stable distro releases
without downloading disks, importing images, editing pins, or starting VMs. It
exits successfully when discovery completes, even if updates are available;
incomplete discovery returns nonzero. Every E2E run also performs this check for
all four distro families, including filtered and required-only runs. Startup
discovery has a 30-second total budget. Unavailable or unrecognized metadata
produces an “update status unknown” warning, not a qualification failure.
Results are visible in progress output and retained evidence. No checks happen
while E2E is idle.

`e2e-images-refresh` processes one configured vendor target, or all configured
vendor targets when omitted. It verifies vendor-signed checksums with explicitly
trusted signing fingerprints in an isolated keyring, verifies disk hashes and
format, generates metadata, and imports the source images. Verified images can
be pinned as soon as they are published. Refresh requires the disk's
`Last-Modified` time and records the later of that time and the checksum
signature time. A future publication timestamp blocks the refresh. Signing-key
changes require review. Unsupported architectures and qcow2 backing files are
rejected. The manifest changes atomically only after all requested processing
succeeds; failed processing leaves existing pins and pre-existing images intact.
No VM is started.

Review the resulting diff, obtain explicitly authorized fresh lifecycle
acceptance for the affected targets, and then commit the reviewed pins. Source
verification or a successful environment probe is not application acceptance.
Run evidence records the exact source hash and Incus fingerprint independently
of bootstrap and application outcomes.

Discovery uses Fedora's release catalogue and official Cloud checksum listings,
AlmaLinux's official release directories and GenericCloud checksums, Debian's
stable Release metadata, and Ubuntu's LTS release feed. Development releases,
betas, release candidates, and alternate architectures are excluded. New major
versions are coverage proposals only: adding or retiring targets, changing
Ubuntu's LTS policy, or changing required/advisory status requires explicit
approval. Debian and Ubuntu continue resolving their existing Incus sources
normally.

## Guest preparation

The coordinator groups targets into batches using the VM limit set by preflight.
Each worker takes its target through creation, provisioning, environment
validation, application tests, diagnostics, and cleanup. A target starts
application tests as soon as its own preparation finishes. The next batch starts
after all workers in the current batch finish. Preparation resolves an upstream
image fingerprint, installs packaged prerequisites, updates within the pinned
distro release, and reboots using the distro's boot defaults. Ordinary
package-manager boot hooks remain in effect. The harness does not select a
kernel or generate initramfs files.

Before installation, both lanes require network readiness, the requested SELinux
mode, and a guest free of pre-existing Kidobo state. The iptables lane loads
`ip_set`, `xt_set`, and `ip_set_hash_net`. The native nftables lane checks IPv4
and IPv6 kernel support for nftables rules with conntrack. The harness records
running kernel versions before and after preparation and after application
reboot, along with package inventories.

The [matrix package list](../config/e2e.toml) determines the variant for the
iptables lane. Debian and Ubuntu request `iptables` and use the distribution
default. Fedora 44/45 and AlmaLinux 9 request both `iptables-legacy` and
`iptables-nft`. Listing `iptables-legacy` selects legacy coverage. AlmaLinux 10
requests `iptables-nft` alone.

In the native lane, every guest uses nft-backed iptables for migration. This
keeps the unrelated test rules out of the legacy filter tables so native-only
uninstall can inspect the firewall with iptables tools hidden.

After the OS upgrade, preparation selects registered alternatives only when
needed. After reboot it verifies both families independently through
noninteractive sudo. A legacy alias requires the corresponding `-nft` tool. An
nft-backed alias requires the `-legacy` tool if that family has a legacy
`filter` table. Such a table prevents native-only testing and fails native
preparation. The harness leaves existing rules intact. For selection or probe
failures, check the guest transcript. Successful preparation records
`iptables_requested`, `iptables_backend`, and `ip6tables_backend` in the target
results.

Vendor guests receive the agent and cloud-init configuration disks before first
boot. Cloud-init installs the Incus-provided agent and the bounded SELinux label
accommodation. Preparation waits for cloud-init completion and a successful
bootstrap status. The identified Fedora hostname-setting warnings remain visible
but do not fail a completed bootstrap; unexpected cloud-init errors, missing
completion, or failed bootstrap prevent application admission.

After the application reboot, the harness checks that the timer is still enabled
and waits up to 180 seconds for an active timer and a successful sync service
run. It then verifies restored sets and IPv4/IPv6 traffic enforcement. This
check relies on Kidobo's boot behavior without preloading modules, and the
requested SELinux state must persist.

AlmaLinux enables EPEL/CRB. To prepare enforcing mode on Fedora and AlmaLinux,
the harness uses `grubby` to adjust SELinux kernel arguments in the guest's boot
entries. It observes relabel completion across boot identities and requires both
a saved successful enforcement result and an observed enforcing state within the
readiness deadline. The detached enforcement helper writes output to the system
journal. A failed helper unit fails the check immediately. Missing packages,
failed boot, unusable modules, unsupported agent layouts, or incorrect security
state fail the target. The harness does not build replacement dependencies,
repair the bootloader, or select a fallback environment.

A responsive Incus agent does not establish network connectivity. Guests need an
IPv4 lease and default route, bridge DHCP/DNS, and outbound HTTP/HTTPS for
packages and release downloads. Other host firewall or Docker rules can
interfere. Consult the official [Incus firewall
guide](https://linuxcontainers.org/incus/docs/main/howto/network_bridge_firewalld/)
for operator-controlled remedies; the suite never rewrites unrelated host
networking. Read-only inspection commands are:

```bash
incus --project default network show kidoboe2e0
incus --project default network list-leases kidoboe2e0
```

## Run the matrix

`just e2e` starts the build and matrix in a detached `kidobo-e2e` tmux session.
A successful launcher exit means only that the session started. The session
survives SSH disconnects and shows target/stage progress, heartbeats, failures,
and final outcomes. Watch it with:

```bash
tmux attach -t kidobo-e2e
```

Detach with **Ctrl+b**, then **d**. The session closes automatically on
completion and saves `output.log` and `exit-status` under the printed
`target/e2e/launcher-*/` directory, including build failures before matrix
reporting starts. `KIDOBO_E2E_RESULTS_DIR` also controls this output. Active
sessions prevent competing candidate runs; dead older sessions are archived and
removed automatically. Killing an active session requests interruption. Artifact
and published-release commands run in the foreground.

```bash
just e2e
just e2e --required-only
just e2e --distro debian-12 --keep-failed
just e2e --archive "${RELEASE_ARCHIVE:?set RELEASE_ARCHIVE}" --tag "${RELEASE_TAG:?set RELEASE_TAG}"
just e2e --firewall-backend nftables --archive "${RELEASE_ARCHIVE:?set RELEASE_ARCHIVE}" --tag "${RELEASE_TAG:?set RELEASE_TAG}"
just e2e-published
just e2e-published "${RELEASE_TAG:?set RELEASE_TAG}" --distro debian-12
just e2e-artifact "${RELEASE_ARCHIVE:?set RELEASE_ARCHIVE}" "${RELEASE_TAG:?set RELEASE_TAG}"
```

By default, candidate testing builds the static release binary from the current
working tree, including uncommitted changes, and uses the publication packager
to create an archive in a unique directory under `target/e2e-candidate/<tag>/`.
The tag comes from the binary's `--version`. The launcher does not check out
that Git tag.

Supplying `--archive ARCHIVE` (or `--archive=ARCHIVE`) and `--tag TAG` avoids
rebuilding but still runs every selected target from scratch. `just e2e-artifact
ARCHIVE TAG` selects all required targets. For both commands, keep
`kidobo-<tag>-linux-x86_64.tar.gz` and `SHA256SUMS` in the same directory. Use
the full tag including its leading `v`. The checksum file must contain exactly
one entry for that filename.

Each candidate guest serves the frozen archive through a local HTTP fixture and
uses the real installer, including checksum verification, extraction, and
replacement. `KIDOBO_RELEASE_BASE_URL` selects this fixture directory and
requires an explicit installer `--version`. Ordinary installation uses GitHub.

The candidate lane covers initialization, configuration preservation, offline
inspection, IPv4/IPv6 blocked and allowed traffic, safelists, source edits,
systemd/timers, reboot recovery, failure preservation, upgrade, flush, and
uninstall. Network namespaces and deterministic HTTP/IRR fixtures live inside
guests. ASN checks execute packaged `bgpq4` against the local fixture. External
IRR availability is outside the gate. Both lanes use the variants selected
during [guest preparation](#guest-preparation). The native lane also provisions
the distro's `nftables` package, validates native IPv4 and IPv6 kernel support,
and runs sync, inspection and uninstall with iptables tools absent from the
application command path. It exercises reply-only behavior on open TCP sessions
and verifies candidate migration to nftables and back through live rules, set
membership, packet counters, and preserved saved bans. The native refresh check
widens and narrows an HTTP-fed prefix in each family and verifies the
corresponding change in traffic. It captures the IPv4 transactions Kidobo
applies during a table rebuild and an in-place refresh. Replaying those stale
transactions with and without `--check` must preserve the installed enforcement
and fail at the transaction guard. Routine refreshes must retain the set and
rule handles and their packet counters.

Blocked traffic requires both a DROP-rule packet-counter increase and working
allowed control traffic. Paired IPv4/IPv6 probes run concurrently with
one-second blocked-connect deadlines. The expected-check manifest rejects
missing, duplicate, unsuccessful, unstarted, or unexpected assertions; process
exit status alone cannot establish success.

The published lane uses iptables. It resolves `latest` once and downloads the
release archive and checksums from GitHub. The installer and lifecycle scripts
come from the current checkout. The lane provisions fresh guests and tests
initialization, configuration, doctor, synchronization, flush, and uninstall
independently of publication. Post-install reboot and upgrade coverage require
the candidate lane.

## Diagnose and clean up

Results live under `target/e2e/<run-id>/`. For standalone commands,
`KIDOBO_E2E_RESULTS_DIR` selects another root. Publication uses `target/e2e` in
the original checkout so evidence survives temporary-worktree removal. Start
with `summary.txt`, then follow the target-specific paths and line references:

| Path | Contents |
| --- | --- |
| `summary.txt` | Run identity, coverage, per-target outcomes, and diagnostic warnings |
| `transcript.log` | Coordinator progress and outcomes |
| `results.json` | Aggregate structured results |
| `targets/<distro>/transcript.log` | Full command, stdout/stderr, exit status, and assertion evidence for that target |
| `targets/<distro>/results.json` | Target-local commands, checks, and stages |
| `evidence.tar.gz` | Frozen inputs and available supplemental diagnostics |
| `ownership.json` | Ownership records for safe cleanup |

Each command can contribute up to 16 MiB of raw output per stream. Exceeding
either limit fails the command and retains the captured prefix in the
transcript. Byte counts record the bytes observed before capture stopped.

Command/check identifiers and transcript line numbers are local to each target.
Concurrent output is not merged into one global command history. Full logs
remain directly accessible after archive finalization. For detailed live output,
tail the selected target's log:

```bash
run_dir=target/e2e/RUN_ID
tail -f "$run_dir/targets/debian-12/transcript.log"
```

Supplemental boot snapshots, console/QEMU logs, journals, and guest-state
captures are bounded and best-effort. Missing files, dangling symlinks,
unsupported tools, timeouts, truncation, and capture errors remain visible
warnings. Collection continues where possible and does not restart a stopped
guest solely to obtain diagnostics. Required environment/application assertions
still fail normally; a warning never hides a failed assertion. Failure to save
authoritative logs/results, finalize the evidence archive, or clean resources
remains fatal.

Frozen installer, guest scripts, configuration, image manifest, bootstrap input,
metadata, verification evidence, and hashes are retained in the archive;
candidate bytes and checksums are under `inputs/release/`. Upgrade checks
capture the baseline archive, installer, and checksum manifest, create state
with the baseline binary, and verify preservation and offline operation after
candidate installation. The narrow historical baseline recovery remains explicit
in evidence. Inspect archived files without unpacking the whole archive:

```bash
tar -tzf "$run_dir/evidence.tar.gz"
tar -xOf "$run_dir/evidence.tar.gz" ./inputs/SHA256.json
```

Working evidence stays in `.evidence/` until archive creation succeeds. On
failure or abrupt termination, preserve that directory for diagnosis.

VMs are deleted by default. `--keep-failed` retains failed guests and stops them
so they do not consume a running-VM slot. SIGINT, SIGTERM, and SIGHUP request
cancellation and cleanup; one cleanup failure does not prevent attempts for
other owned guests. Forced termination or host shutdown cannot run cleanup, so
the next run recovers abandoned guests under the ownership rules. Logs and
evidence remain on disk. Explicit cleanup is also available:

```bash
just e2e-clean RUN_ID
```

The run owns its evidence directory through final reporting and archiving.
Cleanup requires exclusive access to that directory and the Incus server/project
before it opens the report. If another operation holds either lock, wait for it
to finish and retry.

Use the same results root and active Incus group membership. Cleanup validates
suite ownership and run identity; never remove the shared project, bridge, or
pool to clean one run.

### Reclaim unused Incus images

Incus retains vendor source images. The suite no longer uses legacy prepared
images but leaves them in storage. To reclaim space, inspect the exact
fingerprint and all suite instances.

```bash
incus --project kidobo-e2e image list
incus --project kidobo-e2e image show "${IMAGE_FINGERPRINT:?set IMAGE_FINGERPRINT}"
incus --project kidobo-e2e list --format=json
```

Verify ownership using the properties for the image type.

- Vendor sources require `user.kidobo-e2e-source: kidobo-e2e-v1`. The next run
  that needs a deleted source downloads and verifies it again.
- Legacy prepared images require `user.kidobo-e2e: kidobo-e2e-v1` and both
  `kidobo_e2e_generation` and `kidobo_e2e_target`.

Preserve foreign or ambiguous images and any fingerprint referenced as
`volatile.base_image` by a running, stopped, or deliberately retained instance.
Remove only a verified, unused image with `incus --project kidobo-e2e image
delete FINGERPRINT`. Never delete all images, the project, or the storage pool
to reclaim space.

## Harness organization

The private `kidobo-e2e` crate keeps process mechanics separate from
qualification policy:

- `process` owns nonblocking pipe capture, per-stream output limits, deadlines,
  cancellation, and child cleanup. Its fallible event callback carries output,
  heartbeats, and byte counts to the runner; the runner owns command records and
  guest-check validation.
- `matrix` owns worker scheduling and target finalization, including diagnostics
  and cleanup. `matrix::outcome` computes coverage, warnings, platform
  summaries, and release-gate decisions without performing I/O.
- `evidence` owns the guest-input inventory, frozen snapshots, harness identity,
  and verified archive publication. The harness digest includes sorted Rust
  source paths and contents, including test sources, plus the lockfile and
  toolchain file.

`scripts/e2e/lifecycle.sh` retains guest guards, state, tracing, traps, and
phase dispatch. Function-only helpers under `scripts/e2e/lib/` separate
reporting, fixture processes, network probes, runtime assertions, and upgrade
checks. Sourcing a helper performs no guest operations; local tests load these
same definitions with explicit fixture state and fake commands. FD 9 carries
tracing and check markers separately from captured stdout and diagnostics;
background fixtures close it so they cannot keep the execution connection open.

Every helper must appear in the evidence module's guest-input inventory.
Snapshotting copies and hashes these files beneath `inputs/lib/`; lifecycle
uploads use those frozen copies at `/opt/kidobo-e2e/lib/`, never the live
checkout. Preparation scripts remain independent of these helpers. Inventory and
fake-Incus tests verify that the complete bundle reaches each guest before
lifecycle execution.

## Validate a harness change

Read the scope contract first. Use local fake-Incus and isolated script fixtures
through `just test --include-e2e`, then the required local gates in the
[development guide](development.md#toolchain-and-validation). `just ci` excludes
infrastructure tests and does not establish VM acceptance. Local fixtures use
fake privileged commands, temporary roots, and loopback services; they require
Bash, curl, Python 3, GNU tar/coreutils, and GPG for isolated signature
verification. Do not replace missing real-VM acceptance with a claim based on
fixtures.

Real VM acceptance requires a separate, explicit user request. It should cover
fresh execution of the selected targets, configured SELinux modes and observed
backends, application assertions, retained logs, interruption/cleanup, and
independent required/all-selected outcomes. Record actual wall time without
summing overlapping target durations; build/packaging time is outside runner
time. The separate Debian 11/Alpine gate checks static binary startup and
offline lookup.
