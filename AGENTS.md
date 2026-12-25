# Kidobo agent guidance

Kidobo is a released, operational pre-1.0 firewall CLI. Prioritize fail-closed
safety, deterministic computation, operator compatibility, and reliable
installation and release.

## Always apply

- Keep the process one-shot; do not add a daemon, watcher, or internal
  scheduler.
- Keep IPv4 and IPv6 independent by default. Map IPv4 bans and exemptions to
  6to4 only when both `firewall.enable_6to4` and `ipset.enable_ipv6` are true.
  Mapped exemptions override IPv6 bans. Validate every enabled family's capacity
  before swapping either set. Atomicity is per set. Establish new firewall
  enforcement before removing old wiring, and never modify unrelated chains.
- Each managed input chain must return tracked `RELATED,ESTABLISHED` traffic in
  conntrack's `REPLY` direction before its source-set `DROP` or `REJECT` rule.
  On iptables, keep exactly one managed `INPUT` jump at position 1. On native
  nftables, keep one jump in each enabled family's Kidobo-owned input hook
  chain. Returned replies remain subject to the host's other firewall rules.
  Incoming traffic on connections initiated by banned clients must remain
  blocked, including existing sessions.
- Keep `lookup` offline and `doctor` read-only. `ban` and `unban` save
  source/config state first; immediate application, when requested, runs `sync`
  after saving.
- Never validate against the development host's live firewall or systemd using
  `sync`, `flush`, `init`, the installer, `ipset`, `iptables`, `ip6tables`,
  `nft`, `sudo`, or `systemctl`. Use injected runners, fake binaries, and a
  temporary `KIDOBO_ROOT`. Live validation requires explicit direction and a
  disposable environment.
- Agents must not run mutation tests; execution belongs to the user. Agents may
  inspect user-produced reports.
- Agents are prohibited from running the E2E matrix unless the user explicitly
  and expressly asks them to run it. Requests to change, document, or review the
  E2E workflow do not authorize execution. This applies to all candidate,
  artifact, published-release, and publication paths that launch the matrix,
  including filtered runs.
- Before changing E2E runner, guest scripts, launcher, fixtures, image
  acquisition/monitoring, configuration, or release integration, read and follow
  [E2E scope and non-goals](docs/e2e.md#scope-and-non-goals). Keep work within
  the configured Kidobo lifecycle checks; new platforms, scenarios, persistent
  state, reuse, repair/fallback mechanisms, or release-policy changes require
  explicit user scope. Environment failures do not authorize new repair systems
  or weaker assertions.
- E2E vendor-image updates use reviewed pins. Discovery is advisory; never
  automatically change the distro matrix or release policy. Retaining unmodified
  source images in Incus does not authorize prepared-image publication, reused
  test outcomes, or guest repair.
- Keep E2E-specific packages and tests outside the publisher's `--skip-e2e`
  validation path. The harness belongs in `kidobo-e2e`; root E2E integration
  targets must use the `e2e_*` prefix. Non-E2E fixtures must not include
  dedicated E2E helpers. Preserve shared dependency checks and full E2E
  infrastructure coverage through `just test --include-e2e`; plain `just test`
  excludes E2E-system tests.
- E2E must clean up its own VMs and completed tmux sessions after success,
  failure, or handled interruption. Preserve logs and evidence, honor explicit
  `--keep-failed` retention, and recover abandoned suite-owned resources safely
  on the next run. Do not make routine reruns depend on manual session or VM
  cleanup.
- New commands, configuration surface, or runtime modes require explicit scope.
  Changes to cache format, fallback, or staleness semantics require explicit
  approval.
- `CHANGELOG.md` is generated; never hand-edit it. After any repository change,
  run `just release-notes-check` and report whether it rewrote the changelog or
  release notes. Follow [the release-note
  workflow](docs/development.md#release-notes-and-publication).

## Read for the task

Read the relevant sections before the corresponding work; other guides need not
be loaded.

| Work | Guidance |
| --- | --- |
| Crate boundaries, domain computation, command/source workflows, firewall or cache logic | [Architecture](docs/architecture.md), including its sync sequence and failure policy. |
| E2E runner, guest scripts, launcher, fixtures, image acquisition/monitoring, matrix configuration, or release integration | [E2E scope and non-goals](docs/e2e.md#scope-and-non-goals), then the relevant execution and evidence sections in that guide. |
| Rust, tests, executable scripts, or validation | [Toolchain and validation](docs/development.md#toolchain-and-validation). |
| Core or safety-critical behavior, including fixes and refactors | [Safety-critical regressions](docs/development.md#safety-critical-regressions). |
| CLI, output, paths, installation, or systemd compatibility | [Compatibility contract](docs/compatibility.md) and the relevant [operator workflow](docs/operations.md). |
| Configuration or source semantics | [Configuration](docs/configuration.md) and [Operations](docs/operations.md). |
| Dependency additions, updates, or tool installation | [Dependency release age](docs/dependency-release-age.md). |
| Mutation reports or exclusions | [Mutation result procedure](docs/development.md#mutation-results) and [exclusion guidance](docs/mutation-triage.md). |
| Documentation structure or prose | [Documentation guidance](docs/development.md#maintaining-documentation). |
| Release notes, versions, tags, or publication | [Release discipline](docs/development.md#release-notes-and-publication) and [commands and recovery](scripts/README.md). |

Use `Justfile` as the canonical command interface. The development guide defines
change-specific checks and the local CI requirement before pushes and merges.
General workflow, language skills, handoffs, and commit conventions follow
user-level guidance.
