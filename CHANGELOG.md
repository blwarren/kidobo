# Changelog

## [Unreleased]

### Removed

- Kidobo no longer fetches or applies the GitHub metadata safelist. If you
  relied on it for inbound webhooks or other integrations, add the required
  source addresses to `safe.ips` or use `kidobo allow add` before the next sync.
  Both firewall backends still preserve tracked `RELATED,ESTABLISHED` traffic in
  the `REPLY` direction, subject to the host's other firewall rules.
- Legacy GitHub safelist settings are still validated. `kidobo config show`
  marks explicit settings as inactive, and an explicit `safe.include_github_meta
  = true` emits one warning per sync or preview. Old metadata caches are ignored
  and cleared by normal cache flush.

### Fixed

- Kidobo detects rules left active after an iptables variant change. Sync and
  full flush reconcile verified rules and sets. Inspection reports unknown
  enforcement when it cannot rule out previous rules. Some hosts need the
  explicit legacy or nft-compatible iptables tools for these checks.
- Configuration edits report when a change is visible but its durability is
  unconfirmed. Retrying an unchanged edit checks durability under the lock.
- Offline lookup and check recognize comma-delimited entries and byte-order
  marks in compatible remote caches.
- Sync creates temporary ipsets exclusively and preserves existing sets on a
  name collision. Mutating commands reject nonregular process lock files.
- Noninteractive sync logs count both submitted entries for a default route.

## [0.18.2] - 2026-12-17

### Changed

- Both forms of `flush` now clear cached ASN prefixes and snapshot history along
  with remote-feed and GitHub metadata caches. They preserve ASN usage history
  and saved bans. The next sync must resolve required ASNs online.

### Fixed

- Online ASN resolution retries cached RIPE snapshots more than 24 hours old,
  even after a recent fetch. Kidobo can still use a valid old snapshot and
  reports its age once per batch.

## [0.18.1] - 2026-12-17

### Changed

- Sync, online preview and multi-ASN bans can run up to four RIPE lookups at
  once when RIPE is the first provider. `sync --timer` reports ASN wall time,
  provider timings, cache hits and fallbacks.

### Fixed

- ASN warnings distinguish a valid RIPE response with no originating prefixes
  from a malformed response.

## [0.18.0] - 2026-12-16

### Changed

- Large blocklists and feeds use less memory during sync, preview, single-target
  lookups, ban edits and filtered ban listings. TSV lookups reuse source labels
  when a target matches many entries.
- ASN bans now try RIPE RIS over HTTPS before bgpq4, including on upgrades.
  Prefix coverage can change. Set `providers = ["bgpq4"]` under `[asn]` to
  retain IRR-only resolution. ASN results containing a default route are
  rejected.
- `doctor` and guided setup require bgpq4 only when it is the sole ASN provider.

### Added

- Configure ASN provider priority with `asn.providers`. Cached prefix lists
  record their source and retrieval time. `doctor` reports today's and the last
  30 days' resolver usage.

### Fixed

- Native sync and full flush now detect restored iptables rules after a
  completed switch. Keep the required iptables tools available on hosts with
  legacy filter tables or Kidobo compatibility chains.
- Interrupted firewall switches retain set names and iptables variants for
  cleanup. Finish pending switches with the current binary before downgrading.
- Retrying an ASN unban confirms temporary state was saved before deleting
  caches or applying changes.
- Remote feeds and GitHub safelists remain readable offline when large HTTP
  validators would exceed the cache metadata limit.
- Sync and preview report worker startup failures without panicking.
- Resolver usage counts only bgpq4 processes that started.

## [0.17.2] - 2026-12-15

### Changed

- **Automatic 6to4 mapping is now off by default** on both firewall backends. To
  keep v0.17.x behavior, set `firewall.enable_6to4 = true` before the first sync
  after upgrading, including scheduled syncs. Otherwise IPv4 bans and exemptions
  no longer affect IPv6, and `lookup` and `check` match only the requested
  family. To block all 6to4 clients, leave mapping off and ban `2002::/16`
  explicitly. Review IPv6 exemptions before syncing.
- Human-readable `lookup` results now start with the target and match status.

## [0.17.1] - 2026-12-13

### Changed

- Source builds now require Rust 1.100.1 or later.

### Fixed

- `status` and `check` report unknown enforcement if an ipset header ends with a
  `family` keyword that has no value.
- Sync stops before replacing bans if a symlink to the local blocklist,
  temporary-ban file, or data directory has lost its target.
- Native nftables sync and full flush recover leftover iptables rules after an
  interrupted switch. The first native sync checks older receipts once. Before
  downgrading to v0.17.0 or earlier, switch back to iptables with the current
  binary and complete a sync.
- Cleanup preserves ipsets whose name, type, or address family cannot be
  verified.
- `ban --asn --apply` waits for durable blocklist changes after removing
  duplicates, including on retry.
- `status` and `check` report unknown enforcement on either backend when the
  migration receipt cannot be verified.
- `check` reports skipped ASN and GitHub safelist caches in human output and
  JSON `offline_notices`. The live verdict is unchanged.

## [0.17.0] - 2026-12-11

### Changed

- HTTPS downloads now support hybrid post-quantum key exchange with compatible
  servers through AWS-LC. Existing TLS 1.2 servers remain supported.
- Release archives now include `THIRD-PARTY-NOTICES.txt` alongside Kidobo's MIT
  license.

### Fixed

- The installer preserves the installed binary if reading the release checksum
  fails after returning a matching entry.

### Security

- IPv4 bans and exemptions now cover their corresponding 6to4 ranges when IPv6
  is enabled. An IPv4 exemption also overrides independent IPv6 bans in that
  range. Preview IPv6 capacity with `sudo kidobo sync --dry-run`, then run `sudo
  kidobo sync` to apply this coverage.

## [0.16.4] - 2026-12-10

### Changed

- Native nftables sync refreshes large dual-stack blocklists faster by avoiding
  a read of the other family's set and writing individual IPv4 addresses more
  efficiently.

## [0.16.3] - 2026-12-10

### Changed

- Routine native nftables syncs atomically refill each managed set and preserve
  rule counters. Before downgrading a native nftables installation to v0.16.2,
  switch to iptables and complete a sync with v0.16.3.
- Native nftables sync now loads CIDRs as part of set creation, improving
  first-install time for large blocklists in testing.
- Native nftables sync submits each family’s batch once. If nftables rejects a
  batch during application, cache promotion and an earlier family’s update may
  already have completed.

## [0.16.2] - 2026-12-07

### Fixed

- `kidobo check` now allows 30 seconds for a native nftables address lookup and
  explains why membership could not be verified when the lookup fails.

## [0.16.1] - 2026-12-07

### Fixed

- Native nftables sync can refresh a populated blocklist when a new prefix
  overlaps an entry from the previous sync.

## [0.16.0] - 2026-12-07

### Added

- Opt in to native nftables enforcement with `firewall.backend = "nftables"`.
  Sync verifies the new firewall wiring for all enabled families before removing
  the old backend's rules.

### Changed

- Reduce peak memory use for large `lookup --file` batches and avoid formatting
  undisplayed rows when listing saved bans.

### Fixed

- Report a failed output write after a source change is saved, including the
  pending sync command.
- Restore the timer's prior active and enabled state when host uninstall fails
  or is interrupted before it starts removing files.
- Confirm that a saved ASN ban or unban is durable before a retry cleans up
  duplicate blocklist entries or ASN caches, or runs a requested sync.
- Keep repairs to missing remote-feed and GitHub cache generations out of view
  until sync accepts the refresh and checks capacity for all enabled families.
- Make `doctor` report malformed, oversized, or unreadable local blocklists.
- Restore live set counts and membership checks on systems whose `ipset` lacks
  `-terse` support.

## [0.15.5] - 2026-11-27

### Changed

- Raise the default download limit for each remote blocklist from 8 MiB to 16
  MiB.

### Security

- Update the URL parser to fix a stack overflow when computing the origin of
  nested `blob:` URLs (RUSTSEC-2026-0592).

## [0.15.4] - 2026-11-19

### Fixed

- Keep reply traffic flowing during firewall rule replacement, coordinate sync
  and full flush across storage roots, and preserve operator-authored references
  to Kidobo chains.
- Recover from corrupt legacy feeds, revalidate only the resource that supplied
  a cached body, and retain admissible GitHub safelist fallbacks and durable
  first-time cache publications.
- Recheck the reviewed configuration before setup proceeds and preserve comments
  on retained entries when removing configured sources or exemptions.
- Enforce local blocklist syntax during offline lookup and return complete
  status JSON for Unix paths containing invalid UTF-8.
- Preserve selected remote-feed and GitHub metadata cache generations when
  manifest replacement succeeds but directory synchronization fails. Confirm
  directory durability on retry before using the selection or pruning
  generations.
- Reject partial HTTP responses for remote feeds and GitHub metadata, and
  disregard legacy remote-feed caches whose metadata identifies a different URL.
- Honor explicit `ban --apply` and `unban --apply` after a saved-state reporting
  error, and report the synchronization outcome.
- Preserve configuration bytes for no-op ASN edits and retain comments on ASN
  entries kept by an edit.
- Skip nonmatching ranges during offline lookup and process cached remote feeds
  one at a time.
- Install the binary at the intended path, wait for the complete init log before
  attempting recovery, and choose an executable binary when provisioning
  scheduled sync.
- Preserve individual saved bans, comments, and formatting during sync. Read
  comment-heavy local blocklists without allocating a separate record for each
  blank or comment line.
- Confirm permanent ban and unban durability on retry before applying
  enforcement. Preserve file contents and permissions on unchanged source and
  exemption edits.
- Reject nonempty all-invalid feed caches during fallback selection.
- Check the IPv4 and IPv6 firewall tools before full cleanup, support
  unscheduled non-systemd uninstall, and verify the executable selected for
  installer initialization.

### Security

- Redact URL credentials and query/fragment values from doctor JSON
  configuration-error diagnostics and accepted alternative HTTP(S) URL spellings
  in CLI output and logs.
- Redact credentials, queries, and fragments in feed URLs shown in fetch
  diagnostics and offline lookup source labels, including TSV exports. Hostnames
  and paths remain visible for ordinary feed URLs.

## [0.15.3] - 2026-11-11

### Changed

- Preserve tracked established and related replies to server-initiated traffic
  before applying bans. Exempt replies remain subject to other host firewall
  rules; incoming traffic on connections initiated by banned clients remains
  blocked, including existing sessions. Run `sudo kidobo sync` after upgrading
  to install this policy; live inspection reports older wiring without the
  reply-direction exemption as unknown until sync succeeds.

## [0.15.2] - 2026-11-07

### Security

- Require `--yes` for partial-overlap unbans in noninteractive runs; exact
  matches are still removed without consuming stdin.
- Confine alternate-root uninstall and remote-cache cleanup to pinned
  directories and reject symlinked intermediate paths.
- Protect configuration files and remote caches with owner-only permissions,
  including existing configs on initialization or writes and caches on sync.

## [0.15.1] - 2026-11-03

### Fixed

- Repeated ASN bans now identify already saved ASNs, and local blocklist cleanup
  correctly triggers the normal apply prompt or pending sync action.

- Managed set names beginning with `-` are now rejected before firewall commands
  run, preventing ipset from treating a set name as a command option.
- IPv4-only sync cleanup, flush, and uninstall now accept long IPv4 set names
  without trying to destroy an impossible derived IPv6 set name.
- File inputs now require regular files, including symlinks to regular files.
  Named pipes and devices are rejected instead of potentially leaving commands
  waiting indefinitely while holding the sync lock.
- Configuration now rejects ipset timeouts above the supported limit of
  2,147,483 seconds, including during sync previews; zero still disables expiry.
- Terminal uninstalls now complete firewall cleanup before removing Kidobo's
  files, without a second confirmation that could previously skip cleanup.
- Sync now reloads configuration under its process lock, so configuration edits
  completed before lock acquisition are used for sources and firewall
  enforcement.
- Initialization now preserves files created concurrently, including saved
  settings, bans, and an acquired process lock.
- Status and live address checks now accept unrelated ipsets whose names contain
  characters outside Kidobo's managed-set naming rules.
- Network-enabled sync previews now enforce the same ASN source size limit as
  normal synchronization, including when the resulting firewall entries fit
  capacity.
- Shell completions now preserve Bash `--file` paths containing spaces, complete
  feed URLs in Zsh, and suppress inappropriate filename suggestions for non-path
  arguments where supported.

### Changed

- Human command output and help now omit routine caveats and repeated results.
  Address checks show a compact live summary and source matches, with full probe
  evidence retained in JSON. Counted messages use singular or plural nouns.

## [0.15.0] - 2026-10-28

### Added

- Add offline-by-default sync previews with an explicit in-memory network
  option, and generate Bash, Zsh, or Fish completions.
- Add an interactive first-run setup, saved source and safelist commands, and
  redacted configuration inspection.
- Offer interactive sync after saved ban changes, add `--apply`/`--no-apply`
  controls, and confirm full interactive flush before cleanup.
- Add read-only status and per-IP live enforcement checks, plus a bounded
  inventory of saved temporary and permanent bans.
- Add expiring IP/CIDR and ASN bans stored separately from permanent sources and
  applied by sync.
- Allow an explicit version to be installed from a custom release directory with
  `KIDOBO_RELEASE_BASE_URL`, retaining checksum and binary verification.

### Changed

- Group terminal doctor output and stream width-aware human lookup records while
  preserving JSON and TSV output for scripts; add explicit doctor format
  selection and grouped command help.
- Stream lookup matches with bounded retention and escape control characters in
  targets, source labels, and matched entries in human and TSV output.
- Deduplicate canonical unban targets and index overlap checks for large batches
  while preserving confirmation and temporary-first persistence.

### Fixed

- Preserve non-UTF-8 temporary directory paths when restoring ipsets during
  sync.
- Report filesystem failures instead of treating unreadable configuration,
  blocklists, or caches as missing, and stop sync before enforcement when the
  local blocklist cannot be read.
- Preserve files and cache generations when their metadata or selection manifest
  cannot be inspected, and distinguish inspection failures from missing paths in
  doctor reports.
- Keep automatically sandboxed initialization's systemd units inside the
  selected root and skip live timer activation.
- Reject ASN cache refreshes above 8 MiB before replacing cached data or
  updating ASN bans.
- Support bare relative filenames in atomic writes without reporting an error
  after replacement.
- Abort uninstall when work is active or config-aware cleanup fails, preserve
  installed files, and restore a previously active timer before artifact removal
  on failure.
- Reject normalized remote cache refreshes above 16 MiB before publication,
  using a validated fallback when available or stopping sync before set
  replacement.
- Accept every ASCII letter case of the AS prefix in ASN ban and unban
  arguments.
- Probe only ipset names in doctor and allow initialization to continue when
  reset-failed reports the sync service is not loaded.
- Recognize absent firewall chains on Debian 12 with iptables 1.8.9 (nf_tables),
  while preserving failures for existing incompatible chains.

## [0.14.3] - 2026-10-22

- Update TLS dependencies to address security advisories, including certificate
  verification accepting distrusted intermediates (RUSTSEC-2026-0382 and
  RUSTSEC-2026-0383).

## [0.14.2] - 2026-10-03

- Stage remote and GitHub cache generations until both address families pass
  semantic and capacity checks, preventing rejected refreshes from replacing a
  usable cache.
- Retain validated remote and GitHub cache data when staging fails, and abort
  sync before enforcement when no usable fallback exists. Repair corrupt
  generations from identical fresh data and retain previous generations across
  unchanged refreshes.
- Enforce subprocess deadlines through output collection, including pipes held
  open by descendants after the initial process exits.
- Cancel prompts and pending workflow work on Ctrl-C while completing started
  firewall enforcement and cleanup. Preserve operational failure diagnostics
  when interruption also occurs.
- Reject invalid configuration before IP/CIDR and ASN source-state changes,
  including configuration changed during interactive unban confirmation.
- Bound remote feed bodies, parsed entries, and aggregate retention, and reject
  overly broad or family-erasing GitHub metadata safelists.
- Preserve custom `KIDOBO_ROOT` values through installer elevation and preserve
  all uninstall artifacts whenever config-aware cleanup fails.
- Escape control characters in lookup targets across human, TSV, and error
  output.
- Publish a static Linux x86_64 artifact and verify it on Debian 11 and Alpine
  3.22 before release drafting.
- Expand full-family blocklists into supported ipset entries and account for
  both entries during capacity checks before replacing either family.
- Reject configuration and blocklist writes that would exceed their read limits,
  preserving the original files when serialized output is too large.
- Support ASN ban and unban updates in inline TOML tables while preserving
  unrelated configuration.
- Warn when disabled-IPv6 ipset cleanup returns an unsuccessful status, while
  continuing to treat already-missing sets as successful cleanup.

## [0.14.1] - 2026-08-30

- `kidobo flush` now treats an absent transient firewall staging chain as
  already clean instead of reporting incomplete IPv4 and IPv6 cleanup.

## [0.14.0] - 2026-08-30

- Uninstall now canonicalizes `KIDOBO_ROOT` before cleanup and rejects empty,
  root-equivalent, symlink-to-root, or unresolvable override paths.
- Firewall activation now uses a transient Kidobo-owned staging chain to replace
  shared `INPUT` jumps by exact rule while remaining fail-closed during partial
  failures.
- Kidobo now handles non-Unicode process environment values without panicking
  and preserves non-Unicode runtime root paths.
- ASN updates now keep the process lock through cache cleanup and reject
  malformed, wrong-family, or empty `bgpq4` results before changing
  configuration.
- Lock files now reject symlinks on Unix and apply owner-only permissions
  through the opened file, closing pathname races.
- Remote-feed and GitHub metadata caches now publish checksum-addressed
  generations atomically and fall back through the previous generation and
  compatible legacy data.

## [0.13.0] - 2026-08-13

- Source builds now require Rust 1.97.1, which includes the upstream fix for an
  LLVM miscompilation.
- Remote HTTP fetches now reject redirects outside the configured URL's origin,
  preventing providers from redirecting sync requests to unrelated internal
  services.

## [0.12.1] - 2026-07-19

### Fixed

- Sync no longer deadlocks when a remote-source worker logs a warning while the
  main thread waits for remote fetches to finish.

## [0.12.0] - 2026-07-19

### Fixed

- Timed-out external commands now terminate their descendant process group, so
  inherited output pipes cannot leave a Kidobo operation hanging after its
  timeout.
- The installer now verifies a downloaded binary before atomically replacing the
  installed copy, preserving the previous binary when download, extraction,
  staging, or verification fails.
- Cancelling `just publish-release`, or encountering a validation failure,
  restores the branch from which the release command was started.
- Large offline lookups now group matches per target, stream rendered output,
  and avoid duplicate source buffers, reducing high-match runtime and peak
  memory use without changing human or TSV output.

### Changed

- Removed the `kidobo analyze overlap` command and its now-empty top-level
  `analyze` command group. New default configs no longer include
  `remote.cache_stale_after_secs`; existing configs that contain the setting
  remain accepted for compatibility.

## [0.11.1] - 2026-07-10

### Changed

- `just publish-release` now refreshes the package version in `Cargo.lock`
  before staging and validating a release.
- Remote blocklist loading now accepts IP addresses and CIDRs in the first
  column of CSV feeds, and expected absent temporary ipsets no longer produce
  warnings during atomic replacement.
- The documented curl-pipe installer now runs correctly on older Bash releases
  when Bash reads it from standard input.
- `just publish-release` now runs the local test suite once using the same
  quality gate as the GitHub release workflow, instead of repeating it under
  coverage before GitHub performs its independent post-push verification.

## [0.11.0] - 2026-07-10

### Fixed

- Config validation now rejects malformed `http://`/`https://` remote and GitHub
  meta URLs, unknown configuration keys, and IPv4/IPv6 ipset name collisions.
  IPv4-only configs still permit an unused derived IPv6 set name longer than the
  kernel limit.
- `kidobo doctor` no longer requires or sudo-probes `iptables-save` and
  `iptables-restore`, which are not used by the one-shot runtime path.
- `kidobo init` no longer requires `bgpq4` before any ASN blocklist sources are
  configured, and its generated default config now includes the remote cache
  staleness setting.
- Custom GitHub meta URLs no longer reuse metadata-less raw cache files that may
  have been written for the default GitHub meta endpoint.
- The install script now selects checksum entries by exact archive filename
  instead of using a regex match.
- Sync now validates existing ipset type and family, checks both family limits
  before swapping either set, and activates firewall rules only after source
  loading and atomic set replacement succeed.
- Firewall rule updates now wait briefly for the xtables lock and insert new
  enforcement before removing superseded rules, avoiding fail-open gaps when a
  command fails partway through an update.
- Non-empty remote feeds with no valid CIDRs and malformed GitHub category data
  now retain the last usable cache instead of overwriting it with an empty list.
- `kidobo flush` now reports incomplete cleanup as a failure, and uninstall
  preserves runtime files when direct firewall cleanup cannot be confirmed.
- The read-only doctor cache check now rejects missing traversal permissions and
  reports plausible, but unproven, effective writability as `SKIP`.
- The unchecked integer `from_parts` CIDR constructors are no longer public;
  callers must use the prefix-validating `Ipv4Cidr::new` and `Ipv6Cidr::new`
  APIs.

### Changed

- Releases can now be prepared, validated, committed, tagged, and atomically
  pushed with `just publish-release X.Y.Z`; an optional leading `v` is accepted,
  local commits ahead of `origin/main` are included, and the command uses a
  temporary worktree with confirmation before publication. It switches to `main`
  automatically and leaves the completed checkout there.
- `kidobo lookup` now defaults to a readable, wrapped results table with
  explicit match statuses and summary counts. TTY output highlights statuses,
  `NO_COLOR` disables styling, and `--format tsv` preserves the previous
  tab-separated output for scripts.
- `kidobo lookup` now reports raw overlaps with configured safelist entries,
  compatible cached GitHub meta safelist data, and cached prefixes for
  configured ASN bans, in addition to the local blocklist and cached remote
  sources. Lookup remains offline-only and retains its local/remote fallback
  when config is missing or invalid, with warnings when config-backed cache
  coverage is unavailable.

## [0.10.1] - 2026-04-15

### Changed

- Updated the `rustls-webpki` dependency to `0.103.12` to address recent
  certificate name-constraint vulnerabilities in TLS verification. (Advisories:
  RUSTSEC-2026-0098 and RUSTSEC-2026-0099)

## [0.10.0] - 2026-03-31

### Fixed

- `kidobo sync` now fails on invalid persisted local blocklist entries with the
  file path, line number, and offending content instead of silently dropping
  malformed non-header lines during normalization.
- `kidobo init` now generates default systemd units only when `kidobo` is
  installed at `/usr/local/bin/kidobo` or `/usr/bin/kidobo`, preventing broken
  `ExecStart` entries from arbitrary build paths.
- Remote feed, GitHub meta, and ASN cache writes now use atomic replacement.
  Remote feed and GitHub meta readers reject cached bodies whose checksums
  disagree with stored metadata. ASN cache readers reject malformed prefix
  entries. Remote feed readers still skip malformed lines.

### Changed

- `kidobo ban` and `kidobo unban` now support `--file <PATH>` for batch IP/CIDR
  updates using one target per line, with invalid file inputs rejected before
  any local blocklist write occurs.
- `kidobo ban`, `kidobo unban`, and file-driven blocklist target loading now
  reject trailing junk after an IP/CIDR target instead of silently accepting
  only the first token.
- `kidobo analyze overlap` is now strictly read-only again; the
  `--apply-fully-covered-local` option has been removed.
- `kidobo doctor` is now read-only by default and no longer creates cache
  directories or probe files while checking cache path readiness.
- `kidobo lookup` remains offline-only and no longer requires a valid config
  file to inspect the local blocklist and cached remote sources.
- `KIDOBO_ALLOW_REPO_CONFIG_FALLBACK` has been removed. Use `KIDOBO_ROOT` for
  alternate config/data/cache roots.
- Large local blocklist rewrite paths now avoid extra retained-line copies,
  reducing peak memory use and improving rewrite speed for large `ban`/`unban`
  and related cleanup operations.

## [0.9.0] - 2026-02-25

### Changed

- `kidobo sync` now supports `--timer`, which emits per-stage timing logs
  (`stage_ms` and cumulative `total_ms`) across path/config/lock setup and major
  sync pipeline phases.

## [0.8.0] - 2026-02-23

### Changed

- `kidobo lookup --file` now prints a `NO_MATCH` line for each valid target
  IP/CIDR that has no overlap with any loaded local/cached source, and ends with
  a brief summary line: total unique valid targets, unique matched targets, and
  matched percentage.
- `kidobo lookup` CLI argument validation now uses an explicit one-of input mode
  (`<IP_OR_CIDR>` or `--file <PATH>`) so usage/help and missing-argument errors
  reflect the intended mutually exclusive modes.
- `kidobo doctor` now logs a compact summary line (`overall`, total checks,
  failed checks, skipped checks) instead of logging the full JSON payload a
  second time; stdout remains the single source for full JSON report output.
- IPv4 interval merge/collapse sorting now uses a hybrid strategy:
  `sort_unstable` for smaller interval sets and radix sorting for larger sets,
  reducing sort overhead on high-cardinality source unions.
- Core performance benchmarks now include a dedicated `merge_intervals_ipv4`
  Criterion group to isolate `merge_intervals_u32` behavior across deterministic
  interval shapes (`disjoint_sorted`, `disjoint_shuffled`, `overlap_sorted`) at
  larger input sizes.
- Core performance benchmarks now also support a real-world dataset mode (via
  `KIDOBO_BENCH_ROOT`, default `.local-scenarios/real`) that benchmarks
  `merge_intervals_u32` and `compute_effective_blocklists` against local
  blocklist + cached remote `.iplist` inputs and parsed safelist config.
- Real-world benchmark mode now supports optional remote cache population from
  configured feeds (`KIDOBO_BENCH_FETCH_REMOTE=1`) before measurement, so
  benchmark datasets can mirror configured local+remote source volume.
- Benchmark coverage now includes `disjoint_almost_sorted` and real-world
  scale-up variants (`1x/2x/5x/10x`) for merge and effective blocklist
  computations to better characterize sort sensitivity and growth behavior.
- `merge_intervals_ipv4` benchmarks now include a radix-sort prototype path
  (`*_radix`) to compare radix-vs-`sort_unstable` tradeoffs under deterministic
  and real-world interval orders.
- Real-world merge benchmarks now include `source_sorted_concat` (and radix
  equivalent), modeling source-wise sorted lists concatenated in deterministic
  source order.

## [0.7.0] - 2026-02-23

### Added

- `kidobo ban` / `kidobo unban` now support ASN targets via `--asn` (accepting
  both bare values like `213412` and prefixed values like `AS213412`), with
  persistent config-backed ASN ban state in `[asn].banned`.
- Sync now treats ASN bans as first-class blocklist sources by resolving ASN
  prefixes through `bgpq4`, caching per-ASN prefix data under cache state, and
  refreshing stale ASN cache entries (default every `86400` seconds).

### Fixed

- Config validation now parses `safe.ips` entries as strict IP/CIDR tokens
  during config load and fails fast on invalid entries, instead of silently
  dropping invalid safelist values at sync time.

### Changed

- Internal runtime typing is stricter for validated config and adapter
  boundaries: `ipset.hashsize`/`ipset.maxelem` and remote timeout/stale windows
  now use validated newtypes, HTTP response status uses typed status codes, and
  command execution status uses an explicit process-status enum.
- `kidobo doctor` now includes a required binary check for `bgpq4`, and `kidobo
  init` now fails fast when `bgpq4` is missing from `PATH`.

## [0.6.0] - 2026-02-20

### Added

- New offline overlap analysis command: `kidobo analyze overlap`.
- Optional overlap outputs: `--print-fully-covered-local` and
  `--print-reduced-local`.
- New apply option: `kidobo analyze overlap --apply-fully-covered-local` to
  remove local entries fully covered by cached remote sources (then run `kidobo
  sync` to apply to firewall/ipset runtime state).

### Changed

- CLI help text is clearer and more descriptive.
- Logging behavior is more predictable and configurable:
  `KIDOBO_LOG_FORMAT=auto|human|journal` and
  `KIDOBO_LOG_COLOR=auto|always|never`.

## [0.5.3] - 2026-02-19

### Fixed

- `kidobo sync` now writes generated `ipset restore` scripts through buffered
  I/O, reducing kernel write-call overhead introduced by per-line restore
  emission while preserving atomic swap behavior.

## [0.5.2] - 2026-02-19

### Changed

- `kidobo sync` now uses a fast local blocklist-change check (`size` + `mtime`)
  and skips the canonicalize/collapse rewrite pass when the local blocklist file
  is unchanged since the last sync.

## [0.5.1] - 2026-02-19

### Changed

- `kidobo lookup` now streams matches directly to output while preserving
  deterministic ordering, instead of accumulating all matches in memory first.
  This reduces peak RAM use and avoids large global sort/dedup overhead on large
  target/source combinations.
- `kidobo sync` now uses lightweight `ipset list <set> -terse` probing for set
  existence checks (with compatibility fallback), avoiding expensive full-set
  listings in the common path.
- Remote sync fetch worker selection is now CPU-aware (`available_parallelism`)
  while still capped by `MAX_REMOTE_FETCH_WORKERS`, reducing oversubscription
  pressure on single-core hosts.
- Ipset restore script generation now skips redundant sort/dedup work when
  entries are already sorted and unique, reducing CPU and allocation overhead on
  the sync hot path.
- Remote cache normalization now formats canonical CIDRs without building an
  intermediate `Vec<String>`, reducing temporary allocations during source
  processing.

## [0.5.0] - 2026-02-18

### Added

- `scripts/install.sh` now supports `--uninstall` for full teardown: best-effort
  flush of firewall/ipset state, systemd timer cleanup, removal of kidobo
  config/data/cache directories, and removal of the installed binary from
  `KIDOBO_INSTALL_DIR` (default `/usr/local/bin`).

### Changed

- TLS backend selection now uses `reqwest` with `rustls-no-provider` and an
  explicit `rustls` `ring` provider, avoiding `aws-lc`/OpenSSL-licensed
  transitive crypto code while preserving offline behavior and command surface.
- Updated `Cargo.lock` to use `bumpalo` `3.20.1` (from `3.20.0`) to clear a
  yanked transitive dependency warning in supply-chain checks.
- Core interval carving and collapse paths now avoid redundant merge/sort passes
  and per-fragment temporary vectors, reducing CPU and allocation pressure
  during `sync`.
- `kidobo sync` now streams effective CIDRs directly into `ipset restore`
  generation (without building intermediate `Vec<String>` entries), reducing
  peak memory use for large sets.
- Remote source fetch workers now use lock-free index scheduling and per-worker
  local buffers before final merge, reducing mutex contention under multi-source
  sync loads.
- Lookup source entries now share source-label storage across file lines, and
  lookup matching deduplicates by source/target indices before allocating output
  strings.
- Remote `.iplist` cache loads now keep only parsed network vectors in memory
  (instead of retaining full cached text alongside parsed CIDRs).
- Added reproducible local performance tooling: Criterion benchmarks for core
  hot paths (`cargo bench --bench core_perf` via
  `scripts/perf/run-benchmarks.sh`), a deterministic lookup RSS/time probe
  (`scripts/perf/measure-lookup-rss.sh`), and a local regression gate script
  (`scripts/perf/check-regressions.sh`) that fails when slowdown/RSS/time
  thresholds are exceeded.

### Fixed

- `scripts/install.sh --init` now recovers from the known `kidobo init` failure
  mode where `systemctl reset-failed kidobo-sync.service` exits with `Unit ...
  not loaded`, and continues by enabling `kidobo-sync.timer`.

## [0.4.0] - 2026-02-17

### Added

- `kidobo sync` now rewrites the local blocklist file before each run by
  collapsing/deduplicating entries, sorting IPv4 before IPv6, trimming
  whitespace, and preserving any header comments so the on-disk list is the
  minimal canonical representation of the same IP set.
- Added interactive `kidobo ban` / `kidobo unban` commands to manage the local
  blocklist file (with `--yes` to auto-remove partial matches) so operators can
  modify the list without editing files manually.

## [0.3.0] - 2026-02-17

### Added

- Added configurable firewall chain action via `ipset.chain_action` with allowed
  values `DROP` (default) and `REJECT` for kidobo chain rules.

### Fixed

- Path resolution no longer hard-fails when the process current directory is
  unavailable unless repo config fallback is explicitly enabled. This allows
  `kidobo init` and other default-path flows to run deterministically.

## [0.2.1] - 2026-02-17

### Changed

- `kidobo lookup` now labels remote matches with the original source URL from
  cache metadata (instead of hashed cache filenames), improving provenance in
  offline lookup output.
- Documentation and maintenance scripts now explicitly use `cargo +nightly udeps
  --all-targets --all-features` for dependency-usage checks to match CI
  behavior.
- Remote conditional-fetch behavior is now shared through a common adapter
  helper, reducing duplicated cache revalidation logic between remote feed and
  GitHub meta loaders.
- `kidobo sync` remote ingestion now keeps parsed CIDRs from cache fetch results
  and avoids reparsing normalized `.iplist` text in worker threads.
- Lookup matching now pre-indexes source CIDR intervals per family, reducing
  repeated overlap scanning work for multi-target lookups.
- Sync/carve normalization now removes redundant collapse/sort/merge passes in
  the core blocklist pipeline while preserving deterministic output ordering.
- Removed the unused `reqwest` `json` feature from dependency configuration.

### Fixed

- Remote feed metadata cache parse/read failures now degrade gracefully to
  metadata-free operation, preserving stale `.iplist` fallback behavior instead
  of hard-failing the source load.
- `kidobo` now exits with code `130` when `SIGINT` is received during command
  execution (after the current command step returns), not only before dispatch.

## [0.2.0] - 2026-02-16

### Changed

- `kidobo init` now runs `systemctl daemon-reload` and `systemctl reset-failed
  kidobo-sync.service` before `systemctl enable --now kidobo-sync.timer` when
  using default system paths (the `KIDOBO_ROOT` sandbox flow still skips
  `systemctl`).
- Added `kidobo flush --cache-only` to clear remote feed cache without touching
  firewall/ipset artifacts.

## [0.1.3] - 2026-02-16

### Changed

- Release automation now resolves release notes from the tag name
  (`release-notes/<tag>.md`) and supports manual reruns for existing tags via
  `workflow_dispatch`.
- `kidobo init` now runs `systemctl daemon-reload` and `systemctl enable --now
  kidobo-sync.timer` automatically when using default system paths (the
  `KIDOBO_ROOT` sandbox flow still skips `systemctl`).

## [0.1.2] - 2026-02-16

### Changed

- Logs are now emitted in a plain `level=<LEVEL> msg=<text>` format without ANSI
  styling or duplicated timestamps, which is easier to read in systemd journal
  output.
- Added configurable remote HTTP request timeout via `remote.timeout_secs`
  (default `30`, range `[1, 3600]`).
- `kidobo init` now prints a deterministic summary of created and unchanged
  paths on successful completion.

### Fixed

- `kidobo sync` now fails early with a clear message when effective IPv4/IPv6
  entries exceed configured `ipset.maxelem`, instead of relying only on a later
  `ipset restore` command failure.
- Command execution now drains `stdout` and `stderr` concurrently while
  processes run, preventing pipe-buffer deadlocks/timeouts on large command
  output.

## [0.1.1] - 2026-02-16

### Added

- `kidobo init` now creates all operational bootstrap artifacts in one run: lock
  file (`sync.lock`), `kidobo-sync.service`, and `kidobo-sync.timer`.
- `kidobo init` systemd service generation now uses the detected `kidobo`
  executable path and includes `KIDOBO_ROOT` in the unit when set.

### Changed

- GitHub meta safelist source is now configurable via `safe.github_meta_url`
  (default remains `https://api.github.com/meta`).
- `kidobo sync` now uses `safe.github_meta_url` from config instead of a
  hard-coded endpoint.

### Fixed

- Config validation now rejects invalid `safe.github_meta_url` values that do
  not start with `http://` or `https://`.

## [0.1.0] - 2026-02-16

### Added

- Initial public release of `kidobo` CLI.
