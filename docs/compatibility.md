# Operator interfaces and compatibility

Kidobo is currently pre-1.0. The command, output, and path descriptions below
document the current implementation. The compatibility guarantee across
releases begins with 1.0; it does not apply to 0.x releases. Consult the
[release notes](../CHANGELOG.md) before upgrading.

If you pinned a download to `v16.0.0`, `v16.0.1`, or `v16.0.2`, update it
to `v0.16.0`, `v0.16.1`, or `v0.16.2` respectively and use the corresponding
release checksum.

## Compatibility policy for 1.x

Kidobo 1.x keeps the documented operator contract compatible until 2.0. Minor
releases may add commands, options, configuration keys, or output fields where
the existing format permits extension. Security tightening may reject inputs
that were previously accepted, but the change must be called out in release
notes.

The compatibility-sensitive surface includes:

- The documented root status view, `status`, `check`, `bans`, `init`, `doctor`,
  `sync`, `flush`, `lookup`, `ban`, `unban`, `setup`, `sources`, `allow`,
  `config`, and `completions` commands and their documented options.
- Exit status `0` for success, help, and version; `1` for runtime or check
  failure; `2` for usage errors; and `130` for SIGINT.
- Existing configuration keys, accepted value types, and defaults. Unknown
  keys remain errors; additions in minor releases receive documented defaults.
- Default paths under `/etc/kidobo`, `/var/lib/kidobo`, and
  `/var/cache/kidobo`, plus the documented `KIDOBO_ROOT` relocation.
- Existing permanent `ban` and `unban` forms remain available. `ban --for`
  adds temporary IP/CIDR or ASN bans in a separate versioned state file;
  `init` preserves existing temporary state and `doctor` validates it
  read-only. Temporary records use absolute Unix expiry times and become
  effective through the existing one-shot `sync` workflow.
- The `kidobo-sync.service` and `kidobo-sync.timer` names, paths, and one-shot
  timer model. A 1.x release will not turn Kidobo into a resident daemon.
- Installer checksum and version verification, in-place upgrades, and the rule
  that uninstall removes artifacts only after config-aware live cleanup
  succeeds.
- Readability of cache generations written by earlier 1.x releases. New 1.x
  writers may use newer compatible generations while retaining bounded legacy
  readers; rejected or corrupt cache data is never selected.

## Read-only inspection commands

See [live inspection](operations.md#inspect-live-state-and-saved-bans) for
examples and guidance on interpreting verdicts.

Running `kidobo` without a subcommand is compatible with `kidobo status` and
opens the read-only status view. `status` and `check` use versioned JSON when
`--format json` is selected; their reports identify `schema_version: 1`. Status
separates configured feed count from verified live set entry counts. On Unix,
a configuration path containing invalid UTF-8 uses a display string in
`configuration_path` and includes the exact native bytes in `configuration_path_bytes`.
Paths representable as UTF-8 omit the byte array. `last_successful_sync` is
currently always `null`. Unavailable observations appear as `null` or `unknown`.
`status` exits `0` when it produces the report, even if enforcement is
unknown. Automation should inspect the reported fields.
Both backends report enforcement as `unknown` when a migration receipt cannot
be validated or a native receipt awaits the [upgrade check](operations.md#switch-firewall-backends).
Native inspection also reports `unknown` when previous iptables wiring is
present or cannot be ruled out, even after a completed switch.

`check IP` accepts one IPv4 or IPv6 address, not a CIDR. Its verdict is
`blocked`, `not_blocked`, or `unknown` for Kidobo's managed rules on the incoming
packet path. Verified blocked and not-blocked results exit `0`, unknown exits
`1`, and invalid syntax exits `2`. The `offline_matches` array contains
saved or cached overlaps independent of the live verdict. With IPv6 and
[6to4 mapping](operations.md#6to4-bans-and-exemptions) enabled, a 6to4 target
can also match an original IPv4 source label and entry. An empty array can
also mean that the lookup could not run. `offline_notices` includes lookup
errors and warnings for unevaluated ASN and GitHub safelist caches.
`blocked` means incoming traffic is blocked except tracked `ESTABLISHED,RELATED`
packets in the reply direction. This preserves replies to server-initiated
requests, subject to the host's other firewall rules. Incoming traffic on
client-initiated connections remains subject to bans, including existing sessions.
Legacy source-only wiring or an established-traffic exemption without the reply
direction restriction reports `unknown` with sync guidance until the next
successful sync installs the current policy.

`bans` is a read-only inventory of locally saved operator-managed entries. Its
default display limit is 50; `--limit N` and `--all` adjust that bound.
`--temporary`, `--permanent`, and `--asn` filter the inventory. Temporary
records include expired entries until normal cleanup and show absolute expiry
times in UTC. Listing saved state does not imply it is currently enforced.

## Source changes and cleanup confirmation

`ban` and `unban` save local source state first. When both stdin and stdout are
terminals outside systemd, a changed request asks whether to run `sync` after
the save. Declining leaves enforcement pending. Piped or redirected runs save
without prompting or syncing by default. `--no-apply` explicitly selects that
save-only behavior; `--apply` explicitly requests sync, including when there is
no source change. If the requested sync fails, the command returns a runtime
failure while retaining the saved source. Operators can retry with `kidobo
sync`; the existing IPv4/IPv6 partial-update boundary still applies.

`unban --yes` approves only removal of partial overlaps and never approves
sync. Without it, noninteractive runs remove exact matches and preserve partial
overlaps without reading stdin. In an interactive session, the later sync
question remains independent.

`sources` and `allow` inspect or edit saved configuration only. They do not
fetch remote feeds, refresh caches, or update firewall enforcement. Exact
canonical allow duplicates are no-ops. A distinct allow target already
covered by a broader exemption can be saved without expanding coverage or
confirmation. Adding an allow range that expands exemption coverage requires
an interactive default-no confirmation or `--yes`; exact canonical removal
does not split a wider saved range. `config show` redacts URL user information
and query/fragment values. `config path` reports the selected path without
creating the file.

`setup` is an interactive terminal workflow. When stdin or stdout is not a
terminal, it prints guidance and exits with usage status without writing setup
files. Confirming the final review saves the selected changes and preserves unrelated
settings. The initial sync requires a separate confirmation after
provisioning and a successful `doctor` run. At default paths, setup asks separately
whether to enable the scheduled timer after the initial-sync choice.
Enabling it can [trigger sync immediately](operations.md#scheduling).
Under `KIDOBO_ROOT`, unit files are kept under that root and no host timer is
activated. Existing active timers remain active during setup and may apply
saved settings before the wizard completes.

Configuration creation and writes use owner-only access (`0600` on Unix),
including ASN edits. `init` also secures existing config permissions while
preserving its contents. `init` and normal `sync` secure the remote cache
directory to `0700`; offline cache reads require the owning account or suitable
privilege. Read-only commands do not change permissions. See
[configuration permissions](configuration.md#private-configuration-and-caches)
for upgrade guidance.

Cache cleanup rejects a symlinked cache root and uses an open directory
descriptor to keep deletions within that root. If `remote` or `asn` is a
symlink, cleanup removes the link and leaves its target intact.

`sync --dry-run` checks capacity before reporting proposed CIDR and kernel
entry counts per family. It is offline by default and requires the existing sync
lock file. `sync --dry-run --allow-network` explicitly permits feed and GitHub
metadata requests and ASN resolution but still keeps results in memory and does
not promote or clean caches, prune temporary entries, or alter enforcement.
`--allow-network` without `--dry-run` is a usage error. Preview does not enumerate live set
members, so its exact live delta is unavailable; no last-sync or freshness
receipt is inferred. Preview output is human-oriented and has no JSON contract.

`completions bash|zsh|fish` writes the selected shell completion script to
stdout without loading configuration or invoking system tools.

Full `flush` asks for confirmation on an interactive terminal. Declining exits
successfully without cleanup. `flush --yes` skips that prompt; noninteractive
full flush remains available and warns about the removal unless `--yes` is
provided. `flush --cache-only` remains confirmation-free and preserves live
enforcement. Both forms clear [source caches](operations.md#remove-managed-enforcement),
including ASN prefixes, while preserving ASN usage history and saved bans.
Full flush and host uninstall check the selected backend's tools
and any tools needed to clean up an interrupted switch. On iptables this includes
`ip6tables` even for IPv4-only configurations. Native cleanup requires `nft`
and can require [legacy discovery tools](operations.md#switch-firewall-backends).
If cleanup fails, uninstall stops before removing installed artifacts. Live
rules or source caches may already have been removed. See
[Uninstall safely](operations.md#uninstall-safely).

## Machine-readable lookup output

`lookup --format tsv` keeps its current records:

- A match is `target<TAB>source<TAB>matched-entry`. Only with IPv6 and 6to4
  mapping enabled can an IPv6 target match an original IPv4 source entry.
- In file mode, unmatched valid targets appear after the matches as `target<TAB>NO_MATCH`.
- File mode ends with
  `summary: total_ips=N matched_ips=N matched_pct=N%`.
- A valid single target with no matches produces empty stdout and exits successfully.

Invalid targets are reported on stderr and cause exit status `1`. In file
mode, valid targets still produce output. The summary counts identical target
lines once and excludes invalid targets.

Target identity and source text remain raw inside core lookup. At the human
and TSV output boundaries, targets, source labels, and matched entries are
encoded exactly once so they cannot add terminal commands, fields, or records:

- backslash: `\\`
- tab, carriage return, and newline: `\t`, `\r`, and `\n`
- other ASCII controls: `\xNN` with two uppercase hexadecimal digits
- non-ASCII control code points: `\u{…}` with uppercase hexadecimal digits

For URL-derived source labels, Kidobo redacts user information, query values,
and fragments before field encoding. This also applies to labels from legacy
cache metadata. Public URLs and other printable text retain their spelling.

## ASN provider upgrades

Existing configurations that omit `asn.providers` use RIPE first on upgrade.
Set `providers = ["bgpq4"]` under `[asn]` before the first online resolution
with the new version to keep using only IRR data. Old caches are treated as
bgpq4-only results. The first successful refresh writes a metadata comment
above the CIDRs in the same file.

Older versions reject the new configuration key. Before downgrading, remove
it and move aside any RIPE-derived ASN caches if you need bgpq4-only data.
Older readers ignore the metadata and can reuse those prefixes until refresh.

## Published artifact

The release archive `kidobo-vX.Y.Z-linux-x86_64.tar.gz` contains a static
`x86_64-unknown-linux-musl` executable, README, Kidobo's MIT license and
[`THIRD-PARTY-NOTICES.txt`](../THIRD-PARTY-NOTICES.txt). The compatibility check runs
`--version`, `--help`, and an offline lookup on Debian 11 and Alpine 3.22.
See [lifecycle coverage](e2e.md#coverage-and-outcomes) for distributions used
to test firewall enforcement, systemd, upgrades, and uninstall.

The installer requires Bash and its documented command-line tools. The default
firewall backend requires `ipset` and `iptables`/`ip6tables`. The native
nftables backend requires `nft` and may require
[iptables tools](operations.md#switch-firewall-backends) on each sync or inspection.
Finish a pending switch before downgrading because older binaries cannot read
version 3 runtime receipts. The supplied timer requires systemd. Guided setup and
`doctor` require `bgpq4` only when it is the sole configured ASN provider.
The `binary_bgpq4` check reports `SKIP` when disabled or missing with RIPE enabled.
Resolver usage appears in the existing `checks` array. See
[ASN resolution](operations.md#asn-resolution).
