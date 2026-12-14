# Operating Kidobo

Kidobo runs one-shot commands. `sync` applies saved sources to the selected
firewall backend. `flush` removes managed enforcement. Run the commands below
on the intended Linux host with the required privileges. For configuration keys
and paths, see [Configuration](configuration.md).

- [Set up Kidobo](#first-setup) or [manage the sync timer](#scheduling).
- [Add or remove a ban](#add-and-remove-bans) or [edit feeds and exemptions](#manage-feeds-and-exemptions).
- [Preview a sync](#preview-a-sync) or [apply changes](#apply-routine-changes).
- [Check live enforcement and saved bans](#inspect-live-state-and-saved-bans) or [find offline source matches](#find-offline-source-matches).
- [Read the logs](#logs-and-output-formats) or [troubleshoot a failed command](#when-a-command-fails).
- [Remove managed enforcement](#remove-managed-enforcement) or [uninstall Kidobo](#uninstall-safely).

File inputs, including `--file` target lists, configuration, local sources, and
caches, must resolve to regular files. Kidobo supports symlinks to regular
files and rejects named pipes, sockets, directories, and devices. Save streamed
input to a regular file before passing its path to Kidobo. An absent local
blocklist or temporary-ban file contributes no bans. A dangling symlink to
either file or its directory stops sync before set replacement. Restore the
target or correct the link.

## First setup

Install Kidobo using the [README instructions](../README.md#install), then run
the guided setup in a terminal:

```bash
sudo kidobo setup
```

Setup starts from your existing configuration, reviews choices before saving,
provisions missing files and units, then runs `doctor`. A doctor failure stops
setup before it offers an initial sync or timer activation. If the reviewed configuration changes
while you confirm, restart setup to review the new contents.

The initial sync and scheduled timer have separate confirmations. Declining
the initial sync skips that immediate application, but enabling the timer can
still apply saved settings later. Setup leaves an existing active timer
running, so it may apply settings while setup is in progress. Under
`KIDOBO_ROOT`, unit files stay in that root and no host timer is activated.

### Noninteractive provisioning

`setup` requires terminal input and output. Without both it exits with usage
status before creating files. For automation at default host paths, prepare
the intended configuration first. The following command
immediately enables and starts `kidobo-sync.timer`.

```bash
sudo kidobo init
```

`init` creates missing configuration, data, cache, and systemd unit files
and preserves existing files. See [scheduling](#scheduling) for
how to pause automatic runs while making changes. With `KIDOBO_ROOT`, new
unit files refer to the executable running `init` and stay under that root.

## Apply routine changes

Edit `/etc/kidobo/config.toml` and, if needed,
`/var/lib/kidobo/blocklist.txt`, or use the [configuration commands](#manage-feeds-and-exemptions).
Check the configuration and prerequisites:

```bash
sudo kidobo doctor
```

`doctor` validates the local blocklist's syntax and size. A `FAIL` exits with
status `1`. A cache-access `SKIP` means the read-only probe could not establish
effective writability. See [output formats](#logs-and-output-formats) for human
and JSON reports.

After reviewing the report and resolving failures, apply the changes:

```bash
sudo kidobo sync
```

Repeat sync after source or configuration changes. On iptables, sync leaves
one managed `INPUT` jump per enabled family at position 1. On native nftables,
each enabled family gets a dedicated `kidobo` table with one jump from its
input hook to the managed rules. Use [status and check](#inspect-live-state-and-saved-bans)
to verify the result.

Kidobo exempts tracked `ESTABLISHED,RELATED` traffic in the reply direction
before applying any IP, CIDR, ASN, or feed-based ban. Replies to server-initiated
requests can continue even when the remote address becomes banned. The exemption
returns packets to the host's remaining firewall rules; those rules can still
block them. Incoming traffic on connections initiated by banned clients remains
blocked on all ports, including existing sessions.

Sync and full flush share a firewall lock across storage roots on the same host and network namespace.
Run these commands with the privileges needed for the root-owned lock directory `/run/kidobo`.
Processes sharing a firewall must also share that directory if they have separate mounts. If the
lock is held, wait for the active operation to finish. Kidobo reports custom jumps or references to
its chains so you can review and remove them before retrying. Full flush preserves the affected
chain and sets while continuing independent cleanup.

After upgrading from source-only blocking, run `sudo kidobo sync` to install
this policy. Upgrading the binary alone does not change live rules. Until sync
succeeds, `status` and `check` report legacy wiring as unknown and request sync.
An established-traffic exemption without the reply-direction restriction is also
reported as unknown. Missing connection-tracking support causes sync to fail visibly.

### 6to4 bans and exemptions

6to4 embeds an IPv4 address in an IPv6 prefix under `2002::/16`. For example,
`203.0.113.7` corresponds to `2002:cb00:7107::/48`. An ASN ban can cover the
IPv4 address and still miss a connection from that 6to4 range because the
range need not appear in the ASN's advertised IPv6 prefixes.

Choose a policy for either iptables or nftables. IPv6 enforcement requires
`ipset.enable_ipv6 = true` (the default).

- **Keep the families independent (default).** Leave `firewall.enable_6to4`
  unset or `false`. IPv4 bans and exemptions affect only IPv4. Explicit IPv6
  bans and exemptions still apply, including those under `2002::/16`.
- **Extend IPv4 bans to matching 6to4 ranges.** Set
  `enable_6to4 = true` in `[firewall]`. This preserves access for other 6to4
  clients unless an IPv6 ban applies. Local, temporary, ASN and feed bans
  contribute their IPv4 coverage. Expect roughly one extra IPv6 prefix per
  effective IPv4 CIDR before overlap and exemptions. Large lists can increase
  memory use and sync time or exceed `ipset.maxelem`. IPv4 exemptions also
  exempt the corresponding 6to4 ranges, even from explicit IPv6 bans.
- **Block the entire 6to4 range.** Leave mapping off and run
  `sudo kidobo ban 2002::/16 --no-apply`. This closes the 6to4 gap for ASN
  bans using one IPv6 CIDR before exemptions. It also blocks legitimate 6to4
  clients. With mapping off, only IPv6 exemptions can split this range. To
  switch to selective blocking later, remove the explicit ban with
  `sudo kidobo unban 2002::/16 --no-apply` and enable mapping before syncing.

**When upgrading from v0.17.x**, the first sync with the new default removes
automatic 6to4 bans and exemptions. This includes scheduled syncs. To retain
selective mapping, add the following setting to the new version's configuration
before that sync. Reuse the existing table if present.

```toml
[firewall]
enable_6to4 = true
```

Older versions reject this key. Remove it before downgrading. After choosing
a policy, review `sudo kidobo sync --dry-run`, apply with `sudo kidobo sync`,
then verify a specific address with `sudo kidobo check 2002:cb00:7107::1`.

### Switch firewall backends

Set `backend = "nftables"` under `[firewall]`, install the distro's `nft`
command, and run `sudo kidobo sync`. The timer also applies this choice on
its next scheduled sync. Keep the previous backend's tools available until
the first successful sync. Kidobo verifies the new enforcement for every
enabled family before removing the previous rules. An interrupted switch
or incomplete cleanup can leave both backends enforcing. Correct the reported
failure and rerun sync to finish the switch.

After upgrading, the first native sync or full flush checks for leftover
iptables rules if the runtime receipt is missing or uses version 1. Keep
the old firewall tools available for that check. A successful native sync
writes a version 2 receipt. Later native syncs skip discovery unless a switch
is interrupted or the receipt is lost, for example after a reboot.

To switch back, set `backend = "iptables"`, restore its tools, and run sync
with `nft` still available for cleanup. Keep Kidobo's native tables out of
external firewall persistence scripts. The Kidobo timer rebuilds them after
reboot. If a host firewall reload removes them, rerun Kidobo sync.

When upgrading from v0.16.0–v0.16.2, the first native sync rebuilds each
recognized Kidobo table to add a refresh marker. Routine syncs preserve rule
counters when the action and set timeout match. Leave the empty
`kidobo_refresh_…` chain under Kidobo's control. It protects updates against
stale transactions.

Before downgrading a native installation to v0.17.0 or earlier, use the
current binary to switch to iptables. Complete the sync and confirm that
`sudo kidobo status` verifies the iptables wiring for every enabled family
before installing the older binary. This clears the version 2 receipt that
older versions cannot read and removes native tables with refresh markers.

## Preview a sync

To calculate proposed counts without changing enforcement, run:

```bash
sudo kidobo sync --dry-run
```

The default preview is offline: it uses the local blocklist, active temporary
bans, validated remote-feed and ASN caches, and
cached GitHub metadata when configured. It does not fetch or refresh sources,
write normalized cache data, promote or clean caches, prune temporary entries,
or invoke firewall tools.

The preview requires an existing sync lock file, created by setup or init, and
does not create one itself. A root-owned lock hardened by a mutating command
is readable only by root, so use `sudo` for a normal system installation. If
the lock is held by another command, wait for that command to finish and retry.

`sudo kidobo sync --dry-run --allow-network` explicitly permits remote-feed and
GitHub metadata requests and ASN resolution for that preview. Fetched or
resolved data stays in memory: the command does not stage or promote cache
generations, change saved sources, prune expired records, or touch enforcement.
Both forms apply the normal source bounds and admission checks. A missing or
unusable required offline source, including an unavailable required ASN cache,
fails the preview rather than reporting a partial successful result.

The preview reports separate IPv4/IPv6 proposed counts and capacity outcomes.
It does not enumerate live set members, so the exact live count delta is
unavailable; proposed counts do not establish added or removed CIDRs. Preview
success does not guarantee a later sync will succeed: configuration, source
data, caches, live firewall state, and available capacity can change. The
preview does not record last-sync or freshness receipts. `--allow-network`
requires `--dry-run`. The separate `sync --timer` option profiles a real sync
and cannot be combined with `--dry-run`.

## Scheduling

At default paths, `init` requires an installed binary at
`/usr/local/bin/kidobo` or `/usr/bin/kidobo` for its generated service.
The generated `Type=oneshot` service runs `kidobo sync`; its timer starts two
minutes after boot and schedules another run one hour after the service was
last activated. Missed hourly runs during downtime are not replayed. The generated
service writes journal format logs. To inspect scheduling and the most recent service run, use:

```bash
systemctl status kidobo-sync.timer
systemctl status kidobo-sync.service
```

To pause automatic runs, including across a reboot:

```bash
sudo systemctl disable --now kidobo-sync.timer
```

This leaves existing enforcement in place and does not stop an active sync.
Wait for any active service or manually started sync to finish before making
changes that must remain unapplied. Re-enable scheduling when ready:

```bash
sudo systemctl enable --now kidobo-sync.timer
```

Enabling the timer authorizes subsequent syncs to apply saved settings. To
remove existing enforcement as well, follow [managed cleanup](#remove-managed-enforcement).

## Logs and output formats

Read diagnostics from scheduled runs with:

```bash
journalctl -u kidobo-sync.service
```

Manual runs accept `--log-level` (for example, `sudo kidobo --log-level debug
sync`). `sync --timer` emits per-stage timing logs. Logs always go to stderr;
command output goes to stdout. `KIDOBO_LOG_FORMAT=auto|human|journal` controls
log formatting; `auto` uses human logs on an interactive terminal and journal
fields for redirected or systemd output. `KIDOBO_LOG_COLOR=auto|always|never`
controls log colors, and `NO_COLOR` disables automatic color.

### Human-readable output and pipes

`lookup` prints labeled, streaming records and a totals line for file input. Its human
layout wraps to the detected terminal width, with an 80-column fallback, and
disables color when stdout is redirected, `TERM=dumb`, or `NO_COLOR` is set.
Use `--format tsv` for scripts that consume lookup records and file-mode totals.

`doctor` selects grouped human output when stdout is an interactive terminal
outside systemd, and JSON when stdout is redirected or the command runs
under systemd. `--format human` and `--format json` override that
choice. The JSON report remains on stdout; diagnostics and configured logs stay
on stderr. Explicit human output remains plain text when redirected.

## Inspect live state and saved bans

Running `kidobo` with no arguments opens the read-only status view. It checks
the selected backend's live sets and firewall rules. Entry counts come from
validated live `ipset` headers or nftables set listings. The feed count
describes the saved URL list. Status also counts saved local and temporary bans. It
does not create missing files, elevate privileges, or record sync history. If
permissions or inconsistent observations prevent verification, the affected
fields remain `unknown`. `last_successful_sync` is `null` because Kidobo does
not yet persist a successful-sync receipt. With `KIDOBO_ROOT`, host systemd
timer state is unknown because the alternate root does not identify a host
timer.

Use `kidobo status --format json` for the versioned machine-readable status
report. Its `schema_version` is `1`; nullable observations distinguish missing
state from state that could not be verified. Retry with appropriate privileges
when live fields are unknown.

`sudo kidobo check 203.0.113.7` reports a verdict, live-set observations, and
matching sources for one address. The verdict covers Kidobo's managed rules on
the incoming packet path. Other host rules can also block traffic.

- `BLOCKED BY KIDOBO` means the address is in the live set and the blocking rule
  is active. Tracked replies to server-initiated traffic still follow the host's
  remaining firewall rules.
- `NOT BLOCKED BY KIDOBO` means the probe verified that the address is absent
  from the live set or that the family has no managed blocking wiring. The
  latter also applies when IPv6 is disabled.
- `UNKNOWN` means the evidence is incomplete or inconsistent. For example, if
  IPv6 is disabled but its managed blocking rule is still active, inspect the
  reported wiring and run `sudo kidobo sync` to reconcile it. An incomplete
  backend switch, a pending upgrade check, or an unreadable backend receipt
  also leaves enforcement unknown. Check the reported error before retrying sync.

With the native nftables backend, `check` allows up to 30 seconds for the
address lookup. If the lookup times out or fails, the verdict is `UNKNOWN`
even when the managed set and blocking rule were verified. The command shows
the reason in its output and in the JSON field `family.detail`.

Use `sudo kidobo check IP --format json` for the full probe evidence. The
`offline_matches` field lists saved or cached overlaps, which can be stale or
pending sync. Check `offline_notices` for skipped ASN or GitHub safelist
caches. These notices leave the live verdict unchanged.
See the [compatibility contract](compatibility.md#read-only-inspection-commands)
for exit codes and JSON fields.

`sudo kidobo bans` lists only operator-managed local IP/CIDR and ASN entries. It
does not inspect imported feeds or the live firewall. Temporary records include
expired entries awaiting cleanup; expiry is shown in UTC and a saved expiry
does not prove that `sync` has removed the kernel entry. The default display is
limited to 50 records; use `--limit N` or `--all` to change that bound. Select
`--temporary` or `--permanent` to filter by lifetime, and `--asn` to show only
ASN records. These commands are read-only and do not refresh sources or modify
enforcement.

## Find offline source matches

`sudo kidobo lookup 203.0.113.7` finds source entries that overlap an address
or CIDR. Use `sudo kidobo lookup --file targets.txt` for a list with one
address or CIDR per line. Both forms read local, active temporary, and
compatible cached sources offline. On the default installation,
`bans` and `lookup` need access to root-owned state. With a custom `KIDOBO_ROOT`,
the account that owns the files can run both commands directly.

Lookup reports raw source overlaps, including safelist exemptions. Only when
IPv6 and [6to4 mapping](#6to4-bans-and-exemptions) are enabled do `lookup` and
`check` also search the embedded IPv4 range for targets overlapping `2002::/16`.
Offline matches reflect the saved policy even before sync. A removed feed can
still appear while its cache exists. Use
[live inspection](#inspect-live-state-and-saved-bans) to check enforcement for
one address. An invalid or missing configuration limits lookup to
the local blocklist, active temporary entries, and cached remote sources and
produces warnings for unavailable coverage. A malformed local blocklist line
stops lookup before it prints results and reports the line number.
Use `--format tsv` for scripts; see the [compatibility contract](compatibility.md)
for its record format. Results stream as targets are processed, so a large
number of overlaps does not require retaining all matches. Targets, source
labels, and matched entries escape control characters in both output formats.

## Add and remove bans

### Permanent bans and immediate application

Without `--for`, `sudo kidobo ban 203.0.113.7` and its `--file` form add
permanent entries to the local blocklist. A file supplies one strict IP or
CIDR target per line. Permanent `ban --asn 213412` updates `[asn].banned`;
ASN ban may resolve and cache prefixes, while ASN unban makes a best-effort
cache cleanup. Ban and unban require valid configuration and save local sources
before any enforcement work. Their interactive application behavior is
described below.
ASN arguments accept bare numbers or an `AS` prefix in any ASCII letter case,
such as `AS64496`, `as64496`, `As64496`, and `aS64496`.

An ASN already in `[asn].banned` is reported as already permanently banned.
Permanent ASN requests also remove local blocklist entries that exactly match
the resolved ASN prefixes; overlapping narrower or broader entries remain. This
cleanup counts as a saved change even when the ASN was already present. Removed
local entries subsequently depend on ASN coverage; removing that ASN or a later
prefix change can remove their coverage unless another source supplies it.

When both stdin and stdout are terminals outside systemd, a changed ban or
unban asks whether to run `sync` after saving. Accepting applies the saved
source change immediately; declining leaves enforcement pending and exits
successfully. With piped or redirected output, the default is save-only and no
prompt is shown. `--no-apply` explicitly saves without offering to run sync.
`--apply` requests sync after saving and also runs it when the requested source
already matches the saved state, so it can repair enforcement. If that sync
fails, the command exits nonzero and the saved source remains in place.
Inspect the failure and run
`sudo kidobo sync` again. A failed sync can leave one address family updated
because IPv4 and IPv6 set replacements are separate. If a permanent source
edit reports a directory-sync failure, retry the same ban or unban command.
The changed file can already be visible. The retry confirms durability before
starting a requested sync. This also applies when `ban --asn` saves the ASN
and removes exact duplicates from the local blocklist. The ASN can already
be saved even if confirming the blocklist change fails.

### Temporary bans

Add an expiring local ban with `sudo kidobo ban 203.0.113.7 --for 12h`,
`sudo kidobo ban --file targets.txt --for 3d`, or
`sudo kidobo ban --asn AS64496 64497 --for 7d`. Durations are positive whole
numbers followed by `h` or `d` (case insensitive); whitespace around the
duration is ignored and one day is 24 hours. The expiry clock starts when the
validated change is saved, after ASN resolution when that is required. Banning
an already temporary entry replaces its deadline, even when the new deadline
is sooner. A permanent exact duplicate is kept permanent and cannot be
downgraded by a temporary request. Omitting `--for` keeps the existing
permanent-ban behavior. A later permanent ban of a temporary target adds it
to the permanent source and leaves its temporary record to expire naturally.

Temporary IP/CIDR and ASN entries are stored in
`/var/lib/kidobo/temporary-bans.toml`; they do not alter the blocklist or
`[asn].banned`. `sync` takes the active/expired snapshot after acquiring its
lock. An entry is active when its expiry is later than that cutoff, and a
source edit becomes eligible at the next sync. A ban that expires before its
first sync is never enforced. Expiration takes effect when a later sync
successfully replaces the relevant set; delayed or failed syncs can prolong
enforcement, and another source can continue to block the same address.
After a fully successful enforcement run, Kidobo attempts to remove expired records.
A failed sync can leave one family updated because IPv4 and IPv6 are replaced separately.

With a nonzero `ipset.timeout`, the kernel timeout remains in force for every
set entry. Kidobo warns when adding or renewing a temporary ban and during a
sync with active temporary entries, because kernel expiry can remove it before
the recorded deadline.

### Remove a ban

`unban` removes matching entries from both the permanent and temporary local
stores. Repeated targets that identify the same canonical network count once.
For a partial overlap, approving removal deletes the entire saved entry.
For example, unbanning `203.0.113.7` can remove a saved `203.0.113.0/24`
if you approve the overlap. Interactive runs ask first, including with
`--no-apply`. Noninteractive runs keep partial overlaps unless you pass
`--yes`. Use `--apply` separately to request a sync.

`unban --asn` removes the ASN from both permanent and temporary ASN state.
Each two-file update writes temporary state
first and permanent state second, so a failure on the second write can leave a
partial change. `flush` and `flush --cache-only` preserve the temporary-ban
file.

## Manage feeds and exemptions

Feed and safelist commands edit `remote.urls` and `safe.ips` in the saved
configuration. A manual or scheduled sync applies the changes.
`kidobo config path` prints the selected file path even before initialization.
With a valid file, `sudo kidobo config show` displays effective ipset,
safelist, feed, and ASN settings and identifies explicit, default, and
derived values. It redacts URL credentials and query or fragment values.
The report omits the firewall backend. Read `firewall.backend` in the
selected file to check that choice. It defaults to `iptables`.

### Remote feeds

Run `sudo kidobo sources list` (or `sudo kidobo sources`) to see configured
URLs and validated cache availability. The listing is offline. Refresh time
is unknown when Kidobo has no reliable record of the last refresh.

To add a feed, replace the example URL with the feed you want to use.

```bash
sudo kidobo sources add https://example.org/feed.txt
```

To remove it later, use `sudo kidobo sources remove URL` with the original
feed URL. Adding or removing a URL leaves fetching and cache refresh to sync.

### Safelist exemptions

Run `sudo kidobo allow list` (or `sudo kidobo allow`) to see the saved
exemptions. To exempt an address, add it to the safelist.

```bash
sudo kidobo allow add 203.0.113.7
```

Adding an address or CIDR that expands coverage asks for confirmation in a
terminal. Use `--yes` to approve it in automation. An exact canonical duplicate
leaves the list unchanged. If a broader range already covers the address,
Kidobo saves the narrower exemption without prompting, so it can remain exempt
if you remove the broader range later. An existing IPv4 exemption covers its
[6to4 range](#6to4-bans-and-exemptions) for this comparison only when IPv6
and 6to4 mapping are enabled.

`sudo kidobo allow remove 203.0.113.7` removes the exact canonical entry.
If `203.0.113.0/24` is also on the safelist, that range still exempts the
address. Removal never splits a wider CIDR.

After editing either list, [preview the sync](#preview-a-sync) if desired,
then run `sudo kidobo sync` when you are ready to apply the saved changes.

## Shell completions

Generate shell completion scripts with `kidobo completions bash`,
`kidobo completions zsh`, or `kidobo completions fish`. For a Bash session:

```bash
kidobo completions bash > kidobo.bash
source ./kidobo.bash
```

For persistent installation, put the generated script in your shell's completion
directory. Generation writes only to stdout and does not read configuration or
call system tools. Regenerate and reinstall the script after upgrading Kidobo to
pick up completion changes.

File arguments support path completion, including paths with spaces in Bash.
Zsh also supports URL completion. Filename suggestions are suppressed for
non-path arguments where supported. Fish's generated script omits positional
suggestions, including shell names after `kidobo completions`.

## Remove managed enforcement

`sudo kidobo flush` removes managed firewall rules, address sets, and remote cache.
Full cleanup checks the configured backend's tools before removing rules or clearing
cache. The iptables backend requires `ipset`, `iptables`, and `ip6tables`
even when IPv6 is disabled. The native nftables backend requires `nft`.
Remaining rules from an interrupted backend switch can require both tool sets.
Kidobo leaves an ipset in place if it cannot verify its name, type, and address
family. Full flush reports incomplete cleanup. A sync with IPv6 disabled warns
if it cannot safely remove the old IPv6 set. Check the configured set names
and the reported mismatch before retrying.

Both forms of flush clear the remote-feed and GitHub metadata caches. ASN
prefix caches are stored separately and survive a flush. Cache-only flush
has no firewall-tool prerequisite.
Full flush preserves configuration and saved bans. It also leaves scheduling active:
the next timer-driven sync can recreate enforcement. To keep enforcement
removed, [disable scheduling](#scheduling), wait for active syncs to finish,
then flush. To restore enforcement, run `sudo kidobo sync` and re-enable the
timer if you want automatic runs.

Full `flush` prints what it will remove and asks for confirmation in an
interactive terminal. Declining exits successfully without starting cleanup.
Use `flush --yes` to skip the prompt; noninteractive full flush runs with a
warning unless `--yes` was supplied. `sudo kidobo flush --cache-only` never
asks for confirmation and preserves live enforcement.

## When a command fails

- **Configuration or prerequisite failure:** Read the specific `doctor` check
  or command error. Correct the file or missing prerequisite, rerun `doctor`,
  then run `sync`. Unknown configuration keys and invalid local blocklist
  entries fail validation.
- **Remote feed or GitHub metadata warning:** If a fetch or response
  validation fails, sync uses a validated cache when available. Otherwise,
  sync can proceed without that source. Addresses blocked only by an omitted
  feed can lose coverage, and addresses exempted only by GitHub metadata can
  become blocked. Check the source and redirect destination. Redirects are
  limited to ten hops within the configured URL's origin.

  Only a complete HTTP 200 response can supply a new feed. An empty,
  whitespace-only, or comment-only body supplies an empty list. A matching
  HTTP 304 reuses the validated cache for that resource. Responses such as
  204 or 206 trigger fallback. A feed with data lines and zero valid entries
  is unusable, including as a cached fallback.

  If cache staging fails and no validated fallback exists, sync stops before
  replacing either set. Remote blocklist downloads default to a 16 MiB limit. The
  `KIDOBO_MAX_HTTP_BODY_BYTES` override is capped at 32 MiB, while GitHub
  metadata remains capped at 8 MiB. Normalized remote lists must fit within
  16 MiB, even when the HTTP body limit is higher. An oversized normalized list
  counts as a staging failure. Fix the source or cache problem and rerun `sync`.
- **ASN refresh warning:** A stale cached prefix list can be used when refresh
  fails. Without usable cached prefixes, a failed ASN refresh stops sync
  before either set is replaced. Check `bgpq4` and source connectivity, then
  rerun `sync`.
- **Temporary-ban failure:** Check the temporary state with `kidobo doctor`.
  A missing file means no temporary bans; unreadable or malformed state stops
  sync before set replacement. If an unban reports a partially completed
  update, inspect its diagnostic and rerun the unban command.
- **Kernel-timeout warning:** A nonzero `ipset.timeout` can remove kernel
  entries before their saved expiry. Use `0` if entries should remain until
  a sync applies their removal.
- **Capacity or enforcement failure:** Sync checks every enabled family's
  `maxelem` before replacing either set. A later firewall error can leave a
  partial update. For example, if nftables rejects the IPv4 batch, the new
  cache manifests and the IPv6 update may already be in place. The failed
  IPv4 transaction preserves its previous state. Inspect the diagnostic,
  correct the cause, and rerun `sync`.
- **Cleanup failure:** `sudo kidobo flush` attempts managed firewall and
  remote-cache cleanup and returns `1` if required cleanup remains incomplete.
  `sudo kidobo flush --cache-only` clears only the remote cache and leaves
  live enforcement intact. If uninstall cannot confirm config-aware live cleanup, the
  installer retains the binary and runtime files; inspect the failure before
  attempting uninstall again.

Exit status is `0` for success, help, version, or a declined confirmation; `1`
for runtime, `doctor`, or requested-sync failure; `2` for command-line usage
errors; and `130` for SIGINT. After SIGINT,
an active sync enforcement or full-flush cleanup section finishes its scoped
work unless an operational error prevents it. Check the final diagnostic
before deciding whether to retry.

## Uninstall safely

Uninstall flushes live Kidobo enforcement, then removes the binary and the
configuration, data, and cache directories, including the local blocklist and
temporary bans. Back up any files you want to retain. Even with `KIDOBO_ROOT`,
the flush acts on the current network namespace and the binary is removed
from `KIDOBO_INSTALL_DIR` (default `/usr/local/bin`). Wait for active syncs to
finish and avoid starting other Kidobo commands during uninstall.

```bash
curl -fsSL https://raw.githubusercontent.com/blwarren/kidobo/main/scripts/install.sh | sudo bash -s -- --uninstall
```

Host uninstall checks the full-flush tools before stopping a timer. On a
confirmed non-systemd boot it can proceed when the Kidobo timer is not enabled. If enablement remains,
resolve the reported scheduling state and retry. On a systemd host, uninstall
records the timer's active and enabled states. A linked timer or an unrecognized enablement
state aborts uninstall before scheduling changes. Once the timer is stopped, uninstall checks
the service. Active work, a pending job, or an uncertain service state aborts uninstall.
Wait for existing work to finish and retry.

The installer must complete config-aware `flush` before disabling the timer
or removing artifacts. `--uninstall` authorizes this cleanup; the installer runs
its internal flush with noninteractive input and no additional confirmation,
including when uninstall is started from a terminal. Cleanup output and failures
remain visible. Standalone interactive `kidobo flush` still asks for confirmation.
A missing binary, invalid configuration, held lock, or
cleanup failure preserves the installed files. If uninstall fails or receives HUP, INT, or TERM
before artifact removal, it restores any persistent or runtime enablement it may have changed
and restarts a previously active timer. It reports any restoration failure.

With `KIDOBO_ROOT`, uninstall skips host systemd operations and removes the
runtime files and two managed unit files under the selected root. The flush
uses that root's configuration. Alternate-root cleanup rejects symlinked
intermediate systemd and cache directories and aborts if the root or unit
directory changes during flush.
