# Operating Kidobo

Kidobo runs one-shot commands. `sync` applies saved sources to the selected
firewall backend. `flush` removes managed enforcement. Run the commands below on
the intended Linux host with the required privileges. For configuration keys and
paths, see [Configuration](configuration.md).

- [Set up Kidobo](#first-setup) or [manage the sync timer](#scheduling).
- [Add or remove a ban](#add-and-remove-bans) or [edit feeds and
  exemptions](#manage-feeds-and-exemptions).
- [Preview a sync](#preview-a-sync) or [apply changes](#apply-routine-changes).
- [Check live enforcement and saved bans](#inspect-live-state-and-saved-bans) or
  [find offline source matches](#find-offline-source-matches).
- [Read the logs](#logs-and-output-formats) or [troubleshoot a failed
  command](#when-a-command-fails).
- [Remove managed enforcement](#remove-managed-enforcement) or [uninstall
  Kidobo](#uninstall-safely).

Configuration, local sources, caches, and [target files](#target-files) must
resolve to regular files. Reads follow symlinks to regular files and reject
named pipes, sockets, directories, and devices. Save streamed input to a file.

When Kidobo rewrites the configuration, blocklist, or temporary bans, it
atomically replaces the file at the configured path. If the file itself is a
symlink, the new file replaces the link and the original target keeps its old
contents. A dangling symlink to a local ban file or its directory stops sync
before set replacement. Restore the target or fix the link.

## First setup

Install Kidobo using the [README instructions](../README.md#install), then run
the guided setup in a terminal:

```bash
sudo kidobo setup
```

Setup starts from your existing configuration, reviews choices before saving,
provisions missing files and units, then runs `doctor`. A doctor failure stops
setup before it offers an initial sync or timer activation. If the reviewed
configuration changes while you confirm, restart setup to review the new
contents.

The initial sync and timer have separate confirmations. Enabling the timer can
trigger an immediate sync even if you declined the first sync. An active timer
keeps running during setup. To defer application, [pause
scheduling](#scheduling) before setup and decline both prompts. Under
`KIDOBO_ROOT`, unit files stay in that root and setup leaves host scheduling
alone.

### Noninteractive provisioning

`setup` requires terminal input and output. Without both it exits with usage
status before creating files. For automation at default host paths, prepare
[`/etc/kidobo/config.toml`](configuration.md) with the intended feeds and
exemptions first. The following command requires running systemd and starts
`kidobo-sync.timer`, which can run sync immediately.

```bash
sudo kidobo init
```

`init` creates missing configuration and data files, cache directories, and
systemd units before activating the timer. It preserves existing file contents.
With `--init`, the installer replaces the binary before running `kidobo init`.
If activation fails, the binary and provisioned files remain in place. Correct
the reported problem, check [the service path](#scheduling), and retry `sudo
kidobo init` when ready to apply the configuration. With `KIDOBO_ROOT`, new
units refer to the executable running `init` and stay under that root without
host activation.

## Apply routine changes

Edit `/etc/kidobo/config.toml` and, if needed, `/var/lib/kidobo/blocklist.txt`,
or use the [configuration commands](#manage-feeds-and-exemptions). Check the
configuration and prerequisites:

```bash
sudo kidobo doctor
```

`doctor` checks that the local blocklist exists and validates its syntax and
size. A missing blocklist fails this check even though sync treats it as empty.
Both commands accept a missing temporary-ban file as empty. A `FAIL` exits with
status `1`. A cache-access `SKIP` means the read-only probe could not establish
effective writability. See [output formats](#logs-and-output-formats) for human
and JSON reports.

After reviewing the report and resolving failures, apply the changes:

```bash
sudo kidobo sync
```

Repeat sync after source or configuration changes. On iptables, sync leaves one
managed `INPUT` jump per enabled family at position 1. On native nftables, each
enabled family gets a dedicated `kidobo` table with one jump from its input hook
to the managed rules. Use [status and check](#inspect-live-state-and-saved-bans)
to verify the result.

Kidobo exempts tracked `ESTABLISHED,RELATED` traffic in the reply direction
before applying any IP, CIDR, ASN, or feed-based ban. Replies to
server-initiated requests can continue even when the remote address becomes
banned. The exemption returns packets to the host's remaining firewall rules;
those rules can still block them. Incoming traffic on connections initiated by
banned clients remains blocked on all ports, including existing sessions.

Sync and full flush share a firewall lock across storage roots on the same host
and network namespace. Run these commands with the privileges needed for the
root-owned lock directory `/run/kidobo`. Processes sharing a firewall must also
share that directory if they have separate mounts. If the lock is held, wait for
the active operation to finish. Kidobo reports custom jumps or references to its
chains so you can review and remove them before retrying. Full flush preserves
the affected chain and sets while continuing independent cleanup.

After upgrading from source-only blocking, run `sudo kidobo sync` to install
this policy. Upgrading the binary alone does not change live rules. Until sync
succeeds, `status` and `check` report legacy wiring as unknown and request sync.
An established-traffic exemption without the reply-direction restriction is also
reported as unknown. Missing connection-tracking support causes sync to fail
visibly.

### 6to4 bans and exemptions

6to4 embeds an IPv4 address in an IPv6 prefix under `2002::/16`. For example,
`203.0.113.7` corresponds to `2002:cb00:7107::/48`. An ASN ban can cover the
IPv4 address and still miss a connection from that 6to4 range because the range
need not appear in the ASN's advertised IPv6 prefixes.

Choose a policy for either iptables or nftables. IPv6 enforcement requires
`ipset.enable_ipv6 = true` (the default).

- **Keep the families independent (default).** Leave `firewall.enable_6to4`
  unset or `false`. IPv4 bans and exemptions affect only IPv4. Explicit IPv6
  bans and exemptions still apply, including those under `2002::/16`.
- **Extend IPv4 bans to matching 6to4 ranges.** Set `enable_6to4 = true` in
  `[firewall]`. This preserves access for other 6to4 clients unless an IPv6 ban
  applies. Local, temporary, ASN and feed bans contribute their IPv4 coverage.
  Expect roughly one extra IPv6 prefix per effective IPv4 CIDR before overlap
  and exemptions. Large lists can increase memory use and sync time or exceed
  `ipset.maxelem`. IPv4 exemptions also exempt the corresponding 6to4 ranges,
  even from explicit IPv6 bans.
- **Block the entire 6to4 range.** Leave mapping off and run `sudo kidobo ban
  2002::/16 --no-apply`. This closes the 6to4 gap for ASN bans using one IPv6
  CIDR before exemptions. It also blocks legitimate 6to4 clients. With mapping
  off, only IPv6 exemptions can split this range. To switch to selective
  blocking later, remove the explicit ban with `sudo kidobo unban 2002::/16
  --no-apply` and enable mapping before syncing.

**Upgrading from automatic mapping.** Binaries built from the v0.17.0 and
v0.17.1 tags map automatically when IPv6 is enabled and reject
`firewall.enable_6to4`. A source build can report the same version and support
the new setting. With a valid configuration, check for `firewall.enable_6to4` in
`sudo kidobo config show` to identify a build that supports it.

The first sync with mapping disabled removes automatic 6to4 bans and exemptions.
To keep selective mapping, [pause scheduling](#scheduling) before upgrading,
install the new binary without `--init`, and add the following setting before
any sync. Reuse the existing table if present.

```toml
[firewall]
enable_6to4 = true
```

Review `sudo kidobo sync --dry-run`, apply with `sudo kidobo sync`, then verify
a specific address with `sudo kidobo check 2002:cb00:7107::1`. Resume scheduling
if desired. Remove the key before downgrading to a build that rejects it.

### Switch firewall backends

Changing which variant the system's `iptables` or `ip6tables` command runs can
leave the previous rules active. Run `sudo kidobo sync` after an alias change.
Kidobo checks each family independently, even on the first run after an upgrade.

- If the alias uses `nf_tables` and a legacy `filter` table exists, keep
  `iptables-legacy` or `ip6tables-legacy` available for that family.
- If the alias uses `legacy`, keep `iptables-nft` or `ip6tables-nft` available
  to check the other variant.

If Kidobo cannot verify the other variant, `check` and `status` report unknown
enforcement. Sync stops for an affected enabled family. Disabled IPv6 cleanup
warns and retries on the next sync. Full flush and uninstall require successful
inspection of both families. Restore any missing tools and retry the operation.

Set `backend = "nftables"` under `[firewall]`, install the distro's `nft`
command, and run `sudo kidobo sync`. The timer also applies this choice on its
next scheduled sync. Kidobo verifies the new enforcement for every enabled
family before removing the previous rules. An interrupted switch or incomplete
cleanup can leave both backends enforcing. Correct the reported failure and
rerun sync to finish the switch.

Every native sync and full flush checks both families for leftover iptables
rules, including rules restored by a host firewall reload. Native `status` and
`check` also look for old rules in each family they inspect. Keep these tools
available whenever the corresponding tables or chains exist.

- A legacy `filter` table requires `iptables-legacy` or `ip6tables-legacy` for
  inspection, even if all its rules belong to another application.
- Kidobo chains in the nftables compatibility tables require `iptables-nft` or
  `ip6tables-nft`. Removing referenced ipsets also requires `ipset`.

Native `doctor` checks `nft` but does not verify these conditional tools. If
discovery fails, restore the reported command and retry.

To switch back, set `backend = "iptables"`, restore its tools, and run sync with
`nft` still available for cleanup. Keep Kidobo's native tables out of external
firewall persistence scripts. The Kidobo timer rebuilds them after reboot. If a
host firewall reload removes them, rerun Kidobo sync.

When upgrading from v0.16.0–v0.16.2, the first native sync rebuilds each
recognized Kidobo table to add a refresh marker. Routine syncs preserve rule
counters when the action and set timeout match. Leave the empty
`kidobo_refresh_…` chain under Kidobo's control. It protects updates against
stale transactions.

Finish any interrupted switch with the current binary before downgrading.
Pending switches can use a version 3 or 4 runtime receipt that older binaries
cannot read. Rerun sync and verify each enabled family with `sudo kidobo
status`.

Before downgrading a native installation to v0.17.0 or earlier, use the current
binary to switch to iptables. Complete the sync and confirm that `sudo kidobo
status` verifies the iptables wiring for every enabled family before installing
the older binary. This clears the version 2 receipt that older versions cannot
read and removes native tables with refresh markers.

## Preview a sync

To calculate proposed counts without changing enforcement, run:

```bash
sudo kidobo sync --dry-run
```

The default preview is offline. It uses the local blocklist, active temporary
bans, configured exemptions, and validated remote-feed and ASN caches. It does
not fetch or refresh sources, write normalized cache data, promote or clean
caches, prune temporary entries, or invoke firewall tools.

The preview requires an existing sync lock file, created by setup or init, and
does not create one itself. A root-owned lock hardened by a mutating command is
readable only by root, so use `sudo` for a normal system installation. If the
lock is held by another command, wait for that command to finish and retry.

`sudo kidobo sync --dry-run --allow-network` explicitly permits remote-feed
requests and ASN resolution for that preview. Fetched or resolved data stays in
memory. The command does not stage or promote cache generations, change saved
sources, prune expired records, or touch enforcement. Both forms apply the
normal source bounds and admission checks. A missing or unusable required
offline source, including an unavailable required ASN cache, fails the preview
rather than reporting a partial successful result.

The preview checks `ipset.maxelem` for each enabled family. Exceeding the limit
fails the preview before it prints the summary. On success the table shows
proposed CIDRs and kernel entries per family. One proposed `/0` becomes two `/1`
entries, using two slots on either backend.

Preview does not enumerate live members or calculate additions and removals.
Configuration, sources, caches, live rules, and capacity can change before the
next sync. Preview records no sync history or freshness receipts.
`--allow-network` requires `--dry-run`. The separate `sync --timer` option
profiles a real sync and cannot be combined with `--dry-run`.

## Scheduling

At default paths, `init` looks for an executable at `/usr/local/bin/kidobo`
first, then `/usr/bin/kidobo`. A new service uses that path. Existing units keep
their contents. After moving the binary, use `systemctl cat kidobo-sync.service`
to check `ExecStart`. If it points to the old binary, correct the unit and run
`sudo systemctl daemon-reload` before resuming scheduling.

The generated `Type=oneshot` service runs `kidobo sync` and writes journal logs.
The default timer schedules a run two minutes after boot. **Starting the timer
after that deadline can trigger sync immediately.** The next run is due one hour
after the service was last activated. Missed hourly runs during downtime are not
replayed. To inspect scheduling and the last run, use:

```bash
systemctl status kidobo-sync.timer
systemctl status kidobo-sync.service
```

To pause automatic runs, including across a reboot:

```bash
sudo systemctl disable --now kidobo-sync.timer
```

This leaves existing enforcement in place and does not stop an active sync. Wait
for any active service or manually started sync to finish before making changes
that must remain unapplied. Re-enable scheduling when ready:

```bash
sudo systemctl enable --now kidobo-sync.timer
```

To remove existing enforcement while scheduling is paused, follow [managed
cleanup](#remove-managed-enforcement).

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

In noninteractive sync logs, the final ipset or nftables counts describe the
entries submitted to the backend. The `sync completed` line counts normalized
networks. A `/0` counts as one network and two submitted entries.

For ASN bans, `sync --timer` also reports `ASN resolution` within the
`load_sources` stage. Use `wall_ms` to see how much of that stage went to ASN
resolution, including cache reads and writes. Each provider's `elapsed_ms` total
sums its attempts and can exceed wall time when requests overlap. A fully cached
run shows zero attempts. `cache_hits` counts fresh entries, `stale_hits` counts
stale entries and `fallbacks` counts successful backup lookups.

### Human-readable output and pipes

The sync summary counts a source that supplied fallback cache data as both
loaded and degraded. An unavailable source counts only as degraded. Disabled
sources count toward neither total.

`lookup` prints labeled, streaming records and a totals line for file input. Its
human layout wraps to the detected terminal width, with an 80-column fallback,
and disables color when stdout is redirected, `TERM=dumb`, or `NO_COLOR` is set.
Use `--format tsv` for scripts that consume lookup records and file-mode totals.

`doctor` selects grouped human output when stdout is an interactive terminal
outside systemd, and JSON when stdout is redirected or the command runs under
systemd. `--format human` and `--format json` override that choice. The JSON
report remains on stdout; diagnostics and configured logs stay on stderr.
Explicit human output remains plain text when redirected.

## Inspect live state and saved bans

Running `kidobo` with no arguments opens the read-only status view. It checks
the selected backend's live sets and firewall rules. Entry counts come from
validated live `ipset` headers or nftables set listings. The feed count
describes the saved URL list. Status also counts saved local and temporary bans.
It does not create missing files, elevate privileges, or record sync history. If
permissions or inconsistent observations prevent verification, the affected
fields remain `unknown`. `last_successful_sync` is `null` because Kidobo does
not yet persist a successful-sync receipt. With `KIDOBO_ROOT`, host systemd
timer state is unknown because the alternate root does not identify a host
timer.

Use `kidobo status --format json` for the versioned machine-readable report
(`schema_version` 1). A successful report can contain `null` or `unknown`
observations. Check the enforcement fields before relying on the result. Retry
with appropriate privileges when live fields are unknown.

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
  backend switch, a pending upgrade check, or an unreadable backend receipt also
  leaves enforcement unknown. Check the reported error before retrying sync.

With the native nftables backend, `check` allows up to 30 seconds for the
address lookup. If the lookup times out or fails, the verdict is `UNKNOWN` even
when the managed set and blocking rule were verified. The command shows the
reason in its output and in the JSON field `family.detail`.

Use `sudo kidobo check IP --format json` for the full probe evidence. The
`offline_matches` field lists saved or cached overlaps, which can be stale or
pending sync. Check `offline_notices` for skipped ASN caches. See the
[compatibility contract](compatibility.md#read-only-inspection-commands) for
exit codes and JSON fields.

`sudo kidobo bans` lists only operator-managed local IP/CIDR and ASN entries. It
does not inspect imported feeds or the live firewall. Temporary records include
expired entries awaiting cleanup; expiry is shown in UTC and a saved expiry does
not prove that `sync` has removed the kernel entry. The default display is
limited to 50 records; use `--limit N` or `--all` to change that bound. Select
`--temporary` or `--permanent` to filter by lifetime, and `--asn` to show only
ASN records. These commands are read-only and do not refresh sources or modify
enforcement.

## Find offline source matches

`sudo kidobo lookup 203.0.113.7` finds source entries that overlap an address or
CIDR. Use `sudo kidobo lookup --file targets.txt` for a [target
file](#target-files). Both forms read local, active temporary, and compatible
cached sources offline. On the default installation, `bans` and `lookup` need
access to root-owned state. With a custom `KIDOBO_ROOT`, the account that owns
the files can run both commands directly.

Lookup reports raw source overlaps, including safelist exemptions. Only when
IPv6 and [6to4 mapping](#6to4-bans-and-exemptions) are enabled do `lookup` and
`check` also search the embedded IPv4 range for targets overlapping `2002::/16`.
Offline matches reflect the saved policy even before sync. A removed feed can
still appear while its cache exists. Use [live
inspection](#inspect-live-state-and-saved-bans) to check enforcement for one
address. An invalid or missing configuration limits lookup to the local
blocklist, active temporary entries, and cached remote sources and produces
warnings for unavailable coverage. A malformed local blocklist line stops lookup
before it prints results and reports the line number. Use `--format tsv` for
scripts; see the [compatibility contract](compatibility.md) for its record
format. Results stream as targets are processed, so a large number of overlaps
does not require retaining all matches. Targets, source labels, and matched
entries escape control characters in both output formats.

## Add and remove bans

### Target files

`ban`, `unban`, and `lookup` accept `--file` with a UTF-8 file up to 2 MiB.
Supply one IP or CIDR per line. Blank lines and comments are invalid here, even
though the [local blocklist](configuration.md#safelist-and-sources) allows them.
Any invalid target prevents `ban` and `unban` from saving changes. `lookup`
still reports valid targets and exits with status `1`.

### Permanent bans and immediate application

Without `--for`, `sudo kidobo ban 203.0.113.7` and its `--file` form add
permanent entries to the local blocklist. Ban and unban require valid
configuration and save local sources before any enforcement work.

`sudo kidobo ban --asn 213412` resolves prefixes and updates `[asn].banned`.
Kidobo can cache the prefixes and tries to clear the cache on ASN unban. ASN
arguments accept bare numbers or an `AS` prefix in any ASCII letter case, such
as `AS64496`, `as64496`, `As64496`, and `aS64496`.

After saving a permanent ASN ban, Kidobo tries to remove local entries that
exactly match its resolved prefixes. Narrower and broader entries remain. If the
ASN is already banned, Kidobo reports that and still attempts cleanup. Removing
duplicates counts as a saved change. Those prefixes then depend on continued ASN
coverage unless another source also supplies them.

Duplicate cleanup can fail with a warning while the ASN ban succeeds. Any
remaining local entries still apply after `unban --asn`. Check `sudo kidobo bans
--permanent --all`, correct the reported problem, and retry the ASN ban while it
is still wanted.

When both stdin and stdout are terminals outside systemd, a changed ban or unban
asks whether to run `sync` after saving. Accepting applies the saved source
change immediately; declining leaves enforcement pending and exits successfully.
With piped or redirected output, the default is save-only and no prompt is
shown. `--no-apply` explicitly saves without offering to run sync. `--apply`
requests sync after saving and also runs it when the requested source already
matches the saved state, so it can repair enforcement. If that sync fails, the
command exits nonzero and the saved source remains in place. Inspect the failure
and run `sudo kidobo sync` again. A failed sync can leave one address family
updated because IPv4 and IPv6 set replacements are separate. If a permanent
source edit reports a directory-sync failure, retry the same ban or unban
command. The changed file can already be visible. The retry confirms durability
before starting a requested sync. This also applies when `ban --asn` saves the
ASN and removes exact duplicates from the local blocklist. The ASN can already
be saved even if confirming the blocklist change fails.

### ASN resolution

Kidobo sends the requested ASN to [RIPEstat RIS
Prefixes](https://stat.ripe.net/docs/data-api/api-endpoints/ris-prefixes) over
HTTPS by default. It requests observed origin routes for both families,
excluding transit routes, private space, host routes and default routes. The
backup, `bgpq4`, queries its configured Internet Routing Registry for registered
prefixes. Coverage can differ. Neither provider accepts a default route for an
ASN ban. A broader prefix can still block a more-specific route originated by
another ASN.

To keep all ASN requests on bgpq4, add `providers = ["bgpq4"]` to the existing
`[asn]` table. See [provider settings](configuration.md#safelist-and-sources)
for other choices. Review the [RIPEstat
terms](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/)
when enabling RIPE.

Kidobo uses the first valid, nonempty result. Either family can be empty. If
RIPE reports `no originating prefixes`, its snapshot contains no matching routes
in either family. Kidobo tries the next provider, as it does for an invalid
response. If all providers fail, Kidobo warns and can reuse cached prefixes from
an enabled provider. Without usable prefixes, the ban or sync fails.

When RIPE is first, Kidobo sends the first required lookup alone, then allows up
to four simultaneous RIPE lookups. This applies to sync, online preview and
multi-ASN bans. HTTP 429 or an API maintenance notice stops new RIPE requests
for that batch. Requests already in progress can finish. Kidobo runs bgpq4
lookups one at a time.

The default refresh interval is 24 hours from successful retrieval, including
backup results. RIS snapshots are scheduled at 00:00, 08:00 and 16:00 UTC.
Publication can lag. With a shorter interval, Kidobo avoids repeating a RIPE
request before the next possible snapshot. Kidobo bases refresh on retrieval and
snapshot times independently of the API's JSON `expiry` value.

If the cached prefixes came from RIPE and their snapshot is more than 24 hours
old, the next online resolution tries providers in the configured order, even
after a recent fetch or with a longer refresh interval. A valid old snapshot can
still supply prefixes and remains eligible for retry on subsequent online runs.
Kidobo warns once per batch, naming the ASN when one is affected or reporting
the count when several are affected. Use `--log-level debug` for individual
details. Snapshot age alone leaves the sync degraded-source count unchanged.
Online preview follows the same refresh rules and keeps its results in memory.

Kidobo rejects RIPE snapshots older than the last recorded snapshot. A bgpq4
refresh follows the configured retrieval interval and can retain the RIPE
timestamp for that regression check. Changing the provider list forces an online
refresh. Offline inspection can still show a disabled provider's cached prefixes
with a warning.

Inspect `/var/cache/kidobo/asn/as213412.iplist` for the selected provider, fetch
time and snapshot metadata. Fetch and snapshot times are Unix seconds. Each
cache is limited to 8 MiB. RIPE responses use the [HTTP body
limit](#when-a-command-fails).

Run `sudo kidobo doctor --format human` for today's and the last 30 UTC days'
request counts, failures, successful fallbacks and average time per attempt. One
RIPE lookup normally makes one HTTP request. A bgpq4 lookup normally starts two
processes. A process that starts and then fails or times out counts as an
invocation. A launch failure counts as a failed attempt with no process started
for that family. The owner-only `asn/usage.json` under the cache root stores
daily aggregates without ASNs or prefixes. Missing or damaged history does not
block sync. Move damaged history aside to start over.

Scheduled runs log per-provider totals to the journal. Use `--log-level debug`
for individual lookups. Network previews log activity without saving counters.
Counts are local to this storage root. Kidobo warns at 1,000 recorded RIPE
requests in a UTC day. RIPE [asks regular high-volume users to
register](https://stat.ripe.net/docs/data-api/ripestat-data-api).

### Temporary bans

Add an expiring local ban with `sudo kidobo ban 203.0.113.7 --for 12h`, `sudo
kidobo ban --file targets.txt --for 3d`, or `sudo kidobo ban --asn AS64496 64497
--for 7d`. Durations are positive whole numbers followed by `h` or `d` (case
insensitive); whitespace around the duration is ignored and one day is 24 hours.
The expiry clock starts when the validated change is saved, after ASN resolution
when that is required. Banning an already temporary entry replaces its deadline,
even when the new deadline is sooner. A permanent exact duplicate is kept
permanent and cannot be downgraded by a temporary request. Omitting `--for`
keeps the existing permanent-ban behavior. A later permanent ban of a temporary
target adds it to the permanent source and leaves its temporary record to expire
naturally.

Temporary IP/CIDR and ASN entries are stored in
`/var/lib/kidobo/temporary-bans.toml`; they do not alter the blocklist or
`[asn].banned`. `sync` takes the active/expired snapshot after acquiring its
lock. An entry is active when its expiry is later than that cutoff, and a source
edit becomes eligible at the next sync. A ban that expires before its first sync
is never enforced. Expiration takes effect when a later sync successfully
replaces the relevant set; delayed or failed syncs can prolong enforcement, and
another source can continue to block the same address. After a fully successful
enforcement run, Kidobo attempts to remove expired records. A failed sync can
leave one family updated because IPv4 and IPv6 are replaced separately.

With a nonzero `ipset.timeout`, the kernel timeout remains in force for every
set entry. Kidobo warns when adding or renewing a temporary ban and during a
sync with active temporary entries, because kernel expiry can remove it before
the recorded deadline.

### Remove a ban

`unban` removes matching entries from both the permanent and temporary local
stores. Repeated targets that identify the same canonical network count once.
For a partial overlap, approving removal deletes the entire saved entry. For
example, unbanning `203.0.113.7` can remove a saved `203.0.113.0/24` if you
approve the overlap. Interactive runs ask first, including with `--no-apply`.
Declining keeps partial overlaps and still removes exact matches. Noninteractive
runs keep partial overlaps unless you pass `--yes`. Use `--apply` separately to
request a sync.

`unban --asn` removes the ASN from both permanent and temporary ASN state. Each
two-file update writes temporary state first. A failure updating permanent state
can leave a partial change. If the temporary file changes but directory
synchronization fails, fix the reported error and repeat the unban. The retry
confirms durability before deleting ASN caches or running a requested sync. Both
forms of `flush` preserve the temporary-ban file.

## Manage feeds and exemptions

Feed and safelist commands edit `remote.urls` and `safe.ips` in the saved
configuration. A manual or scheduled sync applies the changes. `kidobo config
path` prints the selected file path even before initialization. With a valid
file, `sudo kidobo config show` displays effective 6to4, ipset, safelist, feed,
and ASN settings. It identifies explicit, default, and derived values and
redacts URL credentials and query or fragment values. The report omits the
firewall backend. Read `firewall.backend` in the selected file to check that
choice. It defaults to `iptables`.

If Kidobo cannot confirm configuration durability, the file is already visible.
A scheduled sync may apply it. Correct the filesystem error and repeat the
command before applying changes manually. Even unchanged edits take the lock and
confirm the saved directory entry without rewriting the file. Repeating `sources
add` for an existing URL still reports a duplicate after this check.

### Remote feeds

Run `sudo kidobo sources list` (or `sudo kidobo sources`) to see configured URLs
and validated cache availability. The listing is offline. Refresh time is
unknown when Kidobo has no reliable record of the last refresh.

To add a feed, replace the example URL with the feed you want to use.

```bash
sudo kidobo sources add https://example.org/feed.txt
```

To remove it later, use `sudo kidobo sources remove URL` with the original feed
URL. Kidobo compares normalized URLs. Adding a duplicate fails, and removal
deletes all equivalent entries or leaves the file unchanged if none match. Sync
handles fetching and cache refresh.

### Safelist exemptions

Inbound GitHub webhooks are subject to the same source bans as other
client-initiated traffic. If an integration relied on the former GitHub metadata
safelist, add the required source addresses to `safe.ips` or use `kidobo allow
add` before the next manual or scheduled sync.

Run `sudo kidobo allow list` (or `sudo kidobo allow`) to see the saved
exemptions. To exempt an address, add it to the safelist.

```bash
sudo kidobo allow add 203.0.113.7
```

Adding an address or CIDR that expands coverage asks for confirmation in a
terminal. Use `--yes` to approve it in automation. An exact canonical duplicate
leaves the list unchanged. If a broader range already covers the address, Kidobo
saves the narrower exemption without prompting, so it can remain exempt if you
remove the broader range later. An existing IPv4 exemption covers its [6to4
range](#6to4-bans-and-exemptions) for this comparison only when IPv6 and 6to4
mapping are enabled.

`sudo kidobo allow remove 203.0.113.7` removes the exact canonical entry. If
`203.0.113.0/24` is also on the safelist, that range still exempts the address.
Removal never splits a wider CIDR.

After editing either list, [preview the sync](#preview-a-sync) if desired, then
run `sudo kidobo sync` when you are ready to apply the saved changes.

## Shell completions

Generate shell completion scripts with `kidobo completions bash`, `kidobo
completions zsh`, or `kidobo completions fish`. For a Bash session:

```bash
kidobo completions bash > kidobo.bash
source ./kidobo.bash
```

For persistent installation, put the generated script in your shell's completion
directory. Generation writes only to stdout and does not read configuration or
call system tools. Regenerate and reinstall the script after upgrading Kidobo to
pick up completion changes.

File arguments support path completion, including paths with spaces in Bash. Zsh
also supports URL completion. Filename suggestions are suppressed for non-path
arguments where supported. Fish's generated script omits positional suggestions,
including shell names after `kidobo completions`.

## Remove managed enforcement

`sudo kidobo flush` removes managed firewall rules, address sets, and source
caches. Full cleanup checks the configured backend's tools before removing rules
or clearing caches. The iptables backend requires `ipset`, `iptables`, and
`ip6tables` even when IPv6 is disabled. Native cleanup requires `nft`. Both
backends may need [iptables discovery and cleanup
tools](#switch-firewall-backends). An interrupted switch can require both tool
sets. Full flush also checks recorded iptables variants and set names, even if
the system aliases or configuration have changed. If cleanup fails, correct the
reported error and repeat the flush with the current binary. Kidobo leaves an
ipset in place if it cannot verify its name, type, and address family. Full
flush reports incomplete cleanup. A sync with IPv6 disabled warns if it cannot
safely remove the old IPv6 set. Check the configured set names and the reported
mismatch before retrying.

Both forms of flush clear the remote cache directory, all ASN prefix caches
including legacy files and saved snapshot history, and the obsolete blocklist
normalization cache. Both preserve `asn/usage.json` for `doctor` and the daily
RIPE request warning, `sync.lock`, configuration, and saved bans. Cache-only
flush has no firewall-tool prerequisite. Kidobo ignores old GitHub metadata
cache files. Normal cache cleanup removes them with the rest of the remote cache
directory.

After a flush, sync must resolve each required ASN online. If the providers
cannot supply usable prefixes, sync stops before replacing either set. Offline
`lookup` cannot match those ASN prefixes until the cache is rebuilt. An offline
preview also fails when a required ASN cache is missing. Use `sync --dry-run
--allow-network` to preview with online results in memory.

Full flush leaves scheduling active, so the next timer-driven sync can recreate
enforcement. To keep enforcement removed, [disable scheduling](#scheduling),
wait for active syncs to finish, then flush. To restore enforcement, run `sudo
kidobo sync` and re-enable the timer if you want automatic runs.

Full `flush` prints what it will remove and asks for confirmation in an
interactive terminal. Declining exits successfully without starting cleanup. Use
`flush --yes` to skip the prompt; noninteractive full flush runs with a warning
unless `--yes` was supplied. `sudo kidobo flush --cache-only` never asks for
confirmation and preserves live enforcement.

## When a command fails

- **Configuration or prerequisite failure:** Read the specific `doctor` check or
  command error. Correct the file or missing prerequisite, rerun `doctor`, then
  run `sync`. Unknown configuration keys and invalid local blocklist entries
  fail validation.
- **Source worker startup failure:** Sync and preview wait for running workers
  and exit with an error. Check system resource and process limits, then retry.
  Sync stops before publishing staged caches or applying rules.
- **Remote feed warning.** If a fetch or response validation fails, sync uses a
  validated cache when available. Otherwise, sync can proceed without that
  source. Addresses blocked only by an omitted feed can lose coverage. Check the
  source and redirect destination. Redirects are limited to ten hops within the
  configured URL's origin.

  Only a complete HTTP 200 response can supply a new feed. An empty,
  whitespace-only, or comment-only body supplies an empty list. A matching HTTP
  304 reuses the validated cache for that resource. Responses such as 204 or 206
  trigger fallback. A feed with data lines and zero valid entries is unusable,
  including as a cached fallback.

  If HTTP validators push cache metadata over 512 KiB, Kidobo omits them and
  keeps the validated data. The next refresh requests a full response.

  In a mixed feed, Kidobo can accept the valid entries and warn about ignored
  invalid addresses. This smaller list can replace a previously complete cache.
  Check the feed if coverage drops. Kidobo reads the first whitespace-delimited
  token before the first comma on each data line.

  If cache staging fails and no validated fallback exists, sync stops before
  replacing either set. Remote blocklist downloads default to a 16 MiB limit.
  The `KIDOBO_MAX_HTTP_BODY_BYTES` override is capped at 32 MiB. Normalized
  remote lists must fit within 16 MiB, even when the HTTP body limit is higher.
  An oversized normalized list counts as a staging failure. Fix the source or
  cache problem and rerun `sync`.
- **ASN refresh warning:** A stale cached prefix list can be used when refresh
  fails. Without usable cached prefixes, a failed ASN refresh stops sync before
  either set is replaced. Check [provider priority](#asn-resolution),
  connectivity and the availability of `bgpq4` if enabled, then rerun `sync`.
- **Temporary-ban failure:** Check the temporary state with `sudo kidobo
  doctor`. A missing file means no temporary bans; unreadable or malformed state
  stops sync before set replacement. If an unban reports a partially completed
  update, inspect its diagnostic and rerun the unban command.
- **Kernel-timeout warning:** A nonzero `ipset.timeout` can remove kernel
  entries before their saved expiry. Use `0` if entries should remain until a
  sync applies their removal.
- **Capacity or enforcement failure:** Sync checks every enabled family's
  `maxelem` before replacing either set. A later firewall error can leave a
  partial update. For example, if nftables rejects the IPv4 batch, the new cache
  manifests and the IPv6 update may already be in place. The failed IPv4
  transaction preserves its previous state. Inspect the diagnostic, correct the
  cause, and rerun `sync`.
- **Cleanup failure:** `sudo kidobo flush` attempts managed firewall and
  source-cache cleanup and returns `1` if required cleanup remains incomplete.
  Independent cleanup steps continue after a failure. Some rules, sets, or
  source caches may already be gone. Inspect `sudo kidobo status` and the
  cleanup diagnostics before retrying [uninstall](#uninstall-safely) or flush.

Exit status is `0` for success, help, version, or a declined confirmation; `1`
for runtime, `doctor`, or requested-sync failure; `2` for command-line usage
errors; and `130` for SIGINT. After SIGINT, an active sync enforcement or
full-flush cleanup section finishes its scoped work unless an operational error
prevents it. Check the final diagnostic before deciding whether to retry.

## Uninstall safely

Uninstall flushes live Kidobo enforcement, then removes the binary and the
configuration, data, and cache directories, including the local blocklist and
temporary bans. Back up any files you want to retain. Even with `KIDOBO_ROOT`,
the flush acts on the current network namespace and the binary is removed from
`KIDOBO_INSTALL_DIR` (default `/usr/local/bin`). Wait for active syncs to finish
and avoid starting other Kidobo commands during uninstall.

```bash
curl -fsSL https://raw.githubusercontent.com/blwarren/kidobo/main/scripts/install.sh | sudo bash -s -- --uninstall
```

Host uninstall checks the full-flush tools before stopping a timer. On a
confirmed non-systemd boot it can proceed when the Kidobo timer is not enabled.
If enablement remains, resolve the reported scheduling state and retry. On a
systemd host, uninstall records the timer's active and enabled states. A linked
timer or an unrecognized enablement state aborts uninstall before scheduling
changes. Once the timer is stopped, uninstall checks the service. Active work, a
pending job, or an uncertain service state aborts uninstall. Wait for existing
work to finish and retry.

The installer must complete config-aware `flush` before disabling the timer or
removing artifacts. `--uninstall` authorizes this cleanup; the installer runs
its internal flush with noninteractive input and no additional confirmation,
including when uninstall is started from a terminal. Cleanup output and failures
remain visible. Standalone interactive `kidobo flush` still asks for
confirmation.

A missing binary, invalid configuration, held lock, or failed flush stops the
installer before it removes the binary, units, configuration, or saved bans. A
failed flush can already have removed live enforcement or source caches,
including ASN prefixes needed to restore enforcement. On failure or HUP, INT, or
TERM before artifact removal, the installer tries to restore any enablement it
changed and restart a previously active timer. It reports restoration failures.
Check scheduling and live enforcement before retrying.

With `KIDOBO_ROOT`, uninstall skips host systemd operations and removes the
runtime files and two managed unit files under the selected root. The flush uses
that root's configuration. Alternate-root cleanup rejects symlinked intermediate
systemd and cache directories and aborts if the root or unit directory changes
during flush.
