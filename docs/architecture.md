# Architecture

Kidobo is a resolver-v3 Cargo workspace. The root `kidobo` package is the
released application and the version and release source of truth. Its three
private implementation crates are fixed at `0.0.0` with `publish = false`. The
workspace also contains the private `kidobo-e2e` tool in `tools/distro-e2e`,
which has its own version and verifies disposable VM lifecycles; it is not an
application dependency. The dependency diagram below describes the application
crates.

## Dependency direction

Dependencies point inward:

```text
kidobo (Clap, prompts, rendering, process setup)
  ├── kidobo-adapters (filesystem, HTTP, subprocesses, firewall, systemd)
  └── kidobo-app (requests, outcomes, ports, use-case policy)
        └── kidobo-core (pure deterministic domain computation)

kidobo-adapters
  ├── kidobo-app
  └── kidobo-core
```

`kidobo-core` owns canonicalization, family splitting, interval merging,
safelist subtraction, minimal CIDR regeneration, indexed unban classification,
ASN token parsing, lookup, and configuration parsing/validation from in-memory
text. It performs no filesystem, network, process, clock, or terminal I/O. It
uses `url::Url` only for deterministic configuration validation and safe URL
presentation; HTTP clients and transport remain in `kidobo-adapters`.

`kidobo-app` owns command sequencing and failure policy. Its public-in-workspace
interfaces are typed requests, typed outcomes, focused capability ports, and
internal source registries. It never depends on adapters or Clap.

`kidobo-adapters` implements ports with bounded filesystem and HTTP reads,
atomic writes, cache formats, locks, bgpq4, ipset, iptables, nftables, and
systemd. Adapter errors are mapped to application port errors at the boundary.

Within the adapters, `http_client` owns bounded HTTP transport, request
timeouts, same-origin redirects, and the body-size environment override. The
adapter and benchmark share Reqwest's Rustls configuration with [bundled
AWS-LC](development.md#dependency-licenses). Both `http_fetch` (conditional
request policy) and the source adapters consume its transport types.
`http_cache` owns remote-feed parsing, validation, fallback, and generation
persistence.

The root package parses arguments, reads confirmations, renders human/TSV/JSON
output, maps exit codes, and composes production dependencies. `CliIo` supplies
injected input, output, error, terminal, and color capabilities for
command-dispatch tests. Logger and SIGINT handler installation remain in the
production wrapper. Domain and workflow decisions belong in the inner crates.

## Adding a command

1. Add request, outcome, and narrowly scoped ports to `kidobo-app`.
2. Test orchestration with fake ports and an event ledger, including
   failure-stop behavior.
3. Implement each side-effecting port in `kidobo-adapters` and test it with
   temporary paths or scripted executors.
4. Add only argument conversion, dependency composition, prompts, rendering, and
   exit mapping to the root package.
5. Add binary acceptance coverage for compatibility-sensitive syntax or output.

Do not add a global runtime supertrait or universal virtual filesystem. A use
case should receive only the capabilities it needs.

## Ban and unban workflows

`kidobo-app::blocklist` exposes shared types and re-exports the interfaces of
private `ban`, `unban`, and `asn` modules. Each workflow receives its own
dependency struct: IP ban, unban preparation, unban application, ASN ban, or ASN
unban. ASN prefix loading, configuration editing, and cache removal are separate
ports implemented by the same production adapter. ASN unban has a distinct
request without a duration, and receives neither a clock nor a prefix loader.

IP unban preparation reads the current sources without acquiring the process
lock. Application acquires the lock, reloads configuration and sources, and
revalidates the preview before writing. Temporary ASN deadlines are sampled once
after prefix resolution. Two-store removals write temporary state first and
permanent state second, retaining explicit partial-update diagnostics. ASN cache
cleanup follows the source updates while the lock remains held. An ASN unban
with no temporary removals confirms the temporary file's parent directory first,
so retrying after a rename cannot bypass a failed directory sync.
Workflow-specific interfaces preserve these ordering and cancellation
boundaries; they do not introduce a shared transaction or global runtime
abstraction.

Configuration edits revalidate the reviewed revision under the storage lock.
Even unchanged edits confirm the parent directory sync before reporting success
or a duplicate feed. Creation and replacement distinguish a failure before
publication from an already visible file with unconfirmed durability. Setup
stops before provisioning on either failure. Storage locks must be regular
files. Both readers and writers check the opened descriptor before locking or
changing permissions.

## ASN resolution

The core configuration preserves provider order. The application selects one
complete result per ASN and decides when cached data is eligible. The adapter
shares a lazy HTTPS client across a batch. With RIPE first, the first required
request runs alone to detect throttling or maintenance. After that, scoped
workers fetch and validate RIPE responses for groups of up to four ASNs,
skipping reusable caches. A suspension stops new RIPE requests. The coordinator
joins workers and counts every attempt, including those whose answers cannot be
used. It handles bgpq4, provider selection and cache publication in ASN order.
Cancellation or worker startup failure discards the unfinished group's answers
before publication.

Version 2 stores JSON in a comment above the CIDRs. The header binds the ASN,
provider order, selected provider, fetch time and family counts to the list.
RIPE results retain snapshot times and response diagnostics. A bgpq4 refresh
retains the previous RIS timestamp to detect regressions when RIPE recovers. The
shared cache eligibility check uses the configured retrieval interval and the
earliest possible next RIS dump. A RIPE result with a snapshot more than 24
hours old is ineligible for reuse before trying providers in priority order. A
bgpq4 result uses its fetch time for freshness. Its saved RIS timestamp is used
only for regression checks. A valid old RIPE result can still be selected and
will be retried online. The adapter reports snapshot age once per batch, and
degraded-source accounting continues to follow fallback provenance. Preview
validates the same serialized size without publishing. The separate usage file
is updated once per mutating batch under the storage lock, even on a handled
failure. Accounting errors never affect admission.

## Source registries

Sync and offline lookup use separate registries so lookup cannot acquire an HTTP
client or command runner. Registration order is provider evaluation order, IDs
must be unique, and application code applies required versus best-effort policy.
Single-target lookup validates all sources and retains only overlapping lines,
including mapped 6to4 matches when enabled. File lookup indexes the entries for
repeated queries. Each target's matches are sorted by label, source line and
CIDR, then deduplicated. Providers return notices for unavailable ASN caches
through the lookup summary. The CLI sends them to lookup diagnostics or the
offline section of `check`. Remote cache admission and offline matching share
the same first-column tokenizer. Admission still counts each data line before
parsing. Lookup retains the original address or CIDR token for display.

Lookup emits borrowed matches one target at a time through a fallible callback.
The application returns counts and diagnostics; the CLI writes rows
incrementally and retains only unmatched target strings for trailing TSV
records. Cancellation is checked between target batches, and output errors stop
further processing.

| Provider | Sync role and policy | Offline lookup |
| --- | --- | --- |
| Local blocklist | Candidate, required | Local entries |
| Temporary IP/CIDR bans | Candidate, required; missing state is empty | Active temporary entries |
| Remote feeds | Candidate, best effort | Compatible cached entries only |
| Config safelist | Safelist, required | Included with valid config |
| ASN bans | Deduplicated permanent and active temporary ASNs, required with stale fallback | Configured and active temporary ASN caches only |

The registries are internal Rust extension points. To add a sync source, define
its stable ID, role, failure policy, and position in the adapters'
`builtin_sources` module. Wire the source to both its sync provider and its
read-only preview loader. If lookup should expose the source, register its
offline provider separately. Test the registry order, fallback behavior, and
read-only boundaries.

## Determinism and failure policy

Keep computation and outputs deterministic unless explicitly documented. Reserve
`panic!` for internal invariants. Commands requiring configuration fail fast on
invalid config; preserve the config-free paths for `lookup` and `flush
--cache-only`. Missing required binaries and lock contention in mutating
workflows are hard failures.

Follow [Operations](operations.md#when-a-command-fails) for command-facing
failures and cleanup. Provider fetch failures follow the policies above; cache
staging, promotion, and aggregate admission have the additional hard-failure
boundaries documented below. Ancillary cleanup or cache-maintenance failures may
remain soft only where the workflow explicitly documents and tests that
behavior.

## Sync safety sequence

The application sync use case explicitly preserves this order:

1. Resolve paths and validate config before acquiring the nonblocking
   storage-root lock, preserving configuration-error precedence. Discard this
   preliminary snapshot.
2. Capture the temporary-ban cutoff time, then reload config under the lock. Use
   only this locked revision for sources and enforcement. Secure the remote
   cache directory to owner-only access through the required storage-preparation
   port, then load/validate temporary state once before preparing firewall
   artifacts. A failed config reload aborts without source, cache, or firewall
   work; a storage permission failure aborts before source loading or firewall
   preparation.
3. Acquire the firewall lock shared across storage roots in the same network
   namespace. When switching to iptables, check native cleanup prerequisites and
   record the pending switch. Routine iptables sync prepares inactive artifacts
   here. A switch defers creation until step 6.
4. Load every registered source and apply provider failure policy. Temporary IP
   and ASN entries are active only when `expires_at` is later than the captured
   cutoff; their source edits become eligible at this sync boundary.
5. Carve exemptions within each family. Only when both `ipset.enable_ipv6` and
   `firewall.enable_6to4` are true, also map IPv4 bans and exemptions of prefix
   length `n` to `/(16+n)` under `2002::/16`. Mapped exemptions override
   explicit IPv6 bans. Combine and collapse the IPv6 results for capacity checks
   and enforcement.
6. Check each enabled family's capacity, counting a `/0` as two entries. Expand
   each `/0` to two `/1` entries before replacing either set. On nftables,
   inspect table ownership, prepare each family's sealed batch and verify the
   tools needed to clean up discovered iptables wiring. When switching to
   iptables, create missing destination sets exclusively, record each new set
   immediately, and prepare the chains before cache promotion.
7. Promote every accepted staged cache manifest; any promotion failure aborts.
8. Replace IPv6 (when enabled), then IPv4. The iptables backend swaps each
   ipset. Native nftables submits one atomic batch per family with `nft --file`.
   A rebuild installs the set and rules together. A routine refill retains the
   rules.
9. Activate and normalize iptables wiring. When switching backends, verify the
   destination enforcement in all enabled families before cleaning up the
   previous backend.
10. Attempt disabled-family cleanup, then release the firewall lock. Prune
    expired temporary entries under the storage-root lock. Cleanup and pruning
    are best effort.
11. Release the storage-root lock before logging the final outcome.

Temporary-ban file writes are bounded and atomic. They do not modify the local
blocklist or `[asn].banned`. Expiration is evaluated at the sync cutoff, so an
entry that expires during a sync remains eligible until the next sync. The
per-family replacements remain separate transactions; a later failure can leave
one family updated. Pruning expired records is best effort and occurs only after
all enforcement work succeeds.

The iptables adapter creates a temporary ipset exclusively before loading
entries and swapping sets in a single restore script. Names keep the eight-digit
hex suffix and 31-character limit. A creation failure leaves the existing set
untouched. After successful creation, a guard attempts cleanup even if the
restore fails. IPv4 and IPv6 stay separate; their replacements are not one
transaction. Establish new enforcement before deleting old copies, even if a
partial failure leaves duplicates. A successful sync leaves one `kidobo-input`
chain with exactly two ordered rules: a conntrack `RELATED,ESTABLISHED` match in
the `REPLY` direction returning to the caller, then the source-set `DROP` or
`REJECT` rule. The exemption preserves replies to server-initiated traffic
without bypassing other host firewall rules. Incoming packets on
client-initiated connections use the `ORIGINAL` direction and remain subject to
bans, including packets on existing sessions. Exactly one `INPUT` jump remains
at position 1 per managed family. Never modify unrelated firewall chains.

Preserve a canonical rule pair on repeat sync. Replace only the block rule when
its set or action changes. During migration establish the desired block and put
the reply exemption first before removing old rules from the tail. A failed
replacement must retain working enforcement and must not activate incomplete
wiring. Missing conntrack support is an enforcement failure, with no fallback to
strict source-only blocking. Existing one-rule wiring and two-rule wiring
without the reply-direction restriction are reported as unknown by live
inspection until a successful sync installs the current policy.

To normalize a family's shared `INPUT` chain without numeric-position deletion,
the adapter temporarily creates `kidobo-input-stage`, points that chain at
`kidobo-input`, and activates the staging jump before replacing stable jumps by
exact rule specification. A successful activation leaves exactly one stable jump
at position 1 and removes the staging jump and chain. Cleanup handles both names
so an interrupted prior activation cannot leave unmanaged artifacts. Tests use
recording ports and scripted command runners; development validation must never
invoke live firewall or systemd mutations.

The native nftables adapter installs the sets and wiring into separate
Kidobo-owned IPv4 and IPv6 tables. Each has one jump from its input hook, the
ordered reply exemption and source ban, and an empty, unhooked chain with a
random refresh marker in its name. A routine transaction deletes the observed
marker, creates a fresh marker, and flushes and refills the existing set. The
rules and their counters survive the refresh. Replaying the batch fails at the
consumed marker. Initial adoption of an unmarked table or a change of action or
set timeout requires rebuilding the family table using its verified handle.

The namespace lock serializes backend switches. Native sync and full flush check
both families for iptables-nft and iptables-legacy wiring even after a completed
switch. Read-only inspection checks the requested families and never upgrades
the receipt. Version 1 native receipts require reconciliation. A completed
native receipt uses version 2.

Pending receipts retain verified set names after chain removal. Version 3
records the name, type and family of each set created exclusively by the switch.
It also tracks planned changes to a recorded variant's set name. A planned name
becomes a cleanup candidate only after discovery observes the reference.
Unexpected new references stop cleanup. Version 4 records pending iptables-only
cleanup without requiring native table removal. Under the namespace lock,
ordinary iptables operations identify the selected variant per family and
discover previous wiring even without a receipt. Routine disabled-IPv6 cleanup
runs after IPv4 activation and retains failed cleanup identities for retry.
Read-only inspection checks for alternative wiring before and after observing
the selected variant. Sync verifies all enabled destination families before
retiring old wiring. When switching back to iptables, the selected variant and
active sets survive. Full flush removes all recorded variants before destroying
their sets. A successful switch to iptables or complete firewall cleanup clears
the receipt.

Before destroying a managed ipset, cleanup verifies the reported name, set type
and address family. A missing set needs no further cleanup.

The CLI signal handler supplies the application cancellation port. Workflows
check it between operations, source workers stop taking new work and join active
requests, and prompt input polls for cancellation. Worker startup failures abort
sync and preview after joining started workers, even for a best-effort source.
Partial results cannot reach cache promotion or enforcement. Sync checks
cancellation before promotions and immediately before entering enforcement. Once
enforcement starts, SIGINT does not interrupt family replacements, activation,
or disabled-family cleanup. Full flush also continues independent cleanup after
SIGINT. If iptables wiring cleanup fails, flush preserves that family's ipset
and continues cleanup of the other family and the source caches. Full and
cache-only flush hold the storage lock while clearing the remote cache
directory, ASN prefix files and their snapshot history, and the obsolete
blocklist normalization cache. They preserve ASN usage history, the lock file,
and saved configuration and bans. The CLI preserves operational diagnostics and
returns 130 when SIGINT accompanies a failure. Subprocess supervision covers
both child exit and pipe EOF under one deadline, including pipes inherited by
descendants after their parent exits; output limits apply independently to
stdout and stderr.

## Sync preview

`sync --dry-run` uses the same bounded source loading, temporary-ban cutoff,
family computation, and capacity checks as sync. It reports expanded counts
without building kernel entry lists. It cannot mutate the firewall, promote
caches or clean them up. It acquires the existing sync lock nonblocking without
creating it, so preview cannot overlap a sync that holds the same lock.

The default preview selects local and temporary entries and validated cached
remote-feed and ASN data. `--allow-network` is available only with `--dry-run`;
it permits the existing source loaders to fetch or resolve into bounded
in-memory results. Both modes stop on a required source failure and return no
successful partial totals. Neither mode publishes normalized remote data,
promotes manifests, removes staging generations, cleans caches, prunes expired
temporary bans, or enters enforcement.

The preview reports proposed CIDRs and kernel entries separately for each family
after capacity validation succeeds. It does not enumerate live set members, so
its exact live delta is unavailable rather than zero or an estimate. It records
no sync history or cache freshness receipt. Later sync still reloads and
validates the current config, sources, cache generations, capacity, and live
firewall wiring, so a preview cannot reserve those inputs or guarantee
enforcement success.

## Remote cache generations

Validated remote-feed writes use a private generation adapter. A complete
generation is written and synced in a sibling staging directory and atomically
published under its content SHA-256 ID. The application selects it with an
atomically replaced and synced `current.json` manifest only after all source
semantics and both enabled-family capacities pass, and before either set
replacement. Remote feeds are stored below
`v2/remote/<url-hash>/generations/<sha256>/`. Each manifest names a current and
optional previous generation.

Staging checks each member against its reader's size limit. If serialized
metadata exceeds 512 KiB, drop the ETag, Last-Modified and validator scope and
serialize again. A remaining size violation is a staging failure. Generation
readers validate the manifest, generation identifiers, bounded members, and
checksums. Sync and preview check remote feeds against their configured URLs.
Offline lookup enumerates cached remote feeds independently of the current feed
list, so a removed feed can still produce a match. Readers try the current
generation, then the previous generation, then the legacy flat-file layout. New
writes use only v2, while legacy files remain readable and unchanged for
compatibility. Promotion selects the current and optional previous generations;
removing other generations is best effort, so extra unselected directories can
remain after success. Incomplete or unselected staging directories are never
selected and are removed opportunistically by online cache work. Normal cache
flush removes the containing remote-cache directory and therefore both layouts.

Online loads confirm the parent directory entries linking a new store to its
cache root and sync the manifest directory before using an existing selection or
pruning generations. A failure aborts sync before set replacement. An unchanged
promotion syncs the directory while retaining the existing manifest and its
previous generation. Existing same-ID content is verified before reuse. Corrupt
or missing members are repaired from retained staging data only after admission,
using atomic member replacement followed by whole-generation verification.
Repair failure preserves the previous generation, and abandoned repairs remove
only their staging directories. A cache staging failure uses a validated
fallback with a warning; absence or rejection of that fallback is a hard error
even for best-effort providers. Manifest promotion failures remain hard.

Remote feeds are parsed into an incrementally deduplicated set. For configured
`maxelem = M`, one feed accepts at most `max(16384, min(2M, 1000000))` data
lines and `max(4096, min(2M, 1000000))` unique canonical CIDRs. The combined
remote set accepts at most `max(8192, min(4M, 2000000))` CIDRs. URLs are fetched
in deterministic chunks of at most five workers so memory retains one chunk plus
the bounded aggregate. Per-feed rejection uses a compatible selected cache;
aggregate rejection aborts before enforcement.

## Validation and release

Follow [Development workflow](development.md) for validation gates,
safety-critical regression coverage, mutation-result reviews, and release
discipline. The [command reference](../scripts/README.md) covers tool
prerequisites, publication, and recovery.
