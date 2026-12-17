# Configuration

Kidobo reads `/etc/kidobo/config.toml` by default. For a first installation,
run `sudo kidobo setup` in a terminal to review settings and choose when to
apply them. For automation, put the intended configuration in place before
running `sudo kidobo init`. At default host paths, `init` requires running
systemd and starts the sync timer, which can apply settings immediately. See
[first setup](operations.md#first-setup) and [applying later changes](operations.md#apply-routine-changes).

```toml
[ipset]
set_name = "kidobo"

[safe]
ips = []
include_github_meta = true

[remote]
urls = []

[asn]
banned = []
```

The configuration must be UTF-8 and fit within 64 KiB. Only `[ipset]` and
its `set_name` are required. The defaults below apply
when an optional key is omitted. Unknown tables and keys are errors.

## Managed sets and firewall action

| Key | Default | Accepted value |
| --- | --- | --- |
| `firewall.backend` | `iptables` | `iptables` uses the host's iptables commands and ipset. `nftables` uses native nftables tables and sets. |
| `firewall.enable_6to4` | `false` | Boolean. With IPv6 enabled, extend IPv4 bans and exemptions to [6to4 ranges](operations.md#6to4-bans-and-exemptions) on either backend. |
| `ipset.set_name` | Required | Nonempty IPv4 set name, at most 31 characters, using only ASCII letters, digits, `_`, `-`, or `.`. The first character cannot be `-`. |
| `ipset.set_name_v6` | `<set_name>-v6` | Explicit names follow the IPv4 name rules and must differ from the IPv4 name. If the derived name exceeds 31 characters and IPv6 is enabled, supply an explicit name. |
| `ipset.enable_ipv6` | `true` | Boolean. When false, sync skips IPv6 set updates and attempts to remove existing managed IPv6 enforcement. |
| `ipset.chain_action` | `DROP` | `DROP` or `REJECT` (case insensitive). |
| `ipset.set_type` | `hash:net` | Nonempty ipset type using only ASCII letters, digits, `:`, `,`, `_`, `-`, or `.`. Use `hash:net` for managed sets. |
| `ipset.hashsize` | `65536` | Positive power of two fitting in a 32-bit unsigned integer. |
| `ipset.maxelem` | `500000` | Integer from `1` through `500000`, per managed set. |
| `ipset.timeout` | `0` | Integer seconds from `0` through `2147483`; `0` means entries do not expire. |

To use native nftables, set `backend` in the existing `[firewall]` table or add it if absent.

```toml
[firewall]
backend = "nftables"
```

Both backends read `enable_ipv6`, `chain_action`, `maxelem`, and `timeout`
from `[ipset]`. Kidobo validates set names, `set_type`, and `hashsize` for
both backends and uses them for iptables enforcement. The native backend
reserves the `kidobo` table and `blocked_sources` set in each enabled address
family. See [switching firewall backends](operations.md#switch-firewall-backends).

The configured action applies after the default `ESTABLISHED,RELATED`
connection-tracking exemption in the reply direction. No setting is needed to
preserve replies to server-initiated requests. Existing client-initiated sessions
remain subject to bans. See [Operations](operations.md) for ban coverage.

With IPv6 disabled, sync attempts to remove the managed IPv6 table on
nftables. On iptables, sync attempts to remove the managed IPv6 wiring
before removing its ipset. If wiring cleanup fails, Kidobo retains the set.
Cleanup failures produce warnings and can leave IPv6 blocking active even
when sync exits successfully.
Full `flush` attempts both families and reports incomplete cleanup as a
failure. Iptables cleanup skips an overlong derived IPv6 set name because
that set cannot exist. Explicit IPv6 names must satisfy the name rules
even with IPv6 disabled.

Invalid names and out-of-range timeouts are configuration errors. Correct the
value before running commands that require valid configuration; Kidobo does
not rename sets, clamp timeouts, or rewrite these settings automatically.

IPv6 capacity includes any 6to4 prefixes generated when mapping is enabled.
Sync checks each enabled family against `maxelem` before replacing either set.
Atomic replacement applies per set.

## Safelist and sources

| Key | Default | Accepted value |
| --- | --- | --- |
| `safe.ips` | `[]` | Array of individual IPv4/IPv6 addresses or CIDRs to subtract from the effective blocklist. |
| `safe.include_github_meta` | `true` | Boolean controlling the GitHub metadata safelist. |
| `safe.github_meta_url` | `https://api.github.com/meta` | HTTP or HTTPS URL with a host. |
| `safe.github_meta_categories` | Omitted | Omitted: `api`, `git`, `hooks`, and `packages`; `[]`: all categories; nonempty array: only the named categories. |
| `remote.urls` | `[]` | Array of HTTP or HTTPS blocklist URLs with hosts. |
| `remote.timeout_secs` | `30` | Integer seconds from `1` through `3600` for each remote feed, GitHub metadata or RIPE request, including redirects. |
| `remote.cache_stale_after_secs` | No active default | Legacy integer from `1` through `604800`, accepted and validated for existing configurations but no longer used to decide refresh behavior. |
| `asn.banned` | `[]` | Array of integer ASN values from `1` through `4294967295`; duplicates are removed. |
| `asn.providers` | `["ripe", "bgpq4"]` | Ordered array of one or both lowercase provider names. Empty lists, duplicates and unknown names are errors. |
| `asn.cache_stale_after_secs` | `86400` | Refresh interval in seconds from `1` through `604800`, measured from successful retrieval. A RIPE snapshot more than 24 hours old triggers a refresh on the next online run even with a longer interval. |

Set `providers = ["bgpq4"]` under `[asn]` to use only IRR registrations, or
`providers = ["ripe"]` to use only RIS observations. Change the priority with
`providers = ["bgpq4", "ripe"]`. A change takes effect on the next online
resolution. See [ASN resolution](operations.md#asn-resolution) for refresh and fallback.

`safe.ips` is the operator-controlled exemption list. GitHub metadata is an
additional safelist source when enabled; its selected categories must be
present in the response. Kidobo bounds the admitted GitHub networks by entry
count, prefix width, and family coverage, and rejects a batch that would erase
a nonempty enabled-family baseline. See [Operations](operations.md) for cache
fallback behavior.

The GitHub metadata safelist accepts at most 4,096 distinct entries. It
rejects IPv4 prefixes broader than `/8`, IPv6 prefixes broader than `/16`, and
collapsed coverage above one-sixteenth of either family's address space.

The local blocklist lives at `/var/lib/kidobo/blocklist.txt` by default. This
UTF-8 file is limited to 16 MiB and stores one permanent IP or CIDR per line. Blank lines
and full-line `#` comments are allowed. Trailing text on a data line,
including an inline comment, is a syntax error. Sync aggregates adjacent and
overlapping CIDRs for enforcement and preserves the original file, so
`unban` operates on the individual saved entries. `asn.banned` stores
permanent ASN bans. Separate [`--file` target lists](operations.md#target-files)
have stricter syntax and a 2 MiB limit.

Temporary entries live separately in `/var/lib/kidobo/temporary-bans.toml`.
This versioned state file records canonical IP/CIDR or ASN entries with
absolute Unix expiry times. `init` creates a valid empty file when absent and
preserves an existing file. `doctor` validates it without changing it. None of
these source edits changes live firewall enforcement until the next `sync`.

Temporary state uses `version = 1`, `[[ips]]` records with `cidr` and
`expires_at`, and `[[asns]]` records with `asn` and `expires_at`. Expiry values
are positive Unix seconds. Reads and writes are limited to 16 MiB; unknown
fields, unsupported versions, invalid records, and duplicate canonical
identities are errors. A missing file is an empty source. `unban` updates both
permanent and temporary sources for the requested target type.

## Managing configured sources and exemptions

To inspect or edit `remote.urls` and `safe.ips` from the CLI, follow
[Manage feeds and exemptions](operations.md#manage-feeds-and-exemptions).

## Private configuration and caches

New configuration files and configuration writes use Unix mode `0600`,
including source, exemption, setup, and ASN edits. `init` also secures an
existing config without changing its contents. Group access ends when these
operations protect a previously shared config; unchanged edits do not run a
configuration write.

`init` and normal `sync` set the remote cache directory to `0700` before online
source loading. This protects URL credentials in legacy and current remote-feed
and GitHub metadata caches. Offline cache inspection requires the owning
account or suitable privilege. Read-only commands never repair permissions.
Permission failures stop initialization or synchronization rather than
continuing with unprotected storage.

For installations awaiting upgrade, restrict the existing files directly
(adjust paths when using `KIDOBO_ROOT`):

```bash
sudo chmod 600 /etc/kidobo/config.toml
sudo chmod 700 /var/cache/kidobo/remote
```

If credential-bearing URLs were previously stored in files readable by other
users, rotate those credentials at the feed provider after restricting access.

## Paths and validation

| Item | Default path |
| --- | --- |
| Configuration | `/etc/kidobo/config.toml` |
| Local blocklist | `/var/lib/kidobo/blocklist.txt` |
| Temporary bans | `/var/lib/kidobo/temporary-bans.toml` |
| Cache | `/var/cache/kidobo` |
| Generated systemd units | `/etc/systemd/system/kidobo-sync.service` and `/etc/systemd/system/kidobo-sync.timer` |

`KIDOBO_ROOT` relocates these files under a custom root: `config/config.toml`,
`data/blocklist.txt`, `data/temporary-bans.toml`, `cache/`, and
`systemd/system/`. With this override, `init` writes the unit files and skips
host timer activation. Firewall operations still act on the current network
namespace. A separate storage root alone does not isolate `sync` or `flush`
from the host firewall.
See the [compatibility reference](compatibility.md) for current interfaces and
the 1.x compatibility policy.
