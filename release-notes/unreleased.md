### Changed

- Source builds now require Rust 1.100.1 or later.

### Fixed

- `status` and `check` report unknown enforcement if an ipset header ends with a `family` keyword that has no value.
- Sync stops before replacing bans if a symlink to the local blocklist, temporary-ban file, or data directory has lost its target.
- Native nftables sync and full flush recover leftover iptables rules after an interrupted switch. The first native sync checks older receipts once. Before downgrading to v0.17.0 or earlier, switch back to iptables with the current binary and complete a sync.
- Cleanup preserves ipsets whose name, type, or address family cannot be verified.
- `ban --asn --apply` waits for durable blocklist changes after removing duplicates, including on retry.
- `status` and `check` report unknown enforcement on either backend when the migration receipt cannot be verified.
- `check` reports skipped ASN and GitHub safelist caches in human output and JSON `offline_notices`. The live verdict is unchanged.
