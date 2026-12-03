### Added

- Opt in to native nftables enforcement with `firewall.backend = "nftables"`.
  Sync verifies the new firewall wiring for all enabled families before removing the old backend's rules.

### Changed

- Reduce peak memory use for large `lookup --file` batches and avoid formatting undisplayed rows
  when listing saved bans.

### Fixed

- Report a failed output write after a source change is saved, including the pending sync command.
- Restore the timer's prior active and enabled state when host uninstall fails or is interrupted
  before it starts removing files.
- Confirm that a saved ASN ban or unban is durable before a retry cleans up duplicate blocklist
  entries or ASN caches, or runs a requested sync.
- Keep repairs to missing remote-feed and GitHub cache generations out of view until sync
  accepts the refresh and checks capacity for all enabled families.
- Make `doctor` report malformed, oversized, or unreadable local blocklists.
- Restore live set counts and membership checks on systems whose `ipset` lacks `-terse` support.
