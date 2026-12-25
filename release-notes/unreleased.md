### Removed

- Kidobo no longer fetches or applies the GitHub metadata safelist. If you relied
  on it for inbound webhooks or other integrations, add the required source
  addresses to `safe.ips` or use `kidobo allow add` before the next sync. Both
  firewall backends still preserve tracked `RELATED,ESTABLISHED` traffic in the
  `REPLY` direction, subject to the host's other firewall rules.
- Legacy GitHub safelist settings are still validated. `kidobo config show` marks
  explicit settings as inactive, and an explicit `safe.include_github_meta = true`
  emits one warning per sync or preview. Old metadata caches are ignored and
  cleared by normal cache flush.

### Fixed

- Kidobo detects rules left active after an iptables variant change. Sync
  and full flush reconcile verified rules and sets. Inspection reports
  unknown enforcement when it cannot rule out previous rules. Some hosts
  need the explicit legacy or nft-compatible iptables tools for these checks.
- Configuration edits report when a change is visible but its durability is
  unconfirmed. Retrying an unchanged edit checks durability under the lock.
- Offline lookup and check recognize comma-delimited entries and byte-order
  marks in compatible remote caches.
- Sync creates temporary ipsets exclusively and preserves existing sets on
  a name collision. Mutating commands reject nonregular process lock files.
- Noninteractive sync logs count both submitted entries for a default route.
