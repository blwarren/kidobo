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
