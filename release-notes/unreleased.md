### Changed

- Routine native nftables syncs atomically refill each managed set and preserve rule counters.
  To return from this experimental branch to v0.16.2, first switch to iptables using the experimental binary.
- Native nftables sync now loads CIDRs as part of set creation, improving first-install time for large blocklists in testing.
- Native nftables sync submits each family’s batch once. If nftables rejects a batch during application,
  cache promotion and an earlier family’s update may already have completed.
