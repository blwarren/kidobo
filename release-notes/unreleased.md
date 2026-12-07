### Changed

- Routine native nftables syncs atomically refill each managed set and preserve rule counters.
  To return from this experimental branch to v16.0.2, first switch to iptables using the experimental binary.
