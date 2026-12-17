### Changed

- Both forms of `flush` now clear cached ASN prefixes and snapshot history along
  with remote-feed and GitHub metadata caches. They preserve ASN usage
  history and saved bans. The next sync must resolve required ASNs online.

### Fixed

- Online ASN resolution retries cached RIPE snapshots more than 24 hours old,
  even after a recent fetch. Kidobo can still use a valid old snapshot and
  reports its age once per batch.
