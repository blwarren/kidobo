### Changed

- Sync, online preview and multi-ASN bans can run up to four RIPE lookups
  at once when RIPE is the first provider. `sync --timer` reports ASN wall
  time, provider timings, cache hits and fallbacks.

### Fixed

- ASN warnings distinguish a valid RIPE response with no originating
  prefixes from a malformed response.
