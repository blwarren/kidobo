### Changed

- HTTPS downloads now support hybrid post-quantum key exchange with compatible servers through AWS-LC. Existing TLS 1.2 servers remain supported.
- Release archives now include `THIRD-PARTY-NOTICES.txt` alongside Kidobo's MIT license.

### Fixed

- The installer preserves the installed binary if reading the release checksum fails after returning a matching entry.

### Security

- IPv4 bans and exemptions now cover their corresponding 6to4 ranges when IPv6 is enabled. An IPv4 exemption also overrides independent IPv6 bans in that range. Preview IPv6 capacity with `sudo kidobo sync --dry-run`, then run `sudo kidobo sync` to apply this coverage.
