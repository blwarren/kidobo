### Changed

- ASN bans now try RIPE RIS over HTTPS before bgpq4, including on upgrades.
  Prefix coverage can change. Set `providers = ["bgpq4"]` under `[asn]` to
  retain IRR-only resolution. ASN results containing a default route are rejected.
- `doctor` and guided setup require bgpq4 only when it is the sole ASN provider.

### Added

- Configure ASN provider priority with `asn.providers`. Cached prefix lists
  record their source and retrieval time. `doctor` reports today's and the
  last 30 days' resolver usage.
