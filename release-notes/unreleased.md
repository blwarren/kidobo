### Changed

- Large blocklists and feeds use less memory during sync, preview, single-target
  lookups, ban edits and filtered ban listings. TSV lookups reuse source labels
  when a target matches many entries.
- ASN bans now try RIPE RIS over HTTPS before bgpq4, including on upgrades.
  Prefix coverage can change. Set `providers = ["bgpq4"]` under `[asn]` to
  retain IRR-only resolution. ASN results containing a default route are rejected.
- `doctor` and guided setup require bgpq4 only when it is the sole ASN provider.

### Added

- Configure ASN provider priority with `asn.providers`. Cached prefix lists
  record their source and retrieval time. `doctor` reports today's and the
  last 30 days' resolver usage.

### Fixed

- Native sync and full flush now detect restored iptables rules after a
  completed switch. Keep the required iptables tools available on hosts
  with legacy filter tables or Kidobo compatibility chains.
- Interrupted firewall switches retain set names and iptables variants for
  cleanup. Finish pending switches with the current binary before downgrading.
- Retrying an ASN unban confirms temporary state was saved before deleting
  caches or applying changes.
- Remote feeds and GitHub safelists remain readable offline when large HTTP
  validators would exceed the cache metadata limit.
- Sync and preview report worker startup failures without panicking.
- Resolver usage counts only bgpq4 processes that started.
