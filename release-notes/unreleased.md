### Changed

- **Automatic 6to4 mapping is now off by default** on both firewall backends. To keep v0.17.x behavior, set `firewall.enable_6to4 = true` before the first sync after upgrading, including scheduled syncs. Otherwise IPv4 bans and exemptions no longer affect IPv6, and `lookup` and `check` match only the requested family. To block all 6to4 clients, leave mapping off and ban `2002::/16` explicitly. Review IPv6 exemptions before syncing.
- Human-readable `lookup` results now start with the target and match status.
