# Dependency release age

By default, add or update third-party dependencies after their registry releases
have aged at least seven full days (168 hours). This applies to direct and
transitive dependencies, including development and build tools. Verify registry
publication timestamps; an unknown age does not satisfy the rule. The delay
reduces exposure to newly published packages but does not establish that a
package is safe.

E2E distro images can be refreshed immediately after publication through the
[vendor image verification and pinning
workflow](e2e.md#image-sources-and-reviewed-updates).

Preserve existing locked versions unless an update is requested or necessary for
the task. When an update is required to fix a confirmed vulnerability, apply it
as soon as a fixed version is available. Document the vulnerability and the
versions required to fix it, scope any cooldown exception to those versions, and
verify the fix. Other exceptions require a documented reason or an explicit user
override.

## Repository workflow

The pinned Cargo toolchain applies [the repository
configuration](../.cargo/config.toml) when selecting new registry versions. It
rejects versions younger than seven days. Cargo skips the age check for already
locked versions and registries without publication timestamps. Verify timestamps
for all new versions, including transitive and optional dependencies, even when
the lockfile came from another checkout.

Registry tool installs normally ignore checkout configuration. The [tool
installer](../scripts/install-tools.sh) passes it explicitly for the Just
bootstrap, `just setup`, guarded updates, and publication. It uses `--locked`,
so review each tool's packaged lockfile as well as the tool version. The same
review applies to overrides through `CARGO_COOLDOWN_VERSION`,
`CARGO_DENY_VERSION`, `CARGO_AUDIT_VERSION`, `CARGO_LLVM_COV_VERSION`, and
`CARGO_UDEPS_VERSION`.

Use the existing [development commands](../scripts/README.md):

```bash
just update
```

This installs the pinned `cargo-cooldown` tool, updates dependencies using
[cooldown.toml](../cooldown.toml), refreshes third-party notices, checks
[dependency policy and notices](development.md#dependency-licenses) with `just
deny`, then runs the non-E2E workspace tests. Run `just test --include-e2e` as
well when an update affects the E2E system. Keep the seven-day settings aligned
in both configurations. The guarded updater also uses the existing lockfile as a
version floor and restores it if the cooldown cannot be satisfied. Inspect the
manifest, lockfile, and notice changes before accepting an update. The updater
can miss versions outside the active graph.

[Dependabot configuration](../.github/dependabot.yml) applies a seven-day
cooldown to version-update PRs. GitHub's [cooldown
option](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference#cooldown)
does not cover security-update PRs. Check which versions the fix requires and
apply the normal cooldown to unrelated changes in the same PR.

`just ci` checks advisories, licenses, sources, and bans. It cannot establish
the age of the locked versions.

## Exceptions

Record the exact crate and version, the reason for bypassing the delay, and any
explicit user override in the change's review record. Keep the exception limited
to the versions needed for that reason; do not disable the global cooldown.

When the guarded updater needs an exception, add an exact entry with its reason
to `cooldown.toml`:

```toml
# Reason: record the specific justification or explicit user override here.
[[allow.exact]]
crate = "affected-crate"
version = "1.2.3"
```

Cargo does not read this allowlist. For an authorized exception requiring native
resolution, scope the override to the exact update command and verify every
changed lockfile entry against the approved versions and timestamps. Retain the
justification with the dependency change. Once registry timestamps confirm that
the version has aged seven full days, remove the no-longer-needed allowlist
entry; preserve the reason in the review record or commit history.

After dependency changes, follow the [development validation
requirements](development.md#toolchain-and-validation) and [release-note
workflow](development.md#release-notes-and-publication).
