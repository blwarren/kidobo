#!/usr/bin/env bash
exec shellcheck --norc --enable=check-extra-masked-returns \
    scripts/install.sh scripts/publish-release.sh scripts/package-release.sh \
    scripts/verify-release-assets.sh scripts/check-release-compat.sh scripts/release-validation.sh \
    scripts/check-static-elf.sh scripts/changelog/generate.sh
