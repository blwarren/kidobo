#!/usr/bin/env bash
set -euo pipefail

scripts=(.githooks/pre-commit .githooks/pre-push scripts/changelog/*.sh scripts/perf/*.sh)
for script in scripts/*.sh; do
    [[ "$script" == scripts/e2e-* ]] || scripts+=("$script")
done
case "${1-}" in
    '') scripts+=(scripts/e2e-*.sh scripts/e2e/*.sh) ;;
    --skip-e2e) ;;
    *) echo 'Usage: lint-shell.sh [--skip-e2e]' >&2; exit 2 ;;
esac

# Follow and report on sourced helpers in their caller's context.
exec shellcheck --norc --enable=check-extra-masked-returns --source-path=SCRIPTDIR \
    -x -a -s bash "${scripts[@]}"
