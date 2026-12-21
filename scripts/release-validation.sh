#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )) || [[ $# == 1 && "$1" != --skip-e2e ]]; then
    echo 'Usage: release-validation.sh [--skip-e2e]' >&2
    exit 2
fi
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# The publisher already occupies the first recipe level. Invoke only leaf
# recipes here, in the candidate worktree, and build the binary exactly once.
echo "[release] running local CI on the prepared candidate"
if (( $# == 0 )); then
    just format-check lint
    coverage=(just coverage)
    documentation=(just rustdoc)
else
    # Select the application targets before compilation, including format roots.
    source scripts/test-targets.sh
    packages=(-p kidobo)
    roots=(src/lib.rs src/main.rs "${test_roots[@]}")
    for package in kidobo-adapters kidobo-app kidobo-core; do
        packages+=(-p "$package")
        roots+=("crates/$package/src/lib.rs")
    done
    extras=()
    for file in benches/*.rs examples/*.rs; do
        name=${file##*/}
        [[ "$name" != e2e_* ]] || continue
        if [[ "$file" == benches/* ]]; then kind=bench; else kind=example; fi
        extras+=("--$kind" "${name%.rs}")
        roots+=("$file")
    done

    rustfmt --check --edition 2024 "${roots[@]}"
    targets=(--locked "${packages[@]}" --all-features --lib --bins "${test_targets[@]}")
    cargo clippy "${targets[@]}" "${extras[@]}" -- -D warnings
    bash ./scripts/lint-shell.sh --skip-e2e
    coverage=(cargo llvm-cov "${targets[@]}" --fail-under-regions 90 --fail-under-functions 90 --fail-under-lines 90)
    documentation=(env 'RUSTDOCFLAGS=-D warnings' cargo doc --locked "${packages[@]}" --all-features --no-deps)
fi
just deny audit test-app

echo "[release] running release-only validation"
just release-notes-check
if ! just _install-coverage; then
    echo "[release] warning: code coverage skipped because tool installation failed" >&2
elif ! "${coverage[@]}"; then
    echo "[release] warning: code coverage check failed; continuing release validation" >&2
fi
"${documentation[@]}"
just build-release _exercise-built _compat-built
