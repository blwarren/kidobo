# shellcheck shell=bash
# Sourced from the workspace root by the local and publication test selectors.
test_targets=()
test_roots=()
shopt -s nullglob
for file in tests/*.rs; do
    name=${file##*/}
    [[ "$name" != e2e_* ]] || continue
    test_targets+=(--test "${name%.rs}")
    test_roots+=("$file")
done
