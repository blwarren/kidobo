#!/usr/bin/env bash
set -euo pipefail

trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

has_archive=false
has_backend=false
runner=(cargo run --locked -p kidobo-e2e -- run)
for argument in "$@"; do
    case "$argument" in
        --archive|--archive=*) has_archive=true ;;
        --firewall-backend|--firewall-backend=*) has_backend=true ;;
        --help|-h) exec "${runner[@]}" "$@" ;;
    esac
done

if [[ "$has_archive" == false ]]; then
    just build-release
    binary="${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/kidobo"
    version="$("$binary" --version)"
    tag="v${version#kidobo }"
    mkdir -p "target/e2e-candidate/${tag}"
    output="$(mktemp -d "target/e2e-candidate/${tag}/run-XXXXXXXX")"
    ./scripts/package-release.sh "$binary" "$tag" "$output"
    set -- --archive "${output}/kidobo-${tag}-linux-x86_64.tar.gz" --tag "$tag" "$@"
fi

if [[ "$has_backend" == true ]]; then
    exec "${runner[@]}" "$@"
fi

status=0
"${runner[@]}" --firewall-backend iptables "$@" || status=$?
# Exit 3 means the matrix finished and a required target failed.
if (( status != 0 && status != 3 )); then
    exit "$status"
fi
"${runner[@]}" --firewall-backend nftables "$@"
exit "$status"
