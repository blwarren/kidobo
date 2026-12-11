#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 || ! "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z][0-9A-Za-z.-]*)?$ ]]; then
    echo 'Usage: scripts/verify-release-assets.sh vX.Y.Z RETAINED_SHA256SUMS DOWNLOAD_DIRECTORY' >&2
    exit 2
fi

tag=$1
retained_checksums=$2
download_directory=$3
archive_root="kidobo-${tag}-linux-x86_64"
archive_name="${archive_root}.tar.gz"
archive="${download_directory}/${archive_name}"

cmp -- "${retained_checksums}" "${download_directory}/SHA256SUMS"
(
    cd -- "${download_directory}"
    # The packager writes one checksum for the archive we are about to extract.
    if ! sha256sum -- "${archive_name}" | cmp - SHA256SUMS; then
        echo "downloaded archive does not match the release checksum: ${archive_name}" >&2
        exit 1
    fi
    printf '%s: OK\n' "${archive_name}"
)

scratch="$(mktemp -d)"
trap 'rm -rf -- "${scratch}"' EXIT
printf '%s\n' "${archive_root}/" "${archive_root}/LICENSE" \
    "${archive_root}/README.md" "${archive_root}/THIRD-PARTY-NOTICES.txt" "${archive_root}/kidobo" \
    | LC_ALL=C sort > "${scratch}/expected-listing"
tar -tzf "${archive}" | LC_ALL=C sort > "${scratch}/actual-listing"
if ! cmp "${scratch}/expected-listing" "${scratch}/actual-listing"; then
    echo 'downloaded release archive has unexpected contents' >&2
    exit 1
fi

tar -C "${scratch}" -xzf "${archive}"
# Recovery can run outside the checkout that owns the release tag.
script_dir="$(dirname -- "${BASH_SOURCE[0]}")"
git -C "${script_dir}/.." show "refs/tags/${tag}:THIRD-PARTY-NOTICES.txt" > "${scratch}/expected-notices"
notices="${scratch}/${archive_root}/THIRD-PARTY-NOTICES.txt"
if [[ ! -f "${notices}" || -L "${notices}" || ! -s "${notices}" ]] ||
    ! cmp -- "${scratch}/expected-notices" "${notices}"; then
    echo 'downloaded third-party notices differ from the release tag' >&2
    exit 1
fi
binary="${scratch}/${archive_root}/kidobo"
if [[ ! -x "${binary}" ]]; then
    echo 'downloaded release binary is not executable' >&2
    exit 1
fi
version="$("${binary}" --version)"
if [[ "${version}" != "kidobo ${tag#v}" ]]; then
    echo "downloaded release binary reported unexpected version: ${version}" >&2
    exit 1
fi
