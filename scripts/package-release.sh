#!/usr/bin/env bash
# Shared candidate/publication archive construction. Run from the repository root.
set -euo pipefail
if [[ $# -lt 3 || $# -gt 4 || ! "$2" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z][0-9A-Za-z.-]*)?$ ]]; then
    echo 'Usage: scripts/package-release.sh BINARY vX.Y.Z OUTPUT_DIRECTORY [OWNER/REPO]' >&2
    exit 2
fi
binary="$1"
tag="$2"
output="$3"
repository="${4-blwarren/kidobo}"
if [[ ! "${repository}" =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ ]]; then
    echo 'expected a GitHub repository in OWNER/REPO form' >&2
    exit 2
fi
bash "$(dirname "${BASH_SOURCE[0]}")/check-static-elf.sh" "$binary"

root="kidobo-${tag}-linux-x86_64"
python3 scripts/licenses.py
staging="$(mktemp -d)"
trap 'rm -rf "${staging}"' EXIT
mkdir -p "${staging}/${root}" "${output}"
install -m 0755 "${binary}" "${staging}/${root}/kidobo"
install -m 0644 README.md LICENSE THIRD-PARTY-NOTICES.txt "${staging}/${root}/"
# The guides live outside the archive. Link to this release.
docs_url="https://github.com/${repository}/blob/${tag}"
sed -Ei "s@\]\(([[:alnum:]_./-]+\.md)([#)])@](${docs_url}/\\1\\2@g" "${staging}/${root}/README.md"
tar -C "${staging}" -czf "${output}/${root}.tar.gz" "${root}"
(cd "${output}" && sha256sum "${root}.tar.gz" > SHA256SUMS)
