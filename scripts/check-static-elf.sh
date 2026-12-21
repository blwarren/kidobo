#!/usr/bin/env bash
set -euo pipefail

binary=$1
if [[ ! -x "${binary}" ]]; then
    echo "release binary is not executable: ${binary}" >&2
    exit 1
fi
headers="$(readelf -l "${binary}")"
if [[ "${headers}" == *INTERP* || "${headers}" == *'Requesting program interpreter'* ]]; then
    echo 'release binary has an ELF interpreter; a static binary is required' >&2
    exit 1
fi
dynamic="$(readelf -d "${binary}")"
if [[ "${dynamic}" == *NEEDED* ]]; then
    echo 'release binary has dynamic dependencies' >&2
    exit 1
fi
