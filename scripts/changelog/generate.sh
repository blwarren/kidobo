#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

# Generate beside the destination for atomic replacement. Leave identical files
# untouched and distinguish a content difference from a failed comparison.
replace_if_changed() (
    file=$1
    shift
    tmp=$(mktemp "${file}.XXXXXXXX")
    trap 'rm -f -- "$tmp"' EXIT
    "$@" > "$tmp"
    if [[ -f "$file" ]]; then
        if cmp -s -- "$file" "$tmp"; then
            exit 0
        else
            status=$?
            if (( status != 1 )); then exit "$status"; fi
        fi
        chmod --reference="$file" "$tmp"
    else
        chmod 0644 "$tmp"
    fi
    mv -- "$tmp" "$file"
)

normalize() {
    awk '
        { sub(/[[:space:]]+$/, "") }
        !length && !content { next }
        { print; content = length > 0 }
    ' "$1"
}

generate() {
    declare -A release_dates
    if [[ -f release-notes/dates.tsv ]]; then
        while read -r tag date; do
            [[ -z "$tag" || "$tag" == \#* || -z "$date" ]] && continue
            release_dates["$tag"]="$date"
        done < release-notes/dates.tsv
    fi

    printf '# Changelog\n\n## [Unreleased]\n'
    if [[ -s release-notes/unreleased.md ]]; then
        echo
        cat release-notes/unreleased.md
    fi
    find release-notes -maxdepth 1 -type f -name 'v*.md' -print0 | sort -zrV |
    while IFS= read -r -d '' file; do
        tag=${file##*/}
        tag=${tag%.md}
        date=${release_dates[$tag]:-}
        printf '\n## [%s]%s\n\n' "${tag#v}" "${date:+ - $date}"
        sed '1{/^# Release /d;}' "$file" | sed '1{/^$/d;}'
    done
}

shopt -s nullglob
for note in release-notes/unreleased.md release-notes/v*.md; do
    [[ -f "$note" ]] || continue
    replace_if_changed "$note" normalize "$note"
done
replace_if_changed CHANGELOG.md generate
