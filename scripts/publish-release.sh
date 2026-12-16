#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: just publish-release <major|minor|patch|[v]X.Y.Z> [--skip-e2e]

Increments the selected component of local main's version or uses an explicit version.
Prepares and validates a release in a temporary worktree, asks for confirmation,
then atomically pushes the release commit and tag, uploads locally built assets
with GitHub CLI, verifies the uploaded archive, and publishes the GitHub release.

  --skip-e2e           Skip all E2E-specific validation, including harness checks,
                      image operations, and VMs. Other release checks still run.
EOF
}

if [[ $# -lt 1 ]]; then
    usage >&2
    exit 2
fi

requested_version="$1"
shift
skip_e2e=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-e2e)
            if [[ "${skip_e2e}" == true ]]; then
                echo "--skip-e2e cannot repeat" >&2
                usage >&2
                exit 2
            fi
            skip_e2e=true
            shift
            ;;
        *)
            echo "unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done
component='(0|[1-9][0-9]*)'
prerelease_id='(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)'
version_pattern="${component}[.]${component}[.]${component}(-${prerelease_id}([.]${prerelease_id})*)?"
if [[ ! "${requested_version}" =~ ^(major|minor|patch|v?${version_pattern})$ ]]; then
    echo "invalid release version: ${requested_version} (expected major, minor, patch, X.Y.Z, or vX.Y.Z)" >&2
    exit 2
fi

matrix_result="not run"
if [[ "${skip_e2e}" == true ]]; then
    matrix_result="SKIPPED (--skip-e2e)"
    echo "[release] E2E validation skipped (--skip-e2e): harness checks, image operations, and VM matrix"
fi
required_commands=(gh cargo cat cmp date docker git grep install just mkdir mktemp musl-gcc python3 readelf rm rustup sed sha256sum shellcheck sort tar uname)
if [[ "${skip_e2e}" == false ]]; then
    required_commands+=(incus)
fi
for required_command in "${required_commands[@]}"; do
    if ! command -v "${required_command}" >/dev/null 2>&1; then
        echo "missing required command: ${required_command}" >&2
        exit 1
    fi
done
if [[ "${skip_e2e}" == false ]] \
    && ! command -v genisoimage >/dev/null 2>&1 && ! command -v mkisofs >/dev/null 2>&1; then
    echo "Incus agent CD-ROM requires host genisoimage or mkisofs" >&2
    exit 1
fi
host_os="$(uname -s)"
host_arch="$(uname -m)"
if [[ "${host_os}" != "Linux" || "${host_arch}" != "x86_64" ]]; then
    echo "publish-release requires a Linux x86_64 host" >&2
    exit 1
fi
if ! gh auth status --hostname github.com >/dev/null 2>&1; then
    echo "GitHub CLI is not authenticated for github.com; run: gh auth login" >&2
    exit 1
fi

repo_root="$(git rev-parse --show-toplevel)"
cd "${repo_root}"
origin_url="$(git config --get remote.origin.url)"
case "${origin_url}" in
    https://github.com/*)
        origin_repo="${origin_url#https://github.com/}"
        ;;
    git@github.com:*)
        origin_repo="${origin_url#git@github.com:}"
        ;;
    ssh://git@github.com/*)
        origin_repo="${origin_url#ssh://git@github.com/}"
        ;;
    *)
        echo "origin is not a supported GitHub repository URL: ${origin_url}" >&2
        exit 1
        ;;
esac
origin_repo="${origin_repo%.git}"
github_repo="$(gh repo view --json nameWithOwner --jq '.nameWithOwner')"
if [[ "${github_repo,,}" != "${origin_repo,,}" ]]; then
    echo "GitHub CLI repository (${github_repo}) does not match origin (${origin_repo})" >&2
    exit 1
fi

# The operator's shell expands the printed commands during recovery.
# shellcheck disable=SC2016
print_recovery() {
    echo >&2
    echo "Git refs for ${release_tag} were pushed, but its GitHub release was not confirmed published." >&2
    echo "Local recovery artifacts were retained at: ${artifact_root}" >&2
    echo "Check the release first: gh release view ${release_tag} --repo ${github_repo}" >&2
    echo "If no draft exists, create it with:" >&2
    printf '  gh release create %q %q %q --repo %q --draft --verify-tag --title %q --notes-file %q' \
        "${release_tag}" "${archive_path}" "${checksums_path}" "${github_repo}" \
        "${release_tag}" "${release_notes_copy}" >&2
    if [[ "${is_prerelease}" == true ]]; then
        printf ' --prerelease' >&2
    fi
    printf '\n' >&2
    echo "If a draft already exists, replace its assets with:" >&2
    printf '  gh release upload %q %q %q --repo %q --clobber\n' \
        "${release_tag}" "${archive_path}" "${checksums_path}" "${github_repo}" >&2
    echo "Then run this block to verify and publish the draft:" >&2
    printf '  (\n    set -euo pipefail\n' >&2
    printf '    [[ "$(gh release view %q --repo %q --json isDraft --jq .isDraft)" == true ]]\n' \
        "${release_tag}" "${github_repo}" >&2
    printf '    recovery_dir="$(mktemp -d %q)"\n' "${artifact_root}/downloaded-XXXXXXXX" >&2
    printf '    gh release download %q --repo %q --dir "$recovery_dir" --pattern %q --pattern %q\n' \
        "${release_tag}" "${github_repo}" "${archive_name}" "SHA256SUMS" >&2
    printf '    %q %q %q "$recovery_dir"\n' \
        "${repo_root}/scripts/verify-release-assets.sh" "${release_tag}" "${checksums_path}" >&2
    printf '    gh release edit %q --repo %q --draft=false' "${release_tag}" "${github_repo}" >&2
    if [[ "${is_prerelease}" == false ]]; then
        printf ' --latest' >&2
    fi
    printf '\n  )\n' >&2
}

cleanup() {
    status=$?
    trap - EXIT
    if [[ -n "${tag_object}" && "${push_state}" == unattempted ]]; then
        git -C "${repo_root}" update-ref -d "refs/tags/${release_tag}" "${tag_object}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${release_worktree}" ]]; then
        git -C "${repo_root}" worktree remove --force "${release_worktree}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${temporary_root}" ]]; then
        rm -rf "${temporary_root}"
    fi
    if [[ "${artifacts_created}" == true && "${push_state}" == unattempted ]]; then
        rm -rf "${artifact_root}"
    fi
    if [[ "${switched_to_main}" == true && "${push_state}" == unattempted ]]; then
        if [[ -n "${original_branch}" ]]; then
            git -C "${repo_root}" switch --quiet "${original_branch}" >/dev/null 2>&1 || true
        else
            git -C "${repo_root}" switch --quiet --detach "${original_head}" >/dev/null 2>&1 || true
        fi
    fi
    if [[ "${push_state}" == confirmed && "${release_published}" == false ]]; then
        print_recovery
    elif [[ "${push_state}" == attempted ]]; then
        echo "Atomic push outcome uncertain. Local recovery artifacts were retained at: ${artifact_root}" >&2
        printf 'Verify origin/main (%s) and refs/tags/%s (%s) before retrying publication.\n' \
            "${release_commit}" "${release_tag}" "${tag_object}" >&2
    fi
    exit "${status}"
}

worktree_status="$(git status --porcelain)"
if [[ -n "${worktree_status}" ]]; then
    echo "publish-release requires a clean worktree" >&2
    exit 1
fi

# Publication always uses local main, even when invoked from another branch.
base_commit="$(git rev-parse refs/heads/main)"
current_version="$(git show "${base_commit}:Cargo.toml" | sed -n '/^\[package\]$/,/^\[/s/^version = "\(.*\)"$/\1/p')"
if [[ ! "${current_version}" =~ ^${version_pattern}$ ]]; then
    echo "unable to read a valid package version from main's Cargo.toml" >&2
    exit 1
fi
published_tag="$(gh release list --repo "${github_repo}" --exclude-drafts --limit 1 --json tagName --jq '.[].tagName')"
if [[ -n "${published_tag}" && "${published_tag}" != "v${current_version}" ]]; then
    echo "main is at v${current_version}, but the most recent published GitHub release is ${published_tag}; reconcile them before publishing" >&2
    exit 1
fi

# SemVer compares numeric prerelease identifiers numerically and before text.
later_prerelease() {
    local LC_ALL=C i left right
    local -a previous requested
    IFS=. read -ra previous <<< "$1"
    IFS=. read -ra requested <<< "$2"
    for ((i = 0; i < ${#previous[@]} && i < ${#requested[@]}; i++)); do
        left=${previous[i]} right=${requested[i]}
        [[ "$left" == "$right" ]] && continue
        if [[ "$left" =~ ^[0-9]+$ ]]; then
            [[ "$right" =~ ^[0-9]+$ ]] || return 0
            if (( ${#left} != ${#right} )); then
                (( ${#left} < ${#right} ))
                return
            fi
        elif [[ "$right" =~ ^[0-9]+$ ]]; then
            return 1
        fi
        [[ "$left" < "$right" ]]
        return
    done
    (( ${#previous[@]} < ${#requested[@]} ))
}

current_core=${current_version%%-*}
IFS=. read -r major minor patch <<< "${current_core}"
next_patch="${major}.${minor}.$((patch + 1))"
next_minor="${major}.$((minor + 1)).0"
next_major="$((major + 1)).0.0"
case "${requested_version}" in
    major) release_version="${next_major}" ;;
    minor) release_version="${next_minor}" ;;
    patch) release_version="${next_patch}" ;;
    *) release_version="${requested_version#v}" ;;
esac
release_tag="v${release_version}"
requested_core=${release_version%%-*}
if [[ "${requested_core}" == "${current_core}" && "${current_version}" == *-* ]]; then
    if [[ "${release_version}" == *-* ]] && ! later_prerelease "${current_version#*-}" "${release_version#*-}"; then
        echo "v${release_version} must follow v${current_version} in prerelease order" >&2
        exit 1
    fi
elif [[ "${requested_core}" != "${next_patch}" && "${requested_core}" != "${next_minor}" && "${requested_core}" != "${next_major}" ]]; then
    echo "invalid release step from v${current_version} to ${release_tag}; expected ${next_patch}, ${next_minor}, or ${next_major} (optionally with a prerelease suffix)" >&2
    exit 1
fi

original_branch="$(git branch --show-current)"
original_head="$(git rev-parse HEAD)"
switched_to_main=false
temporary_root=""
release_worktree=""
artifact_root="${repo_root}/target/release-artifacts/${release_tag}"
archive_root="kidobo-${release_tag}-linux-x86_64"
archive_name="${archive_root}.tar.gz"
archive_path="${artifact_root}/${archive_name}"
checksums_path="${artifact_root}/SHA256SUMS"
release_notes_copy="${artifact_root}/release-notes.md"
artifacts_created=false
tag_object=""
push_state=unattempted
release_published=false
is_prerelease=false
if [[ "${release_version}" == *-* ]]; then
    is_prerelease=true
fi
trap cleanup EXIT

mkdir -p -- "${artifact_root%/*}"
if ! mkdir -- "${artifact_root}"; then
    if [[ -e "${artifact_root}" || -L "${artifact_root}" ]]; then
        echo "release artifact directory already exists: ${artifact_root}" >&2
        echo "Wait for any active publisher to finish. For an abandoned pre-push attempt, preserve it elsewhere before retrying." >&2
    fi
    exit 1
fi
artifacts_created=true
current_branch="$(git branch --show-current)"
if [[ "${current_branch}" != "main" ]]; then
    echo "[release] switching to main"
    git switch main
    switched_to_main=true
fi

echo "[release] refreshing origin/main and tags"
git fetch --quiet origin main --tags
current_head="$(git rev-parse HEAD)"
if [[ "${current_head}" != "${base_commit}" ]]; then
    echo "local main changed during release version checks; retry publication" >&2
    exit 1
fi
remote_main="$(git rev-parse refs/remotes/origin/main)"
if ! git merge-base --is-ancestor "${remote_main}" "${base_commit}"; then
    echo "local main must not be behind or diverged from origin/main before publishing" >&2
    exit 1
fi
if git rev-parse --verify --quiet "refs/tags/${release_tag}" >/dev/null; then
    echo "local tag already exists: ${release_tag}" >&2
    exit 1
fi
remote_tag="$(git ls-remote --tags origin "refs/tags/${release_tag}")"
if [[ -n "${remote_tag}" ]]; then
    echo "remote tag already exists: ${release_tag}" >&2
    exit 1
fi
if gh release view "${release_tag}" --repo "${github_repo}" >/dev/null 2>&1; then
    echo "GitHub release already exists: ${release_tag}" >&2
    exit 1
fi
release_date="$(date -u +%F)"

if [[ ! -s release-notes/unreleased.md ]]; then
    echo "release-notes/unreleased.md is empty; refusing to publish an empty release" >&2
    exit 1
fi

echo "[release] installing pinned validation tools"
just _install-deny _install-audit

temporary_root="$(mktemp -d)"
release_worktree="${temporary_root}/worktree"

echo "[release] preparing ${release_tag} in a temporary worktree"
git worktree add --quiet --detach "${release_worktree}" "${base_commit}"
cd "${release_worktree}"
if [[ ! -x ./scripts/verify-release-assets.sh ]]; then
    echo 'local main must contain the executable release asset verifier before publishing' >&2
    exit 1
fi
candidate_binary="${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/kidobo"

sed -i "/^\\[package\\]$/,/^\\[/s/^version = \".*\"$/version = \"${release_version}\"/" Cargo.toml
echo "[release] updating Cargo.lock"
cargo update --package kidobo --precise "${release_version}"

readme_old="--version v${current_version}"
readme_new="--version ${release_tag}"
if ! grep -Fq -- "${readme_old}" README.md; then
    echo "README.md does not contain the expected installer version ${readme_old}" >&2
    exit 1
fi
sed -i "s/${readme_old}/${readme_new}/g" README.md

release_notes_path="release-notes/${release_tag}.md"
if [[ -e "${release_notes_path}" ]]; then
    echo "release notes already exist: ${release_notes_path}" >&2
    exit 1
fi
{
    printf '# Release %s\n\n' "${release_tag}"
    cat release-notes/unreleased.md
} > "${release_notes_path}"
: > release-notes/unreleased.md

if grep -Eq "^${release_tag}[[:space:]]" release-notes/dates.tsv; then
    echo "release date already exists for ${release_tag}" >&2
    exit 1
fi
printf '%s %s\n' "${release_tag}" "${release_date}" >> release-notes/dates.tsv

echo "[release] regenerating release notes and changelog"
just _release-notes-format _release-notes-generate
git add Cargo.toml Cargo.lock README.md CHANGELOG.md release-notes
validated_tree="$(git write-tree)"

echo "[release] running local CI on the prepared candidate"
if [[ "${skip_e2e}" == true ]]; then
    just _release-ci-without-e2e
else
    just ci
fi
echo "[release] running release-only validation"
just release-notes-check
if [[ "${skip_e2e}" == true ]]; then
    coverage_recipe=_release-coverage-without-e2e
    rustdoc_recipe=_release-rustdoc-without-e2e
else
    coverage_recipe=coverage
    rustdoc_recipe=rustdoc
fi
if ! just _install-coverage; then
    echo "[release] warning: code coverage skipped because tool installation failed" >&2
elif ! just "${coverage_recipe}"; then
    echo "[release] warning: code coverage check failed; continuing release validation" >&2
fi
just "${rustdoc_recipe}"
just exercise-release
just release-compat
git diff --check --cached
current_tree="$(git write-tree)"
untracked_files="$(git ls-files --others --exclude-standard)"
if [[ "${current_tree}" != "${validated_tree}" || -n "${untracked_files}" ]] || ! git diff --quiet; then
    echo "validation produced uncommitted changes outside the staged release update" >&2
    git status --short >&2
    exit 1
fi

echo "[release] packaging locally built artifacts"
./scripts/package-release.sh "${candidate_binary}" "${release_tag}" "${artifact_root}" "${github_repo}"
install -m 0644 "${release_notes_path}" "${release_notes_copy}"

# Keep the packaged archive and checksum manifest unchanged through validation.
artifact_digests="$(sha256sum "${archive_path}" "${checksums_path}")"
release_notes_digest="$(sha256sum "${release_notes_copy}")"
if [[ "${skip_e2e}" == false ]]; then
    echo "[release] running required distro lifecycle matrix"
    KIDOBO_E2E_RESULTS_DIR="${repo_root}/target/e2e" just e2e-artifact "${archive_path}" "${release_tag}"
    matrix_result="PASSED (required targets; advisory coverage separate)"
fi
if ! sha256sum --check --status <<< "${artifact_digests}"; then
    echo "release artifacts changed during distro validation" >&2
    exit 1
fi

echo
echo "Release ${release_tag} is ready to publish:"
if [[ "${skip_e2e}" == true ]]; then
    echo "E2E validation skipped (--skip-e2e): harness checks, image operations, and VM matrix"
fi
echo "Distro lifecycle matrix: ${matrix_result}"
git --no-pager diff --cached --stat
echo
git --no-pager diff --cached
echo
echo "Artifacts:"
echo "  ${archive_path}"
echo "  ${checksums_path}"
cat "${checksums_path}"
echo
read -r -p "Commit, tag, push, verify, and publish ${release_tag}? [y/N] " confirmation
if [[ ! "${confirmation}" =~ ^[Yy]$ ]]; then
    echo "release publication cancelled; the main worktree was not changed"
    exit 0
fi

current_tree="$(git write-tree)"
untracked_files="$(git ls-files --others --exclude-standard)"
if [[ "${current_tree}" != "${validated_tree}" || -n "${untracked_files}" ]] || ! git diff --quiet \
    || ! sha256sum --check --status <<< "${artifact_digests}" \
    || ! sha256sum --check --status <<< "${release_notes_digest}"; then
    echo "validated candidate changed before publication; start a fresh candidate" >&2
    exit 1
fi

# The exact candidate already passed the explicit gates above.
git -c core.hooksPath=/dev/null commit -m "Prepare ${release_tag} release"
release_commit="$(git rev-parse HEAD)"
git tag -a "${release_tag}" -m "Release ${release_tag}"
captured_tag="$(git rev-parse --verify "refs/tags/${release_tag}^{tag}")"
tag_commit="$(git rev-parse "${captured_tag}^{commit}")"
if [[ "${tag_commit}" != "${release_commit}" ]]; then
    echo "local tag target changed before publication; preserving the tag" >&2
    exit 1
fi
tag_object="${captured_tag}"

current_branch="$(git -C "${repo_root}" branch --show-current)"
current_head="$(git -C "${repo_root}" rev-parse HEAD)"
worktree_status="$(git -C "${repo_root}" status --porcelain)"
if [[ "${current_branch}" != "main" || "${current_head}" != "${base_commit}" || -n "${worktree_status}" ]]; then
    echo "the original main worktree changed during validation; publication cancelled" >&2
    exit 1
fi

echo "[release] rechecking origin/main before push"
git fetch --quiet origin main
current_remote_main="$(git rev-parse refs/remotes/origin/main)"
if [[ "${current_remote_main}" != "${remote_main}" && "${current_remote_main}" != "${base_commit}" ]]; then
    printf 'origin/main changed from %.12s to %.12s during validation (release base %.12s). Publication cancelled.\n' \
        "${remote_main}" "${current_remote_main}" "${base_commit}" >&2
    exit 1
fi

echo "[release] atomically pushing main and ${release_tag}"
push_destinations="$(git remote get-url --push --all origin)"
push_state=attempted
if ! git -c core.hooksPath=/dev/null push --atomic origin \
    "${release_commit}:refs/heads/main" \
    "${tag_object}:refs/tags/${release_tag}"; then
    while IFS= read -r destination; do
        [[ -n "${destination}" ]] || exit 1
        remote_refs="$(git ls-remote -- "${destination}" refs/heads/main "refs/tags/${release_tag}" "refs/tags/${release_tag}^{}")" || exit 1
        for expected in "${release_commit}"$'\trefs/heads/main' \
            "${tag_object}"$'\t'"refs/tags/${release_tag}" \
            "${release_commit}"$'\t'"refs/tags/${release_tag}^{}"; do
            grep -Fxq -- "${expected}" <<< "${remote_refs}" || exit 1
        done
    done <<< "${push_destinations}"
    echo "[release] confirmed the atomic push by reading the remote refs"
fi
push_state=confirmed

git -C "${repo_root}" merge --ff-only "${release_commit}"

echo "[release] creating draft GitHub release"
release_create_args=(
    release create "${release_tag}" "${archive_path}" "${checksums_path}"
    --repo "${github_repo}"
    --draft
    --verify-tag
    --title "${release_tag}"
    --notes-file "${release_notes_copy}"
)
if [[ "${is_prerelease}" == true ]]; then
    release_create_args+=(--prerelease)
fi
gh "${release_create_args[@]}"

echo "[release] downloading and verifying draft assets"
verification_root="${temporary_root}/downloaded"
mkdir -p "${verification_root}"
gh release download "${release_tag}" \
    --repo "${github_repo}" \
    --dir "${verification_root}" \
    --pattern "${archive_name}" \
    --pattern SHA256SUMS
./scripts/verify-release-assets.sh "${release_tag}" "${checksums_path}" "${verification_root}"

echo "[release] publishing verified GitHub release"
release_edit_args=(release edit "${release_tag}" --repo "${github_repo}" --draft=false)
if [[ "${is_prerelease}" == false ]]; then
    release_edit_args+=(--latest)
fi
gh "${release_edit_args[@]}"
release_published=true

release_url="https://github.com/${github_repo}/releases/tag/${release_tag}"
if resolved_release_url="$(
    gh release view "${release_tag}" --repo "${github_repo}" --json url --jq '.url'
)" && [[ -n "${resolved_release_url}" ]]; then
    release_url="${resolved_release_url}"
fi
echo
echo "Published and verified ${release_tag}:"
echo "${release_url}"
