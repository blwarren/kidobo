#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="${KIDOBO_REPO_SLUG:-blwarren/kidobo}"
RELEASE_BASE_URL="${KIDOBO_RELEASE_BASE_URL-}"
INSTALL_DIR="${KIDOBO_INSTALL_DIR:-/usr/local/bin}"
BINARY_NAME="kidobo"
KIDOBO_ROOT_WAS_SET="${KIDOBO_ROOT+x}"
KIDOBO_ROOT_OVERRIDE="${KIDOBO_ROOT-}"
INIT_AFTER_INSTALL=0
UNINSTALL_ONLY=0
VERSION=""
TARGET_PATH="${INSTALL_DIR}/${BINARY_NAME}"
STAGED_INSTALL_PATH=""
UNINSTALL_TIMER_RECOVERY=0

usage() {
    cat <<'EOF'
Usage:
  scripts/install.sh [--version vX.Y.Z] [--init]
  scripts/install.sh --uninstall

Options:
  --version vX.Y.Z  Install a specific release tag. Defaults to latest.
  --init            Provision missing files after installing the binary.
                    At host paths, requires running systemd and starts the
                    sync timer, which can apply saved settings immediately.
  --uninstall       Flush managed firewall rules, sets, and source caches using
                    the installed configuration, then delete the binary, saved
                    configuration, bans, caches, and managed systemd units.
  -h, --help        Show this help.

Environment:
  KIDOBO_REPO_SLUG   Override GitHub repo slug (default: blwarren/kidobo)
  KIDOBO_RELEASE_BASE_URL Override release asset base URL; requires --version
  KIDOBO_INSTALL_DIR Override the binary directory (default /usr/local/bin)
  KIDOBO_ROOT        Relocate runtime files and skip host scheduling changes.
                     Uninstall still flushes the current network namespace.
EOF
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "missing required command: $1" >&2
        exit 1
    fi
}

has_cmd() {
    command -v "$1" >/dev/null 2>&1
}

run_with_optional_sudo() {
    if "$@"; then
        return 0
    fi

    if [[ "${EUID}" -eq 0 ]]; then
        return 1
    fi

    if has_cmd sudo; then
        sudo -n "$@"
        return $?
    fi

    return 1
}

run_with_init_privileges() {
    if [[ -w /etc || -w /var || -w /usr ]]; then
        "$@"
        return $?
    fi

    if has_cmd sudo; then
        sudo "$@"
        return $?
    fi

    return 1
}

invoke_installed_init() {
    if [[ -n "${KIDOBO_ROOT_WAS_SET}" ]]; then
        if [[ -z "${KIDOBO_ROOT_OVERRIDE}" ]]; then
            echo "KIDOBO_ROOT must not be empty when --init is requested" >&2
            return 1
        fi

        local direct_status
        if KIDOBO_ROOT="${KIDOBO_ROOT_OVERRIDE}" "${TARGET_PATH}" init; then
            return 0
        else
            direct_status=$?
        fi

        if [[ "${EUID}" -ne 0 ]] && has_cmd sudo; then
            sudo env "KIDOBO_ROOT=${KIDOBO_ROOT_OVERRIDE}" "${TARGET_PATH}" init
            return $?
        fi
        return "${direct_status}"
    fi

    if [[ -w /etc || -w /var || -w /usr ]]; then
        "${TARGET_PATH}" init
    elif has_cmd sudo; then
        sudo "${TARGET_PATH}" init
    else
        echo "skipping init: insufficient privileges and sudo unavailable" >&2
        return 1
    fi
}

run_init_after_install() {
    local init_log="$1"
    local -a statuses=(0 0)
    if ! : > "${init_log}"; then
        echo "failed to initialize ${BINARY_NAME} init log" >&2
        return 1
    fi

    invoke_installed_init 2>&1 | tee -a -- "${init_log}" ||
        statuses=("${PIPESTATUS[@]}")
    if (( statuses[1] != 0 )); then
        echo "failed to capture ${BINARY_NAME} init output (tee exited ${statuses[1]})" >&2
        if (( statuses[0] != 0 )); then
            return "${statuses[0]}"
        fi
        return "${statuses[1]}"
    fi
    if (( statuses[0] != 0 )); then
        if recover_known_init_systemd_reset_failed_case "${init_log}"; then
            return 0
        fi
        return "${statuses[0]}"
    fi
}

recover_known_init_systemd_reset_failed_case() {
    local init_log="$1"

    if [[ -n "${KIDOBO_ROOT_OVERRIDE}" ]]; then
        return 1
    fi

    if ! has_cmd systemctl; then
        return 1
    fi

    if ! grep -Fq 'systemctl reset-failed kidobo-sync.service' "${init_log}"; then
        return 1
    fi

    if ! grep -Fq 'Unit kidobo-sync.service not loaded' "${init_log}"; then
        return 1
    fi

    echo "detected known systemd reset-failed condition; continuing with timer enablement"
    if ! run_with_init_privileges systemctl daemon-reload; then
        echo "failed to reload systemd daemon during init recovery" >&2
        return 1
    fi

    if ! run_with_init_privileges systemctl reset-failed kidobo-sync.service >/dev/null 2>&1; then
        echo "warning: failed to reset failed state for kidobo-sync.service during init recovery" >&2
    fi

    if ! run_with_init_privileges systemctl enable --now kidobo-sync.timer; then
        echo "failed to enable kidobo-sync.timer during init recovery" >&2
        return 1
    fi

    echo "recovered from init reset-failed error"
    return 0
}

resolve_latest_tag() {
    local latest_url
    latest_url="$(
        curl -fsSL -o /dev/null -w '%{url_effective}' \
            "https://github.com/${REPO_SLUG}/releases/latest"
    )"

    local tag="${latest_url##*/}"
    if [[ ! "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z][0-9A-Za-z.-]*)?$ ]]; then
        echo "failed to resolve latest release tag from: ${latest_url}" >&2
        exit 1
    fi

    echo "${tag}"
}

create_install_staging_path() {
    local target_file="$1"
    local template="${target_file}.tmp.XXXXXX"

    if [[ -w "$(dirname "${target_file}")" ]]; then
        mktemp "${template}"
    elif has_cmd sudo; then
        sudo -n mktemp "${template}"
    else
        echo "no write access to $(dirname "${target_file}") and sudo is unavailable" >&2
        exit 1
    fi
}

stage_install_file() {
    local source_file="$1"
    local target_file="$2"
    STAGED_INSTALL_PATH="$(create_install_staging_path "${target_file}")"

    if ! run_with_optional_sudo install -m 0755 "${source_file}" "${STAGED_INSTALL_PATH}"; then
        echo "failed to stage ${BINARY_NAME} for installation" >&2
        exit 1
    fi
}

activate_staged_install() {
    local target_file="$1"
    if ! run_with_optional_sudo mv -fT -- "${STAGED_INSTALL_PATH}" "${target_file}"; then
        echo "failed to atomically install ${BINARY_NAME} at ${target_file}" >&2
        exit 1
    fi
    STAGED_INSTALL_PATH=""
}

# Host init chooses the first executable at its two trusted installation paths.
# Compare parent directories because activation replaces the destination entry itself.
check_host_init_destination() {
    local target="$1" preferred="$2" fallback="$3"
    if [[ "${target}" == "${preferred}" || "${target%/*}" -ef "${preferred%/*}" ]]; then
        return 0
    fi
    if [[ "${target}" == "${fallback}" || "${target%/*}" -ef "${fallback%/*}" ]]; then
        if [[ ! -f "${preferred}" || ! -x "${preferred}" ]]; then
            return 0
        fi
        echo "host --init would schedule ${preferred} instead of ${target}; install at ${preferred} or omit --init" >&2
        return 1
    fi
    echo "host --init requires installation at ${preferred} or ${fallback}; omit --init for a custom binary-only installation" >&2
    return 1
}

cleanup_install_temporary_files() {
    local status=$?
    trap - EXIT
    if [[ -n "${STAGED_INSTALL_PATH}" ]]; then
        run_with_optional_sudo rm -f -- "${STAGED_INSTALL_PATH}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${workdir:-}" ]]; then
        rm -rf -- "${workdir}"
    fi
    exit "${status}"
}

remove_path() {
    local target_path="$1"
    local label="$2"

    if [[ -e "${target_path}" || -L "${target_path}" ]]; then
        echo "removing ${label}: ${target_path}"
        if [[ "${UNINSTALL_TIMER_RECOVERY}" == 1 ]]; then
            if [[ -d "${target_path}" && ! -L "${target_path}" ]]; then
                # Recursive removal can already be partial when rm first reports an error.
                disarm_uninstall_timer_recovery
            else
                pending_unlink="${target_path}"
            fi
        fi
        if run_with_optional_sudo rm -rf -- "${target_path}"; then
            if [[ "${UNINSTALL_TIMER_RECOVERY}" == 1 ]]; then disarm_uninstall_timer_recovery; fi
            echo "removed ${target_path}"
        else
            echo "failed to remove ${target_path}" >&2
            if [[ "${UNINSTALL_TIMER_RECOVERY}" == 1 ]]; then abort_host_uninstall 1; fi
            exit 1
        fi
    else
        echo "${label} not found at ${target_path}"
    fi
}

warn_best_effort() {
    local description="$1"
    shift

    if run_with_optional_sudo "$@" >/dev/null 2>&1; then
        return 0
    fi

    echo "warning: failed to ${description}" >&2
}

resolve_uninstall_paths() {
    if [[ -n "${KIDOBO_ROOT_WAS_SET}" ]]; then
        if [[ -z "${KIDOBO_ROOT_OVERRIDE}" ]]; then
            echo "refusing uninstall with an empty KIDOBO_ROOT" >&2
            exit 1
        fi

        require_cmd realpath
        local canonical_root
        if ! canonical_root="$(realpath -m -- "${KIDOBO_ROOT_OVERRIDE}")"; then
            echo "failed to resolve KIDOBO_ROOT: ${KIDOBO_ROOT_OVERRIDE}" >&2
            exit 1
        fi
        if [[ "${canonical_root}" == "/" ]]; then
            echo "refusing uninstall with KIDOBO_ROOT resolving to /" >&2
            exit 1
        fi
        KIDOBO_ROOT_OVERRIDE="${canonical_root}"

        CONFIG_DIR="${KIDOBO_ROOT_OVERRIDE}/config"
        DATA_DIR="${KIDOBO_ROOT_OVERRIDE}/data"
        CACHE_DIR="${KIDOBO_ROOT_OVERRIDE}/cache"
        SYSTEMD_DIR="${KIDOBO_ROOT_OVERRIDE}/systemd/system"

    else
        CONFIG_DIR="/etc/kidobo"
        DATA_DIR="/var/lib/kidobo"
        CACHE_DIR="/var/cache/kidobo"
        SYSTEMD_DIR="/etc/systemd/system"
        RUNTIME_DIR="/run"
        PID1_COMM="/proc/1/comm"
        OFFLINE_UNIT_DIRS=("${SYSTEMD_DIR}" /run/systemd/system /usr/local/lib/systemd/system
            /usr/lib/systemd/system /lib/systemd/system)
    fi

    SYSTEMD_SERVICE_PATH="${SYSTEMD_DIR}/kidobo-sync.service"
    SYSTEMD_TIMER_PATH="${SYSTEMD_DIR}/kidobo-sync.timer"
}

validate_scoped_uninstall_directories() {
    local directory
    for directory in ./systemd ./systemd/system ./cache; do
        if [[ -L "${directory}" || ( -e "${directory}" && ! -d "${directory}" ) ]]; then
            echo "refusing uninstall through unsafe runtime directory: ${directory}" >&2
            return 1
        fi
    done
}

uninstall_scoped_artifacts() (
    local target_path="${TARGET_PATH}" physical_directory
    if [[ "${target_path}" != /* ]]; then
        physical_directory="$(pwd -P)" || return 1
        target_path="${physical_directory}/${target_path}"
    fi
    if ! cd -P -- "${KIDOBO_ROOT_OVERRIDE}" || ! physical_directory="$(pwd -P)" \
        || [[ "${physical_directory}" != "${KIDOBO_ROOT_OVERRIDE}" ]]; then
        echo "uninstall aborted because the alternate root could not be pinned" >&2
        return 1
    fi
    validate_scoped_uninstall_directories || return 1

    local root_directory_fd
    if ! exec {root_directory_fd}< .; then
        echo "uninstall aborted because the alternate root could not be pinned" >&2
        return 1
    fi
    local unit_directory_fd=""
    if [[ -d ./systemd/system ]]; then
        if ! cd -P -- ./systemd/system || ! physical_directory="$(pwd -P)" \
            || [[ "${physical_directory}" != "${SYSTEMD_DIR}" ]]; then
            echo "uninstall aborted because the systemd directory escaped the alternate root" >&2
            return 1
        fi
        if ! exec {unit_directory_fd}< .; then
            echo "uninstall aborted because the systemd directory could not be pinned" >&2
            return 1
        fi
        cd -P -- "/dev/fd/${root_directory_fd}" || return 1
        validate_scoped_uninstall_directories || return 1
    fi

    # The child resolves relative state paths from the pinned root, even if its name is replaced.
    if ! KIDOBO_ROOT=. TARGET_PATH="${target_path}" run_config_aware_flush; then
        return 1
    fi
    if [[ -L "${KIDOBO_ROOT_OVERRIDE}" || ! . -ef "${KIDOBO_ROOT_OVERRIDE}" ]]; then
        echo "uninstall aborted because the alternate root changed during flush" >&2
        return 1
    fi
    validate_scoped_uninstall_directories || return 1
    if [[ -n "${unit_directory_fd}" ]]; then
        if [[ ! ./systemd/system -ef "/dev/fd/${unit_directory_fd}" ]]; then
            echo "uninstall aborted because the systemd directory changed during flush" >&2
            return 1
        fi
        (
            cd -P -- "/dev/fd/${unit_directory_fd}" || return 1
            remove_path ./kidobo-sync.timer "systemd timer"
            remove_path ./kidobo-sync.service "systemd service"
        ) || return 1
    elif [[ -e ./systemd/system ]]; then
        echo "uninstall aborted because the systemd directory appeared during flush" >&2
        return 1
    fi

    remove_path ./cache "cache dir"
    remove_path ./data "data dir"
    remove_path ./config "config dir"
    remove_path "${target_path}" "binary"
)

run_installed_kidobo() {
    if [[ ! -x "${TARGET_PATH}" ]]; then
        echo "${BINARY_NAME} binary not found at ${TARGET_PATH}"
        return 1
    fi

    if [[ -n "${KIDOBO_ROOT_OVERRIDE}" || "${EUID}" -eq 0 ]]; then
        "${TARGET_PATH}" "$@"
    elif has_cmd sudo; then
        sudo -n "${TARGET_PATH}" "$@"
    else
        "${TARGET_PATH}" "$@"
    fi
}

run_config_aware_flush() {
    echo "running ${BINARY_NAME} flush"
    # --uninstall authorizes cleanup; older binaries need plain flush without a TTY prompt.
    if run_installed_kidobo flush </dev/null; then
        return 0
    fi

    echo "Uninstall stopped because config-aware flush failed. The installer skipped removal of the binary, configuration, saved bans, and units." >&2
    echo "Firewall rules or source caches, including ASN prefixes, may already have been removed. Review the flush output before retrying." >&2
    return 1
}

check_uninstall_cleanup_tools() {
    local diagnostic status=0
    diagnostic=$(run_installed_kidobo flush --preflight </dev/null 2>&1) || status=$?
    if [[ "${status}" -eq 0 ]]; then
        return 0
    fi
    if [[ "${status}" -ne 2 || "${diagnostic}" != *"unexpected argument '--preflight' found"* ]]; then
        printf 'uninstall aborted: %s\n' "${diagnostic}" >&2
        return 1
    fi

    local tool version_argument
    for tool in ipset iptables ip6tables; do
        version_argument="-V"
        if [[ "${tool}" == ipset ]]; then version_argument=version; fi
        if ! run_with_optional_sudo "${tool}" "${version_argument}" >/dev/null; then
            echo "uninstall aborted: full flush requires ${tool}; restore it before uninstall" >&2
            return 1
        fi
    done
}

read_systemd_unit_state() {
    local unit="$1"
    local output
    SYSTEMD_UNIT_LOAD=""
    SYSTEMD_UNIT_ACTIVE=""
    SYSTEMD_UNIT_JOB=""
    SYSTEMD_UNIT_FILE_STATE=""
    if ! output="$(run_with_optional_sudo systemctl show --all \
        --property=LoadState --property=ActiveState --property=Job --property=UnitFileState "${unit}")"; then
        echo "failed to inspect ${unit}; uninstall cannot safely continue" >&2
        return 1
    fi
    local property value
    while IFS='=' read -r property value; do
        case "${property}" in
            LoadState) SYSTEMD_UNIT_LOAD="${value}" ;;
            ActiveState) SYSTEMD_UNIT_ACTIVE="${value}" ;;
            Job) SYSTEMD_UNIT_JOB="${value:-0}" ;;
            UnitFileState) SYSTEMD_UNIT_FILE_STATE="${value}" ;;
        esac
    done <<< "${output}"
    if [[ -z "${SYSTEMD_UNIT_LOAD}" || -z "${SYSTEMD_UNIT_ACTIVE}" ||
          ! "${SYSTEMD_UNIT_JOB}" =~ ^[0-9]+$ ]]; then
        echo "incomplete or invalid state for ${unit}; uninstall cannot safely continue" >&2
        return 1
    fi
}

host_booted_without_systemd() {
    local init_name
    [[ -x "${RUNTIME_DIR}" &&
        ( ! -e "${RUNTIME_DIR}/systemd" || -x "${RUNTIME_DIR}/systemd" ) &&
        ! -e "${RUNTIME_DIR}/systemd/system" && ! -L "${RUNTIME_DIR}/systemd/system" ]] &&
        IFS= read -r init_name < "${PID1_COMM}" &&
        [[ -n "${init_name}" && "${init_name}" != systemd ]]
}

check_offline_timer_enablement() {
    local directory dependencies entry target
    for directory in "$@"; do
        [[ -e "${directory}" || -L "${directory}" ]] || continue
        if [[ ! -d "${directory}" || ! -r "${directory}" || ! -x "${directory}" ]]; then
            echo "uninstall aborted: cannot establish timer enablement in ${directory}" >&2
            return 1
        fi
        for dependencies in "${directory}"/*.wants "${directory}"/*.requires "${directory}"/*.upholds; do
            [[ -e "${dependencies}" || -L "${dependencies}" ]] || continue
            if [[ ! -d "${dependencies}" || ! -r "${dependencies}" || ! -x "${dependencies}" ]]; then
                echo "uninstall aborted: cannot establish timer enablement in ${dependencies}" >&2
                return 1
            fi
            for entry in "${dependencies}"/*; do
                target=""
                if [[ -L "${entry}" ]] && ! target="$(readlink -- "${entry}")"; then
                    echo "uninstall aborted: cannot inspect enablement link ${entry}" >&2
                    return 1
                fi
                if [[ "${entry##*/}" == kidobo-sync.timer || "${target##*/}" == kidobo-sync.timer ||
                    "${entry}" -ef "${SYSTEMD_TIMER_PATH}" ]]; then
                    echo "uninstall aborted: disable kidobo-sync.timer or remove its enablement link ${entry} before uninstall" >&2
                    return 1
                fi
            done
        done
    done
}

restore_uninstall_timer() {
    local -a enable_args=(enable)
    case "$2" in
        enabled|enabled-runtime)
            if [[ "$2" == enabled-runtime ]]; then enable_args+=(--runtime); fi
            if ! run_with_optional_sudo systemctl "${enable_args[@]}" kidobo-sync.timer; then
                echo "failed to restore previous $2 state for kidobo-sync.timer" >&2
            fi
            ;;
    esac
    if [[ "$1" == 1 ]] && ! run_with_optional_sudo systemctl start kidobo-sync.timer; then
        echo "failed to restore previously active kidobo-sync.timer" >&2
    fi
}

disarm_uninstall_timer_recovery() {
    UNINSTALL_TIMER_RECOVERY=0
    trap - HUP INT TERM
}

abort_host_uninstall() {
    trap '' HUP INT TERM
    # Bash can receive a signal while waiting for rm and run this trap just after unlink.
    if [[ -z "${pending_unlink}" || -e "${pending_unlink}" || -L "${pending_unlink}" ]]; then
        restore_uninstall_timer "${timer_was_active}" "${restore_enablement}"
        echo "uninstall stopped before removing the binary and saved settings" >&2
    else
        echo "uninstall aborted after removing ${pending_unlink}. Scheduling remains stopped." >&2
    fi
    exit "$1"
}

stop_uninstall_scheduling() {
    if [[ "$1" == 1 ]] && ! run_with_optional_sudo systemctl stop kidobo-sync.timer; then
        echo "uninstall aborted because the timer could not be stopped" >&2
        return 1
    fi
    read_systemd_unit_state kidobo-sync.service || return 1
    case "${SYSTEMD_UNIT_LOAD}/${SYSTEMD_UNIT_ACTIVE}/${SYSTEMD_UNIT_JOB}" in
        loaded/inactive/0|loaded/failed/0|not-found/inactive/0) ;;
        *)
            echo "uninstall aborted because the sync service is active, has a pending job, or its state is uncertain" >&2
            return 1
            ;;
    esac
}

reload_systemd_best_effort() {
    if [[ -n "${KIDOBO_ROOT_OVERRIDE}" ]]; then
        return
    fi

    if ! has_cmd systemctl; then
        return
    fi

    warn_best_effort "reload systemd daemon" systemctl daemon-reload
}

uninstall_artifacts() {
    require_cmd rm
    resolve_uninstall_paths

    echo "uninstalling ${BINARY_NAME} artifacts"

    if [[ -n "${KIDOBO_ROOT_OVERRIDE}" ]]; then
        uninstall_scoped_artifacts
        return $?
    fi

    check_uninstall_cleanup_tools || return 1

    local timer_was_active=0
    local timer_present=0
    local timer_file_state=""
    local restore_enablement=""
    local pending_unlink=""
    local use_systemd=1
    if host_booted_without_systemd; then
        use_systemd=0
        check_offline_timer_enablement "${OFFLINE_UNIT_DIRS[@]}" || return 1
    else
        if ! has_cmd systemctl || ! read_systemd_unit_state kidobo-sync.timer; then
            echo "uninstall aborted because the timer state could not be confirmed" >&2
            return 1
        fi
        case "${SYSTEMD_UNIT_LOAD}/${SYSTEMD_UNIT_ACTIVE}/${SYSTEMD_UNIT_JOB}" in
            not-found/inactive/0) ;;
            loaded/active/0) timer_present=1; timer_was_active=1 ;;
            loaded/inactive/0|loaded/failed/0) timer_present=1 ;;
            *)
                echo "uninstall aborted because the timer state is uncertain or it has a pending job" >&2
                return 1
                ;;
        esac
        if [[ "${timer_present}" == 1 ]]; then
            timer_file_state="${SYSTEMD_UNIT_FILE_STATE}"
            case "${timer_file_state}" in
                enabled|enabled-runtime|disabled|static) ;;
                *)
                    echo "uninstall aborted because timer enablement cannot be safely restored (${timer_file_state:-unknown})" >&2
                    return 1
                    ;;
            esac
            trap 'abort_host_uninstall 129' HUP
            trap 'abort_host_uninstall 130' INT
            trap 'abort_host_uninstall 143' TERM
            UNINSTALL_TIMER_RECOVERY=1
        fi
    fi

    local preparation_failed=0
    if [[ "${use_systemd}" == 1 ]] && ! stop_uninstall_scheduling "${timer_present}"; then
        preparation_failed=1
    elif ! run_config_aware_flush; then
        preparation_failed=1
    elif [[ "${timer_file_state}" == enabled || "${timer_file_state}" == enabled-runtime ]]; then
        # disable can change enablement before returning a failure or receiving a signal.
        restore_enablement="${timer_file_state}"
        local -a disable_args=(disable)
        if [[ "${timer_file_state}" == enabled-runtime ]]; then disable_args+=(--runtime); fi
        if ! run_with_optional_sudo systemctl "${disable_args[@]}" kidobo-sync.timer; then
            echo "flush completed, but uninstall stopped because the timer could not be disabled" >&2
            preparation_failed=1
        fi
    fi
    if [[ "${preparation_failed}" == 1 ]]; then
        if [[ "${UNINSTALL_TIMER_RECOVERY}" == 1 ]]; then abort_host_uninstall 1; fi
        return 1
    fi
    remove_path "${SYSTEMD_TIMER_PATH}" "systemd timer"
    remove_path "${SYSTEMD_SERVICE_PATH}" "systemd service"
    if [[ "${use_systemd}" == 1 ]]; then
        reload_systemd_best_effort
    fi

    remove_path "${CACHE_DIR}" "cache dir"
    remove_path "${DATA_DIR}" "data dir"
    remove_path "${CONFIG_DIR}" "config dir"
    remove_path "${TARGET_PATH}" "binary"
    if [[ "${UNINSTALL_TIMER_RECOVERY}" == 1 ]]; then disarm_uninstall_timer_recovery; fi
}

main() {
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            if [[ $# -lt 2 ]]; then
                echo "missing value for --version" >&2
                exit 1
            fi
            VERSION="$2"
            shift
            ;;
        --init)
            INIT_AFTER_INSTALL=1
            ;;
        --uninstall)
            UNINSTALL_ONLY=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
    shift
done

if [[ "${UNINSTALL_ONLY}" -eq 1 && ( -n "${VERSION}" || "${INIT_AFTER_INSTALL}" -eq 1 ) ]]; then
    echo "--uninstall cannot be combined with --version or --init" >&2
    exit 1
fi

if [[ "${UNINSTALL_ONLY}" -eq 1 ]]; then
    uninstall_artifacts
    exit 0
fi

if [[ "${INIT_AFTER_INSTALL}" -eq 1 && -n "${KIDOBO_ROOT_WAS_SET}" && -z "${KIDOBO_ROOT_OVERRIDE}" ]]; then
    echo "KIDOBO_ROOT must not be empty when --init is requested" >&2
    exit 1
fi

require_cmd curl
require_cmd tar
require_cmd sha256sum
require_cmd install
require_cmd mktemp
require_cmd mv

if [[ -z "${VERSION}" ]]; then
    if [[ -n "${RELEASE_BASE_URL}" ]]; then
        echo "KIDOBO_RELEASE_BASE_URL requires --version" >&2
        exit 1
    fi
    VERSION="$(resolve_latest_tag)"
fi

if [[ ! "${VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z][0-9A-Za-z.-]*)?$ ]]; then
    echo "invalid version tag: ${VERSION}" >&2
    exit 1
fi

ARCHIVE="kidobo-${VERSION}-linux-x86_64.tar.gz"
if [[ -n "${RELEASE_BASE_URL}" ]]; then
    BASE_URL="${RELEASE_BASE_URL%/}"
else
    BASE_URL="https://github.com/${REPO_SLUG}/releases/download/${VERSION}"
fi

workdir="$(mktemp -d)"
trap cleanup_install_temporary_files EXIT

echo "installing ${BINARY_NAME} ${VERSION} from ${BASE_URL}"
curl -fsSL -o "${workdir}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"
curl -fsSL -o "${workdir}/SHA256SUMS" "${BASE_URL}/SHA256SUMS"

(
    cd "${workdir}"
    expected_entry="$(awk -v archive="${ARCHIVE}" '$2 == archive { print }' SHA256SUMS)"
    if [[ -z "${expected_entry}" ]]; then
        echo "checksum entry not found for ${ARCHIVE}" >&2
        exit 1
    fi
    if [[ "${expected_entry}" == *$'\n'* ]]; then
        echo "multiple checksum entries found for ${ARCHIVE}" >&2
        exit 1
    fi
    printf '%s\n' "${expected_entry}" | sha256sum -c -
)

tar -xzf "${workdir}/${ARCHIVE}" -C "${workdir}"
if [[ ! -d "${INSTALL_DIR}" ]]; then
    if [[ "${INIT_AFTER_INSTALL}" -eq 1 && -z "${KIDOBO_ROOT_WAS_SET}" ]]; then
        check_host_init_destination "${TARGET_PATH}" /usr/local/bin/kidobo /usr/bin/kidobo || exit 1
    fi
    run_with_optional_sudo mkdir -p -- "${INSTALL_DIR}"
fi
stage_install_file "${workdir}/kidobo-${VERSION}-linux-x86_64/${BINARY_NAME}" "${TARGET_PATH}"

expected_version="${BINARY_NAME} ${VERSION#v}"
if ! installed_version="$("${STAGED_INSTALL_PATH}" --version)"; then
    echo "downloaded ${BINARY_NAME} failed version verification" >&2
    exit 1
fi
if [[ "${installed_version}" != "${expected_version}" ]]; then
    echo "downloaded ${BINARY_NAME} reported unexpected version: ${installed_version}" >&2
    exit 1
fi

if [[ "${INIT_AFTER_INSTALL}" -eq 1 && -z "${KIDOBO_ROOT_WAS_SET}" ]]; then
    check_host_init_destination "${TARGET_PATH}" /usr/local/bin/kidobo /usr/bin/kidobo || exit 1
fi
activate_staged_install "${TARGET_PATH}"

echo "installed ${BINARY_NAME} to ${TARGET_PATH}"
printf '%s\n' "${installed_version}"

if [[ "${INIT_AFTER_INSTALL}" -eq 1 ]]; then
    echo "running ${BINARY_NAME} init"
    init_log_path="${workdir}/init.log"
    if ! run_init_after_install "${init_log_path}"; then
        echo "${BINARY_NAME} init failed after installing the binary at ${TARGET_PATH}. Setup files may already exist." >&2
        exit 1
    fi
fi
}

if ! (return 0 2>/dev/null); then
    main "$@"
fi
