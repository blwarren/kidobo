#!/usr/bin/env bash
set -euo pipefail

if [[ -n "${KIDOBO_TEST_SUDO_TOUCHED:-}" ]]; then
  : > "${KIDOBO_TEST_SUDO_TOUCHED}"
fi

if [[ -n "${KIDOBO_TEST_SUDO_LOG:-}" ]]; then
  printf '%s\n' "$*" >> "${KIDOBO_TEST_SUDO_LOG}"
fi
if [[ -n "${KIDOBO_TEST_MISSING_TOOL:-}" && "${2:-}" == "$KIDOBO_TEST_MISSING_TOOL" ]]; then
  echo "command not found: $2" >&2
  exit 1
fi

if [[ "${KIDOBO_TEST_INTERRUPT_AT_RESTORE:-0}" == "1" && "${2:-}" == "ipset" && "${3:-}" == "restore" && ! -f "${KIDOBO_ROOT}/interrupted-restore" ]]; then
  : > "${KIDOBO_ROOT}/interrupted-restore"
  kill -INT "${PPID}"
  if [[ "${KIDOBO_TEST_FAIL_INTERRUPTED_RESTORE:-0}" == "1" ]]; then
    echo "injected interrupted restore failure" >&2
    exit 9
  fi
fi

if [[ "${KIDOBO_TEST_FAIL_SUDO:-0}" == "1" && "${3:-}" != "-V" && "${3:-}" != version ]]; then
  echo "injected sudo failure" >&2
  exit 9
fi

if [[ "${KIDOBO_TEST_SLEEP_ONCE:-0}" == "1" ]]; then
  marker="${KIDOBO_TEST_SLEEP_MARKER:-/tmp/kidobo-sudo-sleep.marker}"
  if [[ ! -f "${marker}" ]]; then
    : > "${marker}"
    for ((attempt=0; attempt<500; attempt++)); do
      [[ -e "${KIDOBO_TEST_SUDO_RELEASE}" ]] && break
      sleep 0.01
    done
    [[ -e "${KIDOBO_TEST_SUDO_RELEASE}" ]] || exit 97
  fi
fi

if [[ "${1:-}" != "-n" ]]; then
  echo "sudo: expected -n" >&2
  exit 1
fi

cmd="${2:-}"
shift 2

case "${cmd}" in
  ipset)
    case "${1:-}" in
      list|destroy)
        echo "The set with the given name does not exist" >&2
        exit 1
        ;;
      restore)
        if [[ -n "${KIDOBO_TEST_RESTORE_LOG:-}" ]]; then
          cat "${3}" >> "${KIDOBO_TEST_RESTORE_LOG}"
        fi
        exit 0
        ;;
      create)
        exit 0
        ;;
      *)
        exit 0
        ;;
    esac
    ;;
  iptables|ip6tables)
    if [[ "${1:-}" == "-w" ]]; then
      shift 2
    fi
    state_dir="${KIDOBO_ROOT:-/tmp}/cache/test-${cmd}"
    input_state="${state_dir}/INPUT"
    mkdir -p "${state_dir}"
    case "${1:-}" in
      -V)
        printf '%s v1.8.10 (nf_tables)\n' "$cmd"
        exit 0
        ;;
      -S)
        if [[ $# == 1 ]]; then
          printf '%s\n' '-P INPUT ACCEPT'
          for chain_state in "${state_dir}"/*; do
            [[ -f "${chain_state}" ]] || continue
            if [[ "${chain_state##*/}" != INPUT ]]; then
              printf '%s\n' "-N ${chain_state##*/}"
            fi
            cat "${chain_state}"
          done
          exit 0
        fi
        if [[ "${2:-}" == "INPUT" ]]; then
          if [[ -f "${input_state}" ]]; then
            cat "${input_state}"
          fi
          exit 0
        fi
        chain_state="${state_dir}/${2:-missing}"
        if [[ -f "${chain_state}" ]]; then
          cat "${chain_state}"
          exit 0
        fi
        echo "No chain/target/match by that name" >&2
        exit 1
        ;;
      -N)
        : > "${state_dir}/${2}"
        exit 0
        ;;
      -A)
        chain="${2}"
        shift 2
        printf '%s\n' "-A ${chain} $*" >> "${state_dir}/${chain}"
        exit 0
        ;;
      -I)
        [[ "$3" == 1 ]] || exit 2
        chain="$2"
        shift 3
        chain_state="${state_dir}/${chain}"
        temporary="${chain_state}.tmp"
        printf '%s\n' "-A ${chain} $*" > "${temporary}"
        if [[ -f "${chain_state}" ]]; then cat "${chain_state}" >> "${temporary}"; fi
        mv "${temporary}" "${chain_state}"
        ;;
      -R)
        chain="$2"
        position="$3"
        shift 3
        sed -i "${position}c\-A ${chain} $*" "${state_dir}/${chain}"
        ;;
      -F)
        if [[ "${KIDOBO_TEST_FAIL_FLUSH:-0}" == "1" ]]; then
          echo "injected chain flush failure" >&2
          exit 9
        fi
        chain_state="${state_dir}/${2}"
        if [[ -f "${chain_state}" ]]; then
          : > "${chain_state}"
          exit 0
        fi
        echo "No chain/target/match by that name" >&2
        exit 1
        ;;
      -D)
        if [[ "${2:-}" == "INPUT" && "${3:-}" == "-j" ]]; then
          if [[ ! -f "${state_dir}/${4}" ]]; then
            echo "${cmd} v1.8.10 (nf_tables): Chain '${4}' does not exist" >&2
            exit 2
          fi
          expected="-A INPUT -j ${4}"
          if [[ -f "${input_state}" ]] && grep -Fxq -- "${expected}" "${input_state}"; then
            temporary="${input_state}.tmp"
            grep -Fvx -- "${expected}" "${input_state}" > "${temporary}" || true
            mv "${temporary}" "${input_state}"
            exit 0
          fi
        elif [[ "${3:-}" =~ ^[1-9][0-9]*$ && -s "${state_dir}/${2}" ]]; then
          sed -i "${3}d" "${state_dir}/${2}"
          exit 0
        fi
        echo "Bad rule (does a matching rule exist in that chain?)." >&2
        exit 1
        ;;
      -X)
        rm -f "${state_dir}/${2}"
        exit 0
        ;;
      *)
        exit 0
        ;;
    esac
    ;;
  *)
    exit 0
    ;;
esac
