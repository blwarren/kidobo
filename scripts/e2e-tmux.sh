#!/usr/bin/env bash
set -euo pipefail

if ! command -v tmux >/dev/null 2>&1; then
    echo 'just e2e requires tmux; install it before starting the matrix.' >&2
    exit 1
fi

repository="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
results="${KIDOBO_E2E_RESULTS_DIR:-${repository}/target/e2e}"
mkdir -p "$results"
results="$(cd "$results" && pwd -P)"
session=kidobo-e2e
if tmux has-session -t "=${session}" 2>/dev/null; then
    panes="$(tmux list-panes -s -t "=${session}" -F '#{pane_dead}')"
    states="$(printf '%s\n' "$panes" | sort -u)"
    if [[ "$states" != 1 ]]; then
        echo "Session ${session} is active; no new matrix was started." >&2
        echo "Attach with: tmux attach -t ${session}" >&2
        exit 1
    fi
    # Upgrade recovery for sessions left behind by the old remain-on-exit policy.
    recovered="$(mktemp -d "${results}/recovered-session-XXXXXXXX")"
    pane_ids="$(tmux list-panes -s -t "=${session}" -F '#{pane_id}')"
    while IFS= read -r pane; do
        tmux capture-pane -p -t "$pane" -S - > "${recovered}/${pane}.log"
    done <<< "$pane_ids"
    tmux kill-session -t "=${session}"
    echo "Recovered completed session output: ${recovered}"
fi

log_directory="$(mktemp -d "${results}/launcher-XXXXXXXX")"
# The pane shell expands its positional arguments after tmux starts.
# shellcheck disable=SC2016
pane=(env "KIDOBO_E2E_RESULTS_DIR=$results" bash -c '
    log_directory=$1
    shift
    save_status() { printf "%s\n" "$?" > "$log_directory/exit-status"; }
    trap save_status EXIT
    tmux set-option -p remain-on-exit off || exit $?
    bash ./scripts/e2e-candidate.sh "$@" 2>&1 | tee "$log_directory/output.log"
    statuses=("${PIPESTATUS[@]}")
    result=${statuses[0]}
    if (( result == 0 )); then result=${statuses[1]}; fi
    printf "\njust e2e finished with exit status %s\n" "$result" | tee -a "$log_directory/output.log"
    exit "$result"
' bash "$log_directory" "$@")
# tmux treats a trailing semicolon as a command separator, even in an argument.
tmux new-session -d -s "$session" -c "$repository/" "${pane[@]/%;/\\;}"
echo "Started just e2e in tmux session ${session}."
echo "Attach with: tmux attach -t ${session}"
echo 'Detach with Ctrl+b, then d; the matrix continues after SSH disconnects.'
echo "Output and exit status: ${log_directory}"
echo 'The session closes automatically when the command finishes.'
