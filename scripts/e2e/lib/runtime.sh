defer_timer_until_configuration_is_ready() {
  local dropin=/run/systemd/system/kidobo-sync.timer.d/e2e.conf
  [[ ! -e "$dropin" ]] || fail "refusing to replace existing timer drop-in $dropin"
  mkdir -p "${dropin%/*}"
  # Timer expressions accumulate across drop-ins unless the list is reset first.
  printf '[Timer]\nOnBootSec=\nOnActiveSec=1h\n' > "$dropin"
  systemctl daemon-reload
  if systemctl is-active --quiet kidobo-sync.timer; then
    systemctl restart kidobo-sync.timer
  fi
}

restore_boot_timer() {
  clear_timer_deferral
  systemctl restart kidobo-sync.timer
}

clear_timer_deferral() {
  local dropin=/run/systemd/system/kidobo-sync.timer.d/e2e.conf
  rm -f "$dropin"
  rmdir "${dropin%/*}" 2>/dev/null || true
  systemctl daemon-reload
}

wait_for_sync_service_idle() {
  for _ in {1..180}; do
    local active result status started
    active=$(systemctl show kidobo-sync.service --property=ActiveState --value 2>/dev/null || true)
    if [[ "$active" == inactive ]]; then
      started=$(systemctl show kidobo-sync.service --property=ExecMainStartTimestamp --value 2>/dev/null || true)
      if [[ -n "$started" && "$started" != n/a ]]; then
        result=$(systemctl show kidobo-sync.service --property=Result --value 2>/dev/null || true)
        status=$(systemctl show kidobo-sync.service --property=ExecMainStatus --value 2>/dev/null || true)
        [[ "$result" == success && "$status" == 0 ]] || fail "kidobo-sync.service did not complete successfully (result=$result status=$status)"
      fi
      return 0
    fi
    [[ "$active" == activating || "$active" == deactivating ]] || fail "unexpected kidobo-sync.service state before installer operation: $active"
    sleep 1
  done
  fail 'kidobo-sync.service remained active for 180 seconds'
}

test_asn_resolver() {
  e2e_check_start 'packaged ASN resolver and sync boundaries' 'actual bgpq4 resolves both families through local IRRd; ban/unban change enforcement only at sync; lookup works offline'
  start_irr_fixture
  local resolver_path="$ROOT/asn-bin:$PATH"
  PATH="$resolver_path" kidobo ban --asn AS13335
  grep -Fq 13335 "$CONFIG" || fail 'ASN ban did not update config'
  if member_of_managed_set ip 203.0.113.80 >/dev/null 2>&1 || member_of_managed_set ip6 2001:db8::80 >/dev/null 2>&1; then fail 'ASN ban changed enforcement before sync'; fi
  PATH="$resolver_path" kidobo sync
  assert_live_rules
  member_of_managed_set ip 203.0.113.80 || fail 'ASN IPv4 prefix was not enforced'
  member_of_managed_set ip6 2001:db8::80 || fail 'ASN IPv6 prefix was not enforced'
  grep -Eiq '^!gas13335$' "$STATE/irr-protocol.log" || fail 'packaged resolver did not request IPv4 prefixes'
  grep -Eiq '^!6as13335$' "$STATE/irr-protocol.log" || fail 'packaged resolver did not request IPv6 prefixes'
  [[ ! -s "$STATE/irr.error" ]] || fail 'packaged resolver used an unsupported IRRd request'
  stop_fixture "$STATE/irr.pid" "$ROOT/traffic.py irr $IRR_PORT"
  PATH="$resolver_path" kidobo lookup 203.0.113.80 --format tsv > "$STATE/asn-lookup-v4.tsv"
  PATH="$resolver_path" kidobo lookup 2001:db8::80 --format tsv > "$STATE/asn-lookup-v6.tsv"
  grep -Fxq "$(printf '203.0.113.80\tasn:AS13335\t203.0.113.80/32')" "$STATE/asn-lookup-v4.tsv" || fail 'offline ASN IPv4 lookup was incorrect'
  grep -Fxq "$(printf '2001:db8::80\tasn:AS13335\t2001:db8::80/128')" "$STATE/asn-lookup-v6.tsv" || fail 'offline ASN IPv6 lookup was incorrect'
  PATH="$resolver_path" kidobo unban --asn AS13335 --yes
  member_of_managed_set ip 203.0.113.80 || fail 'ASN unban changed IPv4 enforcement before sync'
  member_of_managed_set ip6 2001:db8::80 || fail 'ASN unban changed IPv6 enforcement before sync'
  sync_and_assert
  if member_of_managed_set ip 203.0.113.80 >/dev/null 2>&1 || member_of_managed_set ip6 2001:db8::80 >/dev/null 2>&1; then fail 'ASN prefixes remain after unban and sync'; fi
  e2e_check_pass 'real packaged resolver queried both families; exact offline results match; ASN membership changed only after sync'
}

write_config() {
  local safe4=${1:-} safe6=${2:-} maxelem=${3:-500000}
  local safe_items=() safe_list
  local legacy_safe_setting=''
  # Older published binaries would otherwise fetch GitHub metadata during the smoke test.
  if [[ "$mode" == published ]]; then
    legacy_safe_setting='include_github_meta = false'
  fi
  [[ -z "$safe4" ]] || safe_items+=("\"$safe4\"")
  [[ -z "$safe6" ]] || safe_items+=("\"$safe6\"")
  safe_list=$(IFS=,; printf '%s' "${safe_items[*]}")
  cat > "$CONFIG" <<EOF
[ipset]
set_name = "$SET4"
set_name_v6 = "$SET6"
enable_ipv6 = true
chain_action = "DROP"
maxelem = $maxelem

[safe]
ips = [$safe_list]
$legacy_safe_setting

[remote]
urls = ["http://127.0.0.1:$SOURCE_PORT/feed.txt"]

[asn]
banned = []
EOF
  if [[ "$mode" == candidate ]]; then
    printf 'providers = ["bgpq4"]\n' >> "$CONFIG"
  fi
  if [[ ${firewall_backend:-iptables} == nftables ]]; then
    printf '\n[firewall]\nbackend = "nftables"\n' >> "$CONFIG"
  fi
}

assert_target_version() {
  local version
  version=$(kidobo --version) || fail 'could not read the installed Kidobo version'
  [[ "$version" == "kidobo ${tag#v}" ]] || fail "installed version mismatch (wanted ${tag#v})"
}

assert_installed_binary() {
  local label=$1 owner permissions hash
  owner=$(stat -c '%U' /usr/local/bin/kidobo)
  permissions=$(stat -c '%a' /usr/local/bin/kidobo)
  [[ "$owner" == root ]] || fail "installed binary is owned by $owner, expected root"
  [[ "$permissions" == 755 ]] || fail "installed binary mode is $permissions, expected 755"
  hash=$(sha256sum /usr/local/bin/kidobo | awk '{print $1}')
  printf '%s  /usr/local/bin/kidobo\n' "$hash" > "$STATE/binary-$label.sha256"
  if [[ "$mode" == candidate && "$label" != baseline ]]; then
    local archive="$RELEASE/kidobo-${tag}-linux-x86_64.tar.gz" archive_root="kidobo-${tag}-linux-x86_64" member_hash
    [[ -s "$archive" ]] || fail "candidate archive missing: $archive"
    tar -tzf "$archive" | grep -Fxq "$archive_root/kidobo" || fail 'candidate archive does not contain the expected kidobo member'
    member_hash=$(tar -xzOf "$archive" "$archive_root/kidobo" | sha256sum | awk '{print $1}')
    [[ "$hash" == "$member_hash" ]] || fail 'installed candidate binary does not match the release archive member'
    printf '%s  archive:kidobo\n' "$member_hash" > "$STATE/archive-binary-candidate.sha256"
  fi
}

assert_systemd_units() {
  [[ -s /etc/systemd/system/kidobo-sync.service ]] || fail 'kidobo init did not create the systemd service unit'
  [[ -s /etc/systemd/system/kidobo-sync.timer ]] || fail 'kidobo init did not create the systemd timer unit'
  grep -Eq '^ExecStart="/usr/local/bin/kidobo" sync$' /etc/systemd/system/kidobo-sync.service || fail 'generated service unit has an unexpected ExecStart'
  grep -Eq '^OnBootSec=2min$' /etc/systemd/system/kidobo-sync.timer || fail 'generated timer unit is missing its two-minute boot delay'
  grep -Eq '^OnUnitActiveSec=1h$' /etc/systemd/system/kidobo-sync.timer || fail 'generated timer unit is missing its hourly cadence'
}

assert_init_artifacts() {
  assert_systemd_units
  [[ -s "$CONFIG" ]] || fail 'kidobo init did not create a nonempty default config'
  [[ -f "$BLOCKLIST" ]] || fail 'kidobo init did not create the blocklist file'
  grep -Eq '^\[ipset\]$' "$CONFIG" || fail 'default config is missing the [ipset] table'
  grep -Eq '^set_name = "kidobo"$' "$CONFIG" || fail 'default config has an unexpected set_name'
  grep -Eq '^chain_action = "DROP"$' "$CONFIG" || fail 'default config has an unexpected chain action'
  grep -Eq '^\[safe\]$' "$CONFIG" || fail 'default config is missing the [safe] table'
  grep -Fxq 'ips = []' "$CONFIG" || fail 'default safelist must be empty'
  if grep -q 'github_meta' "$CONFIG"; then
    [[ "$mode" == published ]] || fail 'candidate config contains retired GitHub settings'
    grep -Fxq 'include_github_meta = true' "$CONFIG" || fail 'unexpected legacy GitHub metadata default'
    grep -Fxq 'github_meta_url = "https://api.github.com/meta"' "$CONFIG" || fail 'unexpected legacy GitHub metadata URL'
  fi
  grep -Eq '^\[remote\]$' "$CONFIG" || fail 'default config is missing the [remote] table'
  grep -Eq '^urls = \[\]$' "$CONFIG" || fail 'default config has an unexpected remote URL default'
  grep -Eq '^timeout_secs = 30$' "$CONFIG" || fail 'default config has an unexpected remote timeout default'
  grep -Eq '^\[asn\]$' "$CONFIG" || fail 'default config is missing the [asn] table'
  grep -Eq '^banned = \[\]$' "$CONFIG" || fail 'default config has an unexpected ASN default'
  grep -Eq '^cache_stale_after_secs = 86400$' "$CONFIG" || fail 'default config has an unexpected ASN cache default'
  grep -Fq '# Add one IP or CIDR entry per line.' "$BLOCKLIST" || fail 'default blocklist header is missing'
}

sets_snapshot() {
  firewall_snapshot > "$STATE/firewall.snapshot" || fail 'could not capture firewall snapshot'
  sha256sum "$STATE/firewall.snapshot" | awk '{print $1}'
}

firewall_snapshot() {
  if [[ ${firewall_backend:-iptables} == nftables ]]; then
    nft --stateless list ruleset
  else
    ipset save || return
    iptables-save | sed -E -e 's/\[[0-9]+:[0-9]+\]//g' -e '/^#/d' || return
    ip6tables-save | sed -E -e 's/\[[0-9]+:[0-9]+\]//g' -e '/^#/d'
  fi
}

managed_set() {
  local family=$1
  if [[ ${firewall_backend:-iptables} == nftables ]]; then
    nft --terse list set "$family" kidobo blocked_sources
  elif [[ "$family" == ip ]]; then
    ipset list "$SET4"
  else
    ipset list "$SET6"
  fi
}

member_of_managed_set() {
  local family=$1 address=$2 set_name=$SET4 output status=0
  if [[ ${firewall_backend:-iptables} == nftables ]]; then
    output=$(LC_ALL=C nft get element "$family" kidobo blocked_sources '{' "$address" '}' 2>&1) || status=$?
    if [[ "$status" == 1 && "$output" == *'No such file or directory'* ]]; then
      managed_set "$family" >/dev/null || fail "could not verify $family set after failed element query"
      return 1
    fi
    [[ "$status" == 0 ]] || fail "could not query $family membership for $address: $output"
    return 0
  fi
  if [[ "$family" == ip6 ]]; then set_name=$SET6; fi
  ipset test "$set_name" "$address"
}

ensure_unrelated_sentinels() {
  if [[ ${firewall_backend:-iptables} == nftables ]]; then
    nft --file - <<'NFT'
add table inet kidobo_e2e_unrelated
add chain inet kidobo_e2e_unrelated sentinel { type filter hook input priority 5; policy accept; }
add set inet kidobo_e2e_unrelated addresses { type ipv4_addr; }
add element inet kidobo_e2e_unrelated addresses { 192.0.2.239 }
NFT
    return
  fi
  ipset create E2E-UNRELATED hash:ip -exist
  ipset add E2E-UNRELATED 192.0.2.239 -exist
  iptables -N E2E-UNRELATED-SENTINEL 2>/dev/null || true
  iptables -C INPUT -j E2E-UNRELATED-SENTINEL 2>/dev/null || iptables -I INPUT 1 -j E2E-UNRELATED-SENTINEL
  ip6tables -N E2E-UNRELATED-SENTINEL 2>/dev/null || true
  ip6tables -C INPUT -j E2E-UNRELATED-SENTINEL 2>/dev/null || ip6tables -I INPUT 1 -j E2E-UNRELATED-SENTINEL
}

assert_managed_rules() {
  local binary=$1 set_name=$2 profile=${3:-candidate} chain_rules first_input jump_rule drop_rule return_rule alternate_return_rule
  [[ "$profile" == candidate || "$profile" == baseline ]] || fail "unknown managed-rule profile: $profile"
  chain_rules=$("$binary" -S kidobo-input | sed -n '/^-A kidobo-input /p')
  drop_rule="-A kidobo-input -m set --match-set $set_name src -j DROP"
  return_rule='-A kidobo-input -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN'
  alternate_return_rule='-A kidobo-input -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j RETURN'
  if [[ "$chain_rules" != "$return_rule"$'\n'"$drop_rule" && "$chain_rules" != "$alternate_return_rule"$'\n'"$drop_rule" ]]; then
    [[ "$profile" == baseline && "$chain_rules" == "$drop_rule" ]] || fail "$binary managed chain must contain the expected established/related reply RETURN followed by set-match DROP rules"
  fi
  jump_rule=$("$binary" -S INPUT | grep -Fxc -- '-A INPUT -j kidobo-input' || true)
  [[ "$jump_rule" == 1 ]] || fail "$binary INPUT must contain exactly one managed jump"
  first_input=$("$binary" -S INPUT | sed -n '/^-A INPUT /{p;q;}')
  [[ "$first_input" == '-A INPUT -j kidobo-input' ]] || fail "$binary managed jump is not first in INPUT"
  if "$binary" -S kidobo-input-stage >/dev/null 2>&1; then fail "$binary staging chain remains after successful sync"; fi
}

assert_live_rules() {
  local profile=${1:-candidate}
  if [[ ${firewall_backend:-iptables} == nftables ]]; then
    native_drop_packets ip >/dev/null || fail 'native IPv4 input path or ordered managed rules are invalid'
    native_drop_packets ip6 >/dev/null || fail 'native IPv6 input path or ordered managed rules are invalid'
  else
    assert_managed_rules iptables "$SET4" "$profile"
    assert_managed_rules ip6tables "$SET6" "$profile"
  fi
  assert_unrelated_sentinels
}

sync_and_assert() {
  kidobo sync
  assert_live_rules
}

capture_native_refresh() {
  local batch=$1 directory="$STATE/interval-capture-bin" real_sudo
  real_sudo=$(command -v sudo)
  install -d -m 0700 "$directory"
  # Copy the sealed IPv4 input while Kidobo still holds the fd. Delegate every
  # invocation, including the captured apply, to the guest's normal sudo/nft.
  cat > "$directory/sudo" <<'SH'
#!/bin/bash
set -eu
if [[ $# == 4 && $1 == -n && $2 == nft && $3 == --file ]] &&
    grep -Eq '^(add|flush) set ip kidobo blocked_sources( |$)' "$4"; then
  cp -- "$4" "$CAPTURE_BATCH"
fi
exec "$CAPTURE_SUDO" "$@"
SH
  chmod 0700 "$directory/sudo"
  : > "$batch"
  PATH="$directory:$PATH" CAPTURE_BATCH="$batch" CAPTURE_SUDO="$real_sudo" kidobo sync
  [[ -s "$batch" ]] || fail 'native refresh did not capture the IPv4 apply batch'
}

assert_stale_native_refresh() {
  local batch=$1 kind=$2 guard installed mode status diagnostic
  local -a options
  read -r guard < "$batch"
  nft --stateless --handle list table ip kidobo > "$batch.before"
  case "$kind" in
    handle)
      e2e_check_start 'stale native refresh preserves the live table' 'replay the captured legacy table replacement after adoption'
      [[ "$guard" =~ ^delete\ table\ ip\ handle\ ([0-9]+)$ ]] || fail "expected a handle guard, got $guard"
      local stale_handle=${BASH_REMATCH[1]}
      read -r installed < "$batch.before"
      if [[ ! "$installed" =~ ^table\ ip\ kidobo\ \{\ #\ handle\ ([0-9]+)$ || ${BASH_REMATCH[1]} == "$stale_handle" ]]; then
        fail "expected a new table handle after adoption, got $installed ($guard)"
      fi ;;
    marker)
      e2e_check_start 'stale native refill preserves the live table' 'replay the captured IPv4 refill after the previous marker was consumed'
      [[ "$guard" =~ ^delete\ chain\ ip\ kidobo\ (kidobo_refresh_[0-9a-f]{32})$ ]] || fail "expected a marker guard, got $guard"
      if grep -Fq "${BASH_REMATCH[1]}" "$batch.before"; then fail "old marker remains after refill: $guard"; fi ;;
    *) fail "unknown native refresh guard: $kind" ;;
  esac

  for mode in check apply; do
    options=()
    if [[ "$mode" == check ]]; then options=(--check); fi
    status=0
    LC_ALL=C nft "${options[@]}" --file "$batch" > "$batch.$mode.log" 2>&1 || status=$?
    diagnostic=$(<"$batch.$mode.log")
    if [[ "$status" != 1 ]] || ! grep -F -- "$batch:1:" "$batch.$mode.log" | grep -Fq 'No such file or directory'; then
      fail "stale IPv4 $mode should fail at '$guard', got exit $status: $diagnostic"
    fi
    nft --stateless --handle list table ip kidobo > "$batch.after"
    cmp -s "$batch.before" "$batch.after" || fail "stale IPv4 $mode changed the live table, handles, or members"
    assert_live_rules
  done
  e2e_check_pass "both replays rejected '$guard'; live table, members, wiring and sentinel preserved"
}

with_only_native_tools() (
  # The lifecycle phase owns cleanup and diagnostics with the full tool path.
  trap - EXIT
  local directory="$ROOT/native-bin" utility path real_sudo
  install -d -m 0755 "$directory" || fail 'could not create the native-only tool directory'
  for utility in awk bash cat cut dirname grep id mktemp nft readlink realpath rm sed stat systemctl; do
    path=$(command -v "$utility") || fail "required native-only fixture tool is unavailable: $utility"
    ln -sf "$path" "$directory/$utility" || fail "could not expose $utility in the native-only tool directory"
  done
  real_sudo=$(command -v sudo) || fail 'sudo is unavailable for the native-only fixture'
  # Keep real noninteractive sudo, with the same PATH constraint on its child.
  # Expansion belongs to the generated sudo wrapper.
  # shellcheck disable=SC2016
  printf '#!/bin/bash\n[[ "$1" == -n ]] || exit 97\nshift\ntool=$(command -v -- "$1") || exit 127\n[[ "$tool" == "$PATH/"* ]] || exit 127\nshift\nexec %q -n PATH="$PATH" "$tool" "$@"\n' "$real_sudo" > "$directory/sudo" || fail 'could not write native-only sudo wrapper'
  chmod 0755 "$directory/sudo" || fail 'could not make native-only sudo wrapper executable'
  # Expansion belongs to the shells checking the constrained PATH.
  # shellcheck disable=SC2016
  local absent='output=$(command -v ipset iptables ip6tables iptables-legacy ip6tables-legacy iptables-nft ip6tables-nft); [[ -z "$output" ]]'
  PATH="$directory" bash -c "$absent" || fail 'native-only tool directory exposes an iptables tool'
  PATH="$directory" sudo -n bash -c "$absent" || fail 'native-only sudo command resolves an iptables tool'
  PATH="$directory" "$@"
)

assert_native_peer_blocked() {
  local address=$1 report="$STATE/check-$1.json" status=0
  with_only_native_tools /usr/local/bin/kidobo check "$address" --format json > "$report" || status=$?
  if [[ "$status" == 0 ]] && python3 - "$report" "$address" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    report = json.load(source)
if report["target"] != sys.argv[2] or report["verdict"] != "blocked":
    raise SystemExit("native check report did not verify the blocked peer")
PY
  then
    return 0
  fi
  printf 'Native check report for %s (exit status %s):\n' "$address" "$status" >&9
  cat -- "$report" >&9
  fail "native check did not verify the blocked peer $address"
}

readonly_state_snapshot() {
  {
    sha256sum "$CONFIG" "$BLOCKLIST" /var/lib/kidobo/temporary-bans.toml
    find /var/cache/kidobo -type f -print0 | sort -z | xargs -0 -r sha256sum
    firewall_snapshot
  } > "$1"
}

test_init_idempotent() {
  local profile=${1:-default}
  e2e_check_start "initialization preserves $profile files" 'repeat init leaves config and source hashes unchanged'
  local files=("$CONFIG" "$BLOCKLIST")
  [[ -f "$CONFIG" && -f "$BLOCKLIST" ]] || fail 'kidobo init did not create required config and blocklist files'
  if [[ -f /var/lib/kidobo/temporary-bans.toml ]]; then
    files+=(/var/lib/kidobo/temporary-bans.toml)
  elif [[ "$mode" == candidate ]]; then
    fail 'candidate kidobo init did not create temporary-bans.toml'
  fi
  sha256sum "${files[@]}" > "$STATE/init-before"
  kidobo init
  sha256sum -c "$STATE/init-before" || fail 'kidobo init changed existing configuration or source files'
  e2e_check_pass "sha256sum verified all files listed in $STATE/init-before"
}

test_bad_checksum() {
  [[ "$mode" == candidate ]] || { printf 'bad checksum test skipped for published-only mode\n'; return; }
  e2e_check_start 'bad checksum rejected' 'installer fails; installed version, binary hash and mode remain unchanged'
  local archive="kidobo-${tag}-linux-x86_64.tar.gz" bad="$ROOT/bad-release"
  [[ -s "$RELEASE/$archive" && -s "$RELEASE/SHA256SUMS" ]] || fail 'candidate archive/checksums missing for checksum test'
  mkdir -p "$bad"
  cp "$RELEASE/$archive" "$bad/$archive"
  printf '%064d  %s\n' 0 "$archive" > "$bad/SHA256SUMS"
  serve_dir "$bad" "$BAD_HTTP_PORT" bad
  local before before_hash before_mode after after_hash after_mode
  before=$(kidobo --version)
  before_hash=$(sha256sum /usr/local/bin/kidobo | awk '{print $1}')
  before_mode=$(stat -c '%a' /usr/local/bin/kidobo)
  printf 'EXPECTED FAILURE: installer with corrupt SHA256SUMS\n' >&9
  if KIDOBO_RELEASE_BASE_URL="http://127.0.0.1:$BAD_HTTP_PORT" "$installer" --version "$tag" > "$STATE/bad-checksum.stdout" 2> "$STATE/bad-checksum.stderr"; then
    fail 'installer accepted a bad candidate checksum'
  else
    printf 'EXPECTED FAILURE observed: corrupt-checksum installer exit status=%s\n' "$?" >&9
  fi
  grep -Eiq "checksum|FAILED|did not match" "$STATE/bad-checksum.stdout" "$STATE/bad-checksum.stderr" || fail 'checksum failure did not identify a checksum rejection'
  after=$(kidobo --version) || fail 'could not read the installed version after checksum rejection'
  [[ "$after" == "$before" ]] || fail 'bad-checksum install changed the installed binary'
  after_hash=$(sha256sum /usr/local/bin/kidobo | awk '{print $1}') || fail 'could not hash the installed binary after checksum rejection'
  [[ "$after_hash" == "$before_hash" ]] || fail 'bad-checksum install changed binary bytes'
  after_mode=$(stat -c '%a' /usr/local/bin/kidobo) || fail 'could not read the installed binary mode after checksum rejection'
  [[ "$after_mode" == "$before_mode" ]] || fail 'bad-checksum install changed binary mode'
  e2e_check_pass "installer rejected checksum; version=$before sha256=$before_hash mode=$before_mode preserved"
}

fail_boot_timer_check() {
  systemctl show kidobo-sync.timer kidobo-sync.service --property=Id,LoadState,ActiveState,SubState,Result >&2 || true
  journalctl -b -u kidobo-sync.timer -u kidobo-sync.service -n 30 --no-pager 2>&1 | head -c 16384 >&2 || true
  fail "$1"
}

wait_for_timer_run() {
  local deadline=$((SECONDS + 180)) timer service started result status reason
  systemctl is-enabled --quiet kidobo-sync.timer || fail_boot_timer_check 'timer lost enabled state across reboot'
  while true; do
    timer=$(systemctl show kidobo-sync.timer --property=ActiveState --value 2>/dev/null || true)
    started=$(systemctl show kidobo-sync.service --property=ExecMainStartTimestamp --value 2>/dev/null || true)
    service=$(systemctl show kidobo-sync.service --property=ActiveState --value 2>/dev/null || true)
    [[ "$timer" != failed ]] || fail_boot_timer_check 'kidobo-sync.timer failed after reboot'
    [[ "$service" != failed ]] || fail_boot_timer_check 'kidobo-sync.service failed after reboot'
    if [[ -n "$started" && "$started" != n/a && "$service" == inactive ]]; then
      result=$(systemctl show kidobo-sync.service --property=Result --value 2>/dev/null || true)
      status=$(systemctl show kidobo-sync.service --property=ExecMainStatus --value 2>/dev/null || true)
      [[ "$result" == success && "$status" == 0 ]] || fail_boot_timer_check "timer service failed (result=$result status=$status)"
      if [[ "$timer" == active ]]; then return 0; fi
    fi
    (( SECONDS < deadline )) || break
    sleep 1
  done
  if [[ "$timer" != active ]]; then
    reason='timer did not become active'
  elif [[ -z "$started" || "$started" == n/a ]]; then
    reason='sync service did not start'
  else
    reason='sync service did not finish'
  fi
  fail_boot_timer_check "$reason within 180 seconds after reboot (timer=$timer service=$service)"
}

assert_reboot_preparation() {
  [[ -s "$ROOT/prepared/selinux-requested" ]] || fail 'application reboot lacks security preparation provenance'
  if [[ "$(<"$ROOT/prepared/selinux-requested")" == enforcing ]]; then
    local selinux_mode
    selinux_mode=$(getenforce) || fail 'could not read SELinux status after application reboot'
    [[ "$selinux_mode" == Enforcing && ! -e /.autorelabel ]] || fail 'application reboot lost completed enforcing SELinux state'
  fi
}

test_uninstall_failure_preserves_runtime() {
  e2e_check_start 'failed uninstall preserves runtime' 'invalid-config uninstall fails; timer, binary hash, runtime files and exact dual-stack enforcement retained before repair'
  local before_hash before_firewall after_hash after_firewall
  cp -p "$CONFIG" "$STATE/finish-config.good.toml"
  before_hash=$(sha256sum /usr/local/bin/kidobo | awk '{print $1}')
  defer_timer_until_configuration_is_ready
  wait_for_sync_service_idle
  before_firewall=$(sets_snapshot)
  printf '\nunknown_key = true\n' >> "$CONFIG"
  printf 'EXPECTED FAILURE: uninstall with invalid runtime configuration\n' >&9
  if "$installer" --uninstall > "$STATE/failed-uninstall.stdout" 2> "$STATE/failed-uninstall.stderr"; then fail 'uninstall unexpectedly succeeded with invalid runtime configuration'; else printf 'EXPECTED FAILURE observed: invalid-config uninstall exit status=%s\n' "$?" >&9; fi
  grep -Fq unknown_key "$STATE/failed-uninstall.stdout" "$STATE/failed-uninstall.stderr" || fail 'failed uninstall did not identify invalid configuration'
  systemctl is-active --quiet kidobo-sync.timer || fail 'failed uninstall did not restore the active timer'
  [[ -x /usr/local/bin/kidobo && -s "$CONFIG" && -s "$BLOCKLIST" ]] || fail 'failed uninstall removed runtime files or binary'
  after_hash=$(sha256sum /usr/local/bin/kidobo | awk '{print $1}') || fail 'could not hash the installed binary after failed uninstall'
  [[ "$after_hash" == "$before_hash" ]] || fail 'failed uninstall changed binary bytes'
  if ! managed_set ip >/dev/null || ! managed_set ip6 >/dev/null; then
    fail 'failed uninstall removed managed sets'
  fi
  after_firewall=$(sets_snapshot) || fail 'could not read live firewall enforcement after failed uninstall'
  [[ "$after_firewall" == "$before_firewall" ]] || fail 'failed uninstall changed live firewall enforcement'
  probe_pair blocked
  cp -p "$STATE/finish-config.good.toml" "$CONFIG"
  sync_and_assert
  restore_boot_timer
  e2e_check_pass "uninstall rejected; timer active, binary sha256=$before_hash retained; firewall snapshot unchanged and both probes blocked before repair; config restored"
}

run_after_reboot_phase() {
  e2e_check_start 'reboot restores timer enforcement' 'version retained; timer enabled/active; sync service succeeds; both traffic families blocked'
  local kernel
  kernel=$(uname -r)
  printf 'post_application_reboot_kernel=%s\n' "$kernel" >> "$STATE/provision.txt"
  printf 'post_application_reboot_kernel=%s\n' "$kernel"
  assert_target_version
  assert_reboot_preparation
  wait_for_timer_run
  member_of_managed_set ip 198.51.100.44 || fail 'boot sync lost cached remote IPv4 entry'
  member_of_managed_set ip6 2001:db8::44 || fail 'boot sync lost cached remote IPv6 entry'
  kidobo lookup 198.51.100.44 --format tsv > "$STATE/reboot-remote-lookup.tsv"
  grep -Fxq "$(printf '198.51.100.44\thttp://127.0.0.1:%s/feed.txt\t198.51.100.44/32' "$SOURCE_PORT")" "$STATE/reboot-remote-lookup.tsv" || fail 'boot offline lookup lost remote cache'
  kidobo doctor > "$STATE/doctor-after-reboot.json"
  start_source_fixture
  if [[ "$mode" == candidate ]]; then serve_dir "$RELEASE" "$HTTP_PORT" release-after-reboot; fi
  setup_namespace
  trap capture_namespace_and_cleanup EXIT
  start_traffic_servers
  probe_pair blocked
  # Firewall rules and ipsets are volatile across reboot; recreate only the
  # test-owned sentinels before asserting post-reboot sync preservation.
  ensure_unrelated_sentinels
  sync_and_assert
  probe_pair blocked
  printf 'after-reboot phase passed: %s (timer fired)\n' "$tag"
  e2e_check_pass "version=$tag; timer fired successfully; repeated sync preserved wiring; IPv4/IPv6 probes blocked"
}
