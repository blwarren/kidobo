#!/usr/bin/env bash
set -euo pipefail

state="$KIDOBO_ROOT/firewall"
fault="$KIDOBO_TEST_FIREWALL_FAULT"
event() { printf '%s\n' "$*" >> "$state/events"; }
unexpected() { printf 'unexpected fixture command: %s %s\n' "$tool" "$*" >&2; exit 95; }
fail() { printf '%s\n' "$*" >&2; exit 1; }

[[ "$1" == -n && $# -ge 3 ]] || exit 95
tool=$2
shift 2
[[ "$fault" != "missing-$tool" ]] || fail "$tool unavailable"

native_table() {
    local family=$1 number=$2 address=$3 marker marker_object=""
    local verdict=drop settings='"flags":["interval"]'
    case "$fault" in
        "wrong-action-$family") verdict=reject ;;
        "wrong-timeout-$family") settings='"flags":["interval","timeout"],"timeout":60' ;;
    esac
    marker=$(sed -n "s/^create chain $family kidobo \(kidobo_refresh_[0-9a-f]*\)$/\1/p" "$state/native-$family")
    if [[ -n "$marker" ]]; then
        marker_object="{\"chain\":{\"family\":\"$family\",\"table\":\"kidobo\",\"name\":\"$marker\",\"handle\":38}},"
    fi
    cat <<JSON
{"nftables":[
  {"table":{"family":"$family","name":"kidobo","handle":$number}},
  $marker_object
  {"set":{"family":"$family","table":"kidobo","name":"blocked_sources","type":"$address",$settings,"handle":29}},
  {"chain":{"family":"$family","table":"kidobo","name":"INPUT","type":"filter","hook":"input","prio":-1,"policy":"accept"}},
  {"chain":{"family":"$family","table":"kidobo","name":"kidobo_input"}},
  {"rule":{"family":"$family","table":"kidobo","chain":"INPUT","expr":[{"jump":{"target":"kidobo_input"}}],"comment":"kidobo:managed-input:v1"}},
  {"rule":{"family":"$family","table":"kidobo","chain":"kidobo_input","expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["related","established"]}},{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}},{"return":null}]}},
  {"rule":{"family":"$family","table":"kidobo","chain":"kidobo_input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"$family","field":"saddr"}},"right":"@blocked_sources"}},{"counter":null},{"$verdict":null}]}}
]}
JSON
}

nft() {
    local family handle address legacy batch guard old_marker live
    case "$*" in
        '--version') printf 'nftables fixture\n'; return ;;
        '--file '*)
            batch=${!#}
            # Match only the declaration prefix. The element list can span many MiB.
            family=$(sed -nE \
                -e '/^(add|flush) set ip kidobo blocked_sources( \{|$)/c ip' \
                -e '/^(add|flush) set ip6 kidobo blocked_sources( \{|$)/c ip6' \
                "$batch" | sort -u)
            [[ "$family" == ip || "$family" == ip6 ]] || unexpected "$@"
            live="$state/native-$family"
            read -r guard < "$batch"
            if [[ "$guard" == "delete chain $family kidobo "* ]]; then
                old_marker=${guard##* }
                grep -Fxq "create chain $family kidobo $old_marker" "$live" || fail 'stale nft marker'
            fi
            event apply "$family"
            cp "$batch" "$state/attempted-$family"
            [[ "$fault" != "apply-$family" ]] || fail "injected nft apply failure for $family"
            if grep -Fxq "flush set $family kidobo blocked_sources" "$batch"; then
                [[ "$guard" == "delete chain $family kidobo "* ]] || fail 'missing nft refresh guard'
                # Preserve the installed rules while replacing the marker and membership.
                awk '
                    NR == FNR {
                        if (/^create chain .* kidobo_refresh_/) marker = $0
                        if (/^add set /) declaration = $0
                        next
                    }
                    /^create chain .* kidobo_refresh_/ { $0 = marker }
                    /^add set / {
                        if (declaration) $0 = declaration
                        else sub(/ elements = [{] [^}]* [}];/, "")
                    }
                    { print }
                ' "$batch" "$live" > "$live.next"
                mv "$live.next" "$live"
            else
                cp "$batch" "$live"
            fi
            return ;;
        '-j -t -s -a list table '*) family=$7 ;;
        '-t -s -a list table '*) family=$6 ;;
        '-j list tables '*|'-j list chains '*) family=$4 ;;
        'delete table '*) family=$3 ;;
        *) unexpected "$@" ;;
    esac
    case "$family" in
        ip) handle=17; address=ipv4_addr; legacy=iptables ;;
        ip6) handle=23; address=ipv6_addr; legacy=ip6tables ;;
        *) unexpected "$@" ;;
    esac
    case "$*" in
        "-j -t -s -a list table $family kidobo")
            [[ -f "$state/native-$family" ]] ||
                fail 'Error: Could not process rule: No such file or directory'
            native_table "$family" "$handle" "$address" ;;
        "-t -s -a list table $family kidobo")
            [[ -f "$state/native-$family" ]] || fail 'missing native table'
            event verify "$family"
            printf 'table %s kidobo { # handle %s\n' "$family" "$handle"
            if [[ "$fault" == "verify-native-$family" ]] && grep -Fxq "apply $family" "$state/events"; then
                printf '\tflags dormant;\n'
            fi
            printf '\tchain INPUT {\n\t}\n}\n' ;;
        "-j list tables $family")
            [[ -f "$state/host-$family" ]] || fail 'unrelated table missing'
            printf '{"nftables":[{"table":{"family":"%s","name":"host_filter"}}]}\n' "$family" ;;
        "-j list chains $family")
            [[ "$fault" != "discover-$family" ]] || fail 'injected legacy discovery failure'
            if [[ -f "$KIDOBO_ROOT/cache/test-$legacy/kidobo-input" ||
                  -f "$KIDOBO_ROOT/cache/test-$legacy/kidobo-input-stage" ]]; then
                local chain=kidobo-input
                [[ -f "$KIDOBO_ROOT/cache/test-$legacy/$chain" ]] || chain=kidobo-input-stage
                printf '{"nftables":[{"chain":{"family":"%s","table":"filter","name":"%s"}}]}\n' "$family" "$chain"
            else
                printf '{"nftables":[]}\n'
            fi ;;
        "delete table $family handle $handle")
            event delete "$family"
            [[ "$fault" != "delete-$family" ]] || fail "injected nft delete failure for $family"
            [[ -f "$state/native-$family" ]] || fail 'missing native table'
            rm "$state/native-$family" ;;
        "delete table $family host_filter"|"delete table $family handle 99")
            event delete-unrelated "$family"
            rm "$state/host-$family" ;;
        *) unexpected "$@" ;;
    esac
}

ipset() {
    local name=${2:-} family restore chain temporary destination
    case "$1" in
        version) printf 'ipset fixture\n' ;;
        list)
            [[ -f "$state/set-$name" ]] || fail 'The set with the given name does not exist'
            read -r family < "$state/set-$name"
            printf 'Name: %s\nType: hash:net\nHeader: family %s\n' "$name" "$family" ;;
        create)
            [[ "$3" == hash:net && "$4" == family ]] || unexpected "$@"
            event create-set "$name"
            [[ "$fault" != "create-set-$name" ]] || fail "injected ipset creation failure for $name"
            if [[ -f "$state/set-$name" ]]; then
                [[ "${!#}" == -exist ]] || fail "set $name already exists"
                return
            fi
            printf '%s\n' "$5" > "$state/set-$name" ;;
        restore)
            [[ "$2" == -file ]] || unexpected "$@"
            restore=$3
            read -r _ temporary destination < <(sed -n '/^swap /p' "$restore")
            [[ "$fault" != "restore-set-$destination" ]] || fail "injected ipset restore failure for $destination"
            [[ -f "$state/set-$temporary" && -f "$state/set-$destination" ]] || fail 'missing ipset swap source or destination'
            read -r family < "$state/set-$temporary"
            cp "$state/set-$destination" "$state/set-$temporary"
            { printf '%s\n' "$family"; cat "$restore"; } > "$state/set-$destination" ;;
        destroy)
            [[ -f "$state/set-$name" ]] || fail 'The set with the given name does not exist'
            event destroy-set "$name"
            [[ "$fault" != "destroy-set-$name" ]] || fail "injected ipset destruction failure for $name"
            for chain in "$KIDOBO_ROOT"/cache/test-*/kidobo-input "$state"/xtables/cache/test-*/kidobo-input; do
                if [[ -f "$chain" ]] && grep -Fq -- " --match-set $name src " "$chain"; then
                    fail "set $name is in use"
                fi
            done
            rm "$state/set-$name" ;;
        *) unexpected "$@" ;;
    esac
}

legacy() {
    local cmd=${tool%%-*} family=ip variant listing_version fixture_root=$KIDOBO_ROOT
    local fixture_tool="$KIDOBO_ROOT/bin/iptables-fixture"
    local handoff_fault="" handoff_state="$state/legacy-handoff"
    case "$cmd" in
        ip6tables) family=ip6 ;;
    esac
    case "$tool" in
        *-nft) variant=nft ;;
        *-legacy) variant=legacy ;;
        *)
            variant=nft
            if [[ -f "$state/alias-$family" ]]; then
                read -r variant < "$state/alias-$family"
            fi ;;
    esac
    case "$variant" in
        nft) listing_version=nf_tables ;;
        legacy) listing_version=legacy; fixture_root="$state/xtables" ;;
        *) unexpected "$@" ;;
    esac
    if [[ "$tool" == "$cmd" ]]; then
        case "$fault" in
            "verify-shadowed-jump-$family"|"verify-residual-stage-$family") handoff_fault=$fault ;;
        esac
    fi
    if [[ "$tool" != "$cmd" && ${3:-} =~ ^-(D|F|X)$ ]]; then
        event cleanup-legacy "$family" "$variant" "${@:3}"
        [[ "$fault" != "cleanup-$variant-$family" ]] || fail "injected $variant cleanup failure for $family"
    fi
    case "$*" in
        '-V'|'--version')
            if [[ "$fault" == "unknown-variant-$tool" ]]; then
                listing_version=unknown
            fi
            printf '%s v1.8.10 (%s)\n' "$tool" "$listing_version" ;;
        '-S'|'-w 5 -S')
            event list-legacy "$family" "$tool"
            if [[ -n "$handoff_fault" && -f "$handoff_state" ]]; then
                # Let jump normalization verify its own result. Change only the next listing,
                # when sync verifies the completed destination before removing the native tables.
                if [[ $(<"$handoff_state") == normalized ]]; then
                    case "$handoff_fault" in
                        "verify-shadowed-jump-$family")
                            KIDOBO_ROOT="$fixture_root" "$fixture_tool" -n "$cmd" "$@" |
                                sed '/^-A INPUT -j kidobo-input$/i -A INPUT -j ACCEPT' ;;
                        "verify-residual-stage-$family")
                            KIDOBO_ROOT="$fixture_root" "$fixture_tool" -n "$cmd" "$@" |
                                sed '/^-N kidobo-input$/a -N kidobo-input-stage' ;;
                    esac
                else
                    KIDOBO_ROOT="$fixture_root" "$fixture_tool" -n "$cmd" "$@"
                    printf 'normalized\n' > "$handoff_state"
                fi
            elif [[ "$tool" == "$cmd" && ( "$fault" == "verify-legacy-$family" ||
                  ( "$fault" == "verify-renamed-$family" && -f "$state/set-updated-v6" ) ) ]]; then
                # The kernel listing still has canonical INPUT wiring. Omitting the managed
                # block rule triggers destination verification, which checks more than the jump.
                KIDOBO_ROOT="$fixture_root" "$fixture_tool" -n "$cmd" "$@" |
                    sed '/^-A kidobo-input .*--match-set/d'
            else
                KIDOBO_ROOT="$fixture_root" "$fixture_tool" -n "$cmd" "$@"
            fi ;;
        '-w 5 -X kidobo-input-stage')
            KIDOBO_ROOT="$fixture_root" "$fixture_tool" -n "$cmd" "$@"
            if [[ -n "$handoff_fault" ]]; then
                printf 'stage removed\n' > "$handoff_state"
            fi ;;
        '-w 5 -'[SNAIRFDX]*)
            KIDOBO_ROOT="$fixture_root" "$fixture_tool" -n "$cmd" "$@" ;;
        *) unexpected "$@" ;;
    esac
}

case "$tool" in
    nft) nft "$@" ;;
    ipset) ipset "$@" ;;
    iptables|ip6tables|iptables-nft|ip6tables-nft|iptables-legacy|ip6tables-legacy) legacy "$@" ;;
    *) unexpected "$@" ;;
esac
