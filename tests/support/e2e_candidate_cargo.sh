#!/bin/bash
set -euo pipefail
case "$1" in
  build)
    printf 'cargo build\n' >> "$KIDOBO_TEST_EVENT_LOG"
    binary="$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/kidobo"
    mkdir -p "${binary%/*}"
    printf '#!/bin/bash\nprintf '\''kidobo %s\\n'\''\n' "$KIDOBO_TEST_BINARY_VERSION" > "$binary"
    chmod 0755 "$binary"
    ;;
  run)
    [[ "$*" == 'run --locked -p kidobo-e2e -- run '* ]] || exit 91
    shift 6
    printf '%s\n' 'cargo run' "$@" >> "$KIDOBO_TEST_EVENT_LOG"
    case "${1-} ${2-}" in
      '--firewall-backend iptables') exit "$KIDOBO_TEST_IPTABLES_STATUS" ;;
      '--firewall-backend nftables') exit "$KIDOBO_TEST_NFTABLES_STATUS" ;;
    esac
    ;;
  *) exit 91 ;;
esac
