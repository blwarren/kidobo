#!/usr/bin/env bash
set -euo pipefail

# Registry installs ignore checkout configuration unless it is passed explicitly.
install_tool() {
    cargo install --config .cargo/config.toml --locked "$1" --version "$2"
}

install_cooldown() {
    install_tool cargo-cooldown "${CARGO_COOLDOWN_VERSION:-0.3.4}"
}

install_release_tools() {
    install_tool cargo-deny "${CARGO_DENY_VERSION:-0.19.0}"
    install_tool cargo-audit "${CARGO_AUDIT_VERSION:-0.22.1}"
}

case "$1" in
    just) install_tool just 1.55.1 ;;
    cooldown) install_cooldown ;;
    release) install_release_tools ;;
    setup)
        if (( $# == 1 )); then
            install_cooldown
            install_release_tools
        elif [[ $# == 2 && "$2" == coverage ]]; then
            rustup component add llvm-tools-preview
            install_tool cargo-llvm-cov "${CARGO_LLVM_COV_VERSION:-0.8.4}"
        elif [[ $# == 2 && "$2" == udeps ]]; then
            install_tool cargo-udeps "${CARGO_UDEPS_VERSION:-0.1.60}"
        else
            echo 'Usage: just setup [coverage|udeps]' >&2
            exit 2
        fi ;;
    *) exit 2 ;;
esac
