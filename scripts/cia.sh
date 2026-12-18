#!/usr/bin/env bash
#
# Xandeum install entry point. Delegates to upstream scripts/cargo-install-all.sh
# so the binary set cannot drift. A default invocation builds agave-validator,
# solana-genesis, solana-faucet, solana-keygen, and solana (see
# [workspace.metadata.agave-build-lists] in Cargo.toml).
exec "$(dirname "$0")/cargo-install-all.sh" "$@"
