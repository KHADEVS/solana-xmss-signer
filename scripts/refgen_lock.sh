#!/bin/bash
# Resolve refgen's dependencies and write refgen/Cargo.lock. Run once, and
# again only when refgen/Cargo.toml changes; every other build uses --locked.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
cargo generate-lockfile --manifest-path "$here/refgen/Cargo.toml"
grep -A2 'name = "solana-' "$here/refgen/Cargo.lock"
