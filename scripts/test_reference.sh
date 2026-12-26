#!/bin/bash
# Make Blueshift's reference crates sign with keys of our own, from seeds that
# are the same at every run (refgen/src/main.rs), then check that the C core
# produces the same keys and the same signatures.
#
#   scripts/test_reference.sh [--full]     (after scripts/test_native.sh)
#
# --full signs at all 256 leaves of the first key of each generation.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
export CARGO_TARGET_DIR="$build/refgen-target"

nice -n 10 cargo build --release --locked --manifest-path "$here/refgen/Cargo.toml"
"$CARGO_TARGET_DIR/release/refgen" "$@" > "$build/ref.txt"
"$build/kat" "$build/ref.txt"
