#!/bin/bash
# Build the host tools: xmsstool (C: salt search, verifier) and refgen
# (Rust: Blueshift's reference crates).
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-/root/solana-pq-build}"
mkdir -p "$build"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

"${CC:-gcc}" -std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror \
    -I"$here/core" -I"$here/core/portable" \
    "$here/core/xmss_core.c" "$here/core/portable/xh_portable.c" "$here/tools/xmsstool.c" \
    -o "$build/xmsstool"

export CARGO_TARGET_DIR="$build/refgen-target"
nice -n 10 cargo build --release --locked --quiet --manifest-path "$here/refgen/Cargo.toml"
cp "$CARGO_TARGET_DIR/release/refgen" "$build/refgen"
ls -la "$build/xmsstool" "$build/refgen" | cut -c1-100
