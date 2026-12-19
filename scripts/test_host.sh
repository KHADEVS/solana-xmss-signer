#!/bin/bash
# The Rust library (host/), without a device: its transports; what it makes
# of a vote and of a migration, against the answers of Vector's SDK; the
# signatures the two projects published; and a signature from start to end
# against a device that is a script.
#
#   scripts/test_host.sh      needs Rust and a C compiler
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-/root/solana-pq-build}"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

export CARGO_TARGET_DIR="$build/host-target"
out="$(nice -n 10 cargo test --locked --manifest-path "$here/host/Cargo.toml" 2>&1)"
status=$?
if [ $status -ne 0 ]; then
    echo "$out" | tail -40
    exit 1
fi
echo "$out" | awk '/^test result: ok/ { passed += $4 } END { print passed " tests of the host library passed" }'
