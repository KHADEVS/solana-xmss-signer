#!/bin/bash
# Make the cases of test/vote_cases.txt and test/migrate_cases.txt again with
# Vector's SDK, and compare: the files must be what the SDK answers.
#
#   scripts/vote_cases.sh
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-/root/solana-pq-build}"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

export CARGO_TARGET_DIR="$build/demo-target"
nice -n 10 cargo build --release --locked --quiet \
    --manifest-path "$here/demo/squads/Cargo.toml" || exit 1
cases="$(grep -c '^vote ' "$here/test/vote_cases.txt")"
"$CARGO_TARGET_DIR/release/squads-demo" vote-vectors "$cases" > "$build/vote_cases.txt" || exit 1
if cmp -s "$build/vote_cases.txt" "$here/test/vote_cases.txt"; then
    echo "test/vote_cases.txt is what Vector's SDK answers: $cases votes"
else
    echo "test/vote_cases.txt is not what Vector's SDK answers"
    exit 1
fi
cases="$(grep -c '^migrate ' "$here/test/migrate_cases.txt")"
"$CARGO_TARGET_DIR/release/squads-demo" migrate-vectors "$cases" > "$build/migrate_cases.txt" || exit 1
if cmp -s "$build/migrate_cases.txt" "$here/test/migrate_cases.txt"; then
    echo "test/migrate_cases.txt is what Vector's SDK answers: $cases migrations"
else
    echo "test/migrate_cases.txt is not what Vector's SDK answers"
    exit 1
fi
