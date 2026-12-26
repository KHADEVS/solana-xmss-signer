#!/bin/bash
# The signer's leaf record against a flash that loses power and pages.
#
#   scripts/test_state.sh [lives]
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
mkdir -p "$build"

cc="${CC:-gcc}"
flags="-std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror"
"$cc" $flags -I"$here/core" -I"$here/core/portable" \
    "$here/core/xmss_core.c" "$here/core/xmss_host.c" "$here/core/xmss_signer.c" \
    "$here/core/portable/xh_portable.c" "$here/test/state.c" -o "$build/state"

"$build/state" "$@"
