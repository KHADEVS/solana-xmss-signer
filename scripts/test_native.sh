#!/bin/bash
# Build the portable core and run it against the published known answers.
#
#   scripts/test_native.sh [vectors dir]
#
# The vectors are the copies in test/vectors, checked against their checksums.
#
# Build products go to $XMSS_BUILD (default: /root/solana-pq-build), outside
# the source tree.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
vectors="${1:-$here/test/vectors}"
build="${XMSS_BUILD:-/root/solana-pq-build}"
mkdir -p "$build"

(cd "$vectors" && sha256sum --quiet -c SHA256SUMS)
python3 -I "$here/scripts/kat_to_lines.py" "$vectors" "$build/kat.txt"

cc="${CC:-gcc}"
flags="-std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror"
"$cc" $flags -I"$here/core" -I"$here/core/portable" \
    "$here/core/xmss_core.c" "$here/core/xmss_host.c" "$here/core/portable/xh_portable.c" \
    "$here/test/kat.c" -o "$build/kat"

"$build/kat" "$build/kat.txt"
