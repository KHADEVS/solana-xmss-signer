#!/bin/bash
# Build the Ledger app for the Nano S Plus, in a copy outside the source tree.
#
#   scripts/build_app.sh
#
# Needs the Ledger SDK ($BOLOS_SDK, default ~/ledger/sdk27) and the ARM
# toolchain. The result is $XMSS_APP_BUILD/app/bin/app.elf. Each build
# replaces $XMSS_APP_BUILD/app and $XMSS_APP_BUILD/core, and nothing else.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
out="${XMSS_APP_BUILD:-$HOME/ledger/solana-xmss}"
export BOLOS_SDK="${BOLOS_SDK:-$HOME/ledger/sdk27}"
[ -d "$HOME/ledger/venv/bin" ] && export PATH="$HOME/ledger/venv/bin:$PATH"

mkdir -p "$out" && out="$(cd "$out" && pwd)" || exit 1
# An app/ or a core/ that is not a copy of an earlier build is left alone: the source tree's, for one.
if [ "$out" = "$here" ] || { [ ! -f "$out/build.log" ] && [ -e "$out/app" -o -e "$out/core" ]; }; then
    echo "$out holds an app/ or a core/ that no build put there: nothing was touched (set XMSS_APP_BUILD)"
    exit 1
fi
rm -rf "$out/app" "$out/core" && cp -r "$here/app" "$here/core" "$out/" || exit 1
cd "$out/app" || exit 1
nice -n 19 make -j 2 > "$out/build.log" 2>&1
status=$?
grep -E "error|warning|undefined|multiple definition" "$out/build.log" | grep -v nonstring | head -40
if [ $status -ne 0 ]; then
    echo "BUILD FAILED (log: $out/build.log)"
    tail -15 "$out/build.log"
    exit 1
fi
ls -la bin/app.elf | cut -c1-120
arm-none-eabi-size bin/app.elf
sha256sum bin/app.elf
