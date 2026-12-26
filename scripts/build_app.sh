#!/bin/bash
# Build the Ledger app for the Nano S Plus, in a copy outside the source tree.
#
#   scripts/build_app.sh
#
# Needs the Ledger SDK ($BOLOS_SDK, default ~/ledger/sdk27) and the ARM
# toolchain. The result is $XMSS_APP_BUILD/app/bin/app.elf.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
out="${XMSS_APP_BUILD:-$HOME/ledger/solana-xmss}"
export BOLOS_SDK="${BOLOS_SDK:-$HOME/ledger/sdk27}"
[ -d "$HOME/ledger/venv/bin" ] && export PATH="$HOME/ledger/venv/bin:$PATH"

# Only the two copies go: $XMSS_APP_BUILD may be a directory that holds other things.
mkdir -p "$out" && rm -rf "$out/app" "$out/core" && cp -r "$here/app" "$here/core" "$out/" || exit 1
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
