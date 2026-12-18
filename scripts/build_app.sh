#!/bin/bash
# Build the Ledger app for the Nano S Plus, in a copy outside the source tree.
#
#   scripts/build_app.sh
#
# Needs the Ledger SDK ($BOLOS_SDK, default /root/ledger/sdk27) and the ARM
# toolchain. The result is $XMSS_APP_BUILD/app/bin/app.elf.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
out="${XMSS_APP_BUILD:-/root/ledger/solana-xmss}"
export BOLOS_SDK="${BOLOS_SDK:-/root/ledger/sdk27}"
[ -d /root/ledger/venv/bin ] && export PATH=/root/ledger/venv/bin:$PATH

rm -rf "$out" && mkdir -p "$out" && cp -r "$here/app" "$here/core" "$out/" || exit 1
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
