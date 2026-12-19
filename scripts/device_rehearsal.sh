#!/bin/bash
# The session for a real device (device_session.py), rehearsed on the
# emulator: the same script, through the same library, with
# device_rehearsal.py as the person at the device.
#
#   scripts/device_rehearsal.sh      after build_app.sh and build_tools.sh
#
# Then the rehearsal is run with a fault planted in what the "person" expects
# to read: the vote has to be cancelled on the device, and the session has
# to stop there.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-/root/solana-pq-build}"
app="${XMSS_APP_BUILD:-/root/ledger/solana-xmss}/app/bin/app.elf"
[ -d /root/ledger/venv/bin ] && export PATH=/root/ledger/venv/bin:$PATH

if ss -ltn 2>/dev/null | grep -qE ":(9997|5002) "; then
    echo "the emulator's ports (9997, 5002) are taken"
    exit 1
fi
work="$build/emu-rehearsal"
if ! python3 -I "$here/scripts/device_rehearsal.py" "$app" "$build" "$work"; then
    echo "--- end of the emulator's log"
    tail -15 "$work/speculos.log"
    exit 1
fi

out="$(python3 -I "$here/scripts/device_rehearsal.py" "$app" "$build" "$work" --plant other 2>&1)"
status=$?
if [ $status -eq 0 ]; then
    echo "$out" | tail -5
    echo "the rehearsal passed with the fault planted"
    exit 1
fi
if ! echo "$out" | grep -q "FAIL: cancelled on the device"; then
    echo "$out" | tail -20
    echo "the rehearsal failed, but not where the fault is"
    exit 1
fi
echo "planted fault caught: the vote was cancelled on the device, and the session stopped"
