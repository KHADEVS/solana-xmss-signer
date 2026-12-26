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
#
# Last, what the session does not do unasked (session_keeps_key.sh): given
# no first leaf, it stops before it asks the device for a key; at a device
# that holds another key it stops too, and --replace replaces that key.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
app="${XMSS_APP_BUILD:-$HOME/ledger/solana-xmss}/app/bin/app.elf"
[ -d "$HOME/ledger/venv/bin" ] && export PATH="$HOME/ledger/venv/bin:$PATH"

if ss -ltn 2>/dev/null | grep -qE ":(9997|5002) "; then
    echo "the emulator's ports (9997, 5002) are taken"
    exit 1
fi
work="$build/emu-rehearsal"
if ! python3 -I "$here/scripts/device_rehearsal.py" "$app" "$build" "$work" --first 0; then
    echo "--- end of the emulator's log"
    tail -15 "$work/speculos.log"
    exit 1
fi

out="$(python3 -I "$here/scripts/device_rehearsal.py" "$app" "$build" "$work" --plant other --first 0 2>&1)"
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

# The rehearsal runs its host as a program: the script, behind one.
keeps="$build/session_keeps_key"
printf '#!/bin/bash\nexec bash "%s" "$@"\n' "$here/scripts/session_keeps_key.sh" > "$keeps"
chmod +x "$keeps"
unset XMSS_SESSION_HOST
out="$(python3 -I "$here/scripts/device_rehearsal.py" "$app" "$build" "$work" --host "$keeps" 2>&1)"
if [ $? -ne 0 ] || ! echo "$out" | grep -q "kept without --replace, and replaced with it"; then
    echo "$out" | tail -30
    echo "a session did not leave the device its key"
    exit 1
fi
echo "$out" | grep "kept without --replace" | sed 's/^ *session | //'
