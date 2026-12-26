#!/bin/bash
# The Rust library (host/) against the app in the emulator, with
# device_rehearsal.py as the person at the device.
#
#   scripts/test_host_emulator.sh      after build_app.sh and build_tools.sh
#
# 1. The session of host/examples/session.rs: a key, two votes and a
#    migration signed only if the screens are the ones the library says they
#    will be, then three messages. Every signature is checked by the library
#    and by the scheme's own crate.
# 2. The same with a fault planted in what the person expects to read: the
#    vote has to be cancelled on the device, and the session has to stop.
# 3. host/examples/checks.rs: refusals, an answer asked for twice, a
#    transaction that is not the one expected, the key's last leaf, and a key
#    of each of the other two schemes.
# 4. host/examples/key.rs, which only reads, on a device without a key.
# 5. What a session does not do unasked (session_keeps_key.sh). Given no
#    first leaf, it stops before it asks the device for a key. At a device
#    that holds another key, it stops too: the key stands where it stood,
#    and --replace replaces it. Then with each of two faults planted: the
#    session is given --first 0, or --replace, where it is expected to stop.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
app="${XMSS_APP_BUILD:-$HOME/ledger/solana-xmss}/app/bin/app.elf"
[ -d "$HOME/ledger/venv/bin" ] && export PATH="$HOME/ledger/venv/bin:$PATH"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

if ss -ltn 2>/dev/null | grep -qE ":(9997|5002) "; then
    echo "the emulator's ports (9997, 5002) are taken"
    exit 1
fi
export CARGO_TARGET_DIR="$build/host-target"
nice -n 10 cargo build --release --locked --quiet --examples \
    --manifest-path "$here/host/Cargo.toml" || exit 1
examples="$CARGO_TARGET_DIR/release/examples"
work="$build/emu-host"
person=(python3 -I "$here/scripts/device_rehearsal.py" "$app" "$build" "$work")

if ! out="$("${person[@]}" --host "$examples/session" --first 0 2>&1)"; then
    echo "$out" | tail -30
    echo "--- end of the emulator's log"
    tail -15 "$work/speculos.log"
    exit 1
fi
echo "$out" | tail -1

out="$("${person[@]}" --host "$examples/session" --plant other --first 0 2>&1)"
status=$?
if [ $status -eq 0 ]; then
    echo "$out" | tail -5
    echo "the session passed with the fault planted"
    exit 1
fi
if ! echo "$out" | grep -q "FAIL: cancelled on the device"; then
    echo "$out" | tail -20
    echo "the session failed, but not where the fault is"
    exit 1
fi
echo "planted fault caught: the vote was cancelled on the device, and the session stopped"

if ! out="$("${person[@]}" --host "$examples/checks" 2>&1)"; then
    echo "$out" | tail -30
    echo "--- end of the emulator's log"
    tail -15 "$work/speculos.log"
    exit 1
fi
echo "$out" | grep -E "checks passed$" | sed 's/^ *session | /the edges of the library: /'
echo "$out" | tail -1

out="$("${person[@]}" --host "$examples/key" 2>&1)"
if [ $? -ne 0 ] || ! echo "$out" | grep -q '"XMSS Signer" answers' \
    || ! echo "$out" | grep -q "the device holds no key"; then
    echo "$out" | tail -20
    echo "the key was not read as a blank device's"
    exit 1
fi
echo "a blank device read: the app answers to its name, and holds no key"

# The rehearsal runs its host as a program: the script, behind one.
keeps="$build/session_keeps_key"
printf '#!/bin/bash\nexec bash "%s" "$@"\n' "$here/scripts/session_keeps_key.sh" > "$keeps"
chmod +x "$keeps"
export XMSS_SESSION_HOST="$examples/session"
out="$("${person[@]}" --host "$keeps" 2>&1)"
if [ $? -ne 0 ] || ! echo "$out" | grep -q "kept without --replace, and replaced with it"; then
    echo "$out" | tail -30
    echo "a session did not leave the device its key"
    exit 1
fi
echo "$out" | grep "kept without --replace" | sed 's/^ *session | //'

for fault in first replace; do
    out="$("${person[@]}" --host "$keeps" --plant $fault 2>&1)"
    status=$?
    if [ $status -eq 0 ]; then
        echo "$out" | tail -5
        echo "the run passed with the fault planted: $fault"
        exit 1
    fi
    case $fault in
        first) where="FAIL: a session that was given no first leaf did not stop" ;;
        replace) where="FAIL: a session for another tree did not stop" ;;
    esac
    if ! echo "$out" | grep -q "$where"; then
        echo "$out" | tail -20
        echo "the run failed, but not where the fault is: $fault"
        exit 1
    fi
done
echo "planted faults caught: a session that chooses a first leaf, or replaces the device's key, unasked"
