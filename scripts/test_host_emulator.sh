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
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-/root/solana-pq-build}"
app="${XMSS_APP_BUILD:-/root/ledger/solana-xmss}/app/bin/app.elf"
[ -d /root/ledger/venv/bin ] && export PATH=/root/ledger/venv/bin:$PATH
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

if ! out="$("${person[@]}" --host "$examples/session" 2>&1)"; then
    echo "$out" | tail -30
    echo "--- end of the emulator's log"
    tail -15 "$work/speculos.log"
    exit 1
fi
echo "$out" | tail -1

out="$("${person[@]}" --host "$examples/session" --plant other 2>&1)"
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
