#!/bin/bash
# The app in the emulator against a model of its rules, on a random walk
# (emu_walk.py): commands in any order, questions answered yes or no, the
# app closed and opened again.
#
#   scripts/test_emulator_walk.sh [steps [seed]]      after build_app.sh and build_tools.sh
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
app="${XMSS_APP_BUILD:-$HOME/ledger/solana-xmss}/app/bin/app.elf"
[ -d "$HOME/ledger/venv/bin" ] && export PATH="$HOME/ledger/venv/bin:$PATH"

if ss -ltn 2>/dev/null | grep -qE ":(9997|5002) "; then
    echo "the emulator's ports (9997, 5002) are taken"
    exit 1
fi
work="$build/emu-walk"
mkdir -p "$work"
python3 -I "$here/scripts/emu_walk.py" "$app" "$build" "$work" "$@"
status=$?
if [ $status -ne 0 ]; then
    echo "--- end of the emulator's log"
    tail -15 "$work/speculos.log"
fi
exit $status
