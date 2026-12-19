#!/bin/bash
# Plant faults in the app and expect the walk to come across each.
#
#   scripts/test_emulator_walk_catches.sh [steps [seed]]      after build_tools.sh
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-/root/solana-pq-build}"
export BOLOS_SDK="${BOLOS_SDK:-/root/ledger/sdk27}"
[ -d /root/ledger/venv/bin ] && export PATH=/root/ledger/venv/bin:$PATH

if ss -ltn 2>/dev/null | grep -qE ":(9997|5002) "; then
    echo "the emulator's ports (9997, 5002) are taken"
    exit 1
fi
mkdir -p "$build/emu-walk-mutants"
nice -n 19 python3 -I "$here/scripts/test_emulator_walk_catches.py" "$here" \
    "${XMSS_APP_BUILD:-/root/ledger/solana-xmss}-mutant" "$build" "$build/emu-walk-mutants" "$@"
