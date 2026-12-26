#!/bin/bash
# Plant faults in the Rust library and expect its tests to catch each.
#
#   scripts/test_host_catches.sh               the tests without a device
#   scripts/test_host_catches.sh --emulator    four more, for the checks on the
#                                              emulator; after build_app.sh
#                                              and build_tools.sh
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
app="${XMSS_APP_BUILD:-$HOME/ledger/solana-xmss}/app/bin/app.elf"
[ -d "$HOME/ledger/venv/bin" ] && export PATH="$HOME/ledger/venv/bin:$PATH"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

export CARGO_TARGET_DIR="$build/host-mutant-target"
if [ "${1:-}" = "--emulator" ]; then
    if ss -ltn 2>/dev/null | grep -qE ":(9997|5002) "; then
        echo "the emulator's ports (9997, 5002) are taken"
        exit 1
    fi
    nice -n 19 python3 -I "$here/scripts/test_host_catches.py" "$here" "$build/host-mutant" \
        --emulator "$app" "$build" "$build/emu-host-mutants"
else
    nice -n 19 python3 -I "$here/scripts/test_host_catches.py" "$here" "$build/host-mutant"
fi
