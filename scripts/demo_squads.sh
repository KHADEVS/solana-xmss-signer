#!/bin/bash
# The Squads demonstration: a multisig member whose key is in the app, with
# the app in the Ledger emulator. See demo/squads/README.md.
#
#   scripts/demo_squads.sh       after build_app.sh and build_tools.sh
#
# DEMO_HOST=library has the Rust library (host/) send the app its commands:
# device.py is then only the person who reads the screens and answers.
#
# The first run fetches the Squads v4 program from a public mainnet node and
# Blueshift's build of the XMSS verifier from GitHub. Both are checked
# against the hashes pinned in demo/squads/src/main.rs.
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

mainnet="$build/squads-mainnet"
if [ ! -f "$mainnet/mainnet.json" ]; then # the last file it writes
    python3 -I "$here/demo/squads/fetch_mainnet.py" "$mainnet" > /dev/null || exit 1
fi
verifier="$build/verifiers/xmss-0.1.0-rc.2.so"
if [ ! -f "$verifier" ]; then
    mkdir -p "$build/verifiers"
    vector=a4b38f550c9d491dad9927ad96decc146879ed53
    curl -sSfL -o "$verifier.part" \
        "https://raw.githubusercontent.com/blueshift-gg/vector/$vector/tests/verifiers/xmss.so" &&
        mv "$verifier.part" "$verifier" || exit 1
fi

export CARGO_TARGET_DIR="$build/demo-target"
nice -n 10 cargo build --release --locked --quiet \
    --manifest-path "$here/demo/squads/Cargo.toml" || exit 1

work="$build/emu-demo"
rm -rf "$work"
mkdir -p "$work"
# DEMO_PLANT=other plants a fault: see demo_squads_catches.sh.
plant=()
[ -n "${DEMO_PLANT:-}" ] && plant=(--plant "$DEMO_PLANT")
library=()
[ "${DEMO_HOST:-}" = library ] && library=(--library)
"$CARGO_TARGET_DIR/release/squads-demo" "${library[@]}" "$mainnet" "$verifier" \
    python3 -I "$here/demo/squads/device.py" "$app" "$build" "$work" "${plant[@]}"
status=$?
if [ $status -ne 0 ]; then
    echo "--- end of the emulator's log"
    tail -15 "$work/speculos.log"
fi
exit $status
