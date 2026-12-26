#!/bin/bash
# The Squads demonstration on a local validator: the run of demo_squads.sh,
# with every transaction a signed V1 transaction sent over RPC.
#
#   scripts/demo_squads_validator.sh     after a first scripts/demo_squads.sh
#
# DEMO_HOST=library has the Rust library (host/) send the app its commands,
# as in demo_squads.sh.
#
# It needs solana-test-validator 4.3.0, the release Blueshift tests Vector
# with, in $AGAVE_BIN (default: $XMSS_BUILD/agave-4.3.0/solana-release/bin).
# The validator copies mainnet's feature set when it starts, so it needs the
# network; the script compares the two sets before the run. The validator is
# stopped when the run ends.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
app="${XMSS_APP_BUILD:-$HOME/ledger/solana-xmss}/app/bin/app.elf"
agave="${AGAVE_BIN:-$build/agave-4.3.0/solana-release/bin}"
[ -d "$HOME/ledger/venv/bin" ] && export PATH="$HOME/ledger/venv/bin:$PATH"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

if ss -ltn 2>/dev/null | grep -qE ":(9997|5002|8899|8900|9900) "; then
    echo "a port of the emulator (9997, 5002) or of the validator (8899, 8900, 9900) is taken"
    exit 1
fi
mainnet="$build/squads-mainnet"
verifier="$build/verifiers/xmss-0.1.0-rc.2.so"
if [ ! -f "$mainnet/mainnet.json" ] || [ ! -f "$verifier" ]; then
    echo "run scripts/demo_squads.sh once first: it fetches the programs"
    exit 1
fi
if [ ! -x "$agave/solana-test-validator" ] || [ ! -x "$agave/solana" ]; then
    echo "no solana-test-validator and solana in $agave (set AGAVE_BIN)"
    exit 1
fi

export CARGO_TARGET_DIR="$build/demo-target"
nice -n 10 cargo build --release --locked --quiet \
    --manifest-path "$here/demo/squads/Cargo.toml" || exit 1
demo="$CARGO_TARGET_DIR/release/squads-demo"

# The same programs and accounts as in Mollusk, at genesis.
mapfile -t genesis < <("$demo" validator-args "$mainnet" "$verifier" "$build/validator-files")
[ ${#genesis[@]} -gt 0 ] || exit 1
"$agave/solana-test-validator" --ledger "$build/validator-ledger" --reset --quiet \
    --clone-feature-set --url mainnet-beta "${genesis[@]}" > "$build/validator.log" 2>&1 &
validator=$!
trap 'kill $validator 2>/dev/null; wait $validator 2>/dev/null' EXIT

healthy='{"jsonrpc":"2.0","id":1,"method":"getHealth"}'
for _ in $(seq 1 240); do
    if curl -s -m 2 -H 'Content-Type: application/json' -d "$healthy" \
        http://127.0.0.1:8899 2>/dev/null | grep -q '"ok"'; then
        up=1
        break
    fi
    if ! kill -0 $validator 2>/dev/null; then
        break
    fi
    sleep 0.5
done
if [ -z "${up:-}" ]; then
    echo "the validator did not start"
    tail -20 "$build/validator.log"
    exit 1
fi

# The validator must run under mainnet's rules: the same features on, the
# same off, as the CLI of the same release lists them on both.
for cluster in http://127.0.0.1:8899 mainnet-beta; do
    "$agave/solana" -u "$cluster" feature status --display-all --output json \
        > "$build/validator-files/features-${cluster##*[/:]}.json" 2>/dev/null
done
python3 -I - "$build/validator-files/features-8899.json" \
    "$build/validator-files/features-mainnet-beta.json" <<'PY' || exit 1
import json, sys

def on(path):
    try:
        features = json.load(open(path))["features"]
    except (OSError, ValueError, KeyError):
        sys.exit("could not list the features (%s)" % path)
    return len(features), {f["id"] for f in features if f["status"] == "active"}

(known, local), (known_there, mainnet) = on(sys.argv[1]), on(sys.argv[2])
if known != known_there or local != mainnet:
    sys.exit("the validator's feature set is not mainnet's: %d on here, %d there, %d differ"
             % (len(local), len(mainnet), len(local ^ mainnet)))
print("The validator runs mainnet's feature set: %d of the %d features this release knows are on, on both.\n"
      % (len(local), known))
PY

work="$build/emu-demo"
rm -rf "$work"
mkdir -p "$work"
library=()
[ "${DEMO_HOST:-}" = library ] && library=(--library)
"$demo" "${library[@]}" --validator http://127.0.0.1:8899 "$mainnet" "$verifier" \
    python3 -I "$here/demo/squads/device.py" "$app" "$build" "$work"
status=$?
if [ $status -ne 0 ]; then
    echo "--- end of the validator's log"
    tail -15 "$build/validator.log"
fi
exit $status
