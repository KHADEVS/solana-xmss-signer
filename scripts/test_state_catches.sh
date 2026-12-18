#!/bin/bash
# Plant faults in the signer's state code and expect the state test to catch each.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-/root/solana-pq-build}"
mkdir -p "$build"
python3 -I "$here/scripts/test_state_catches.py" "$here" "$build"
