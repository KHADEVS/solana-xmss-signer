#!/bin/bash
# Everything, in order. Stops at the first script that fails.
#
#   scripts/test_all.sh [--no-device]     --no-device: the desktop tests only
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
run() {
    echo "=== $*"
    if ! bash "$here/scripts/$1" "${@:2}"; then
        echo "FAILED: $*"
        exit 1
    fi
}

run test_native.sh
run test_harness_fails.sh
run test_vote.sh
run test_migrate.sh
run test_state.sh 600
run test_state_catches.sh
run test_sanitizers.sh
run build_tools.sh
run test_tools.sh
run test_reference.sh
run test_host.sh
run test_host_catches.sh
[ "${1:-}" = "--no-device" ] && { echo "desktop tests passed"; exit 0; }
run build_app.sh
run test_emulator.sh
run test_emulator_catches.sh
run test_emulator_walk.sh
run test_emulator_walk_catches.sh
run device_rehearsal.sh
run test_host_emulator.sh
run test_host_catches.sh --emulator
echo "all tests passed"
