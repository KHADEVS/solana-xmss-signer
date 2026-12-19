#!/bin/bash
# The Squads demonstration must fail when the device signs the wrong thing.
#
#   scripts/demo_squads_catches.sh       after a first scripts/demo_squads.sh
#
# One fault is planted in the device's script: every vote is put to the
# device for the transaction after the one named. The screen then says
# another vote than the one the run wants cast, and the run has to stop there
# with a FAIL.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
out="$(DEMO_PLANT=other bash "$here/scripts/demo_squads.sh" 2>&1)"
status=$?
if [ $status -eq 0 ]; then
    echo "$out" | tail -5
    echo "the demonstration passed with the fault planted"
    exit 1
fi
if ! echo "$out" | grep -q "^FAIL: the screen did not show the vote"; then
    echo "$out" | tail -20
    echo "the demonstration failed, but not where the fault is"
    exit 1
fi
echo "planted fault caught: $(echo "$out" | grep '^FAIL:')"
