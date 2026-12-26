#!/bin/sh
# Checks the model of the leaf record with TLC: Signer.cfg must find nothing, each planted
# fault must break the invariant it is aimed at, the person's rule must turn out to be needed,
# and reach.cfg must reach keys that sign.
#
#   sh formal/check.sh
#
# Needs Java 11 or later. TLC 1.7.4 is fetched once and checked against its sha256; set
# TLA2TOOLS to use a copy of your own, and WORKERS to use fewer cores than all.
set -eu
cd "$(dirname "$0")"

JAR=${TLA2TOOLS:-${TMPDIR:-/tmp}/tla2tools-1.7.4.jar}
SHA=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
if [ ! -f "$JAR" ]; then
    curl -fsSL -o "$JAR.part" https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
    mv "$JAR.part" "$JAR"
fi
echo "$SHA  $JAR" | sha256sum -c - >/dev/null || { echo "$JAR: not the expected tla2tools.jar"; exit 1; }

WORKERS=${WORKERS:-$(nproc 2>/dev/null || echo 1)}
LOG=${TMPDIR:-/tmp}/tlc-signer.log
failed=0

# check CONFIG EXPECTED: TLC's output must hold the line EXPECTED.
check() {
    meta=${TMPDIR:-/tmp}/tlc-signer-states-$$
    java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -deadlock -workers "$WORKERS" -cleanup \
        -metadir "$meta" -config "$1" Signer >"$LOG" 2>&1 || true
    rm -rf "$meta"
    states=$(grep -E '^[0-9,]+ states generated' "$LOG" | tail -1 | sed 's/.* states generated, \([0-9,]*\) distinct.*/\1/')
    if grep -q "$2" "$LOG"; then
        echo "ok   $1: $2 ($states distinct states)"
    else
        echo "FAIL $1: expected \"$2\""
        tail -30 "$LOG"
        failed=1
    fi
}

check Signer.cfg "Model checking completed. No error has been found."
for fault in release_first one_copy no_repair other_key takes_reserved start_down; do
    check "fault-$fault.cfg" "Invariant OneMessage is violated"
done
for fault in sign_first second_salt; do
    check "fault-$fault.cfg" "Invariant OneSalt is violated"
done
check fault-keeps_reservation.cfg "Invariant NotBelow is violated"
check assumption-person.cfg "Invariant OneMessage is violated"
check reach.cfg "Invariant NotReached is violated"

if [ "$failed" -ne 0 ]; then
    exit 1
fi
echo "ALL PASSED"
