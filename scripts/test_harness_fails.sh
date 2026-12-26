#!/bin/bash
# The known-answer harness must fail when an answer is wrong. Corrupt one
# character of each kind of case in turn and expect a non-zero exit.
#
#   scripts/test_harness_fails.sh     (after scripts/test_native.sh)
set -uo pipefail

build="${XMSS_BUILD:-$HOME/solana-pq-build}"
kat="$build/kat.txt"
bad="$build/kat-bad.txt"
status=0

# A test that is not there, or that fails on the good cases, would "catch" them all.
if ! "$build/kat" "$kat" > /dev/null 2>&1; then
    echo "run scripts/test_native.sh first: $build/kat does not pass on $kat"
    exit 1
fi

try() { # <description> <awk program that rewrites one line>
    awk "$2" "$kat" > "$bad"
    if cmp -s "$kat" "$bad"; then
        echo "NOT RUN  $1: the corruption changed nothing"
        status=1
    elif "$build/kat" "$bad" > "$build/kat-bad.log" 2>&1; then
        echo "MISSED   $1"
        status=1
    elif ! grep -q '^FAIL' "$build/kat-bad.log"; then
        echo "MISSED   $1: the test stopped, and no case said why"
        status=1
    else
        echo "caught   $1: $(grep -c '^FAIL' "$build/kat-bad.log") failure(s), first: $(grep -m1 '^FAIL' "$build/kat-bad.log")"
    fi
}

# Replace the last hex digit of a field by another one.
flip='function flip(s,  c) { c = substr(s, length(s)); return substr(s, 1, length(s) - 1) (c == "0" ? "1" : "0") }'

try "expected signature of the first signing case (0.3.0)" \
    "$flip"' !done && $1 == "sign" && $2 == "bs03" { $9 = flip($9); done = 1 } { print }'
try "expected signature of a 0.4.0 signing case" \
    "$flip"' !done && $1 == "sign" && $2 == "bs04" { $9 = flip($9); done = 1 } { print }'
try "expected public key of a 0.4.0 signing case" \
    "$flip"' !done && $1 == "sign" && $2 == "bs04" { $10 = flip($10); done = 1 } { print }'
try "expected signature of an Anza signing case (salt search)" \
    "$flip"' !done && $1 == "sign" && $2 == "anza03" { $9 = flip($9); done = 1 } { print }'
try "signature of a valid verification case" \
    "$flip"' !done && $1 == "verify" && $6 == "1" { $5 = flip($5); done = 1 } { print }'
try "verdict of an invalid verification case" \
    '!done && $1 == "verify" && $6 == "0" { $6 = "1"; done = 1 } { print }'
try "message of a valid verification case" \
    "$flip"' !done && $1 == "verify" && $6 == "1" { $4 = flip($4); done = 1 } { print }'

rm -f "$bad" "$build/kat-bad.log"
exit $status
