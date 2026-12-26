#!/bin/bash
# The device's reading of a Squads vote (core/squads_vote.c): from the fields
# a host sends, it must find the digest Vector's SDK makes for the vote's
# transaction. The cases in test/vote_cases.txt are that SDK's answers
# (scripts/vote_cases.sh makes them again and compares).
#
#   scripts/test_vote.sh
#
# Then the test itself is tested: one answer or one field of the cases is
# changed at a time, and each change must make it fail.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
cases="$here/test/vote_cases.txt"
mkdir -p "$build"

flags="-std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror"
"${CC:-gcc}" $flags -I"$here/core" -I"$here/core/portable" \
    "$here/core/squads_vote.c" "$here/core/vector_parts.c" "$here/core/portable/xh_portable.c" \
    "$here/test/vote.c" -o "$build/vote" || exit 1

if [ "$(grep -c '^vote .* 0 [0-9]* [0-9]* [0-9a-f]\{64\} ' "$cases")" = 0 ] ||
    [ "$(grep -c '^vote .* 1 [0-9]* [0-9]* [0-9a-f]\{64\} ' "$cases")" = 0 ]; then
    echo "the cases do not hold both an approval and a rejection"
    exit 1
fi
"$build/vote" "$cases" || exit 1

bad="$build/vote-bad.txt"
log="$build/vote-bad.log"
status=0

try() { # <description> <awk program that rewrites one line>
    awk "$2" "$cases" > "$bad"
    if cmp -s "$cases" "$bad"; then
        echo "NOT RUN  $1: the change changed nothing"
        status=1
    elif "$build/vote" "$bad" > "$log" 2>&1; then
        echo "MISSED   $1"
        status=1
    elif ! grep -q '^FAIL' "$log"; then
        echo "MISSED   $1: the test stopped, and no case said why"
        status=1
    else
        echo "caught   $1: $(grep -m1 '^FAIL' "$log")"
    fi
}

# Replace the last character of a field by another one.
flip='function flip(s,  c) { c = substr(s, length(s)); return substr(s, 1, length(s) - 1) (c == "0" ? "1" : "0") }'
first='!done && $1 == "vote"'

try "the digest expected of the first vote" "$flip $first"' { $11 = flip($11); done = 1 } { print }'
try "the digest expected of a rejection" "$flip $first"' && $7 == 1 { $11 = flip($11); done = 1 } { print }'
try "the proposal expected" "$flip $first"' { $10 = flip($10); done = 1 } { print }'
try "the message expected" "$flip $first"' { $12 = flip($12); done = 1 } { print }'
try "the multisig as written" "$flip $first"' { $13 = flip($13); done = 1 } { print }'
try "an approval turned into a rejection" "$first"' && $7 == 0 { $7 = 1; done = 1 } { print }'
try "a rejection turned into an approval" "$first"' && $7 == 1 { $7 = 0; done = 1 } { print }'
try "another member" "$flip $first"' { $2 = flip($2); done = 1 } { print }'
try "another nonce" "$flip $first"' { $3 = flip($3); done = 1 } { print }'
try "another multisig" "$flip $first"' { $4 = flip($4); done = 1 } { print }'
try "another transaction" "$first"' && $5 == 1 { $5 = 2; done = 1 } { print }'
try "another bump" "$first"' { $6 = $6 - 1; done = 1 } { print }'
try "another last slot" "$first"' && $8 == 0 { $8 = 1; done = 1 } { print }'
try "another leaf" "$first"' && $9 == 0 { $9 = 1; done = 1 } { print }'
try "an address written wrong" "$flip"' !done && $1 == "base58" { $3 = flip($3); done = 1 } { print }'

rm -f "$bad" "$log"
exit $status
