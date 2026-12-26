#!/bin/bash
# The device's reading of a migration to another XMSS key
# (core/vector_migrate.c): from the fields a host sends and the new public
# key, it must find the digest Vector's SDK makes for the transaction that
# moves the account. The cases in test/migrate_cases.txt are that SDK's
# answers (scripts/vote_cases.sh makes them again and compares).
#
#   scripts/test_migrate.sh
#
# Then the test itself is tested: each line below is one case with one thing
# changed at a time, and each change must make it fail.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
cases="$here/test/migrate_cases.txt"
mkdir -p "$build"

flags="-std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror"
"${CC:-gcc}" $flags -I"$here/core" -I"$here/core/portable" \
    "$here/core/vector_migrate.c" "$here/core/vector_parts.c" "$here/core/portable/xh_portable.c" \
    "$here/test/migrate.c" -o "$build/migrate" || exit 1

"$build/migrate" "$cases" || exit 1

bad="$build/migrate-bad.txt"
log="$build/migrate-bad.log"
status=0

try() { # <description> <awk program that rewrites one line>
    awk "$2" "$cases" > "$bad"
    if cmp -s "$cases" "$bad"; then
        echo "NOT RUN  $1: the change changed nothing"
        status=1
    elif "$build/migrate" "$bad" > "$log" 2>&1; then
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
first='!done && $1 == "migrate"'

try "the digest expected of the first migration" "$flip $first"' { $9 = flip($9); done = 1 } { print }'
try "the digest expected of a migration at the last leaf" "$flip $first"' && $7 == 255 { $9 = flip($9); done = 1 } { print }'
try "the hash expected of the new key" "$flip $first"' { $8 = flip($8); done = 1 } { print }'
try "the message expected" "$flip $first"' { $10 = flip($10); done = 1 } { print }'
try "another account" "$flip $first"' { $2 = flip($2); done = 1 } { print }'
try "another nonce" "$flip $first"' { $3 = flip($3); done = 1 } { print }'
try "another payer" "$flip $first"' { $4 = flip($4); done = 1 } { print }'
try "another new key" "$flip $first"' { $5 = flip($5); done = 1 } { print }'
try "another last slot" "$first"' && $6 == 0 { $6 = 1; done = 1 } { print }'
try "another leaf" "$first"' && $7 == 0 { $7 = 1; done = 1 } { print }'
try "no case at the last leaf" '$7 != 255 { print }'

rm -f "$bad" "$log"
exit $status
