#!/bin/bash
# A host for device_rehearsal.py (--host): the two things a session does not
# do unasked. It does not choose where a key starts, and it does not replace
# the key a device holds.
#
#   session_keeps_key.sh --speculos <host:port> --tools <dir> [--plant first|replace]
#
# The session is host/examples/session, at $XMSS_SESSION_HOST, or
# device_session.py when that is not set. The rehearsal is the person: it
# approves every key to create and every first leaf it is asked about, so
# nothing but the session stands between a wrong option and the device's key.
#
# 1. A session with no --first, on a device with no key: it has to stop, and
#    say why, before it asks the device for a key.
# 2. With --first 0, it creates the key of tree 0 and signs a vote at leaf 0.
# 3. A session for tree 1: it has to stop before it asks the device for a
#    key, and say that the device holds another.
# 4. The session of step 2 again, with no --first: the same key, and its next
#    vote at leaf 1. The key was not replaced, and it stands where it stood.
# 5. The session for tree 1 with --replace: the device then holds that key.
#
# `--plant` is a fault planted on purpose, in what is expected: with `first`,
# step 1 is given --first 0 and still expected to stop; with `replace`, step
# 3 is given --replace and still expected to stop. Neither does, and this
# has to fail.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
address="" tools="" planted=""
while [ $# -gt 0 ]; do
    case "$1" in
        --speculos) address="$2"; shift 2 ;;
        --tools) tools="$2"; shift 2 ;;
        --plant) planted="$2"; shift 2 ;;
        *) echo "FAIL: session_keeps_key.sh: $1?"; exit 2 ;;
    esac
done
if [ -n "${XMSS_SESSION_HOST:-}" ]; then
    session=("$XMSS_SESSION_HOST" --speculos "$address" --tools "$tools")
else
    session=(python3 -I "$here/scripts/device_session.py" "$tools")
fi
quiet=(--migrations 0 --signatures 0)

# Runs the session with the options given. What it prints goes on as it
# comes, for the person to read, and is kept in $said; its status in $status.
run() {
    local log
    log="$(mktemp)"
    "${session[@]}" "$@" 2>&1 | tee "$log"
    status=${PIPESTATUS[0]}
    said="$(cat "$log")"
    rm -f "$log"
}

stop() {
    echo "FAIL: $1"
    exit 1
}

blank=(--votes 1 "${quiet[@]}")
[ "$planted" = "first" ] && blank+=(--first 0)
run "${blank[@]}"
[ "$status" -ne 0 ] || stop "a session that was given no first leaf did not stop"
echo "$said" | grep -q "has no first leaf, and the session does not choose one" \
    || stop "the session stopped, and not for the first leaf it was not given"
echo "$said" | grep -q "^creating a " && stop "the session asked the device for a key before it stopped"

run --votes 1 --first 0 "${quiet[@]}"
[ "$status" -eq 0 ] || stop "the session that creates the key of tree 0 ended with status $status"
key="$(echo "$said" | grep -m1 "^public key ")"
[ -n "$key" ] || stop "the session did not print the key it created"
echo "$said" | grep -q "^   leaf 0: " || stop "the first vote was not signed at leaf 0"

other=(--tree 1 --first 0 --votes 0 "${quiet[@]}")
[ "$planted" = "replace" ] && other+=(--replace)
run "${other[@]}"
[ "$status" -ne 0 ] || stop "a session for another tree did not stop at a device that holds a key"
echo "$said" | grep -q "it is not replaced unless --replace says so" \
    || stop "the session stopped, and not for the key the device holds"
echo "$said" | grep -q "^creating a " && stop "the session asked the device for another key"

run --votes 1 "${quiet[@]}"
[ "$status" -eq 0 ] || stop "the session for the key the device held ended with status $status"
[ "$(echo "$said" | grep -m1 "^public key ")" = "$key" ] || stop "the device holds another key"
echo "$said" | grep -q "^creating a " && stop "the key the device held was created again"
echo "$said" | grep -q "^   leaf 1: " || stop "the key does not stand where it stood: no vote at leaf 1"

run --tree 1 --first 0 --replace --votes 0 "${quiet[@]}"
[ "$status" -eq 0 ] || stop "the session told to replace the key ended with status $status"
echo "$said" | grep -q "the one created now replaces it" || stop "the session did not say what it replaces"
new="$(echo "$said" | grep -m1 "^public key ")"
[ -n "$new" ] && [ "$new" != "$key" ] || stop "the key was not replaced when --replace said so"

echo "no first leaf chosen unasked; the device's key kept without --replace, and replaced with it"
