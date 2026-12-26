#!/bin/bash
# The host tools agree with each other: the public key of one seed from the C
# core and from the reference crates (Blueshift's two generations, Anza's draft).
# And a leaf or a counter that is not a number is refused, not read as another,
# and so is a leaf the tree does not have.
set -euo pipefail

build="${XMSS_BUILD:-$HOME/solana-pq-build}"
seed=0707070707070707070707070707070707070707070707070707070707070707
for scheme in bs03 bs04; do
    ours="$("$build/xmsstool" pk "$scheme" "$seed")"
    theirs="$("$build/refgen" pk "$scheme" "$seed")"
    if [ "$ours" = "$theirs" ]; then
        echo "same key   $scheme  $ours"
    else
        echo "DIFFERENT  $scheme  $ours / $theirs"
        exit 1
    fi
done

seed=4242424242424242424242424242424242424242424242
parameter=575757575757575757575757575757575757
ours="$("$build/xmsstool" pk anza03 "$seed" "$parameter")"
theirs="$("$build/refgen" pk anza03 "$seed" "$parameter")"
if [ "$ours" = "$theirs" ]; then
    echo "same key   anza03  $ours"
else
    echo "DIFFERENT  anza03  $ours / $theirs"
    exit 1
fi

search() { # <leaf> <from>
    "$build/xmsstool" search bs03 "$parameter" "$1" "$seed" "${seed:0:42}" "$2" > /dev/null 2>&1
}
if ! search 7 0; then
    echo "FAILED     a salt at leaf 7"
    exit 1
fi
for bad in "" abc 7x -1 " 7" 4294967296; do
    if search "$bad" 0 || search 7 "$bad"; then
        echo "TAKEN      \"$bad\" for a number"
        exit 1
    fi
done
if search 256 0 || ! search 255 0; then
    echo "TAKEN      leaf 256 of 256, or leaf 255 refused"
    exit 1
fi
echo "refused    a leaf or a counter that is not a number, a leaf outside the tree"
