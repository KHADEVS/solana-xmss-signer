#!/bin/bash
# The host tools agree with each other: the public key of one seed from the C
# core and from the reference crates (Blueshift's two generations, Anza's draft).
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
