#!/bin/bash
# Four readers of bytes from outside, under a fuzzer. libFuzzer writes the
# inputs, AddressSanitizer and UndefinedBehaviorSanitizer watch every read and
# write, and each harness (test/fuzz) holds the code to what it promises: the
# core's readers of a vote and of a migration with what the screen shows of
# them, the verifier, and xmsstool's command line. The app's own command loop
# is not among them: the emulator tests cover it.
#
#   scripts/test_fuzz.sh [seconds per harness] [workers]     (default: 60, 4)
#
# Needs clang with libFuzzer ($FUZZ_CC, default: clang). Not part of
# test_all.sh. The fuzzer draws its inputs: two runs are not the same.
#
# Then the run itself is tested: each fault below is planted in a copy of the
# code, and the harness that reaches it has two minutes to find it.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
# The harnesses run in directories of their own: a path from here would not hold there.
build="$(mkdir -p "$build" && cd "$build" && pwd)" || exit 1
out="$build/fuzz"
secs="${1:-60}"
workers="${2:-4}"
clang="${FUZZ_CC:-clang}"
rm -rf "$out"
mkdir -p "$out/seeds/vote" "$out/seeds/verify" "$out/seeds/tool"

sanitizers="-g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all"
warnings="-std=c99 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror"
found='PROPERTY FAILED: .*|AddressSanitizer: [a-z-]+|runtime error: .*|libFuzzer: [a-z-]+'
export XMSS_FUZZ_CACHE="$out/real.bin"

compile() { # <tree> <dir> <harness>: the harness of that tree, built in <dir>
    local tree="$1" dir="$2" sources
    case $3 in
        vote) sources="$tree/core/squads_vote.c $tree/core/vector_migrate.c $tree/core/vector_parts.c" ;;
        verify) sources="$tree/core/xmss_core.c $tree/core/xmss_host.c" ;;
        tool) sources="$tree/core/xmss_core.c" ;; # the harness includes tools/xmsstool.c
    esac
    mkdir -p "$dir"
    # The hash is watched by the sanitizers like the rest, but carries none of
    # the fuzzer's counters: they have nothing to find there and slow it tenfold.
    # shellcheck disable=SC2086
    "$clang" $warnings -O2 $sanitizers -I"$tree/core" -I"$tree/core/portable" \
        -c "$tree/core/portable/xh_portable.c" -o "$dir/xh.o" &&
        "$clang" $warnings -O1 -fsanitize=fuzzer $sanitizers -I"$tree/core" -I"$tree/core/portable" \
            "$tree/test/fuzz/fuzz_$3.c" $sources "$dir/xh.o" -o "$dir/fuzz_$3"
}

fuzz() { # <dir> <harness> <seconds> <workers>: run it in <dir>/run-<harness>; 0 if nothing was found
    local dir="$1/run-$2" limit quiet=""
    case $2 in
        vote) limit=200 ;;
        verify) limit=1600 ;;
        tool) limit=3200 quiet="-close_fd_mask=3" ;; # what the tool prints is not looked at
    esac
    mkdir -p "$dir/corpus"
    (cd "$dir" && "$1/fuzz_$2" corpus "$out/seeds/$2" -max_total_time="$3" -jobs="$4" -workers="$4" \
        -max_len=$limit -use_value_profile=1 -print_final_stats=1 -rss_limit_mb=1500 $quiet \
        > driver.log 2>&1)
    [ "$(find "$dir" -maxdepth 1 \( -name 'crash-*' -o -name 'leak-*' -o -name 'timeout-*' -o -name 'oom-*' \) | wc -l)" = 0 ]
}

inputs() { # <dir> <harness>: how many inputs its workers ran
    cat "$1/run-$2"/fuzz-*.log 2>/dev/null |
        awk '/^stat::number_of_executed_units/ { n += $2 } END { printf "%d", n }'
}

# ---- the code as it is --------------------------------------------------

for h in vote verify tool; do
    if ! compile "$here" "$out/clean" $h > "$out/build.log" 2>&1; then
        head -20 "$out/build.log"
        echo "FAIL: the $h harness does not build"
        exit 1
    fi
done
# The first inputs. The verifier's harness makes its keys and signatures and
# writes them as inputs of its own; the others are built from the same ones.
if ! XMSS_FUZZ_SEEDS="$out/seeds/verify" "$out/clean/fuzz_verify" -runs=0 > "$out/seeds.log" 2>&1; then
    tail -5 "$out/seeds.log"
    echo "FAIL: the real keys and signatures could not be made"
    exit 1
fi
python3 -I - "$out/seeds" <<'PY' || exit 1
import os
import sys

seeds = sys.argv[1]


def put(harness, name, data):
    with open(os.path.join(seeds, harness, name), "wb") as f:
        f.write(data)


# A vote: member, nonce, multisig, index, bump, verdict, last slot.
vote = bytes(range(96)) + (7).to_bytes(8, "big") + bytes([254, 0]) + (123456).to_bytes(8, "big")
put("vote", "approve", vote)
put("vote", "reject", vote[:105] + b"\x01" + vote[106:])
put("vote", "never", vote[:106] + b"\xff" * 8)
put("vote", "migration", bytes(range(96)) + (99).to_bytes(8, "big"))
put("vote", "address", bytes(32))
put("vote", "address-top", b"\xff" * 32)
put("vote", "number", b"\xff" * 8)

names = ["bs03", "bs04", "anza03"]
for s, name in enumerate(names):
    for k in range(4):
        # the harness wrote: 0, scheme, key, 32, message, signature
        raw = open(os.path.join(seeds, "verify", "real-%d-%d" % (s, k)), "rb").read()
        key_len = 50 if name == "bs04" else 41
        key, msg, sig = raw[2:2 + key_len], raw[3 + key_len:35 + key_len], raw[35 + key_len:]
        # the second way in: the real signature untouched, with one change, with a change of the key
        put("verify", "untouched-%d-%d" % (s, k), bytes([1, s + 3 * k, 0]))
        put("verify", "changed-%d-%d" % (s, k), bytes([1, s + 3 * k, 0, 0, 3, 1]))
        put("verify", "key-%d-%d" % (s, k), bytes([3, s + 3 * k, 0, 0, 3, 1]))
        if k == 0:
            salt_len = 25 if name == "bs04" else 21
            put("tool", "verify-" + name, "\n".join(["verify", name, key.hex(), msg.hex(), sig.hex()]).encode())
            put("tool", "search-" + name, "\n".join(
                ["search", name, key[-18:].hex(), "5", msg.hex(), sig[4:4 + salt_len].hex(), "0"]).encode())
PY

status=0
for h in vote verify tool; do
    if fuzz "$out/clean" $h "$secs" "$workers"; then
        ran=$(inputs "$out/clean" $h)
        if [ "$ran" = 0 ]; then
            tail -5 "$out/clean/run-$h/driver.log"
            echo "FAIL: the $h harness ran no input: see $out/clean/run-$h"
            exit 1
        fi
        echo "clean    $h: $ran inputs in $secs s on $workers workers, nothing found"
    else
        cat "$out/clean/run-$h"/fuzz-*.log | grep -m1 -B2 -A14 -E "$found"
        echo "FAIL: the $h harness found something: see $out/clean/run-$h"
        status=1
    fi
done
[ $status = 0 ] || exit 1

# ---- with a fault planted -----------------------------------------------

try() { # <description> <harness> <file> <text> <replacement>
    local tree="$out/planted"
    rm -rf "$tree"
    mkdir -p "$tree/test"
    cp -r "$here/core" "$here/tools" "$tree/"
    cp -r "$here/test/fuzz" "$tree/test/"
    if ! python3 -I - "$tree/$3" "$4" "$5" <<'PY'
import sys

path, find, put = sys.argv[1:4]
text = open(path).read()
if text.count(find) != 1:
    sys.exit(1)
open(path, "w").write(text.replace(find, put))
PY
    then
        echo "STALE    $1: the text to change is not there once"
        status=1
    elif ! compile "$tree" "$tree/build" "$2" > "$out/build.log" 2>&1; then
        echo "STALE    $1: the code does not build with it"
        status=1
    elif fuzz "$tree/build" "$2" 120 1; then
        echo "MISSED   $1"
        status=1
    else
        echo "caught   $1: $(cat "$tree/build/run-$2"/*.log | grep -m1 -oE "$found" | cut -c1-90)"
    fi
}

try "a vote read one byte past its end" vote core/squads_vote.c \
    "in[105] > 1" "in[114] > 1"
try "an address written with room for one character less" vote core/squads_vote.c \
    "uint8_t digits[SV_BASE58_LEN - 1];" "uint8_t digits[SV_BASE58_LEN - 2];"
try "a number written with room for one digit less" vote core/squads_vote.c \
    "char digits[SV_DECIMAL_LEN - 1];" "char digits[SV_DECIMAL_LEN - 2];"
try "a rejection signed as an approval" vote core/squads_vote.c \
    "PROPOSAL_REJECT[8] = {0xf3, 0x3e, 0x86, 0x9c, 0xe6, 0x6a, 0xf6, 0x87};" \
    "PROPOSAL_REJECT[8] = {0x90, 0x25, 0xa4, 0x88, 0xbc, 0xd8, 0x2a, 0xf8};"
try "a migration one byte short read to its full length" vote core/vector_migrate.c \
    "if (len != VM_WIRE_LEN) {" "if (len != VM_WIRE_LEN && len + 1 != VM_WIRE_LEN) {"
try "a root compared but for its last byte" verify core/xmss_core.c \
    "memcmp(current, root, p->n) != 0" "memcmp(current, root, (size_t) p->n - 1) != 0"
try "a signature with bytes after its end accepted" verify core/xmss_core.c \
    "if (sig_len != xmss_sig_len(p)) {" "if (sig_len < xmss_sig_len(p)) {"
try "a signature one byte short read to its full length" verify core/xmss_core.c \
    "if (sig_len != xmss_sig_len(p)) {" "if (sig_len != xmss_sig_len(p) && sig_len + 1 != xmss_sig_len(p)) {"
try "hex written past the end of its buffer" tool tools/xmsstool.c \
    "n / 2 > max" "n / 2 > max + 8"

rm -rf "$out/planted"
exit $status
