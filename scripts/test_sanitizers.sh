#!/bin/bash
# The desktop tests of the C core once more, built with AddressSanitizer and
# UndefinedBehaviorSanitizer: a byte read or written outside its buffer, or
# arithmetic C leaves undefined, stops the test that does it.
#
#   scripts/test_sanitizers.sh [lives]     lives of the state test (default: 150)
#
# $CC is the compiler (default: gcc), with its sanitizer libraries.
#
# Then the run itself is tested: each fault below is planted in a copy of the
# core, and a sanitizer has to stop the test that meets it.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
out="$build/sanitized"
log="$out/run.log"
rm -rf "$out"
mkdir -p "$out"

# The test scripts take their compiler from $CC: this one adds the sanitizers.
cat > "$out/cc" <<EOF
#!/bin/bash
exec ${CC:-gcc} -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all "\$@"
EOF
chmod +x "$out/cc"
export ASAN_OPTIONS=detect_stack_use_after_return=1
export UBSAN_OPTIONS=print_stacktrace=1

report='AddressSanitizer|LeakSanitizer|runtime error'

sanitized() { # <tree> <script> [arguments]: the script of that tree, its output in $log
    CC="$out/cc" XMSS_BUILD="$out" bash "$1/scripts/$2" "${@:3}" > "$log" 2>&1
}

for test in test_native.sh test_vote.sh test_migrate.sh "test_state.sh ${1:-150}"; do
    # shellcheck disable=SC2086
    if ! sanitized "$here" $test || grep -qE "$report" "$log"; then
        grep -m1 -A12 -E "$report" "$log" || tail -15 "$log"
        echo "FAIL: $test, built with the sanitizers"
        exit 1
    fi
    echo "clean    $test: $(grep -E '[0-9]+ checks, 0 failures' "$log" | tail -1)"
done
for binary in kat vote migrate state; do
    nm "$out/$binary" > "$out/symbols"
    if ! grep -q __asan_init "$out/symbols" || ! grep -q __ubsan_handle "$out/symbols"; then
        echo "FAIL: $binary was not built with the sanitizers"
        exit 1
    fi
done

status=0
try() { # <description> <file> <text> <replacement> <script> [arguments]
    local tree="$out/planted"
    rm -rf "$tree"
    mkdir -p "$tree"
    cp -r "$here/core" "$here/test" "$here/scripts" "$tree/"
    if ! python3 -I - "$tree/$2" "$3" "$4" <<'PY'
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
    elif sanitized "$tree" "${@:5}"; then
        echo "MISSED   $1"
        status=1
    elif ! grep -qE "$report" "$log"; then
        echo "MISSED   $1: the test failed, and no sanitizer said why"
        status=1
    else
        echo "caught   $1: $(grep -m1 -oE 'AddressSanitizer: [a-z-]+|runtime error: .*' "$log" | cut -c1-90)"
    fi
}

try "a vote read one byte past its end" core/squads_vote.c \
    "in[105] > 1" "in[114] > 1" test_vote.sh
try "a number written with room for one digit less" core/squads_vote.c \
    "char digits[SV_DECIMAL_LEN - 1];" "char digits[SV_DECIMAL_LEN - 2];" test_vote.sh
try "a codeword with room for one digit less" core/xmss_core.c \
    "uint8_t x[XMSS_MAX_CHAINS];" "uint8_t x[XMSS_MAX_CHAINS - 1];" test_native.sh
try "a level of the tree found by a shift the wrong way" core/xmss_core.c \
    "((size_t) 2 << (p->height - level))" "((size_t) 2 << (level - p->height))" test_native.sh
try "a salt base with room for one byte less than the scheme's" core/xmss_signer.c \
    "uint8_t r0[XMSS_MAX_SALT];" "uint8_t r0[XMSS_MAX_SALT - 12];" test_state.sh 30

rm -rf "$out/planted"
exit $status
