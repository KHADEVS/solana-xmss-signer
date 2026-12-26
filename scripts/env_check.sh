#!/bin/bash
# What the scripts expect to find on this machine, and which of them needs it.
# It installs nothing.
#
#   scripts/env_check.sh
#
# Between parentheses: what the results in the READMEs were obtained with.
set -uo pipefail

[ -d "$HOME/ledger/venv/bin" ] && export PATH="$HOME/ledger/venv/bin:$PATH"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
build="${XMSS_BUILD:-$HOME/solana-pq-build}"
app="${XMSS_APP_BUILD:-$HOME/ledger/solana-xmss}"
sdk="${BOLOS_SDK:-$HOME/ledger/sdk27}"
agave="${AGAVE_BIN:-$build/agave-4.3.0/solana-release/bin}"
missing=0

look() { # <what> <what was found, empty when nothing was>
    if [ -n "$2" ]; then
        printf '  found    %s: %s\n' "$1" "$2"
    else
        printf '  MISSING  %s\n' "$1"
        missing=$((missing + 1))
    fi
}
first() { # the first line a command prints, nothing if it fails
    "$@" 2>/dev/null | head -1
}
package() { # the version of a Python package
    python3 -c 'import importlib.metadata as m, sys; print(m.version(sys.argv[1]))' "$1" 2>/dev/null
}
runs() { # <C source> <compiler> <options...>: "yes" if it builds that way and runs
    local dir
    dir="$(mktemp -d)" || return
    echo "$1" > "$dir/empty.c"
    shift
    "$@" "$dir/empty.c" -o "$dir/empty" 2>/dev/null && "$dir/empty" -runs=1 2>/dev/null && echo yes
    rm -rf "$dir"
}
program='int main(void) { return 0; }'
harness='int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return !d && n; }'

echo "The desktop tests: test_all.sh --no-device"
look "C compiler (gcc 13.3)" "$(first "${CC:-gcc}" --version)"
look "its sanitizers" "$(runs "$program" "${CC:-gcc}" -fsanitize=address,undefined)"
look "Python (3.12)" "$(first python3 --version)"
look "Rust (1.100; 1.89 or later, 1.97.1 for demo/squads)" "$(first cargo --version)"

echo "The app and the emulator: build_app.sh, test_all.sh, demo_squads.sh"
look "make" "$(first make --version)"
look "ss, to see whether the emulator's ports are free" "$(command -v ss)"
look "curl, for demo_squads.sh" "$(first curl --version)"
look "Ledger SDK in $sdk (v27.4.1)" "$([ -f "$sdk/Makefile.defines" ] && { first git -C "$sdk" describe --tags || echo yes; })"
look "ARM compiler (13.2)" "$(first arm-none-eabi-gcc --version)"
look "Speculos (0.27.8)" "$(package speculos)"
look "ledgerblue (0.1.58)" "$(package ledgerblue)"

echo "On their own"
look "clang with libFuzzer (18), for test_fuzz.sh" "$(runs "$harness" "${FUZZ_CC:-clang}" -fsanitize=fuzzer,address,undefined)"
look "Agave in $agave (4.3.0), for demo_squads_validator.sh" "$(first "$agave/solana-test-validator" --version)"
look "Java (11 or later), for formal/check.sh" "$(java -version 2>&1 | grep -i version | head -1)"

echo "Build products go to $build (\$XMSS_BUILD)"
echo "and the app to $app (\$XMSS_APP_BUILD)."
[ $missing -eq 0 ] || echo "$missing not found: the scripts named with them will not run without them."
