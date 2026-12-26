#!/bin/bash
# Install the app on a Nano S Plus plugged in over USB, with the command
# `make load` gives, after checking that it names this app and no other.
# Nothing else on the device is touched. The device asks for approval.
#
#   scripts/device_install.sh      after build_app.sh
set -uo pipefail

out="${XMSS_APP_BUILD:-$HOME/ledger/solana-xmss}"
export BOLOS_SDK="${BOLOS_SDK:-$HOME/ledger/sdk27}"
[ -d "$HOME/ledger/venv/bin" ] && export PATH="$HOME/ledger/venv/bin:$PATH"

cd "$out/app" || exit 1
cmd="$(make -n load 2>/dev/null | grep -E "loadApp" | tail -1)"
echo "$cmd" | cut -c1-400
case "$cmd" in
    *'--appName "XMSS Signer"'* | *"--appName 'XMSS Signer'"*) ;;
    *)
        echo "the command does not name XMSS Signer: not run"
        exit 1
        ;;
esac
if [ "$(echo "$cmd" | grep -o -- "--appName" | wc -l)" -ne 1 ]; then
    echo "the command names more than one app: not run"
    exit 1
fi
sha256sum bin/app.hex
eval "$cmd" 2>&1 | tail -n 3
