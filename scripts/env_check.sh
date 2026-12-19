#!/bin/bash
# What the build box has: compilers, the Ledger SDKs, the emulator.
. /root/.cargo/env 2>/dev/null
echo "cargo: $(cargo --version 2>&1)"; echo "rustc: $(rustc --version 2>&1)"
echo "gcc: $(gcc --version 2>&1 | head -1)"
echo "arm gcc: $(arm-none-eabi-gcc --version 2>&1 | head -1)"; echo "clang: $(clang --version 2>&1 | head -1)"
ls -d /root/ledger/sdk* 2>/dev/null
for s in /root/ledger/sdk /root/ledger/sdk27; do [ -d $s ] && echo "$s: $(git -C $s describe --tags --always 2>/dev/null) target $(cat $s/.target 2>/dev/null)"; done
export PATH=/root/ledger/venv/bin:$PATH
echo "speculos: $(speculos --version 2>&1 | head -1)"
echo "ledgerblue: $(python -c 'import importlib.metadata as m; print(m.version("ledgerblue"))' 2>&1 | tail -1)"
python --version
free -g | sed -n 2p
df -h /root | tail -1
pgrep -af "speculos|validator-signer|cargo|make" | cut -c1-140 | head
