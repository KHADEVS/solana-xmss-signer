#!/usr/bin/env python3
"""The device's side of the demonstration: the app in the Ledger emulator,
driven one line at a time.

    device.py <app.elf> <tools dir> <work dir> [--plant bare]

It starts the emulator as a blank device, creates a Blueshift 0.3 key (the
scheme of the vector-xmss verifier), sets its first leaf to 0, then answers
the commands it reads on stdin, one line each on stdout:

    ready <public key>                      once, when the key exists
    sign <digest> <leaf>      ->  signed <leaf> <signature> <screens>
    sign <digest> <leaf> bare ->  the same, signed as a plain message
    refuse <digest>           ->  refused <next leaf>
    next                      ->  next <next leaf>
    quit

Bytes are hex. <screens> is JSON: the titles and texts the device showed
before the user approved. `sign` presses Approve, `refuse` presses Reject:
here the "user" is this script, which first checks that the screen shows the
digest it was asked to sign.

Each signature is checked twice before it is handed over: by the C verifier
of this repository, and by Blueshift's solana-xmss crate.

The app signs 32 bytes in one of two ways: as a Vector digest (it shows
"Vector digest" and signs SHA-256("vector:" || digest)), or as a plain message
(it shows "Message" and signs the bytes themselves). `bare` asks for the
second.

`--plant bare` is a fault planted on purpose, to see the demonstration fail:
every signature is asked as a plain message.
"""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts"))
import emu_test as t  # noqa: E402

SCHEME = "bs03"
ACCOUNT, TREE = 0, 0


def say(*words):
    print(*words, flush=True)


def pages(screens):
    """Each title once, with its text over all its pages: the device numbers
    the pages of a long value, "Vector digest (1/2)"."""
    out = []
    for lines in screens:
        if not lines:
            continue
        title = re.sub(r" \(\d+/\d+\)$", "", lines[0])
        if out and out[-1][0] == title:
            out[-1][1] += "".join(lines[1:])
        else:
            out.append([title, "".join(lines[1:])])
    return out


def create_key(emu):
    scheme_id, n, plen, _, _, _ = t.SCHEMES[SCHEME]
    emu.send(t.INS_CREATE, bytes([scheme_id]) + t.be32(ACCOUNT) + t.be32(TREE))
    emu.answer("Create")
    param, sw = emu.recv()
    t.check(sw == "OK" and len(param) == plen, f"CREATE answered {sw}")
    root = None
    for i in range(t.LEAVES):
        data, sw = emu.call(t.INS_LEAF)
        t.check(sw == "OK", f"LEAF {i} answered {sw}")
        if i == t.LEAVES - 1:
            root = data[4 + n :]
    emu.send(t.INS_FIRST, t.be32(0))
    emu.answer("Set the")
    data, sw = emu.recv()
    t.check(sw == "OK" and data == t.be32(0), f"FIRST answered {sw}")
    return root + param


def main():
    if len(sys.argv) not in (4, 6) or sys.argv[4:] not in ([], ["--plant", "bare"]):
        raise SystemExit(__doc__)
    elf, tools_dir, work = sys.argv[1:4]
    planted = bool(sys.argv[4:])
    _, n, plen, _, _, _ = t.SCHEMES[SCHEME]
    tools = t.Tools(tools_dir)
    emu = t.Emulator(elf, work, load_flash=False)
    try:
        pk = create_key(emu)
        # The key is the one the device seed gives, as Blueshift's crate builds it.
        secret = t.device_secret(t.SCHEMES[SCHEME][0], ACCOUNT, TREE)
        _, want = tools.run("refgen", "pk", SCHEME, secret.hex())
        t.check(pk.hex() == want, "the public key is not the one of the device seed")
        say("ready", pk.hex())

        for line in sys.stdin:
            words = line.split()
            if not words:
                continue
            if words[0] == "quit":
                break
            if words[0] == "next":
                say("next", t.key_status(emu, n, plen)["next"])
            elif words[0] == "sign":
                digest, leaf = bytes.fromhex(words[1]), int(words[2])
                mode = 0 if planted or words[3:] == ["bare"] else 1
                seen = []
                got, _, _, sig, signed, _ = t.sign(
                    emu, tools, SCHEME, pk, digest, mode=mode, expect_leaf=leaf, seen=seen
                )
                want = hashlib.sha256(b"vector:" + digest).digest() if mode else digest
                t.check(signed == want, "what was signed")
                valid = f"valid at leaf {got}"
                t.check(tools.verify(SCHEME, pk, signed, sig) == valid, "the C verifier refuses it")
                t.check(tools.ref_verify(SCHEME, pk, signed, sig) == valid, "Blueshift's crate refuses it")
                say("signed", got, sig.hex(), json.dumps(pages(seen), separators=(",", ":")))
            elif words[0] == "refuse":
                emu.send(t.INS_START, bytes.fromhex(words[1]), p1=1)
                emu.answer("Sign with", approve=False)
                _, sw = emu.recv()
                t.check(sw == "DENY", f"a refused START answered {sw}")
                say("refused", t.key_status(emu, n, plen)["next"])
            else:
                raise SystemExit(f"unknown command: {line!r}")
    finally:
        emu.stop()


if __name__ == "__main__":
    main()
