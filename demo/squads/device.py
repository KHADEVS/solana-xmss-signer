#!/usr/bin/env python3
"""The device's side of the demonstration: the app in the Ledger emulator,
driven one line at a time.

    device.py <app.elf> <tools dir> <work dir> [--plant other]

It starts the emulator as a blank device, creates a Blueshift 0.3 key (the
scheme of the vector-xmss verifier), sets its first leaf to 0, then answers
the commands it reads on stdin, one line each on stdout:

    ready <public key>                    when the key exists, and after `become`
    vote <vote> <leaf>      ->  signed <leaf> <signature> <message> <screens>
    cancel <vote>           ->  refused <next leaf>
    message <bytes> <leaf>  ->  signed <leaf> <signature> <message> <screens>
                                or, blind signing being off:  blind off
    blind [on|off]          ->  blind on|off
    next                    ->  next <next leaf>
    nextkey                 ->  nextkey <public key of the device's next tree>
    migrate <account> <nonce> <payer> <last slot> <leaf>
                            ->  signed <leaf> <signature> <message> <screens>
    become                  ->  ready <public key>
    quit

    <vote> is: <member> <nonce> <multisig> <transaction> <bump>
               approve|reject <last slot>

Bytes are hex. <message> is the 32 bytes the signature is of, and <screens>
is JSON: the titles and texts the device showed before the user answered.

`vote` is the app's reading of a Squads vote: the device is told what the
vote is, builds the transaction and its Vector digest by itself, and shows
the vote. Here the "user" is this script: it signs only if the screen says
the vote it was asked to cast, and `cancel` reads the same screens and
cancels. `message` has the app sign 32 bytes as they are, under the title
"Message": blind signing, which the app refuses until it is turned on in its
menu. `blind` reads that setting in the menu, and turns it first if told to.

Each signature is checked twice before it is handed over: by the C verifier
of this repository, and by Blueshift's solana-xmss crate.

`nextkey` has the device work out the public key of the tree after its
key's, of the same seed. `migrate` is the app's reading of Vector's Migrate
to that key: the device is told which account moves, and not to which key.
The script signs only if the screen says that account and that tree.
`become` creates that next key in the device's slot, as any key is created,
and sets its first leaf to 0.

`--plant other` is a fault planted on purpose, to see the demonstration fail:
every vote is put to the device for the transaction after the one named.
"""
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
    the pages of a long value, "Multisig (1/2)"."""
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


def create_key(emu, tree):
    scheme_id, n, plen, _, _, _ = t.SCHEMES[SCHEME]
    emu.send(t.INS_CREATE, bytes([scheme_id]) + t.be32(ACCOUNT) + t.be32(tree))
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


def read_vote(words, planted):
    member, nonce, multisig = (bytes.fromhex(word) for word in words[:3])
    index, bump, valid_until = int(words[3]), int(words[4]), int(words[6])
    reject = {"approve": 0, "reject": 1}[words[5]]
    if planted:
        index += 1
    return t.Vote(member, nonce, multisig, index, bump, reject, valid_until)


def main():
    if len(sys.argv) not in (4, 6) or sys.argv[4:] not in ([], ["--plant", "other"]):
        raise SystemExit(__doc__)
    elf, tools_dir, work = sys.argv[1:4]
    planted = bool(sys.argv[4:])
    _, n, plen, _, _, _ = t.SCHEMES[SCHEME]
    tools = t.Tools(tools_dir)
    here = os.path.dirname(os.path.abspath(__file__))
    # What this script holds a vote to be is what Vector's SDK makes of one.
    t.check_vote_model(os.path.join(here, "..", "..", "test", "vote_cases.txt"), quiet=True)
    t.check_migration_model(os.path.join(here, "..", "..", "test", "migrate_cases.txt"), quiet=True)
    emu = t.Emulator(elf, work, load_flash=False)
    try:
        tree, next_key = TREE, None

        def create(tree):
            pk = create_key(emu, tree)
            # The key is the one the device seed gives, as Blueshift's crate builds it.
            t.check(pk.hex() == t.seed_key(tools, SCHEME, ACCOUNT, tree),
                    "the public key is not the one of the device seed")
            say("ready", pk.hex())
            return pk

        pk = create(tree)

        def hand_over(leaf, sig, signed, seen):
            valid = f"valid at leaf {leaf}"
            t.check(tools.verify(SCHEME, pk, signed, sig) == valid, "the C verifier refuses it")
            t.check(tools.ref_verify(SCHEME, pk, signed, sig) == valid, "Blueshift's crate refuses it")
            say("signed", leaf, sig.hex(), signed.hex(), json.dumps(pages(seen), separators=(",", ":")))

        for line in sys.stdin:
            words = line.split()
            if not words:
                continue
            if words[0] == "quit":
                break
            if words[0] == "next":
                say("next", t.key_status(emu, n, plen)["next"])
            elif words[0] == "vote":
                vote, leaf = read_vote(words[1:8], planted), int(words[8])
                seen = []
                got, _, _, sig, signed = t.sign_vote(emu, tools, SCHEME, pk, vote, leaf, seen=seen)
                hand_over(got, sig, signed, seen)
            elif words[0] == "cancel":
                vote = read_vote(words[1:8], planted)
                leaf = t.key_status(emu, n, plen)["next"]
                emu.send(t.INS_START, vote.wire(), p1=t.MODE_VOTE)
                screens = t.answer_vote(emu, approve=False)
                t.check(t.vote_shown(screens, vote, leaf), f"the screen of the vote to cancel: {screens}")
                _, sw = emu.recv()
                t.check(sw == "DENY", f"a cancelled vote answered {sw}")
                say("refused", t.key_status(emu, n, plen)["next"])
            elif words[0] == "nextkey":
                next_key = t.next_key(emu, SCHEME)
                t.check(next_key.hex() == t.seed_key(tools, SCHEME, ACCOUNT, tree + 1),
                        "the next key is not the one of the device seed")
                say("nextkey", next_key.hex())
            elif words[0] == "migrate":
                account, nonce, payer = (bytes.fromhex(word) for word in words[1:4])
                migration = t.Migration(account, nonce, payer, int(words[4]))
                seen = []
                got, _, _, sig, signed = t.sign_migration(
                    emu, tools, SCHEME, pk, migration, next_key, tree + 1, int(words[5]), seen=seen
                )
                hand_over(got, sig, signed, seen)
            elif words[0] == "become":
                tree += 1
                pk = create(tree)
                t.check(pk == next_key, "the key created is not the one the device worked out")
                next_key = None
            elif words[0] == "blind":
                turn = {"on": True, "off": False}[words[1]] if words[1:] else None
                say("blind", "on" if emu.blind(turn=turn) else "off")
            elif words[0] == "message":
                message, leaf = bytes.fromhex(words[1]), int(words[2])
                if not emu.blind():
                    # The app refuses at once, and asks nothing.
                    answer, sw = emu.call(t.INS_START, message)
                    t.check(sw == "BLIND_OFF" and not answer,
                            f"with blind signing off, a message answered {sw}")
                    say("blind", "off")
                    continue
                seen = []
                got, _, _, sig, signed, _ = t.sign(
                    emu, tools, SCHEME, pk, message, mode=0, expect_leaf=leaf, seen=seen
                )
                t.check(signed == message, "what was signed")
                hand_over(got, sig, signed, seen)
            else:
                raise SystemExit(f"unknown command: {line!r}")
    finally:
        emu.stop()


if __name__ == "__main__":
    main()
