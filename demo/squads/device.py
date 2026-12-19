#!/usr/bin/env python3
"""The device's side of the demonstration: the app in the Ledger emulator,
driven one line at a time.

    device.py <app.elf> <tools dir> <work dir> [--plant other] [--person]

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

With `--person` the script sends the app no command at all. It leaves the
emulator's command port to the caller, which talks to the app through the
Rust library (host/), and is only the person at the device: it reads the
screens and presses the buttons.

    person <command port>                 when the emulator is up: a blank device
    approve <first words of a question>   ->  approved <screens>
    read vote <vote> <leaf> sign|cancel   ->  read <screens>
    read message <bytes> <leaf>           ->  read <screens>
    read migrate <account> <nonce> <payer> <last slot> <tree> <leaf>
                                          ->  read <screens>
    blind [on|off]                        ->  blind on|off
    seedkey <tree>                        ->  seedkey <public key>
    check <public key> <message> <signature> <leaf>
                                          ->  valid | invalid
    quit

`read` waits for the question, reads it to its last screen, and answers as
told only if the screens say what the line says: otherwise it cancels and
answers `mismatch <screens>`. `seedkey` is the key Blueshift's crate builds
from the emulator's seed for a tree; `check` asks both verifiers. There,
`--plant other` makes the person expect every vote for the transaction after
the one on the line.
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


def read_question(emu, first, last):
    """Waits for the question that starts with `first` and reads it up to
    the screen that says `last`, which is left on screen: nothing is pressed
    but the right button."""
    emu.wait_text(first)
    screens = [emu.screen()]
    for _ in range(40):
        if last in screens[-1]:
            return screens
        emu.press("right")
        screens.append(emu.screen())
    raise SystemExit(f"FAIL: no {last!r} on the device: {screens}")


def person(emu, tools, planted):
    """The person at the device, and nothing of the host: see above."""
    # The caller's connection is the one the emulator answers from now on.
    emu.sock.close()
    emu.sock = None
    say("person", t.APDU_PORT)
    for line in sys.stdin:
        words = line.split()
        if not words:
            continue
        if words[0] == "quit":
            break
        if words[0] == "approve":
            screens = emu.answer(" ".join(words[1:]))
            say("approved", json.dumps(pages(screens), separators=(",", ":")))
        elif words[0] == "blind":
            turn = {"on": True, "off": False}[words[1]] if words[1:] else None
            say("blind", "on" if emu.blind(turn=turn) else "off")
        elif words[0] == "seedkey":
            say("seedkey", t.seed_key(tools, SCHEME, ACCOUNT, int(words[1])))
        elif words[0] == "check":
            pk, message, sig = (bytes.fromhex(word) for word in words[1:4])
            valid = f"valid at leaf {int(words[4])}"
            both = (tools.verify(SCHEME, pk, message, sig) == valid
                    and tools.ref_verify(SCHEME, pk, message, sig) == valid)
            say("valid" if both else "invalid")
        elif words[:2] == ["read", "vote"]:
            vote, leaf, answer = read_vote(words[2:9], planted), int(words[9]), words[10]
            screens = read_question(emu, "Review", "Sign vote")
            good = t.vote_shown(screens, vote, leaf)
            if not (good and answer == "sign"):
                emu.press("right")
                t.check("Cancel" in emu.screen(), f"no Cancel after Sign vote: {emu.screen()}")
            emu.press("both")
            say("read" if good else "mismatch", json.dumps(pages(screens), separators=(",", ":")))
        elif words[:2] == ["read", "message"]:
            message, leaf = words[2], int(words[3])
            screens = read_question(emu, "Sign with", "Approve")
            good = (t.shown(screens, "Message") == message
                    and t.shown(screens, "Leaf") == f"{leaf} of {t.LEAVES}")
            if not good:
                emu.press("right")
                t.check("Reject" in emu.screen(), f"no Reject after Approve: {emu.screen()}")
            emu.press("both")
            say("read" if good else "mismatch", json.dumps(pages(screens), separators=(",", ":")))
        elif words[:2] == ["read", "migrate"]:
            account, nonce, payer = (bytes.fromhex(word) for word in words[2:5])
            migration = t.Migration(account, nonce, payer, int(words[5]))
            screens = read_question(emu, "Review", "Sign migration")
            good = t.migration_shown(screens, migration, int(words[6]), int(words[7]))
            if not good:
                emu.press("right")
                t.check("Cancel" in emu.screen(), f"no Cancel after Sign migration: {emu.screen()}")
            emu.press("both")
            say("read" if good else "mismatch", json.dumps(pages(screens), separators=(",", ":")))
        else:
            raise SystemExit(f"unknown command: {line!r}")


def main():
    flags = sys.argv[4:]
    as_person = "--person" in flags
    if as_person:
        flags.remove("--person")
    if len(sys.argv) < 4 or flags not in ([], ["--plant", "other"]):
        raise SystemExit(__doc__)
    elf, tools_dir, work = sys.argv[1:4]
    planted = bool(flags)
    _, n, plen, _, _, _ = t.SCHEMES[SCHEME]
    tools = t.Tools(tools_dir)
    here = os.path.dirname(os.path.abspath(__file__))
    # What this script holds a vote to be is what Vector's SDK makes of one.
    t.check_vote_model(os.path.join(here, "..", "..", "test", "vote_cases.txt"), quiet=True)
    t.check_migration_model(os.path.join(here, "..", "..", "test", "migrate_cases.txt"), quiet=True)
    emu = t.Emulator(elf, work, load_flash=False)
    try:
        if as_person:
            return person(emu, tools, planted)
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
