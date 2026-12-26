#!/usr/bin/env python3
"""The app in the emulator against a model of it, on a random walk.

    emu_walk.py <app.elf> <tools dir> <work dir> [steps [seed]]

<work dir> is the emulator's, and is emptied first.

The model is the app's rules written a second time, in a few lines: which
status word each command gets, when the screen asks, what an approval and a
refusal change, what a restart forgets. A step is a command, chosen at
random among the ones a host may send and some it should not, in any order.
The model says what has to come back, and the device's key is read after
it and compared with the model's: its next leaf and the state of its record.

Every question is read on the screen and held against the model: the key to
create, the leaf it names, the vote or the migration it shows. It is then
answered yes or no, at random; now and then another command is sent first,
and has to be turned away. Every signature the device has ready is read
whole and verified under its key, by the C verifier and by Blueshift's
crate, for the message and at the leaf the model says were approved; read
again, in whole or in part, it is the same bytes.

A step can also be the app closed and opened again, the blind-signing
setting turned over in the menu, or the next key worked out again.

The walk is the same for the same seed. It uses a Blueshift 0.3 key, the
one that signs votes and migrations, and stays away from the key's last
leaves, which emu_test.py covers. Standard library only.
"""
import collections
import hashlib
import os
import random
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_test as t  # noqa: E402  (the emulator, the tools, the vote and the migration)

NAME = "bs03"
SCHEME, N, PLEN, SALT, MAX_TRIALS, _ = t.SCHEMES[NAME]
SIG_LEN, CHUNK = t.VOTE_SIGNATURE_LEN, 250
IDLE, RESERVED, SIGNED = 0, 1, 2
LAST_APPROVAL = 236  # no leaf is given from here on

OK, BAD_LEN, DENY, BAD_STATE = 0x9000, 0x6700, 0x6985, 0x6986
NOT_ACCEPTED, OUT_OF_BOUND, BAD_DATA, EXHAUSTED = 0x6A80, 0x6A84, 0x6A86, 0x6A8B
OTHER_SALT, BAD_LEAF, NOT_APPROVED, NO_EXPIRY = 0x6A8D, 0x6A8E, 0x6A8F, 0x6A90
LAST_LEAF, BLIND_OFF, NO_NEXT = 0x6A92, 0x6A93, 0x6A94
BAD_P1, BAD_INS, BAD_CLA, BUSY = 0x6B00, 0x6D00, 0x6E00, 0x6901


def fail(what):
    raise SystemExit(f"FAIL: {what}")


def name_of(sw):
    return t.SW.get(sw, f"{sw:#06x}")


# ---- the model -------------------------------------------------------------


class Model:
    """What the app holds, as far as a host can tell."""

    def __init__(self, tools, pk, next_pk):
        self.tools, self.pk, self.next_pk = tools, pk, next_pk
        # The record, in flash.
        self.next, self.status, self.msg, self.c = 0, IDLE, None, None
        self.blind = True
        # What a restart forgets.
        self.approved, self.approved_msg = False, None
        self.ready, self.out = False, None
        self.next_state, self.next_done = "ready", t.LEAVES
        # What the device said, to hold it to.
        self.r0 = {}    # (leaf, message) -> the salt base
        self.sigs = {}  # (leaf, counter) -> the signature
        self.accepted = {}

    def key(self):
        """The answer to KEY."""
        return (bytes([1, SCHEME]) + t.be32(0) + t.be32(0) + bytes([0]) + t.be32(self.next)
                + bytes([self.status]) + self.pk)

    def restarted(self):
        self.approved, self.approved_msg = False, None
        self.ready, self.out = False, None
        self.next_state, self.next_done = "none", 0

    def first_accepted(self, leaf, msg, start=0):
        """The first counter from `start` that makes a salt the scheme accepts."""
        code, out = self.tools.run("xmsstool", "search", NAME, self.pk[N:].hex(), leaf, msg.hex(),
                                   self.r0[(leaf, msg)].hex(), start, ok=(0, 2))
        return int(out.split()[0]) if code == 0 else None

    def accepts(self, leaf, msg, c):
        at = (leaf, msg, c)
        if at not in self.accepted:
            self.accepted[at] = self.first_accepted(leaf, msg, c) == c
        return self.accepted[at]


class Ask:
    """A question the model expects on the screen."""

    def __init__(self, kind, leaf=None, msg=None, shows=None, may_approve=True):
        self.kind, self.leaf, self.msg, self.shows = kind, leaf, msg, shows
        self.may_approve = may_approve


QUESTIONS = {
    # kind: (first words on screen, the answer that approves, the one that refuses)
    "create": ("Create", "Approve", "Reject"),
    "first": ("Set the", "Approve", "Reject"),
    "blind": ("Sign with", "Approve", "Reject"),
    "vote": ("Review", "Sign vote", "Cancel"),
    "migration": ("Review", "Sign migration", "Cancel"),
}


def leaf_of(m, signed_at, vote):
    """The leaf a vote or a migration gets, and its message there: the leaf
    reserved for it if it is the one asked again, the next one otherwise."""
    if m.status != IDLE and signed_at(m.next - 1) == m.msg:
        return m.next - 1, m.msg, None
    if m.next >= t.LEAVES:
        return None, None, EXHAUSTED
    if vote and m.next + 1 == t.LEAVES:
        return None, None, LAST_LEAF
    return m.next, signed_at(m.next), None


def step(m, apdu):
    """What the app has to do with these bytes: (status word, data), data
    being the answer's bytes, or None where the model cannot know them; or
    an Ask. What the command changes at once is changed in the model."""
    if len(apdu) < 4:
        return BAD_LEN, b""
    cla, ins, p1 = apdu[0], apdu[1], apdu[2]
    data = b""
    if len(apdu) > 4:
        if apdu[4] != len(apdu) - 5:
            return BAD_LEN, b""
        data = apdu[5:]
    if cla != t.CLA:
        return BAD_CLA, b""
    if ins == t.INS_VERSION:
        return OK, bytes([0, 0, 1])
    if ins == t.INS_KEY:
        return OK, m.key()
    if ins == t.INS_CREATE:
        if len(data) != 9:
            return BAD_LEN, b""
        if data[0] > 2 or data[1] & 0x80:
            return BAD_DATA, b""
        # The walk keeps its key: this one is always answered no.
        tree = struct.unpack(">I", data[5:])[0]
        return Ask("create", shows=(data[0], struct.unpack(">I", data[1:5])[0], tree),
                   may_approve=False)
    if ins == t.INS_LEAF:
        return BAD_STATE, b""
    if ins == t.INS_FIRST:
        if len(data) != 4:
            return BAD_LEN, b""
        (leaf,) = struct.unpack(">I", data)
        if leaf > t.LEAVES:
            return BAD_LEAF, b""
        if leaf < m.next or (leaf == m.next and m.status == IDLE):
            return OK, t.be32(m.next)
        # A start far up would leave the walk no leaves: answered no.
        return Ask("first", leaf=leaf, may_approve=leaf <= m.next + 2)
    if ins == t.INS_NEXT:
        if p1 > 1:
            return BAD_P1, b""
        if p1 == 0:
            m.next_state, m.next_done = "busy", 0
        elif m.next_state != "busy":
            return BAD_STATE, b""
        m.next_done += 1
        if m.next_done == t.LEAVES:
            m.next_state = "ready"
            return OK, t.be32(m.next_done) + m.next_pk
        return OK, t.be32(m.next_done)
    if ins == t.INS_START:
        if p1 == t.MODE_VOTE:
            if len(data) != 114:
                return BAD_LEN, b""
            if data[105] > 1:
                return BAD_DATA, b""
            vote = t.Vote(data[:32], data[32:64], data[64:96], struct.unpack(">Q", data[96:104])[0],
                          data[104], data[105], struct.unpack(">Q", data[106:])[0])
            if vote.valid_until == t.NEVER:
                return NO_EXPIRY, b""
            leaf, msg, refusal = leaf_of(m, vote.signed, True)
            if refusal:
                return refusal, b""
            return Ask("vote", leaf, msg, vote)
        if p1 == t.MODE_MIGRATE:
            if len(data) != 104:
                return BAD_LEN, b""
            move = t.Migration(data[:32], data[32:64], data[64:96], struct.unpack(">Q", data[96:])[0])
            if move.valid_until == t.NEVER:
                return NO_EXPIRY, b""
            if m.next_state != "ready":
                return NO_NEXT, b""
            leaf, msg, refusal = leaf_of(m, lambda at: move.signed(m.next_pk, at), False)
            if refusal:
                return refusal, b""
            return Ask("migration", leaf, msg, move)
        if len(data) != 32:
            return BAD_LEN, b""
        if p1 > 1:
            return BAD_P1, b""
        msg = hashlib.sha256(b"vector:" + data).digest() if p1 else data
        if m.status != IDLE and msg == m.msg:
            leaf = m.next - 1
        elif m.next >= t.LEAVES:
            return EXHAUSTED, b""
        else:
            leaf = m.next
        if not m.blind:
            return BLIND_OFF, b""
        return Ask("blind", leaf, msg, ("Vector digest" if p1 else "Message", data))
    if ins == t.INS_FINISH:
        if len(data) != 4:
            return BAD_LEN, b""
        (c,) = struct.unpack(">I", data)
        m.ready, m.out = False, None
        if not m.approved or m.status == IDLE or m.msg != m.approved_msg:
            return NOT_APPROVED, b""
        if c >= MAX_TRIALS:
            return OUT_OF_BOUND, b""
        if not m.accepts(m.next - 1, m.msg, c):
            return NOT_ACCEPTED, b""
        if m.status == SIGNED and m.c != c:
            return OTHER_SALT, b""
        m.status, m.c = SIGNED, c
        m.ready, m.out = True, m.sigs.get((m.next - 1, c))
        return OK, struct.pack(">H", SIG_LEN)
    if ins == t.INS_READ:
        at = p1 * CHUNK
        if not m.ready or at >= SIG_LEN:
            return BAD_STATE, b""
        if m.out is None:
            return OK, None
        return OK, m.out[at : at + CHUNK]
    return BAD_INS, b""


def answered(m, ask, approved):
    """What the answer to a question changes, and what the app then says."""
    if ask.kind == "create":
        return DENY, b""
    if ask.kind == "first":
        if not approved:
            return DENY, b""
        # The start moves up, and the leaf below it is given up if it was reserved.
        m.next, m.status, m.msg, m.c = ask.leaf, IDLE, None, None
        m.approved, m.approved_msg, m.ready, m.out = False, None, False, None
        return OK, t.be32(ask.leaf)
    # A signature asked for: its answer, yes or no, forgets the approval before it.
    m.approved, m.approved_msg, m.ready, m.out = False, None, False, None
    if not approved:
        return DENY, b""
    if ask.leaf == m.next:
        m.next, m.status, m.msg, m.c = m.next + 1, RESERVED, ask.msg, None
    m.approved, m.approved_msg = True, ask.msg
    return OK, None


def shown_right(ask, screens):
    """Whether the question on the screen is the one the model expects."""
    if ask.kind == "create":
        scheme, account, tree = ask.shows
        names = {number: name for number, *_, name in t.SCHEMES.values()}
        # The walk's key is in the slot: it is the one a new key would replace.
        return t.create_shown(screens, names[scheme], account, tree, (names[SCHEME], 0, 0))
    if ask.kind == "first":
        return t.first_shown(screens, ask.leaf)
    if ask.kind == "vote":
        return "Squads vote" in " ".join(screens[0]) and t.vote_shown(screens, ask.shows, ask.leaf)
    if ask.kind == "migration":
        return t.migration_shown(screens, ask.shows, 1, ask.leaf)
    title, data = ask.shows
    return (t.shown(screens, title) == data.hex()
            and t.shown(screens, "Leaf") == f"{ask.leaf} of {t.LEAVES}")


# ---- the walk --------------------------------------------------------------


def command(ins, data=b"", p1=0, p2=0):
    return bytes([t.CLA, ins, p1, p2, len(data)]) + data


class Walk:
    def __init__(self, elf, tools_dir, work, seed):
        self.elf, self.work = elf, work
        self.rng = random.Random(seed)
        self.tools = t.Tools(tools_dir)
        self.emu = t.Emulator(elf, work, load_flash=False)
        self.m = None
        self.answers = collections.Counter()
        self.questions = collections.Counter()
        self.facts = collections.Counter()

    def send(self, apdu):
        self.emu.sock.sendall(struct.pack(">I", len(apdu)) + apdu)

    def read(self, patience=20):
        """An answer, its bytes and its status word; None if none comes."""
        self.emu.sock.settimeout(patience)
        try:
            head = self.emu.sock.recv(4, socket.MSG_PEEK)
        except socket.timeout:
            return None
        if not head:
            fail("the emulator closed the connection")
        self.emu.sock.settimeout(20)
        (n,) = struct.unpack(">I", self.emu._read(4))
        data = self.emu._read(n)
        (sw,) = struct.unpack(">H", self.emu._read(2))
        return data, sw

    def restart(self):
        self.emu.stop()
        self.emu = t.Emulator(self.elf, self.work, load_flash=True)
        self.m.restarted()
        self.facts["restarts"] += 1

    def ask(self, apdu, ask, approve):
        """The question read and answered; then the app's answer to the command."""
        m, emu, rng = self.m, self.emu, self.rng
        first, yes, no = QUESTIONS[ask.kind]
        deadline = time.monotonic() + 30
        while (emu.screen() or [""])[0] != first:
            early = self.read(patience=0.2)
            if early is not None:
                fail(f"{apdu.hex()}: answered {name_of(early[1])} {early[0].hex()} "
                     f"where the model expects the question {ask.kind}")
            if time.monotonic() > deadline:
                fail(f"{apdu.hex()}: no question {ask.kind} came up: {emu.screen()}")
        if rng.random() < 0.1:
            # A command sent while the screen asks is turned away, and changes nothing.
            self.send(command(rng.choice([t.INS_VERSION, t.INS_KEY, t.INS_FINISH])))
            other = self.read()
            if other != (b"", BUSY):
                fail(f"a command sent while the screen asks got {other}")
            self.facts["commands turned away while the screen asked"] += 1
        if approve is None:
            approve = m.next < LAST_APPROVAL and rng.random() < 0.5
        approve = approve and ask.may_approve
        screens = emu.answer(first, approve=approve, yes=yes, no=no)
        if not shown_right(ask, screens):
            fail(f"{apdu.hex()}: the screens are not the question the model expects "
                 f"({ask.kind}, leaf {ask.leaf}): {screens}")
        self.questions[f"{ask.kind} {'approved' if approve else 'refused'}"] += 1
        expected = answered(m, ask, approve)
        got = self.read(patience=30)
        if got is not None and got[1] == OK and ask.kind != "first":
            data = got[0]
            if len(data) != 4 + SALT or data[:4] != t.be32(ask.leaf):
                fail(f"{apdu.hex()}: approved at leaf {ask.leaf}, the app answers {data.hex()}")
            if m.r0.setdefault((ask.leaf, ask.msg), data[4:]) != data[4:]:
                fail(f"{apdu.hex()}: another salt base for the same message at leaf {ask.leaf}")
        return expected, got

    def do(self, apdu, approve=None):
        """One command, from the model's word on it to the device's key after
        it. Returns the answer's bytes and its status word."""
        m = self.m
        expected = step(m, apdu)
        self.send(apdu)
        if isinstance(expected, Ask):
            expected, got = self.ask(apdu, expected, approve)
        else:
            got = self.read()
        want_sw, want_data = expected
        wanted = name_of(want_sw) + ("" if want_data is None else " " + want_data.hex())
        if got is None:
            fail(f"{apdu.hex()}: no answer where the model expects {wanted}; "
                 f"the screen shows {self.emu.screen()}")
        data, sw = got
        if sw != want_sw or (want_data is not None and data != want_data):
            fail(f"{apdu.hex()}: the app answers {name_of(sw)} {data.hex()}, the model {wanted}")
        self.answers[name_of(sw)] += 1
        self.send(command(t.INS_KEY))
        key = self.read()
        if key != (m.key(), OK):
            fail(f"after {apdu.hex()} the device's key is {key and key[0].hex()}, "
                 f"the model's {m.key().hex()}")
        return data, sw

    def read_signature(self):
        """The signature the device holds ready, whole, verified under its key."""
        m = self.m
        leaf, c, msg = m.next - 1, m.c, m.msg
        sig = b""
        for k in range((SIG_LEN + CHUNK - 1) // CHUNK):
            part, _ = self.do(command(t.INS_READ, p1=k))
            sig += part
        if len(sig) != SIG_LEN:
            fail(f"a signature of {len(sig)} bytes")
        if self.tools.verify(NAME, m.pk, msg, sig) != f"valid at leaf {leaf}":
            fail(f"the signature at leaf {leaf}, counter {c}, does not verify for the message approved")
        if self.tools.ref_verify(NAME, m.pk, msg, sig) is None:
            fail(f"Blueshift's crate refuses the signature at leaf {leaf}")
        if m.sigs.setdefault((leaf, c), sig) != sig:
            fail(f"two signatures at leaf {leaf}, counter {c}")
        m.out = sig
        self.facts["signatures read whole and verified"] += 1

    def setup(self):
        """A key, its first leaf, the key after it, and blind signing on."""
        emu = self.emu
        emu.send(t.INS_CREATE, bytes([SCHEME]) + t.be32(0) + t.be32(0))
        emu.answer("Create")
        _, sw = emu.recv()
        t.check(sw == "OK", f"CREATE answered {sw}")
        for _ in range(t.LEAVES):
            _, sw = emu.call(t.INS_LEAF)
            t.check(sw == "OK", f"LEAF answered {sw}")
        emu.send(t.INS_FIRST, t.be32(0))
        emu.answer("Set the")
        _, sw = emu.recv()
        t.check(sw == "OK", f"FIRST answered {sw}")
        for i in range(t.LEAVES):
            data, sw = emu.call(t.INS_NEXT, p1=int(i > 0))
            t.check(sw == "OK", f"NEXT answered {sw}")
        t.check(emu.blind(turn=True), "blind signing did not turn on")
        key = t.key_status(emu, N, PLEN)
        t.check(len(data) == 4 + N + PLEN and data[4:] != key["pk"], "the next key")
        self.m = Model(self.tools, key["pk"], data[4:])

    def some_request(self):
        """Something to sign: a vote, a migration, or 32 bytes. Now and then
        one the app has to refuse."""
        rng = self.rng
        p1 = rng.choice([0, 1, 2, 2, 2, 3, 3])
        until = rng.choice([1, 400_000_000, rng.randrange(t.NEVER)])
        if p1 == t.MODE_VOTE:
            data = t.Vote(rng.randbytes(32), rng.randbytes(32), rng.randbytes(32),
                          rng.choice([0, 1, 7, rng.randrange(1 << 64)]), rng.randrange(256),
                          rng.randrange(2), until).wire()
            if rng.random() < 0.05:
                data = data[:105] + bytes([rng.randrange(2, 256)]) + data[106:]
        elif p1 == t.MODE_MIGRATE:
            data = t.Migration(rng.randbytes(32), rng.randbytes(32), rng.randbytes(32), until).wire()
        else:
            return p1, rng.randbytes(32)
        if rng.random() < 0.06:
            data = data[:-8] + b"\xff" * 8  # one that never expires
        return p1, data

    def some_bytes(self):
        """Bytes near a command, and not always a command. The SDK's own
        class, 0xB0, is left out: the SDK answers it before the app does."""
        rng = self.rng
        cla = t.CLA if rng.random() < 0.9 else rng.choice([c for c in range(256) if c != 0xB0])
        known = [t.INS_VERSION, t.INS_KEY, t.INS_CREATE, t.INS_LEAF, t.INS_FIRST, t.INS_NEXT,
                 t.INS_START, t.INS_FINISH, t.INS_READ]
        ins = rng.choice(known) if rng.random() < 0.85 else rng.randrange(256)
        p1 = rng.choice([0, 1, 2, 3]) if rng.random() < 0.75 else rng.randrange(256)
        p2 = 0 if rng.random() < 0.8 else rng.randrange(256)
        if rng.random() < 0.75:
            length = max(0, rng.choice([0, 4, 9, 32, 104, 114]) + rng.choice([0, 0, 0, 0, -1, 1]))
        else:
            length = rng.randrange(256)
        data = bytearray(rng.randbytes(length))
        if length == 4 and rng.random() < 0.6:
            data = bytearray(t.be32(rng.randrange(300)))
        if length == 9 and rng.random() < 0.7:
            data[0] = rng.randrange(4)
            data[1] &= 0x7F
        if length == 114 and rng.random() < 0.7:
            data[105] = rng.randrange(2)
        lc = length if rng.random() < 0.88 else rng.randrange(256)
        apdu = bytes([cla, ins, p1, p2, lc]) + bytes(data)
        if rng.random() < 0.03:
            apdu = apdu[: rng.randrange(1, 5)]  # not even a whole header
        return apdu

    def next_key(self):
        """The next key from its first leaf, and most often to its last."""
        m = self.m
        self.do(command(t.INS_NEXT, p1=0))
        if self.rng.random() < 0.75:
            while m.next_state == "busy":
                self.do(command(t.INS_NEXT, p1=1))
            self.facts["next keys worked out"] += 1

    def one_step(self, requests):
        m, rng = self.m, self.rng
        r = rng.random()
        if r < 0.008:
            self.restart()
            self.do(command(t.INS_KEY))
            if rng.random() < 0.7:
                self.next_key()
        elif r < 0.016:
            self.next_key()
        elif r < 0.045:
            turned = self.emu.blind(turn=not m.blind)
            if turned == m.blind:
                fail("the menu did not turn blind signing over")
            m.blind = turned
            self.facts["blind signing turned over"] += 1
            self.do(command(t.INS_KEY))
        elif r < 0.10:
            self.do(command(rng.choice([t.INS_VERSION, t.INS_KEY, t.INS_LEAF]),
                            p1=rng.choice([0, 0, 1, 255])))
        elif r < 0.14:
            scheme = rng.choice([0, 0, 1, 2, 3])
            account = rng.choice([0, 1, 0x80000000, rng.randrange(1 << 32)])
            tree = rng.choice([0, 1, rng.randrange(1 << 32)])
            self.do(command(t.INS_CREATE, bytes([scheme]) + t.be32(account) + t.be32(tree)))
        elif r < 0.22:
            leaf = rng.choice([m.next - 1, m.next, m.next, m.next + 1, m.next + 2,
                               rng.randrange(300), t.LEAVES, t.LEAVES + 1])
            self.do(command(t.INS_FIRST, t.be32(max(0, leaf))))
        elif r < 0.27:
            self.do(command(t.INS_NEXT, p1=rng.choice([1, 1, 1, 1, 2])))
        elif r < 0.62:
            # New, or the one asked last, or an older one.
            again = rng.random()
            if requests and again < 0.35:
                p1, data = requests[-1]
            elif requests and again < 0.45:
                p1, data = rng.choice(requests)
            else:
                p1, data = self.some_request()
            _, sw = self.do(command(t.INS_START, data, p1=p1))
            if sw == OK:
                requests[:] = [q for q in requests if q != (p1, data)][-7:] + [(p1, data)]
        elif r < 0.82:
            # A counter: the first the scheme accepts, another it accepts, or any.
            kind = rng.random()
            c = rng.randrange(MAX_TRIALS)
            first = m.first_accepted(m.next - 1, m.msg) if m.status != IDLE else None
            if first is not None:
                if kind < 0.5:
                    c = first
                elif kind < 0.7:
                    c = m.first_accepted(m.next - 1, m.msg, first + 1 + rng.randrange(40)) or first
                elif kind < 0.8 and m.c is not None:
                    c = m.c
            if kind > 0.93:
                c = rng.choice([MAX_TRIALS, MAX_TRIALS + 1, 0xFFFFFFFF])
            _, sw = self.do(command(t.INS_FINISH, t.be32(c)))
            if sw == OK:
                self.read_signature()
        elif r < 0.90:
            self.do(command(t.INS_READ, p1=rng.choice([0, 1, 2, 3, 4, 4, 5, 255])))
        else:
            self.do(self.some_bytes())


def main():
    if len(sys.argv) < 4:
        raise SystemExit(__doc__)
    elf, tools_dir, work = sys.argv[1:4]
    steps = int(sys.argv[4]) if len(sys.argv) > 4 else 400
    seed = int(sys.argv[5]) if len(sys.argv) > 5 else 1
    os.makedirs(work, exist_ok=True)
    for stale in os.listdir(work):
        os.remove(os.path.join(work, stale))
    walk = Walk(elf, tools_dir, work, seed)
    try:
        walk.setup()
        m = walk.m
        started = time.monotonic()
        requests = []  # what was approved for signing, the latest last
        for i in range(steps):
            walk.one_step(requests)
            if i % 100 == 99:
                print(f"   {i + 1} steps: {sum(walk.answers.values())} commands answered as the "
                      f"model says, next leaf {m.next}", flush=True)
        walk.do(command(t.INS_KEY))
        if walk.emu.blind() != m.blind:
            fail("the blind-signing setting is not the model's")
        said = ", ".join(f"{n} {word}" for word, n in walk.answers.most_common())
        asked = ", ".join(f"{n} {what}" for what, n in sorted(walk.questions.items()))
        other = ", ".join(f"{n} {what}" for what, n in walk.facts.items())
        print(f"answers: {said}")
        print(f"questions: {asked}")
        print(f"also: {other}")
        print(f"the walk: {steps} steps (seed {seed}), {sum(walk.answers.values())} commands, each "
              f"answered as the model says; the key stands at leaf {m.next} "
              f"({time.monotonic() - started:.0f} s)")
    finally:
        walk.emu.stop()


if __name__ == "__main__":
    main()
