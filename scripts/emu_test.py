#!/usr/bin/env python3
"""The app in the emulator, end to end.

    emu_test.py <app.elf> <tools dir> <work dir> [scheme ...]

For each scheme (bs03, bs04, anza03; default: all three) it creates a key on
the emulated device, signs with it the way a host would, and checks:

  - the key is the one the device seed gives, computed here on its own
    (BIP39, SLIP-10, then the app's derivation), with the scheme's own crate
    (Blueshift's, or Anza's draft) building the public key from that seed;
  - each signature verifies with the C verifier and with that crate, and is
    byte for byte the signature its signer makes for the same seed, leaf and
    message (and salt, where the reference takes one);
  - the screen shows the message that gets signed, and the leaf it takes;
  - 32 bytes the screen cannot explain (a message, a Vector digest) are
    refused until blind signing is turned on in the app's menu: off on a new
    install, kept over a restart and a new key, and no vote needs it;
  - a Squads vote (Blueshift 0.3, the scheme of the vector-xmss verifier) is
    signed as the digest Vector gives its transaction, computed here on its
    own and checked first against the answers of Vector's SDK
    (test/vote_cases.txt); the screen says which vote, in which multisig, on
    which transaction, until which slot; a vote that never expires, a vote at
    the key's last leaf and a vote with a key of another scheme are refused;
  - the leaf record behaves: same message, same leaf and same signature; a
    second salt, a refused salt and a counter out of bound are turned down;
    a refusal on screen spends nothing; a start only moves up; a restart
    forgets nothing and asks the user again.

The emulator says nothing about speed: times are for the real chip.
Standard library only.
"""
import atexit
import hashlib
import hmac
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.request

MNEMONIC = (
    "glory promote mansion idle axis finger extra february uncover one trip resource "
    "lawn turtle enact monster seven myth punch hobby comfort wild raise skin"
)
APDU_PORT, API_PORT = 9997, 5002
CLA = 0xE0
INS_VERSION, INS_KEY, INS_CREATE, INS_LEAF, INS_FIRST = 0x01, 0x10, 0x11, 0x12, 0x13
INS_START, INS_FINISH, INS_READ = 0x20, 0x21, 0x22
SW = {
    0x9000: "OK", 0x6901: "BUSY", 0x6985: "DENY", 0x6986: "BAD_STATE", 0x6A80: "NOT_ACCEPTED",
    0x6A84: "OUT_OF_BOUND", 0x6A88: "NO_KEY", 0x6A89: "NO_START", 0x6A8A: "RECORD_LOST",
    0x6A8B: "EXHAUSTED", 0x6A8C: "NOT_RESERVED", 0x6A8D: "OTHER_SALT", 0x6A8E: "BAD_LEAF",
    0x6A8F: "NOT_APPROVED", 0x6A90: "NO_EXPIRY", 0x6A91: "OTHER_SCHEME", 0x6A92: "LAST_LEAF",
    0x6A93: "BLIND_OFF",
    0x6700: "BAD_LEN", 0x6A86: "BAD_DATA", 0x6B00: "BAD_P1",
}
MODE_VOTE = 2
SCHEMES = {
    # name: (id on the device, n, P length, salt length, max trials, name on screen)
    "bs03": (0, 23, 18, 21, 4096, "Blueshift 0.3"),
    "bs04": (1, 32, 18, 25, 1 << 25, "Blueshift 0.4"),
    "anza03": (2, 23, 18, 21, 4096, "Anza draft"),
}
LEAVES = 256
XMSS_BRANCH = 0x584D5353

checks = 0


def check(ok, what):
    global checks
    checks += 1
    if not ok:
        raise SystemExit(f"FAIL: {what}")


def be32(v):
    return struct.pack(">I", v)


# ---- what the device should derive, computed apart from it ---------------


def device_secret(scheme_id, account, tree):
    seed = hashlib.pbkdf2_hmac("sha512", MNEMONIC.encode(), b"mnemonic", 2048, 64)
    node = hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()
    for index in (44, 501, account, XMSS_BRANCH):
        node = hmac.new(
            node[32:], b"\x00" + node[:32] + be32(index | 0x80000000), hashlib.sha512
        ).digest()
    return hashlib.sha256(
        b"xmss-signer/seed/v1" + node[:32] + bytes([scheme_id]) + be32(tree)
    ).digest()


# ---- a Squads vote, as Vector hashes its transaction -----------------------
#
# Written apart from core/squads_vote.c, and in another way: the whole
# instructions sysvar is built, then what the digest leaves out is cut from
# it. main() checks it against the answers of Vector's SDK before it is used
# to judge the device.

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58(raw):
    n, text = int.from_bytes(raw, "big"), ""
    while n:
        n, digit = divmod(n, 58)
        text = B58[digit] + text
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + text


def address(text):
    n = 0
    for char in text:
        n = n * 58 + B58.index(char)
    return n.to_bytes(32, "big")


VECTOR = address("vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV")
XMSS_VERIFIER = address("xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt")
SQUADS = address("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf")
INSTRUCTIONS_SYSVAR = address("Sysvar1nstructions1111111111111111111111111")
VOTE_SIGNATURE_LEN = 1037
NEVER = (1 << 64) - 1


class Vote:
    def __init__(self, member, nonce, multisig, index, bump, reject, valid_until):
        self.member, self.nonce, self.multisig = member, nonce, multisig
        self.index, self.bump, self.reject, self.valid_until = index, bump, reject, valid_until

    def wire(self):
        """As a host sends it to the device."""
        return (self.member + self.nonce + self.multisig + struct.pack(">Q", self.index)
                + bytes([self.bump, self.reject]) + struct.pack(">Q", self.valid_until))

    def but(self, **changes):
        """The same vote with something else in it."""
        other = Vote(self.member, self.nonce, self.multisig, self.index, self.bump, self.reject,
                     self.valid_until)
        other.__dict__.update(changes)
        return other

    def proposal(self):
        """Squads' address for the proposal of transaction `index`."""
        return hashlib.sha256(
            b"multisig" + self.multisig + b"transaction" + struct.pack("<Q", self.index)
            + b"proposal" + bytes([self.bump]) + SQUADS + b"ProgramDerivedAddress"
        ).digest()

    def digest(self, leaf):
        """Vector's digest of the transaction that casts it with a signature at `leaf`."""
        def instruction(accounts, program, data):
            metas = b"".join(bytes([flags]) + key for flags, key in accounts)
            return struct.pack("<H", len(accounts)) + metas + program + struct.pack("<H", len(data)) + data

        writable = 2
        name = "proposal_reject" if self.reject else "proposal_approve"
        vote = hashlib.sha256(b"global:" + name.encode()).digest()[:8] + b"\0"  # no memo
        # One update, of the whole state: the lowest leaf that may sign next.
        head = bytes([1]) + struct.pack("<HHI", 0, 4, leaf + 1)
        verify = instruction([(writable, self.member), (0, bytes(32))], XMSS_VERIFIER,
                             head + bytes(VOTE_SIGNATURE_LEN))
        advance = instruction([(writable, self.member), (0, INSTRUCTIONS_SYSVAR)], VECTOR,
                              bytes([0]) + struct.pack("<Q", self.valid_until))
        passthrough = instruction(
            [(0, INSTRUCTIONS_SYSVAR), (writable, self.member), (0, SQUADS), (0, self.multisig),
             (writable, self.member), (writable, self.proposal())],
            VECTOR,
            # Passthrough, one signer, as its vector account, one instruction:
            # three accounts, one signs, the second; then its data.
            bytes([1, 1, 0, 1, 3, 1, 1]) + struct.pack("<H", len(vote)) + vote,
        )
        instructions = [verify, advance, passthrough]
        starts, at = [], 2 + 2 * len(instructions)
        for one in instructions:
            starts.append(at)
            at += len(one)
        sysvar = (struct.pack("<H", len(instructions)) + b"".join(struct.pack("<H", s) for s in starts)
                  + b"".join(instructions) + struct.pack("<H", 1))  # the Advance is the one running
        # Not hashed: the Verify's second address, which is the digest, and its signature.
        digest_at = starts[0] + 2 + 33 + 1
        signature_at = starts[1] - VOTE_SIGNATURE_LEN
        hashed = sysvar[:digest_at] + sysvar[digest_at + 32 : signature_at] + sysvar[starts[1] :]
        return hashlib.sha256(hashlib.sha256(hashed).digest() + self.nonce).digest()

    def signed(self, leaf):
        """What the XMSS key signs."""
        return hashlib.sha256(b"vector:" + self.digest(leaf)).digest()


def check_vote_model(cases, quiet=False):
    """The model above gives what Vector's SDK gave."""
    votes = 0
    with open(cases, encoding="ascii") as lines:
        for line in lines:
            words = line.split()
            if words[0] == "base58":
                check(base58(bytes.fromhex(words[1])) == words[2], f"base58 of {words[1]}")
                check(address(words[2]) == bytes.fromhex(words[1]), f"the address {words[2]}")
                continue
            member, nonce, multisig = (bytes.fromhex(w) for w in words[1:4])
            index, bump, reject, valid_until, leaf = (int(w) for w in words[4:9])
            vote = Vote(member, nonce, multisig, index, bump, reject, valid_until)
            check(vote.proposal().hex() == words[9], f"the model's proposal, case {votes}")
            check(vote.digest(leaf).hex() == words[10], f"the model's digest, case {votes}")
            check(vote.signed(leaf).hex() == words[11], f"the model's message, case {votes}")
            check(base58(multisig) == words[12], f"the model's base58, case {votes}")
            votes += 1
    check(votes >= 16, "too few cases to trust the model")
    if not quiet:
        print(f"the vote model gives the digests of Vector's SDK ({votes} cases)")


# ---- the emulator ---------------------------------------------------------


class Emulator:
    def __init__(self, elf, work, load_flash):
        self.work = work
        args = [
            "speculos", "--model", "nanosp", "--display", "headless",
            "--apdu-port", str(APDU_PORT), "--api-port", str(API_PORT),
            "--seed", MNEMONIC, "--save-nvram", "--stack-guard",
        ]
        if load_flash:
            args.append("--load-nvram")
        self.log = open(os.path.join(work, "speculos.log"), "a")
        self.proc = subprocess.Popen(
            args + [elf], cwd=work, stdout=self.log, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        atexit.register(self.kill)
        self.sock = None
        deadline = time.time() + 40
        while time.time() < deadline:
            try:
                self.sock = socket.create_connection(("127.0.0.1", APDU_PORT), timeout=1)
                break
            except OSError:
                if self.proc.poll() is not None:
                    raise SystemExit("the emulator stopped at once: see speculos.log")
                time.sleep(0.3)
        if self.sock is None:
            raise SystemExit("the emulator did not open its port")
        self.wait_text("is ready")

    def kill(self):
        """Whatever happens, no emulator of ours outlives the test."""
        if self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGTERM)
            self.proc.wait(timeout=20)

    def stop(self):
        if self.sock:
            self.sock.close()
        self.kill()
        self.log.close()
        time.sleep(0.5)

    # commands
    def send(self, ins, data=b"", p1=0):
        apdu = bytes([CLA, ins, p1, 0, len(data)]) + data
        self.sock.sendall(struct.pack(">I", len(apdu)) + apdu)

    def _read(self, n):
        buf = b""
        while len(buf) < n:
            part = self.sock.recv(n - len(buf))
            if not part:
                raise SystemExit("the emulator closed the connection")
            buf += part
        return buf

    def recv(self, patience=120):
        self.sock.settimeout(patience)
        try:
            (n,) = struct.unpack(">I", self._read(4))
            data = self._read(n)
            (sw,) = struct.unpack(">H", self._read(2))
        except socket.timeout:
            raise SystemExit(f"FAIL: no answer; the screen shows {self.screen()}")
        return data, SW.get(sw, hex(sw))

    def call(self, ins, data=b"", p1=0):
        """A command that asks nothing on screen: its answer comes at once."""
        self.send(ins, data, p1)
        return self.recv(patience=20)

    # screen and buttons
    def _api(self, path, body=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{API_PORT}{path}",
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read() or b"{}")

    def screen(self):
        events = self._api("/events?currentscreenonly=true").get("events", [])
        return [e["text"] for e in events]

    def press(self, button):
        self._api(f"/button/{button}", {"action": "press-and-release"})
        time.sleep(0.15)

    def wait_text(self, text):
        deadline = time.time() + 30
        lines = None
        while time.time() < deadline:
            try:
                lines = self.screen()
            except OSError:  # the emulator's own server is not up yet
                lines = None
            if lines and any(text in line for line in lines):
                return
            time.sleep(0.1)
        raise SystemExit(f"the screen never showed {text!r}: {lines}")

    def blind(self, turn=None):
        """The app's setting, as its menu says it: whether it signs what the
        screen cannot explain. `turn` sets it first, with both buttons."""
        def setting():
            deadline = time.time() + 10
            while True:
                lines = self.screen()
                if lines[:1] == ["Blind signing"] or time.time() > deadline:
                    return lines
                time.sleep(0.1)

        self.wait_text("is ready")
        self.press("right")
        self.press("right")
        lines = setting()
        check(lines in (["Blind signing", "Enabled"], ["Blind signing", "Disabled"]),
              f"the menu does not show the setting: {lines}")
        on = lines[1] == "Enabled"
        if turn is not None and turn != on:
            self.press("both")
            time.sleep(0.3)
            lines = setting()
            on = not on
            check(lines == ["Blind signing", "Enabled" if on else "Disabled"],
                  f"both buttons did not turn the setting over: {lines}")
        self.press("left")
        self.press("left")
        self.wait_text("is ready")
        return on

    def answer(self, first_text, approve=True, yes="Approve", no="Reject"):
        """Walk the question on screen to its end and answer it. Returns every
        screen passed on the way."""
        self.wait_text(first_text)
        screens = [self.screen()]
        goal = yes if approve else no
        for _ in range(40):
            if goal in screens[-1]:
                self.press("both")
                return screens
            self.press("right")
            screens.append(self.screen())
        raise SystemExit(f"no {goal} on screen: {screens}")


def shown(screens, title):
    """What the screens under `title` showed, pages joined."""
    text = ""
    for lines in screens:
        if lines and lines[0].startswith(title):
            text += "".join(lines[1:])
    return text


# ---- the tools ------------------------------------------------------------


class Tools:
    def __init__(self, directory):
        self.dir = directory

    def run(self, tool, *args, ok=(0,)):
        r = subprocess.run(
            [os.path.join(self.dir, tool), *map(str, args)], capture_output=True, text=True
        )
        if r.returncode not in ok:
            raise SystemExit(f"{tool} {args[0]} failed: {r.stdout} {r.stderr}")
        return r.returncode, r.stdout.strip()

    def search(self, scheme, param, leaf, msg, r0, start=0):
        _, out = self.run("xmsstool", "search", scheme, param.hex(), leaf, msg.hex(), r0.hex(), start)
        c, tried = out.split()
        return int(c), int(tried)

    def verify(self, scheme, pk, msg, sig):
        code, out = self.run("xmsstool", "verify", scheme, pk.hex(), msg.hex(), sig.hex(), ok=(0, 1))
        return out if code == 0 else None

    def ref_verify(self, scheme, pk, msg, sig):
        code, out = self.run("refgen", "verify", scheme, pk.hex(), msg.hex(), sig.hex(), ok=(0, 1))
        return out if code == 0 else None


# ---- one scheme -----------------------------------------------------------


def key_status(emu, n, plen):
    data, sw = emu.call(INS_KEY)
    check(sw == "OK", f"KEY answered {sw}")
    if data[0] == 0:
        return None
    return {
        "scheme": data[1],
        "account": struct.unpack(">I", data[2:6])[0],
        "tree": struct.unpack(">I", data[6:10])[0],
        "record": data[10],
        "next": struct.unpack(">I", data[11:15])[0],
        "status": data[15],
        "pk": data[16 : 16 + n + plen],
    }


def sign(emu, tools, name, pk, msg, mode=0, expect_leaf=None, seen=None):
    """START on screen, the host's search, FINISH, READ. Returns leaf, c, signature.
    `seen`, a list, receives every screen the question showed."""
    _, n, plen, salt_len, _, _ = SCHEMES[name]
    param = pk[n:]
    emu.send(INS_START, msg, p1=mode)
    screens = emu.answer("Sign with")
    if seen is not None:
        seen.extend(screens)
    check(shown(screens, "Vector digest" if mode else "Message") == msg.hex(),
          "the screen did not show the message being signed")
    data, sw = emu.recv()
    check(sw == "OK" and len(data) == 4 + salt_len, f"START answered {sw}")
    leaf, r0 = struct.unpack(">I", data[:4])[0], data[4:]
    check(shown(screens, "Leaf") == f"{leaf} of {LEAVES}", "the screen did not show the leaf taken")
    if expect_leaf is not None:
        check(leaf == expect_leaf, f"leaf {leaf}, expected {expect_leaf}")
    signed = hashlib.sha256(b"vector:" + msg).digest() if mode else msg
    c, tried = tools.search(name, param, leaf, signed, r0)
    sig = finish(emu, c)
    return leaf, c, r0, sig, signed, tried


def finish(emu, c):
    data, sw = emu.call(INS_FINISH, be32(c))
    check(sw == "OK", f"FINISH answered {sw}")
    (total,) = struct.unpack(">H", data)
    sig = b""
    k = 0
    while len(sig) < total:
        part, sw = emu.call(INS_READ, p1=k)
        check(sw == "OK" and part, f"READ {k} answered {sw}")
        sig += part
        k += 1
    check(len(sig) == total, "signature length")
    return sig


def answer_vote(emu, approve=True):
    """A vote's question ends with its own two answers: "Approve" and
    "Reject" are what the vote itself may say."""
    return emu.answer("Review", approve=approve, yes="Sign vote", no="Cancel")


def vote_shown(screens, vote, leaf):
    """Whether the screens said this vote, and nothing else. A long value
    wraps where it has a space, and the space is then not on screen."""
    def said(title):
        return shown(screens, title).replace(" ", "")

    return (
        said("Vote") == ("Reject" if vote.reject else "Approve")
        and said("Multisig") == base58(vote.multisig)
        and said("Transaction") == f"#{vote.index}"
        and said("Valid until") == f"slot{vote.valid_until}"
        and said("Leaf") == f"{leaf}of{LEAVES}"
    )


def sign_vote(emu, tools, name, pk, vote, expect_leaf, seen=None):
    """START as a vote on screen, the host's search, FINISH, READ."""
    _, n, plen, salt_len, _, _ = SCHEMES[name]
    emu.send(INS_START, vote.wire(), p1=MODE_VOTE)
    screens = answer_vote(emu)
    if seen is not None:
        seen.extend(screens)
    data, sw = emu.recv()
    check(sw == "OK" and len(data) == 4 + salt_len, f"START of a vote answered {sw}")
    leaf, r0 = struct.unpack(">I", data[:4])[0], data[4:]
    check(leaf == expect_leaf, f"vote at leaf {leaf}, expected {expect_leaf}")
    check(vote_shown(screens, vote, leaf), f"the screen did not show the vote being signed: {screens}")
    signed = vote.signed(leaf)
    c, _ = tools.search(name, pk[n:], leaf, signed, r0)
    return leaf, c, r0, finish(emu, c), signed


def run_votes(emu, tools, name, pk, ref_valid, ref_sign, source):
    """Squads votes, from the key's next leaf on: three leaves are spent."""
    _, n, plen, _, _, _ = SCHEMES[name]
    first = key_status(emu, n, plen)["next"]
    tag = lambda what: hashlib.sha256(b"emu vote " + what + name.encode()).digest()  # noqa: E731
    vote = Vote(tag(b"member"), tag(b"nonce"), tag(b"multisig"), 7, 254, 0, 483_167_395)

    if name != "bs03":
        # The transaction names the verifier of one scheme.
        answer, sw = emu.call(INS_START, vote.wire(), p1=MODE_VOTE)
        check(sw == "OTHER_SCHEME" and not answer, f"a vote with a {name} key answered {sw}")
        check(key_status(emu, n, plen)["next"] == first, "a vote refused for its scheme spent a leaf")
        print("   a Squads vote is refused: the transaction names another scheme's verifier")
        return

    # A vote is read on the screen: it needs no blind signing.
    check(not emu.blind(turn=False), "blind signing did not turn off")

    # What is not a vote the device signs: nothing is asked, nothing is spent.
    for what, data, want in (
        ("a short vote", vote.wire()[:-1], "BAD_LEN"),
        ("a long vote", vote.wire() + b"\0", "BAD_LEN"),
        ("a vote that is neither", vote.but(reject=2).wire(), "BAD_DATA"),
        ("a vote that never expires", vote.but(valid_until=NEVER).wire(), "NO_EXPIRY"),
    ):
        answer, sw = emu.call(INS_START, data, p1=MODE_VOTE)
        check(sw == want and not answer, f"{what} answered {sw}")
    _, sw = emu.call(INS_START, bytes(32), p1=3)
    check(sw == "BAD_P1", f"a fourth way to sign answered {sw}")
    check(key_status(emu, n, plen)["next"] == first, "a refused vote spent a leaf")

    # Refused on screen: nothing spent, nothing to finish.
    emu.send(INS_START, vote.wire(), p1=MODE_VOTE)
    screens = answer_vote(emu, approve=False)
    check(vote_shown(screens, vote, first), f"the screen of a vote to refuse: {screens}")
    _, sw = emu.recv()
    check(sw == "DENY", f"a vote refused on screen answered {sw}")
    check(key_status(emu, n, plen)["next"] == first, "a vote refused on screen spent a leaf")
    _, sw = emu.call(INS_FINISH, be32(0))
    check(sw == "NOT_APPROVED", f"FINISH after a refused vote answered {sw}")

    # An approval.
    leaf, c, r0, sig, signed = sign_vote(emu, tools, name, pk, vote, first)
    valid = f"valid at leaf {leaf}"
    check(tools.verify(name, pk, signed, sig) == valid, "the C verifier refuses the vote's signature")
    check(ref_valid(signed, sig, leaf), f"{source} refuses the vote's signature")
    check(sig.hex() == ref_sign(signed, sig, leaf), f"not the signature {source} makes for the vote")
    # It is this vote's and no other's: anything else on screen is another message.
    others = {
        "a rejection": vote.but(reject=1),
        "the next transaction": vote.but(index=vote.index + 1),
        "another multisig": vote.but(multisig=tag(b"another multisig")),
        "a later last slot": vote.but(valid_until=vote.valid_until + 1),
        "another member": vote.but(member=tag(b"another member")),
        "another nonce": vote.but(nonce=tag(b"another nonce")),
        "another bump": vote.but(bump=vote.bump - 1),
    }
    for what, other in others.items():
        check(tools.verify(name, pk, other.signed(leaf), sig) is None,
              f"the vote's signature holds for {what}")
    check(tools.verify(name, pk, vote.digest(leaf), sig) is None,
          "the vote's signature holds for the bare digest")

    # The same vote again: its leaf, its salt base, its signature.
    again = sign_vote(emu, tools, name, pk, vote, first)
    check(again == (leaf, c, r0, sig, signed), "the same vote gave another answer")

    # A rejection of another transaction takes the next leaf.
    reject = vote.but(reject=1, index=8)
    leaf2, _, _, sig2, signed2 = sign_vote(emu, tools, name, pk, reject, first + 1)
    check(tools.verify(name, pk, signed2, sig2) == f"valid at leaf {leaf2}", "the rejection's signature")
    check(ref_valid(signed2, sig2, leaf2), f"{source} refuses the rejection's signature")
    check(tools.verify(name, pk, vote.but(index=8).signed(leaf2), sig2) is None,
          "a rejection's signature holds for an approval")
    # The first vote asked after another: it is a new message, at a new leaf.
    emu.send(INS_START, vote.wire(), p1=MODE_VOTE)
    screens = answer_vote(emu, approve=False)
    check(vote_shown(screens, vote, first + 2), "a vote asked again later shows its old leaf")
    _, sw = emu.recv()
    check(sw == "DENY", "the vote asked again, refused")

    # The largest numbers, and an address made of zeros.
    wide = Vote(tag(b"member"), tag(b"nonce 2"), bytes(32), NEVER, 0, 1, NEVER - 1)
    leaf3, _, _, sig3, signed3 = sign_vote(emu, tools, name, pk, wide, first + 2)
    check(tools.verify(name, pk, signed3, sig3) == f"valid at leaf {leaf3}", "the widest vote's signature")
    check(key_status(emu, n, plen)["next"] == first + 3, "three votes did not take three leaves")
    _, sw = emu.call(INS_START, tag(b"blind"), p1=1)
    check(sw == "BLIND_OFF", f"the votes were signed with blind signing on: {sw}")
    check(emu.blind(turn=True), "blind signing did not turn back on")
    print(f"   Squads votes signed at leaves {first} to {first + 2}: the screen says the vote, the "
          "multisig, the transaction and the last slot; the signature is the one of Vector's digest "
          "for that vote and of no other; blind signing was off")


def run_scheme(elf, tools, work, name, first_run):
    scheme_id, n, plen, salt_len, max_trials, on_screen = SCHEMES[name]
    account, tree = 3, 1
    secret = device_secret(scheme_id, account, tree)
    blueshift = name in ("bs03", "bs04")
    print(f"== {name}")

    emu = Emulator(elf, work, load_flash=not first_run)
    try:
        data, sw = emu.call(INS_VERSION)
        check(sw == "OK" and len(data) == 3, "VERSION")
        if first_run:
            check(key_status(emu, n, plen) is None, "a new install holds a key")
            _, sw = emu.call(INS_START, bytes(32))
            check(sw == "NO_KEY", f"START without a key answered {sw}")

        # A refusal on screen creates nothing.
        emu.send(INS_CREATE, bytes([scheme_id]) + be32(account) + be32(tree))
        emu.answer("Create", approve=False)
        _, sw = emu.recv()
        check(sw == "DENY", f"a refused creation answered {sw}")
        _, sw = emu.call(INS_LEAF)
        check(sw == "BAD_STATE", f"LEAF after a refusal answered {sw}")

        # Create the key.
        emu.send(INS_CREATE, bytes([scheme_id]) + be32(account) + be32(tree))
        screens = emu.answer("Create")
        check(shown(screens, "Scheme") == on_screen, f"scheme on screen: {screens}")
        check(shown(screens, "Account") == f"{account}, tree {tree}", f"account on screen: {screens}")
        param, sw = emu.recv()
        check(sw == "OK" and len(param) == plen, f"CREATE answered {sw}")
        check(key_status(emu, n, plen) is None, "the key reads as ready before its tree is whole")
        started = time.time()
        root = None
        for i in range(LEAVES):
            data, sw = emu.call(INS_LEAF)
            check(sw == "OK" and struct.unpack(">I", data[:4])[0] == i + 1, f"LEAF {i} answered {sw}")
            if i == LEAVES - 1:
                check(len(data) == 4 + 2 * n, "the last leaf brings the root")
                root = data[4 + n :]
            else:
                check(len(data) == 4 + n, "a leaf")
        pk = root + param
        print(f"   key created in {time.time() - started:.1f} s (emulator time)")
        _, sw = emu.call(INS_LEAF)
        check(sw == "BAD_STATE", "LEAF after the last one")

        # It is the key of the device seed, built apart from the device.
        if blueshift:
            _, want = tools.run("refgen", "pk", name, secret.hex())
            source = "Blueshift's crate"
        else:
            want_param = hashlib.sha256(b"xmss-signer/param/v1" + secret).digest()[:plen]
            check(param == want_param, "the parameter is not the one the seed gives")
            _, want = tools.run("refgen", "pk", name, secret[:n].hex(), want_param.hex())
            source = "Anza's crate"
        check(pk.hex() == want, f"public key differs from {source}'s: {pk.hex()} / {want}")
        print(f"   public key equals the one {source} builds from the device seed")

        def ref_valid(msg, sig, leaf):
            """The scheme's own verifier takes the signature."""
            want = f"valid at leaf {leaf}" if blueshift else "valid"
            return tools.ref_verify(name, pk, msg, sig) == want

        def ref_sign(msg, sig, leaf):
            """The signature the scheme's own signer makes: Blueshift's with the
            salt of ours, Anza's with the salt it derives itself."""
            if blueshift:
                salt = sig[4 : 4 + salt_len]
                return tools.run("refgen", "sign", name, secret.hex(), leaf, msg.hex(), salt.hex())[1]
            return tools.run("refgen", "sign", name, secret[:n].hex(), param.hex(), leaf, msg.hex())[1]

        st = key_status(emu, n, plen)
        check(st and st["pk"] == pk and st["scheme"] == scheme_id and st["account"] == account
              and st["tree"] == tree, "KEY does not describe the key")
        check(st["record"] != 0, "a key just created already has a start")

        # No start, no signature, and nothing asked on screen.
        _, sw = emu.call(INS_START, bytes(32))
        check(sw in ("NO_START", "RECORD_LOST"), f"START before FIRST answered {sw}")
        _, sw = emu.call(INS_FINISH, be32(0))
        check(sw in ("NO_START", "RECORD_LOST"), f"FINISH before FIRST answered {sw}")

        emu.send(INS_FIRST, be32(0))
        screens = emu.answer("Set the", approve=False)
        _, sw = emu.recv()
        check(sw == "DENY", "a refused FIRST")
        _, sw = emu.call(INS_START, bytes(32))
        check(sw in ("NO_START", "RECORD_LOST"), "a refused FIRST set a start")
        emu.send(INS_FIRST, be32(0))
        screens = emu.answer("Set the")
        check(shown(screens, "First leaf") == f"0 of {LEAVES}", f"first leaf on screen: {screens}")
        data, sw = emu.recv()
        check(sw == "OK" and data == be32(0), f"FIRST answered {sw}")

        # FINISH with nothing reserved.
        _, sw = emu.call(INS_FINISH, be32(0))
        check(sw in ("NOT_RESERVED", "NOT_APPROVED"), f"FINISH with nothing reserved answered {sw}")

        # Blind signing: off on a new install. Until the menu turns it on,
        # 32 bytes the screen cannot explain are refused, and nothing is asked.
        if first_run:
            check(not emu.blind(), "a new install signs blind")
        else:
            check(emu.blind(), "the setting did not survive a restart and a new key")
            check(not emu.blind(turn=False), "blind signing did not turn off")
        probe = hashlib.sha256(b"emu blind " + name.encode()).digest()
        for mode in (0, 1):
            answer, sw = emu.call(INS_START, probe, p1=mode)
            check(sw == "BLIND_OFF" and not answer,
                  f"with blind signing off, START P1={mode} answered {sw}")
        check(key_status(emu, n, plen)["next"] == 0, "a START refused for the setting spent a leaf")
        _, sw = emu.call(INS_FINISH, be32(0))
        check(sw in ("NOT_RESERVED", "NOT_APPROVED"), f"FINISH after such a refusal answered {sw}")
        check(emu.blind(turn=True), "blind signing did not turn on")
        print("   blind signing is off until the app's menu turns it on: before, a message and a "
              "Vector digest are refused and nothing is asked")

        # A first signature.
        m1 = hashlib.sha256(b"emu message 1 " + name.encode()).digest()
        leaf, c, r0, sig, signed, tried = sign(emu, tools, name, pk, m1, expect_leaf=0)
        check(tools.verify(name, pk, signed, sig) == "valid at leaf 0", "the C verifier refuses it")
        check(ref_valid(signed, sig, 0), f"{source} refuses it")
        check(sig.hex() == ref_sign(signed, sig, 0), f"not the signature {source} makes")
        print(f"   signature at leaf 0 ({len(sig)} bytes, salt found after {tried} tries): "
              f"verifies with {source}, and equals its own signature byte for byte")

        # The same counter again: the same signature. Another: refused.
        check(finish(emu, c) == sig, "the same counter gave another signature")
        c2, _ = tools.search(name, param, leaf, signed, r0, c + 1)
        _, sw = emu.call(INS_FINISH, be32(c2))
        check(sw == "OTHER_SALT", f"a second accepted salt answered {sw}")
        _, sw = emu.call(INS_READ)
        check(sw == "BAD_STATE", "a refused FINISH left a signature to read")
        bad = c + 1 if c + 1 != c2 else c + 2
        _, sw = emu.call(INS_FINISH, be32(bad))
        check(sw == "NOT_ACCEPTED", f"a salt that is not accepted answered {sw}")
        _, sw = emu.call(INS_FINISH, be32(max_trials))
        check(sw == "OUT_OF_BOUND", f"a counter out of bound answered {sw}")
        check(finish(emu, c) == sig, "the signature changed after the refusals")
        print("   same counter: same signature; second salt, bad salt, counter out of bound: refused")

        # The same message again: the same leaf, the same salt base.
        leaf_again, c_again, r0_again, sig_again, _, _ = sign(emu, tools, name, pk, m1, expect_leaf=0)
        check((c_again, r0_again, sig_again) == (c, r0, sig), "the same message gave another answer")

        # A refusal on screen spends no leaf.
        m2 = hashlib.sha256(b"emu digest 2 " + name.encode()).digest()
        # While a question is on screen, nothing else is served. The SDK
        # refuses such a command itself (0x6901) before the app sees it; the
        # app has the same rule of its own (0x6986).
        emu.send(INS_START, m2, p1=1)
        emu.wait_text("Sign with")
        for ins, data in ((INS_KEY, b""), (INS_FINISH, be32(c)), (INS_START, m1), (INS_FIRST, be32(9))):
            answer, sw = emu.call(ins, data)
            check(sw in ("BUSY", "BAD_STATE") and not answer,
                  f"a command sent during a question answered {sw}")
        emu.answer("Sign with", approve=False)
        _, sw = emu.recv()
        check(sw == "DENY", "a refused START")
        check(key_status(emu, n, plen)["next"] == 1, "a refusal on screen spent a leaf")
        _, sw = emu.call(INS_FINISH, be32(c))
        check(sw == "NOT_APPROVED", f"FINISH after a refusal answered {sw}")

        # A Vector digest: what is signed is SHA-256("vector:" || digest).
        leaf, c_v, _, sig_v, signed_v, _ = sign(emu, tools, name, pk, m2, mode=1, expect_leaf=1)
        check(signed_v != m2 and tools.verify(name, pk, signed_v, sig_v) == "valid at leaf 1",
              "the Vector signature")
        check(tools.verify(name, pk, m2, sig_v) is None, "a Vector signature holds for the bare digest")
        check(ref_valid(signed_v, sig_v, 1), f"{source} refuses the Vector signature")
        check(not ref_valid(m2, sig_v, 1), f"{source} takes a Vector signature for the bare digest")
        check(sig_v.hex() == ref_sign(signed_v, sig_v, 1), f"not the Vector signature {source} makes")
        print("   Vector digest signed at leaf 1; a refusal on screen spent no leaf")

        run_votes(emu, tools, name, pk, ref_valid, ref_sign, source)

        # The start moves up, never down.
        emu.send(INS_FIRST, be32(200))
        screens = emu.answer("Set the")
        check(shown(screens, "First leaf") == f"200 of {LEAVES}", "first leaf 200 on screen")
        data, sw = emu.recv()
        check(sw == "OK" and data == be32(200), "FIRST 200")
        check(key_status(emu, n, plen)["next"] == 200, "the start did not move to 200")
        _, sw = emu.call(INS_FINISH, be32(c_v))
        check(sw in ("NOT_RESERVED", "NOT_APPROVED"), "leaf 1 still signs after the start moved")
        # A start below where the key stands: no question, the answer says 200.
        data, sw = emu.call(INS_FIRST, be32(7))
        check(sw == "OK" and data == be32(200), f"a start below answered {sw} {data.hex()}")
        check(key_status(emu, n, plen)["next"] == 200, "the start moved down")
        emu.send(INS_FIRST, be32(LEAVES + 1))
        _, sw = emu.recv()
        check(sw == "BAD_LEAF", "a start outside the tree")

        m3 = hashlib.sha256(b"emu message 3 " + name.encode()).digest()
        leaf, c3, r0_3, sig3, _, _ = sign(emu, tools, name, pk, m3, expect_leaf=200)
        check(tools.verify(name, pk, m3, sig3) == "valid at leaf 200", "the signature at leaf 200")
        check(ref_valid(m3, sig3, 200), f"{source} refuses the signature at leaf 200")
        check(sig3.hex() == ref_sign(m3, sig3, 200), f"not the signature {source} makes at leaf 200")
        print("   start moved to 200 and stays there; signature at leaf 200 verifies")
    finally:
        emu.stop()

    # ---- after a restart: nothing forgotten, and the user is asked again ----
    emu = Emulator(elf, work, load_flash=True)
    try:
        st = key_status(emu, n, plen)
        check(st is not None and st["pk"] == pk, "the key did not survive a restart")
        check(st["record"] == 0 and st["next"] == 201 and st["status"] == 2,
              f"the record did not survive a restart: {st}")
        _, sw = emu.call(INS_FINISH, be32(c3))
        check(sw == "NOT_APPROVED", f"FINISH right after a restart answered {sw}")
        check(emu.blind(), "the setting did not survive a restart")
        leaf, c_r, r0_r, sig_r, _, _ = sign(emu, tools, name, pk, m3, expect_leaf=200)
        check((c_r, r0_r, sig_r) == (c3, r0_3, sig3), "after a restart the same message gave another answer")
        m4 = hashlib.sha256(b"emu message 4 " + name.encode()).digest()
        leaf, _, _, sig4, _, _ = sign(emu, tools, name, pk, m4, expect_leaf=201)
        check(tools.verify(name, pk, m4, sig4) == "valid at leaf 201", "the signature at leaf 201")
        if blueshift:
            ok = tools.ref_verify(name, pk, m4, sig4) == "valid at leaf 201"
        else:
            ok = tools.ref_verify(name, pk, m4, sig4) == "valid"
        check(ok, "the reference refuses the signature at leaf 201")
        print("   after a restart: key and record intact, user asked again, next leaf 201")

        # The end of the key.
        emu.send(INS_FIRST, be32(LEAVES - 1))
        emu.answer("Set the")
        _, sw = emu.recv()
        check(sw == "OK", "FIRST 255")
        if name == "bs03":
            # The last leaf is the key's way out of its account: no vote takes it.
            last = Vote(bytes(32), bytes(32), bytes(32), 1, 255, 0, 1)
            answer, sw = emu.call(INS_START, last.wire(), p1=MODE_VOTE)
            check(sw == "LAST_LEAF" and not answer, f"a vote at the last leaf answered {sw}")
            check(key_status(emu, n, plen)["next"] == LEAVES - 1, "a vote refused at the last leaf spent it")
        m5 = hashlib.sha256(b"emu message 5 " + name.encode()).digest()
        leaf, _, _, sig5, _, _ = sign(emu, tools, name, pk, m5, expect_leaf=LEAVES - 1)
        check(tools.verify(name, pk, m5, sig5) == f"valid at leaf {LEAVES - 1}", "the last leaf")
        if blueshift:
            ok = tools.ref_verify(name, pk, m5, sig5) == f"valid at leaf {LEAVES - 1}"
        else:
            ok = tools.ref_verify(name, pk, m5, sig5) == "valid"
        check(ok, "the reference refuses the signature at the last leaf")
        _, sw = emu.call(INS_START, m4)
        check(sw == "EXHAUSTED", f"START on a spent key answered {sw}")
        if name == "bs03":
            _, sw = emu.call(INS_START, last.wire(), p1=MODE_VOTE)
            check(sw == "EXHAUSTED", f"a vote on a spent key answered {sw}")
        print("   last leaf signed; after it the key refuses to start")
    finally:
        emu.stop()


def main():
    elf, tools_dir, work = sys.argv[1:4]
    names = sys.argv[4:] or ["bs04", "bs03", "anza03"]
    os.makedirs(work, exist_ok=True)
    for stale in os.listdir(work):
        os.remove(os.path.join(work, stale))
    tools = Tools(tools_dir)
    here = os.path.dirname(os.path.abspath(__file__))
    check_vote_model(os.path.join(here, "..", "test", "vote_cases.txt"))
    for i, name in enumerate(names):
        run_scheme(elf, tools, work, name, first_run=(i == 0))
    print(f"{checks} checks, 0 failures")


if __name__ == "__main__":
    main()
