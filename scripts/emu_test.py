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
    0x6A8F: "NOT_APPROVED",
}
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

    def answer(self, first_text, approve=True):
        """Walk the question on screen to its end and answer it. Returns every
        screen passed on the way."""
        self.wait_text(first_text)
        screens = [self.screen()]
        goal = "Approve" if approve else "Reject"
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
    for i, name in enumerate(names):
        run_scheme(elf, tools, work, name, first_run=(i == 0))
    print(f"{checks} checks, 0 failures")


if __name__ == "__main__":
    main()
