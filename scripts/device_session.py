#!/usr/bin/env python3
"""A session on a real device, over USB: create a key, sign, and time each step.

    device_session.py <tools dir> [--scheme bs03] [--tree 0] [--votes 2]
                      [--migrations 1] [--signatures 3] [--first N] [--replace]

The person at the device approves each question on its screen. Every
signature is checked with the C verifier and with the scheme's own crate.

With a Blueshift 0.3 key the session starts with Squads votes. For each one
it prints what the screens have to say. The person compares them with the
device, line by line, and signs or cancels. The signature must then be the
one of Vector's digest for that vote, computed here in code that is first
checked against the answers of Vector's SDK (test/vote_cases.txt).

After the votes comes a migration, read the same way. The device first works
out the public key of its next tree, which takes as long as creating a key.
The session then names an account, and the screens have to say that account
and that tree. No account moves: nothing here is sent to a chain.

The signatures after that are of 32 bytes that the screen can only show
in hex. The app refuses them until "Blind signing" is turned on in its menu:
the session says so and waits.

The device's seed is not known here, so the key cannot be derived a second
time on the host as the emulator test does: what is checked is that the
signatures verify under the public key the device gives.

A key with no first leaf is given the one --first says. Without it the run
stops, and the device has only been read. A key just created is the one
its seed always gives: it may have signed before, and only its owner knows.
--first 0 is for a key that never signed.

A device that holds another key keeps it, and the run stops, unless
--replace says to create the session's key in its place: the device keeps
one key and the record of one key.

Needs ledgerblue. Each signature spends a leaf of the key, for good.
"""
import argparse
import hashlib
import os
import statistics
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_test as model  # noqa: E402  (the vote as Vector hashes it; standard library only)

CLA = 0xE0
INS_VERSION, INS_KEY, INS_CREATE, INS_LEAF, INS_FIRST = 0x01, 0x10, 0x11, 0x12, 0x13
INS_NEXT = 0x14
INS_START, INS_FINISH, INS_READ = 0x20, 0x21, 0x22
MODE_VOTE, MODE_MIGRATE = 2, 3
SW_DENY, SW_BLIND_OFF = 0x6985, 0x6A93
SCHEMES = {
    # name: (id on the device, n, P length, salt length)
    "bs03": (0, 23, 18, 21),
    "bs04": (1, 32, 18, 25),
    "anza03": (2, 23, 18, 21),
}
LEAVES = 256


def be32(v):
    return struct.pack(">I", v)


class Usb:
    def __init__(self):
        from ledgerblue.comm import getDongle

        self.dongle = getDongle(False)

    def call(self, ins, data=b"", p1=0, patience=30):
        """The answer, the status word and the time it took."""
        from ledgerblue.commException import CommException

        apdu = bytes([CLA, ins, p1, 0, len(data)]) + data
        started = time.perf_counter()
        try:
            out, sw = bytes(self.dongle.exchange(apdu, timeout=patience)), 0x9000
        except CommException as e:
            out, sw = b"", e.sw
        return out, sw, time.perf_counter() - started


def tool(directory, name, *args, ok=(0,)):
    r = subprocess.run(
        [os.path.join(directory, name), *map(str, args)], capture_output=True, text=True
    )
    if r.returncode not in ok:
        raise SystemExit(f"{name} {args[0]} failed: {r.stdout} {r.stderr}")
    return r.returncode, r.stdout.strip()


def key_status(dev, n, plen):
    out, sw, _ = dev.call(INS_KEY)
    if sw != 0x9000:
        raise SystemExit(f"KEY answered {sw:#06x}: is the app open on the device?")
    # "No key" is one byte, and nothing after it: the late answer of another
    # command, which may start the same, is not one.
    if bytes(out) == b"\x00":
        return None
    if len(out) < 16 or out[0] != 1:
        raise SystemExit(f"KEY: not an answer of the app: {bytes(out).hex()}")
    return {
        "scheme": out[1],
        "account": struct.unpack(">I", out[2:6])[0],
        "tree": struct.unpack(">I", out[6:10])[0],
        "record": out[10],
        "next": struct.unpack(">I", out[11:15])[0],
        "status": out[15],
        "pk": out[16 : 16 + n + plen],
    }


def spread(times):
    ms = [1000 * t for t in times]
    return f"median {statistics.median(ms):.1f} ms, {min(ms):.1f} to {max(ms):.1f}"


class Timings:
    def __init__(self):
        self.searches, self.finishes, self.reads = [], [], []
        self.length = 0


def complete(dev, args, pk, n, leaf, r0, signed, timings):
    """The host's search, FINISH, READ, and both verifiers. Returns what the
    search tried."""
    started = time.perf_counter()
    _, found = tool(args.tools, "xmsstool", "search", args.scheme, pk[n:].hex(), leaf, signed.hex(), r0.hex(), 0)
    timings.searches.append(time.perf_counter() - started)
    c, tried = (int(x) for x in found.split())
    out, sw, took = dev.call(INS_FINISH, be32(c), patience=120)
    if sw != 0x9000:
        raise SystemExit(f"FINISH answered {sw:#06x}")
    timings.finishes.append(took)
    (total,) = struct.unpack(">H", out)
    sig, read_time, k = b"", 0.0, 0
    while len(sig) < total:
        part, sw, took = dev.call(INS_READ, p1=k)
        if sw != 0x9000 or not part:
            raise SystemExit(f"READ {k} answered {sw:#06x}")
        sig += part
        read_time += took
        k += 1
    timings.reads.append(read_time)
    timings.length = len(sig)
    _, ours = tool(args.tools, "xmsstool", "verify", args.scheme, pk.hex(), signed.hex(), sig.hex(), ok=(0, 1))
    code, theirs = tool(args.tools, "refgen", "verify", args.scheme, pk.hex(), signed.hex(), sig.hex(), ok=(0, 1))
    want = f"valid at leaf {leaf}" if args.scheme != "anza03" else "valid"
    if ours != f"valid at leaf {leaf}" or code != 0 or theirs != want:
        raise SystemExit(f"FAIL: the signature at leaf {leaf} does not verify: {ours} / {theirs}")
    print(f"   leaf {leaf}: {tried} salts tried in {timings.searches[-1]:.2f} s, "
          f"FINISH {1000 * timings.finishes[-1]:.0f} ms, READ {1000 * timings.reads[-1]:.0f} ms, "
          "verified by both", flush=True)


def votes(dev, args, pk, n, plen, timings):
    """Squads votes: the screens say the vote, and the signature is its digest's."""
    here = os.path.dirname(os.path.abspath(__file__))
    model.check_vote_model(os.path.join(here, "..", "test", "vote_cases.txt"), quiet=True)
    tag = lambda what: hashlib.sha256(b"device session " + what + pk).digest()  # noqa: E731
    for i in range(args.votes):
        st = key_status(dev, n, plen)
        if st["next"] + 1 >= LEAVES and st["status"] != 1:
            print("   no vote: the key's last leaf is not for a vote")
            return
        # A vote per leaf: a run cut short asks for the same one again and
        # gets the same leaf back.
        hint = st["next"] - 1 if st["status"] == 1 else st["next"]
        vote = model.Vote(tag(b"member"), tag(b"nonce" + be32(hint)), tag(b"multisig"),
                          hint + 1, 255, hint % 2, 400_000_000 + hint)
        print(f"vote {i + 1} of {args.votes}: the device has to show these screens, and nothing else", flush=True)
        for line in (
            "Review: Squads vote",
            f"Vote: {'Reject' if vote.reject else 'Approve'}",
            f"Multisig: {model.base58(vote.multisig)}",
            f"Transaction: #{vote.index}",
            f"Valid until: slot {vote.valid_until}",
            f"Leaf: {hint} of {LEAVES}",
        ):
            print(f"      {line}")
        print('   if they do, answer "Sign vote"; if not, "Cancel"', flush=True)
        out, sw, _ = dev.call(INS_START, vote.wire(), p1=MODE_VOTE, patience=300)
        if sw == SW_DENY:
            raise SystemExit("FAIL: cancelled on the device: what did the screens say?")
        if sw != 0x9000:
            raise SystemExit(f"START of a vote answered {sw:#06x}")
        leaf, r0 = struct.unpack(">I", out[:4])[0], out[4:]
        if leaf != hint:
            # The leaf before was reserved for something else than this vote.
            print(f"   the device took leaf {leaf}: its screen said \"Leaf: {leaf} of {LEAVES}\"")
        complete(dev, args, pk, n, leaf, r0, vote.signed(leaf), timings)


def migrations(dev, args, pk, n, plen, timings):
    """Migrations to the device's next key: the screens say the account and
    the tree, and the signature is the digest's of that move."""
    here = os.path.dirname(os.path.abspath(__file__))
    model.check_migration_model(os.path.join(here, "..", "test", "migrate_cases.txt"), quiet=True)
    tag = lambda what: hashlib.sha256(b"device session migration " + what + pk).digest()  # noqa: E731
    print(f"the next key: the device works out the public key of tree {args.tree + 1}, "
          "a leaf at a time", flush=True)
    started = time.perf_counter()
    out = b""
    for i in range(LEAVES):
        out, sw, _ = dev.call(INS_NEXT, p1=0 if i == 0 else 1, patience=60)
        if sw != 0x9000:
            raise SystemExit(f"NEXT {i} answered {sw:#06x}")
    new_key = out[4:]
    if len(new_key) != n + plen:
        raise SystemExit(f"the next key is {len(new_key)} bytes")
    print(f"   {new_key.hex()}  ({time.perf_counter() - started:.1f} s)", flush=True)
    for i in range(args.migrations):
        st = key_status(dev, n, plen)
        if st["next"] >= LEAVES and st["status"] != 1:
            print("   no migration: the key has no leaf left")
            return
        # A migration per leaf: a run cut short asks for the same one again
        # and gets the same leaf back.
        hint = st["next"] - 1 if st["status"] == 1 else st["next"]
        move = model.Migration(tag(b"account"), tag(b"nonce" + be32(hint)), tag(b"payer"),
                               400_000_000 + hint)
        print(f"migration {i + 1} of {args.migrations}: the device has to show these screens, "
              "and nothing else", flush=True)
        for line in (
            "Review: Key migration",
            f"Account: {model.base58(move.account)}",
            f"New key: This device, tree {args.tree + 1}",
            f"Valid until: slot {move.valid_until}",
            f"Leaf: {hint} of {LEAVES}{', the last' if hint == LEAVES - 1 else ''}",
        ):
            print(f"      {line}")
        print('   if they do, answer "Sign migration"; if not, "Cancel"', flush=True)
        out, sw, _ = dev.call(INS_START, move.wire(), p1=MODE_MIGRATE, patience=300)
        if sw == SW_DENY:
            raise SystemExit("FAIL: cancelled on the device: what did the screens say?")
        if sw != 0x9000:
            raise SystemExit(f"START of a migration answered {sw:#06x}")
        leaf, r0 = struct.unpack(">I", out[:4])[0], out[4:]
        if leaf != hint:
            # The leaf before was reserved for something else than this migration.
            print(f"   the device took leaf {leaf}: its screen said \"Leaf: {leaf} of {LEAVES}\"")
        complete(dev, args, pk, n, leaf, r0, move.signed(new_key, leaf), timings)


def no_first_leaf(which):
    """The session does not choose where a key starts: a leaf that signed once
    must not sign again, and only the key's owner knows which did."""
    raise SystemExit(f"{which} has no first leaf, and the session does not choose one: say "
                     "--first 0 for a key that has never signed, or --first N, above every "
                     "leaf it ever signed at")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tools")
    ap.add_argument("--scheme", default="bs03", choices=sorted(SCHEMES))
    ap.add_argument("--tree", type=int, default=0)
    ap.add_argument("--votes", type=int, default=2)
    ap.add_argument("--migrations", type=int, default=1)
    ap.add_argument("--signatures", type=int, default=3)
    ap.add_argument("--first", type=int)
    ap.add_argument("--replace", action="store_true")
    args = ap.parse_args()
    scheme_id, n, plen, salt_len = SCHEMES[args.scheme]

    dev = Usb()
    out, sw, _ = dev.call(INS_VERSION)
    if sw != 0x9000:
        raise SystemExit(f"VERSION answered {sw:#06x}: is the app open on the device?")
    print(f"app version {'.'.join(map(str, out))}")

    st = key_status(dev, n, plen)
    wanted = st is not None and (st["scheme"], st["account"], st["tree"]) == (scheme_id, 0, args.tree)
    if st is not None and not wanted:
        # The device keeps one key and one record: the key replaced, if it
        # comes back, has lost where it stood.
        name = {number: name for name, (number, *_) in SCHEMES.items()}.get(st["scheme"], st["scheme"])
        holds = f"the device holds a {name} key (account {st['account']}, tree {st['tree']})"
        if not args.replace:
            raise SystemExit(f"{holds}, not the one this session is for: it is not replaced "
                             "unless --replace says so")
        print(f"{holds}: the one created now replaces it", flush=True)
    if not wanted:
        # Checked before the minute a key takes: so far the device has only been read.
        if args.first is None:
            no_first_leaf("the key this session creates")
        print(f"creating a {args.scheme} key (account 0, tree {args.tree}): approve on the device", flush=True)
        _, sw, _ = dev.call(INS_CREATE, bytes([scheme_id]) + be32(0) + be32(args.tree), patience=300)
        if sw != 0x9000:
            raise SystemExit(f"CREATE answered {sw:#06x}")
        times = []
        started = time.perf_counter()
        for i in range(LEAVES):
            out, sw, took = dev.call(INS_LEAF, patience=120)
            if sw != 0x9000:
                raise SystemExit(f"LEAF {i} answered {sw:#06x}")
            times.append(took)
            if i % 32 == 31:
                print(f"   {i + 1} leaves, {time.perf_counter() - started:.0f} s", flush=True)
        print(f"key created in {time.perf_counter() - started:.1f} s")
        print(f"   a leaf: {spread(times[:-1])}; the last one, with the tree above: {1000 * times[-1]:.0f} ms")
        st = key_status(dev, n, plen)
        if st is None:
            raise SystemExit("the key is not ready after its last leaf")
    pk = st["pk"]
    print(f"public key {pk.hex()}")

    if st["record"] != 0:
        if args.first is None:
            no_first_leaf("this key")
        print(f"setting the first leaf to {args.first}: approve on the device", flush=True)
        _, sw, _ = dev.call(INS_FIRST, be32(args.first), patience=300)
        if sw != 0x9000:
            raise SystemExit(f"FIRST answered {sw:#06x}")
    elif args.first is not None:
        print(f"moving the first leaf to {args.first}: approve on the device if it asks", flush=True)
        _, sw, _ = dev.call(INS_FIRST, be32(args.first), patience=300)
        if sw != 0x9000:
            raise SystemExit(f"FIRST answered {sw:#06x}")

    timings = Timings()
    if args.votes and args.scheme == "bs03":
        votes(dev, args, pk, n, plen, timings)
    elif args.votes:
        print(f"no vote: a {args.scheme} key is not of the scheme Vector's XMSS verifier checks")
    if args.migrations and args.scheme == "bs03":
        migrations(dev, args, pk, n, plen, timings)

    for i in range(args.signatures):
        st = key_status(dev, n, plen)
        # A message per leaf: a run cut short asks for the same one again and
        # gets the same leaf back.
        leaf_hint = st["next"] - 1 if st["status"] == 1 else st["next"]
        msg = hashlib.sha256(b"device session" + pk + be32(leaf_hint)).digest()
        print(f"signature {i + 1} of {args.signatures}: approve {msg.hex()} on the device", flush=True)
        out, sw, _ = dev.call(INS_START, msg, patience=300)
        if sw == SW_BLIND_OFF:
            print('   refused: blind signing is off. On the device, go to "Blind signing" in the '
                  'app\'s menu and press both buttons: it then says "Enabled".')
            print("   Then press Enter here.", flush=True)
            if not sys.stdin.readline():
                raise SystemExit("no answer: stopped with blind signing off")
            out, sw, _ = dev.call(INS_START, msg, patience=300)
        if sw != 0x9000:
            raise SystemExit(f"START answered {sw:#06x}")
        leaf, r0 = struct.unpack(">I", out[:4])[0], out[4:]
        complete(dev, args, pk, n, leaf, r0, msg, timings)

    if timings.finishes:
        print(f"{len(timings.finishes)} signatures, {timings.length} bytes each")
        print(f"   FINISH (salt check, record, chains, path): {spread(timings.finishes)}")
        print(f"   READ (the signature over USB): {spread(timings.reads)}")
        print(f"   host search: {spread(timings.searches)}")


if __name__ == "__main__":
    main()
