#!/usr/bin/env python3
"""A session on a real device, over USB: create a key, sign, and time each step.

    device_session.py <tools dir> [--scheme bs04] [--tree 0] [--signatures 5] [--first N]

The person at the device approves each question on its screen. Every
signature is checked with the C verifier and with the scheme's own crate.

The device's seed is not known here, so the key cannot be derived a second
time on the host as the emulator test does: what is checked is that the
signatures verify under the public key the device gives.

A key with no first leaf gets leaf 0 if this run created it. Otherwise the
run stops: the first leaf of an existing key is for its owner to say (--first).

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

CLA = 0xE0
INS_VERSION, INS_KEY, INS_CREATE, INS_LEAF, INS_FIRST = 0x01, 0x10, 0x11, 0x12, 0x13
INS_START, INS_FINISH, INS_READ = 0x20, 0x21, 0x22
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
    if out[0] == 0:
        return None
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tools")
    ap.add_argument("--scheme", default="bs04", choices=sorted(SCHEMES))
    ap.add_argument("--tree", type=int, default=0)
    ap.add_argument("--signatures", type=int, default=5)
    ap.add_argument("--first", type=int)
    args = ap.parse_args()
    scheme_id, n, plen, salt_len = SCHEMES[args.scheme]
    blueshift = args.scheme != "anza03"

    dev = Usb()
    out, sw, _ = dev.call(INS_VERSION)
    if sw != 0x9000:
        raise SystemExit(f"VERSION answered {sw:#06x}: is the app open on the device?")
    print(f"app version {'.'.join(map(str, out))}")

    created = False
    st = key_status(dev, n, plen)
    if st is None or (st["scheme"], st["account"], st["tree"]) != (scheme_id, 0, args.tree):
        print(f"creating a {args.scheme} key (account 0, tree {args.tree}): approve on the device")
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
        created = True
        st = key_status(dev, n, plen)
        if st is None:
            raise SystemExit("the key is not ready after its last leaf")
    pk = st["pk"]
    print(f"public key {pk.hex()}")

    if st["record"] != 0:
        if args.first is None and not created:
            raise SystemExit("this key has no first leaf, and this run did not create it: say --first N")
        first = args.first if args.first is not None else 0
        print(f"setting the first leaf to {first}: approve on the device")
        _, sw, _ = dev.call(INS_FIRST, be32(first), patience=300)
        if sw != 0x9000:
            raise SystemExit(f"FIRST answered {sw:#06x}")
    elif args.first is not None:
        print(f"moving the first leaf to {args.first}: approve on the device if it asks")
        _, sw, _ = dev.call(INS_FIRST, be32(args.first), patience=300)
        if sw != 0x9000:
            raise SystemExit(f"FIRST answered {sw:#06x}")

    searches, finishes, reads = [], [], []
    for i in range(args.signatures):
        st = key_status(dev, n, plen)
        # A message per leaf: a run cut short asks for the same one again and
        # gets the same leaf back.
        leaf_hint = st["next"] - 1 if st["status"] == 1 else st["next"]
        msg = hashlib.sha256(b"device session" + pk + be32(leaf_hint)).digest()
        print(f"signature {i + 1} of {args.signatures}: approve {msg.hex()} on the device", flush=True)
        out, sw, _ = dev.call(INS_START, msg, patience=300)
        if sw != 0x9000:
            raise SystemExit(f"START answered {sw:#06x}")
        leaf, r0 = struct.unpack(">I", out[:4])[0], out[4:]
        started = time.perf_counter()
        _, found = tool(args.tools, "xmsstool", "search", args.scheme, pk[n:].hex(), leaf, msg.hex(), r0.hex(), 0)
        searches.append(time.perf_counter() - started)
        c, tried = (int(x) for x in found.split())
        out, sw, took = dev.call(INS_FINISH, be32(c), patience=120)
        if sw != 0x9000:
            raise SystemExit(f"FINISH answered {sw:#06x}")
        finishes.append(took)
        (total,) = struct.unpack(">H", out)
        sig, read_time, k = b"", 0.0, 0
        while len(sig) < total:
            part, sw, took = dev.call(INS_READ, p1=k)
            if sw != 0x9000 or not part:
                raise SystemExit(f"READ {k} answered {sw:#06x}")
            sig += part
            read_time += took
            k += 1
        reads.append(read_time)
        _, ours = tool(args.tools, "xmsstool", "verify", args.scheme, pk.hex(), msg.hex(), sig.hex())
        code, theirs = tool(args.tools, "refgen", "verify", args.scheme, pk.hex(), msg.hex(), sig.hex(), ok=(0, 1))
        want = f"valid at leaf {leaf}" if blueshift else "valid"
        if ours != f"valid at leaf {leaf}" or code != 0 or theirs != want:
            raise SystemExit(f"FAIL: the signature at leaf {leaf} does not verify: {ours} / {theirs}")
        print(f"   leaf {leaf}: {tried} salts tried in {searches[-1]:.2f} s, FINISH {1000 * finishes[-1]:.0f} ms, "
              f"READ {1000 * reads[-1]:.0f} ms, verified by both", flush=True)

    if finishes:
        print(f"{len(finishes)} signatures, {len(sig)} bytes each")
        print(f"   FINISH (salt check, record, chains, path): {spread(finishes)}")
        print(f"   READ (the signature over USB): {spread(reads)}")
        print(f"   host search: {spread(searches)}")


if __name__ == "__main__":
    main()
