#!/usr/bin/env python3
"""The state test must catch a signer that is wrong.

Each entry below plants one fault in a copy of core/xmss_signer.c, builds the
state test against it and expects the test to fail. A fault the test lets
through is a hole in the test.

    test_state_catches.py <source dir> <build dir>
"""
import subprocess
import sys
from pathlib import Path

FAULTS = [
    (
        "a second salt is accepted at a signed leaf",
        "    if (rec.status == XS_SIGNED && rec.c != c) {\n"
        "        memset(ots, 0, p->salt_len);\n"
        "        return XS_OTHER_SALT;\n"
        "    }\n",
        "",
    ),
    (
        "the record is written once, not twice",
        "    xs_store_write(0, rec);\n    xs_store_write(1, rec);\n",
        "    xs_store_write(0, rec);\n",
    ),
    (
        "reading does not repair a stale copy",
        "    if (memcmp(&copy[0], &copy[1], sizeof(xs_record_t)) != 0) {\n"
        "        xs_store_write((uint8_t) (1 - best), rec);\n"
        "    }\n",
        "",
    ),
    (
        "a damaged copy passes for a valid one",
        "    return rec->seq != 0 && rec->check == check_of(rec) && rec->status <= XS_SIGNED &&",
        "    return rec->seq != 0 && rec->status <= XS_SIGNED &&",
    ),
    (
        "a start can be set below the next leaf",
        "    if (loaded == XS_OK &&\n"
        "        (leaf < rec.next_leaf || (leaf == rec.next_leaf && rec.status == XS_IDLE))) {\n"
        "        return XS_OK;\n"
        "    }\n",
        "",
    ),
    (
        "a start set at the next leaf keeps the reservation below it",
        "        (leaf < rec.next_leaf || (leaf == rec.next_leaf && rec.status == XS_IDLE))) {",
        "        (leaf <= rec.next_leaf)) {",
    ),
    (
        "a new message takes the reserved leaf over",
        "        *leaf = rec.next_leaf;\n        rec.next_leaf = *leaf + 1;\n",
        "        *leaf = rec.status == XS_RESERVED ? rec.next_leaf - 1 : rec.next_leaf;\n"
        "        rec.next_leaf = *leaf + 1;\n",
    ),
    (
        "the leaf is reserved after its salt base is computed, and not written",
        "        /* The leaf belongs to this message before anything about it leaves. */\n"
        "        store(key, &rec);\n",
        "",
    ),
    (
        "the counter is not written before the chains open",
        "        rec.status = XS_SIGNED;\n        rec.c = c;\n        store(key, &rec);\n",
        "        rec.status = XS_SIGNED;\n        rec.c = c;\n",
    ),
    (
        "a salt that is not accepted signs",
        "    if (!xmss_codeword(p, key->param, e, ots, rec.msg, XS_MSG_LEN, x)) {\n"
        "        memset(ots, 0, p->salt_len);\n"
        "        return XS_NOT_ACCEPTED;\n"
        "    }\n",
        "    (void) xmss_codeword(p, key->param, e, ots, rec.msg, XS_MSG_LEN, x);\n",
    ),
    (
        "the same message again takes a new leaf",
        "    if (rec.status != XS_IDLE && memcmp(rec.msg, msg, XS_MSG_LEN) == 0) {",
        "    if (0 && rec.status != XS_IDLE && memcmp(rec.msg, msg, XS_MSG_LEN) == 0) {",
    ),
    (
        "the record of another key is taken for this key's",
        "            if (memcmp(copy[i].key_id, key->id, XS_KEY_ID_LEN) == 0 &&\n"
        "                (best < 0 || copy[i].seq > copy[best].seq)) {",
        "            if ((best < 0 || copy[i].seq > copy[best].seq)) {",
    ),
    (
        "the check leaves the first byte of a record out",
        "    for (i = 0; i < offsetof(xs_record_t, check); i++) {\n",
        "    for (i = 1; i < offsetof(xs_record_t, check); i++) {\n",
    ),
    (
        "a record that is damaged passes for a slot never written",
        "        return damaged ? XS_RECORD_LOST : XS_NO_START;\n",
        "        return XS_NO_START;\n",
    ),
    (
        "a slot never written is read as a record lost",
        "    return any == 0;\n",
        "    return 0;\n",
    ),
    (
        "a copy with bytes left in it is read as never written",
        "        any |= b[i];\n",
        "",
    ),
    (
        "a copy whose first byte alone is written is read as never written",
        "    for (i = 0; i < sizeof(*rec); i++) {\n",
        "    for (i = 1; i < sizeof(*rec); i++) {\n",
    ),
    (
        "a load that gives no record leaves what was in the caller's",
        "    memset(rec, 0, sizeof(*rec));\n",
        "",
    ),
]


def main():
    here, build = Path(sys.argv[1]), Path(sys.argv[2])
    source = (here / "core" / "xmss_signer.c").read_text(encoding="utf-8")
    work = build / "mutant"
    work.mkdir(parents=True, exist_ok=True)
    missed = 0
    for name, old, new in FAULTS:
        if source.count(old) != 1:
            print(f"STALE    {name}: the code it replaces is no longer there once")
            missed += 1
            continue
        (work / "xmss_signer.c").write_text(source.replace(old, new), encoding="utf-8")
        compiled = subprocess.run(
            ["gcc", "-std=c99", "-O2", "-w", f"-I{here / 'core'}", f"-I{here / 'core' / 'portable'}",
             str(here / "core" / "xmss_core.c"), str(here / "core" / "xmss_host.c"),
             str(work / "xmss_signer.c"), str(here / "core" / "portable" / "xh_portable.c"),
             str(here / "test" / "state.c"), "-o", str(work / "state")],
            capture_output=True, text=True,
        )
        if compiled.returncode != 0:
            print(f"NO BUILD {name}\n{compiled.stderr[:400]}")
            missed += 1
            continue
        run = subprocess.run([str(work / "state"), "150"], capture_output=True, text=True)
        first = next((l for l in run.stderr.splitlines() if l.startswith("FAIL")), "")
        if run.returncode != 0 and first:
            print(f"caught   {name}\n           {first}")
        else:
            print(f"MISSED   {name} (exit {run.returncode}) {run.stderr.strip()[:200]}")
            missed += 1
    print(f"{len(FAULTS) - missed} of {len(FAULTS)} planted faults caught")
    sys.exit(1 if missed else 0)


if __name__ == "__main__":
    main()
