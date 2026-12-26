#!/usr/bin/env python3
"""The emulator test must catch an app that is wrong.

Each entry below plants one fault in a copy of app/src/main.c, builds the app
and runs the emulator test on it, expecting the test to fail. A fault the test
lets through is a hole in the test.

    test_emulator_catches.py <source dir> <mutant build dir> <tools dir> <work dir>
"""
import shutil
import subprocess
import sys
from pathlib import Path

DENY = "        io_send_sw(SW_DENY);\n        return;\n    }\n"

# (what is wrong, text to find, text to put, schemes to run)
FAULTS = [
    (
        "a key created over another is not said to replace it",
        "    if (key_read(&held)) {\n",
        "    if (key_read(&held) && held.tree == g.new_tree) {\n",
        ["bs03"],
    ),
    (
        "the key said to give way is the one asked for",
        "scheme_name(held.scheme), (unsigned) held.account, (unsigned) held.tree);\n",
        "scheme_name(scheme), (unsigned) account, (unsigned) g.new_tree);\n",
        ["bs03"],
    ),
    (
        "a first leaf of 0 is asked like any other",
        "    if (leaf == 0) {\n",
        "    if (leaf == 0 && key.p == NULL) {\n",
        ["bs03"],
    ),
    (
        "a first leaf above 0 is asked as if it gave up nothing",
        "    if (leaf == 0) {\n",
        "    if (leaf <= 200) {\n",
        ["bs03"],
    ),
    (
        "the screen shows another message than the one signed",
        "    hex(data, XS_MSG_LEN, g_text[0]);\n",
        "    hex(data, XS_MSG_LEN, g_text[0]);\n    g_text[0][63] = g_text[0][63] == '0' ? '1' : '0';\n",
        ["bs03"],
    ),
    (
        "another message is signed than the one shown",
        "        memcpy(g.asked_msg, data, XS_MSG_LEN);\n    }\n",
        "        memcpy(g.asked_msg, data, XS_MSG_LEN);\n        g.asked_msg[31] ^= 1;\n    }\n",
        ["bs03"],
    ),
    (
        "a Vector digest is signed bare, without its prefix",
        "        cx_hash_sha256(in, sizeof(in), g.asked_msg, XS_MSG_LEN);\n",
        "        memcpy(g.asked_msg, in + sizeof(VECTOR_PREFIX) - 1, XS_MSG_LEN);\n",
        ["bs03"],
    ),
    (
        "the leaf on screen is not the leaf taken",
        "    } else {\n        leaf = record.next_leaf;\n    }\n",
        "    } else {\n        leaf = record.next_leaf + 1;\n    }\n",
        ["bs03"],
    ),
    (
        "a signature comes out with no approval on screen",
        "    if (result != XS_OK || !g.approved || record.status == XS_IDLE ||\n"
        "        memcmp(record.msg, g.msg, XS_MSG_LEN) != 0) {\n",
        "    if (result != XS_OK) {\n",
        ["bs03"],
    ),
    (
        "after a restart the last message signs again without being asked",
        "    if (result != XS_OK || !g.approved || record.status == XS_IDLE ||\n"
        "        memcmp(record.msg, g.msg, XS_MSG_LEN) != 0) {\n",
        "    if (result == XS_OK && !g.approved && g.msg[0] == 0 && g.msg[1] == 0) {\n"
        "        memcpy(g.msg, record.msg, XS_MSG_LEN);\n"
        "        g.approved = 1;\n"
        "    }\n"
        "    if (result != XS_OK || !g.approved || record.status == XS_IDLE ||\n"
        "        memcmp(record.msg, g.msg, XS_MSG_LEN) != 0) {\n",
        ["bs03"],
    ),
    (
        "a message refused on screen takes its leaf all the same",
        "    g.approved = 0;\n    g.ready = 0;\n    if (!approved) {\n" + DENY,
        "    g.approved = 0;\n    g.ready = 0;\n    if (!approved) {\n"
        "        if (key_open(&info, secret, &key)) {\n"
        "            xs_start(&key, g.asked_msg, &leaf, out + 4);\n"
        "        }\n" + DENY,
        ["bs03"],
    ),
    (
        "a start refused on screen is set all the same",
        "    if (!approved) {\n" + DENY + "    if (!key_open(&info, secret, &key)) {\n"
        "        io_send_sw(SW_NO_KEY);\n        return;\n    }\n"
        "    explicit_bzero(secret, sizeof(secret));\n    result = xs_set_start(",
        "    (void) approved;\n    if (!key_open(&info, secret, &key)) {\n"
        "        io_send_sw(SW_NO_KEY);\n        return;\n    }\n"
        "    explicit_bzero(secret, sizeof(secret));\n    result = xs_set_start(",
        ["bs03"],
    ),
    (
        "a key refused on screen is created all the same",
        "    if (!approved) {\n" + DENY + "    /* The slot holds no key from here",
        "    if (!approved) {\n        g.creating = 1;\n" + DENY + "    /* The slot holds no key from here",
        ["bs03"],
    ),
    (
        "the old key stays ready while the new one is being built",
        "    nvm_write((void *) &N_nv.key, &blank, sizeof(blank));\n",
        "    (void) blank;\n",
        ["bs03", "anza03"],
    ),
    (
        "the path is taken from the wrong side of the tree",
        "        size_t sibling = ((size_t) leaf >> level) ^ 1;\n",
        "        size_t sibling = ((size_t) leaf >> level);\n",
        ["bs03"],
    ),
    (
        "every account has the same key",
        "    unsigned int path[4] = {44 | HARDENED, 501 | HARDENED, account | HARDENED,\n",
        "    unsigned int path[4] = {44 | HARDENED, 501 | HARDENED, 0 | HARDENED,\n",
        ["bs03"],
    ),
    (
        "every tree of an account has the same key",
        "    be32(in + sizeof(TAG) - 1 + 33, tree);\n",
        "    be32(in + sizeof(TAG) - 1 + 33, 0);\n",
        ["bs03"],
    ),
    (
        "the key signs before it is told where to start",
        "    state = xs_load(&key, &record);\n    if (state != XS_OK) {\n"
        "        return io_send_sw(sw_of(state));\n    }\n"
        "    if (record.status != XS_IDLE && memcmp(record.msg, g.asked_msg",
        "    state = xs_load(&key, &record);\n    if (state != XS_OK) {\n"
        "        xs_set_start(&key, 0);\n        state = xs_load(&key, &record);\n    }\n"
        "    if (record.status != XS_IDLE && memcmp(record.msg, g.asked_msg",
        ["bs03"],
    ),
    # ---- a Squads vote ----
    (
        "the screen says Approve for a rejection",
        '    strlcpy(g_text[0], g_vote.reject ? "Reject" : "Approve", sizeof(g_text[0]));\n',
        '    strlcpy(g_text[0], "Approve", sizeof(g_text[0]));\n',
        ["bs03"],
    ),
    (
        "the screen shows another multisig than the one voted in",
        "    sv_base58(g_vote.multisig, g_text[1]);\n",
        "    sv_base58(g_vote.multisig, g_text[1]);\n"
        "    g_text[1][5] = g_text[1][5] == 'A' ? 'B' : 'A';\n",
        ["bs03"],
    ),
    (
        "the screen shows another transaction than the one voted on",
        "    sv_decimal(g_vote.index, g_text[2] + 1);\n",
        "    sv_decimal(g_vote.index + 1, g_text[2] + 1);\n",
        ["bs03"],
    ),
    (
        "the screen shows another last slot than the vote's",
        "    sv_decimal(g_vote.valid_until, g_text[3] + 5);\n",
        "    sv_decimal(g_vote.valid_until + 1, g_text[3] + 5);\n",
        ["bs03"],
    ),
    (
        "a vote that never expires is put to the user",
        "        case SV_NO_EXPIRY:\n            return io_send_sw(SW_NO_EXPIRY);\n",
        "        case SV_NO_EXPIRY:\n            break;\n",
        ["bs03"],
    ),
    (
        "the opposite vote is signed",
        "        sv_digest(&g_vote, leaf, digest);\n        sv_signed(digest, msg);\n",
        "        g_vote.reject ^= 1;\n        sv_digest(&g_vote, leaf, digest);\n"
        "        g_vote.reject ^= 1;\n        sv_signed(digest, msg);\n",
        ["bs03"],
    ),
    (
        "the vote's transaction names another leaf than the one that signs",
        "        sv_digest(&g_vote, leaf, digest);\n",
        "        sv_digest(&g_vote, leaf + 1, digest);\n",
        ["bs03"],
    ),
    (
        "the same vote asked again takes a new leaf",
        "        *leaf = leaf_for(record, g.asked_msg);\n",
        "        (void) leaf_for;\n",
        ["bs03"],
    ),
    (
        "a vote takes the key's last leaf",
        "        if (mode == MODE_VOTE && *leaf + 1 == ((uint32_t) 1 << key->p->height)) {\n",
        "        if (0) {\n",
        ["bs03"],
    ),
    (
        "a key of another scheme is asked to cast a vote",
        "    if (info.scheme != SCHEME_BLUESHIFT_03 || xmss_sig_len(key.p) != SV_SIGNATURE_LEN) {\n",
        "    if (0) {\n",
        ["anza03"],
    ),
    (
        "blind signing is on until it is turned off",
        "    return N_nv.blind == BLIND_ON;\n",
        "    return N_nv.blind != BLIND_ON;\n",
        ["bs03"],
    ),
    (
        "32 bytes are put to the user with blind signing off",
        "    if (!blind_allowed()) {\n        return io_send_sw(SW_BLIND_OFF);\n    }\n",
        "    if (0) {\n        return io_send_sw(SW_BLIND_OFF);\n    }\n",
        ["bs03"],
    ),
    (
        "the setting is forgotten when the app starts again",
        "    io_init();\n    menu();\n",
        "    io_init();\n    {\n        uint32_t off = 0;\n"
        "        nvm_write((void *) &N_nv.blind, &off, sizeof(off));\n    }\n    menu();\n",
        ["bs03"],
    ),
    (
        "the next key is of another tree than the one after the slot's",
        "        derive_secret(g.next_scheme, g.next_account, g.next_tree, secret);\n"
        "        derive_param(p, secret, g.next_param);\n",
        "        derive_secret(g.next_scheme, g.next_account, g.next_tree + 1, secret);\n"
        "        derive_param(p, secret, g.next_param);\n",
        ["bs03"],
    ),
    (
        "a migration is put to the user with no key of the device to move to",
        "    if (g.next_state != NEXT_READY || !next_is_for(&info)) {\n",
        "    if (0) {\n",
        ["bs03"],
    ),
    (
        "the migration signed names another key than the device's next",
        "        vm_digest(&g_migration, g.next_key, leaf, digest);\n",
        "        g.next_key[0] ^= 1;\n        vm_digest(&g_migration, g.next_key, leaf, digest);\n"
        "        g.next_key[0] ^= 1;\n",
        ["bs03"],
    ),
    (
        "the screen shows another account than the one that moves",
        "    sv_base58(g_migration.account, g_text[0]);\n",
        "    sv_base58(g_migration.account, g_text[0]);\n"
        "    g_text[0][5] = g_text[0][5] == 'A' ? 'B' : 'A';\n",
        ["bs03"],
    ),
    (
        "the screen shows another last slot than the migration's",
        "    sv_decimal(g_migration.valid_until, g_text[2] + 5);\n",
        "    sv_decimal(g_migration.valid_until + 1, g_text[2] + 5);\n",
        ["bs03"],
    ),
    (
        "a migration that never expires is put to the user",
        "        case VM_NO_EXPIRY:\n            return io_send_sw(SW_NO_EXPIRY);\n",
        "        case VM_NO_EXPIRY:\n            break;\n",
        ["bs03"],
    ),
    (
        "a key of another scheme is asked to migrate",
        "    if (info.scheme != SCHEME_BLUESHIFT_03 || xmss_sig_len(key.p) != VM_SIGNATURE_LEN ||\n"
        "        xmss_pk_len(key.p) != VM_PUBLIC_KEY_LEN) {\n",
        "    if (0) {\n",
        ["anza03"],
    ),
    (
        "the screen does not say that the leaf is the key's last",
        '             leaf + 1 == ((uint32_t) 1 << key.p->height) ? ", the last" : "");\n',
        '             "");\n',
        ["bs03"],
    ),
]


def main():
    source, build, tools, work = (Path(a) for a in sys.argv[1:5])
    original = (source / "app/src/main.c").read_text(encoding="utf-8")
    if build.exists():
        shutil.rmtree(build)
    build.mkdir(parents=True)
    shutil.copytree(source / "app", build / "app")
    shutil.copytree(source / "core", build / "core")
    target = build / "app/src/main.c"
    caught = 0
    problems = []
    for name, find, put, schemes in FAULTS:
        if original.count(find) != 1:
            problems.append(f"STALE (text found {original.count(find)} times): {name}")
            continue
        target.write_text(original.replace(find, put), encoding="utf-8")
        made = subprocess.run(
            ["make", "-j", "2"], cwd=build / "app", capture_output=True, text=True
        )
        if made.returncode != 0:
            problems.append(f"DOES NOT BUILD: {name}\n{made.stdout[-600:]}{made.stderr[-600:]}")
            continue
        run = subprocess.run(
            [sys.executable, "-I", str(source / "scripts/emu_test.py"),
             str(build / "app/bin/app.elf"), str(tools), str(work), *schemes],
            capture_output=True, text=True,
        )
        reason = [line for line in (run.stdout + run.stderr).splitlines() if line.startswith("FAIL")]
        if run.returncode != 0 and reason:
            caught += 1
            print(f"caught: {name}\n        ({reason[0]})", flush=True)
        else:
            problems.append(f"NOT CAUGHT: {name}\n{run.stdout[-400:]}{run.stderr[-400:]}")
            print(f"NOT CAUGHT: {name}", flush=True)
    for line in problems:
        print(line)
    print(f"{caught} of {len(FAULTS)} planted faults caught")
    sys.exit(0 if caught == len(FAULTS) else 1)


if __name__ == "__main__":
    main()
