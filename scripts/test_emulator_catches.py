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
