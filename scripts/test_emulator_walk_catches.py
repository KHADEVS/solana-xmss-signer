#!/usr/bin/env python3
"""The walk must come across an app that is wrong.

Each entry below plants one fault in a copy of the app's sources, builds the
app and runs the walk on it (emu_walk.py), expecting it to fail: the app and
the model then differ somewhere, and a walk that never gets there is too
short, or too narrow.

    test_emulator_walk_catches.py <source dir> <mutant build dir> <tools dir> <work dir>
                                  [steps [seed]]
"""
import shutil
import subprocess
import sys
from pathlib import Path

MAIN, RECORD = "app/src/main.c", "core/xmss_signer.c"

# (what is wrong, the file, text to find, text to put)
FAULTS = [
    (
        "a signed leaf signs again, with another salt",
        RECORD,
        "    if (rec.status == XS_SIGNED && rec.c != c) {\n"
        "        memset(ots, 0, p->salt_len);\n"
        "        return XS_OTHER_SALT;\n"
        "    }\n",
        "",
    ),
    (
        "a leaf reserved for one message is given to another",
        RECORD,
        "    if (rec.status != XS_IDLE && memcmp(rec.msg, msg, XS_MSG_LEN) == 0) {\n"
        "        /* The same message again: the same leaf, nothing to write. */\n",
        "    if (rec.status != XS_IDLE) {\n"
        "        /* The same message again: the same leaf, nothing to write. */\n",
    ),
    (
        "a refusal on the screen signs all the same",
        MAIN,
        "    g.approved = 0;\n    g.ready = 0;\n    if (!approved) {\n"
        "        io_send_sw(SW_DENY);\n        return;\n    }\n",
        "    g.approved = 0;\n    g.ready = 0;\n",
    ),
    (
        "a signature comes out with no approval on screen",
        MAIN,
        "    if (result != XS_OK || !g.approved || record.status == XS_IDLE ||\n"
        "        memcmp(record.msg, g.msg, XS_MSG_LEN) != 0) {\n",
        "    if (result != XS_OK) {\n",
    ),
    (
        "a migration is put to the person before the next key is whole",
        MAIN,
        "    if (g.next_state != NEXT_READY || !next_is_for(&info)) {\n"
        "        return io_send_sw(SW_NO_NEXT);\n    }\n",
        "",
    ),
    (
        "32 bytes are put to the person with blind signing off",
        MAIN,
        "    if (!blind_allowed()) {\n        return io_send_sw(SW_BLIND_OFF);\n    }\n",
        "",
    ),
    (
        "a vote or a migration asked again takes a new leaf",
        MAIN,
        "        *leaf = leaf_for(record, g.asked_msg);\n",
        "",
    ),
    (
        "the next key started again is still taken as whole",
        MAIN,
        "        g.next_state = NEXT_BUSY;\n        g.next_scheme = info.scheme;\n",
        "        if (g.next_state != NEXT_READY) {\n            g.next_state = NEXT_BUSY;\n        }\n"
        "        g.next_scheme = info.scheme;\n",
    ),
]


def main():
    source, build, tools, work = (Path(a) for a in sys.argv[1:5])
    walk_args = sys.argv[5:7]
    originals = {name: (source / name).read_text(encoding="utf-8") for name in (MAIN, RECORD)}
    if build.exists():
        shutil.rmtree(build)
    build.mkdir(parents=True)
    shutil.copytree(source / "app", build / "app")
    shutil.copytree(source / "core", build / "core")
    caught = 0
    problems = []
    for name, where, find, put in FAULTS:
        if originals[where].count(find) != 1:
            problems.append(f"STALE (text found {originals[where].count(find)} times): {name}")
            continue
        for other, text in originals.items():
            wanted = text.replace(find, put) if other == where else text
            if (build / other).read_text(encoding="utf-8") != wanted:
                (build / other).write_text(wanted, encoding="utf-8")
        made = subprocess.run(
            ["make", "-j", "2"], cwd=build / "app", capture_output=True, text=True
        )
        if made.returncode != 0:
            problems.append(f"DOES NOT BUILD: {name}\n{made.stdout[-600:]}{made.stderr[-600:]}")
            continue
        run = subprocess.run(
            [sys.executable, "-I", str(source / "scripts/emu_walk.py"),
             str(build / "app/bin/app.elf"), str(tools), str(work), *walk_args],
            capture_output=True, text=True,
        )
        reason = [line for line in (run.stdout + run.stderr).splitlines() if line.startswith("FAIL")]
        if run.returncode != 0 and reason:
            caught += 1
            print(f"caught: {name}\n        ({reason[0][:300]})", flush=True)
        else:
            problems.append(f"NOT CAUGHT: {name}\n{run.stdout[-400:]}{run.stderr[-400:]}")
            print(f"NOT CAUGHT: {name}", flush=True)
    for line in problems:
        print(line)
    print(f"{caught} of {len(FAULTS)} faults planted in the app caught by the walk")
    sys.exit(0 if caught == len(FAULTS) else 1)


if __name__ == "__main__":
    main()
