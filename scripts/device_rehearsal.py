#!/usr/bin/env python3
"""The device session, rehearsed on the emulator.

    device_rehearsal.py <app.elf> <tools dir> <work dir> [--host <program>]
                        [--plant other] [session arguments ...]

<work dir> is the emulator's, and is emptied first.

It starts the app in Speculos as a blank device and runs device_session.py
against it the way that script runs against a real device: through
ledgerblue, here pointed at the emulator's port. This script is the person
at the device. It reads the screens and presses the buttons:

  - a key to create, a first leaf to set: approved;
  - a vote, a migration: signed only if the screens are, line for line, the
    ones the session printed, and cancelled otherwise;
  - 32 bytes to sign blind: approved only if the screen shows the bytes the
    session printed, under the title it printed them for ("signature": a
    message, "digest": a Vector digest);
  - when the session says blind signing is off, it is turned on in the app's
    menu, and the session is told to go on.

What a rehearsal is for: the session's own code, before it takes a person's
time at a real device. It measures nothing: the emulator is not the chip.

`--host <program>` puts another host in the session's place: a program that
takes `--speculos <host:port> --tools <dir>` and prints the same lines. The
Rust library's examples (host/examples) are run this way.

`--plant other` is a fault planted on purpose: the person expects every vote
for the transaction after the one the session printed. The vote is then
cancelled on the device and the session has to stop there.
"""
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_test as t  # noqa: E402


def unspaced(text):
    """A long value wraps where it has a space, and the space is then not on
    the screen."""
    return text.replace(" ", "")


def pages(screens):
    """Each title once, with its text over all its pages."""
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


def read_question(emu, last):
    """Every screen of the question up to the one that says `last`, which is
    left on screen: nothing is pressed but the right button."""
    screens = [emu.screen()]
    for _ in range(40):
        if last in screens[-1]:
            return screens
        emu.press("right")
        screens.append(emu.screen())
    raise SystemExit(f"FAIL: no {last!r} on the device: {screens}")


def answer(emu):
    """Both buttons, on the answer that is on screen. The emulator can take
    long to answer a press when commands follow it at once: more than ten
    seconds were seen while a key was being created."""
    request = urllib.request.Request(
        f"http://127.0.0.1:{t.API_PORT}/button/both",
        data=json.dumps({"action": "press-and-release"}).encode(),
        headers={"Content-Type": "application/json"},
    )
    last = emu.screen()
    with urllib.request.urlopen(request, timeout=300):
        pass
    # The session may ask its next question at once: the menu is not waited for.
    deadline = time.monotonic() + 30
    while emu.screen() == last:
        if time.monotonic() > deadline:
            raise SystemExit(f"FAIL: the answer changed nothing on the device: {last}")
        time.sleep(0.1)


def main():
    args = sys.argv[1:]
    if len(args) < 3:
        raise SystemExit(__doc__)
    elf, tools_dir, work = args[:3]
    rest = args[3:]
    host = None
    if rest[:1] == ["--host"] and len(rest) > 1:
        host, rest = rest[1], rest[2:]
    planted = rest[:2] == ["--plant", "other"]
    if planted:
        rest = rest[2:]
    here = os.path.dirname(os.path.abspath(__file__))
    os.makedirs(work, exist_ok=True)
    for stale in os.listdir(work):
        os.remove(os.path.join(work, stale))

    emu = t.Emulator(elf, work, load_flash=False)
    # The session's connection is the one the emulator answers from now on.
    emu.sock.close()
    emu.sock = None
    if host:
        command = [host, "--speculos", f"127.0.0.1:{t.APDU_PORT}", "--tools", tools_dir, *rest]
    else:
        command = [sys.executable, "-I", os.path.join(here, "device_session.py"), tools_dir, *rest]
    session = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env={**os.environ, "LEDGER_PROXY_ADDRESS": "127.0.0.1", "LEDGER_PROXY_PORT": str(t.APDU_PORT)},
    )
    said = queue.Queue()

    def listen():
        for line in session.stdout:
            said.put(line.rstrip("\n"))
        said.put(None)

    threading.Thread(target=listen, daemon=True).start()

    vote, collecting, message, title = [], False, None, None
    votes = moves = messages = turned_on = cancelled = 0
    over = False

    def hear():
        """Takes in what the session has printed so far."""
        nonlocal vote, collecting, message, title, turned_on, over
        while True:
            try:
                line = said.get_nowait()
            except queue.Empty:
                return
            if line is None:
                over = True
                return
            print(f"   session | {line}", flush=True)
            if re.match(r"(vote|migration) \d+ of \d+:", line):
                vote, collecting = [], True
            elif collecting and line.startswith("      "):
                vote.append(line.strip())
            elif collecting:
                collecting = False
            found = re.match(r"(signature|digest) \d+ of \d+: approve ([0-9a-f]{64}) on the device", line)
            if found:
                title = {"signature": "Message", "digest": "Vector digest"}[found.group(1)]
                message = found.group(2)
            if "Then press Enter here" in line:
                t.check(not emu.blind(), "the session asks for blind signing, and the menu says it is on")
                t.check(emu.blind(turn=True), "blind signing did not turn on")
                turned_on += 1
                print('person    | turned "Blind signing" on in the menu', flush=True)
                session.stdin.write("\n")
                session.stdin.flush()

    try:
        deadline = time.monotonic() + 600
        while not over:
            if time.monotonic() > deadline:
                raise SystemExit("FAIL: the rehearsal did not end")
            hear()
            first = emu.screen()[:1]
            if first not in (["Create"], ["Set the"], ["Sign with"], ["Review"]):
                time.sleep(0.2)
                continue
            # The session printed what it expects before it asked the device.
            time.sleep(0.3)
            hear()
            if first == ["Review"]:
                # A vote or a migration: each has its own answer.
                moving = "Key migration" in " ".join(emu.screen())
                sign = "Sign migration" if moving else "Sign vote"
                screens = pages(read_question(emu, sign))
                seen = [unspaced(f"{title}: {text}") for title, text in screens[:-1]]
                want = [unspaced(line) for line in vote]
                if planted:
                    want = [re.sub(r"^Transaction:#(\d+)$", lambda m: f"Transaction:#{int(m.group(1)) + 1}", w)
                            for w in want]
                if seen == want and screens[-1] == [sign, ""]:
                    answer(emu)
                    votes += not moving
                    moves += moving
                    print(f"person    | the screens are the {'migration' if moving else 'vote'} "
                          "the session printed: signed", flush=True)
                else:
                    emu.press("right")
                    t.check("Cancel" in emu.screen(), f"no Cancel after {sign}: {emu.screen()}")
                    answer(emu)
                    cancelled += 1
                    print(f"person    | the screens are not the vote expected: cancelled\n"
                          f"            on the device: {seen}\n            expected:      {want}", flush=True)
                vote = []
            elif first == ["Sign with"]:
                screens = pages(read_question(emu, "Approve"))
                shown = dict(map(tuple, screens)).get(title)
                t.check(shown is not None and shown == message,
                        f"the device does not show the bytes the session printed as a {title}: {screens}")
                answer(emu)
                messages += 1
                print("person    | the screen shows the bytes the session printed: approved", flush=True)
            else:
                screens = pages(read_question(emu, "Approve"))
                answer(emu)
                print(f"person    | approved: {screens[0][0]} {screens[0][1]}", flush=True)
        status = session.wait(timeout=60)
    finally:
        if session.poll() is None:
            session.kill()
        emu.stop()
    print(f"the session ended with status {status}: {votes} votes and {moves} "
          f"migration{'' if moves == 1 else 's'} signed, {cancelled} cancelled, "
          f"{messages} messages approved, blind signing turned on {turned_on} time(s)")
    sys.exit(status)


if __name__ == "__main__":
    main()
