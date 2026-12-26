#!/usr/bin/env python3
"""The library's tests must catch a library that is wrong.

    test_host_catches.py <source dir> <mutant dir>
    test_host_catches.py <source dir> <mutant dir> --emulator <app.elf> <tools dir> <work dir>

Each entry below plants one fault in a copy of host/src and expects a test to
fail. Without `--emulator` the test is `cargo test`, which needs no device,
and the faults are those it can see. With it, the copy's `checks` example is
run against the emulator, with device_rehearsal.py as the person, and the
faults are ones that run has to see. A fault that gets through is a hole in
the tests.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

# (what is wrong, file under host/src, text to find, text to put)
DESK = [
    (
        "a signature that does not verify is handed over",
        "device.rs",
        "        if scheme.verify(&key.public_key, &message, &bytes) != Some(leaf) {\n",
        "        if false {\n",
    ),
    (
        "every part of the signature is its first part",
        "device.rs",
        "self.call(INS_READ, chunk as u8, &[], self.command_patience)?",
        "self.call(INS_READ, 0, &[], self.command_patience)?",
    ),
    (
        "the counter goes to the device low byte first",
        "device.rs",
        "self.call(INS_FINISH, 0, &counter.to_be_bytes(), self.command_patience)?",
        "self.call(INS_FINISH, 0, &counter.to_le_bytes(), self.command_patience)?",
    ),
    (
        "a vote goes to the device as a digest to sign blind",
        "device.rs",
        "const MODE_VOTE: u8 = 2;\n",
        "const MODE_VOTE: u8 = 1;\n",
    ),
    (
        "a Vector digest is checked as a message signed bare",
        "device.rs",
        "self.sign(&key, MODE_VECTOR, digest, |_| Some(vector_signed(digest)))",
        "self.sign(&key, MODE_VECTOR, digest, |_| Some(*digest))",
    ),
    (
        "a transaction that is not the expected one is put to the device",
        "device.rs",
        "        if !leaves.is_empty() && !expected_somewhere {\n",
        "        if false {\n",
    ),
    (
        "a command longer than its length byte can say is sent under another length",
        "device.rs",
        "        let Ok(length) = u8::try_from(data.len()) else {\n"
        "            return unexpected(\"a command longer than the app takes\");\n"
        "        };\n",
        "        let length = data.len() as u8;\n",
    ),
    (
        "a refusal is taken for an answer",
        "device.rs",
        "        let (answer, status) = self.raw(&command, patience)?;\n        if status != 0x9000 {\n",
        "        let (answer, status) = self.raw(&command, patience)?;\n        if false && status != 0x9000 {\n",
    ),
    (
        "a wait that ran out is reported as a broken link",
        "device.rs",
        "        if error.kind() == io::ErrorKind::TimedOut {\n",
        "        if false {\n",
    ),
    (
        "the device's dashboard is taken for the app",
        "device.rs",
        "        if name != APP_NAME {\n",
        "        if false {\n",
    ),
    (
        "an answer that only starts as \"no key\" is taken for it",
        "device.rs",
        "        if answer == [0] {\n",
        "        if answer.first() == Some(&0) {\n",
    ),
    (
        "a count of leaves with more behind it is taken while the next key is worked out",
        "device.rs",
        "            if answer.len() != 4 + key_len || be32(&answer) != done {\n",
        "            if answer.len() < 4 + key_len || be32(&answer) != done {\n",
    ),
    (
        "the key's next leaf is read one byte off",
        "device.rs",
        "            next_leaf: be32(&answer[11..15]),\n",
        "            next_leaf: be32(&answer[10..14]),\n",
    ),
    (
        "the key's tree is read where its account is",
        "device.rs",
        "            tree: be32(&answer[6..10]),\n",
        "            tree: be32(&answer[2..6]),\n",
    ),
    (
        "a key whose record is lost is said to sign",
        "device.rs",
        "        if self.record != Record::Set {\n",
        "        if self.record == Record::NoFirstLeaf {\n",
    ),
    (
        "a part of the signature that is short is taken",
        "device.rs",
        "            if part.len() != CHUNK.min(length - bytes.len()) {\n",
        "            if false {\n",
    ),
    (
        "the leaf a request was reserved for is not among those it can sign at",
        "device.rs",
        "            leaves.push(self.next_leaf - 1);\n",
        "",
    ),
    (
        "a status word is told as another",
        "device.rs",
        "        (0x6A92, Refusal::LastLeaf),\n        (0x6A93, Refusal::BlindSigningOff),\n",
        "        (0x6A93, Refusal::LastLeaf),\n        (0x6A92, Refusal::BlindSigningOff),\n",
    ),
    (
        "a rejection is sent to the device as an approval",
        "vector.rs",
        "        wire[105] = u8::from(self.reject);\n",
        "        wire[105] = u8::from(!self.reject);\n",
    ),
    (
        "a vote's last slot goes to the device low byte first",
        "vector.rs",
        "        wire[106..].copy_from_slice(&self.valid_until.to_be_bytes());\n",
        "        wire[106..].copy_from_slice(&self.valid_until.to_le_bytes());\n",
    ),
    (
        "a migration names who pays as the account that moves",
        "vector.rs",
        "        wire[..32].copy_from_slice(&self.account);\n",
        "        wire[..32].copy_from_slice(&self.payer);\n",
    ),
    (
        "the screens of a vote are said with another transaction",
        "vector.rs",
        '            ("Transaction", format!("#{}", self.transaction)),\n',
        '            ("Transaction", format!("#{}", self.transaction + 1)),\n',
    ),
    (
        "an invalid signature is said to be at the leaf it names",
        "scheme.rs",
        "        (valid == 1).then_some(leaf)\n",
        "        Some(leaf)\n",
    ),
    (
        "a report out of its order is taken",
        "transport.rs",
        "        if u16::from_be_bytes([report[3], report[4]]) != self.sequence {\n",
        "        if false {\n",
    ),
    (
        "a command's reports are all numbered 0",
        "transport.rs",
        "            report[3..5].copy_from_slice(&(sequence as u16).to_be_bytes());\n",
        "            let _ = sequence;\n",
    ),
    (
        "the emulator is believed on the length of an answer, whatever it says",
        "transport.rs",
        "        if length > MAX_ANSWER {\n",
        "        if false {\n",
    ),
    (
        "a late answer is taken for the next command's",
        "transport.rs",
        "    fn exchange(&mut self, command: &[u8], patience: Duration) -> io::Result<Vec<u8>> {\n"
        "        self.drain()?;\n",
        "    fn exchange(&mut self, command: &[u8], patience: Duration) -> io::Result<Vec<u8>> {\n",
    ),
    (
        "an answer of one byte is read as if it ended with a status word",
        "device.rs",
        "        if answer.len() < 2 {\n",
        "        if answer.is_empty() {\n",
    ),
    (
        "a key with bytes after it is taken",
        "device.rs",
        "        if answer.len() != 16 + scheme.public_key_len() {\n",
        "        if answer.len() < 16 + scheme.public_key_len() {\n",
    ),
    (
        "a signature's length said in one byte is read as two",
        "device.rs",
        "        if length.len() != 2 {\n",
        "        if length.len() > 2 {\n",
    ),
    (
        "the leaves of a new key are not counted",
        "device.rs",
        "            if answer.len() != 4 + n + if last { n } else { 0 } || be32(&answer) != done {\n",
        "            if answer.len() != 4 + n + if last { n } else { 0 } {\n",
    ),
    (
        "the leaves of the next key are not counted",
        "device.rs",
        "            if answer.len() != 4 + key_len || be32(&answer) != done {\n",
        "            if answer.len() != 4 + key_len {\n",
    ),
    (
        "a new key is not held against the root its leaves led to",
        "device.rs",
        "            || key.public_key != [root, parameter].concat()\n",
        "",
    ),
    (
        "a new key is not held against the tree asked for",
        "device.rs",
        "        if (key.scheme, key.account, key.tree) != (scheme, account, tree)\n",
        "        if false\n",
    ),
    (
        "a key that stands below the first leaf asked is said to have moved",
        "device.rs",
        "        if answer.len() != 4 || be32(&answer) < leaf {\n",
        "        if answer.len() != 4 {\n",
    ),
    (
        "a signature names no key",
        "device.rs",
        "            public_key: key.public_key.clone(),\n",
        "            public_key: Vec::new(),\n",
    ),
    (
        "a patience without end is more than the clock holds",
        "transport.rs",
        "    Instant::now() + patience.min(Duration::from_millis(i32::MAX as u64))\n",
        "    Instant::now() + patience\n",
    ),
]

EMULATOR = [
    (
        "a signature at another leaf than the transaction's is handed over",
        "device.rs",
        "        if signature.message != expected {\n",
        "        if false {\n",
    ),
    (
        "the first leaf goes to the device low byte first",
        "device.rs",
        "self.call(INS_FIRST, 0, &leaf.to_be_bytes(), self.approval_patience)?",
        "self.call(INS_FIRST, 0, &leaf.to_le_bytes(), self.approval_patience)?",
    ),
    (
        "the next key is asked from its start at every leaf",
        "device.rs",
        "self.call(INS_NEXT, u8::from(done > 1), &[], self.command_patience)?",
        "self.call(INS_NEXT, 0, &[], self.command_patience)?",
    ),
    (
        "a migration is checked against another key than the device's next",
        "device.rs",
        "        let next_key = self.next_of(&key).ok_or(Error::NoNextKey)?;\n",
        "        let next_key = Some(key.public_key.as_slice()).ok_or(Error::NoNextKey)?;\n",
    ),
]


def cargo(manifest, *args):
    return subprocess.run(
        ["cargo", *args, "--locked", "--manifest-path", str(manifest)],
        capture_output=True, text=True,
    )


def main():
    source, build = Path(sys.argv[1]), Path(sys.argv[2])
    emulator = sys.argv[3:4] == ["--emulator"]
    faults = EMULATOR if emulator else DESK
    if build.exists():
        shutil.rmtree(build)
    build.mkdir(parents=True)
    # The crate reads ../core and ../test: they come along.
    for part in ("host", "core", "test"):
        shutil.copytree(source / part, build / part)
    manifest = build / "host/Cargo.toml"
    caught = 0
    problems = []
    for name, file, find, put in faults:
        original = (source / "host/src" / file).read_text(encoding="utf-8")
        if original.count(find) != 1:
            problems.append(f"STALE (text found {original.count(find)} times): {name}")
            continue
        target = build / "host/src" / file
        target.write_text(original.replace(find, put), encoding="utf-8")
        try:
            if emulator:
                made = cargo(manifest, "build", "--release", "--examples")
                if made.returncode != 0:
                    problems.append(f"DOES NOT BUILD: {name}\n{made.stderr[-800:]}")
                    continue
                app, tools, work = sys.argv[4:7]
                target_dir = Path(os.environ["CARGO_TARGET_DIR"])
                run = subprocess.run(
                    [sys.executable, "-I", str(source / "scripts/device_rehearsal.py"), app, tools,
                     work, "--host", str(target_dir / "release/examples/checks")],
                    capture_output=True, text=True,
                )
                said = run.stdout + run.stderr
                reason = [line.split("|", 1)[-1].strip() for line in said.splitlines() if "FAIL" in line]
            else:
                made = cargo(manifest, "test", "--no-run")
                if made.returncode != 0:
                    problems.append(f"DOES NOT BUILD: {name}\n{made.stderr[-800:]}")
                    continue
                run = cargo(manifest, "test")
                said = run.stdout + run.stderr
                reason = [line.strip() for line in said.splitlines()
                          if line.startswith("test ") and line.endswith("FAILED")]
        finally:
            target.write_text(original, encoding="utf-8")
        if run.returncode != 0 and reason:
            caught += 1
            print(f"caught: {name}\n        ({reason[0]})", flush=True)
        else:
            problems.append(f"NOT CAUGHT: {name}\n{said[-500:]}")
            print(f"NOT CAUGHT: {name}", flush=True)
    for line in problems:
        print(line)
    print(f"{caught} of {len(faults)} faults planted in the host library caught")
    sys.exit(0 if caught == len(faults) else 1)


if __name__ == "__main__":
    main()
