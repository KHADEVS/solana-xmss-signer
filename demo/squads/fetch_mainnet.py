#!/usr/bin/env python3
"""Fetch the Squads v4 program as mainnet runs it, for the local demonstration.

    fetch_mainnet.py <out dir> [rpc url]

It reads, at one finalized slot, the program account, its program data (the
code that executes) and the program's config account, then the treasury the
config names. It writes:

    squads_v4.so          the code, exactly the bytes after the loader's header
    program_config.bin    the config account's data
    mainnet.json          the slot, every address, lamports, owners and hashes

Nothing is sent but public addresses. Standard library only.

The program is Squads' (AGPL-3.0): the dump stays out of this repository, which
pins only its hash (SQUADS_SHA256 in src/main.rs).
"""
import base64
import hashlib
import json
import os
import sys
import urllib.request

PROGRAM = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"
LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"
DEFAULT_RPC = "https://api.mainnet-beta.solana.com"
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
P = 2**255 - 19
D = -121665 * pow(121666, -1, P) % P


def b58encode(raw):
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = ALPHABET[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def b58decode(text):
    n = 0
    for ch in text:
        n = n * 58 + ALPHABET.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(text) - len(text.lstrip("1"))) + raw


def on_curve(raw):
    """Whether 32 bytes are the y of an Ed25519 point: an address that is one
    cannot be a program's."""
    y = (int.from_bytes(raw, "little") & ((1 << 255) - 1)) % P
    u, v = (y * y - 1) % P, (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    return v * x * x % P in (u, P - u)


def find_program_address(seeds, program):
    for bump in range(255, -1, -1):
        h = hashlib.sha256(
            b"".join(seeds) + bytes([bump]) + program + b"ProgramDerivedAddress"
        ).digest()
        if not on_curve(h):
            return h, bump
    raise SystemExit("no address off the curve")


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json", "User-Agent": "curl/8"}
    )
    with urllib.request.urlopen(req, timeout=120) as r:
        answer = json.loads(r.read())
    if "error" in answer:
        raise SystemExit(f"{method}: {answer['error']}")
    return answer["result"]


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    out, url = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else DEFAULT_RPC)
    os.makedirs(out, exist_ok=True)
    options = {"encoding": "base64", "commitment": "finalized"}

    program = b58decode(PROGRAM)
    head = rpc(url, "getAccountInfo", [PROGRAM, options])["value"]
    data = base64.b64decode(head["data"][0])
    if head["owner"] != LOADER or len(data) != 36 or data[:4] != b"\x02\0\0\0":
        raise SystemExit("not a program of the upgradeable loader")
    program_data = b58encode(data[4:])
    config, _ = find_program_address([b"multisig", b"program_config"], program)
    config = b58encode(config)

    got = rpc(url, "getMultipleAccounts", [[PROGRAM, program_data, config], options])
    slot = got["context"]["slot"]
    program_account, code_account, config_account = got["value"]
    if base64.b64decode(program_account["data"][0]) != data:
        raise SystemExit("the program account changed between two reads")
    code = base64.b64decode(code_account["data"][0])
    if code_account["owner"] != LOADER or code[:4] != b"\x03\0\0\0":
        raise SystemExit("not a program data account")
    deployed = int.from_bytes(code[4:12], "little")
    authority = b58encode(code[13:45]) if code[12] == 1 else None
    elf = code[45:]
    if elf[:4] != b"\x7fELF":
        raise SystemExit("no ELF after the loader's header")
    config_data = base64.b64decode(config_account["data"][0])
    if config_account["owner"] != PROGRAM:
        raise SystemExit("the config account is not the program's")
    # Anchor's 8 bytes, then authority, creation fee, treasury.
    treasury = b58encode(config_data[8 + 32 + 8 : 8 + 32 + 8 + 32])
    fee = int.from_bytes(config_data[40:48], "little")
    treasury_account = rpc(url, "getAccountInfo", [treasury, options])["value"]

    with open(os.path.join(out, "squads_v4.so"), "wb") as f:
        f.write(elf)
    with open(os.path.join(out, "program_config.bin"), "wb") as f:
        f.write(config_data)
    meta = {
        "rpc": url,
        "slot": slot,
        "program": PROGRAM,
        "program_data": program_data,
        "last_deployed_slot": deployed,
        "upgrade_authority": authority,
        "elf_len": len(elf),
        "elf_sha256": hashlib.sha256(elf).hexdigest(),
        # Without the zeros the loader pads with: the hash `solana-verify`
        # and OtterSec's registry (verify.osec.io) give for a program.
        "elf_sha256_trimmed": hashlib.sha256(elf.rstrip(b"\0")).hexdigest(),
        "program_config": config,
        "program_config_lamports": config_account["lamports"],
        "program_config_sha256": hashlib.sha256(config_data).hexdigest(),
        "config_authority": b58encode(config_data[8:40]),
        "multisig_creation_fee": fee,
        "treasury": treasury,
        "treasury_owner": treasury_account["owner"] if treasury_account else None,
        "treasury_lamports": treasury_account["lamports"] if treasury_account else 0,
        "treasury_data_len": (
            len(base64.b64decode(treasury_account["data"][0])) if treasury_account else 0
        ),
    }
    with open(os.path.join(out, "mainnet.json"), "w", newline="\n") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
