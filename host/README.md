# xmss-signer-host

The host's side of the XMSS Signer app, as a Rust library: the app's commands, the salt search,
and a check of every signature under the device's own key before it is handed over.

**Prototype, like the app: test keys only, never real funds. It is not on crates.io and its API
is not settled.**

## What it does

The device keeps the secret and the leaf record. The host does the rest, and this crate is that
rest:

- **The commands.** A key and where it stands, a new key, its first leaf, the key of the next
  tree, and the four things the app signs: a Squads vote, a migration to the device's next key,
  a Vector digest, a plain message.
- **The salt search.** It runs the C core of this repository (`../core`), the code the device
  runs, compiled by `build.rs`. No secret is involved.
- **A check before anything is handed over.** A signature that does not verify under the
  device's public key, at the leaf the device named, is an error (`Error::BadSignature`), not a
  result. A `Signature` says which key that was.
- **What the device will show and sign.** `Vote::screens`, `Vote::reading`, and the same for a
  `Migration`, say it before the device is asked: the lines a person should find on its screen,
  and the digest and message Vector's SDK gives the transaction at a leaf.
- **A refusal has a name.** Each status word of the app is a `Refusal`; an answer that did not
  come in time is `Error::NoAnswer`, apart from a link that failed.

The library writes nothing on the host. Which leaf signs next is the device's record alone.

## A vote

```rust
use xmss_signer_host::{Device, Speculos, Vote};

// The app in the emulator. On Linux, `Hidraw::open_first()` is a device on USB.
let mut device = Device::open(Speculos::connect("127.0.0.1:9999")?)?;
let key = device.key()?.expect("the device holds a key");

let vote = Vote {
    member,              // the Vector account that votes
    nonce,               // its nonce, from the chain
    multisig,
    transaction: 7,      // the transaction voted on
    bump: 255,           // of the proposal's address
    reject: false,
    valid_until: 400_000_150,
};
for (title, text) in vote.screens(key.next_leaf, key.scheme.leaves()) {
    println!("{title}: {text}");          // what the person has to find on the device
}
let signature = device.sign_vote(&vote)?; // waits for the person's answer
```

`examples/session.rs` is a whole session written this way: a key, votes and a migration to read
on the device, then messages signed blind, with the time each step takes. `examples/key.rs` only
reads: who answers on the device, and where its key stands. The session chooses neither a
key's first leaf (`--first N`; without it, it stops) nor to replace the key a device holds
(`--replace`).

## With Vector's SDK

`vector-signer` prepares a transaction and says what each key has to sign for it. Hand those
bytes to `sign_vote_for` or `sign_migration_for`: the library first works out what the device
would sign for the vote, at the leaves it can sign at. If that is not what the SDK expects, the
device is not asked and no leaf is spent (`Error::OtherTransaction`).

```rust
// In a function that returns Result<_, Box<dyn Error + Send + Sync>>, the SDK's own error.
let leaf = device.key()?.expect("the device holds a key").next_leaf;
let prepared = prepare(
    &[account.at(nonce, Leaf(leaf))],
    &payer,
    &[squads_vote_instruction],
    &Options { before: &[], after: &[], valid_until: vote.valid_until },
)?;
let signature = device.sign_vote_for(&vote, &prepared.messages[0])?;
let instructions = prepared.finish(&[signature.bytes])?;
```

`demo/squads` casts its votes this way when run with `DEMO_HOST=library`: the mainnet Squads
program, in a test runtime, counts a vote whose every command to the app came from this crate.

## A leaf signs once

Each signature spends a leaf of the key for good, whether or not the transaction lands, and a
key has 256. Three things follow for a caller:

- **Ask again after a lost answer.** The last request the device answered gets the same leaf and
  the same signature when it is asked again. Any other request takes the next leaf.
- **Prepare the transaction for the leaf the device will use.** A transaction names its leaf:
  the key's `next_leaf` when it is prepared. If the device would sign at another one by the
  time it is asked, `sign_vote_for` does not ask it (`Error::OtherTransaction`). One case gets
  past that check: a transaction prepared for the leaf below the next one, while that leaf is
  held by another request. The device then signs at the next leaf, which is spent, and the
  signature is of no use to the transaction (`Error::OtherLeaf`).
- **Ask the key the account holds.** What a key signs for a vote does not name the key, so the
  library cannot tell that the device holds another one than the account: a second device, or the
  next tree, created before the migration landed. Compare `device.key()?` with the key the account
  has on chain before asking. By another key the signature is refused there, and its leaf is spent.

## The link to the device

`Transport` is one method: a command goes out, its answer comes back or the wait runs out. Two
links are here.

- `Speculos`: the emulator's APDU port, over TCP.
- `Hidraw` (Linux): a Ledger on USB through the kernel's hidraw node, with Ledger's framing of
  commands into 64-byte reports. On a Nano S Plus, on 2026-12-19, `examples/key.rs` found the
  device and read the same key in each of 22 runs, and `examples/session.rs` signed two votes, a
  migration and three plain messages, a person answering on the device: FINISH in 142 to
  157 ms, the 1,037 bytes read in 52 to 57 ms, each signature verified here and by Blueshift's
  crate. With blind signing off, a plain message was refused. No answer was lost.
  `../test/device_2026-12-19_host.txt` is what they printed (one of the 22 runs is there). The
  framing is also tested on bytes, both ways.

There is no USB transport for Windows or macOS. The trait is there so that another link can be
put behind it, and `hid::reports` and `hid::Answer` are Ledger's framing of a command and of
its answer in 64-byte reports: what such a link needs, with a library like `hidapi` to carry
the reports. The rest of the crate builds on Windows (MSVC), where its tests pass as on Linux.
macOS was not tried.

## What is checked

| Script | What it shows |
|---|---|
| `scripts/test_host.sh` | Without a device (`cargo test`): what the library makes of a vote and of a migration against the answers of Vector's SDK (64 and 48 cases: proposal address, key hash, digest, message, screens); 30 of the published test vectors, verified or refused as their files say, and the search accepting the salt of each valid one; a signature from start to end against a device that is a script, command for command and byte for byte, with the answers a device should never give (a signature that does not verify, a short part, another length, a key that stands below the first leaf it was given) and each refusal. |
| `scripts/test_host_catches.sh` | Those tests fail on each of 37 faults planted in the library. With `--emulator`, the checks below fail on each of 4 more. |
| `scripts/test_host_emulator.sh` | Against the app in Speculos, with a script as the person: the session of `examples/session.rs`, where two votes and a migration are signed only if the screens are the ones the library said, and every signature is verified by the library and by Blueshift's crate; the same session stopped by a vote that is not the one expected; and `examples/checks.rs`, 90 checks of the edges: refusals, a request asked twice, a transaction that is not the one expected, a cancelled vote, the key's last leaf, a spent key, and a key of each of the other two schemes. Last, what the session does not do unasked: with no first leaf given it stops before it asks the device for a key, at a device that holds another key it stops and that key stands where it stood, `--replace` replaces it, and the check fails when the session is given `--first 0` or `--replace` where it is expected to stop. |

## Not done

- On a device: a key created and a first leaf set through this library. Those ran against the
  emulator only.
- A USB link on Windows or macOS, and any build on macOS.
- A key restored on another device: `set_first_leaf` takes the leaf to start from, and only the
  key's owner knows it. Nothing here helps them find it.
- Publication on crates.io, which needs the C core packaged with the crate.

## Build

```
cargo test          # needs a C compiler; the core is compiled from ../core
cargo doc --open
```

MIT, like the rest of the repository.
