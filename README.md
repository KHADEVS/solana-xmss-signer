# XMSS Signer

A hardware signer for Solana's stateful post-quantum keys. A Ledger app holds the XMSS secret
and the leaf counter. The host searches for the salt, which at Blueshift's newer sizes (0.4) would
take the device minutes; a Rust library ([host](host/README.md)) does that and checks every
signature.

**Prototype, not audited. It runs in the Ledger emulator, and an earlier build has signed on one
Nano S Plus, on one day ([below](#on-a-nano-s-plus)). Test keys only, never real funds.**

![Eight screens: Review Squads vote. Vote: Approve. Multisig: Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed. Transaction: #1. Valid until: slot 483167395. Leaf: 0 of 256. Sign vote. Cancel.](app/screens/vote.svg)

*A Squads vote, as the app shows it in the emulator. The device builds the transaction of the vote
itself, so what it signs is good for that vote and for nothing else.*

## Why

The hash-based keys being built for Solana are stateful: those of Blueshift's `solana-xmss`,
which a Vector account can use, and of Anza's draft crate of the same name. Each leaf of a key may
sign once, and two signatures from one leaf give an attacker material to forge others. A careful
software signer saves the leaf before it signs, as Blueshift's `SigningKey` does, and that settles
a crash. An older copy of its key file, or a second machine with the same one, can still sign again
at a leaf already used. Its check against the chain finds some of these copies, not the signatures
that never landed.

A device keeps the secret where the host cannot copy it and the counter where the host cannot wind
it back, and writes the counter to flash before it lets anything out. What it cannot know is the
past of a seed: restored, on a second device, or after the app was installed again, the seed gives
the same key and the record is gone. The app then signs nothing until a person has said where the
key starts ([below](#what-the-device-guarantees)). As far as we know, no hardware wallet signs
these keys yet (December 2026).

## How a signature is made

These schemes use target-sum Winternitz ([DKKW25](https://eprint.iacr.org/2025/055)): the signer
hashes the message with a salt and retries until the 36 digits of the hash add up to a fixed
target. With Blueshift's 0.4 parameters ([below](#schemes-followed)), one salt in 884,205 is
accepted. On a Nano S Plus we measured about 0.3 ms per Keccak with assembly code (in another app of
ours), so the search alone would take minutes on the device. (With the 0.3 parameters, which
Vector's verifier uses today, one salt in 111 is accepted: some 35 ms by the same figure, which the
device could spend. The app keeps one exchange for all three.) The search needs no secret, so the
host does it:

```
host                                   device
 |  START(message)  ------------------>  shows the message and the leaf, asks the user
 |                                       reserves the leaf for this message, in flash
 |  <------------------  leaf, R0        R0 = H(seed, leaf, message): the salt base
 |
 |  searches c < K such that R0 + c is an accepted salt
 |
 |  FINISH(c)  ----------------------->  checks c < K and the salt (one hash)
 |                                       writes c to flash
 |  <------------------  signature       and only then opens the chains
```

The signature is complete (leaf, salt, elements, path) and is what the scheme's own verifier
takes: nothing about the device shows in it.

## Schemes followed

The two code bases do not agree yet, so the core follows three instantiations and the app can
create a key of any of them.

| | Blueshift 0.3 | Blueshift 0.4 | Anza draft, at Blueshift 0.3's sizes |
|---|---|---|---|
| Source | `solana-winternitz` 0.3.0, `solana-xmss` 0.1.0 (crates.io) | `solana-winternitz` main `9b6b82d`, `solana-xmss` PR #1 (`f0cf56d`) | `anza-xyz/cryptography` PR #239 (`d525a54`) |
| Hash, n, parameter, salt (bytes) | Keccak-256, 23, 18, 21 | Keccak-256, 32, 18, 25 | Keccak-256, 23, 18, 21 |
| Chains, target sum | 36, 297 | 36, 388 | 36, 297 |
| Accepted salts | 1 in 111 | 1 in 884,205 | 1 in 111 |
| Search bound K | 4,096 | 2^25 | 4,096 here (their signer: 2^20) |
| Leaf number in the message hash | little-endian | little-endian, then the target | big-endian |
| Digit order | low nibble first | low nibble first | high nibble first |
| Signature, public key (bytes) | 1,037, 41 | 1,437, 50 | 1,037, 41 |

All three use trees of 256 leaves. The `xmss` module of Anza's crate is generic and fixes no sizes:
the ones above are those of its cross-check with Blueshift's (`solana-xmss` PR #2). What is Anza's
own in that column is the byte order of the leaf, the order of the digits and the way a key is
derived from its secret. That pull request is still a draft.

## What the device guarantees

Whatever the host sends, and whenever power is lost:

1. A leaf opens its chains for at most one (message, salt) pair, ever.
2. A leaf gives out its salt base for at most one message.
3. The next leaf never goes down.

Asking again for the same message gives the same leaf, the same salt base and the same signature,
so a lost answer costs nothing. Another message takes a new leaf. Another salt at a signed leaf is
refused.

The record (next leaf, message, counter) is kept in two flash copies on pages of their own. Every
change is written to both before anything it allows is released, and a read repairs a copy that
differs. Losing either copy at any moment, to a write cut short or to a page gone bad, loses
nothing.

**Restoring a seed.** The secret comes from the device seed (SLIP-10, `44'/501'/account'/"XMSS"'`),
so a restored seed gives the same key back. The counter does not come back, and the device has no
way to know which leaves were used. So a key signs nothing until the person holding the device
sets its first leaf, on screen. A fresh key starts at 0. A restored key must start above every
leaf it may ever have signed, including signatures that were made but never landed. The start
only moves up.

The same holds after the app is removed and installed again, and when the slot is given to another
key: the app keeps one key and one record today, and a key that comes back to the slot is asked for
its first leaf again. It holds for a second device with the same seed too, and there no answer is
right for long: each keeps a record of its own, and neither sees what the other signs. One key
belongs on one device.

The two questions this rests on say what the person answers for. A first leaf of 0 gives up no
leaf: what it asks is that the key has no past. As the emulator shows it:

```
Set the        first leaf
First leaf     0 of 256
Only if        this key has never signed
Approve
Reject
```

Above 0 the third line reads "Leaves below: will never sign". A key created where the slot holds
one names the key that gives way:

```
Create         XMSS key
Scheme         Blueshift 0.3
Account        0, tree 1
Replaces       Blueshift 0.3, account 0, tree 0
Approve
Reject
```

## What the host can and cannot do

The host picks the counter `c`, so it picks which accepted salt is used. Our reasoning on what
that gives it, to be read as reasoning and not as a proof:

- It cannot get two salts for one leaf: the first `c` is written before the chains open, and any
  other is refused.
- It cannot learn the salt base of a message without spending the leaf on it: R0 depends on the
  secret, the leaf and the message, and the leaf is reserved before R0 is returned.
- It can choose among the accepted salts below K: 37 or 38 of them on average with the bounds
  above. An attacker who needs a second message with the same codeword as the one the user
  approved therefore has about 38 targets instead of one: roughly five bits off a second-preimage
  bound, nothing off the one-time property. K is what keeps that number small, which is why the
  device enforces it.
- With Anza's derivation, R0 is the `randomness` their signer starts from and the first accepted
  counter is the one it would pick, so an honest host produces exactly their signature.

## What the user reads

The app signs 32 bytes, asked for in one of four ways.

| Asked as | The screen shows | What is signed |
|---|---|---|
| a message | "Message" and the 32 bytes in hex | the bytes |
| a Vector digest | "Vector digest" and the 32 bytes in hex | SHA-256("vector:" \|\| digest) |
| a Squads vote | the vote: approve or reject, the multisig, the transaction's number, the last slot | SHA-256("vector:" \|\| digest), the digest being the one of the vote's transaction |
| a migration | the account that moves, the tree of the device's key it moves to, the last slot | SHA-256("vector:" \|\| digest), the digest being the one of the migration's transaction |

The first two are blind signing: hex says nothing of what a transaction does. The app refuses
both until the person turns "Blind signing" on in its menu, with both buttons. The setting is off
on a new install, it is kept in flash, and neither a vote nor a migration needs it. While it is on,
the screens below protect nothing: the digest of any vote or migration can be sent as a "Vector
digest", or its hash as a "message", and the signature is the one that vote or migration needs,
from a person who has read 64 characters of hex.

For a Squads v4 vote cast through Vector, the device is not given a digest. The host sends what
the vote is, 114 bytes: the member's vector account and its nonce, the multisig, the
transaction's number, approve or reject, the last slot. The device builds the vote's transaction
as Vector's SDK does, derives the proposal's address as Squads does, and hashes it all itself
(`core/squads_vote.c`). Whatever the host sent, the signature is good for the vote on the screen
and for nothing else: in any other transaction it does not verify.

The screens of a vote, one after the other, as the emulator shows them:

```
Review         Squads vote
Vote           Approve
Multisig       Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
Transaction    #1
Valid until    slot 483167395
Leaf           0 of 256
Sign vote
Cancel
```

The two answers are "Sign vote" and "Cancel", not "Approve" and "Reject": those are what the vote
itself may say.

- A vote that never expires is refused. Vector's SDK says of a transaction with no last slot that
  if it fails it "can then be sent again by anyone". An expiry has a price here, and the
  verifier's README warns of it: an expired signature "has used up its leaf". Its advice is "Use
  none, or a generous one", and the app holds to the second half: any last slot is accepted,
  however far, and the screen shows it.
- A vote is refused at the key's last leaf. The verifier's README: "Sign the last leaf only with
  a `Migrate` to another key: after it, the key never signs again."
- Only a key of the scheme the verifier checks is asked: Blueshift 0.3 today.

The screen cannot say what the transaction voted on does. The vote names it by its number in the
multisig; its content is an account on chain, which the device does not see. That has to be read
somewhere else, as for any Squads vote. Nor can the device tell a slot from a time: it shows the
last slot, and that there is one. The member's own address is not on the screen either: a key
that holds two vector accounts in one multisig is not told which of them votes.

**Moving to another key.** A key has 256 leaves, so an account that lasts has to move to
another key: Vector's `Migrate`. Of all an account signs it matters most, since the key it names
owns the account afterwards, and as a digest it would be 64 characters of hex. Here the host does
not name the new key at all. The device works out the public key of the next tree of its own seed
(`NEXT`, a leaf a call, nothing written), and the only migration it signs is the one to that key.
The host sends 104 bytes: the account, its nonce, who pays, the last slot. The device builds the
`Migrate` and, after it, the `Initialize` that brings the key (`core/vector_migrate.c`). Both go
in one transaction, as Vector's Readme asks: "A key its verifier refuses then fails the whole
transaction, and the account keeps its key. Named alone, it waits for a key that never lands."

The screens of a migration, as the emulator shows them:

```
Review         Key migration
Account        Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
New key        This device, tree 1
Valid until    slot 483167395
Leaf           0 of 256
Sign migration
Cancel
```

- The key's last leaf signs a migration, and the screen then says "255 of 256, the last". If its
  last slot passes before it lands, no leaf is left to sign another: give that one a distant
  slot or, better, move while leaves remain.
- A migration that never expires is refused, as a vote is.
- Once the account has moved, the new key is created in the device's slot as any key is, from
  the same seed and for the tree the screen named. Like any new key it starts at its leaf 0.
- Who pays is in what is signed and not on the screen. The transaction needs that payer's
  signature. In Vector's code the payer covers the rent if the new key makes the account longer,
  and has no other part.
- The device cannot move an account to a key of another device, or of another scheme: such a
  migration is still a digest.

Everything else a vector account does is still signed as a digest.

## What is checked

Each check is a script, in `scripts/` or `formal/`, that prints what it checked. Most of them are
also run with faults planted, in the code, the model or the cases (39 in the app, 18 in the leaf
record, 41 in the Rust library), and have to fail on each one. [test/README.md](test/README.md)
says what each of them does.

| What | Held against | Scripts |
|---|---|---|
| The C core | The 36 test vectors of Blueshift's `solana-xmss` and of its two open pull requests, 8 of them signed by Anza's code; on seeds of our own, Blueshift's crates built from source | `test_native.sh`, `test_reference.sh` |
| The leaf record | A random host, on a simulated flash that loses power and pages; its rules alone, in a TLA+ model: 23.7 million states at small bounds (two keys, two leaves) | `test_state.sh`, `formal/check.sh` |
| The reading of a vote and of a migration | The answers of Vector's SDK for 64 votes and 48 migrations | `test_vote.sh`, `test_migrate.sh` |
| The C core's use of memory | Two sanitizers, on four of the tests above; a fuzzer, on the readers of a vote and of a migration, the verifier and `xmsstool` | `test_sanitizers.sh`, `test_fuzz.sh` |
| The app, in the emulator | The signers of Blueshift's and Anza's crates, byte for byte (Blueshift's is given the salt the app used); a model of the app's rules, along a random walk | `test_emulator.sh`, `test_emulator_walk.sh` |
| The Rust library | The same answers of Vector's SDK, 30 of the test vectors, a scripted device that answers wrongly, and the app in the emulator | `test_host.sh`, `test_host_emulator.sh` |
| The app in the emulator, in use | A Squads multisig: mainnet's Squads program, Vector 0.2.0-rc.2 and Blueshift's XMSS verifier, in a test runtime and on a local validator ([demo/squads](demo/squads/README.md)) | `demo_squads.sh`, `demo_squads_validator.sh` |

## On a Nano S Plus

On 2026-12-19 an earlier build of the app ran on a Nano S Plus, firmware 1.7.0, a person answering
each question. It signed six votes and three migrations made up for the test and sent to no chain,
and seven messages, at leaves 0 to 15, the last six signatures through the Rust library. Every one
verifies with the C verifier and with Blueshift's crate.

| Step | On the device |
|---|---|
| A key: 256 leaves and the tree above them | 57.5 s |
| A Squads vote or a migration: the command that signs, after the approval | 148 to 153 ms, then 54 to 56 ms to read the 1,037 bytes |
| The next key, before a migration | 55.5 to 57.1 s, the same key all three times |
| A message signed blind: the same command | 142 to 157 ms, then 52 to 57 ms to read |

- **The app has changed since.** It now follows Vector 0.2.0-rc.2, where that day's app followed
  0.2.0-rc.1, and two of its questions are worded differently. As it is now, it has run in the
  emulator only.
- **Two answers were lost, and we do not know why.** Twice, after a plain message was approved, the
  answer never reached the host, and no command was answered after that until the device came back
  by itself, the first time, or was unplugged, the second. No leaf was lost: the same message
  asked again got the same one. We could not make it happen again.

[test/README.md](test/README.md#on-a-nano-s-plus-2026-12-19) has the whole day: what the person
read on the screens, what was tried after the two losses, and what the programs printed.

## Not done yet

- The cause of the two answers lost on the device
  ([what we know of them](test/README.md#on-a-nano-s-plus-2026-12-19)).
- On a real device: the app as it is now. The two questions reworded after the session (a
  first leaf of 0, a key created over another) and the votes and migrations of Vector
  0.2.0-rc.2 have run in the emulator only.
- On a real device: flash wear, and power actually cut during a signature.
- A readable display of anything but a Squads vote and a migration to the device's next key:
  other Squads instructions, a transfer, a migration to another device or scheme.
- The rule that the last leaf signs only a migration to another key, for digests: a vote refuses
  the last leaf, a digest signed blind still takes it.
- More than one key at a time.
- Through the Rust library on a device: a key created, a first leaf set. On the Nano S Plus it
  has read the key and signed two votes, a migration and three plain messages (above); its
  other commands have run against the emulator only. It has no USB transport for Windows or
  macOS.

## Layout

```
core/      the scheme, the leaf record, the reading of a Squads vote and of a key migration:
           portable C99, no allocation
app/       the Ledger app (Nano S Plus): seed, flash, screen, commands
host/      the host's side as a Rust library: the app's commands, the salt search, every
           signature checked before it is handed over
tools/     xmsstool: salt search, verification, public key, from the command line
refgen/    the reference crates, Blueshift's and Anza's, behind one command (Rust)
test/      the desktop tests, the fuzzing harnesses, the published vectors, what the sessions
           on a device printed, and a page on what each test script checks
formal/    a TLA+ model of the leaf record
demo/      a Squads multisig member that votes with the app's key (Rust, Python)
scripts/   build and test scripts
```

## Build and test

```
scripts/env_check.sh              # what the scripts expect to find
scripts/test_all.sh --no-device   # the desktop tests: a C compiler and its sanitizer
                                  # libraries, Python 3, Rust and, the first time, the
                                  # network (crates.io and GitHub)
scripts/test_all.sh               # and the app in the emulator: the Ledger SDK
                                  # (BOLOS_SDK), arm-none-eabi-gcc, Speculos, ledgerblue
```

Each step is a script of its own (`test_native.sh`, `test_state.sh 600`, `build_app.sh`,
`test_emulator.sh`, ...). Build products go outside the source tree: to `$XMSS_BUILD`, by default
`~/solana-pq-build`, and the app to `$XMSS_APP_BUILD`, by default `~/ledger/solana-xmss` (give
either as an absolute path). We build with Rust 1.100; the reference crates ask for 1.89 or later,
and `demo/squads` for 1.97.1. The SDK is looked for in `~/ledger/sdk27` unless `BOLOS_SDK` is set,
and the Python environment of Speculos in `~/ledger/venv` before the `PATH`. `sh formal/check.sh`
runs the model; it needs Java, and took 13 minutes on GitHub's runner. `scripts/test_fuzz.sh` is
run apart: it needs clang with libFuzzer. The Rust library builds on its own: `cargo test` in
`host/` needs a C compiler and nothing of the Ledger SDK.

`scripts/device_install.sh` and `scripts/device_session.py` are for a session on a real
Nano S Plus: a key, two Squads votes and a migration to read on the screen, then signatures of
plain messages, with the time each step takes. They were run on one on 2026-12-19 ("On a Nano S
Plus" above). The session is also rehearsed on the emulator (`scripts/device_rehearsal.sh`),
which needs `ledgerblue` next to Speculos.

The session, like the one of the Rust library, chooses neither of two things for the person.
A key with no first leaf is given the one `--first N` says (`--first 0` for a key that has
never signed), and without it the session stops: a key just created is the one the seed always
gives, and may have signed before. A device that holds another key keeps it, and the session
stops, unless `--replace` is given: the key replaced would have to be told its first leaf
again. The run on the Nano S Plus predates this: its session, having just created the key,
set leaf 0 without being told to (`test/device_2026-12-19.txt`).

## Found a mistake?

Please open an issue, also for a security flaw: nothing here holds real funds, so it can be said in
the open.
If the flaw is also in Blueshift's or Anza's code, please tell them first, and in private.

## License

MIT, see `LICENSE`. Four parts come from elsewhere and keep their own terms, given in `NOTICE`:

- the app's command loop and the frame of its Makefile, from Ledger's `app-btec` (Apache-2.0);
- the Keccak permutation of the app, from the eXtended Keccak Code Package (CC0);
- the Keccak permutation of the portable core, after `tiny_sha3` (MIT);
- the test vectors in `test/vectors/`, unmodified copies from `blueshift-gg/solana-xmss` (MIT).
