# XMSS Signer

A hardware signer for Solana's stateful post-quantum keys. A Ledger app holds the XMSS secret
and the leaf counter; the host does the one step a secure element is too slow for, and a Rust
library ([host](host/README.md)) is that host.

**Prototype. It runs in the Ledger emulator, and has signed on one Nano S Plus, on one day
([below](#on-a-nano-s-plus)). Test keys only, never real funds.**

## Why

The hash-based keys being built for Solana are stateful: those of Blueshift's `solana-xmss`,
which a Vector account can use, and of Anza's draft crate of the same name. Each leaf of a key may
sign once, and two signatures from one leaf give an attacker material to forge others. A careful
software signer saves the leaf before it signs, as Blueshift's `SigningKey` does, and that settles
a crash. An older copy of its key file, or a second machine with the same one, can still sign again
at a leaf already used, without anyone noticing.

A device keeps the secret where the host cannot copy it and the counter where the host cannot wind
it back, and writes the counter to flash before it lets anything out. What it cannot know is the
past of a seed: restored, on a second device, or after the app was installed again, the seed gives
the same key and the record is gone. The app then signs nothing until a person has said where the
key starts ([below](#what-the-device-guarantees)). As far as we know, no hardware wallet signs
these keys yet (December 2026).

## How a signature is made

These schemes use target-sum Winternitz ([DKKW25](https://eprint.iacr.org/2025/055)): the signer
hashes the message with a salt and retries until the 36 digits of the hash add up to a fixed
target. With the parameters on Blueshift's main branch, one salt in 884,205 is accepted. On a Nano
S Plus we measured about 0.3 ms per Keccak with assembly code (in another app of ours), so the
search alone would take minutes on the device. (With the 0.3 parameters, which Vector's verifier
uses today, one salt in 111 is accepted: some 35 ms by the same figure, which the device could
spend. The app keeps one exchange for all three.) The search needs no secret, so the host does it:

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
derived from its secret. That pull request is a draft, and says its formats are not final.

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

Every script runs on Linux (we use WSL) and prints its counts.

| Script | What it shows |
|---|---|
| `scripts/test_native.sh` | The C core against the 70 cases published by the two projects (`test/vectors`): 24 signatures reproduced byte for byte (12 for Blueshift 0.3, 8 for 0.4 and 4 for Anza's draft, from `solana-xmss` PR #2), 46 verification verdicts, and every flipped byte of a signature or key refused. The check of a parameter set is held to each of its bounds and to one step past it, and the salt search to its bound. Three sets of our own at the edges of what that check lets through (the smallest sizes, the largest ones, a tree of 65,536 leaves) sign and verify. |
| `scripts/test_reference.sh [--full]` | The C core against Blueshift's crates built from source, on fresh seeds; `--full` covers all 256 leaves of a key. |
| `scripts/test_state.sh [lives]` | The leaf record under a random host, on a simulated flash that loses power before, during and after writes (seven outcomes) and loses pages at rest. A key that signs nothing is told why: a record with any one bit changed is not believed, and does not pass for a slot never written. |
| `scripts/test_state_catches.sh` | The state test fails on each of 18 faults planted in the record code. |
| `formal/check.sh` | A TLA+ model of the leaf record, checked with TLC: power lost at every step, pages lost at rest, the slot given to another key and back, a host free to send anything. No error over 23.7 million states at the bounds of `formal/Signer.cfg` (two keys, two messages, two counters, two leaves, four record writes, two pages lost). The model fails on each of 9 planted faults, and fails without the person's rule described above, which shows the rule is needed and not decoration. |
| `scripts/test_harness_fails.sh` | The vector test fails on each corrupted case file. |
| `scripts/test_vote.sh` | The device's reading of a Squads vote against Vector's SDK. For 64 votes (`test/vote_cases.txt`, written by `vector-signer` 0.2.0-rc.2 through `demo/squads`), the C code finds the same proposal address, the same digest and the same message to sign from the 114 bytes a host sends, and every one of those bytes reaches the digest. The test fails on each of 15 changed cases. `scripts/vote_cases.sh` makes the cases again with the SDK and compares. |
| `scripts/test_migrate.sh` | The device's reading of a migration to another XMSS key against Vector's SDK. For 48 migrations (`test/migrate_cases.txt`, written and made again the same way), the C code finds the same hash of the new key, the same digest and the same message to sign from the 104 bytes a host sends and the new public key. Every one of those bytes, every byte of the key and the leaf reach the digest. The test fails on each of 11 changed cases. |
| `scripts/test_sanitizers.sh [lives]` | The vector, vote, migration and state tests once more, built with AddressSanitizer and UndefinedBehaviorSanitizer: no report. The run fails on each of 5 faults planted in the core, each stopped by a sanitizer: a vote read one byte past its end, a buffer one short in the vote reader, in the scheme and in the record code, and a shift the wrong way. |
| `scripts/test_fuzz.sh [seconds] [workers]` | The C code that reads what a host sends, under libFuzzer with the same two sanitizers (`test/fuzz`): the readers of a vote and of a migration, held to what the screen shows of them and to one digest per verdict, leaf, last slot, key and payer; the verifier of the three schemes, which accepts the signatures made for it and nothing changed from them; and `xmsstool`'s command line. Ten minutes each on 4 workers: 48.9 million, 6.8 million and 28.0 million inputs, nothing found. The run fails on each of 9 faults planted in that code. It needs clang and is not part of `test_all.sh`; the fuzzer draws its inputs, so two runs are not the same. |
| `scripts/test_emulator.sh` | The app in Speculos, for the three schemes, against the scheme's own crate (Blueshift's two generations, Anza's draft): the key is the one the seed gives (derived again on the host, public key built by that crate), signatures verify with its verifier and equal its signer's output byte for byte, the screen shows what is signed, and the record holds through refusals and a restart. A first leaf of 0 is asked as one that the key must never have signed before, any other as one below which no leaf signs again; a key asked for where the slot holds one is shown the key that gives way, and a refusal leaves that key as it was. A Squads vote is shown in words and signed as Vector's digest of its transaction, which the test computes apart from the app, in code checked first against the SDK's answers; the signature holds for that vote and for no neighbour of it. Blind signing is off on a new install: a message and a Vector digest are refused and nothing is asked until the menu turns it on, the votes are signed with it off, and the setting survives a restart and a new key. The key of the next tree, worked out by the app a leaf a call, is the one that crate builds from the seed for that tree. A migration is shown in words and signed as Vector's digest of the transaction that moves the account to that key, computed apart from the app in code checked first against the SDK's answers; the signature holds for that account and that key and for no neighbour of them. Without the device's own next key, or after a restart, there is nothing to sign. The key's last leaf, which no vote takes, signs a migration. |
| `scripts/test_emulator_catches.sh` | The emulator test fails on each of 39 faults planted in the app, 10 of them in the vote, 8 in the migration, 3 in the blind-signing setting and 4 in the questions of a new key and of a first leaf. |
| `scripts/test_emulator_walk.sh` | The app in Speculos against a model of it (`emu_walk.py`): its rules written a second time, in a few lines. A random walk of 400 steps, the same for the same seed: commands a host may send and some it should not, in any order, with a Blueshift 0.3 key. Each is answered as the model says, and the device's key is read after it and compared with the model's, its next leaf and the state of its record. Every question is read on the screen, held against the model, and answered yes or no at random; the app is closed and opened again, blind signing turned over, the next key started again. Every signature that comes out verifies, with the C verifier and with Blueshift's crate, for the message and at the leaf the model says were approved. With seed 1: 1,799 commands, 151 questions, 24 signatures, 3 restarts. The walk keeps one key and stays below its last leaves: the test above covers a new key and the last leaf. |
| `scripts/test_emulator_walk_catches.sh` | The walk fails on each of 8 faults planted in the app and in the record code: a second salt at a signed leaf, a reserved leaf given to another message, a refusal on screen that signs, a signature with no approval, a migration before the next key is whole, 32 bytes asked about with blind signing off, a request asked again that takes a new leaf, and a next key started again and still taken as whole. |
| `scripts/device_rehearsal.sh` | The session written for a real device (`device_session.py`), run against the emulator through the same USB library, with a script in the person's place. It creates a key, signs two votes and a migration to the device's next key only if the screens are the ones the session printed, turns blind signing on when the session asks for it, and approves three messages shown in hex. Every signature verifies with the C verifier and with Blueshift's crate. With another vote expected than the one shown, the vote is cancelled on the device and the session stops. Last, what the session does not do unasked: given no first leaf it stops before it asks the device for a key, at a device that holds another key it stops too and that key stands where it stood, and `--replace` replaces it. It rehearses the session's code and measures nothing. |
| `scripts/test_host.sh` | The Rust library (`host/`), without a device. What it makes of a vote and of a migration equals the answers of Vector's SDK, for the same 64 and 48 cases, screens included. It verifies or refuses the signatures the two projects published as their files say, and its search finds their salts. Against a device that is a script it signs from start to end, command for command and byte for byte, and turns into errors the answers a device should never give: a signature that does not verify under the device's key, a short part, another length, a count of leaves that is not the next, a key that stands below the first leaf it was given, an answer too short to end with a status word, another app. Last, 2,000 scripted devices whose answers are changed at random (cut short, lengthened, a bit turned, another status word, the answer before, silence; 2,332 answers in all): the library panics on none, each of the 587 signatures it hands over is the real one, and a key it reads is byte for byte in the answer it got. |
| `scripts/test_host_catches.sh` | Those tests fail on each of 37 faults planted in the library. With `--emulator`, the checks below fail on each of 4 more, two of which the tests without a device cannot see. |
| `scripts/test_host_emulator.sh` | The library against the app in Speculos, with the rehearsal's script as the person. A session (`host/examples/session.rs`) creates a key and signs two votes and a migration only if the screens are the ones the library said they would be, then three messages; every signature is verified by the library and by Blueshift's crate. With another vote expected than the one shown, the vote is cancelled on the device and the session stops. Then 90 checks of the edges (`host/examples/checks.rs`): each refusal by its name, a request asked twice answered with the same leaf and the same bytes, a transaction that is not the one expected turned away before the device is asked, a cancelled vote that spends nothing, the last leaf, a spent key, and a key of each of the other two schemes. Last, the session is held to what it does not do unasked, as in the rehearsal above, and that check fails when the session is given the option it is expected to stop without (`--first 0`, `--replace`). |
| `scripts/demo_squads.sh` | A use of the key: a Squads v4 multisig, the mainnet program in a test runtime, in which one member's key is the app's. The device shows the vote and its signature approves a proposal through Vector: the funds move. A signature moved to another proposal, changed, replayed or expired is refused, and so is one the user read as a rejection, put in the transaction that approves. Every vote is signed with blind signing off. Then the account moves to the device's next key, in a migration the device reads and whose key it names itself; the key it left is refused, and the new one votes. With `DEMO_HOST=library` every command to the app comes from the Rust library, which is handed what Vector's SDK wants signed. See [demo/squads](demo/squads/README.md), also for what the run does not show. |
| `scripts/demo_squads_catches.sh` | That run fails when the device is shown another vote than the one to cast, and so does the run through the library when the person expects another vote than the one shown. |
| `scripts/demo_squads_validator.sh` | The same run on a local validator (Agave 4.3.0) whose feature set is mainnet's, compared with mainnet's before each run. Every transaction is a signed V1 transaction sent over RPC, and one that a program refuses lands in a block as a failure. |

The reference crates are built from source at pinned versions (`refgen/Cargo.toml`): crates.io
for Blueshift 0.3, the commits named above for Blueshift 0.4 and for Anza's draft.

## On a Nano S Plus

On 2026-12-19 the session (`scripts/device_session.py`) ran on a Nano S Plus, firmware 1.7.0,
with the app built from this tree as it stood that day and installed with
`scripts/device_install.sh`. A person answered each question on the device.
`test/device_2026-12-19.txt` is what the session printed, with our notes.

The app has changed twice since. Two questions were reworded: a first leaf of 0, and a key
created where the slot holds one (both above). And it now follows Vector 0.2.0-rc.2, where that
day's app followed 0.2.0-rc.1: Vector has another address and its `Migrate` names who pays, so
neither a vote nor a migration is the same bytes to sign. What was signed that day are the
transactions of 0.2.0-rc.1. The app as it is now has run in the emulator only.

| Step | On the device |
|---|---|
| A key: 256 leaves and the tree above them | 57.5 s; a leaf takes 220 ms (median) |
| A Squads vote or a migration, once approved | FINISH in 148 to 153 ms (6 signatures), the 1,037 bytes read in 54 to 56 ms |
| The next key, before a migration | 56.7 s and 57.1 s, the same key both times |
| A message signed blind, once approved | FINISH in 150 to 152 ms (4 signatures), read in 55 to 57 ms |

Four votes, two migrations and four messages were signed at leaves 0 to 9, and every signature
verifies with the C verifier and with Blueshift's crate. The first two votes and the first
migration were signed with "Blind signing" on Disabled; a plain message was refused then (0x6A93).

**What a person read.** For the first two votes and the first migration, nothing records that
the lines were compared with the ones the session printed. For the other two votes and the
second migration the person typed back what the screens showed, without having been given it.
The vote, the first and last characters of the multisig or of the account, the transaction's
number, the new key and the leaf were the ones signed, all three times. The slot was typed
back right once; the other two times a zero was missing or added (`40000007` for 400000007,
`4000000009` for 400000009). The person puts that down to their typing: the screens, they
say, were right.

**Two answers were lost, and we do not know why.** Twice, after a plain message was approved on
the device, the answer never reached the host, and from then on no answer came for any command.
The first time the device still took commands (a request sent again was shown on its screen)
and answered control requests; about fourteen minutes later it left USB and was back within
half a minute, without being unplugged, and the app answered again. Whether the device had
restarted in between was not noted. The second time it stopped answering control requests
too, until it was unplugged. No leaf was lost: a leaf is reserved in flash before the answer
leaves, and the same message asked again got the same one.

After the device was plugged back in we could not make it happen again. The request that had been
lost was answered. The session signed four messages, three through hidapi's hidraw backend and one
through its libusb backend, the one both losses went through. Left idle for five minutes the
device answered 15 questions of 15, and 24 of 24 with a question waiting on its screen for four
minutes (we noted these two counts and did not keep the output). The host was WSL, the device
passed in by usbipd-win, and the app uses the firmware's USB stack: these runs do not tell the
link, the firmware and the app apart. The emulator has not shown it.

**Through the Rust library.** Later the same day the library's own session
(`host/examples/session.rs`) ran on the same device and the same key, every command going
through the library and its hidraw transport. It signed two votes and a migration at leaves 10
to 12, and each signature verifies with the C verifier, inside the library, and with
Blueshift's crate. FINISH took 148 to 149 ms and the read 54 ms; the next key came out the
same a third time, in 55.5 s. The person was sent the lines to expect as the first question
came up, and says the screens showed them. A plain message was refused (0x6A93), "Blind
signing" being on Disabled, and the key stayed at leaf 13.

The person then turned "Blind signing" on, and the session signed three plain messages at
leaves 13 to 15, verified the same way: FINISH in 142 to 157 ms, the read in 52 to 57 ms.
They had been sent the first and last characters of each message and its leaf, and, asked
afterwards, say the screens showed them. With the setting back on Disabled, a message was
refused again. No answer was lost in any of these runs: what happened twice in the afternoon,
after a plain message was approved, did not happen here, and its cause is still not known.
`test/device_2026-12-19_host.txt` is what the programs printed.

## Not done yet

- The cause of the two answers lost on the device (above).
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
test/      the desktop tests, the fuzzing harnesses, the published vectors, and what the
           sessions on a device printed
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
runs the model; it needs Java and takes a few minutes. `scripts/test_fuzz.sh` is run apart: it
needs clang with libFuzzer. The Rust library builds on its own: `cargo test` in `host/` needs a C
compiler and nothing of the Ledger SDK.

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

## License

MIT, see `LICENSE`. Four parts come from elsewhere and keep their own terms, given in `NOTICE`:

- the app's command loop and the frame of its Makefile, from Ledger's `app-btec` (Apache-2.0);
- the Keccak permutation of the app, from the eXtended Keccak Code Package (CC0);
- the Keccak permutation of the portable core, after `tiny_sha3` (MIT);
- the test vectors in `test/vectors/`, unmodified copies from `blueshift-gg/solana-xmss` (MIT).
