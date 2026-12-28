# The tests, and a day on a device

The long version of two parts of the [main page](../README.md): what each script checks, and what
the app did on a Nano S Plus.

## The scripts

Every script runs on Linux (we use WSL) and prints what it checked.

| Script | What it shows |
|---|---|
| `scripts/test_native.sh` | The C core against 36 published test vectors (`test/vectors`): those of Blueshift's `solana-xmss` 0.1.0 (14) and of its two open pull requests (14, and 8 made with Anza's draft code). They give 70 cases: 24 signatures reproduced byte for byte (12 for Blueshift 0.3, 8 for 0.4 and 4 for Anza's draft; the 8 signed by Anza's code with their salt found again) and 46 verification verdicts. On one signature of our own for each of the three schemes, every flipped byte of the signature or of the key is refused. The check of a parameter set is held to each of its bounds and to one step past it, and the salt search to its bound. Three sets of our own at the edges of what that check lets through (the smallest sizes, the largest ones, a tree of 65,536 leaves) sign and verify. |
| `scripts/test_tools.sh` | The command-line tools against each other: from the same seed, `xmsstool` and the reference crates find the same public key, for the three schemes. A leaf or a counter that is not a number is refused, and so is a leaf the tree does not have. |
| `scripts/test_reference.sh [--full]` | The C core against Blueshift's crates built from source, on seeds of our own, the same at every run: four keys of each of the two generations, ten signatures by each. `--full` signs at all 256 leaves of the first key of each. |
| `scripts/test_state.sh [lives]` | The leaf record under a random host, on a simulated flash that loses power before, during and after writes (seven outcomes) and loses pages at rest. A key that signs nothing is told why: a record with any one bit changed is not believed, and does not pass for a slot never written. |
| `scripts/test_state_catches.sh` | The state test fails on each of 18 faults planted in the record code. |
| `formal/check.sh` | A TLA+ model of the leaf record, checked with TLC: power lost at every step, pages lost at rest, the slot given to another key and back, a host free to send anything. No error over 23.7 million states at the bounds of `formal/Signer.cfg` (two keys, two messages, two counters, two leaves, four record writes, two pages lost). The model fails on each of 9 planted faults, and fails without the person's rule ("Restoring a seed" on the main page), which shows the rule is needed and not decoration. |
| `scripts/test_harness_fails.sh` | The vector test fails on each corrupted case file. |
| `scripts/test_vote.sh` | The device's reading of a Squads vote against Vector's SDK. For 64 votes (`test/vote_cases.txt`, written by `vector-signer` 0.2.0-rc.2 through `demo/squads`), the C code finds the same proposal address, the same digest and the same message to sign from the 114 bytes a host sends, and every one of those bytes reaches the digest. The test fails on each of 15 changed cases. `scripts/vote_cases.sh` makes the cases again with the SDK and compares. |
| `scripts/test_migrate.sh` | The device's reading of a migration to another XMSS key against Vector's SDK. For 48 migrations (`test/migrate_cases.txt`, written and made again the same way), the C code finds the same hash of the new key, the same digest and the same message to sign from the 104 bytes a host sends and the new public key. Every one of those bytes, every byte of the key and the leaf reach the digest. The test fails on each of 11 changed cases. |
| `scripts/test_sanitizers.sh [lives]` | The vector, vote, migration and state tests once more, built with AddressSanitizer and UndefinedBehaviorSanitizer: no report. The run fails on each of 5 faults planted in the core, each stopped by a sanitizer: a vote read one byte past its end, a buffer one short in the vote reader, in the scheme and in the record code, and a shift the wrong way. |
| `scripts/test_fuzz.sh [seconds] [workers]` | Four readers of bytes from outside, in three harnesses (`test/fuzz`), under libFuzzer with the same two sanitizers: the core's readers of a vote and of a migration, held to what the screen shows of them and to one digest per verdict, leaf, last slot, key and payer; the verifier of the three schemes, which accepts the signatures made for it and nothing changed from them; and `xmsstool`'s command line. The app's own command loop is not under the fuzzer: the emulator test and the walk, below, cover it. Ten minutes each on 4 workers: 60.3 million, 8.7 million and 39.2 million inputs, nothing found. The run fails on each of 9 faults planted in that code. It needs clang and is not part of `test_all.sh`; the fuzzer draws its inputs, so two runs are not the same. |
| `scripts/test_emulator.sh` | The app in Speculos, for the three schemes, against the scheme's own crate (Blueshift's two generations, Anza's draft): the key is the one the seed gives (derived again on the host, public key built by that crate), signatures verify with its verifier and equal its signer's output byte for byte (Blueshift's signer draws its salts at random, so it is given the one the app used; Anza's works out its own), the screen shows what is signed, and the record holds through refusals and a restart. A first leaf of 0 is asked as one that the key must never have signed before, any other as one below which no leaf signs again; a key asked for where the slot holds one is shown the key that gives way, and a refusal leaves that key as it was. A Squads vote is shown in words and signed as Vector's digest of its transaction, which the test computes apart from the app, in code checked first against the SDK's answers; the signature holds for that vote and for no neighbour of it. Blind signing is off on a new install: a message and a Vector digest are refused and nothing is asked until the menu turns it on, the votes are signed with it off, and the setting survives a restart and a new key. The key of the next tree, worked out by the app a leaf a call, is the one that crate builds from the seed for that tree. A migration is shown in words and signed as Vector's digest of the transaction that moves the account to that key, computed apart from the app in code checked first against the SDK's answers; the signature holds for that account and that key and for no neighbour of them. Without the device's own next key, or after a restart, there is nothing to sign. The key's last leaf, which no vote takes, signs a migration. |
| `scripts/test_emulator_catches.sh` | The emulator test fails on each of 39 faults planted in the app, 10 of them in the vote, 8 in the migration, 3 in the blind-signing setting and 4 in the questions of a new key and of a first leaf. |
| `scripts/test_emulator_walk.sh` | The app in Speculos against a model of it (`emu_walk.py`): its rules written a second time, in a few lines. A random walk of 400 steps, the same for the same seed: commands a host may send and some it should not, in any order, with a Blueshift 0.3 key. Each is answered as the model says, and the device's key is read after it and compared with the model's, its next leaf and the state of its record. Every question is read on the screen, held against the model, and answered yes or no at random; the app is closed and opened again, blind signing turned over, the next key started again. Every signature that comes out verifies, with the C verifier and with Blueshift's crate, for the message and at the leaf the model says were approved. With seed 1: 1,799 commands, 151 questions, 24 signatures, 3 restarts. The walk keeps one key and stays below its last leaves: the test above covers a new key and the last leaf. |
| `scripts/test_emulator_walk_catches.sh` | The walk fails on each of 8 faults planted in the app and in the record code: a second salt at a signed leaf, a reserved leaf given to another message, a refusal on screen that signs, a signature with no approval, a migration before the next key is whole, 32 bytes asked about with blind signing off, a request asked again that takes a new leaf, and a next key started again and still taken as whole. |
| `scripts/device_rehearsal.sh` | The session written for a real device (`device_session.py`), run against the emulator through the same USB library, with a script in the person's place. It creates a key, signs two votes and a migration to the device's next key only if the screens are the ones the session printed, turns blind signing on when the session asks for it, and approves three messages shown in hex. Every signature verifies with the C verifier and with Blueshift's crate. With another vote expected than the one shown, the vote is cancelled on the device and the session stops. Last, what the session does not do unasked: given no first leaf it stops before it asks the device for a key, at a device that holds another key it stops too and that key stands where it stood, and `--replace` replaces it. It rehearses the session's code and measures nothing. |
| `scripts/test_host.sh` | The Rust library (`host/`), without a device. What it makes of a vote and of a migration equals the answers of Vector's SDK, for the same 64 and 48 cases, screens included. It verifies or refuses 30 of the published test vectors as their files say, and its search accepts the salt of each valid one. Against a device that is a script it signs from start to end, command for command and byte for byte, and turns into errors the answers a device should never give: a signature that does not verify under the device's key, a short part, another length, a count of leaves that is not the next, a key that stands below the first leaf it was given, an answer too short to end with a status word, another app. Last, 2,000 scripted devices whose answers are changed at random (cut short, lengthened, a bit turned, another status word, the answer before, silence; 2,332 answers in all): the library panics on none, each of the 587 signatures it hands over is the real one, and a key it reads is byte for byte in the answer it got. |
| `scripts/test_host_catches.sh` | Those tests fail on each of 37 faults planted in the library. With `--emulator`, the checks below fail on each of 4 more, two of which the tests without a device cannot see. |
| `scripts/test_host_emulator.sh` | The library against the app in Speculos, with the rehearsal's script as the person. A session (`host/examples/session.rs`) creates a key and signs two votes and a migration only if the screens are the ones the library said they would be, then three messages; every signature is verified by the library and by Blueshift's crate. With another vote expected than the one shown, the vote is cancelled on the device and the session stops. Then 90 checks of the edges (`host/examples/checks.rs`): each refusal by its name, a request asked twice answered with the same leaf and the same bytes, a transaction that is not the one expected turned away before the device is asked, a cancelled vote that spends nothing, the last leaf, a spent key, and a key of each of the other two schemes. Last, the session is held to what it does not do unasked, as in the rehearsal above, and that check fails when the session is given the option it is expected to stop without (`--first 0`, `--replace`). |
| `scripts/demo_squads.sh` | A use of the key: a Squads v4 multisig, the mainnet program in a test runtime, in which one member's key is the app's. The device shows the vote and its signature approves a proposal through Vector: the funds move. A signature moved to another proposal, changed, replayed or expired is refused, and so is one the user read as a rejection, put in the transaction that approves. Every vote is signed with blind signing off. Then the account moves to the device's next key, in a migration the device reads and whose key it names itself; the key it left is refused, and the new one votes. With `DEMO_HOST=library` every command to the app comes from the Rust library, which is handed what Vector's SDK wants signed. See [demo/squads](../demo/squads/README.md), also for what the run does not show. |
| `scripts/demo_squads_catches.sh` | That run fails when the device is shown another vote than the one to cast, and so does the run through the library when the person expects another vote than the one shown. |
| `scripts/demo_squads_validator.sh` | The same run on a local validator (Agave 4.3.0) whose feature set is mainnet's, compared with mainnet's before each run. Every transaction is a signed V1 transaction sent over RPC, and one that a program refuses lands in a block as a failure. |

The reference crates are built from source at pinned versions (`refgen/Cargo.toml`): crates.io
for Blueshift 0.3, the commits the main page names for Blueshift 0.4 and for Anza's draft.

## On a Nano S Plus, 2026-12-19

On 2026-12-19 the session (`scripts/device_session.py`) ran on a Nano S Plus, firmware 1.7.0,
with the app built from this tree as it stood that day and installed with
`scripts/device_install.sh`. A person answered each question on the device.
`device_2026-12-19.txt` is what the session printed, with our notes.

The app has changed since. Two questions were reworded: a first leaf of 0, and a key
created where the slot holds one (the main page shows both). And it now follows Vector
0.2.0-rc.2, where that day's app followed 0.2.0-rc.1: Vector has another address and its
`Migrate` names who pays, so neither a vote nor a migration is the same bytes to sign. What was
signed that day are the transactions of 0.2.0-rc.1. The app as it is now has run in the emulator
only.

| Step | On the device |
|---|---|
| A key: 256 leaves and the tree above them | 57.5 s; a leaf takes 220 ms (median) |
| A Squads vote or a migration, after the approval | FINISH in 148 to 153 ms (6 signatures), the 1,037 bytes read in 54 to 56 ms |
| The next key, before a migration | 56.7 s and 57.1 s, the same key both times |
| A message signed blind, after the approval | FINISH in 150 to 152 ms (4 signatures), read in 55 to 57 ms |

FINISH checks the salt, writes the record and opens the chains. What START does once the person
has approved (the leaf reserved in flash, the salt base) was not timed.

Four votes, two migrations and four messages were signed at leaves 0 to 9, and every signature
verifies with the C verifier and with Blueshift's crate. The votes and the migrations were made
up for the test: they name no real multisig or account, and went to no chain. The first two votes
and the first migration were signed with "Blind signing" on Disabled; a plain message was refused
then (0x6A93).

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
same a third time, in 55.5 s. The person at the device had the lines to expect when the first
question came up, and says the screens showed them. A plain message was refused (0x6A93),
"Blind signing" being on Disabled, and the key stayed at leaf 13.

The person then turned "Blind signing" on, and the session signed three plain messages at
leaves 13 to 15, verified the same way: FINISH in 142 to 157 ms, the read in 52 to 57 ms.
They had the first and last characters of each message and its leaf to compare with and, asked
afterwards, say the screens showed them. With the setting back on Disabled, a message was
refused again. No answer was lost in any of these runs: what happened twice in the afternoon,
after a plain message was approved, did not happen here, and its cause is still not known.
`device_2026-12-19_host.txt` is what the programs printed.
