# A Squads member with a post-quantum key on a device

A 2-of-3 [Squads v4](https://github.com/Squads-Protocol/v4) multisig in which one member's key is
an XMSS key held by the Ledger app of this repository. The member votes through Blueshift's
[Vector](https://github.com/blueshift-gg/vector): the device shows the vote and signs the digest
of its transaction, a verifier program checks the signature on chain, and Vector signs the vote
for the member's account. The Squads program is the one on mainnet, unchanged: it only sees a
member that signed. At the end the account moves to the device's next key, which the device
names itself, and goes on voting.

**Local only: a test runtime or a validator on this machine, and the Ledger emulator. Nothing is
sent to a public cluster. See "What it does not show" before drawing anything from it.**

## What runs

| Piece | Where it comes from |
|---|---|
| Squads v4 | The program at `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf`, read from a public mainnet node by `fetch_mainnet.py`, with its config account and treasury. It has no upgrade authority and was last deployed in slot 302,582,236, so its bytes are final. Their SHA-256 is pinned in `src/main.rs`. Without the loader's zero padding the hash is `d4866083…cbf2fac`, the on-chain hash [OtterSec's registry](https://verify.osec.io/status/SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf) gives for the program (it reads the chain, and lists no verified build of the source). |
| Vector | 0.2.0-rc.2: the build inside the `vector-testing` crate. |
| XMSS verifier | `vector-xmss` 0.1.0-rc.2: Blueshift's own build, `tests/verifiers/xmss.so` of their repository at `a4b38f5`, hash pinned. |
| The key | The app of this repository in Speculos (Nano S Plus), scheme "Blueshift 0.3". `device.py` plays the user: it reads the screen, signs only if it says the vote it was asked to cast or the account it was asked to move, and presses the buttons. |
| The other keys | Alice, Bob, the relayer and the payer are Ed25519 test keys derived from fixed strings in `src/chain.rs`. They are in the open and good for nothing else. |
| The runtime | One of two, with the same programs, accounts and steps. [Mollusk](https://github.com/anza-xyz/mollusk) 0.16.0, which Vector's tests use, runs the programs' real code inside the demonstration's process. Or a `solana-test-validator` of Agave 4.3.0, the release Vector's workspace names, started with mainnet's feature set as Vector's own end-to-end tests start theirs: every transaction is then a signed V1 transaction sent to it over RPC. |

Squads' instructions are encoded by hand in `src/squads.rs`, from the program's source. Nothing
of Squads' SDK is linked.

## The run

In Mollusk (`scripts/demo_squads.sh`):

```
1. The programs
   Squads v4       SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf  from mainnet, slot 483167215
                   sha256 dec8d3e0fae58c7c8f2416e5f67c25e673f047afd6dd2bba4a47e0b29a01d34c
                   last deployed in slot 302582236, upgrade authority: none
   Vector          vector6ET6FCE7SuVSX4sySruk7LmVKbgrHKfGZMeny  vector-testing 0.2.0-rc.2
   XMSS verifier   xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt  Blueshift's build
                   sha256 f2d4698d17bc5f03e9aeb4a42718e4fdca3c62e5de9cecea307b16e019c97bd8
   Runtime         Mollusk 0.16.0, in this process

2. The device
   XMSS public key   af5799f6ef13c916dff5d19c16871485b0c9a53f4b4c8403bbc8a5d2c84f11f78fc78a93f10c2a096e
   Vector account    DwosRp8pP7FMNPPxRHR4Q1nnU478dVNWz7QgFbNqdhKS
   created on chain (9494 compute units), lowest leaf 0
   blind signing     off, as on a new install: no vote below needs it

3. A 2-of-3 Squads multisig
   multisig   Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
   vault      CBDRVuQARmBajESpgUemUi54DLXYg3fg4ck1rV7H46KG  10 SOL
   members    DwosRp8pP7FMNPPxRHR4Q1nnU478dVNWz7QgFbNqdhKS  votes: the device
              8MAVvV52r4mSt5dLaBQZh1hg2u9poZsFT4RKF8kUY5JS  Alice, an ordinary key
              5Vg21MtkfMjLCKBqxuk7t3sz8zj5aZHxN9yWDVhYJSwR  Bob, an ordinary key

4. Proposals
   #1  1 SOL to 8FzQYpt1d4iKZqqkVZZJj3VoRSH7eVu5m45kdd9YStFJ  approved by Alice, 1 of 2
   #2  9 SOL to EdzCWC3ifxmF3Mjv9v6yxq8KFBAtFHosSsqhTJy5Vvkn  approved by Bob, 1 of 2
   refused: executing #1 with one approval (Squads: InvalidProposalStatus)

5. The device approves proposal 1
   cancelled on the device: nothing signed, its next leaf is still 0
   refused: the vote sent straight to Squads, unsigned (Anchor: AccountNotSigner)
   refused: the vote with zeros for a signature (the verifier: MissingRequiredSignature)
   refused: the vote without the instructions that check the signature (Vector: NotAdvanced)
   the device is told the vote: approve #1, until slot 483167395, at leaf 0
      on the device    Review: Squads vote
      on the device    Vote: Approve
      on the device    Multisig: Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
      on the device    Transaction: #1
      on the device    Valid until: slot 483167395
      on the device    Leaf: 0 of 256
      on the device    Sign vote
   it signed the digest of the transaction Vector's SDK prepared: fdff2bd723b80b523da6b0f0aa2eb870b8bf4becae0ee0417ed36cb69be3bcf5
   3 instructions (Verify, Advance, Passthrough), 1509 bytes as a V1 transaction (limit 4096)
   its only Ed25519 signature is the sender's, here a relayer: the member has no such key
   refused: the same signature on a vote for #2 (Vector's Advance: MissingRequiredSignature)
   refused: one bit of the signature changed (the verifier: MissingRequiredSignature)
   landed (49832 compute units): #1 is Approved, 2 of 2
   the account's lowest leaf is now 1
   refused: the same transaction sent again (the verifier: LeafUsed)

6. Execution
   Alice executes #1: the receiver has 1 SOL, the vault 9 SOL

7. The device rejects proposal 2
   the device is told the vote: reject #2, until slot 483167415, at leaf 1
      on the device    Review: Squads vote
      on the device    Vote: Reject
      on the device    Multisig: Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
      on the device    Transaction: #2
      on the device    Valid until: slot 483167415
      on the device    Leaf: 1 of 256
      on the device    Sign vote
   it signed the digest of the transaction Vector's SDK prepared: 5b45f04ae5c4aaf4d22c81c599d597e1ab05fa92c626d2b9b419ad3819980b97
   signed at leaf 1 but sent after slot 483167415: refused (Vector: Expired)
   the chain still waits at leaf 1; the device is at 2, and leaf 1 signs nothing else
   the device is told the vote: reject #2, until slot 483167566, at leaf 2
      on the device    Review: Squads vote
      on the device    Vote: Reject
      on the device    Multisig: Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
      on the device    Transaction: #2
      on the device    Valid until: slot 483167566
      on the device    Leaf: 2 of 256
      on the device    Sign vote
   it signed the digest of the transaction Vector's SDK prepared: b0486deeba8549970d0523f4767405156813448cdc58fc651c63d02425d719bd
   signed again at leaf 2: landed (49568 compute units), #2 holds one rejection
   device and chain are both at leaf 3
   refused: the expired vote, sent once more (the verifier: LeafUsed)

8. The same bytes, signed as a plain message
   refused by the device: blind signing is off, and nothing is asked
   blind signing turned on in the device's menu
      on the device    Sign with: XMSS key
      on the device    Message: 7dc9cf4e43bedb09a600b0612bed20a5f57dd1e34f4eafb6570e1f741e15470e
      on the device    Leaf: 3 of 256
      on the device    Approve
   a vote for #2, shown to the user as a "Message": refused (the verifier: MissingRequiredSignature)
   #2 still has one approval, Bob's
   blind signing turned off again: no signature below needs it

9. One vote on the screen, another in the transaction
   the device is told the vote: reject #2, until slot 483167566, at leaf 4
      on the device    Review: Squads vote
      on the device    Vote: Reject
      on the device    Multisig: Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
      on the device    Transaction: #2
      on the device    Valid until: slot 483167566
      on the device    Leaf: 4 of 256
      on the device    Sign vote
   it signed the digest of the transaction Vector's SDK prepared: ac2d329815f512a58106c226833b604d185b361999485f099e3cccc7addca325
   the same signature, in the transaction that approves #2: refused (the verifier: MissingRequiredSignature)
   #2 is as it was: Bob's approval, the device's rejection

10. The account moves to the device's next key
   the device works out the key of its next tree, from its own seed:
   2c3aa452123dc04cf2788321b1b7e6fe6754e90ca1aac1523c320c962b69ff7d79af66ca88bb34688a
   the device is told the account, until slot 483167576, at leaf 5: not the key
      on the device    Review: Key migration
      on the device    Account: DwosRp8pP7FMNPPxRHR4Q1nnU478dVNWz7QgFbNqdhKS
      on the device    New key: This device, tree 1
      on the device    Valid until: slot 483167576
      on the device    Leaf: 5 of 256
      on the device    Sign migration
   it signed the digest of the transaction Vector's SDK prepared for that key: 5d3f149e5a692317979b7a10f05b05ff92d4b5b818cee637624a47838ed15938
   refused: the same signature, in a migration to another key (the verifier: MissingRequiredSignature)
   landed (43255 compute units): the account, at the same address, holds the new key, lowest leaf 0
   the device is told the vote: approve #2, until slot 483167576, at leaf 6
      on the device    Review: Squads vote
      on the device    Vote: Approve
      on the device    Multisig: Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
      on the device    Transaction: #2
      on the device    Valid until: slot 483167576
      on the device    Leaf: 6 of 256
      on the device    Sign vote
   it signed the digest of the transaction Vector's SDK prepared: a5a10b1299f7d1fbe230f2f8615c6efcdb10a1eb79265eda2498e58e761f25b5
   refused: that approval of #2, signed with the key the account left (the verifier: MissingRequiredSignature)
   the device creates that key in its slot: the same seed gives it again, first leaf 0
   #3  1 SOL to 8FzQYpt1d4iKZqqkVZZJj3VoRSH7eVu5m45kdd9YStFJ  approved by Alice, 1 of 2
   the device is told the vote: approve #3, until slot 483167576, at leaf 0
      on the device    Review: Squads vote
      on the device    Vote: Approve
      on the device    Multisig: Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
      on the device    Transaction: #3
      on the device    Valid until: slot 483167576
      on the device    Leaf: 0 of 256
      on the device    Sign vote
   it signed the digest of the transaction Vector's SDK prepared: 238dfda786033b4c4a1700f073907392a3cf46fa510fc4176cad68a564a4bec7
   landed (49834 compute units): #3 is Approved, 2 of 2, the device's vote cast with its new key

126 checks passed
```

The device is not given the digests printed above. It is told what each vote is, in 114 bytes,
builds the vote's transaction and hashes it itself. The run then holds its signature against
the digest Vector's SDK gives the transaction it prepared, and its screens against the vote.
The migration of section 10 goes the same way, in 104 bytes that do not hold the new key.

The slot is the one the mainnet node answered at when the program was fetched, and the digests
follow from it. For one fetch the run is the same every time: the emulator's seed is a fixed test
phrase.

### On a validator

`scripts/demo_squads_validator.sh` runs the same steps against a local validator. The addresses,
the refusals and the programs that give them are the same. These lines are new or differ:

```
The validator runs mainnet's feature set: 258 of the 287 features this release knows are on, on both.

   Runtime         a local validator, version 4.3.0, at http://127.0.0.1:8899

   refused: the vote in the member's name, zeros where its signature would be (the validator, before any program: SignatureFailure)
   the device is told the vote: approve #1, until slot 185, at leaf 0
      on the device    Valid until: slot 185

   landed (49830 compute units): #1 is Approved, 2 of 2
   sent as a V1 transaction of 1497 bytes, the relayer's signature in it
   the relayer paid 5000 lamports for it, the member's account nothing

   signed at leaf 1 but sent after slot 197: refused (Vector: Expired)
   signed again at leaf 2: landed (49568 compute units), #2 holds one rejection

   the device is told the account, until slot 395, at leaf 5: not the key
   landed (43255 compute units): the account, at the same address, holds the new key, lowest leaf 0
   sent as a V1 transaction of 1517 bytes, the relayer's signature in it
   landed (49828 compute units): #3 is Approved, 2 of 2, the device's vote cast with its new key

The validator put 24 transactions in blocks; 13 of them failed there, each with the error named above

128 checks passed
```

- **The feature set.** The script lists the features of the local validator and of mainnet with
  the `solana` CLI of the same release and stops if the two lists differ. Transaction V1
  (SIMD-0385) is one of the 258 that are on.
- **Real transactions.** Each one is compiled as a V1 message, signed with Ed25519 by its
  ordinary signers and sent as bytes. The validator checks those signatures: a vote in the
  member's name with zeros where the member's signature would be is turned away by its
  `simulateTransaction` before any program runs, and the run does not send that one.
- **Refusals in blocks.** A transaction that a program refuses is sent all the same. It lands
  in a block as a failed transaction, with the error the validator's simulation gave, and its
  sender pays the fee. Thirteen of the twenty-four transactions of the run are such failures.
- **1,497 bytes, not 1,509.** 1,509 is what Vector's SDK counts before it lets a key sign: a V1
  transaction with its four limits set. The transaction sent sets two, the compute unit limit
  (1,400,000) and the loaded accounts data size limit (64 MiB), the defaults of Vector's
  TypeScript SDK, and is 12 bytes shorter.
- **From run to run.** The local chain is a new one each time and starts at slot 0. Vector
  makes an account's first nonce from the latest slot hash, so the digests differ in every
  run, and the slots by a few. The compute units follow by a few units: 49,830 and 49,826 for
  the approval in two runs, 49,832 in Mollusk.

### Through the Rust library

`DEMO_HOST=library scripts/demo_squads.sh` runs the same steps with another host: every command
to the app is sent by the Rust library of this repository ([host](../../host/README.md)), and
`device.py` is only the person at the device, who reads the screens and presses the buttons.
The run prints one more line and counts more checks:

```
   commands          sent by the Rust library (host/); device.py is only the person

154 checks passed
```

Every other line of the run is the same: the digests, the transactions, the refusals. The
validator run takes the same setting and ends on `156 checks passed`. What changes is who does
the host's work:

- For each vote the library is handed the vote and the message Vector's SDK wants signed for
  the transaction it prepared (`sign_vote_for`), and for the migration the same
  (`sign_migration_for`). It works out what the device would sign and asks the device only if
  the two agree.
- It searches the salt and hands back a signature it has verified under the device's key. The
  run then has the C verifier and Blueshift's crate check it again.
- The key is created through the library, as the person approves it on the device, and so is
  the next one in section 10. The run checks each against the key Blueshift's crate builds from
  the emulator's seed.

## What the run establishes

- The mainnet Squads program takes a Vector account as a member and counts its vote. The member's
  address is not a point of the curve, so no Ed25519 key exists for it: the only way to its
  signature is a signature of the XMSS key that the verifier accepts. That holds as long
  as the two programs do: Vector's Readme says an account trusts "its verifier and whoever can
  upgrade it", and whoever can upgrade Vector is in the same place. Squads has no upgrade
  authority.
- The signature that the device makes is that signature. The host tells it what the vote is, in
  114 bytes, and gets back 1,037 bytes; nothing else from the device goes on chain. The device
  is given neither the transaction nor its digest. It builds both, and what it signs is the
  digest Vector's SDK computes for the transaction the host then sends.
- What the screen says is what the signature does. The run compares every screen of every vote
  with the vote of the transaction, and stops at any other text. In section 9 the device shows
  a rejection of #2 and its signature is put in the transaction that approves #2: the verifier
  refuses it.
- One signature approves one transaction. Moved to a vote on another proposal, bent by one bit,
  sent a second time or sent after its last slot, it is refused; the run names the program that
  refuses it.
- The leaf counters hold together. A vote cancelled on the device spends nothing. A signature that
  expires has spent its leaf on the device and not on chain; the next one takes the next leaf,
  and the chain then moves past both.
- The account can leave its key for the device's next one, and the device reads that too. In
  section 10 the host names the account and no key. The device signs the `Migrate` to the key
  of its own next tree and the `Initialize` that brings it, in one transaction, as the digest
  Vector's SDK gives that transaction. The same signature in a migration to any other key is
  refused. Once it has landed, the account holds the new key at the same address, a vote signed
  with the key it left is refused, and the device, having created the new key in its slot,
  approves a third proposal with it. On the validator the migration is one V1 transaction of
  1,517 bytes, about 43,250 compute units.
- No vote needs blind signing. The device starts as a new install, where the setting is off,
  and signs every vote and the migration that way. Asked in section 8 for a signature of 32 bytes
  it cannot explain, it refuses and asks nothing, until the setting is turned on in its menu. The
  run turns it off again after that one signature.
- What the screen names is what is signed: the digest of a vote, signed as a "Message" in
  section 8, is not a vote. This does not make blind signing safe. The same digest sent as a
  "Vector digest", or SHA-256("vector:" || digest) sent as a "Message", would give the vote's
  signature, and the screen would show hex. The setting is what stands in the way.
- A validator under mainnet's feature set accepts the vote as it would be sent: one V1
  transaction of 1,497 bytes, about 49,800 compute units, one Ed25519 signature. Whoever sends
  it pays the fee, 5,000 lamports here. The member's account pays nothing, and its balance does
  not change.

Each signature is also checked off chain before it is sent, by this repository's C verifier and
by Blueshift's `solana-xmss` crate. `scripts/demo_squads_catches.sh` plants a fault (every vote
is put to the device for the transaction after the one named) and expects the run to stop at
the screen. It does the same through the library, where the fault is in what the person expects
to read: the first vote is cancelled on the device, and the run stops there.

## What it does not show

- **Mainnet.** The validator is one node on this machine, started from a test genesis with the
  three programs and the two Squads accounts put into it. Its feature set is mainnet's as the
  4.3.0 release knows features. No transaction of this demonstration went to a public cluster.
  Vector is there now. On 2026-12-26 public nodes held this very build at its address, byte for
  byte: on mainnet since 2026-12-24, on devnet since the day before. Blueshift's README still
  said that day "Vector 2.0 is not deployed and no audit of it is complete". The XMSS verifier
  is not there: its README says "Unaudited, and not deployed", and on both clusters its address
  held a program of 136 bytes, where this build has 13,768. The votes above name that address,
  so no public cluster could check them yet. Both programs are release candidates.
- **A real device.** This demonstration drives the app in Speculos, where `device.py` reads the
  screens. On a Nano S Plus an earlier build of the app has signed two votes and a migration as
  Vector 0.2.0-rc.1 laid them out, made up by `scripts/device_session.py` and sent to no chain,
  with a person answering on the device: the command that signs, after the approval, takes about
  150 ms there ([test](../../test/README.md#on-a-nano-s-plus-2026-12-19) has the run). For two
  more votes and a migration the person typed back what the device showed, without having been
  given it: the lines were the ones signed, but for a zero mistyped in the slot, twice. Two more
  votes and a migration were signed there through the Rust library.
- **What the transaction voted on does.** The screen says approve or reject, the multisig, the
  transaction's number and the last slot. It does not say that #1 pays 1 SOL, or to whom: that
  is an account on chain, which the device does not see, and the person has to read it
  somewhere they trust. The multisig is an address of 44 characters to compare.
- **The end of blind signing.** Only a Squads vote and a migration to the device's own next key
  are read. Anything else a vector account does is still a digest shown as 64 hex characters,
  which the app signs once blind signing is turned on (section 8).
- **A key that runs out.** The migration here is signed at leaf 5, with 250 leaves left. One
  signed at a key's last leaf cannot be signed again once it has expired, and that case is not
  run on a chain here.
- **Squads' apps.** Only the program is exercised. Squads' interface, SDK and CLI are not
  involved.
- **In Mollusk alone**, less than that: Mollusk does not check the Ed25519 signatures of
  ordinary signers, charge fees, or receive a serialized transaction. The validator run is
  there for those three.

## Running it

```
scripts/build_app.sh               # the app, for the emulator
scripts/build_tools.sh             # xmsstool and refgen
scripts/demo_squads.sh             # fetches the two programs on its first run, then the demonstration
scripts/demo_squads_catches.sh     # the same with a fault planted: it must fail
scripts/demo_squads_validator.sh   # the demonstration on a local validator
DEMO_HOST=library scripts/demo_squads.sh   # the commands sent by the Rust library (host/)
```

`RUST_LOG=debug scripts/demo_squads.sh` adds the programs' own logs. The Squads program is
AGPL-3.0 and stays out of this repository: the script fetches it into `$XMSS_BUILD`.

The validator run needs `solana-test-validator` and `solana` of
[Agave 4.3.0](https://github.com/anza-xyz/agave/releases/tag/v4.3.0) in `$AGAVE_BIN` (default
`$XMSS_BUILD/agave-4.3.0/solana-release/bin`), and the network: the validator copies mainnet's
feature set when it starts. The script starts it on ports 8899, 8900 and 9900 with a ledger in
`$XMSS_BUILD`, and stops it when the run ends.

`Cargo.lock` started from the lock file of `vector-xmss`, to build the same versions of the
runtime that Blueshift tests with.
