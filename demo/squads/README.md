# A Squads member with a post-quantum key on a device

A 2-of-3 [Squads v4](https://github.com/Squads-Protocol/v4) multisig in which one member's key is
an XMSS key held by the Ledger app of this repository. The member votes through Blueshift's
[Vector](https://github.com/blueshift-gg/vector): the device signs a 32-byte digest, a verifier
program checks the signature on chain, and Vector signs the vote for the member's account. The
Squads program is the one on mainnet, unchanged: it only sees a member that signed.

**Local only: a test runtime or a validator on this machine, and the Ledger emulator. Nothing is
sent to a public cluster. See "What it does not show" before drawing anything from it.**

## What runs

| Piece | Where it comes from |
|---|---|
| Squads v4 | The program at `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf`, read from a public mainnet node by `fetch_mainnet.py`, with its config account and treasury. It has no upgrade authority and was last deployed in slot 302,582,236, so its bytes are final. Their SHA-256 is pinned in `src/main.rs`. Without the loader's zero padding the hash is `d4866083…cbf2fac`, the on-chain hash [OtterSec's registry](https://verify.osec.io/status/SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf) gives for the program. |
| Vector | 0.2.0-rc.1: the build inside the `vector-testing` crate. |
| XMSS verifier | `vector-xmss` 0.1.0-rc.1: Blueshift's own build, `tests/verifiers/xmss.so` of their repository at `43158f4`, hash pinned. |
| The key | The app of this repository in Speculos (Nano S Plus), scheme "Blueshift 0.3". `device.py` plays the user: it reads the screen, checks it shows the digest, and presses the buttons. |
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
   Vector          vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV  vector-testing 0.2.0-rc.1
   XMSS verifier   xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt  Blueshift's build
                   sha256 4101a39df21b5155ade468b9f4138c38350b8f55e1c06afb1f1aa83869c1370f
   Runtime         Mollusk 0.16.0, in this process

2. The device
   XMSS public key   af5799f6ef13c916dff5d19c16871485b0c9a53f4b4c8403bbc8a5d2c84f11f78fc78a93f10c2a096e
   Vector account    6xHBay7yMNrdTEt6FE5PwNAaDVuiZoLozikUErdjqNrA
   created on chain (12477 compute units), lowest leaf 0

3. A 2-of-3 Squads multisig
   multisig   Ch1bhhqCLVDDdbBnaYdq3Pxa3rvoFhDqFo9G7nWfUYed
   vault      CBDRVuQARmBajESpgUemUi54DLXYg3fg4ck1rV7H46KG  10 SOL
   members    6xHBay7yMNrdTEt6FE5PwNAaDVuiZoLozikUErdjqNrA  votes: the device
              8MAVvV52r4mSt5dLaBQZh1hg2u9poZsFT4RKF8kUY5JS  Alice, an ordinary key
              5Vg21MtkfMjLCKBqxuk7t3sz8zj5aZHxN9yWDVhYJSwR  Bob, an ordinary key

4. Proposals
   #1  1 SOL to 8FzQYpt1d4iKZqqkVZZJj3VoRSH7eVu5m45kdd9YStFJ  approved by Alice, 1 of 2
   #2  9 SOL to EdzCWC3ifxmF3Mjv9v6yxq8KFBAtFHosSsqhTJy5Vvkn  approved by Bob, 1 of 2
   refused: executing #1 with one approval (Squads: InvalidProposalStatus)

5. The device approves proposal 1
   refused on the device: nothing signed, its next leaf is still 0
   refused: the vote sent straight to Squads, unsigned (Anchor: AccountNotSigner)
   refused: the vote with zeros for a signature (the verifier: MissingRequiredSignature)
   refused: the vote without the instructions that check the signature (Vector: NotAdvanced)
   to sign: digest dc670351c8b7d895c44bb6b3d385480f3a865f5d98682a6d368816ea6594fc65
            leaf 0, valid until slot 483167395
      on the device    Sign with: XMSS key
      on the device    Vector digest: dc670351c8b7d895c44bb6b3d385480f3a865f5d98682a6d368816ea6594fc65
      on the device    Leaf: 0 of 256
      on the device    Approve
   3 instructions (Verify, Advance, Passthrough), 1509 bytes as a V1 transaction (limit 4096)
   its only Ed25519 signature is the sender's, here a relayer: the member has no such key
   refused: the same signature on a vote for #2 (Vector's Advance: MissingRequiredSignature)
   refused: one bit of the signature changed (the verifier: MissingRequiredSignature)
   landed (49771 compute units): #1 is Approved, 2 of 2
   the account's lowest leaf is now 1
   refused: the same transaction sent again (the verifier: LeafUsed)

6. Execution
   Alice executes #1: the receiver has 1 SOL, the vault 9 SOL

7. The device rejects proposal 2
      on the device    Sign with: XMSS key
      on the device    Vector digest: af7b472e19eb45d0fed8219e72c25293e6bb8fd5fc89e77884e331505c8b5279
      on the device    Leaf: 1 of 256
      on the device    Approve
   signed at leaf 1 but sent after slot 483167415: refused (Vector: Expired)
   the chain still waits at leaf 1; the device is at 2, and leaf 1 signs nothing else
      on the device    Sign with: XMSS key
      on the device    Vector digest: 8e568b6d475b572330ceb6658c0248866aab928c451c3f67ec9ce418c543602a
      on the device    Leaf: 2 of 256
      on the device    Approve
   signed again at leaf 2: landed (49458 compute units), #2 holds one rejection
   device and chain are both at leaf 3
   refused: the expired vote, sent once more (the verifier: LeafUsed)

8. The same bytes, signed as a plain message
      on the device    Sign with: XMSS key
      on the device    Message: 136285d93084872658c76286475f46cd3ee5649c1ce2961a8a25b12464a9dfd5
      on the device    Leaf: 3 of 256
      on the device    Approve
   a vote for #2, shown to the user as a "Message": refused (the verifier: MissingRequiredSignature)
   #2 still has Bob's approval alone

78 checks passed
```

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
            leaf 0, valid until slot 178

   landed (49769 compute units): #1 is Approved, 2 of 2
   sent as a V1 transaction of 1497 bytes, the relayer's signature in it
   the relayer paid 5000 lamports for it, the member's account nothing

   signed at leaf 1 but sent after slot 187: refused (Vector: Expired)
   signed again at leaf 2: landed (49462 compute units), #2 holds one rejection

The validator put 18 transactions in blocks; 10 of them failed there, each with the error named above

80 checks passed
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
  sender pays the fee. Ten of the eighteen transactions of the run are such failures.
- **1,497 bytes, not 1,509.** 1,509 is what Vector's SDK counts before it lets a key sign: a V1
  transaction with its four limits set. The transaction sent sets two, the compute unit limit
  (1,400,000) and the loaded accounts data size limit (64 MiB), the defaults of Vector's
  TypeScript SDK, and is 12 bytes shorter.
- **From run to run.** The local chain is a new one each time and starts at slot 0. Vector
  makes an account's first nonce from the latest slot hash, so the digests differ in every
  run, and the slots by a few. The compute units follow by a few units: 49,769 to 49,775 for
  the approval over three runs, 49,771 in Mollusk.

## What the run establishes

- The mainnet Squads program takes a Vector account as a member and counts its vote. The member's
  address is not a point of the curve, so no Ed25519 key exists for it: the only way to its
  signature is a signature of the XMSS key that the verifier accepts.
- The signature that the device makes is that signature. The host sends it the digest of the
  transaction and gets back 1,037 bytes; nothing else from the device goes on chain.
- One signature approves one transaction. Moved to a vote on another proposal, bent by one bit,
  sent a second time or sent after its last slot, it is refused; the run names the program that
  refuses it.
- The leaf counters hold together. A refusal on the device spends nothing. A signature that
  expires has spent its leaf on the device and not on chain; the next one takes the next leaf,
  and the chain then moves past both.
- The app's two ways of signing 32 bytes do not cross. A vote's digest signed as a "Message" is
  not a vote.
- A validator under mainnet's feature set accepts the vote as it would be sent: one V1
  transaction of 1,497 bytes, about 49,800 compute units, one Ed25519 signature. Whoever sends
  it pays the fee, 5,000 lamports here. The member's account pays nothing, and its balance does
  not change.

Each signature is also checked off chain before it is sent, by this repository's C verifier and
by Blueshift's `solana-xmss` crate. `scripts/demo_squads_catches.sh` plants a fault (every
signature asked as a plain message) and expects the run to fail.

## What it does not show

- **Mainnet.** The validator is one node on this machine, started from a test genesis with the
  three programs and the two Squads accounts put into it. Its feature set is mainnet's as the
  4.3.0 release knows features. No transaction of this demonstration went to a public cluster,
  and Vector is not there to receive one: Blueshift's README says "Vector 2.0 is not deployed
  and no audit of it is complete", and the XMSS verifier's says "Unaudited, and not deployed".
  Both are release candidates.
- **A real device.** The app has only run in Speculos. Signing time on the chip is not measured.
- **What the user approves.** The screen shows 64 hex characters. Nothing on the device says
  which multisig, which proposal, approve or reject, or until which slot. Section 8 is the same
  screen with another title. Section 7 shows why the last slot matters to the person holding the
  device: a signature that expires costs one of the key's 256 leaves.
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
