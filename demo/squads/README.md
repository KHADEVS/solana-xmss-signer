# A Squads member with a post-quantum key on a device

A 2-of-3 [Squads v4](https://github.com/Squads-Protocol/v4) multisig in which one member's key is
an XMSS key held by the Ledger app of this repository. The member votes through Blueshift's
[Vector](https://github.com/blueshift-gg/vector): the device signs a 32-byte digest, a verifier
program checks the signature on chain, and Vector signs the vote for the member's account. The
Squads program is the one on mainnet, unchanged: it only sees a member that signed.

**Local only: a test runtime and the Ledger emulator. See "What it does not show" before
drawing anything from it.**

## What runs

| Piece | Where it comes from |
|---|---|
| Squads v4 | The program at `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf`, read from a public mainnet node by `fetch_mainnet.py`, with its config account and treasury. It has no upgrade authority and was last deployed in slot 302,582,236, so its bytes are final. Their SHA-256 is pinned in `src/main.rs`. Without the loader's zero padding the hash is `d4866083…cbf2fac`, the on-chain hash [OtterSec's registry](https://verify.osec.io/status/SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf) gives for the program. |
| Vector | 0.2.0-rc.1: the build inside the `vector-testing` crate. |
| XMSS verifier | `vector-xmss` 0.1.0-rc.1: Blueshift's own build, `tests/verifiers/xmss.so` of their repository at `43158f4`, hash pinned. |
| The key | The app of this repository in Speculos (Nano S Plus), scheme "Blueshift 0.3". `device.py` plays the user: it reads the screen, checks it shows the digest, and presses the buttons. |
| The runtime | [Mollusk](https://github.com/anza-xyz/mollusk) 0.16.0, which Vector's tests use. It executes the programs' real code, cross-program calls included, with one instructions sysvar for the whole transaction. |

Squads' instructions are encoded by hand in `src/squads.rs`, from the program's source. Nothing
of Squads' SDK is linked.

## The run

```
1. The programs
   Squads v4       SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf  from mainnet, slot 483167215
                   sha256 dec8d3e0fae58c7c8f2416e5f67c25e673f047afd6dd2bba4a47e0b29a01d34c
                   last deployed in slot 302582236, upgrade authority: none
   Vector          vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV  vector-testing 0.2.0-rc.1
   XMSS verifier   xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt  Blueshift's build
                   sha256 4101a39df21b5155ade468b9f4138c38350b8f55e1c06afb1f1aa83869c1370f

2. The device
   XMSS public key   af5799f6ef13c916dff5d19c16871485b0c9a53f4b4c8403bbc8a5d2c84f11f78fc78a93f10c2a096e
   Vector account    6xHBay7yMNrdTEt6FE5PwNAaDVuiZoLozikUErdjqNrA
   created on chain (12477 compute units), lowest leaf 0

3. A 2-of-3 Squads multisig
   multisig   vuuCC4NQahqjMg7hXsMbptnPHXrSzUeRxmAjd1K17b2
   vault      6umGNjKdXMbQbUvxDSJvbngGuaaEfXFkj6ZSZbqP4fVG  10 SOL
   members    6xHBay7yMNrdTEt6FE5PwNAaDVuiZoLozikUErdjqNrA  votes: the device
              Ezo73Z3XekfEeE65X9MEibxQfxD3YJew1ynTEBWMSQ6d  Alice, an ordinary key
              9PiYmykxWaykFH6K3KxKUqBSpGJraDf2i17pAjAUKdgF  Bob, an ordinary key

4. Proposals
   #1  1 SOL to 2nfFAMvDtg73EeFHebU9zMyeC5fcg39BrjCDavETF9fq  approved by Alice, 1 of 2
   #2  9 SOL to EA8qgxf99JZs6cy7p7fFkd6LzWLcus1TDG3NSpsao54h  approved by Bob, 1 of 2
   refused: executing #1 with one approval (Squads: InvalidProposalStatus)

5. The device approves proposal 1
   refused on the device: nothing signed, its next leaf is still 0
   refused: the vote sent straight to Squads, unsigned (Anchor: AccountNotSigner)
   refused: the vote with zeros for a signature (the verifier: MissingRequiredSignature)
   refused: the vote without the instructions that check the signature (Vector: NotAdvanced)
   to sign: digest d7607c702672b5f5961cdf566d3f58e8bcefa99ca22fc788e48a013254a07c2e
            leaf 0, valid until slot 483167395
      on the device    Sign with: XMSS key
      on the device    Vector digest: d7607c702672b5f5961cdf566d3f58e8bcefa99ca22fc788e48a013254a07c2e
      on the device    Leaf: 0 of 256
      on the device    Approve
   3 instructions (Verify, Advance, Passthrough), 1509 bytes as a V1 transaction (limit 4096)
   its only Ed25519 signature is the sender's, here a relayer: the member has no such key
   refused: the same signature on a vote for #2 (Vector's Advance: MissingRequiredSignature)
   refused: one bit of the signature changed (the verifier: MissingRequiredSignature)
   landed (49833 compute units): #1 is Approved, 2 of 2
   the account's lowest leaf is now 1
   refused: the same transaction sent again (the verifier: LeafUsed)

6. Execution
   Alice executes #1: the receiver has 1 SOL, the vault 9 SOL

7. The device rejects proposal 2
      on the device    Sign with: XMSS key
      on the device    Vector digest: a02e835d8f9edb704b46ee9f99141949259ec64a5054f2ceed24146e18bf0461
      on the device    Leaf: 1 of 256
      on the device    Approve
   signed at leaf 1 but sent after slot 483167415: refused (Vector: Expired)
   the chain still waits at leaf 1; the device is at 2, and leaf 1 signs nothing else
      on the device    Sign with: XMSS key
      on the device    Vector digest: be4f19c602552cd302853e7202d09815b1ef0e805a2c741bbb318e0c033b31e2
      on the device    Leaf: 2 of 256
      on the device    Approve
   signed again at leaf 2: landed (49525 compute units), #2 holds one rejection
   device and chain are both at leaf 3
   refused: the expired vote, sent once more (the verifier: LeafUsed)

8. The same bytes, signed as a plain message
      on the device    Sign with: XMSS key
      on the device    Message: a0e993662e41f2f2bf4e1fa3aa4b2eb2326de9d4823edebc23142f24bf140e58
      on the device    Leaf: 3 of 256
      on the device    Approve
   a vote for #2, shown to the user as a "Message": refused (the verifier: MissingRequiredSignature)
   #2 still has Bob's approval alone

71 checks passed
```

The slot is the one the mainnet node answered at when the program was fetched, and the digests
follow from it. For one fetch the run is the same every time: the emulator's seed is a fixed test
phrase.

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

Each signature is also checked off chain before it is sent, by this repository's C verifier and
by Blueshift's `solana-xmss` crate. `scripts/demo_squads_catches.sh` plants a fault (every
signature asked as a plain message) and expects the run to fail.

## What it does not show

- **A validator.** Mollusk does not check the Ed25519 signatures of ordinary signers (Alice,
  Bob, the relayer), charge fees, or receive a serialized transaction. The 1,509 bytes are
  computed the way Vector's SDK does before it lets a key sign. That is over the 1,232 bytes of
  a legacy transaction: this vote needs V1 transactions.
- **A real device.** The app has only run in Speculos. Signing time on the chip is not measured.
- **What the user approves.** The screen shows 64 hex characters. Nothing on the device says
  which multisig, which proposal, approve or reject, or until which slot. Section 8 is the same
  screen with another title. Section 7 shows why the last slot matters to the person holding the
  device: a signature that expires costs one of the key's 256 leaves.
- **Vector on mainnet.** Blueshift's README says "Vector 2.0 is not deployed and no audit of it
  is complete", and the XMSS verifier's says "Unaudited, and not deployed". Both are release
  candidates.
- **Squads' apps.** Only the program is exercised. Squads' interface, SDK and CLI are not
  involved.

## Running it

```
scripts/build_app.sh             # the app, for the emulator
scripts/build_tools.sh           # xmsstool and refgen
scripts/demo_squads.sh           # fetches the two programs on its first run, then the demonstration
scripts/demo_squads_catches.sh   # the same with a fault planted: it must fail
```

`RUST_LOG=debug scripts/demo_squads.sh` adds the programs' own logs. The Squads program is
AGPL-3.0 and stays out of this repository: the script fetches it into `$XMSS_BUILD`.

`Cargo.lock` started from the lock file of `vector-xmss`, to build the same versions of the
runtime that Blueshift tests with.
