//! Reference cases for the device's own reading of a vote
//! (`core/squads_vote.c`) and of a migration (`core/vector_migrate.c`): what
//! Vector's SDK and Squads' addresses give, one case a line.
//!
//! ```text
//! vote <member> <nonce> <multisig> <index> <bump> <0 approve, 1 reject>
//!      <valid until> <leaf> <proposal> <digest> <message> <multisig, base58>
//! base58 <address, hex> <address, base58>
//! migrate <account> <nonce> <payer> <new public key> <valid until> <leaf>
//!         <key hash> <digest> <message>
//! ```
//!
//! The digest is the one `vector_signer::prepare` returns for the
//! transaction, and the message what its XMSS key signs. The device is given
//! the fields before the proposal, or before the key hash, and must find the
//! rest by itself. The cases are the same at every run.

use sha2::{Digest, Sha256};
use solana_address::Address;
use vector_signer::{prepare, Account as VectorKey, Options};
use vector_xmss::{Leaf, Xmss, PUBLIC_KEY_LEN};

use crate::{hex, squads};

/// 32 bytes for `what` of case `case`.
fn bytes(case: u32, what: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"squads-vote-vectors/")
        .chain_update(case.to_le_bytes())
        .chain_update(what)
        .finalize()
        .into()
}

/// An address for `what` of case `case` that a key can sign a transaction
/// for: Vector's SDK prepares none whose payer is off the curve.
fn signer(case: u32, what: &str) -> Address {
    (0u32..)
        .map(|attempt| Address::from(bytes(case, &format!("{what}, attempt {attempt}"))))
        .find(Address::is_on_curve)
        .expect("an address on the curve")
}

fn number(case: u32, what: &str) -> u64 {
    u64::from_le_bytes(*bytes(case, what).first_chunk().unwrap())
}

/// A public key for `what` of case `case`. No secret stands behind it: the
/// SDK needs none to prepare a transaction.
fn public_key(case: u32, what: &str) -> [u8; PUBLIC_KEY_LEN] {
    let mut key = [0; PUBLIC_KEY_LEN];
    key[..32].copy_from_slice(&bytes(case, what));
    let end = bytes(case, &format!("{what}, the end"));
    key[32..].copy_from_slice(&end[..PUBLIC_KEY_LEN - 32]);
    key
}

pub fn print(cases: u32) {
    for case in 0..cases {
        let member = VectorKey::new(Xmss::new(public_key(case, "key")));
        let nonce = bytes(case, "nonce");
        let multisig = Address::from(bytes(case, "multisig"));
        let payer = signer(case, "payer");

        // The edges first, then anything. A vote that never expires is not
        // one the device signs: the last slot stays below Vector's "never".
        let index = match case {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            _ => number(case, "index"),
        };
        let valid_until = match case {
            0 => 0,
            1 => u64::MAX - 1,
            _ => number(case, "valid until").min(u64::MAX - 1),
        };
        let leaf = match case {
            0 => 0,
            1 => 255,
            2 => 254,
            _ => (number(case, "leaf") % 256) as u32,
        };
        let reject = number(case, "vote") % 2 == 1;

        let (proposal, bump) = squads::proposal_and_bump(&multisig, index);
        let name = if reject {
            "proposal_reject"
        } else {
            "proposal_approve"
        };
        let instruction = squads::vote(name, &multisig, &member.address(), &proposal);
        let options = Options {
            before: &[],
            after: &[],
            valid_until,
        };
        let prepared = prepare(
            &[member.at(nonce, Leaf(leaf))],
            &payer,
            &[instruction],
            &options,
        )
        .expect("a transaction Vector's SDK prepares");
        println!(
            "vote {} {} {} {index} {bump} {} {valid_until} {leaf} {} {} {} {multisig}",
            hex(member.address().as_ref()),
            hex(&nonce),
            hex(multisig.as_ref()),
            u8::from(reject),
            hex(proposal.as_ref()),
            hex(&prepared.digest),
            hex(&prepared.messages[0]),
        );
    }

    // Addresses that start with zeros, or are nothing else, are the ones a
    // base58 encoder gets wrong.
    let mut one = [0; 32];
    one[31] = 1;
    let mut high = [0; 32];
    high[0] = 0xff;
    let mut after_zeros = [0xff; 32];
    after_zeros[..3].copy_from_slice(&[0; 3]);
    for address in [[0; 32], one, high, after_zeros, [0xff; 32]] {
        println!("base58 {} {}", hex(&address), Address::from(address));
    }
}

/// The cases of a migration to another XMSS key.
pub fn print_migrations(cases: u32) {
    for case in 0..cases {
        let account = VectorKey::new(Xmss::new(public_key(case, "migration, key")));
        let new_key = public_key(case, "migration, new key");
        let nonce = bytes(case, "migration, nonce");
        let payer = signer(case, "migration, payer");

        // The edges first, then anything. A key's last leaf is the one meant
        // for its migration.
        let valid_until = match case {
            0 => 0,
            1 => u64::MAX - 1,
            _ => number(case, "migration, valid until").min(u64::MAX - 1),
        };
        let leaf = match case {
            0 => 0,
            1 | 2 => 255,
            _ => (number(case, "migration, leaf") % 256) as u32,
        };

        // The `Migrate`, and in the same transaction the `Initialize` that
        // brings the key, as Vector's Readme asks: a key the verifier
        // refuses then fails both, and the account keeps the key it has.
        let instructions = account
            .migrate(&payer, &Xmss::new(new_key))
            .expect("an XMSS key Vector's SDK migrates to");
        let [migrate, initialize] = &instructions[..] else {
            panic!("an XMSS key takes one Initialize");
        };
        let options = Options {
            before: &[],
            after: std::slice::from_ref(initialize),
            valid_until,
        };
        let prepared = prepare(
            &[account.at(nonce, Leaf(leaf))],
            &payer,
            std::slice::from_ref(migrate),
            &options,
        )
        .expect("a transaction Vector's SDK prepares");
        println!(
            "migrate {} {} {} {} {valid_until} {leaf} {} {} {}",
            hex(account.address().as_ref()),
            hex(&nonce),
            hex(payer.as_ref()),
            hex(&new_key),
            hex(&migrate.data[3..]),
            hex(&prepared.digest),
            hex(&prepared.messages[0]),
        );
    }
}
