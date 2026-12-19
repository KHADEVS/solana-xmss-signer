//! Reference cases for the device's own reading of a vote
//! (`core/squads_vote.c`): what Vector's SDK and Squads' addresses give, one
//! case a line.
//!
//! ```text
//! vote <member> <nonce> <multisig> <index> <bump> <0 approve, 1 reject>
//!      <valid until> <leaf> <proposal> <digest> <message> <multisig, base58>
//! base58 <address, hex> <address, base58>
//! ```
//!
//! The digest is the one `vector_signer::prepare` returns for the vote's
//! transaction, and the message what its XMSS key signs. The device is given
//! the fields before the proposal, and must find the rest by itself. The
//! cases are the same at every run.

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

fn number(case: u32, what: &str) -> u64 {
    u64::from_le_bytes(*bytes(case, what).first_chunk().unwrap())
}

pub fn print(cases: u32) {
    for case in 0..cases {
        let mut public_key = [0; PUBLIC_KEY_LEN];
        public_key[..32].copy_from_slice(&bytes(case, "key"));
        public_key[32..].copy_from_slice(&bytes(case, "key, the end")[..PUBLIC_KEY_LEN - 32]);
        let member = VectorKey::new(Xmss::new(public_key));
        let nonce = bytes(case, "nonce");
        let multisig = Address::from(bytes(case, "multisig"));
        let payer = Address::from(bytes(case, "payer"));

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
            valid_until: Some(valid_until),
            ..Options::default()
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
