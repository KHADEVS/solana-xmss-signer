//! The two transactions of a Vector account that the device reads instead of
//! signing a digest: a Squads v4 vote, and the account's move to the
//! device's next key.
//!
//! The host says what the vote or the move is. The device builds the
//! transaction and its digest itself and shows what it signs. What the
//! device will sign is worked out here by the same C code it runs
//! (`../core/squads_vote.c`, `../core/vector_migrate.c`), so a host can hold
//! it against the transaction its own SDK prepared before the device is
//! asked anything.

use crate::scheme::base58;

extern "C" {
    fn xsh_vote(
        wire: *const u8,
        len: usize,
        leaf: u32,
        proposal: *mut u8,
        digest: *mut u8,
        message: *mut u8,
    ) -> i32;
    fn xsh_migration(
        wire: *const u8,
        len: usize,
        new_key: *const u8,
        leaf: u32,
        key_hash: *mut u8,
        digest: *mut u8,
        message: *mut u8,
    ) -> i32;
}

/// Vector's "never expires". The device refuses to sign a vote or a
/// migration without a last slot.
pub const NEVER: u64 = u64::MAX;

/// Length of a public key of the scheme Vector's XMSS verifier checks.
pub const PUBLIC_KEY_LEN: usize = 41;

/// A title and the text under it, as the device shows them one after the
/// other. A long text takes several pages on the device.
pub type Screen = (String, String);

/// What the device will make of a request at one leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    /// Vector's digest of the transaction.
    pub digest: [u8; 32],
    /// What the key signs for it: SHA-256("vector:" || digest).
    pub message: [u8; 32],
}

/// A Squads v4 vote cast by a Vector account: `proposal_approve` or
/// `proposal_reject`, with no memo, alone in its transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vote {
    /// The Vector account that votes: a member of the multisig.
    pub member: [u8; 32],
    /// That account's nonce, as the chain has it.
    pub nonce: [u8; 32],
    /// The Squads multisig.
    pub multisig: [u8; 32],
    /// The transaction voted on, as Squads numbers them.
    pub transaction: u64,
    /// The bump of the proposal's address.
    pub bump: u8,
    /// `false` to approve, `true` to reject.
    pub reject: bool,
    /// The last slot the vote may land in.
    pub valid_until: u64,
}

impl Vote {
    /// Length of a vote as the device takes one.
    pub const WIRE_LEN: usize = 114;

    /// The vote as the device takes it.
    pub fn wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[..32].copy_from_slice(&self.member);
        wire[32..64].copy_from_slice(&self.nonce);
        wire[64..96].copy_from_slice(&self.multisig);
        wire[96..104].copy_from_slice(&self.transaction.to_be_bytes());
        wire[104] = self.bump;
        wire[105] = u8::from(self.reject);
        wire[106..].copy_from_slice(&self.valid_until.to_be_bytes());
        wire
    }

    fn read(&self, leaf: u32) -> Option<([u8; 32], Reading)> {
        let wire = self.wire();
        let (mut proposal, mut digest, mut message) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        // SAFETY: the vote is `WIRE_LEN` bytes and each output 32.
        let result = unsafe {
            xsh_vote(
                wire.as_ptr(),
                wire.len(),
                leaf,
                proposal.as_mut_ptr(),
                digest.as_mut_ptr(),
                message.as_mut_ptr(),
            )
        };
        (result == 0).then_some((proposal, Reading { digest, message }))
    }

    /// The proposal's address, which the device derives as Squads does from
    /// the multisig, the transaction's number and the bump. `None` for a
    /// vote that never expires.
    pub fn proposal(&self) -> Option<[u8; 32]> {
        self.read(0).map(|(proposal, _)| proposal)
    }

    /// What the device signs for this vote at `leaf`: the transaction names
    /// the leaf, so each leaf has its own. `None` for a vote that never
    /// expires, which the device refuses.
    pub fn reading(&self, leaf: u32) -> Option<Reading> {
        self.read(leaf).map(|(_, reading)| reading)
    }

    /// What the device shows for this vote at `leaf`, before its two
    /// answers, "Sign vote" and "Cancel".
    pub fn screens(&self, leaf: u32, leaves: u32) -> Vec<Screen> {
        let vote = if self.reject { "Reject" } else { "Approve" };
        [
            ("Review", "Squads vote".to_string()),
            ("Vote", vote.to_string()),
            ("Multisig", base58(&self.multisig)),
            ("Transaction", format!("#{}", self.transaction)),
            ("Valid until", format!("slot {}", self.valid_until)),
            ("Leaf", format!("{leaf} of {leaves}")),
        ]
        .map(|(title, text)| (title.to_string(), text))
        .to_vec()
    }
}

/// The move of a Vector account to the device's next key: Vector's
/// `Migrate` and, in the same transaction, the `Initialize` that brings the
/// key. The host does not name the key: the device signs for the one it
/// worked out itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Migration {
    /// The Vector account that moves.
    pub account: [u8; 32],
    /// That account's nonce, as the chain has it.
    pub nonce: [u8; 32],
    /// Who sends the transaction and pays for it. It is in what is signed,
    /// and not on the screen.
    pub payer: [u8; 32],
    /// The last slot the migration may land in.
    pub valid_until: u64,
}

impl Migration {
    /// Length of a migration as the device takes one.
    pub const WIRE_LEN: usize = 104;

    /// The migration as the device takes it.
    pub fn wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[..32].copy_from_slice(&self.account);
        wire[32..64].copy_from_slice(&self.nonce);
        wire[64..96].copy_from_slice(&self.payer);
        wire[96..].copy_from_slice(&self.valid_until.to_be_bytes());
        wire
    }

    fn read(&self, new_key: &[u8; PUBLIC_KEY_LEN], leaf: u32) -> Option<([u8; 32], Reading)> {
        let wire = self.wire();
        let (mut key_hash, mut digest, mut message) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        // SAFETY: the migration is `WIRE_LEN` bytes, the key 41, each output 32.
        let result = unsafe {
            xsh_migration(
                wire.as_ptr(),
                wire.len(),
                new_key.as_ptr(),
                leaf,
                key_hash.as_mut_ptr(),
                digest.as_mut_ptr(),
                message.as_mut_ptr(),
            )
        };
        (result == 0).then_some((key_hash, Reading { digest, message }))
    }

    /// What `Migrate` names `new_key` by: SHA-256(verifier || key), the key
    /// with every leaf still to sign.
    pub fn key_hash(new_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; 32] {
        let any = Migration {
            account: [0; 32],
            nonce: [0; 32],
            payer: [0; 32],
            valid_until: 0,
        };
        any.read(new_key, 0).expect("a migration that expires").0
    }

    /// What the device signs for this migration to `new_key` at `leaf`.
    /// `None` for a migration that never expires, which the device refuses.
    pub fn reading(&self, new_key: &[u8; PUBLIC_KEY_LEN], leaf: u32) -> Option<Reading> {
        self.read(new_key, leaf).map(|(_, reading)| reading)
    }

    /// What the device shows for this migration to the key of its tree
    /// `tree` at `leaf`, before its two answers, "Sign migration" and
    /// "Cancel".
    pub fn screens(&self, tree: u32, leaf: u32, leaves: u32) -> Vec<Screen> {
        let last = if leaf.checked_add(1) == Some(leaves) {
            ", the last"
        } else {
            ""
        };
        [
            ("Review", "Key migration".to_string()),
            ("Account", base58(&self.account)),
            ("New key", format!("This device, tree {tree}")),
            ("Valid until", format!("slot {}", self.valid_until)),
            ("Leaf", format!("{leaf} of {leaves}{last}")),
        ]
        .map(|(title, text)| (title.to_string(), text))
        .to_vec()
    }
}
