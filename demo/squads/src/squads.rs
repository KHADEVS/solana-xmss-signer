//! The few Squads v4 instructions the demonstration sends, encoded by hand
//! from the program's source (Squads-Protocol/v4, `programs/squads_multisig_program`),
//! and the two accounts it reads back.
//!
//! Squads' own SDK crate would bring another generation of the Solana crates
//! than Vector's, so nothing of it is used here. Every instruction below is
//! checked by the program itself when the demonstration runs.

use sha2::{Digest, Sha256};
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, Instruction};

pub const ID: Address = address!("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf");
const SYSTEM: Address = address!("11111111111111111111111111111111");

/// A member's permissions: initiate 1, vote 2, execute 4.
pub const VOTE: u8 = 2;
pub const ALL: u8 = 7;

/// `MultisigError::InvalidProposalStatus`: Anchor numbers a program's errors
/// from 6000.
pub const INVALID_PROPOSAL_STATUS: u32 = 6008;
/// Anchor's own `AccountNotSigner`.
pub const ACCOUNT_NOT_SIGNER: u32 = 3010;

/// Anchor's instruction selector: the first 8 bytes of
/// `SHA-256("global:<name>")`.
fn selector(name: &str) -> Vec<u8> {
    Sha256::digest(format!("global:{name}"))[..8].to_vec()
}

fn pda(seeds: &[&[u8]]) -> Address {
    Address::find_program_address(seeds, &ID).0
}

pub fn program_config() -> Address {
    pda(&[b"multisig", b"program_config"])
}

pub fn multisig(create_key: &Address) -> Address {
    pda(&[b"multisig", b"multisig", create_key.as_ref()])
}

pub fn vault(multisig: &Address, index: u8) -> Address {
    pda(&[b"multisig", multisig.as_ref(), b"vault", &[index]])
}

pub fn transaction(multisig: &Address, index: u64) -> Address {
    pda(&[
        b"multisig",
        multisig.as_ref(),
        b"transaction",
        &index.to_le_bytes(),
    ])
}

pub fn proposal(multisig: &Address, index: u64) -> Address {
    proposal_and_bump(multisig, index).0
}

/// The proposal's address, and the bump that makes it one.
pub fn proposal_and_bump(multisig: &Address, index: u64) -> (Address, u8) {
    let seeds: [&[u8]; 5] = [
        b"multisig",
        multisig.as_ref(),
        b"transaction",
        &index.to_le_bytes(),
        b"proposal",
    ];
    Address::find_program_address(&seeds, &ID)
}

/// `multisig_create_v2`: an autonomous multisig (no config authority), with
/// no time lock. `creator` pays.
pub fn create_multisig(
    treasury: &Address,
    create_key: &Address,
    creator: &Address,
    threshold: u16,
    members: &[(Address, u8)],
) -> Instruction {
    let mut data = selector("multisig_create_v2");
    data.push(0); // config_authority: None
    data.extend(threshold.to_le_bytes());
    data.extend((members.len() as u32).to_le_bytes());
    for (key, permissions) in members {
        data.extend(key.as_ref());
        data.push(*permissions);
    }
    data.extend(0u32.to_le_bytes()); // time_lock
    data.push(0); // rent_collector: None
    data.push(0); // memo: None
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new_readonly(program_config(), false),
            AccountMeta::new(*treasury, false),
            AccountMeta::new(multisig(create_key), false),
            AccountMeta::new_readonly(*create_key, true),
            AccountMeta::new(*creator, true),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
        data,
    }
}

/// A `TransactionMessage` in which the vault sends `lamports` to `to`:
/// Squads' compact form of a message, with lengths of one byte (two for an
/// instruction's data).
pub fn transfer_message(vault: &Address, to: &Address, lamports: u64) -> Vec<u8> {
    let transfer = [&2u32.to_le_bytes()[..], &lamports.to_le_bytes()].concat();
    let mut message = vec![
        1, // signers: the vault
        1, // of which writable
        1, // writable accounts that do not sign: the receiver
        3, // account keys
    ];
    message.extend(vault.as_ref());
    message.extend(to.as_ref());
    message.extend(SYSTEM.as_ref());
    message.push(1); // instructions
    message.push(2); // its program: the third key
    message.extend([2, 0, 1]); // its accounts: the vault, the receiver
    message.extend((transfer.len() as u16).to_le_bytes());
    message.extend(transfer);
    message.push(0); // address table lookups
    message
}

/// `vault_transaction_create`, for vault 0: transaction `index` of the
/// multisig, which must be the next one. `creator` pays.
pub fn create_vault_transaction(
    multisig: &Address,
    index: u64,
    creator: &Address,
    message: &[u8],
) -> Instruction {
    let mut data = selector("vault_transaction_create");
    data.push(0); // vault_index
    data.push(0); // ephemeral_signers
    data.extend((message.len() as u32).to_le_bytes());
    data.extend(message);
    data.push(0); // memo: None
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new(*multisig, false),
            AccountMeta::new(transaction(multisig, index), false),
            AccountMeta::new_readonly(*creator, true),
            AccountMeta::new(*creator, true),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
        data,
    }
}

/// `proposal_create`, open for votes at once. `creator` pays.
pub fn create_proposal(multisig: &Address, index: u64, creator: &Address) -> Instruction {
    let mut data = selector("proposal_create");
    data.extend(index.to_le_bytes());
    data.push(0); // draft: false
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new_readonly(*multisig, false),
            AccountMeta::new(proposal(multisig, index), false),
            AccountMeta::new_readonly(*creator, true),
            AccountMeta::new(*creator, true),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
        data,
    }
}

/// `proposal_approve` or `proposal_reject`: `member` signs, and the program
/// wants it writable.
pub fn vote(name: &str, multisig: &Address, member: &Address, proposal: &Address) -> Instruction {
    let mut data = selector(name);
    data.push(0); // memo: None
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new_readonly(*multisig, false),
            AccountMeta::new(*member, true),
            AccountMeta::new(*proposal, false),
        ],
        data,
    }
}

/// `vault_transaction_execute` of a [`transfer_message`]: after its own
/// accounts, the program takes the message's, in the message's order.
pub fn execute_transfer(
    multisig: &Address,
    index: u64,
    member: &Address,
    vault: &Address,
    to: &Address,
) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new_readonly(*multisig, false),
            AccountMeta::new(proposal(multisig, index), false),
            AccountMeta::new_readonly(transaction(multisig, index), false),
            AccountMeta::new_readonly(*member, true),
            AccountMeta::new(*vault, false),
            AccountMeta::new(*to, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
        data: selector("vault_transaction_execute"),
    }
}

/// Reads Borsh, the way Anchor stores an account.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (head, rest) = self
            .0
            .split_first_chunk()
            .expect("the account is long enough");
        self.0 = rest;
        *head
    }

    fn address(&mut self) -> Address {
        self.take::<32>().into()
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take())
    }

    fn addresses(&mut self) -> Vec<Address> {
        (0..self.u32()).map(|_| self.address()).collect()
    }
}

/// What the demonstration checks of a `Multisig` account.
pub struct Multisig {
    pub threshold: u16,
    pub transaction_index: u64,
    pub members: Vec<(Address, u8)>,
}

impl Multisig {
    pub fn read(data: &[u8]) -> Self {
        let mut r = Reader(data);
        r.take::<8>(); // Anchor's account selector
        r.address(); // create_key
        r.address(); // config_authority
        let threshold = u16::from_le_bytes(r.take());
        r.u32(); // time_lock
        let transaction_index = u64::from_le_bytes(r.take());
        r.take::<8>(); // stale_transaction_index
        if r.take::<1>() == [1] {
            r.address(); // rent_collector
        }
        r.take::<1>(); // bump
        let members = (0..r.u32())
            .map(|_| (r.address(), r.take::<1>()[0]))
            .collect();
        Self {
            threshold,
            transaction_index,
            members,
        }
    }
}

/// What the demonstration checks of a `Proposal` account.
pub struct Proposal {
    pub status: &'static str,
    pub approved: Vec<Address>,
    pub rejected: Vec<Address>,
}

impl Proposal {
    pub fn read(data: &[u8]) -> Self {
        let mut r = Reader(data);
        r.take::<8>(); // Anchor's account selector
        r.address(); // multisig
        r.take::<8>(); // transaction_index
        let status = match r.take::<1>()[0] {
            0 => "Draft",
            1 => "Active",
            2 => "Rejected",
            3 => "Approved",
            4 => "Executing",
            5 => "Executed",
            6 => "Cancelled",
            _ => panic!("not a proposal status"),
        };
        if status != "Executing" {
            r.take::<8>(); // the status's timestamp
        }
        r.take::<1>(); // bump
        Self {
            status,
            approved: r.addresses(),
            rejected: r.addresses(),
        }
    }
}
