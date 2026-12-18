//! A Squads v4 multisig member whose key lives in a Ledger app and signs with
//! XMSS, a hash-based post-quantum scheme.
//!
//!     squads-demo <mainnet dir> <xmss verifier .so> <device command> [args...]
//!
//! `mainnet dir` holds what `fetch_mainnet.py` wrote: the Squads v4 program
//! and its config account, as mainnet has them. The verifier is Blueshift's
//! build of `vector-xmss`. The device command is `device.py`, which drives
//! the app in the Ledger emulator.
//!
//! The run creates a 2-of-3 multisig on the real Squads program. One member
//! is a Vector account whose key is the device's XMSS key; the two others
//! are ordinary keys. A proposal moves 1 SOL out of the vault. One ordinary
//! member approves; the device gives the second approval, through Vector,
//! and the funds move. On the way it checks what must be refused.
//!
//! The programs run in Mollusk, the test runtime Vector's own tests use. It
//! executes the real program code, with cross-program calls and the
//! instructions sysvar of a whole transaction. It does not check the
//! Ed25519 signatures of ordinary signers, charge fees or limit a
//! transaction's size, so the size is computed apart, as Vector's SDK does.

mod squads;

use std::{
    collections::HashMap,
    env, fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{self, Child, ChildStdin, ChildStdout, Command, Stdio},
    str::FromStr,
    sync::atomic::{AtomicUsize, Ordering},
};

use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program, loader_keys},
    result::types::TransactionProgramResult,
    Mollusk,
};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::{address, Address};
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::v1::{Message, TransactionConfig, MAX_TRANSACTION_SIZE, SIGNATURE_SIZE};
use vector_signer::{
    prepare, signed_hash, Account as VectorKey, Options, Prepared, VectorAccount, VectorError,
};
use vector_testing::load_vector;
use vector_xmss::{parse_identity, Leaf, Xmss, XmssError, PUBLIC_KEY_LEN, SIGNATURE_LEN};

const SYSTEM: Address = address!("11111111111111111111111111111111");
const INSTRUCTIONS_SYSVAR: Address = address!("Sysvar1nstructions1111111111111111111111111");
const SOL: u64 = 1_000_000_000;

/// The Squads v4 program on mainnet. It has no upgrade authority, so these
/// bytes are final: last deployed in slot 302,582,236.
const SQUADS_SHA256: &str = "dec8d3e0fae58c7c8f2416e5f67c25e673f047afd6dd2bba4a47e0b29a01d34c";
/// Blueshift's build of the XMSS verifier: `tests/verifiers/xmss.so` of
/// blueshift-gg/vector at 43158f4, the artifact of vector-xmss's CI.
const VERIFIER_SHA256: &str = "4101a39df21b5155ade468b9f4138c38350b8f55e1c06afb1f1aa83869c1370f";

/// Slots a signed vote stays valid for: about a minute.
const VALID_FOR: u64 = 150;

static CHECKS: AtomicUsize = AtomicUsize::new(0);

/// Counts a check. `failure` says what went wrong if it does not hold.
fn check(ok: bool, failure: &str) {
    CHECKS.fetch_add(1, Ordering::Relaxed);
    if !ok {
        eprintln!("FAIL: {failure}");
        process::exit(1);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// An address that stands for an ordinary key. No signature of theirs is
/// checked here, so no private key is needed.
fn named(label: &str) -> Address {
    let hash: [u8; 32] = Sha256::digest(format!("squads-demo/{label}")).into();
    hash.into()
}

fn sol(lamports: u64) -> String {
    format!("{} SOL", lamports as f64 / SOL as f64)
}

// ---- the device -----------------------------------------------------------

/// The app in the Ledger emulator, behind `device.py`.
struct Device {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// A signature, and what the screen showed before the user approved.
struct Signed {
    signature: Vec<u8>,
    screens: Vec<(String, String)>,
}

impl Device {
    /// Starts it, and waits for its key.
    fn start(command: &[String]) -> (Self, [u8; PUBLIC_KEY_LEN]) {
        let mut child = Command::new(&command[0])
            .args(&command[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the device command starts");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut device = Self {
            child,
            stdin,
            stdout,
        };
        let answer = device.read();
        let Some(key) = answer.strip_prefix("ready ") else {
            panic!("the device answered {answer:?}");
        };
        let key = unhex(key).try_into().expect("a public key of 41 bytes");
        (device, key)
    }

    fn read(&mut self) -> String {
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .expect("the device answers");
        if line.is_empty() {
            eprintln!("FAIL: the device stopped (its own message is above)");
            process::exit(1);
        }
        line.trim_end().to_string()
    }

    fn ask(&mut self, line: &str) -> String {
        writeln!(self.stdin, "{line}").expect("the device listens");
        self.read()
    }

    /// The leaf the device would sign with next.
    fn next_leaf(&mut self) -> u32 {
        let answer = self.ask("next");
        answer.strip_prefix("next ").expect("next").parse().unwrap()
    }

    /// The user approves `digest` on the device, which signs it at `leaf`:
    /// as a Vector digest, or with `bare` as a plain message of 32 bytes.
    fn sign(&mut self, digest: &[u8; 32], leaf: u32, bare: bool) -> Signed {
        let mode = if bare { " bare" } else { "" };
        let answer = self.ask(&format!("sign {} {leaf}{mode}", hex(digest)));
        let mut words = answer.splitn(4, ' ');
        check(words.next() == Some("signed"), "the device did not sign");
        check(
            words.next() == Some(leaf.to_string().as_str()),
            "the device signed at another leaf than the transaction names",
        );
        let signature = unhex(words.next().unwrap());
        let screens = serde_json::from_str(words.next().unwrap()).expect("screens");
        Signed { signature, screens }
    }

    /// The user refuses `digest` on the device. Returns its next leaf.
    fn refuse(&mut self, digest: &[u8; 32]) -> u32 {
        let answer = self.ask(&format!("refuse {}", hex(digest)));
        answer
            .strip_prefix("refused ")
            .expect("refused")
            .parse()
            .unwrap()
    }

    fn stop(mut self) {
        let _ = writeln!(self.stdin, "quit");
        let _ = self.child.wait();
    }
}

// ---- the chain ------------------------------------------------------------

/// Why a transaction did not land.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    /// The instruction that failed, if it was one.
    index: Option<usize>,
    error: String,
}

/// Mollusk, and the accounts as the last transaction that landed left them.
struct Chain {
    mollusk: Mollusk,
    accounts: HashMap<Address, Account>,
    slot: u64,
}

impl Chain {
    fn new(slot: u64) -> Self {
        let mut mollusk = Mollusk::default();
        // The most a transaction may ask for.
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        mollusk.warp_to_slot(slot);
        let (system, system_account) = keyed_account_for_system_program();
        Self {
            mollusk,
            accounts: HashMap::from([(system, system_account)]),
            slot,
        }
    }

    fn add_program(&mut self, id: &Address, elf: &[u8]) {
        self.mollusk
            .add_program_with_loader_and_elf(id, &loader_keys::LOADER_V3, elf);
        self.accounts
            .insert(*id, create_program_account_loader_v3(id));
    }

    fn fund(&mut self, address: &Address, lamports: u64) {
        self.accounts
            .insert(*address, Account::new(lamports, 0, &SYSTEM));
    }

    fn pass(&mut self, slots: u64) {
        self.slot += slots;
        self.mollusk.warp_to_slot(self.slot);
    }

    fn lamports(&self, address: &Address) -> u64 {
        self.accounts.get(address).map_or(0, |a| a.lamports)
    }

    fn data(&self, address: &Address) -> &[u8] {
        self.accounts.get(address).map_or(&[], |a| &a.data)
    }

    /// One transaction: all of `instructions` or none. Returns the compute
    /// units it used. A transaction that fails changes nothing.
    fn send(&mut self, payer: &Address, instructions: &[Instruction]) -> Result<u64, Refusal> {
        let mut keys = vec![*payer];
        for ix in instructions {
            let metas = ix.accounts.iter().map(|meta| &meta.pubkey);
            for key in std::iter::once(&ix.program_id).chain(metas) {
                // Mollusk builds the instructions sysvar itself.
                if *key != INSTRUCTIONS_SYSVAR && !keys.contains(key) {
                    keys.push(*key);
                }
            }
        }
        let accounts: Vec<(Address, Account)> = keys
            .iter()
            .map(|key| (*key, self.accounts.get(key).cloned().unwrap_or_default()))
            .collect();
        let result =
            self.mollusk
                .process_transaction_instructions(instructions, &accounts, Some(payer));
        let refusal = |index, error| Refusal { index, error };
        match result.program_result {
            TransactionProgramResult::Success => {
                self.accounts.extend(result.resulting_accounts);
                Ok(result.compute_units_consumed)
            }
            TransactionProgramResult::Failure(index, error) => {
                Err(refusal(Some(index), format!("{error:?}")))
            }
            TransactionProgramResult::UnknownError(index, error) => {
                Err(refusal(Some(index), format!("{error:?}")))
            }
            TransactionProgramResult::TransactionError(error) => {
                Err(refusal(None, format!("{error:?}")))
            }
        }
    }

    /// The nonce of a vector account, and the lowest leaf its key may sign
    /// with.
    fn vector(&self, address: &Address) -> ([u8; 32], u32) {
        let data = self.data(address);
        let account = VectorAccount::load(data).expect("a vector account");
        let identity = VectorAccount::identity(data).expect("an identity");
        let (_, leaf) = parse_identity(identity).expect("an XMSS identity");
        (account.nonce, leaf)
    }
}

/// Instruction `index` failed with `error`, a `ProgramError` by its name.
fn refused_with(index: usize, error: &str) -> Result<u64, Refusal> {
    Err(Refusal {
        index: Some(index),
        error: error.to_string(),
    })
}

/// Instruction `index` failed with its program's own error `code`.
fn refused(index: usize, code: u32) -> Result<u64, Refusal> {
    refused_with(index, &format!("Custom({code})"))
}

/// What Vector and its verifiers answer to a signature that does not hold.
const BAD_SIGNATURE: &str = "MissingRequiredSignature";

fn transfer(from: &Address, to: &Address, lamports: u64) -> Instruction {
    Instruction {
        program_id: SYSTEM,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        data: [&2u32.to_le_bytes()[..], &lamports.to_le_bytes()].concat(),
    }
}

/// Size of `instructions` as a V1 transaction that `payer` pays for, with
/// every limit set and every signature in it: what Vector's SDK checks
/// before it lets anything be signed. Also the number of Ed25519 signatures
/// the transaction needs.
fn v1_size(payer: &Address, instructions: &[Instruction]) -> (usize, u8) {
    let limits = TransactionConfig::empty()
        .with_priority_fee(u64::MAX)
        .with_compute_unit_limit(u32::MAX)
        .with_loaded_accounts_data_size_limit(u32::MAX)
        .with_heap_size(u32::MAX);
    let message = Message::try_compile_with_config(payer, instructions, Hash::default(), limits)
        .expect("a V1 message");
    let signatures = message.header.num_required_signatures;
    (
        1 + message.size() + SIGNATURE_SIZE * usize::from(signatures),
        signatures,
    )
}

// ---- a vote from the device ------------------------------------------------

/// A transaction in which the member's vector account runs one instruction,
/// waiting for the device.
struct Vote {
    digest: [u8; 32],
    leaf: u32,
    valid_until: u64,
    prepared: Prepared,
}

impl Vote {
    /// Its instructions with a signature of the right length and leaf, and
    /// nothing else: what someone without the key can build.
    fn unsigned(&self) -> Vec<Instruction> {
        let mut signature = vec![0; SIGNATURE_LEN];
        signature[..4].copy_from_slice(&self.leaf.to_be_bytes());
        self.prepared
            .clone()
            .finish(&[signature])
            .expect("instructions")
    }
}

/// Prepares it. The device's next leaf, the account's nonce and the last
/// slot the vote may land in all go into what the device signs.
fn prepare_vote(
    chain: &Chain,
    device: &mut Device,
    member: &VectorKey<Xmss>,
    payer: &Address,
    instruction: &Instruction,
) -> Vote {
    let (nonce, lowest) = chain.vector(&member.address());
    let leaf = device.next_leaf();
    check(leaf >= lowest, "the device is behind the chain's leaf");
    let valid_until = chain.slot + VALID_FOR;
    let options = Options {
        valid_until: Some(valid_until),
        ..Options::default()
    };
    let approval = member.at(nonce, Leaf(leaf));
    let prepared = prepare(
        &[approval],
        payer,
        std::slice::from_ref(instruction),
        &options,
    )
    .expect("the transaction is one Vector's SDK accepts");
    check(
        prepared.messages[0] == signed_hash(&prepared.digest),
        "the key's message is not SHA-256(\"vector:\" || digest)",
    );
    Vote {
        digest: prepared.digest,
        leaf,
        valid_until,
        prepared,
    }
}

/// The user approves it on the device. Returns the transaction's
/// instructions, as they were signed.
fn sign_vote(device: &mut Device, vote: Vote) -> Vec<Instruction> {
    sign_as(device, vote, false)
}

/// [`sign_vote`], or with `bare` the same bytes signed as a plain message.
fn sign_as(device: &mut Device, vote: Vote, bare: bool) -> Vec<Instruction> {
    let signed = device.sign(&vote.digest, vote.leaf, bare);
    check(
        signed.signature.len() == SIGNATURE_LEN,
        "the signature is not 1,037 bytes",
    );
    for (title, text) in &signed.screens {
        let colon = if text.is_empty() { "" } else { ": " };
        println!("      on the device    {title}{colon}{text}");
    }
    let title = if bare { "Message" } else { "Vector digest" };
    let shown = signed.screens.iter().find(|(shown, _)| shown == title);
    check(
        shown.is_some_and(|(_, text)| *text == hex(&vote.digest)),
        "the screen did not show the digest of this transaction under its title",
    );
    vote.prepared
        .finish(&[signed.signature])
        .expect("the SDK takes the device's signature")
}

// ---- the run ---------------------------------------------------------------

fn main() {
    // Mollusk logs every program line at debug level. Quiet unless asked:
    // RUST_LOG=debug shows the programs' own logs.
    if env::var_os("RUST_LOG").is_none() {
        env::set_var("RUST_LOG", "error");
    }
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!(
            "usage: squads-demo <mainnet dir> <xmss verifier .so> <device command> [args...]"
        );
        process::exit(2);
    }
    let dir = Path::new(&args[1]);
    let squads_elf = fs::read(dir.join("squads_v4.so")).expect("squads_v4.so");
    let config_data = fs::read(dir.join("program_config.bin")).expect("program_config.bin");
    let meta = fs::read(dir.join("mainnet.json")).expect("mainnet.json");
    let meta: serde_json::Value = serde_json::from_slice(&meta).expect("mainnet.json");
    let verifier_elf = fs::read(&args[2]).expect("the verifier");

    println!("1. The programs");
    check(
        sha256(&squads_elf) == SQUADS_SHA256,
        "the Squads program is not the pinned one",
    );
    check(
        sha256(&verifier_elf) == VERIFIER_SHA256,
        "the verifier is not the pinned one",
    );
    let slot = meta["slot"].as_u64().unwrap();
    println!(
        "   Squads v4       {}  from mainnet, slot {slot}",
        squads::ID
    );
    println!("                   sha256 {SQUADS_SHA256}");
    println!(
        "                   last deployed in slot {}, upgrade authority: {}",
        meta["last_deployed_slot"],
        meta["upgrade_authority"].as_str().unwrap_or("none"),
    );
    println!(
        "   Vector          {}  vector-testing 0.2.0-rc.1",
        vector_signer::ID
    );
    println!("   XMSS verifier   {}  Blueshift's build", vector_xmss::ID);
    println!("                   sha256 {VERIFIER_SHA256}");

    let mut chain = Chain::new(slot);
    load_vector(&mut chain.mollusk);
    chain.accounts.insert(
        vector_signer::ID,
        create_program_account_loader_v3(&vector_signer::ID),
    );
    chain.add_program(&vector_xmss::ID, &verifier_elf);
    chain.add_program(&squads::ID, &squads_elf);

    // Squads' config account and treasury, as mainnet has them.
    let config = squads::program_config();
    check(
        Some(config.to_string().as_str()) == meta["program_config"].as_str(),
        "the config account is at another address",
    );
    let treasury = Address::from_str(meta["treasury"].as_str().unwrap()).unwrap();
    check(
        config_data[48..80] == treasury.to_bytes(),
        "the config names another treasury",
    );
    chain.accounts.insert(
        config,
        Account {
            lamports: meta["program_config_lamports"].as_u64().unwrap(),
            data: config_data,
            owner: squads::ID,
            executable: false,
            rent_epoch: 0,
        },
    );
    chain.fund(&treasury, meta["treasury_lamports"].as_u64().unwrap());

    // ---- the device and its account ----
    println!("\n2. The device");
    let (mut device, public_key) = Device::start(&args[3..]);
    let member = VectorKey::new(Xmss::new(public_key));
    let device_member = member.address();
    println!("   XMSS public key   {}", hex(&public_key));
    println!("   Vector account    {device_member}");

    let payer = named("payer");
    let relayer = named("relayer");
    let alice = named("alice");
    let bob = named("bob");
    let receiver = named("receiver");
    let thief = named("thief");
    for key in [&payer, &relayer, &alice, &bob] {
        chain.fund(key, 100 * SOL);
    }

    let mut units = 0;
    for initialize in member.initialize(&payer) {
        units += chain
            .send(&payer, &[initialize])
            .expect("the account is created");
    }
    let (nonce, lowest) = chain.vector(&device_member);
    check(
        nonce != [0; 32] && lowest == 0,
        "a new account does not start at leaf 0",
    );
    check(
        chain.accounts[&device_member].owner == vector_signer::ID,
        "the Vector program does not own the account",
    );
    check(
        !device_member.is_on_curve(),
        "the account's address is a point of the curve: an Ed25519 key could exist for it",
    );
    println!("   created on chain ({units} compute units), lowest leaf 0");

    // ---- the multisig ----
    println!("\n3. A 2-of-3 Squads multisig");
    chain.pass(10);
    let create_key = named("create key");
    let multisig = squads::multisig(&create_key);
    let vault = squads::vault(&multisig, 0);
    let members = [
        (device_member, squads::VOTE),
        (alice, squads::ALL),
        (bob, squads::ALL),
    ];
    chain
        .send(
            &payer,
            &[
                squads::create_multisig(&treasury, &create_key, &payer, 2, &members),
                transfer(&payer, &vault, 10 * SOL),
            ],
        )
        .expect("the multisig is created");
    let state = squads::Multisig::read(chain.data(&multisig));
    check(
        state.threshold == 2 && state.members.len() == 3,
        "not a 2-of-3 multisig",
    );
    check(
        state.members.contains(&(device_member, squads::VOTE)),
        "the device's account is not a voting member",
    );
    check(
        chain.lamports(&vault) == 10 * SOL,
        "the vault does not hold 10 SOL",
    );
    println!("   multisig   {multisig}");
    println!("   vault      {vault}  {}", sol(chain.lamports(&vault)));
    println!("   members    {device_member}  votes: the device");
    println!("              {alice}  Alice, an ordinary key");
    println!("              {bob}  Bob, an ordinary key");

    // ---- two proposals ----
    println!("\n4. Proposals");
    chain.pass(10);
    let proposal = squads::proposal(&multisig, 1);
    chain
        .send(
            &alice,
            &[
                squads::create_vault_transaction(
                    &multisig,
                    1,
                    &alice,
                    &squads::transfer_message(&vault, &receiver, SOL),
                ),
                squads::create_proposal(&multisig, 1, &alice),
                squads::vote("proposal_approve", &multisig, &alice, &proposal),
            ],
        )
        .expect("Alice proposes and approves");
    let other_proposal = squads::proposal(&multisig, 2);
    chain
        .send(
            &bob,
            &[
                squads::create_vault_transaction(
                    &multisig,
                    2,
                    &bob,
                    &squads::transfer_message(&vault, &thief, 9 * SOL),
                ),
                squads::create_proposal(&multisig, 2, &bob),
                squads::vote("proposal_approve", &multisig, &bob, &other_proposal),
            ],
        )
        .expect("Bob proposes and approves");
    check(
        squads::Multisig::read(chain.data(&multisig)).transaction_index == 2,
        "the multisig does not count two transactions",
    );
    let state = squads::Proposal::read(chain.data(&proposal));
    check(
        state.status == "Active" && state.approved == [alice],
        "proposal 1 is not at one approval",
    );
    let state = squads::Proposal::read(chain.data(&other_proposal));
    check(
        state.status == "Active" && state.approved == [bob],
        "proposal 2 is not at one approval",
    );
    println!("   #1  1 SOL to {receiver}  approved by Alice, 1 of 2");
    println!("   #2  9 SOL to {thief}  approved by Bob, 1 of 2");

    let execute = squads::execute_transfer(&multisig, 1, &alice, &vault, &receiver);
    check(
        chain.send(&alice, std::slice::from_ref(&execute))
            == refused(0, squads::INVALID_PROPOSAL_STATUS),
        "proposal 1 executes with one approval",
    );
    println!("   refused: executing #1 with one approval (Squads: InvalidProposalStatus)");

    // ---- the device votes ----
    println!("\n5. The device approves proposal 1");
    chain.pass(10);
    let approve = squads::vote("proposal_approve", &multisig, &device_member, &proposal);

    // The user says no: nothing is signed, no leaf is spent.
    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &approve);
    check(
        device.refuse(&vote.digest) == 0,
        "a refusal on the device spent a leaf",
    );
    println!("   refused on the device: nothing signed, its next leaf is still 0");

    // Without the device there is no vote.
    let mut direct = approve.clone();
    direct.accounts[1].is_signer = false;
    check(
        chain.send(&relayer, &[direct]) == refused(0, squads::ACCOUNT_NOT_SIGNER),
        "Squads takes the member's vote without the member's signature",
    );
    println!("   refused: the vote sent straight to Squads, unsigned (Anchor: AccountNotSigner)");
    let unsigned = vote.unsigned();
    check(
        chain.send(&relayer, &unsigned) == refused_with(0, BAD_SIGNATURE),
        "a vote with zeros for a signature lands",
    );
    println!("   refused: the vote with zeros for a signature (the verifier: {BAD_SIGNATURE})");
    check(
        chain.send(&relayer, &unsigned[2..]) == refused(0, VectorError::NotAdvanced as u32),
        "the vote runs without the instructions that check the signature",
    );
    println!("   refused: the vote without the instructions that check the signature (Vector: NotAdvanced)");

    // The user says yes.
    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &approve);
    let (digest, valid_until) = (vote.digest, vote.valid_until);
    println!("   to sign: digest {}", hex(&digest));
    println!(
        "            leaf {}, valid until slot {valid_until}",
        vote.leaf
    );
    let transaction = sign_vote(&mut device, vote);
    let (size, signatures) = v1_size(&relayer, &transaction);
    check(size <= MAX_TRANSACTION_SIZE, "the transaction does not fit");
    check(
        signatures == 1,
        "the transaction needs another Ed25519 signature than its sender's",
    );
    println!(
        "   {} instructions (Verify, Advance, Passthrough), {size} bytes as a V1 transaction (limit {MAX_TRANSACTION_SIZE})",
        transaction.len(),
    );
    println!(
        "   its only Ed25519 signature is the sender's, here a relayer: the member has no such key"
    );

    // The same signature, on a vote for the other proposal.
    let mut repointed = transaction.clone();
    for meta in &mut repointed[2].accounts {
        if meta.pubkey == proposal {
            meta.pubkey = other_proposal;
        }
    }
    check(repointed != transaction, "nothing was repointed");
    check(
        chain.send(&relayer, &repointed) == refused_with(1, BAD_SIGNATURE),
        "the signature approves another proposal",
    );
    println!("   refused: the same signature on a vote for #2 (Vector's Advance: {BAD_SIGNATURE})");

    // One bit of the signature changed.
    let mut bent = transaction.clone();
    *bent[0].data.last_mut().unwrap() ^= 1;
    check(
        chain.send(&relayer, &bent) == refused_with(0, BAD_SIGNATURE),
        "a changed signature verifies",
    );
    println!("   refused: one bit of the signature changed (the verifier: {BAD_SIGNATURE})");

    check(
        squads::Proposal::read(chain.data(&proposal)).approved == [alice],
        "a refused transaction left a vote",
    );
    check(
        chain.vector(&device_member) == (nonce, 0),
        "a refused transaction moved the account",
    );

    // It lands.
    chain.pass(5);
    let units = chain
        .send(&relayer, &transaction)
        .expect("the device's vote lands");
    let state = squads::Proposal::read(chain.data(&proposal));
    let mut both = vec![alice, device_member];
    both.sort();
    check(
        state.status == "Approved" && state.approved == both,
        "proposal 1 is not approved by Alice and the device",
    );
    check(
        chain.vector(&device_member) == (digest, 1),
        "the account did not move to the digest and to leaf 1",
    );
    println!("   landed ({units} compute units): #1 is Approved, 2 of 2");
    println!("   the account's lowest leaf is now 1");

    // Again.
    check(
        chain.send(&relayer, &transaction) == refused(0, XmssError::LeafUsed as u32),
        "the same transaction lands twice",
    );
    println!("   refused: the same transaction sent again (the verifier: LeafUsed)");

    // ---- the funds move ----
    println!("\n6. Execution");
    chain.pass(5);
    let before = chain.lamports(&vault);
    chain.send(&alice, &[execute]).expect("proposal 1 executes");
    check(
        chain.lamports(&receiver) == SOL,
        "the receiver does not have 1 SOL",
    );
    check(
        chain.lamports(&vault) == before - SOL,
        "the vault did not pay 1 SOL",
    );
    check(
        squads::Proposal::read(chain.data(&proposal)).status == "Executed",
        "proposal 1 is not executed",
    );
    println!(
        "   Alice executes #1: the receiver has {}, the vault {}",
        sol(chain.lamports(&receiver)),
        sol(chain.lamports(&vault)),
    );

    // ---- a signature that never lands ----
    println!("\n7. The device rejects proposal 2");
    chain.pass(10);
    let reject = squads::vote(
        "proposal_reject",
        &multisig,
        &device_member,
        &other_proposal,
    );
    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &reject);
    check(vote.leaf == 1, "the second signature does not take leaf 1");
    let late_after = vote.valid_until;
    let late = sign_vote(&mut device, vote);
    chain.pass(VALID_FOR + 1);
    check(
        chain.send(&relayer, &late) == refused(1, VectorError::Expired as u32),
        "an expired vote lands",
    );
    check(
        chain.vector(&device_member) == (digest, 1),
        "an expired vote moved the account",
    );
    check(
        device.next_leaf() == 2,
        "the device forgot the leaf it signed with",
    );
    println!("   signed at leaf 1 but sent after slot {late_after}: refused (Vector: Expired)");
    println!(
        "   the chain still waits at leaf 1; the device is at 2, and leaf 1 signs nothing else"
    );

    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &reject);
    check(vote.leaf == 2, "the next signature does not take leaf 2");
    let next_digest = vote.digest;
    let transaction = sign_vote(&mut device, vote);
    let units = chain
        .send(&relayer, &transaction)
        .expect("the rejection lands");
    let state = squads::Proposal::read(chain.data(&other_proposal));
    check(
        state.status == "Active" && state.rejected == [device_member] && state.approved == [bob],
        "proposal 2 does not hold the device's rejection",
    );
    check(
        chain.vector(&device_member) == (next_digest, 3),
        "the account did not move past the leaf that signed",
    );
    check(
        device.next_leaf() == 3,
        "the device and the chain disagree on the next leaf",
    );
    println!("   signed again at leaf 2: landed ({units} compute units), #2 holds one rejection");
    println!("   device and chain are both at leaf 3");

    // The vote that expired, now also at a leaf below the account's.
    check(
        chain.send(&relayer, &late) == refused(0, XmssError::LeafUsed as u32),
        "the expired vote lands later",
    );
    println!("   refused: the expired vote, sent once more (the verifier: LeafUsed)");

    // ---- the app's other way of signing ----
    println!("\n8. The same bytes, signed as a plain message");
    let approve = squads::vote(
        "proposal_approve",
        &multisig,
        &device_member,
        &other_proposal,
    );
    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &approve);
    check(vote.leaf == 3, "this signature does not take leaf 3");
    let passed_off = sign_as(&mut device, vote, true);
    check(
        chain.send(&relayer, &passed_off) == refused_with(0, BAD_SIGNATURE),
        "a signature of a plain message passes for a vote",
    );
    let state = squads::Proposal::read(chain.data(&other_proposal));
    check(
        state.status == "Active" && state.approved == [bob],
        "proposal 2 gained an approval",
    );
    println!("   a vote for #2, shown to the user as a \"Message\": refused (the verifier: {BAD_SIGNATURE})");
    println!("   #2 still has Bob's approval alone");
    check(chain.lamports(&thief) == 0, "the thief received something");
    check(
        chain.lamports(&vault) == 9 * SOL,
        "the vault does not hold its 9 SOL",
    );

    device.stop();
    println!("\n{} checks passed", CHECKS.load(Ordering::Relaxed));
}
