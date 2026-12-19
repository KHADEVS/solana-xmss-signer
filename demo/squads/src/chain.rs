//! Where the transactions run: Mollusk, or a local validator over its RPC.
//!
//! Mollusk executes the programs in this process and takes each signer at
//! its word. A validator receives a serialized V1 transaction, checks its
//! Ed25519 signatures and its size, and charges its fee.

use std::{
    collections::HashMap,
    str::FromStr,
    thread::sleep,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program, loader_keys},
    result::types::TransactionProgramResult,
    Mollusk,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::{address, Address};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_message::v1::{Message, TransactionConfig};
use vector_signer::VectorAccount;
use vector_testing::load_vector;
use vector_xmss::{parse_identity, PUBLIC_KEY_LEN};

const SYSTEM: Address = address!("11111111111111111111111111111111");
const INSTRUCTIONS_SYSVAR: Address = address!("Sysvar1nstructions1111111111111111111111111");

/// The ordinary keys of the demonstration, by name.
const NAMES: [&str; 7] = [
    "payer",
    "relayer",
    "alice",
    "bob",
    "create key",
    "receiver",
    "thief",
];

/// The most a transaction may ask for. A V1 transaction gets nothing for a
/// limit it leaves out, so both are set.
const COMPUTE_UNITS: u32 = 1_400_000;
const LOADED_ACCOUNTS_DATA: u32 = 64 * 1024 * 1024;

/// Test keys, in the open: each comes from its name.
fn keypair(name: &str) -> SigningKey {
    let seed: [u8; 32] = Sha256::digest(format!("squads-demo/{name}")).into();
    SigningKey::from_bytes(&seed)
}

/// The address of the ordinary key `name`: an Ed25519 public key.
pub fn named(name: &str) -> Address {
    keypair(name).verifying_key().to_bytes().into()
}

/// An account as `solana-test-validator --account` reads one.
pub fn account_json(address: &Address, account: &Account) -> String {
    json!({
        "pubkey": address.to_string(),
        "account": {
            "lamports": account.lamports,
            "data": [BASE64.encode(&account.data), "base64"],
            "owner": account.owner.to_string(),
            "executable": account.executable,
            "rentEpoch": u64::MAX,
            "space": account.data.len(),
        },
    })
    .to_string()
}

/// Why a transaction did not land.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The instruction that failed, if it was one.
    pub index: Option<usize>,
    pub error: String,
}

/// A runtime, and the accounts as the last transaction that landed left
/// them.
pub struct Chain {
    runtime: Runtime,
    accounts: HashMap<Address, Account>,
    keys: HashMap<Address, SigningKey>,
    /// Size of the last transaction a validator was sent, as sent.
    pub sent_bytes: usize,
    /// Transactions a validator put in a block, and those of them that
    /// failed there.
    pub landed: usize,
    pub failed: usize,
}

enum Runtime {
    Mollusk { mollusk: Box<Mollusk>, slot: u64 },
    Validator { rpc: Rpc, blockhash: Hash },
}

impl Chain {
    /// Mollusk, at `slot`, with the System program.
    pub fn mollusk(slot: u64) -> Self {
        let mut mollusk = Mollusk::default();
        mollusk.compute_budget.compute_unit_limit = COMPUTE_UNITS.into();
        mollusk.warp_to_slot(slot);
        let (system, system_account) = keyed_account_for_system_program();
        Self::new(
            Runtime::Mollusk {
                mollusk: Box::new(mollusk),
                slot,
            },
            HashMap::from([(system, system_account)]),
        )
    }

    /// The validator that answers at `url`.
    pub fn validator(url: &str) -> Self {
        let rpc = Rpc {
            url: url.to_string(),
            agent: ureq::agent(),
        };
        let blockhash = Hash::default();
        Self::new(Runtime::Validator { rpc, blockhash }, HashMap::new())
    }

    fn new(runtime: Runtime, accounts: HashMap<Address, Account>) -> Self {
        Self {
            runtime,
            accounts,
            keys: NAMES
                .iter()
                .map(|name| (named(name), keypair(name)))
                .collect(),
            sent_bytes: 0,
            landed: 0,
            failed: 0,
        }
    }

    pub fn on_validator(&self) -> bool {
        matches!(self.runtime, Runtime::Validator { .. })
    }

    /// What the runtime is, in a few words.
    pub fn describe(&self) -> String {
        match &self.runtime {
            Runtime::Mollusk { .. } => "Mollusk 0.16.0, in this process".to_string(),
            Runtime::Validator { rpc, .. } => {
                let version = rpc.must("getVersion", json!([]));
                let core = version["solana-core"].as_str().unwrap_or("?");
                format!("a local validator, version {core}, at {}", rpc.url)
            }
        }
    }

    /// The Vector program: the build inside the `vector-testing` crate.
    pub fn vector_elf() -> Vec<u8> {
        let mut mollusk = Mollusk::default();
        load_vector(&mut mollusk);
        mollusk
            .program_cache
            .get_program_elf_bytes(&vector_signer::ID)
            .expect("the harness has Vector's build")
    }

    /// Mollusk: loads `elf` at `id`. A validator: whether it runs exactly
    /// these bytes at `id`, zeros at the end aside.
    pub fn program(&mut self, id: &Address, elf: &[u8]) -> bool {
        match &mut self.runtime {
            Runtime::Mollusk { mollusk, .. } => {
                mollusk.add_program_with_loader_and_elf(id, &loader_keys::LOADER_V3, elf);
                self.accounts
                    .insert(*id, create_program_account_loader_v3(id));
                true
            }
            Runtime::Validator { rpc, .. } => {
                // The code is in the program's data account, after the
                // loader's 45 bytes.
                let (data, _) =
                    Address::find_program_address(&[id.as_ref()], &loader_keys::LOADER_V3);
                let trim = |bytes: &[u8]| {
                    let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                    bytes[..end].to_vec()
                };
                rpc.account(&data)
                    .is_some_and(|account| trim(&account.data[45..]) == trim(elf))
            }
        }
    }

    /// Mollusk: puts `account` at `address`. A validator: whether it has
    /// that account there.
    pub fn account_is(&mut self, address: &Address, account: Account) -> bool {
        match &self.runtime {
            Runtime::Mollusk { .. } => {
                self.accounts.insert(*address, account);
                true
            }
            Runtime::Validator { rpc, .. } => {
                let Some(found) = rpc.account(address) else {
                    return false;
                };
                let same = (found.lamports, &found.data, found.owner)
                    == (account.lamports, &account.data, account.owner);
                self.accounts.insert(*address, found);
                same
            }
        }
    }

    /// Whether `payer` holds at least `lamports`. Mollusk gives them to it;
    /// a test validator gave its mint address far more at genesis.
    pub fn mint(&mut self, payer: &Address, lamports: u64) -> bool {
        match &self.runtime {
            Runtime::Mollusk { .. } => self.account_is(payer, Account::new(lamports, 0, &SYSTEM)),
            Runtime::Validator { rpc, .. } => rpc
                .account(payer)
                .is_some_and(|account| account.lamports >= lamports),
        }
    }

    pub fn slot(&self) -> u64 {
        match &self.runtime {
            Runtime::Mollusk { slot, .. } => *slot,
            Runtime::Validator { rpc, .. } => rpc.slot(),
        }
    }

    /// Lets `slots` pass. A validator's pass by themselves.
    pub fn pass(&mut self, slots: u64) {
        if let Runtime::Mollusk { mollusk, slot } = &mut self.runtime {
            *slot += slots;
            mollusk.warp_to_slot(*slot);
        }
    }

    /// Waits until `slot` is behind.
    pub fn wait_past(&mut self, slot: u64) {
        match &mut self.runtime {
            Runtime::Mollusk { mollusk, slot: now } => {
                *now = slot + 1;
                mollusk.warp_to_slot(*now);
            }
            Runtime::Validator { rpc, .. } => {
                while rpc.slot() <= slot {
                    sleep(Duration::from_millis(400));
                }
            }
        }
    }

    pub fn lamports(&self, address: &Address) -> u64 {
        self.accounts.get(address).map_or(0, |a| a.lamports)
    }

    pub fn data(&self, address: &Address) -> &[u8] {
        self.accounts.get(address).map_or(&[], |a| &a.data)
    }

    pub fn owner(&self, address: &Address) -> Address {
        self.accounts.get(address).map_or(SYSTEM, |a| a.owner)
    }

    /// The nonce of a vector account, and the lowest leaf its key may sign
    /// with.
    pub fn vector(&self, address: &Address) -> ([u8; 32], u32) {
        let data = self.data(address);
        let account = VectorAccount::load(data).expect("a vector account");
        let identity = VectorAccount::identity(data).expect("an identity");
        let (_, leaf) = parse_identity(identity).expect("an XMSS identity");
        (account.nonce, leaf)
    }

    /// The XMSS public key a vector account holds.
    pub fn vector_key(&self, address: &Address) -> [u8; PUBLIC_KEY_LEN] {
        let identity = VectorAccount::identity(self.data(address)).expect("an identity");
        parse_identity(identity).expect("an XMSS identity").0
    }

    /// One transaction: all of `instructions` or none. Returns the compute
    /// units it used. A transaction that is refused changes nothing; on a
    /// validator, whoever sent it may still have paid its fee.
    pub fn send(&mut self, payer: &Address, instructions: &[Instruction]) -> Result<u64, Refusal> {
        let mut touched = vec![*payer];
        for ix in instructions {
            let metas = ix.accounts.iter().map(|meta| &meta.pubkey);
            for key in std::iter::once(&ix.program_id).chain(metas) {
                // The runtime builds the instructions sysvar itself.
                if *key != INSTRUCTIONS_SYSVAR && !touched.contains(key) {
                    touched.push(*key);
                }
            }
        }
        match &mut self.runtime {
            Runtime::Mollusk { mollusk, .. } => {
                let accounts: Vec<(Address, Account)> = touched
                    .iter()
                    .map(|key| (*key, self.accounts.get(key).cloned().unwrap_or_default()))
                    .collect();
                let result =
                    mollusk.process_transaction_instructions(instructions, &accounts, Some(payer));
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
            Runtime::Validator { rpc, blockhash } => {
                // A blockhash the last transaction did not have: the same
                // instructions sent again are then another transaction, and
                // the programs get to judge them.
                let last = *blockhash;
                while *blockhash == last {
                    *blockhash = rpc.blockhash();
                    sleep(Duration::from_millis(50));
                }
                let limits = TransactionConfig::empty()
                    .with_compute_unit_limit(COMPUTE_UNITS)
                    .with_loaded_accounts_data_size_limit(LOADED_ACCOUNTS_DATA);
                let message =
                    Message::try_compile_with_config(payer, instructions, *blockhash, limits)
                        .expect("a V1 message");
                // A V1 transaction: the message, then one signature for each
                // signer, in the order of the message's accounts. A signer
                // with no key here gets zeros.
                let signed = message.serialize();
                let mut transaction = signed.clone();
                let signers = usize::from(message.header.num_required_signatures);
                for signer in &message.account_keys[..signers] {
                    match self.keys.get(signer) {
                        Some(key) => transaction.extend(key.sign(&signed).to_bytes()),
                        None => transaction.extend([0; 64]),
                    }
                }
                self.sent_bytes = transaction.len();
                let transaction = BASE64.encode(transaction);

                // The validator runs it first, signatures checked. What it
                // turns away before any program runs would never reach a
                // block, and is not sent.
                let options =
                    json!({"encoding": "base64", "sigVerify": true, "commitment": "confirmed"});
                let tried = rpc
                    .call("simulateTransaction", json!([transaction, options]))
                    .map_err(|error| Refusal { index: None, error })?;
                let simulated = tried["value"]["err"].clone();
                if !simulated.is_null() && simulated.get("InstructionError").is_none() {
                    return Err(refusal(&simulated));
                }
                let units = tried["value"]["unitsConsumed"].as_u64().unwrap_or(0);

                // Everything else is sent, also what a program will refuse:
                // that lands in a block as a failed transaction, and its
                // sender pays the fee.
                let options =
                    json!({"encoding": "base64", "skipPreflight": true, "maxRetries": 10});
                let signature = rpc.must("sendTransaction", json!([transaction, options]));
                let started = Instant::now();
                let landed = loop {
                    let statuses = rpc.must("getSignatureStatuses", json!([[signature]]));
                    let status = &statuses["value"][0];
                    let level = status["confirmationStatus"].as_str().unwrap_or("");
                    if level == "confirmed" || level == "finalized" {
                        break status["err"].clone();
                    }
                    if started.elapsed() > Duration::from_secs(60) {
                        panic!("the validator did not confirm {signature} within a minute");
                    }
                    sleep(Duration::from_millis(200));
                };
                assert!(
                    landed == simulated,
                    "{signature}: simulated {simulated}, landed {landed}"
                );
                self.landed += 1;
                for (key, account) in touched.iter().zip(rpc.accounts(&touched)) {
                    match account {
                        Some(account) => self.accounts.insert(*key, account),
                        None => self.accounts.remove(key),
                    };
                }
                if !landed.is_null() {
                    self.failed += 1;
                    return Err(refusal(&landed));
                }
                Ok(units)
            }
        }
    }
}

/// A validator's error, as its RPC gives one:
/// `{"InstructionError": [index, "Name"]}`, or `{"Custom": code}` for a
/// program's own.
fn refusal(error: &Value) -> Refusal {
    let name = |value: &Value| match value.as_str() {
        Some(name) => name.to_string(),
        None => match value.get("Custom") {
            Some(code) => format!("Custom({code})"),
            None => value.to_string(),
        },
    };
    match error.get("InstructionError").and_then(Value::as_array) {
        Some(pair) => Refusal {
            index: pair[0].as_u64().map(|index| index as usize),
            error: name(&pair[1]),
        },
        None => Refusal {
            index: None,
            error: name(error),
        },
    }
}

/// A validator's JSON-RPC, over HTTP.
struct Rpc {
    url: String,
    agent: ureq::Agent,
}

impl Rpc {
    /// The result of `method`, or the error's message.
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let answer = self
            .agent
            .post(&self.url)
            .set("Content-Type", "application/json")
            .send_string(&request.to_string())
            .map_err(|error| format!("{method}: {error}"))?
            .into_string()
            .map_err(|error| format!("{method}: {error}"))?;
        let mut answer: Value =
            serde_json::from_str(&answer).map_err(|error| format!("{method}: {error}"))?;
        match answer.get("error") {
            Some(error) => Err(error["message"].as_str().unwrap_or("?").to_string()),
            None => Ok(answer["result"].take()),
        }
    }

    fn must(&self, method: &str, params: Value) -> Value {
        match self.call(method, params) {
            Ok(result) => result,
            Err(error) => panic!("the validator: {error}"),
        }
    }

    fn slot(&self) -> u64 {
        let slot = self.must("getSlot", json!([{"commitment": "confirmed"}]));
        slot.as_u64().expect("a slot")
    }

    fn blockhash(&self) -> Hash {
        let answer = self.must("getLatestBlockhash", json!([{"commitment": "confirmed"}]));
        let text = answer["value"]["blockhash"].as_str().expect("a blockhash");
        // A hash is written as an address is.
        Hash::new_from_array(Address::from_str(text).expect("base58").to_bytes())
    }

    fn account(&self, address: &Address) -> Option<Account> {
        self.accounts(std::slice::from_ref(address)).remove(0)
    }

    /// Each of `addresses`, as the last confirmed block has it.
    fn accounts(&self, addresses: &[Address]) -> Vec<Option<Account>> {
        let names: Vec<String> = addresses.iter().map(Address::to_string).collect();
        let options = json!({"encoding": "base64", "commitment": "confirmed"});
        let answer = self.must("getMultipleAccounts", json!([names, options]));
        let accounts = answer["value"].as_array().expect("accounts");
        accounts
            .iter()
            .map(|account| {
                if account.is_null() {
                    return None;
                }
                let data = account["data"][0].as_str().expect("data");
                Some(Account {
                    lamports: account["lamports"].as_u64().expect("lamports"),
                    data: BASE64.decode(data).expect("base64"),
                    owner: Address::from_str(account["owner"].as_str().expect("owner")).unwrap(),
                    executable: account["executable"].as_bool().unwrap_or(false),
                    rent_epoch: 0,
                })
            })
            .collect()
    }
}
