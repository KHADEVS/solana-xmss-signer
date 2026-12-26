//! A Squads v4 multisig member whose key lives in a Ledger app and signs with
//! XMSS, a hash-based post-quantum scheme.
//!
//!     squads-demo [--library] [--validator <rpc url>] <mainnet dir> <xmss verifier .so> <device command> [args...]
//!     squads-demo validator-args <mainnet dir> <xmss verifier .so> <out dir>
//!     squads-demo vote-vectors <cases>
//!     squads-demo migrate-vectors <cases>
//!
//! `mainnet dir` holds what `fetch_mainnet.py` wrote: the Squads v4 program
//! and its config account, as mainnet has them. The verifier is Blueshift's
//! build of `vector-xmss`. The device command is `device.py`, which drives
//! the app in the Ledger emulator.
//!
//! With `--library` the app's commands are sent by the Rust library of this
//! repository (`host/`): it searches the salts, checks each signature, and
//! is handed the message Vector's SDK wants signed before the device is
//! asked. `device.py` is then started with `--person`: it reads the screens
//! and presses the buttons, and sends the app nothing.
//!
//! The run creates a 2-of-3 multisig on the real Squads program. One member
//! is a Vector account whose key is the device's XMSS key; the two others
//! are ordinary keys. A proposal moves 1 SOL out of the vault. One ordinary
//! member approves; the device gives the second approval, through Vector,
//! and the funds move. On the way it checks what must be refused.
//!
//! The device is not handed a digest to sign. It is told what the vote is,
//! builds the vote's transaction and its digest itself, and shows the vote:
//! approve or reject, which multisig, which transaction, until which slot.
//! The run holds its screens and its signature against the transaction
//! Vector's SDK prepares.
//!
//! At the end the account moves to another key, as an account whose key runs
//! out of leaves has to. The device works out the key of its next tree and
//! is told which account moves, not to which key: the only migration it
//! signs is the one to its own. Then it creates that key and votes with it.
//!
//! Without `--validator` the programs run in Mollusk, the test runtime
//! Vector's own tests use. It executes the real program code, with
//! cross-program calls and the instructions sysvar of a whole transaction.
//! It does not check the Ed25519 signatures of ordinary signers, charge fees
//! or limit a transaction's size.
//!
//! With `--validator` every transaction is a signed V1 transaction sent to a
//! `solana-test-validator`, started with the arguments `validator-args`
//! prints: the same three programs and the same two accounts. A transaction
//! that a program refuses is sent too, and has to fail in a block with the
//! error the validator's simulation gave.

mod chain;
mod squads;
mod vectors;

use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{self, Child, ChildStdin, ChildStdout, Command, Stdio},
    str::FromStr,
    sync::atomic::{AtomicUsize, Ordering},
};

use chain::{account_json, named, Chain, Refusal};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::{address, Address};
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::v1::{Message, TransactionConfig, MAX_TRANSACTION_SIZE, SIGNATURE_SIZE};
use vector_signer::{prepare, signed_hash, Account as VectorKey, Options, Prepared, VectorError};
use vector_xmss::{Leaf, Xmss, XmssError, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use xmss_signer_host as host;

const SYSTEM: Address = address!("11111111111111111111111111111111");
const SOL: u64 = 1_000_000_000;

/// The Squads v4 program on mainnet. It has no upgrade authority, so these
/// bytes are final: last deployed in slot 302,582,236.
const SQUADS_SHA256: &str = "dec8d3e0fae58c7c8f2416e5f67c25e673f047afd6dd2bba4a47e0b29a01d34c";
/// Blueshift's build of the XMSS verifier: `tests/verifiers/xmss.so` of
/// blueshift-gg/vector at a4b38f5, their build of vector-xmss 0.1.0-rc.2.
const VERIFIER_SHA256: &str = "f2d4698d17bc5f03e9aeb4a42718e4fdca3c62e5de9cecea307b16e019c97bd8";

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

/// A check that did not hold.
fn fail(failure: &str) -> ! {
    check(false, failure);
    unreachable!()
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

fn sol(lamports: u64) -> String {
    format!("{} SOL", lamports as f64 / SOL as f64)
}

// ---- the device -----------------------------------------------------------

/// `device.py`: the app in the Ledger emulator, and whoever answers on it.
struct Script {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Script {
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

    fn tell(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").expect("the device listens");
    }

    fn ask(&mut self, line: &str) -> String {
        self.tell(line);
        self.read()
    }

    /// What the person says once a question on the device is answered:
    /// whether its screens were the ones expected, and the screens.
    fn screens(&mut self) -> (bool, Vec<(String, String)>) {
        let answer = self.read();
        let (word, screens) = answer.split_once(' ').unwrap_or((answer.as_str(), "[]"));
        check(
            matches!(word, "read" | "mismatch" | "approved"),
            "the person at the device did not answer",
        );
        (
            word != "mismatch",
            serde_json::from_str(screens).expect("screens"),
        )
    }
}

/// The app in the Ledger emulator, and who sends it its commands.
struct Device {
    script: Script,
    /// With `--library`: the Rust library (`host/`) sends the commands and
    /// searches the salts, and `device.py --person` only reads the screens
    /// and presses the buttons. Without: `device.py` does it all, in the
    /// test's own Python and with `xmsstool`.
    library: Option<host::Device<host::Speculos>>,
    /// The key in the device's slot, and its tree.
    key: Vec<u8>,
    tree: u32,
}

/// A signature, the 32 bytes it is of, and what the screen showed before
/// the user approved.
struct Signed {
    signature: Vec<u8>,
    message: Vec<u8>,
    screens: Vec<(String, String)>,
}

impl Device {
    /// Starts it, and waits for its key.
    fn start(command: &[String], library: bool) -> (Self, [u8; PUBLIC_KEY_LEN]) {
        let person: &[&str] = if library { &["--person"] } else { &[] };
        let mut child = Command::new(&command[0])
            .args(&command[1..])
            .args(person)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the device command starts");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut script = Script {
            child,
            stdin,
            stdout,
        };
        let answer = script.read();
        let mut device = Self {
            script,
            library: None,
            key: Vec::new(),
            tree: 0,
        };
        if !library {
            let Some(key) = answer.strip_prefix("ready ") else {
                panic!("the device answered {answer:?}");
            };
            device.key = unhex(key);
            let key = unhex(key).try_into().expect("a public key of 41 bytes");
            return (device, key);
        }
        // A blank device, and its command port: the library's from here on.
        let Some(port) = answer.strip_prefix("person ") else {
            panic!("the device answered {answer:?}");
        };
        let port: u16 = port.parse().expect("a port");
        let speculos =
            host::Speculos::connect(("127.0.0.1", port)).expect("the emulator's command port");
        match host::Device::open(speculos) {
            Ok(app) => device.library = Some(app),
            Err(error) => fail(&format!("the app does not answer: {error}")),
        }
        let key = device.create(0);
        (device, key)
    }

    /// With the library: creates the key of `tree` in the device's slot, as
    /// the user approves it on screen, and starts it at leaf 0.
    fn create(&mut self, tree: u32) -> [u8; PUBLIC_KEY_LEN] {
        let app = self.library.as_mut().expect("the library");
        self.script.tell("approve Create");
        let key = app
            .create_key(host::Scheme::Blueshift03, 0, tree, |_| ())
            .unwrap_or_else(|error| fail(&format!("the key was not created: {error}")));
        self.script.screens();
        self.script.tell("approve Set the");
        let first = app
            .set_first_leaf(0)
            .unwrap_or_else(|error| fail(&format!("the first leaf was not set: {error}")));
        self.script.screens();
        check(first == 0, "the new key does not start at leaf 0");
        // The key is the one the device seed gives, as Blueshift's crate builds it.
        let seed = self.script.ask(&format!("seedkey {tree}"));
        check(
            seed.strip_prefix("seedkey ") == Some(hex(&key.public_key).as_str()),
            "the public key is not the one of the device seed",
        );
        self.tree = tree;
        self.key = key.public_key.clone();
        key.public_key.try_into().expect("a public key of 41 bytes")
    }

    /// With the library: what it handed over for a question the person
    /// read, once the person has said what the screens showed and both
    /// verifiers have taken the signature. `shown` is what failed if the
    /// screens were not the ones expected.
    fn handed(
        &mut self,
        result: Result<host::Signature, host::Error>,
        leaf: u32,
        shown: &str,
    ) -> Signed {
        let signature = match result {
            Ok(signature) => Some(signature),
            Err(host::Error::Refused(host::Refusal::Denied)) => None,
            // The device was not asked, or did not answer: the person has
            // nothing to say.
            Err(error) => fail(&format!("the device did not sign: {error}")),
        };
        let (as_expected, screens) = self.script.screens();
        check(as_expected, shown);
        let Some(signature) = signature else {
            fail("the device did not sign: cancelled on the device");
        };
        check(
            signature.leaf == leaf,
            "the device signed at another leaf than the transaction names",
        );
        // The C verifier of this repository, and Blueshift's solana-xmss crate.
        let both = format!(
            "check {} {} {} {leaf}",
            hex(&self.key),
            hex(&signature.message),
            hex(&signature.bytes)
        );
        check(
            self.script.ask(&both) == "valid",
            "a verifier refuses the device's signature",
        );
        Signed {
            signature: signature.bytes,
            message: signature.message.to_vec(),
            screens,
        }
    }

    /// The leaf the device would sign with next.
    fn next_leaf(&mut self) -> u32 {
        if let Some(app) = &mut self.library {
            let key = app.key().ok().flatten().expect("the device's key");
            return key.next_leaf;
        }
        let answer = self.script.ask("next");
        answer.strip_prefix("next ").expect("next").parse().unwrap()
    }

    /// The device's answer to `request`: a signature at `leaf`.
    fn signed(&mut self, request: &str, leaf: u32) -> Signed {
        let answer = self.script.ask(request);
        let mut words = answer.splitn(5, ' ');
        check(words.next() == Some("signed"), "the device did not sign");
        check(
            words.next() == Some(leaf.to_string().as_str()),
            "the device signed at another leaf than the transaction names",
        );
        let signature = unhex(words.next().unwrap());
        let message = unhex(words.next().unwrap());
        let screens = serde_json::from_str(words.next().unwrap()).expect("screens");
        Signed {
            signature,
            message,
            screens,
        }
    }

    /// The user reads `vote` on the device and signs it.
    fn vote(&mut self, vote: &Vote) -> Signed {
        let Some(app) = &mut self.library else {
            return self.signed(&format!("vote {} {}", vote.told(), vote.leaf), vote.leaf);
        };
        self.script
            .tell(&format!("read vote {} {} sign", vote.told(), vote.leaf));
        // The library holds what the device will sign against the message
        // Vector's SDK gives the transaction, before the device is asked.
        let result = app.sign_vote_for(&vote.for_device(), &vote.prepared.messages[0]);
        self.handed(
            result,
            vote.leaf,
            "the screen did not show the vote of this transaction, and nothing else",
        )
    }

    /// The user reads `vote` on the device and cancels. Returns the device's
    /// next leaf.
    fn cancel(&mut self, vote: &Vote) -> u32 {
        let Some(app) = &mut self.library else {
            let answer = self.script.ask(&format!("cancel {}", vote.told()));
            return answer
                .strip_prefix("refused ")
                .expect("refused")
                .parse()
                .unwrap();
        };
        self.script
            .tell(&format!("read vote {} {} cancel", vote.told(), vote.leaf));
        let result = app.sign_vote_for(&vote.for_device(), &vote.prepared.messages[0]);
        check(
            matches!(result, Err(host::Error::Refused(host::Refusal::Denied))),
            "a vote cancelled on the device was not refused",
        );
        let (as_expected, _) = self.script.screens();
        check(as_expected, "the screen did not show the vote to cancel");
        self.next_leaf()
    }

    /// The user approves `bytes` on the device as a plain message, which it
    /// signs as they are at `leaf`.
    fn message(&mut self, bytes: &[u8; 32], leaf: u32) -> Signed {
        let Some(app) = &mut self.library else {
            return self.signed(&format!("message {} {leaf}", hex(bytes)), leaf);
        };
        self.script
            .tell(&format!("read message {} {leaf}", hex(bytes)));
        let result = app.sign_message(bytes);
        self.handed(result, leaf, "the screen did not show the bytes to sign")
    }

    /// Whether the device, its blind signing off, refuses to sign `bytes`
    /// as a plain message, and asks nothing.
    fn message_refused(&mut self, bytes: &[u8; 32], leaf: u32) -> bool {
        if let Some(app) = &mut self.library {
            return matches!(
                app.sign_message(bytes),
                Err(host::Error::Refused(host::Refusal::BlindSigningOff))
            );
        }
        self.script.ask(&format!("message {} {leaf}", hex(bytes))) == "blind off"
    }

    /// What the device's menu says of blind signing. `turn` sets it first.
    fn blind(&mut self, turn: Option<bool>) -> bool {
        let request = match turn {
            None => "blind",
            Some(true) => "blind on",
            Some(false) => "blind off",
        };
        match self.script.ask(request).as_str() {
            "blind on" => true,
            "blind off" => false,
            other => panic!("the device answered {other:?}"),
        }
    }

    /// The public key of the tree after the device's key, which the device
    /// works out from its own seed.
    fn next_key(&mut self) -> [u8; PUBLIC_KEY_LEN] {
        let Some(app) = &mut self.library else {
            let answer = self.script.ask("nextkey");
            let key = answer.strip_prefix("nextkey ").expect("nextkey");
            return unhex(key).try_into().expect("a public key of 41 bytes");
        };
        let key = app
            .next_key(|_| ())
            .unwrap_or_else(|error| fail(&format!("no next key: {error}")));
        let seed = self.script.ask(&format!("seedkey {}", self.tree + 1));
        check(
            seed.strip_prefix("seedkey ") == Some(hex(&key).as_str()),
            "the next key is not the one of the device seed",
        );
        key.try_into().expect("a public key of 41 bytes")
    }

    /// The user reads on the device that `account` moves to the device's
    /// next key, and signs it. The device is told which account, its nonce,
    /// who pays and the last slot: not the key. `expected` is what Vector's
    /// SDK wants signed for that move: the library is handed it, and asks
    /// the device only if that is what the device would sign.
    fn migrate(
        &mut self,
        account: &Address,
        nonce: &[u8; 32],
        payer: &Address,
        valid_until: u64,
        leaf: u32,
        expected: &[u8],
    ) -> Signed {
        let told = format!(
            "{} {} {} {valid_until}",
            hex(account.as_ref()),
            hex(nonce),
            hex(payer.as_ref()),
        );
        let Some(app) = &mut self.library else {
            return self.signed(&format!("migrate {told} {leaf}"), leaf);
        };
        self.script
            .tell(&format!("read migrate {told} {} {leaf}", self.tree + 1));
        let migration = host::Migration {
            account: account.to_bytes(),
            nonce: *nonce,
            payer: payer.to_bytes(),
            valid_until,
        };
        let result = app.sign_migration_for(&migration, expected);
        self.handed(
            result,
            leaf,
            "the screen did not show this migration, and nothing else",
        )
    }

    /// The device creates its next key in its slot, and starts it at leaf 0.
    /// Returns that key.
    fn become_next(&mut self) -> [u8; PUBLIC_KEY_LEN] {
        if self.library.is_some() {
            return self.create(self.tree + 1);
        }
        let answer = self.script.ask("become");
        let key = answer.strip_prefix("ready ").expect("ready");
        unhex(key).try_into().expect("a public key of 41 bytes")
    }

    fn stop(mut self) {
        self.script.tell("quit");
        let _ = self.script.child.wait();
    }
}

// ---- refusals ---------------------------------------------------------------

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

/// A vote of the device's account on a transaction of the multisig, and the
/// transaction that casts it, waiting for the device.
struct Vote {
    member: Address,
    nonce: [u8; 32],
    multisig: Address,
    index: u64,
    bump: u8,
    approve: bool,
    digest: [u8; 32],
    leaf: u32,
    valid_until: u64,
    prepared: Prepared,
}

impl Vote {
    /// What the device is told: what the vote is, and nothing of the
    /// transaction that casts it, which the device builds itself.
    fn told(&self) -> String {
        format!(
            "{} {} {} {} {} {} {}",
            hex(self.member.as_ref()),
            hex(&self.nonce),
            hex(self.multisig.as_ref()),
            self.index,
            self.bump,
            if self.approve { "approve" } else { "reject" },
            self.valid_until,
        )
    }

    /// The vote as the library takes one.
    fn for_device(&self) -> host::Vote {
        host::Vote {
            member: self.member.to_bytes(),
            nonce: self.nonce,
            multisig: self.multisig.to_bytes(),
            transaction: self.index,
            bump: self.bump,
            reject: !self.approve,
            valid_until: self.valid_until,
        }
    }

    /// What the device has to show for it, screen after screen.
    fn screens(&self) -> Vec<(String, String)> {
        let vote = if self.approve { "Approve" } else { "Reject" };
        [
            ("Review", "Squads vote".to_string()),
            ("Vote", vote.to_string()),
            ("Multisig", self.multisig.to_string()),
            ("Transaction", format!("#{}", self.index)),
            ("Valid until", format!("slot {}", self.valid_until)),
            ("Leaf", format!("{} of 256", self.leaf)),
            ("Sign vote", String::new()),
        ]
        .map(|(title, text)| (title.to_string(), text))
        .to_vec()
    }

    /// In a few words.
    fn summary(&self) -> String {
        format!(
            "{} #{}, until slot {}, at leaf {}",
            if self.approve { "approve" } else { "reject" },
            self.index,
            self.valid_until,
            self.leaf,
        )
    }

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

/// Prepares the member's vote on transaction `index` of `multisig`. The
/// device's next leaf, the account's nonce and the last slot the vote may
/// land in all go into what the device signs.
fn prepare_vote(
    chain: &Chain,
    device: &mut Device,
    member: &VectorKey<Xmss>,
    payer: &Address,
    multisig: &Address,
    index: u64,
    approve: bool,
) -> Vote {
    let (proposal, bump) = squads::proposal_and_bump(multisig, index);
    let name = if approve {
        "proposal_approve"
    } else {
        "proposal_reject"
    };
    let instruction = &squads::vote(name, multisig, &member.address(), &proposal);
    let (nonce, lowest) = chain.vector(&member.address());
    let leaf = device.next_leaf();
    check(leaf >= lowest, "the device is behind the chain's leaf");
    let valid_until = chain.slot() + VALID_FOR;
    let options = Options {
        before: &[],
        after: &[],
        valid_until,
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
        member: member.address(),
        nonce,
        multisig: *multisig,
        index,
        bump,
        approve,
        digest: prepared.digest,
        leaf,
        valid_until,
        prepared,
    }
}

/// What the device showed, a screen a line.
fn show(signed: &Signed) {
    for (title, text) in &signed.screens {
        let colon = if text.is_empty() { "" } else { ": " };
        println!("      on the device    {title}{colon}{text}");
    }
}

/// Screens as they compare: a long value wraps where it has a space, and the
/// space is then not on the screen.
fn unspaced(screens: &[(String, String)]) -> Vec<(String, String)> {
    let unspace = |(title, text): &(String, String)| (title.clone(), text.replace(' ', ""));
    screens.iter().map(unspace).collect()
}

/// The user reads `vote` on the device and signs it. The screens are the
/// vote's and nothing else, and the signature is of the digest Vector's SDK
/// gives the vote's transaction, which the device was not given.
fn read_and_sign(device: &mut Device, vote: &Vote) -> Vec<u8> {
    println!("   the device is told the vote: {}", vote.summary());
    let signed = device.vote(vote);
    show(&signed);
    check(
        unspaced(&signed.screens) == unspaced(&vote.screens()),
        "the screen did not show the vote of this transaction, and nothing else",
    );
    check(
        signed.message == vote.prepared.messages[0],
        "the device did not sign the digest Vector's SDK gives this transaction",
    );
    check(
        signed.signature.len() == SIGNATURE_LEN,
        "the signature is not 1,037 bytes",
    );
    println!(
        "   it signed the digest of the transaction Vector's SDK prepared: {}",
        hex(&vote.digest)
    );
    signed.signature
}

/// [`read_and_sign`], then the transaction's instructions, as they were
/// signed.
fn sign_vote(device: &mut Device, vote: Vote) -> Vec<Instruction> {
    let signature = read_and_sign(device, &vote);
    vote.prepared
        .finish(&[signature])
        .expect("the SDK takes the device's signature")
}

// ---- what mainnet has -------------------------------------------------------

/// What `fetch_mainnet.py` wrote.
struct Mainnet {
    squads_elf: Vec<u8>,
    config_data: Vec<u8>,
    meta: serde_json::Value,
}

impl Mainnet {
    fn read(dir: &Path) -> Self {
        let meta = fs::read(dir.join("mainnet.json")).expect("mainnet.json");
        Self {
            squads_elf: fs::read(dir.join("squads_v4.so")).expect("squads_v4.so"),
            config_data: fs::read(dir.join("program_config.bin")).expect("program_config.bin"),
            meta: serde_json::from_slice(&meta).expect("mainnet.json"),
        }
    }

    /// Squads' config account.
    fn config(&self) -> (Address, Account) {
        let address = squads::program_config();
        check(
            Some(address.to_string().as_str()) == self.meta["program_config"].as_str(),
            "the config account is at another address",
        );
        let account = Account {
            lamports: self.meta["program_config_lamports"].as_u64().unwrap(),
            data: self.config_data.clone(),
            owner: squads::ID,
            executable: false,
            rent_epoch: 0,
        };
        (address, account)
    }

    /// The treasury the config names: an account of the System program.
    fn treasury(&self) -> (Address, Account) {
        let address = Address::from_str(self.meta["treasury"].as_str().unwrap()).unwrap();
        check(
            self.config_data[48..80] == address.to_bytes(),
            "the config names another treasury",
        );
        let lamports = self.meta["treasury_lamports"].as_u64().unwrap();
        (address, Account::new(lamports, 0, &SYSTEM))
    }
}

/// Prints what `solana-test-validator` needs to start with the programs and
/// accounts of the demonstration, one argument a line, and writes to `out`
/// the files those arguments name.
fn validator_args(dir: &Path, verifier: &str, out: &Path) {
    let mainnet = Mainnet::read(dir);
    fs::create_dir_all(out).expect("the out dir");
    let vector = out.join("vector.so");
    fs::write(&vector, Chain::vector_elf()).expect("vector.so");
    let squads_elf = dir.join("squads_v4.so");
    let programs = [
        (vector_signer::ID, vector.as_path()),
        (vector_xmss::ID, Path::new(verifier)),
        (squads::ID, squads_elf.as_path()),
    ];
    for (id, elf) in programs {
        println!("--bpf-program\n{id}\n{}", elf.display());
    }
    let accounts = [
        ("program_config.json", mainnet.config()),
        ("treasury.json", mainnet.treasury()),
    ];
    for (name, (address, account)) in accounts {
        let file = out.join(name);
        fs::write(&file, account_json(&address, &account)).expect("an account file");
        println!("--account\n{address}\n{}", file.display());
    }
    // The payer starts with the validator's mint.
    println!("--mint\n{}", named("payer"));
}

// ---- the run ---------------------------------------------------------------

fn main() {
    // Mollusk logs every program line at debug level. Quiet unless asked:
    // RUST_LOG=debug shows the programs' own logs.
    if env::var_os("RUST_LOG").is_none() {
        env::set_var("RUST_LOG", "error");
    }
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("validator-args") && args.len() == 4 {
        return validator_args(Path::new(&args[1]), &args[2], Path::new(&args[3]));
    }
    if args.first().map(String::as_str) == Some("vote-vectors") && args.len() == 2 {
        return vectors::print(args[1].parse().expect("a number of cases"));
    }
    if args.first().map(String::as_str) == Some("migrate-vectors") && args.len() == 2 {
        return vectors::print_migrations(args[1].parse().expect("a number of cases"));
    }
    let library = args.first().map(String::as_str) == Some("--library");
    if library {
        args.remove(0);
    }
    let mut url = None;
    if args.first().map(String::as_str) == Some("--validator") && args.len() > 1 {
        url = Some(args.remove(1));
        args.remove(0);
    }
    if args.len() < 3 {
        eprintln!("usage: squads-demo [--library] [--validator <rpc url>] <mainnet dir> <xmss verifier .so> <device command> [args...]");
        eprintln!("       squads-demo validator-args <mainnet dir> <xmss verifier .so> <out dir>");
        eprintln!("       squads-demo vote-vectors <cases>");
        eprintln!("       squads-demo migrate-vectors <cases>");
        process::exit(2);
    }
    let mainnet = Mainnet::read(Path::new(&args[0]));
    let Mainnet {
        squads_elf, meta, ..
    } = &mainnet;
    let verifier_elf = fs::read(&args[1]).expect("the verifier");

    println!("1. The programs");
    check(
        sha256(squads_elf) == SQUADS_SHA256,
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
        "   Vector          {}  vector-testing 0.2.0-rc.2",
        vector_signer::ID
    );
    println!("   XMSS verifier   {}  Blueshift's build", vector_xmss::ID);
    println!("                   sha256 {VERIFIER_SHA256}");

    let mut chain = match &url {
        Some(url) => Chain::validator(url),
        None => Chain::mollusk(slot),
    };
    println!("   Runtime         {}", chain.describe());
    let vector_elf = Chain::vector_elf();
    check(
        chain.program(&vector_signer::ID, &vector_elf),
        "the runtime does not have Vector's build",
    );
    check(
        chain.program(&vector_xmss::ID, &verifier_elf),
        "the runtime does not have the pinned verifier",
    );
    check(
        chain.program(&squads::ID, squads_elf),
        "the runtime does not have the pinned Squads program",
    );

    // Squads' config account and treasury, as mainnet has them.
    let (config, config_account) = mainnet.config();
    let (treasury, treasury_account) = mainnet.treasury();
    check(
        chain.account_is(&config, config_account),
        "the runtime does not have mainnet's config account",
    );
    check(
        chain.account_is(&treasury, treasury_account),
        "the runtime does not have mainnet's treasury",
    );

    // ---- the device and its account ----
    println!("\n2. The device");
    if library {
        println!(
            "   commands          sent by the Rust library (host/); device.py is only the person"
        );
    }
    let (mut device, public_key) = Device::start(&args[2..], library);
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
    check(chain.mint(&payer, 1_000 * SOL), "the payer has no funds");
    let grants = [&relayer, &alice, &bob].map(|key| transfer(&payer, key, 100 * SOL));
    chain.send(&payer, &grants).expect("the keys are funded");

    let mut units = 0;
    let initializes = member
        .initialize(&payer)
        .expect("an XMSS key Vector's SDK creates an account for");
    for initialize in initializes {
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
        chain.owner(&device_member) == vector_signer::ID,
        "the Vector program does not own the account",
    );
    check(
        !device_member.is_on_curve(),
        "the account's address is a point of the curve: an Ed25519 key could exist for it",
    );
    println!("   created on chain ({units} compute units), lowest leaf 0");
    check(!device.blind(None), "a new install signs blind");
    println!("   blind signing     off, as on a new install: no vote below needs it");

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
    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &multisig, 1, true);
    check(
        device.cancel(&vote) == 0,
        "a vote cancelled on the device spent a leaf",
    );
    println!("   cancelled on the device: nothing signed, its next leaf is still 0");

    // Without the device there is no vote.
    let mut direct = approve.clone();
    direct.accounts[1].is_signer = false;
    check(
        chain.send(&relayer, &[direct]) == refused(0, squads::ACCOUNT_NOT_SIGNER),
        "Squads takes the member's vote without the member's signature",
    );
    println!("   refused: the vote sent straight to Squads, unsigned (Anchor: AccountNotSigner)");
    if chain.on_validator() {
        // In the member's name, with no key to sign with: zeros stand where
        // its signature would be.
        let unsigned = Err(Refusal {
            index: None,
            error: "SignatureFailure".to_string(),
        });
        check(
            chain.send(&relayer, std::slice::from_ref(&approve)) == unsigned,
            "the validator takes a vote in the member's name that the member did not sign",
        );
        println!("   refused: the vote in the member's name, zeros where its signature would be (the validator, before any program: SignatureFailure)");
    }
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
    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &multisig, 1, true);
    let digest = vote.digest;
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
    let held = chain.lamports(&device_member);
    let paid = chain.lamports(&relayer);
    let units = chain
        .send(&relayer, &transaction)
        .expect("the device's vote lands");
    let paid = paid - chain.lamports(&relayer);
    check(
        chain.lamports(&device_member) == held,
        "the vote changed the balance of the member's account",
    );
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
    if chain.on_validator() {
        println!(
            "   sent as a V1 transaction of {} bytes, the relayer's signature in it",
            chain.sent_bytes
        );
        check(paid > 0, "the validator charged the relayer no fee");
        println!("   the relayer paid {paid} lamports for it, the member's account nothing");
    }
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
    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &multisig, 2, false);
    check(vote.leaf == 1, "the second signature does not take leaf 1");
    let late_after = vote.valid_until;
    let late = sign_vote(&mut device, vote);
    chain.wait_past(late_after);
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

    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &multisig, 2, false);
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
    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &multisig, 2, true);
    check(vote.leaf == 3, "this signature does not take leaf 3");
    check(
        device.message_refused(&vote.digest, vote.leaf) && device.next_leaf() == 3,
        "the device signs blind before it is allowed to",
    );
    println!("   refused by the device: blind signing is off, and nothing is asked");
    check(device.blind(Some(true)), "blind signing did not turn on");
    println!("   blind signing turned on in the device's menu");
    let signed = device.message(&vote.digest, vote.leaf);
    show(&signed);
    let digest_shown =
        |(title, text): &(String, String)| title == "Message" && *text == hex(&vote.digest);
    check(
        signed.screens.iter().any(digest_shown) && signed.message == vote.digest,
        "the device did not show and sign the bytes as a message",
    );
    let passed_off = vote
        .prepared
        .finish(&[signed.signature])
        .expect("the SDK takes a signature of the right length and leaf");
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
    println!("   #2 still has one approval, Bob's");
    check(!device.blind(Some(false)), "blind signing did not turn off");
    println!("   blind signing turned off again: no signature below needs it");

    // ---- what the screen said is all the signature can do ----
    println!("\n9. One vote on the screen, another in the transaction");
    let shown = prepare_vote(&chain, &mut device, &member, &relayer, &multisig, 2, false);
    let sent = prepare_vote(&chain, &mut device, &member, &relayer, &multisig, 2, true);
    check(
        shown.leaf == 4 && sent.leaf == 4,
        "these signatures do not take leaf 4",
    );
    let signature = read_and_sign(&mut device, &shown);
    let swapped = sent
        .prepared
        .finish(&[signature])
        .expect("the SDK takes a signature of the right length and leaf");
    check(
        chain.send(&relayer, &swapped) == refused_with(0, BAD_SIGNATURE),
        "a signature the user read as a rejection approves",
    );
    let state = squads::Proposal::read(chain.data(&other_proposal));
    check(
        state.status == "Active" && state.approved == [bob] && state.rejected == [device_member],
        "proposal 2 changed",
    );
    println!("   the same signature, in the transaction that approves #2: refused (the verifier: {BAD_SIGNATURE})");
    println!("   #2 is as it was: Bob's approval, the device's rejection");

    // ---- the account outlives its key ----
    println!("\n10. The account moves to the device's next key");
    chain.pass(10);
    let next_key = device.next_key();
    check(
        next_key != public_key,
        "the device's next key is the key it has",
    );
    println!("   the device works out the key of its next tree, from its own seed:");
    println!("   {}", hex(&next_key));
    let (nonce, lowest) = chain.vector(&device_member);
    let leaf = device.next_leaf();
    check(
        leaf == 5 && leaf >= lowest,
        "the migration does not take leaf 5",
    );
    let valid_until = chain.slot() + VALID_FOR;
    // What Vector's SDK prepares to move the account to `key`: the Migrate,
    // which the account signs, and after it the Initialize that brings the
    // key, in one transaction.
    let migration = |key: [u8; PUBLIC_KEY_LEN]| {
        let instructions = member
            .migrate(&relayer, &Xmss::new(key))
            .expect("an XMSS key Vector's SDK migrates to");
        let [migrate, initialize] = &instructions[..] else {
            panic!("an XMSS key takes one Initialize");
        };
        let options = Options {
            before: &[],
            after: std::slice::from_ref(initialize),
            valid_until,
        };
        prepare(
            &[member.at(nonce, Leaf(leaf))],
            &relayer,
            std::slice::from_ref(migrate),
            &options,
        )
        .expect("a migration Vector's SDK accepts")
    };
    let prepared = migration(next_key);
    println!(
        "   the device is told the account, until slot {valid_until}, at leaf {leaf}: not the key"
    );
    let signed = device.migrate(
        &device_member,
        &nonce,
        &relayer,
        valid_until,
        leaf,
        &prepared.messages[0],
    );
    show(&signed);
    let screens = [
        ("Review", "Key migration".to_string()),
        ("Account", device_member.to_string()),
        ("New key", "This device, tree 1".to_string()),
        ("Valid until", format!("slot {valid_until}")),
        ("Leaf", format!("{leaf} of 256")),
        ("Sign migration", String::new()),
    ]
    .map(|(title, text)| (title.to_string(), text))
    .to_vec();
    check(
        unspaced(&signed.screens) == unspaced(&screens),
        "the screen did not show this migration, and nothing else",
    );
    check(
        signed.message == prepared.messages[0],
        "the device did not sign the digest Vector's SDK gives the migration to its next key",
    );
    println!(
        "   it signed the digest of the transaction Vector's SDK prepared for that key: {}",
        hex(&prepared.digest)
    );

    // Whoever relays cannot put a key of its own in the device's place.
    let mut theirs = [0; PUBLIC_KEY_LEN];
    theirs[..32].copy_from_slice(&Sha256::digest(b"a key the relayer would rather name"));
    let hijack = migration(theirs)
        .finish(std::slice::from_ref(&signed.signature))
        .expect("the SDK takes a signature of the right length and leaf");
    check(
        chain.send(&relayer, &hijack) == refused_with(0, BAD_SIGNATURE),
        "the device's signature moves the account to another key",
    );
    check(
        chain.vector(&device_member) == (nonce, lowest)
            && chain.vector_key(&device_member) == public_key,
        "a refused migration changed the account",
    );
    println!("   refused: the same signature, in a migration to another key (the verifier: {BAD_SIGNATURE})");

    let transaction = prepared
        .finish(&[signed.signature])
        .expect("the SDK takes the device's signature");
    let units = chain
        .send(&relayer, &transaction)
        .expect("the migration lands");
    let (new_nonce, new_lowest) = chain.vector(&device_member);
    check(
        chain.vector_key(&device_member) == next_key && new_lowest == 0,
        "the account does not hold the device's next key, at its leaf 0",
    );
    check(
        new_nonce != [0; 32] && new_nonce != nonce,
        "the account kept the nonce of the key it left",
    );
    check(
        chain.owner(&device_member) == vector_signer::ID,
        "the Vector program does not own the account any more",
    );
    println!("   landed ({units} compute units): the account, at the same address, holds the new key, lowest leaf 0");
    if chain.on_validator() {
        println!(
            "   sent as a V1 transaction of {} bytes, the relayer's signature in it",
            chain.sent_bytes
        );
    }

    // The key the account left signs nothing for it.
    let stale = prepare_vote(&chain, &mut device, &member, &relayer, &multisig, 2, true);
    let stale = sign_vote(&mut device, stale);
    check(
        chain.send(&relayer, &stale) == refused_with(0, BAD_SIGNATURE),
        "the key the account left still votes for it",
    );
    println!("   refused: that approval of #2, signed with the key the account left (the verifier: {BAD_SIGNATURE})");

    // The device takes the new key, and votes with it.
    check(
        device.become_next() == next_key,
        "the device created another key than the one the account holds",
    );
    let member = VectorKey::from_address(device_member, Xmss::new(next_key));
    check(
        device.next_leaf() == 0,
        "the new key does not start at leaf 0",
    );
    println!(
        "   the device creates that key in its slot: the same seed gives it again, first leaf 0"
    );
    let third = squads::proposal(&multisig, 3);
    chain
        .send(
            &alice,
            &[
                squads::create_vault_transaction(
                    &multisig,
                    3,
                    &alice,
                    &squads::transfer_message(&vault, &receiver, SOL),
                ),
                squads::create_proposal(&multisig, 3, &alice),
                squads::vote("proposal_approve", &multisig, &alice, &third),
            ],
        )
        .expect("Alice proposes and approves");
    println!("   #3  1 SOL to {receiver}  approved by Alice, 1 of 2");
    let vote = prepare_vote(&chain, &mut device, &member, &relayer, &multisig, 3, true);
    check(
        vote.leaf == 0,
        "the new key's first vote does not take its leaf 0",
    );
    let transaction = sign_vote(&mut device, vote);
    let units = chain
        .send(&relayer, &transaction)
        .expect("the new key's approval lands");
    let state = squads::Proposal::read(chain.data(&third));
    let mut both = vec![alice, device_member];
    both.sort();
    check(
        state.status == "Approved" && state.approved == both,
        "proposal 3 is not approved by Alice and the device",
    );
    println!("   landed ({units} compute units): #3 is Approved, 2 of 2, the device's vote cast with its new key");
    check(chain.lamports(&thief) == 0, "the thief received something");
    check(
        chain.lamports(&vault) == 9 * SOL,
        "the vault does not hold its 9 SOL",
    );

    device.stop();
    if chain.on_validator() {
        println!(
            "\nThe validator put {} transactions in blocks; {} of them failed there, each with the error named above",
            chain.landed, chain.failed
        );
    }
    println!("\n{} checks passed", CHECKS.load(Ordering::Relaxed));
}
