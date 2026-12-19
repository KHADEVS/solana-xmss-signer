//! A session with the app through this library: a key, Squads votes and a
//! migration to read on the device, then signatures of plain messages, with
//! the time each step takes.
//!
//!     session (--speculos <host:port> | --hidraw [<node>]) [--tools <dir>]
//!             [--scheme bs03|bs04|anza03] [--tree 0] [--votes 2]
//!             [--migrations 1] [--signatures 3] [--first N] [--replace]
//!
//! `--speculos` is the app in Ledger's emulator, on its APDU port.
//! `--hidraw` is a device on USB (Linux): the first Ledger found, or the
//! node given. Each signature spends a leaf of the key, for good: test keys
//! only.
//!
//! A device with no key gets the key the session is for. A device that
//! holds another key keeps it, and the session stops, unless `--replace`
//! says to create the session's key in its place: the device keeps one key
//! and the record of one key, so the key replaced, if it ever comes back,
//! has to be told its first leaf again by someone who knows it.
//!
//! A key with no first leaf is given the one `--first` says. Without it
//! the session stops, and the device has only been read. A key just
//! created is the one its seed always gives: it may have signed before,
//! and only its owner knows. `--first 0` is for a key that never signed.
//!
//! For each vote and each migration the session prints what the device's
//! screens have to say. The person compares, line by line, and signs or
//! cancels. Every signature the library hands over has been checked under
//! the device's key by the C verifier of this repository; with `--tools`,
//! the directory of `scripts/build_tools.sh`, the scheme's own crate checks
//! it too.
//!
//! It is `scripts/device_session.py` again, with this library in place of
//! ledgerblue and `xmsstool`: the same requests for the same key, and the
//! same lines printed.

use std::{
    env,
    io::{self, BufRead},
    process::{self, Command},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use xmss_signer_host::{
    Device, Error, Key, LastLeaf, Migration, Record, Refusal, Scheme, Screen, Signature, Speculos,
    Transport, Vote, PUBLIC_KEY_LEN,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn fail(what: impl AsRef<str>) -> ! {
    println!("{}", what.as_ref());
    process::exit(1)
}

/// The session does not choose where a key starts: a leaf that signed
/// once must not sign again, and only the key's owner knows which did.
fn no_first_leaf(which: &str) -> ! {
    fail(format!(
        "{which} has no first leaf, and the session does not choose one: say --first 0 for \
         a key that has never signed, or --first N, above every leaf it ever signed at"
    ))
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

struct Args {
    tools: Option<String>,
    scheme: Scheme,
    scheme_name: String,
    tree: u32,
    votes: u32,
    migrations: u32,
    signatures: u32,
    first: Option<u32>,
    replace: bool,
}

fn usage() -> ! {
    eprintln!(
        "usage: session (--speculos <host:port> | --hidraw [<node>]) [--tools <dir>]\n\
         \x20              [--scheme bs03|bs04|anza03] [--tree 0] [--votes 2]\n\
         \x20              [--migrations 1] [--signatures 3] [--first N] [--replace]"
    );
    process::exit(2)
}

fn transport(kind: &str, target: Option<&str>) -> Box<dyn Transport> {
    match kind {
        "--speculos" => {
            let address = target.unwrap_or_else(|| usage());
            match Speculos::connect(address) {
                Ok(speculos) => Box::new(speculos),
                Err(error) => fail(format!("no emulator at {address}: {error}")),
            }
        }
        #[cfg(target_os = "linux")]
        "--hidraw" => {
            use xmss_signer_host::Hidraw;
            let node = match target {
                Some(node) => node.into(),
                None => Hidraw::find().unwrap_or_else(|error| fail(format!("{error}"))),
            };
            match Hidraw::open(&node) {
                Ok(hidraw) => Box::new(hidraw),
                Err(error) => fail(format!("{}: {error}", node.display())),
            }
        }
        _ => usage(),
    }
}

fn spread(times: &[Duration]) -> String {
    let mut ms: Vec<f64> = times
        .iter()
        .map(|time| 1000.0 * time.as_secs_f64())
        .collect();
    ms.sort_by(f64::total_cmp);
    let middle = ms.len() / 2;
    let median = if ms.len() % 2 == 1 {
        ms[middle]
    } else {
        (ms[middle - 1] + ms[middle]) / 2.0
    };
    format!(
        "median {median:.1} ms, {:.1} to {:.1}",
        ms[0],
        ms[ms.len() - 1]
    )
}

#[derive(Default)]
struct Timings {
    searches: Vec<Duration>,
    finishes: Vec<Duration>,
    reads: Vec<Duration>,
    length: usize,
}

/// What a refusal of a question means for the session.
fn signed(result: Result<Signature, Error>, what: &str) -> Signature {
    match result {
        Ok(signature) => signature,
        Err(Error::Refused(Refusal::Denied)) => {
            fail("FAIL: cancelled on the device: what did the screens say?")
        }
        Err(error) => fail(format!("FAIL: {what}: {error}")),
    }
}

/// The scheme's own crate, behind `refgen`, checks the signature too.
fn complete(args: &Args, key: &Key, signature: &Signature, timings: &mut Timings) {
    let leaf = signature.leaf;
    let mut by = "verified by the C verifier";
    if let Some(tools) = &args.tools {
        let output = Command::new(format!("{tools}/refgen"))
            .args(["verify", &args.scheme_name])
            .args([
                hex(&key.public_key),
                hex(&signature.message),
                hex(&signature.bytes),
            ])
            .output()
            .unwrap_or_else(|error| fail(format!("{tools}/refgen: {error}")));
        let said = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let want = match args.scheme {
            Scheme::AnzaDraft => "valid".to_string(),
            _ => format!("valid at leaf {leaf}"),
        };
        if !output.status.success() || said != want {
            fail(format!(
                "FAIL: the scheme's crate says of the signature at leaf {leaf}: {said}"
            ));
        }
        by = "verified by both";
    }
    timings.searches.push(signature.timing.search);
    timings.finishes.push(signature.timing.finish);
    timings.reads.push(signature.timing.read);
    timings.length = signature.bytes.len();
    println!(
        "   leaf {leaf}: {} salts tried in {:.2} s, FINISH {:.0} ms, READ {:.0} ms, {by}",
        signature.salts_tried,
        signature.timing.search.as_secs_f64(),
        1000.0 * signature.timing.finish.as_secs_f64(),
        1000.0 * signature.timing.read.as_secs_f64(),
    );
}

/// The leaf the next request is expected at: a run cut short asks for the
/// same request again and gets the same leaf back.
fn hint(key: &Key) -> u32 {
    if key.last == LastLeaf::Reserved {
        key.next_leaf - 1
    } else {
        key.next_leaf
    }
}

fn show(screens: &[Screen]) {
    for (title, text) in screens {
        println!("      {title}: {text}");
    }
}

fn held<T: Transport>(device: &mut Device<T>) -> Key {
    match device.key() {
        Ok(Some(key)) => key,
        Ok(None) => fail("the device holds no key"),
        Err(error) => fail(format!("KEY: {error}: is the app open on the device?")),
    }
}

fn votes<T: Transport>(device: &mut Device<T>, args: &Args, timings: &mut Timings) {
    let leaves = args.scheme.leaves();
    for i in 1..=args.votes {
        let key = held(device);
        if key.next_leaf + 1 >= leaves && key.last != LastLeaf::Reserved {
            println!("   no vote: the key's last leaf is not for a vote");
            return;
        }
        let leaf = hint(&key);
        let pk = key.public_key.as_slice();
        let tag = |what: &[u8]| sha256(&[b"device session ".as_slice(), what, pk]);
        let vote = Vote {
            member: tag(b"member"),
            nonce: tag(&[b"nonce".as_slice(), &leaf.to_be_bytes()].concat()),
            multisig: tag(b"multisig"),
            transaction: u64::from(leaf) + 1,
            bump: 255,
            reject: leaf % 2 == 1,
            valid_until: 400_000_000 + u64::from(leaf),
        };
        println!(
            "vote {i} of {}: the device has to show these screens, and nothing else",
            args.votes
        );
        show(&vote.screens(leaf, leaves));
        println!("   if they do, answer \"Sign vote\"; if not, \"Cancel\"");
        // What the device signs is held against what this vote is at that
        // leaf before the device is asked.
        let expected = vote.reading(leaf).expect("a vote that expires").message;
        let signature = signed(device.sign_vote_for(&vote, &expected), "a vote");
        complete(args, &key, &signature, timings);
    }
}

fn migrations<T: Transport>(device: &mut Device<T>, args: &Args, timings: &mut Timings) {
    let leaves = args.scheme.leaves();
    let Some(next_tree) = args.tree.checked_add(1) else {
        println!(
            "   no migration: tree {} is the last of its account",
            args.tree
        );
        return;
    };
    println!(
        "the next key: the device works out the public key of tree {next_tree}, a leaf at a time"
    );
    let started = Instant::now();
    let next_key = match device.next_key(|_| ()) {
        Ok(next_key) => next_key,
        Err(error) => fail(format!("NEXT: {error}")),
    };
    println!(
        "   {}  ({:.1} s)",
        hex(&next_key),
        started.elapsed().as_secs_f64()
    );
    let next_key: [u8; PUBLIC_KEY_LEN] = next_key.try_into().expect("a key of 41 bytes");
    for i in 1..=args.migrations {
        let key = held(device);
        if key.next_leaf >= leaves && key.last != LastLeaf::Reserved {
            println!("   no migration: the key has no leaf left");
            return;
        }
        let leaf = hint(&key);
        let pk = key.public_key.as_slice();
        let tag = |what: &[u8]| sha256(&[b"device session migration ".as_slice(), what, pk]);
        let migration = Migration {
            account: tag(b"account"),
            nonce: tag(&[b"nonce".as_slice(), &leaf.to_be_bytes()].concat()),
            payer: tag(b"payer"),
            valid_until: 400_000_000 + u64::from(leaf),
        };
        println!(
            "migration {i} of {}: the device has to show these screens, and nothing else",
            args.migrations
        );
        show(&migration.screens(next_tree, leaf, leaves));
        println!("   if they do, answer \"Sign migration\"; if not, \"Cancel\"");
        let expected = migration
            .reading(&next_key, leaf)
            .expect("one that expires")
            .message;
        let signature = signed(
            device.sign_migration_for(&migration, &expected),
            "a migration",
        );
        complete(args, &key, &signature, timings);
    }
}

fn main() {
    let words: Vec<String> = env::args().skip(1).collect();
    let mut args = Args {
        tools: None,
        scheme: Scheme::Blueshift03,
        scheme_name: "bs03".to_string(),
        tree: 0,
        votes: 2,
        migrations: 1,
        signatures: 3,
        first: None,
        replace: false,
    };
    let mut link = None;
    let mut at = 0;
    while at < words.len() {
        let value = words.get(at + 1).map(String::as_str);
        let number = || {
            value
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| usage())
        };
        match words[at].as_str() {
            "--speculos" => link = Some(("--speculos", value.map(str::to_string))),
            "--hidraw" => {
                // The node is optional: the next word may be another option.
                let node = value.filter(|v| !v.starts_with("--")).map(str::to_string);
                at += usize::from(node.is_some());
                link = Some(("--hidraw", node));
                at += 1;
                continue;
            }
            "--replace" => {
                args.replace = true;
                at += 1;
                continue;
            }
            "--tools" => args.tools = Some(value.unwrap_or_else(|| usage()).to_string()),
            "--scheme" => {
                args.scheme = match value {
                    Some("bs03") => Scheme::Blueshift03,
                    Some("bs04") => Scheme::Blueshift04,
                    Some("anza03") => Scheme::AnzaDraft,
                    _ => usage(),
                };
                args.scheme_name = value.unwrap_or_default().to_string();
            }
            "--tree" => args.tree = number(),
            "--votes" => args.votes = number(),
            "--migrations" => args.migrations = number(),
            "--signatures" => args.signatures = number(),
            "--first" => args.first = Some(number()),
            _ => usage(),
        }
        at += 2;
    }
    let Some((kind, target)) = link else { usage() };

    let mut device = match Device::open(transport(kind, target.as_deref())) {
        Ok(device) => device,
        Err(error) => fail(format!("{error}")),
    };
    match device.version() {
        Ok((major, minor, patch)) => println!("app version {major}.{minor}.{patch}"),
        Err(error) => fail(format!("VERSION: {error}")),
    }

    let held_key = device
        .key()
        .unwrap_or_else(|error| fail(format!("KEY: {error}")));
    let wanted = |key: &Key| (key.scheme, key.account, key.tree) == (args.scheme, 0, args.tree);
    if let Some(other) = held_key.as_ref().filter(|key| !wanted(key)) {
        let holds = format!(
            "the device holds a {} key (account {}, tree {})",
            other.scheme, other.account, other.tree
        );
        // The device keeps one key and one record: the key replaced, if
        // it comes back, has lost where it stood.
        if !args.replace {
            fail(format!(
                "{holds}, not the one this session is for: it is not replaced unless \
                 --replace says so"
            ));
        }
        println!("{holds}: the one created now replaces it");
    }
    let mut key = match held_key.filter(wanted) {
        Some(key) => key,
        None => {
            // Checked before the minute a key takes: so far the device has
            // only been read.
            if args.first.is_none() {
                no_first_leaf("the key this session creates");
            }
            println!(
                "creating a {} key (account 0, tree {}): approve on the device",
                args.scheme_name, args.tree
            );
            // The clock starts when the person has approved.
            let mut started = Instant::now();
            let mut last = started;
            let mut times = Vec::new();
            let result = device.create_key(args.scheme, 0, args.tree, |done| {
                let now = Instant::now();
                if done == 0 {
                    started = now;
                } else {
                    times.push(now - last);
                    if done % 32 == 0 {
                        println!("   {done} leaves, {:.0} s", (now - started).as_secs_f64());
                    }
                }
                last = now;
            });
            let key = match result {
                Ok(key) => key,
                Err(Error::Refused(Refusal::Denied)) => {
                    fail("FAIL: the key was refused on the device")
                }
                Err(error) => fail(format!("CREATE: {error}")),
            };
            println!("key created in {:.1} s", (last - started).as_secs_f64());
            println!(
                "   a leaf: {}; the last one, with the tree above: {:.0} ms",
                spread(&times[..times.len() - 1]),
                1000.0 * times[times.len() - 1].as_secs_f64()
            );
            key
        }
    };
    println!("public key {}", hex(&key.public_key));

    if key.record != Record::Set {
        let Some(first) = args.first else {
            no_first_leaf("this key")
        };
        println!("setting the first leaf to {first}: approve on the device");
        if let Err(error) = device.set_first_leaf(first) {
            fail(format!("FIRST: {error}"));
        }
    } else if let Some(first) = args.first {
        println!("moving the first leaf to {first}: approve on the device if it asks");
        if let Err(error) = device.set_first_leaf(first) {
            fail(format!("FIRST: {error}"));
        }
    }

    let mut timings = Timings::default();
    if args.votes > 0 && args.scheme == Scheme::Blueshift03 {
        votes(&mut device, &args, &mut timings);
    } else if args.votes > 0 {
        println!(
            "no vote: a {} key is not of the scheme Vector's XMSS verifier checks",
            args.scheme_name
        );
    }
    if args.migrations > 0 && args.scheme == Scheme::Blueshift03 {
        migrations(&mut device, &args, &mut timings);
    }

    for i in 1..=args.signatures {
        key = held(&mut device);
        // A message per leaf: a run cut short asks for the same one again
        // and gets the same leaf back.
        let leaf = hint(&key).to_be_bytes();
        let message = sha256(&[b"device session".as_slice(), &key.public_key, &leaf]);
        println!(
            "signature {i} of {}: approve {} on the device",
            args.signatures,
            hex(&message)
        );
        let mut result = device.sign_message(&message);
        if matches!(result, Err(Error::Refused(Refusal::BlindSigningOff))) {
            println!(
                "   refused: blind signing is off. On the device, go to \"Blind signing\" in the \
                 app's menu and press both buttons: it then says \"Enabled\"."
            );
            println!("   Then press Enter here.");
            let mut line = String::new();
            if io::stdin().lock().read_line(&mut line).unwrap_or(0) == 0 {
                fail("no answer: stopped with blind signing off");
            }
            result = device.sign_message(&message);
        }
        let signature = signed(result, "a message");
        complete(&args, &key, &signature, &mut timings);
    }

    if !timings.finishes.is_empty() {
        println!(
            "{} signatures, {} bytes each",
            timings.finishes.len(),
            timings.length
        );
        println!(
            "   FINISH (salt check, record, chains, path): {}",
            spread(&timings.finishes)
        );
        println!(
            "   READ (the signature over the link): {}",
            spread(&timings.reads)
        );
        println!("   host search: {}", spread(&timings.searches));
    }
}
