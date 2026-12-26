//! What the library does at the edges, against the app in the emulator.
//!
//!     checks --speculos <host:port> [--tools <dir>]
//!
//! Run by `scripts/test_host_emulator.sh` on a blank device, with
//! `scripts/device_rehearsal.py` as the person: it signs a vote or a
//! migration only if the screens are the lines printed here before the
//! device is asked, and cancels otherwise. So a line printed wrong on
//! purpose is a cancellation on the device.
//!
//! Not for a real device: it spends leaves and gives the key's slot to
//! other keys.

use std::{
    env,
    io::{self, BufRead},
    process::{self, Command},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use xmss_signer_host::{
    vector_signed, Device, Error, Key, LastLeaf, Migration, Record, Refusal, Scheme, Screen,
    Signature, Speculos, Transport, Vote, APP_NAME, NEVER, PUBLIC_KEY_LEN,
};

static CHECKS: AtomicU32 = AtomicU32::new(0);

/// Counts a check. `what` says what went wrong if it does not hold.
fn check(ok: bool, what: &str) {
    CHECKS.fetch_add(1, Ordering::Relaxed);
    if !ok {
        println!("FAIL: {what}");
        process::exit(1);
    }
}

/// A step that has to work: its value, or the run stops and says why.
trait Must<T> {
    fn must(self, what: &str) -> T;
}

impl<T> Must<T> for Result<T, Error> {
    fn must(self, what: &str) -> T {
        self.unwrap_or_else(|error| {
            println!("FAIL: {what}: {error}");
            process::exit(1)
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn tag(what: &str) -> [u8; 32] {
    Sha256::digest(format!("host checks {what}")).into()
}

/// What came back, in a few words.
fn outcome<V>(result: &Result<V, Error>) -> String {
    match result {
        Ok(_) => "the device answered, and the library handed its answer over".into(),
        Err(error) => error.to_string(),
    }
}

fn refused<V>(result: Result<V, Error>, refusal: Refusal, what: &str) {
    match result {
        Err(Error::Refused(got)) if got == refusal => check(true, what),
        other => check(false, &format!("{what}: {}", outcome(&other))),
    }
}

fn key_of<T: Transport>(device: &mut Device<T>) -> Key {
    let key = device.key().must("the key");
    key.unwrap_or_else(|| {
        println!("FAIL: the device holds no key");
        process::exit(1)
    })
}

/// Where the key stands: its next leaf and what became of the one below.
fn stands<T: Transport>(device: &mut Device<T>, next_leaf: u32, last: LastLeaf, what: &str) {
    let key = key_of(device);
    check(
        (key.record, key.next_leaf, key.last) == (Record::Set, next_leaf, last),
        &format!("{what}: the key stands at {} {:?}", key.next_leaf, key.last),
    );
}

/// Tells the person what the screens have to say. `wrong` changes a line, so
/// that the person cancels.
fn announce(what: &str, screens: &[Screen], wrong: bool) {
    println!("{what} 1 of 1: the device has to show these screens, and nothing else");
    for (i, (title, text)) in screens.iter().enumerate() {
        let text = if wrong && i == 1 {
            "something else"
        } else {
            text
        };
        println!("      {title}: {text}");
    }
    println!("   if they do, sign; if not, cancel");
}

fn vote_at<T: Transport>(
    device: &mut Device<T>,
    vote: &Vote,
    leaf: u32,
    wrong: bool,
    expected: Option<&[u8]>,
) -> Result<Signature, Error> {
    announce("vote", &vote.screens(leaf, 256), wrong);
    match expected {
        Some(expected) => device.sign_vote_for(vote, expected),
        None => device.sign_vote(vote),
    }
}

/// The scheme's own crate, behind `refgen`, takes the signature too.
fn reference(tools: Option<&str>, name: &str, key: &Key, signature: &Signature) {
    let Some(tools) = tools else { return };
    let output = Command::new(format!("{tools}/refgen"))
        .args(["verify", name])
        .args([
            hex(&key.public_key),
            hex(&signature.message),
            hex(&signature.bytes),
        ])
        .output()
        .expect("refgen runs");
    let said = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let want = match key.scheme {
        Scheme::AnzaDraft => "valid".to_string(),
        _ => format!("valid at leaf {}", signature.leaf),
    };
    check(
        output.status.success() && said == want,
        &format!("the {name} crate says of the signature: {said}"),
    );
}

fn main() {
    let words: Vec<String> = env::args().skip(1).collect();
    let value = |name: &str| {
        let at = words.iter().position(|word| word == name)?;
        words.get(at + 1).map(String::as_str)
    };
    let Some(address) = value("--speculos") else {
        eprintln!("usage: checks --speculos <host:port> [--tools <dir>]");
        process::exit(2)
    };
    let tools = value("--tools");

    let mut device = Device::open(Speculos::connect(address).expect("the emulator's port"))
        .must("the app answers to its name");
    check(
        device.app_name().must("the app's name") == APP_NAME,
        "the app's name",
    );
    let (major, minor, patch) = device.version().must("the version");
    println!("app version {major}.{minor}.{patch}");

    // ---- no key, then a key that has not been told where it starts ----
    check(
        device.key().must("the key").is_none(),
        "a blank device holds a key",
    );
    let vote = |transaction: u64, reject: bool| Vote {
        member: tag("member"),
        nonce: tag(&format!("nonce {transaction}")),
        multisig: tag("multisig"),
        transaction,
        bump: 254,
        reject,
        valid_until: 400_000_000 + transaction,
    };
    let a = vote(1, false);
    refused(device.sign_vote(&a), Refusal::NoKey, "a vote without a key");
    refused(
        device.sign_message(&tag("message")),
        Refusal::NoKey,
        "a message without a key",
    );
    refused(
        device.next_key(|_| ()),
        Refusal::NoKey,
        "a next key without a key",
    );

    println!("creating a bs03 key (account 0, tree 0): approve on the device");
    let mut told = Vec::new();
    let created = device
        .create_key(Scheme::Blueshift03, 0, 0, |done| told.push(done))
        .must("the key is created");
    check(
        told == (0..=256).collect::<Vec<u32>>(),
        "the progress of a key's creation",
    );
    check(
        created == key_of(&mut device),
        "the key created is the key held",
    );
    check(
        (created.scheme, created.account, created.tree) == (Scheme::Blueshift03, 0, 0),
        "the key is another than the one asked for",
    );
    check(created.public_key.len() == 41, "a public key of 41 bytes");
    check(
        created.record == Record::NoFirstLeaf,
        "a new key already has a first leaf",
    );
    check(
        created.signing_leaves().is_empty(),
        "a key with no first leaf has leaves to sign at",
    );
    refused(
        device.sign_vote(&a),
        Refusal::NoFirstLeaf,
        "a vote before the first leaf",
    );
    // Asked through the function that checks first: still the device's word.
    let expected = a.reading(0).unwrap().message;
    refused(
        device.sign_vote_for(&a, &expected),
        Refusal::NoFirstLeaf,
        "an expected vote before the first leaf",
    );

    println!("setting the first leaf to 0: approve on the device");
    check(
        device.set_first_leaf(0).must("the first leaf") == 0,
        "the first leaf",
    );
    stands(&mut device, 0, LastLeaf::Idle, "after the first leaf");
    check(
        key_of(&mut device).signing_leaves() == [0],
        "the leaves a new key signs at",
    );
    // A start that changes nothing is not asked about.
    let started = Instant::now();
    check(
        device.set_first_leaf(0).must("the first leaf") == 0,
        "the first leaf, again",
    );
    check(
        started.elapsed() < Duration::from_millis(400),
        "the same first leaf was asked about",
    );

    // ---- a vote, and the same vote again ----
    let key = key_of(&mut device);
    let first = vote_at(&mut device, &a, 0, false, None).must("the vote is signed");
    check(first.leaf == 0, "the first signature is not at leaf 0");
    check(
        first.message == a.reading(0).unwrap().message,
        "what the vote's signature is of",
    );
    check(
        first.bytes.len() == 1037 && first.bytes[..4] == [0, 0, 0, 0],
        "the signature",
    );
    check(
        key.scheme
            .verify(&key.public_key, &first.message, &first.bytes)
            == Some(0),
        "verify",
    );
    check(
        first.salts_tried >= 1 && first.salts_tried <= 4096,
        "salts tried",
    );
    reference(tools, "bs03", &key, &first);
    stands(&mut device, 1, LastLeaf::Signed, "after a vote");
    check(
        key_of(&mut device).signing_leaves() == [0, 1],
        "the leaves after a signature",
    );

    // An answer lost on the way costs nothing: the same request gets the
    // same leaf and the same signature.
    let again = vote_at(&mut device, &a, 0, false, None).must("the vote is signed again");
    check(
        again.leaf == 0 && again.bytes == first.bytes,
        "the same vote, another signature",
    );
    stands(
        &mut device,
        1,
        LastLeaf::Signed,
        "after the same vote again",
    );

    // ---- cancelled on the device ----
    let b = vote(2, true);
    refused(
        vote_at(&mut device, &b, 1, true, None),
        Refusal::Denied,
        "a vote cancelled",
    );
    stands(
        &mut device,
        1,
        LastLeaf::Signed,
        "a cancelled vote moved the key",
    );

    // ---- a transaction prepared elsewhere ----
    // What another vote signs is not what this one does: the device is not asked.
    let c = vote(3, false);
    let other = c.reading(1).unwrap().message;
    let started = Instant::now();
    match device.sign_vote_for(&b, &other) {
        Err(Error::OtherTransaction { leaves }) => check(
            leaves == [0, 1],
            "the leaves the device could have signed at",
        ),
        result => check(
            false,
            &format!("another transaction's message: {}", outcome(&result)),
        ),
    }
    check(
        started.elapsed() < Duration::from_millis(400),
        "the device was asked all the same",
    );
    stands(
        &mut device,
        1,
        LastLeaf::Signed,
        "a refused expectation moved the key",
    );
    // Nor at the wrong leaf.
    let at_five = b.reading(5).unwrap().message;
    check(
        matches!(
            device.sign_vote_for(&b, &at_five),
            Err(Error::OtherTransaction { .. })
        ),
        "a message for a leaf the device is not at",
    );
    // Its own message at the device's leaf: signed.
    let expected = b.reading(1).unwrap().message;
    let second = vote_at(&mut device, &b, 1, false, Some(&expected)).must("the expected vote");
    check(
        second.leaf == 1 && second.message == expected,
        "the expected vote's signature",
    );
    reference(tools, "bs03", &key, &second);
    stands(&mut device, 2, LastLeaf::Signed, "after the expected vote");
    // A transaction that names a leaf already spent on another: the device
    // signs at its next leaf, and the library says so instead of handing
    // over a signature the transaction cannot use.
    let stale = c.reading(1).unwrap().message;
    match vote_at(&mut device, &c, 2, false, Some(&stale)) {
        Err(Error::OtherLeaf { leaf }) => check(leaf == 2, "the leaf signed at"),
        result => check(
            false,
            &format!("a transaction for a spent leaf: {}", outcome(&result)),
        ),
    }
    stands(
        &mut device,
        3,
        LastLeaf::Signed,
        "after a transaction for a spent leaf",
    );

    // ---- what the device does not sign ----
    let never = Vote {
        valid_until: NEVER,
        ..vote(4, false)
    };
    check(
        never.reading(3).is_none(),
        "a vote that never expires has a reading",
    );
    refused(
        device.sign_vote(&never),
        Refusal::NoExpiry,
        "a vote that never expires",
    );
    let message = tag("message");
    let digest = tag("digest");
    refused(
        device.sign_message(&message),
        Refusal::BlindSigningOff,
        "a message, blind signing off",
    );
    refused(
        device.sign_vector_digest(&digest),
        Refusal::BlindSigningOff,
        "a digest, blind signing off",
    );
    let migration = Migration {
        account: tag("account"),
        nonce: tag("account nonce"),
        payer: tag("payer"),
        valid_until: 400_000_100,
    };
    check(
        matches!(device.sign_migration(&migration), Err(Error::NoNextKey)),
        "a migration before the next key is known",
    );
    stands(&mut device, 3, LastLeaf::Signed, "refusals moved the key");

    // ---- blind signing, once the person has turned it on ----
    println!("   Then press Enter here.");
    let mut line = String::new();
    check(
        io::stdin().lock().read_line(&mut line).unwrap_or(0) > 0,
        "no answer about blind signing",
    );
    println!("signature 1 of 1: approve {} on the device", hex(&message));
    let plain = device.sign_message(&message).must("the message is signed");
    check(
        plain.leaf == 3 && plain.message == message,
        "the message's signature",
    );
    reference(tools, "bs03", &key, &plain);
    println!("digest 1 of 1: approve {} on the device", hex(&digest));
    let blind = device
        .sign_vector_digest(&digest)
        .must("the digest is signed");
    let hashed: [u8; 32] = Sha256::digest([b"vector:".as_slice(), &digest].concat()).into();
    check(
        blind.leaf == 4 && blind.message == hashed,
        "a digest is not signed as SHA-256(\"vector:\" || digest)",
    );
    check(vector_signed(&digest) == hashed, "vector_signed");
    reference(tools, "bs03", &key, &blind);
    stands(
        &mut device,
        5,
        LastLeaf::Signed,
        "after two blind signatures",
    );

    // ---- a migration to the device's next key ----
    let mut told = 0;
    let next_key = device.next_key(|done| told = done).must("the next key");
    check(told == 256, "the progress of the next key");
    let next_key: [u8; PUBLIC_KEY_LEN] = next_key.try_into().expect("a key of 41 bytes");
    check(
        next_key[..] != key.public_key[..],
        "the next key is the key",
    );
    let expected = migration.reading(&next_key, 5).unwrap().message;
    let wrong_key = migration
        .reading(&key.public_key.clone().try_into().unwrap(), 5)
        .unwrap()
        .message;
    check(
        matches!(
            device.sign_migration_for(&migration, &wrong_key),
            Err(Error::OtherTransaction { .. })
        ),
        "a migration to another key than the device's next",
    );
    announce("migration", &migration.screens(1, 5, 256), false);
    let moved = device
        .sign_migration_for(&migration, &expected)
        .must("the migration is signed");
    check(
        moved.leaf == 5 && moved.message == expected,
        "the migration's signature",
    );
    reference(tools, "bs03", &key, &moved);
    announce("migration", &migration.screens(1, 6, 256), true);
    refused(
        device.sign_migration(&migration_at(&migration, 1)),
        Refusal::Denied,
        "a migration cancelled",
    );
    stands(&mut device, 6, LastLeaf::Signed, "after a migration");

    // ---- the key's last leaf ----
    println!("moving the first leaf to 255: approve on the device");
    check(
        device.set_first_leaf(255).must("the first leaf, moved up") == 255,
        "the first leaf moved to the last",
    );
    stands(&mut device, 255, LastLeaf::Idle, "at the last leaf");
    check(
        device.set_first_leaf(7).must("the first leaf, asked down") == 255,
        "the first leaf went down",
    );
    refused(
        device.sign_vote(&vote(5, false)),
        Refusal::LastLeaf,
        "a vote at the last leaf",
    );
    let last = migration_at(&migration, 2);
    announce("migration", &last.screens(1, 255, 256), false);
    let out = device
        .sign_migration(&last)
        .must("the last leaf signs a migration");
    check(
        out.leaf == 255 && out.bytes[..4] == [0, 0, 0, 255],
        "the migration at the last leaf",
    );
    check(
        out.message == last.reading(&next_key, 255).unwrap().message,
        "its message",
    );
    reference(tools, "bs03", &key, &out);
    stands(&mut device, 256, LastLeaf::Signed, "after the last leaf");
    check(
        key_of(&mut device).signing_leaves() == [255],
        "the leaves of a key that is spent",
    );
    // Its answer lost, the last signature is still there to ask for.
    announce("migration", &last.screens(1, 255, 256), false);
    let again = device
        .sign_migration(&last)
        .must("the last migration again");
    check(again.bytes == out.bytes, "the last leaf signed twice");
    refused(
        device.sign_vote(&vote(6, false)),
        Refusal::Exhausted,
        "a vote with no leaf left",
    );
    refused(
        device.sign_message(&tag("one more")),
        Refusal::Exhausted,
        "a message with no leaf left",
    );
    refused(
        device.sign_migration(&migration_at(&migration, 3)),
        Refusal::Exhausted,
        "a migration with no leaf left",
    );

    // ---- keys of the other schemes ----
    for (scheme, name, length) in [
        (Scheme::Blueshift04, "bs04", 1437),
        (Scheme::AnzaDraft, "anza03", 1037),
    ] {
        println!("creating a {name} key (account 0, tree 0): approve on the device");
        let key = device
            .create_key(scheme, 0, 0, |_| ())
            .must("the key is created");
        check(
            key.scheme == scheme && key.record == Record::NoFirstLeaf,
            "the new key",
        );
        check(
            key.public_key.len() == scheme.public_key_len(),
            "the new key's length",
        );
        println!("setting the first leaf to 0: approve on the device");
        check(
            device.set_first_leaf(0).must("the first leaf") == 0,
            "the first leaf of the new key",
        );
        refused(
            device.sign_vote(&a),
            Refusal::OtherScheme,
            "a vote with a key of another scheme",
        );
        // The key the slot held is gone, and what was worked out for it.
        check(
            matches!(device.sign_migration(&migration), Err(Error::NoNextKey)),
            "a migration with a key of another scheme",
        );
        let message = tag(&format!("message for {name}"));
        println!("signature 1 of 1: approve {} on the device", hex(&message));
        let signature = device.sign_message(&message).must("the message is signed");
        check(
            signature.leaf == 0 && signature.bytes.len() == length,
            "its length",
        );
        check(
            signature.salts_tried <= scheme.search_bound(),
            "salts tried",
        );
        check(
            scheme.verify(&key.public_key, &message, &signature.bytes) == Some(0),
            "verify",
        );
        reference(tools, name, &key, &signature);
        println!(
            "   {name}: {} salts tried in {:.2} s",
            signature.salts_tried,
            signature.timing.search.as_secs_f64()
        );
    }

    println!("{} checks passed", CHECKS.load(Ordering::Relaxed));
}

/// `migration` at another nonce: another request for the device.
fn migration_at(migration: &Migration, n: u8) -> Migration {
    Migration {
        nonce: tag(&format!("account nonce {n}")),
        ..*migration
    }
}
