//! A signature from start to end, against a device that is a script: it
//! holds the key of the published vectors and answers with one of their
//! signatures, or with something wrong.

use std::{fs, io, path::PathBuf, time::Duration};

use xmss_signer_host::{
    Device, Error, LastLeaf, Record, Refusal, Scheme, Transport, Vote, APP_NAME,
};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// What the scripted device does wrong, if anything.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// A byte of the signature is not the one signed.
    FlippedByte,
    /// A part of the signature comes one byte short.
    ShortPart,
    /// FINISH announces another length than the scheme's.
    OtherLength,
    /// START answers a salt base of another length.
    ShortSaltBase,
    /// START is refused with this status word.
    Status(u16),
    /// START gets no answer.
    Silent,
    /// At this leaf of the next key, a byte follows what NEXT answers.
    LongCount(u32),
}

struct Scripted {
    name: &'static str,
    public_key: Vec<u8>,
    signature: Vec<u8>,
    /// What KEY says of the key: the account and the tree it comes from, its
    /// record, its next leaf and what became of the one below.
    account: u32,
    tree: u32,
    record: u8,
    next_leaf: u32,
    status: u8,
    /// The salt base START gives: the signature's salt, less `counter`.
    salt_base: Vec<u8>,
    /// The counter that leads from the salt base to the signature's salt,
    /// the first the scheme accepts. FINISH refuses another, as the device
    /// refuses a salt the scheme does not accept.
    counter: u32,
    /// Signs whatever the counter: a device that answers with the signature
    /// of another message.
    any_counter: bool,
    fault: Fault,
    /// What KEY answers in place of the key, if anything.
    key_answer: Option<Vec<u8>>,
    /// The key NEXT works out, and how many of its leaves are done.
    next_key: Vec<u8>,
    next_done: u32,
    /// Every command received.
    log: Vec<Vec<u8>>,
}

/// `salt` less `by`, as big-endian integers.
fn less(salt: &[u8], by: u32) -> Vec<u8> {
    let mut out = salt.to_vec();
    for _ in 0..by {
        for byte in out.iter_mut().rev() {
            let (less, borrow) = byte.overflowing_sub(1);
            *byte = less;
            if !borrow {
                break;
            }
        }
    }
    out
}

impl Scripted {
    /// The key and the first valid signature of solana-xmss 0.1.0's vectors.
    fn new(fault: Fault) -> (Self, [u8; 32]) {
        let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../test/vectors/solana-xmss-0.1.0/vectors.json");
        let vectors: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(file).unwrap()).unwrap();
        let case = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["valid"].as_bool().unwrap())
            .unwrap();
        let public_key = unhex(vectors["public_key"].as_str().unwrap());
        let signature = unhex(case["signature"].as_str().unwrap());
        let message: [u8; 32] = unhex(case["message"].as_str().unwrap()).try_into().unwrap();
        // A salt base from which the search has some way to go: the first
        // one, below the signature's salt, that leads to no accepted salt
        // before it.
        let leaf = u32::from_be_bytes(signature[..4].try_into().unwrap());
        let salt = &signature[4..4 + 21];
        let found = |counter: &u32| {
            let base = less(salt, *counter);
            Scheme::Blueshift03.search(&public_key, leaf, &message, &base) == Some(*counter)
        };
        let counter = (2..40)
            .find(found)
            .expect("a salt base below the signature's salt");
        let scripted = Self {
            name: APP_NAME,
            salt_base: less(salt, counter),
            counter,
            any_counter: false,
            public_key,
            signature,
            account: 0,
            tree: 0,
            record: 0,
            next_leaf: leaf,
            status: 0,
            fault,
            key_answer: None,
            next_key: (0..41).map(|i| 0xA0 ^ i).collect(),
            next_done: 0,
            log: Vec::new(),
        };
        (scripted, message)
    }

    fn leaf(&self) -> [u8; 4] {
        self.signature[..4].try_into().unwrap()
    }
}

fn answer(data: &[u8], status: u16) -> io::Result<Vec<u8>> {
    Ok([data, &status.to_be_bytes()].concat())
}

impl Transport for Scripted {
    fn exchange(&mut self, command: &[u8], _patience: Duration) -> io::Result<Vec<u8>> {
        self.log.push(command.to_vec());
        assert_eq!(
            command.len(),
            5 + usize::from(command[4]),
            "a command's length"
        );
        match (command[0], command[1]) {
            (0xB0, 0x01) => {
                let name = self.name.as_bytes();
                answer(
                    &[&[1, name.len() as u8], name, &[5], b"0.0.1".as_slice()].concat(),
                    0x9000,
                )
            }
            (0xE0, 0x10) => {
                if let Some(other) = &self.key_answer {
                    return answer(other, 0x9000);
                }
                let mut key = vec![1, 0];
                key.extend_from_slice(&self.account.to_be_bytes());
                key.extend_from_slice(&self.tree.to_be_bytes());
                key.push(self.record);
                key.extend_from_slice(&self.next_leaf.to_be_bytes());
                key.push(self.status);
                key.extend_from_slice(&self.public_key);
                answer(&key, 0x9000)
            }
            (0xE0, 0x14) => {
                if command[2] == 0 {
                    self.next_done = 0;
                }
                self.next_done += 1;
                let mut data = self.next_done.to_be_bytes().to_vec();
                if self.next_done == 256 {
                    data.extend_from_slice(&self.next_key);
                }
                if self.fault == Fault::LongCount(self.next_done) {
                    data.push(0);
                }
                answer(&data, 0x9000)
            }
            (0xE0, 0x20) => match self.fault {
                Fault::Status(status) => answer(&[], status),
                Fault::Silent => Err(io::Error::new(io::ErrorKind::TimedOut, "silent")),
                Fault::ShortSaltBase => {
                    answer(&[&self.leaf()[..], &self.salt_base[1..]].concat(), 0x9000)
                }
                _ => answer(&[&self.leaf()[..], &self.salt_base].concat(), 0x9000),
            },
            (0xE0, 0x21) => {
                let counter = u32::from_be_bytes(command[5..9].try_into().unwrap());
                if counter != self.counter && !self.any_counter {
                    return answer(&[], 0x6A80);
                }
                let length = match self.fault {
                    Fault::OtherLength => 1036u16,
                    _ => 1037,
                };
                answer(&length.to_be_bytes(), 0x9000)
            }
            (0xE0, 0x22) => {
                let part = usize::from(command[2]);
                let mut bytes = self.signature[250 * part..(250 * part + 250).min(1037)].to_vec();
                match self.fault {
                    Fault::FlippedByte if part == 2 => bytes[100] ^= 1,
                    Fault::ShortPart if part == 1 => {
                        bytes.pop();
                    }
                    _ => {}
                }
                answer(&bytes, 0x9000)
            }
            other => panic!("a command the app does not have: {other:02x?}"),
        }
    }
}

fn commands(device: Device<Scripted>) -> Vec<Vec<u8>> {
    device.into_transport().log
}

#[test]
fn a_signature_from_start_to_end() {
    let (scripted, message) = Scripted::new(Fault::None);
    let (signature, leaf) = (scripted.signature.clone(), scripted.leaf());
    let counter = scripted.counter;
    assert!(counter >= 2, "a search that has nothing to search");
    let mut device = Device::open(scripted).unwrap();
    let key = device.key().unwrap().unwrap();
    assert_eq!(
        (key.scheme, key.account, key.tree),
        (Scheme::Blueshift03, 0, 0)
    );
    assert_eq!((key.record, key.last), (Record::Set, LastLeaf::Idle));
    assert_eq!(key.next_leaf, u32::from_be_bytes(leaf));

    let signed = device.sign_message(&message).unwrap();
    assert_eq!(signed.bytes, signature);
    assert_eq!(signed.leaf.to_be_bytes(), leaf);
    assert_eq!((signed.message, signed.salts_tried), (message, counter + 1));

    // Byte for byte, what went to the device.
    let start = [&[0xE0, 0x20, 0, 0, 32][..], &message].concat();
    let want: Vec<Vec<u8>> = vec![
        vec![0xB0, 0x01, 0, 0, 0],
        vec![0xE0, 0x10, 0, 0, 0],
        vec![0xE0, 0x10, 0, 0, 0],
        start,
        [&[0xE0, 0x21, 0, 0, 4][..], &counter.to_be_bytes()].concat(),
        vec![0xE0, 0x22, 0, 0, 0],
        vec![0xE0, 0x22, 1, 0, 0],
        vec![0xE0, 0x22, 2, 0, 0],
        vec![0xE0, 0x22, 3, 0, 0],
        vec![0xE0, 0x22, 4, 0, 0],
    ];
    assert_eq!(commands(device), want);
}

#[test]
fn a_vector_digest_goes_as_a_digest() {
    let (mut scripted, message) = Scripted::new(Fault::None);
    scripted.any_counter = true;
    let leaf = u32::from_be_bytes(scripted.leaf());
    let mut device = Device::new(scripted);
    // The scripted signature is of `message` as it is, and a digest is
    // signed as the hash of "vector:" and itself: it does not verify.
    assert!(matches!(
        device.sign_vector_digest(&message),
        Err(Error::BadSignature { leaf: at }) if at == leaf
    ));
    let log = commands(device);
    assert_eq!(
        log[1][..5],
        [0xE0, 0x20, 1, 0, 32],
        "P1 = 1 for a Vector digest"
    );
    assert_eq!(log[1][5..], message);
}

#[test]
fn a_signature_that_does_not_verify_is_not_handed_over() {
    let (scripted, message) = Scripted::new(Fault::FlippedByte);
    let leaf = u32::from_be_bytes(scripted.leaf());
    let mut device = Device::new(scripted);
    assert!(matches!(
        device.sign_message(&message),
        Err(Error::BadSignature { leaf: at }) if at == leaf
    ));
    // Nor one of another message.
    let (mut scripted, mut message) = Scripted::new(Fault::None);
    scripted.any_counter = true;
    message[0] ^= 1;
    let mut device = Device::new(scripted);
    assert!(matches!(
        device.sign_message(&message),
        Err(Error::BadSignature { .. })
    ));
    // A counter that is not the one the device accepts: its refusal comes back.
    let (mut scripted, message) = Scripted::new(Fault::None);
    scripted.counter += 1;
    let mut device = Device::new(scripted);
    assert!(matches!(
        device.sign_message(&message),
        Err(Error::Refused(Refusal::NotAccepted))
    ));
}

#[test]
fn answers_that_are_not_the_apps_are_refused() {
    for fault in [Fault::ShortPart, Fault::OtherLength, Fault::ShortSaltBase] {
        let (scripted, message) = Scripted::new(fault);
        let mut device = Device::new(scripted);
        assert!(matches!(
            device.sign_message(&message),
            Err(Error::Unexpected(_))
        ));
    }
}

#[test]
fn a_status_word_is_a_refusal() {
    let known = [
        (0x6985, Refusal::Denied),
        (0x6901, Refusal::Busy),
        (0x6A89, Refusal::NoFirstLeaf),
        (0x6A8B, Refusal::Exhausted),
        (0x6A90, Refusal::NoExpiry),
        (0x6A91, Refusal::OtherScheme),
        (0x6A92, Refusal::LastLeaf),
        (0x6A93, Refusal::BlindSigningOff),
        (0x6A94, Refusal::NoNextKey),
        (0x6F00, Refusal::Other(0x6F00)),
    ];
    for (status, refusal) in known {
        assert_eq!(Refusal::from_status(status), refusal);
        assert_eq!(refusal.status(), status);
        assert!(refusal.to_string().ends_with(&format!("({status:#06x})")));
        let (scripted, message) = Scripted::new(Fault::Status(status));
        let mut device = Device::new(scripted);
        match device.sign_message(&message) {
            Err(Error::Refused(got)) => assert_eq!(got, refusal),
            other => panic!("{status:#06x}: {other:?}"),
        }
        // Nothing follows a refusal.
        assert_eq!(commands(device).len(), 2);
    }
    // Every status word the app has comes back as itself.
    for status in 0x6A80..=0x6A94u16 {
        assert_eq!(Refusal::from_status(status).status(), status);
    }
}

#[test]
fn no_answer_is_not_a_failure_of_the_link() {
    let (scripted, message) = Scripted::new(Fault::Silent);
    let mut device = Device::new(scripted);
    assert!(matches!(
        device.sign_message(&message),
        Err(Error::NoAnswer)
    ));
}

#[test]
fn another_app_is_told_apart() {
    let (mut scripted, _) = Scripted::new(Fault::None);
    scripted.name = "BOLOS";
    match Device::open(scripted) {
        Err(Error::OtherApp(name)) => assert_eq!(name, "BOLOS"),
        other => panic!("{:?}", other.err()),
    }
}

#[test]
fn a_key_as_the_device_gives_it() {
    let key_with = |record: u8, status: u8, next_leaf: u32| {
        let (mut scripted, _) = Scripted::new(Fault::None);
        (scripted.account, scripted.tree) = (0x0102_0304, 0x0506_0708);
        (scripted.record, scripted.status, scripted.next_leaf) = (record, status, next_leaf);
        Device::new(scripted).key()
    };
    let held = |record, status, next_leaf| key_with(record, status, next_leaf).unwrap().unwrap();

    // Each field from its own bytes.
    let key = held(0, 0, 0x0A0B_0C0D);
    assert_eq!(
        (key.account, key.tree, key.next_leaf),
        (0x0102_0304, 0x0506_0708, 0x0A0B_0C0D)
    );
    assert_eq!(
        (key.scheme, key.record, key.last),
        (Scheme::Blueshift03, Record::Set, LastLeaf::Idle)
    );
    assert_eq!(key.public_key, Scripted::new(Fault::None).0.public_key);

    let key = held(1, 2, 7);
    assert_eq!(
        (key.record, key.last),
        (Record::NoFirstLeaf, LastLeaf::Signed)
    );
    assert!(
        key.signing_leaves().is_empty(),
        "a key with no first leaf signs nowhere"
    );
    let key = held(2, 1, 7);
    assert_eq!((key.record, key.last), (Record::Lost, LastLeaf::Reserved));
    assert!(
        key.signing_leaves().is_empty(),
        "a key whose record is lost signs nowhere"
    );
    assert!(matches!(key_with(3, 0, 7), Err(Error::Unexpected(_))));
    assert!(matches!(key_with(0, 3, 7), Err(Error::Unexpected(_))));

    // Where a request can sign: at the next leaf, and at the one below when
    // it is reserved or signed, for the request it was reserved for.
    assert_eq!(held(0, 0, 7).signing_leaves(), [7]);
    assert_eq!(held(0, 1, 7).signing_leaves(), [6, 7]);
    assert_eq!(held(0, 2, 7).signing_leaves(), [6, 7]);
    assert_eq!(held(0, 0, 0).signing_leaves(), [0]);
    assert_eq!(
        held(0, 2, 256).signing_leaves(),
        [255],
        "a spent key gives its last answer again"
    );
    assert!(held(0, 0, 256).signing_leaves().is_empty());
}

/// "No key" is one byte. An answer that only starts like it is not one: the
/// late answer of a START does, a leaf and its salt base.
#[test]
fn a_device_without_a_key() {
    let key_after = |answer: &[u8]| {
        let (mut scripted, _) = Scripted::new(Fault::None);
        scripted.key_answer = Some(answer.to_vec());
        Device::new(scripted).key()
    };
    assert!(matches!(key_after(&[0]), Ok(None)));

    let (scripted, _) = Scripted::new(Fault::None);
    let late = [&scripted.leaf()[..], &scripted.salt_base].concat();
    assert_eq!(late[0], 0, "a leaf of the tree starts with a zero byte");
    assert!(matches!(key_after(&late), Err(Error::Unexpected(_))));
    assert!(matches!(key_after(&[0, 0]), Err(Error::Unexpected(_))));
    assert!(matches!(key_after(&[]), Err(Error::Unexpected(_))));
}

/// The next key comes a leaf at a time: how many are done and, with the
/// last one, the key.
#[test]
fn the_next_key_leaf_by_leaf() {
    let (scripted, _) = Scripted::new(Fault::None);
    let next_key = scripted.next_key.clone();
    let mut device = Device::new(scripted);
    let mut told = Vec::new();
    assert_eq!(device.next_key(|done| told.push(done)).unwrap(), next_key);
    assert_eq!(told, (1..=256).collect::<Vec<u32>>());
    // The key is asked for, then the first leaf from the start, and every
    // other as the one after.
    let log = commands(device);
    assert_eq!(log.len(), 257);
    assert_eq!(log[1], [0xE0, 0x14, 0, 0, 0]);
    assert!(log[2..]
        .iter()
        .all(|command| command[..] == [0xE0, 0x14, 1, 0, 0]));

    // More than a count before the last leaf, or a key longer than the
    // scheme's: not an answer of the app, and nothing follows it.
    for leaf in [3u32, 256] {
        let (scripted, _) = Scripted::new(Fault::LongCount(leaf));
        let mut device = Device::new(scripted);
        assert!(matches!(device.next_key(|_| ()), Err(Error::Unexpected(_))));
        assert_eq!(commands(device).len(), 1 + leaf as usize);
    }
}

/// A vote whose expected message is another transaction's: the device gets
/// the question about its key, and nothing else.
#[test]
fn another_transaction_is_not_put_to_the_device() {
    let (scripted, _) = Scripted::new(Fault::None);
    let leaf = u32::from_be_bytes(scripted.leaf());
    let mut device = Device::new(scripted);
    let vote = Vote {
        member: [1; 32],
        nonce: [2; 32],
        multisig: [3; 32],
        transaction: 9,
        bump: 255,
        reject: false,
        valid_until: 400_000_000,
    };
    let other = Vote {
        transaction: 10,
        ..vote
    };
    let expected = other.reading(leaf).unwrap().message;
    match device.sign_vote_for(&vote, &expected) {
        Err(Error::OtherTransaction { leaves }) => assert_eq!(leaves, [leaf]),
        result => panic!("{result:?}"),
    }
    assert_eq!(commands(device), [vec![0xE0, 0x10, 0, 0, 0]]);

    // Its own message: the vote goes to the device, as 114 bytes with P1 = 2.
    let (scripted, _) = Scripted::new(Fault::Status(0x6985));
    let mut device = Device::new(scripted);
    let expected = vote.reading(leaf).unwrap().message;
    assert!(matches!(
        device.sign_vote_for(&vote, &expected),
        Err(Error::Refused(Refusal::Denied))
    ));
    let log = commands(device);
    assert_eq!(log[1][..5], [0xE0, 0x20, 2, 0, 114]);
    assert_eq!(log[1][5..], vote.wire());
}
