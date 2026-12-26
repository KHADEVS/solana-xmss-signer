//! A signature from start to end, against a device that is a script: it
//! holds the key of the published vectors and answers with one of their
//! signatures, or with something wrong. Last, against a device whose answers
//! are changed at random.

use std::{cell::RefCell, collections::BTreeMap, fs, io, path::PathBuf, rc::Rc, time::Duration};

use xmss_signer_host::{
    Device, Error, Key, LastLeaf, Migration, Record, Refusal, Scheme, Transport, Vote, APP_NAME,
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
    /// START is answered with one byte: less than a status word.
    NoStatus,
    /// FINISH announces the signature's length in one byte.
    ShortLength,
    /// At this leaf of the next key, a byte follows what NEXT answers.
    LongCount(u32),
    /// At this leaf of the next key, NEXT counts the leaf before once more.
    OtherCount(u32),
    /// At this leaf of a new key, LEAF counts the leaf before once more.
    OtherLeaf(u32),
    /// The last leaf of a new key comes with another root than the key's.
    OtherRoot,
    /// FIRST is answered with this next leaf, whatever was asked.
    FirstLeaf(u32),
}

#[derive(Clone)]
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
    /// How many leaves of a new key are done.
    leaves_done: u32,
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
            leaves_done: 0,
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
            (0xE0, 0x01) => answer(&[0, 0, 1], 0x9000),
            (0xE0, 0x11) => {
                // The new key's parameter: the public key is the root, then it.
                self.leaves_done = 0;
                answer(&self.public_key[23..], 0x9000)
            }
            (0xE0, 0x12) => {
                self.leaves_done += 1;
                let said = match self.fault {
                    Fault::OtherLeaf(leaf) if leaf == self.leaves_done => leaf - 1,
                    _ => self.leaves_done,
                };
                // The count, the leaf, and with the last leaf the root.
                let mut data = [&said.to_be_bytes()[..], &[0x5A; 23]].concat();
                if self.leaves_done == 256 {
                    data.extend_from_slice(&self.public_key[..23]);
                    if self.fault == Fault::OtherRoot {
                        data[4 + 23] ^= 1;
                    }
                }
                answer(&data, 0x9000)
            }
            (0xE0, 0x13) => {
                let first = u32::from_be_bytes(command[5..9].try_into().unwrap());
                self.next_leaf = self.next_leaf.max(first);
                let said = match self.fault {
                    Fault::FirstLeaf(leaf) => leaf,
                    _ => self.next_leaf,
                };
                answer(&said.to_be_bytes(), 0x9000)
            }
            (0xE0, 0x14) => {
                if command[2] == 0 {
                    self.next_done = 0;
                }
                self.next_done += 1;
                let said = match self.fault {
                    Fault::OtherCount(leaf) if leaf == self.next_done => leaf - 1,
                    _ => self.next_done,
                };
                let mut data = said.to_be_bytes().to_vec();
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
                Fault::NoStatus => Ok(vec![0x90]),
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
                if self.fault == Fault::ShortLength {
                    return answer(&length.to_be_bytes()[..1], 0x9000);
                }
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
    let public_key = scripted.public_key.clone();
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
    assert_eq!(signed.public_key, public_key, "the key it is by");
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
    let faults = [
        Fault::ShortPart,
        Fault::OtherLength,
        Fault::ShortLength,
        Fault::ShortSaltBase,
        Fault::NoStatus,
    ];
    for fault in faults {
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

    // Nor is a key with a byte more or a byte less than its scheme's a key.
    let whole = [&[1, 0][..], &[0; 14], &scripted.public_key].concat();
    assert!(matches!(key_after(&whole), Ok(Some(_))));
    assert!(matches!(
        key_after(&[&whole[..], &[0]].concat()),
        Err(Error::Unexpected(_))
    ));
    assert!(matches!(
        key_after(&whole[..whole.len() - 1]),
        Err(Error::Unexpected(_))
    ));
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
    // Nor is a count that is not the next leaf's.
    let (scripted, _) = Scripted::new(Fault::OtherCount(3));
    let mut device = Device::new(scripted);
    assert!(matches!(device.next_key(|_| ()), Err(Error::Unexpected(_))));
    assert_eq!(commands(device).len(), 1 + 3);
}

/// A new key comes a leaf at a time too, and is the key the device then says
/// it holds.
#[test]
fn a_key_created_leaf_by_leaf() {
    let (scripted, _) = Scripted::new(Fault::None);
    let public_key = scripted.public_key.clone();
    let mut device = Device::new(scripted);
    let mut told = Vec::new();
    let key = device
        .create_key(Scheme::Blueshift03, 0, 0, |done| told.push(done))
        .unwrap();
    assert_eq!(key.public_key, public_key);
    assert_eq!(told, (0..=256).collect::<Vec<u32>>());
    // The scheme, the account and the tree; the 256 leaves; the key held.
    let log = commands(device);
    assert_eq!(log.len(), 258);
    assert_eq!(log[0], [0xE0, 0x11, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(log[1..257]
        .iter()
        .all(|command| command[..] == [0xE0, 0x12, 0, 0, 0]));
    assert_eq!(log[257], [0xE0, 0x10, 0, 0, 0]);

    // A count that is not the next leaf's: not an answer of the app, and
    // nothing follows it.
    let (scripted, _) = Scripted::new(Fault::OtherLeaf(3));
    let mut device = Device::new(scripted);
    let created = device.create_key(Scheme::Blueshift03, 0, 0, |_| ());
    assert!(matches!(created, Err(Error::Unexpected(_))));
    assert_eq!(commands(device).len(), 1 + 3);

    // The device then holds another key than the one its leaves led to, or
    // the key of another tree than the one asked for.
    let (scripted, _) = Scripted::new(Fault::OtherRoot);
    let created = Device::new(scripted).create_key(Scheme::Blueshift03, 0, 0, |_| ());
    assert!(matches!(created, Err(Error::Unexpected(_))));
    let (scripted, _) = Scripted::new(Fault::None);
    let created = Device::new(scripted).create_key(Scheme::Blueshift03, 0, 1, |_| ());
    assert!(matches!(created, Err(Error::Unexpected(_))));
}

/// The first leaf goes to the device as four bytes and the key's next leaf
/// comes back; the version is three bytes.
#[test]
fn the_first_leaf_and_the_version() {
    let (scripted, _) = Scripted::new(Fault::None);
    let mut device = Device::new(scripted);
    assert_eq!(device.set_first_leaf(0x0102_0304).unwrap(), 0x0102_0304);
    assert_eq!(device.version().unwrap(), (0, 0, 1));
    let want: Vec<Vec<u8>> = vec![
        vec![0xE0, 0x13, 0, 0, 4, 1, 2, 3, 4],
        vec![0xE0, 0x01, 0, 0, 0],
    ];
    assert_eq!(commands(device), want);

    // A key that already stands above the leaf asked says where it stands.
    let first = |said: u32, asked: u32| {
        let (scripted, _) = Scripted::new(Fault::FirstLeaf(said));
        Device::new(scripted).set_first_leaf(asked)
    };
    assert_eq!(first(255, 7).unwrap(), 255);
    assert_eq!(first(200, 200).unwrap(), 200);
    // One that stands below it did not move: the leaves to close are open.
    assert!(matches!(first(199, 200), Err(Error::Unexpected(_))));
    assert!(matches!(first(3, 200), Err(Error::Unexpected(_))));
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

// ---------------------------------------------------------------------------
// A device that answers anything: the scripted device behind a link that
// changes answers at random. Whatever comes back, the library must not
// panic, must send only well-formed commands, and must hand over no
// signature but the real one and nothing else that is not in the bytes it
// was answered.
// ---------------------------------------------------------------------------

/// xorshift64*: the same walk for the same seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

struct Changing {
    device: Scripted,
    rng: Rng,
    /// How many answers in a thousand are changed.
    per_mille: u64,
    changed: u64,
    /// The answer before this one, as the device gave it.
    before: Vec<u8>,
    /// The last answer to each instruction, as the library got it. A command
    /// that got none has no entry.
    said: Rc<RefCell<BTreeMap<u8, Vec<u8>>>>,
}

impl Transport for Changing {
    fn exchange(&mut self, command: &[u8], patience: Duration) -> io::Result<Vec<u8>> {
        assert!(command.len() >= 5, "a command of less than five bytes");
        self.said.borrow_mut().remove(&command[1]);
        let honest = self.device.exchange(command, patience)?;
        let mut answer = honest.clone();
        if self.rng.below(1000) < self.per_mille {
            self.changed += 1;
            match self.rng.below(11) {
                // Cut short, the status word included.
                0 => answer.truncate(self.rng.below(answer.len() as u64 + 1) as usize),
                // Bytes too many, before the status word.
                1 => {
                    let extra = 1 + self.rng.below(300) as usize;
                    let at = answer.len() - 2;
                    answer.splice(at..at, self.rng.bytes(extra));
                }
                // One bit of the data.
                2 if answer.len() > 2 => {
                    let at = self.rng.below(answer.len() as u64 - 2) as usize;
                    answer[at] ^= 1 << self.rng.below(8);
                }
                // Another status word.
                3 => {
                    let at = answer.len() - 2;
                    answer[at..].copy_from_slice(&(self.rng.next() as u16).to_be_bytes());
                }
                // Other data altogether, of any length or of a likely one.
                4 | 5 => {
                    let most = if self.rng.below(2) == 0 { 400 } else { 70 };
                    let length = self.rng.below(most) as usize;
                    answer = [self.rng.bytes(length), vec![0x90, 0x00]].concat();
                }
                // The answer to the command before.
                6 => answer = self.before.clone(),
                // Four bytes of the data that could be a count or a length.
                7 if answer.len() >= 6 => {
                    let at = self.rng.below(answer.len() as u64 - 5) as usize;
                    let number = match self.rng.below(4) {
                        0 => [0xFF; 4],
                        1 => [0; 4],
                        2 => [0, 0, 1, 0],
                        _ => (self.rng.next() as u32).to_be_bytes(),
                    };
                    answer[at..at + 4].copy_from_slice(&number);
                }
                8 => return Err(io::Error::new(io::ErrorKind::TimedOut, "silent")),
                9 => answer = Vec::new(),
                _ => answer = vec![0x90, 0x00],
            }
        }
        self.before = honest;
        self.said.borrow_mut().insert(command[1], answer.clone());
        Ok(answer)
    }
}

/// A key the library read, against the bytes it was answered: a key comes
/// only from an answer of a key's exact shape.
fn key_is_what_was_said(key: &Key, data: &[u8]) {
    assert_eq!(
        data.len(),
        16 + key.scheme.public_key_len(),
        "a key from an answer of another length"
    );
    assert_eq!(data[0], 1);
    assert_eq!(Scheme::from_id(data[1]), Some(key.scheme));
    assert_eq!(data[2..6], key.account.to_be_bytes());
    assert_eq!(data[6..10], key.tree.to_be_bytes());
    assert_eq!(data[11..15], key.next_leaf.to_be_bytes());
    assert!(data[10] <= 2 && data[15] <= 2);
    assert_eq!(data[16..], key.public_key[..]);
}

/// `XMSS_RANDOM_DEVICES` devices (2,000 unless set), the same ones for the
/// same `XMSS_RANDOM_SEED`.
#[test]
fn a_device_that_answers_anything() {
    let number = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let devices = number("XMSS_RANDOM_DEVICES", 2000);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ number("XMSS_RANDOM_SEED", 1));

    let (honest, message) = Scripted::new(Fault::None);
    let leaf = u32::from_be_bytes(honest.leaf());
    let vote = Vote {
        member: [1; 32],
        nonce: [2; 32],
        multisig: [3; 32],
        transaction: 7,
        bump: 254,
        reject: false,
        valid_until: 123_456,
    };
    let migration = Migration {
        account: [1; 32],
        nonce: [2; 32],
        payer: [4; 32],
        valid_until: 123_456,
    };
    let (mut calls, mut changed, mut handed, mut refused) = (0u64, 0u64, 0u64, 0u64);
    let (mut keys, mut created, mut next_keys) = (0u64, 0u64, 0u64);
    let mut errors = BTreeMap::<String, u64>::new();

    for round in 0..devices {
        let said = Rc::new(RefCell::new(BTreeMap::new()));
        let changing = Changing {
            device: honest.clone(),
            rng: Rng(rng.next() | 1),
            per_mille: [0, 10, 60, 300, 1000][(round % 5) as usize],
            changed: 0,
            before: vec![0x90, 0x00],
            said: said.clone(),
        };
        // Opened as a program would, or taken as it is.
        let mut device = if round % 2 == 0 {
            Device::new(changing)
        } else {
            match Device::open(changing) {
                Ok(device) => device,
                Err(_) => continue,
            }
        };
        device.set_approval_patience(Duration::from_millis(5));
        // The data of the last answer to an instruction: a result comes only
        // from an answer, and from one that is not a refusal.
        let answered = |instruction: u8| {
            let said = said.borrow();
            let answer = said
                .get(&instruction)
                .expect("a result from a command that got no answer");
            assert!(answer.len() >= 2, "a result from less than a status word");
            let (data, status) = answer.split_at(answer.len() - 2);
            assert_eq!(status, [0x90, 0x00], "a result from a refusal");
            data.to_vec()
        };
        for _ in 0..1 + rng.below(6) {
            calls += 1;
            let mut note = |error: Error| {
                let text = format!("{error:?}");
                let kind = text.split(['(', ' ', '{']).next().unwrap().to_string();
                *errors.entry(kind).or_default() += 1;
            };
            match rng.below(12) {
                0 => {
                    if let Err(error) = device.app_name() {
                        note(error);
                    }
                }
                1 => match device.version() {
                    Ok((major, minor, patch)) => assert_eq!(answered(0x01), [major, minor, patch]),
                    Err(error) => note(error),
                },
                2 => match device.key() {
                    Ok(Some(key)) => {
                        keys += 1;
                        key_is_what_was_said(&key, &answered(0x10));
                        assert!(key.signing_leaves().len() <= 2);
                    }
                    Ok(None) => assert_eq!(answered(0x10), [0], "no key, from another answer"),
                    Err(error) => note(error),
                },
                3 => match device.create_key(Scheme::Blueshift03, 0, 0, |_| ()) {
                    Ok(key) => {
                        created += 1;
                        key_is_what_was_said(&key, &answered(0x10));
                        let (parameter, last) = (answered(0x11), answered(0x12));
                        assert_eq!(
                            key.public_key,
                            [&last[4 + 23..], &parameter[..]].concat(),
                            "a new key that is not what its leaves led to"
                        );
                    }
                    Err(error) => note(error),
                },
                4 => {
                    let asked = rng.below(300) as u32;
                    match device.set_first_leaf(asked) {
                        Ok(next) => {
                            assert_eq!(answered(0x13), next.to_be_bytes());
                            assert!(next >= asked, "leaves said closed that are open");
                        }
                        Err(error) => note(error),
                    }
                }
                5 => match device.next_key(|_| ()) {
                    Ok(next) => {
                        next_keys += 1;
                        assert_eq!(answered(0x14)[4..], next[..]);
                    }
                    Err(error) => note(error),
                },
                6 | 7 => match device.sign_message(&message) {
                    Ok(signed) => {
                        handed += 1;
                        assert_eq!(
                            signed.bytes, honest.signature,
                            "a signature that is not the real one"
                        );
                        assert_eq!((signed.leaf, signed.message), (leaf, message));
                        assert_eq!(signed.public_key, answered(0x10)[16..], "the key it is by");
                        let verified =
                            Scheme::Blueshift03.verify(&honest.public_key, &message, &signed.bytes);
                        assert_eq!(verified, Some(leaf));
                    }
                    Err(error) => {
                        refused += 1;
                        note(error);
                    }
                },
                // The scripted device holds one signature, of `message` as
                // it is: nothing else it is asked for can come back signed.
                other => {
                    let result = match other {
                        8 => device.sign_vector_digest(&message),
                        9 => device.sign_vote(&vote),
                        10 => {
                            let expected = vote.reading(rng.below(258) as u32).unwrap().message;
                            device.sign_vote_for(&vote, &expected)
                        }
                        _ if rng.below(2) == 0 => device.sign_migration(&migration),
                        _ => device.sign_migration_for(&migration, &message),
                    };
                    note(result.expect_err("something else came back signed"));
                }
            }
        }
        changed += device.into_transport().changed;
    }
    println!(
        "{devices} devices, {calls} calls, {changed} answers changed: {handed} real signatures \
         handed over and {refused} refused, {keys} keys read, {created} created, {next_keys} next \
         keys"
    );
    println!("errors by kind: {errors:?}");
    // A run that changed nothing, or in which nothing got through, shows nothing.
    assert!(changed > 100 && handed > 10 && refused > 10);
    assert!(keys > 10 && created > 0 && next_keys > 0);
}
