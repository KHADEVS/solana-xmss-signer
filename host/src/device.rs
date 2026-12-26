//! The app's commands, and a signature from start to end.

use std::{
    fmt, io,
    time::{Duration, Instant},
};

use crate::{
    scheme::{vector_signed, Scheme},
    transport::Transport,
    vector::{Migration, Vote, PUBLIC_KEY_LEN},
};

const CLA: u8 = 0xE0;
const INS_VERSION: u8 = 0x01;
const INS_KEY: u8 = 0x10;
const INS_CREATE: u8 = 0x11;
const INS_LEAF: u8 = 0x12;
const INS_FIRST: u8 = 0x13;
const INS_NEXT: u8 = 0x14;
const INS_START: u8 = 0x20;
const INS_FINISH: u8 = 0x21;
const INS_READ: u8 = 0x22;

const MODE_MESSAGE: u8 = 0;
const MODE_VECTOR: u8 = 1;
const MODE_VOTE: u8 = 2;
const MODE_MIGRATE: u8 = 3;

/// Bytes of a signature one READ brings.
const CHUNK: usize = 250;

/// The name the app answers to.
pub const APP_NAME: &str = "XMSS Signer";

/// Why the app refused a command: its status word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The person at the device answered no (0x6985).
    Denied,
    /// A question is on the device's screen: it is answered there first
    /// (0x6901).
    Busy,
    /// The command does not come at this point (0x6986).
    BadState,
    /// The counter does not give a salt the scheme accepts (0x6A80).
    NotAccepted,
    /// The counter is not below the scheme's bound (0x6A84).
    OutOfBound,
    /// A value the app cannot read (0x6A86).
    BadData,
    /// The device holds no key (0x6A88).
    NoKey,
    /// The key has not been told its first leaf: it signs nothing before
    /// (0x6A89).
    NoFirstLeaf,
    /// The key's record is damaged: its first leaf has to be set again
    /// (0x6A8A).
    RecordLost,
    /// Every leaf of the key is spent (0x6A8B).
    Exhausted,
    /// No leaf is reserved (0x6A8C).
    NotReserved,
    /// The leaf is already signed with another salt (0x6A8D).
    OtherSalt,
    /// A leaf outside the tree (0x6A8E).
    BadLeaf,
    /// Nothing was approved on screen since the app was opened (0x6A8F).
    NotApproved,
    /// A vote or a migration that never expires (0x6A90).
    NoExpiry,
    /// The key is not of the scheme Vector's XMSS verifier checks (0x6A91).
    OtherScheme,
    /// The key's last leaf: it signs a migration, and nothing else that the
    /// device reads (0x6A92).
    LastLeaf,
    /// Blind signing is off in the app's menu (0x6A93).
    BlindSigningOff,
    /// The device has not worked out its next key since the app was opened
    /// (0x6A94).
    NoNextKey,
    /// A command of the wrong length (0x6700).
    BadLength,
    /// Any other status word.
    Other(u16),
}

impl Refusal {
    const KNOWN: [(u16, Refusal); 20] = [
        (0x6985, Refusal::Denied),
        (0x6901, Refusal::Busy),
        (0x6986, Refusal::BadState),
        (0x6A80, Refusal::NotAccepted),
        (0x6A84, Refusal::OutOfBound),
        (0x6A86, Refusal::BadData),
        (0x6A88, Refusal::NoKey),
        (0x6A89, Refusal::NoFirstLeaf),
        (0x6A8A, Refusal::RecordLost),
        (0x6A8B, Refusal::Exhausted),
        (0x6A8C, Refusal::NotReserved),
        (0x6A8D, Refusal::OtherSalt),
        (0x6A8E, Refusal::BadLeaf),
        (0x6A8F, Refusal::NotApproved),
        (0x6A90, Refusal::NoExpiry),
        (0x6A91, Refusal::OtherScheme),
        (0x6A92, Refusal::LastLeaf),
        (0x6A93, Refusal::BlindSigningOff),
        (0x6A94, Refusal::NoNextKey),
        (0x6700, Refusal::BadLength),
    ];

    /// The refusal a status word stands for.
    pub fn from_status(status: u16) -> Self {
        Self::KNOWN
            .iter()
            .find(|(word, _)| *word == status)
            .map_or(Refusal::Other(status), |(_, refusal)| *refusal)
    }

    /// Its status word.
    pub fn status(self) -> u16 {
        match self {
            Refusal::Other(status) => status,
            known => Self::KNOWN
                .iter()
                .find(|(_, refusal)| *refusal == known)
                .map_or(0, |(word, _)| *word),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self {
            Refusal::Denied => "refused on the device",
            Refusal::Busy => "a question is waiting on the device's screen",
            Refusal::BadState => "the command does not come at this point",
            Refusal::NotAccepted => "the counter does not give an accepted salt",
            Refusal::OutOfBound => "the counter is not below the scheme's bound",
            Refusal::BadData => "a value the app cannot read",
            Refusal::NoKey => "the device holds no key",
            Refusal::NoFirstLeaf => "the key has not been told its first leaf",
            Refusal::RecordLost => "the key's record is damaged: set its first leaf again",
            Refusal::Exhausted => "every leaf of the key is spent",
            Refusal::NotReserved => "no leaf is reserved",
            Refusal::OtherSalt => "the leaf is already signed with another salt",
            Refusal::BadLeaf => "a leaf outside the tree",
            Refusal::NotApproved => "nothing was approved on the device since the app was opened",
            Refusal::NoExpiry => "a vote or a migration that never expires is not signed",
            Refusal::OtherScheme => "the key is not of the scheme Vector's XMSS verifier checks",
            Refusal::LastLeaf => "the key's last leaf signs only a migration",
            Refusal::BlindSigningOff => "blind signing is off in the app's menu",
            Refusal::NoNextKey => "the device has not worked out its next key",
            Refusal::BadLength => "a command of the wrong length",
            Refusal::Other(_) => "the device refused",
        };
        write!(f, "{why} ({:#06x})", self.status())
    }
}

/// What can go wrong between the host and the app.
#[derive(Debug)]
pub enum Error {
    /// The link to the device failed.
    Transport(io::Error),
    /// No answer came in time. If the command asked for a signature, its
    /// leaf may be reserved on the device all the same. Nothing is lost:
    /// the same request, asked again, gets the same leaf and the same
    /// signature.
    NoAnswer,
    /// The app refused the command.
    Refused(Refusal),
    /// Something else than the app answers: the device's dashboard, or
    /// another app. Holds the name it gave.
    OtherApp(String),
    /// An answer that is not what the app's commands say.
    Unexpected(String),
    /// A migration was asked before [`Device::next_key`] had the device work
    /// out the key the account moves to.
    NoNextKey,
    /// What the device would sign is not the message the caller expects, at
    /// any of the leaves it would sign at. The device was asked nothing.
    OtherTransaction {
        /// The leaves the device could sign the request at.
        leaves: Vec<u32>,
    },
    /// The device signed at another leaf than the one the expected message
    /// is for. That leaf is spent, and the signature is of no use to the
    /// transaction.
    OtherLeaf {
        /// The leaf the device signed at.
        leaf: u32,
    },
    /// No salt below the scheme's bound is accepted for this leaf: it is
    /// spent without a signature. With the bounds the app has, the odds are
    /// below one in 10^15.
    NoSalt {
        /// The leaf.
        leaf: u32,
    },
    /// The signature the device gave does not verify under its own key.
    BadSignature {
        /// The leaf it claims.
        leaf: u32,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Transport(error) => write!(f, "the link to the device failed: {error}"),
            Error::NoAnswer => f.write_str("no answer from the device in time"),
            Error::Refused(refusal) => refusal.fmt(f),
            Error::OtherApp(name) => {
                write!(f, "{name:?} answers on the device, not {APP_NAME:?}: open the app")
            }
            Error::Unexpected(what) => write!(f, "not an answer of the app: {what}"),
            Error::NoNextKey => {
                f.write_str("the device has not worked out its next key: call next_key first")
            }
            Error::OtherTransaction { leaves } => write!(
                f,
                "the device would not sign the expected message at leaf {leaves:?}: it was not asked"
            ),
            Error::OtherLeaf { leaf } => write!(
                f,
                "the device signed at leaf {leaf}, not the one the expected message names"
            ),
            Error::NoSalt { leaf } => write!(f, "no accepted salt below the bound at leaf {leaf}"),
            Error::BadSignature { leaf } => {
                write!(f, "the device's signature at leaf {leaf} does not verify")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Transport(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::TimedOut {
            Error::NoAnswer
        } else {
            Error::Transport(error)
        }
    }
}

fn unexpected<T>(what: impl Into<String>) -> Result<T, Error> {
    Err(Error::Unexpected(what.into()))
}

/// Whether the key knows where it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record {
    /// It has a first leaf, and signs.
    Set,
    /// It has not been told its first leaf, and signs nothing: a new key, or
    /// one restored from its seed. See [`Device::set_first_leaf`].
    NoFirstLeaf,
    /// Its record is damaged in both copies: the first leaf has to be set
    /// again.
    Lost,
}

/// What became of the leaf below the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastLeaf {
    /// Nothing is reserved.
    Idle,
    /// It is reserved for a message and not signed yet: that message, asked
    /// again, gets it back.
    Reserved,
    /// It is signed: its message, asked again, gets the same signature.
    Signed,
}

/// The key the device holds, and where it stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    /// Its scheme.
    pub scheme: Scheme,
    /// The account of the device seed it comes from.
    pub account: u32,
    /// Which tree of that account: a key is one tree.
    pub tree: u32,
    /// Whether it knows where it starts.
    pub record: Record,
    /// The leaf a new request signs at. Every leaf below is spent. Means
    /// nothing unless `record` is [`Record::Set`].
    pub next_leaf: u32,
    /// What became of leaf `next_leaf - 1`.
    pub last: LastLeaf,
    /// The public key: the root, then the parameter P.
    pub public_key: Vec<u8>,
}

impl Key {
    /// The leaves a request can sign at: the next one, and the one below it
    /// if that one is reserved or signed and the request is the one it was
    /// reserved for.
    pub fn signing_leaves(&self) -> Vec<u32> {
        if self.record != Record::Set {
            return Vec::new();
        }
        let mut leaves = Vec::new();
        if self.last != LastLeaf::Idle && self.next_leaf > 0 {
            leaves.push(self.next_leaf - 1);
        }
        if self.next_leaf < self.scheme.leaves() {
            leaves.push(self.next_leaf);
        }
        leaves
    }
}

/// A signature the device made, checked under the device's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// The key it is by, and verifies under: the one the device held when it
    /// was asked.
    pub public_key: Vec<u8>,
    /// The leaf it is at.
    pub leaf: u32,
    /// The 32 bytes it is of.
    pub message: [u8; 32],
    /// The signature as the scheme's verifier takes it: leaf, salt,
    /// elements, path.
    pub bytes: Vec<u8>,
    /// Salts the host tried before one was accepted.
    pub salts_tried: u32,
    /// How long each step took, the person's answer left out.
    pub timing: Timing,
}

/// The time each step of a signature took, once the person had answered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timing {
    /// The salt search, on the host.
    pub search: Duration,
    /// FINISH: the device checks the salt, writes its record, opens the
    /// chains and gathers the path.
    pub finish: Duration,
    /// READ: the signature comes over the link.
    pub read: Duration,
}

/// The app on a device, or in the emulator.
pub struct Device<T> {
    transport: T,
    approval_patience: Duration,
    command_patience: Duration,
    /// The key the device worked out for the tree after its key's, and the
    /// key it is the next of.
    next: Option<(Scheme, u32, u32, Vec<u8>)>,
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

impl<T: Transport> Device<T> {
    /// The app behind `transport`, taken at its word. [`Device::open`] asks
    /// first who answers.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            approval_patience: Duration::from_secs(300),
            command_patience: Duration::from_secs(30),
            next: None,
        }
    }

    /// The app behind `transport`, once it has given its name. A device
    /// whose dashboard is on screen answers too, and to some of the app's
    /// commands: this tells them apart.
    pub fn open(transport: T) -> Result<Self, Error> {
        let mut device = Self::new(transport);
        let name = device.app_name()?;
        if name != APP_NAME {
            return Err(Error::OtherApp(name));
        }
        Ok(device)
    }

    /// How long a question on the device's screen may wait for its answer:
    /// five minutes unless told otherwise. `Duration::MAX` is as long as a
    /// link of this crate can wait, 24 days.
    pub fn set_approval_patience(&mut self, patience: Duration) {
        self.approval_patience = patience;
    }

    /// The link, back.
    pub fn into_transport(self) -> T {
        self.transport
    }

    fn raw(&mut self, command: &[u8], patience: Duration) -> Result<(Vec<u8>, u16), Error> {
        let mut answer = self.transport.exchange(command, patience)?;
        if answer.len() < 2 {
            return unexpected("an answer without a status word");
        }
        let status = u16::from_be_bytes([answer[answer.len() - 2], answer[answer.len() - 1]]);
        answer.truncate(answer.len() - 2);
        Ok((answer, status))
    }

    fn call(&mut self, ins: u8, p1: u8, data: &[u8], patience: Duration) -> Result<Vec<u8>, Error> {
        // One byte says how long a command's data is.
        let Ok(length) = u8::try_from(data.len()) else {
            return unexpected("a command longer than the app takes");
        };
        let mut command = vec![CLA, ins, p1, 0, length];
        command.extend_from_slice(data);
        let (answer, status) = self.raw(&command, patience)?;
        if status != 0x9000 {
            return Err(Error::Refused(Refusal::from_status(status)));
        }
        Ok(answer)
    }

    /// The name of what answers on the device: [`APP_NAME`] when the app is
    /// open, "BOLOS" on a Ledger's dashboard.
    pub fn app_name(&mut self) -> Result<String, Error> {
        let (answer, status) = self.raw(&[0xB0, 0x01, 0x00, 0x00, 0x00], self.command_patience)?;
        if status != 0x9000 {
            return Err(Error::Refused(Refusal::from_status(status)));
        }
        // The format (1), then the name and the version, each after its length.
        match answer.get(1).map(|&length| usize::from(length)) {
            Some(length) if answer[0] == 1 && answer.len() >= 2 + length => {
                Ok(String::from_utf8_lossy(&answer[2..2 + length]).into_owned())
            }
            _ => unexpected("the name of the running app"),
        }
    }

    /// The app's version: major, minor, patch.
    pub fn version(&mut self) -> Result<(u8, u8, u8), Error> {
        let answer = self.call(INS_VERSION, 0, &[], self.command_patience)?;
        match answer[..] {
            [major, minor, patch] => Ok((major, minor, patch)),
            _ => unexpected("the version"),
        }
    }

    /// The key the device holds, if it holds one.
    pub fn key(&mut self) -> Result<Option<Key>, Error> {
        let answer = self.call(INS_KEY, 0, &[], self.command_patience)?;
        // "No key" is one byte, and nothing after it: the late answer of
        // another command, which may start the same, is not one.
        if answer == [0] {
            return Ok(None);
        }
        if answer.len() < 16 || answer[0] != 1 {
            return unexpected("the key");
        }
        let Some(scheme) = Scheme::from_id(answer[1]) else {
            return unexpected(format!("a key of scheme {}", answer[1]));
        };
        if answer.len() != 16 + scheme.public_key_len() {
            return unexpected("the key's length");
        }
        let record = match answer[10] {
            0 => Record::Set,
            1 => Record::NoFirstLeaf,
            2 => Record::Lost,
            other => return unexpected(format!("a record in state {other}")),
        };
        let last = match answer[15] {
            0 => LastLeaf::Idle,
            1 => LastLeaf::Reserved,
            2 => LastLeaf::Signed,
            other => return unexpected(format!("a leaf in state {other}")),
        };
        Ok(Some(Key {
            scheme,
            account: be32(&answer[2..6]),
            tree: be32(&answer[6..10]),
            record,
            next_leaf: be32(&answer[11..15]),
            last,
            public_key: answer[16..].to_vec(),
        }))
    }

    fn held_key(&mut self) -> Result<Key, Error> {
        self.key()?.ok_or(Error::Refused(Refusal::NoKey))
    }

    /// Creates the key of `tree` of `account` in the device's slot, in place
    /// of the key it holds. The person at the device is asked first. Then
    /// the device works out the key's leaves one by one: about a minute on
    /// a Nano S Plus. `progress` is told how many are done: 0 once the
    /// person has approved, then each leaf.
    ///
    /// The new key signs nothing until [`Device::set_first_leaf`].
    pub fn create_key(
        &mut self,
        scheme: Scheme,
        account: u32,
        tree: u32,
        mut progress: impl FnMut(u32),
    ) -> Result<Key, Error> {
        let mut request = vec![scheme.id()];
        request.extend_from_slice(&account.to_be_bytes());
        request.extend_from_slice(&tree.to_be_bytes());
        self.next = None;
        let parameter = self.call(INS_CREATE, 0, &request, self.approval_patience)?;
        if parameter.len() != scheme.parameter_len() {
            return unexpected("the new key's parameter");
        }
        progress(0);
        let n = scheme.node_len();
        let mut root = Vec::new();
        for done in 1..=scheme.leaves() {
            let answer = self.call(INS_LEAF, 0, &[], self.command_patience)?;
            let last = done == scheme.leaves();
            if answer.len() != 4 + n + if last { n } else { 0 } || be32(&answer) != done {
                return unexpected(format!("leaf {done} of the new key"));
            }
            if last {
                root = answer[4 + n..].to_vec();
            }
            progress(done);
        }
        let key = self.held_key()?;
        if (key.scheme, key.account, key.tree) != (scheme, account, tree)
            || key.public_key != [root, parameter].concat()
        {
            return unexpected("the key the device holds is not the one it built");
        }
        Ok(key)
    }

    /// Tells the key where it starts, or moves its start up: no leaf below
    /// `leaf` ever signs again. The person at the device is asked, unless
    /// the key already stands at `leaf` or above. Returns the key's next
    /// leaf.
    ///
    /// A new key starts at 0. A key restored from its seed has to start
    /// above every leaf it may ever have signed with, the signatures that
    /// never landed included, and only its owner knows that.
    pub fn set_first_leaf(&mut self, leaf: u32) -> Result<u32, Error> {
        let answer = self.call(INS_FIRST, 0, &leaf.to_be_bytes(), self.approval_patience)?;
        // Below `leaf`, it did not move: the leaves to close are still open.
        if answer.len() != 4 || be32(&answer) < leaf {
            return unexpected("the key's next leaf");
        }
        Ok(be32(&answer))
    }

    /// Has the device work out the public key of the tree after its key's,
    /// of the same seed: the key an account can migrate to. As long as
    /// creating a key, and nothing is written on the device, which forgets
    /// it when the app closes. `progress` is told how many leaves are done.
    pub fn next_key(&mut self, mut progress: impl FnMut(u32)) -> Result<Vec<u8>, Error> {
        let key = self.held_key()?;
        self.next = None;
        let leaves = key.scheme.leaves();
        let mut answer = Vec::new();
        for done in 1..=leaves {
            answer = self.call(INS_NEXT, u8::from(done > 1), &[], self.command_patience)?;
            // How many leaves are done, and with the last one the key.
            let key_len = if done == leaves {
                key.scheme.public_key_len()
            } else {
                0
            };
            if answer.len() != 4 + key_len || be32(&answer) != done {
                return unexpected(format!("leaf {done} of the next key"));
            }
            progress(done);
        }
        let next_key = answer[4..].to_vec();
        self.next = Some((key.scheme, key.account, key.tree, next_key.clone()));
        Ok(next_key)
    }

    /// The key the device worked out as the next of `key`, if it did since
    /// this value was made.
    fn next_of(&self, key: &Key) -> Option<&[u8]> {
        self.next
            .as_ref()
            .filter(|(scheme, account, tree, _)| {
                (*scheme, *account, *tree) == (key.scheme, key.account, key.tree)
            })
            .map(|(_, _, _, next_key)| next_key.as_slice())
    }

    /// One signature: START, which the person approves on the device; the
    /// salt search, here; FINISH; READ; and the check under the device's
    /// key. `message_at` says what the device signs at a leaf.
    fn sign(
        &mut self,
        key: &Key,
        mode: u8,
        request: &[u8],
        message_at: impl Fn(u32) -> Option<[u8; 32]>,
    ) -> Result<Signature, Error> {
        let scheme = key.scheme;
        let answer = self.call(INS_START, mode, request, self.approval_patience)?;
        if answer.len() != 4 + scheme.salt_len() {
            return unexpected("a leaf and its salt base");
        }
        let leaf = be32(&answer);
        let Some(message) = message_at(leaf) else {
            return unexpected("a signature the device should have refused");
        };
        let mut timing = Timing::default();
        let started = Instant::now();
        let counter = scheme
            .search(&key.public_key, leaf, &message, &answer[4..])
            .ok_or(Error::NoSalt { leaf })?;
        timing.search = started.elapsed();
        let started = Instant::now();
        let length = self.call(INS_FINISH, 0, &counter.to_be_bytes(), self.command_patience)?;
        timing.finish = started.elapsed();
        if length.len() != 2 {
            return unexpected("the signature's length");
        }
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        if length != scheme.signature_len() {
            return unexpected("a signature of another length than the scheme's");
        }
        let mut bytes = Vec::with_capacity(length);
        let started = Instant::now();
        for chunk in 0..length.div_ceil(CHUNK) {
            let part = self.call(INS_READ, chunk as u8, &[], self.command_patience)?;
            if part.len() != CHUNK.min(length - bytes.len()) {
                return unexpected(format!("part {chunk} of the signature"));
            }
            bytes.extend_from_slice(&part);
        }
        timing.read = started.elapsed();
        // Nothing is handed over that the scheme's verifier would refuse.
        if scheme.verify(&key.public_key, &message, &bytes) != Some(leaf) {
            return Err(Error::BadSignature { leaf });
        }
        Ok(Signature {
            public_key: key.public_key.clone(),
            leaf,
            message,
            bytes,
            salts_tried: counter + 1,
            timing,
        })
    }

    /// Signs 32 bytes as they are. The device can show them in hex and
    /// nothing of what they stand for: blind signing, which the app refuses
    /// ([`Refusal::BlindSigningOff`]) until the person turns it on in the
    /// app's menu.
    pub fn sign_message(&mut self, message: &[u8; 32]) -> Result<Signature, Error> {
        let key = self.held_key()?;
        self.sign(&key, MODE_MESSAGE, message, |_| Some(*message))
    }

    /// Signs a Vector digest: the key signs SHA-256("vector:" || digest).
    /// Blind signing too: the device shows the digest in hex.
    pub fn sign_vector_digest(&mut self, digest: &[u8; 32]) -> Result<Signature, Error> {
        let key = self.held_key()?;
        self.sign(&key, MODE_VECTOR, digest, |_| Some(vector_signed(digest)))
    }

    /// Has the device read `vote`, show it, and sign the transaction that
    /// casts it. Needs no blind signing. The signature's message is what
    /// Vector's SDK gives that transaction at the signature's leaf.
    ///
    /// That message does not name the key. Whether the key the device holds
    /// is the one of the vote's account is for the caller to compare, with
    /// [`Device::key`], before asking: by another key the signature is of
    /// no use to the account, and its leaf is spent.
    pub fn sign_vote(&mut self, vote: &Vote) -> Result<Signature, Error> {
        let key = self.held_key()?;
        self.sign(&key, MODE_VOTE, &vote.wire(), |leaf| {
            vote.reading(leaf).map(|reading| reading.message)
        })
    }

    /// [`Device::sign_vote`], for a transaction already prepared: `expected`
    /// is what its key has to sign, as Vector's SDK hands it to the function
    /// that signs. If the device would sign something else for `vote`, it is
    /// not asked, and no leaf is spent. `expected` does not name the key
    /// either: that comparison stays the caller's.
    pub fn sign_vote_for(&mut self, vote: &Vote, expected: &[u8]) -> Result<Signature, Error> {
        let key = self.held_key()?;
        let message_at = |leaf| vote.reading(leaf).map(|reading| reading.message);
        self.sign_for(&key, MODE_VOTE, &vote.wire(), message_at, expected)
    }

    fn next_for_migration(&mut self) -> Result<(Key, [u8; PUBLIC_KEY_LEN]), Error> {
        let key = self.held_key()?;
        let next_key = self.next_of(&key).ok_or(Error::NoNextKey)?;
        let next_key = next_key
            .try_into()
            .map_err(|_| Error::Refused(Refusal::OtherScheme))?;
        Ok((key, next_key))
    }

    /// Has the device read `migration`, show it, and sign the transaction
    /// that moves the account to the device's next key, the one
    /// [`Device::next_key`] returned. Needs no blind signing. The account
    /// has to hold the device's key now: see [`Device::sign_vote`].
    pub fn sign_migration(&mut self, migration: &Migration) -> Result<Signature, Error> {
        let (key, next_key) = self.next_for_migration()?;
        self.sign(&key, MODE_MIGRATE, &migration.wire(), |leaf| {
            migration
                .reading(&next_key, leaf)
                .map(|reading| reading.message)
        })
    }

    /// [`Device::sign_migration`], for a transaction already prepared: see
    /// [`Device::sign_vote_for`].
    pub fn sign_migration_for(
        &mut self,
        migration: &Migration,
        expected: &[u8],
    ) -> Result<Signature, Error> {
        let (key, next_key) = self.next_for_migration()?;
        let message_at = |leaf| {
            migration
                .reading(&next_key, leaf)
                .map(|reading| reading.message)
        };
        self.sign_for(&key, MODE_MIGRATE, &migration.wire(), message_at, expected)
    }

    fn sign_for(
        &mut self,
        key: &Key,
        mode: u8,
        request: &[u8],
        message_at: impl Fn(u32) -> Option<[u8; 32]>,
        expected: &[u8],
    ) -> Result<Signature, Error> {
        let leaves = key.signing_leaves();
        // A key that cannot sign is for the device to say.
        let expected_somewhere = leaves
            .iter()
            .any(|&leaf| message_at(leaf).is_some_and(|message| message == expected));
        if !leaves.is_empty() && !expected_somewhere {
            return Err(Error::OtherTransaction { leaves });
        }
        let signature = self.sign(key, mode, request, message_at)?;
        if signature.message != expected {
            return Err(Error::OtherLeaf {
                leaf: signature.leaf,
            });
        }
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keeps the last command, and answers that all went well.
    #[derive(Default)]
    struct Kept(Vec<u8>);

    impl Transport for Kept {
        fn exchange(&mut self, command: &[u8], _patience: Duration) -> io::Result<Vec<u8>> {
            self.0 = command.to_vec();
            Ok(vec![0x90, 0x00])
        }
    }

    /// One byte says how long a command's data is: more than it can say is
    /// not sent cut short.
    #[test]
    fn a_command_too_long_is_not_sent() {
        let mut device = Device::new(Kept::default());
        let most = device.call(INS_START, MODE_MESSAGE, &[7; 255], Duration::ZERO);
        assert!(most.is_ok());
        let sent = &device.transport.0;
        assert_eq!((sent.len(), sent[4]), (260, 255));

        let mut device = Device::new(Kept::default());
        let over = device.call(INS_START, MODE_MESSAGE, &[7; 256], Duration::ZERO);
        assert!(matches!(over, Err(Error::Unexpected(_))));
        assert!(device.transport.0.is_empty(), "something was sent");
    }
}
