//! The host's side of the XMSS Signer Ledger app.
//!
//! The app holds an XMSS key of one of Solana's hash-based schemes, and the
//! record of which leaf signs next. The host does the step that one of the
//! schemes makes too long for the device, and that needs no secret: the
//! search for a salt the scheme accepts. This crate is that host: the app's
//! commands, the search, and a check of every signature under the device's
//! public key before it is handed over.
//!
//! ```no_run
//! use xmss_signer_host::{Device, Speculos, Vote};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // The app in the emulator. On Linux, `Hidraw::open_first()` is a device on USB.
//! let mut device = Device::open(Speculos::connect("127.0.0.1:9999")?)?;
//! let key = device.key()?.expect("the device holds a key");
//! println!("{} key, next leaf {}", key.scheme, key.next_leaf);
//!
//! // A Squads vote: the device shows it, and signs the transaction that
//! // casts it once the person has answered "Sign vote".
//! # let (member, nonce, multisig) = ([0; 32], [0; 32], [0; 32]);
//! let vote = Vote {
//!     member,              // the Vector account that votes
//!     nonce,               // its nonce, from the chain
//!     multisig,
//!     transaction: 7,      // the transaction voted on
//!     bump: 255,           // of the proposal's address
//!     reject: false,
//!     valid_until: 400_000_150,
//! };
//! let signature = device.sign_vote(&vote)?;
//! assert_eq!(Some(signature.message), vote.reading(signature.leaf).map(|r| r.message));
//! # Ok(())
//! # }
//! ```
//!
//! # With Vector's SDK
//!
//! `vector-signer` prepares a transaction and says what each key has to
//! sign for it (`Prepared::messages`). For a vote or a migration, hand those
//! bytes to [`Device::sign_vote_for`] or [`Device::sign_migration_for`]: if
//! the device would sign anything else than the transaction the SDK
//! prepared, it is not asked, and no leaf is spent.
//!
//! ```ignore
//! // In a function that returns Result<_, Box<dyn Error + Send + Sync>>, the SDK's own error.
//! let leaf = device.key()?.expect("the device holds a key").next_leaf;
//! let prepared = prepare(
//!     &[account.at(nonce, Leaf(leaf))],
//!     &payer,
//!     &[squads_vote_instruction],
//!     &Options { before: &[], after: &[], valid_until: vote.valid_until },
//! )?;
//! let signature = device.sign_vote_for(&vote, &prepared.messages[0])?;
//! let instructions = prepared.finish(&[signature.bytes])?;
//! ```
//!
//! `demo/squads` of this repository casts its votes this way.
//!
//! Anything else an account signs is a digest ([`Device::sign_vector_digest`]),
//! which the device can only show in hex.
//!
//! # A leaf signs once
//!
//! Each signature spends a leaf of the key for good, whether or not the
//! transaction lands. The device keeps that record, not this crate. The
//! last request it answered gets the same leaf and the same signature when
//! asked again, so an answer lost on the way ([`Error::NoAnswer`]) costs
//! nothing. Any other request takes the next leaf.

mod device;
mod scheme;
mod transport;
mod vector;

pub use device::{Device, Error, Key, LastLeaf, Record, Refusal, Signature, Timing, APP_NAME};
pub use scheme::{base58, vector_signed, Scheme};
#[cfg(target_os = "linux")]
pub use transport::Hidraw;
pub use transport::{Speculos, Transport};

/// Ledger's framing of a command, and of its answer, in USB HID reports.
///
/// For a [`Transport`] of your own, where this crate has none: something
/// else carries the reports to the device and back, the `hidapi` crate for
/// one, and this says what goes in them.
pub mod hid {
    pub use crate::transport::{reports, Answer, REPORT_LEN};
}
pub use vector::{Migration, Reading, Screen, Vote, NEVER, PUBLIC_KEY_LEN};
