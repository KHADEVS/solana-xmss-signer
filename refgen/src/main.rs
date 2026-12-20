//! Makes Blueshift's reference crates sign and prints the results as cases
//! for `test/kat.c`.
//!
//!     refgen [--full]
//!
//! It also answers one question at a time, for checking what a device made
//! (scheme is `bs03` or `bs04`, values are hex):
//!
//!     refgen pk <scheme> <seed>
//!     refgen sign <scheme> <seed> <leaf> <message> <salt>
//!     refgen verify <scheme> <public key> <message> <signature>
//!
//! and the same from Anza's draft crate (anza-xyz/cryptography#239), at the
//! sizes of the 0.3.0 generation. Its signer derives its own salt, so there
//! is none to give:
//!
//!     refgen pk anza03 <seed> <parameter>
//!     refgen sign anza03 <seed> <parameter> <leaf> <message>
//!     refgen verify anza03 <public key> <message> <signature>
//!
//! Every key comes from a 32-byte seed. For the 0.4.0 generation the
//! reference derives the key itself. The 0.3.0 generation takes chain starts
//! as they are, so they are derived here the way the C core derives them, and
//! handed over.
//!
//! The salt is not the reference's (it draws salts at random): it is the
//! device's salt base plus the first accepted counter, computed here a second
//! time, on its own, with the reference deciding which salt is accepted.
//!
//! Inputs are public test values, derived from fixed labels so that a run can
//! be repeated.

use sha3::{Digest, Keccak256};
use sx01::hazmat::OneTime as _;
use sx02::hazmat::RawKey as _;

const DERIVE: &[u8] = b"solana-winternitz/derive";
const SALT_BASE: &[u8] = b"xmss-signer/salt-base/v1";
const HEIGHT: u8 = 8;
const LEAVES: u32 = 1 << HEIGHT;

type Tree04 = sx02::hazmat::SecretKey<sx02::Keccak256, sx02::TargetSum<388>>;

// Anza's draft: Keccak-256 cut to 23 bytes, an 18-byte parameter, 36 chains of
// 16 positions with target sum 297, a 21-byte salt, 256 leaves.
type AnzaHash = ax::hash::DigestHash<sha3n::Keccak256, 23, 18>;
type AnzaEncoding = ax::encoding::TargetSum<16, 297>;
type AnzaKey = ax::xmss::SigningKey<AnzaHash, AnzaEncoding, 23, 36, 21, 8>;
type AnzaPublicKey = ax::xmss::PublicKey<AnzaHash, AnzaEncoding, 23, 36, 21, 8>;
type AnzaSignature = ax::xmss::Signature<23, 36, 21, 8>;

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A public test value named by a label and a number.
fn pick(label: &str, i: u32) -> [u8; 32] {
    keccak(&[b"refgen/", label.as_bytes(), &i.to_be_bytes()])
}

/// `r0 + c`, both big-endian.
fn salt_add(r0: &[u8], c: u32) -> Vec<u8> {
    let mut salt = r0.to_vec();
    let mut carry = c;
    for byte in salt.iter_mut().rev() {
        carry += u32::from(*byte);
        *byte = carry as u8;
        carry >>= 8;
    }
    salt
}

/// `00 || T LE16 || height`: what names the scheme in every derivation.
fn domain(target: u16) -> [u8; 4] {
    [0, target as u8, (target >> 8) as u8, HEIGHT]
}

fn leaves_to_sign(seed_index: u32, full: bool) -> Vec<u32> {
    if full && seed_index == 0 {
        return (0..LEAVES).collect();
    }
    let mut leaves = vec![0, 1, 2, 127, 128, 254, 255];
    for i in 0..3 {
        let r = pick("leaf", seed_index * 16 + i);
        leaves.push(u32::from(r[0]));
    }
    leaves
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The 0.1.0 key of a seed: chain starts and `P` derived as the C core does.
fn key_03(seed: &[u8; 32]) -> sx01::hazmat::SecretKey {
    let domain = domain(297);
    let parameter: [u8; 18] = keccak(&[seed, DERIVE, &domain])[..18].try_into().unwrap();
    let mut secrets = Vec::with_capacity(LEAVES as usize * 36 * 23);
    for leaf in 0..LEAVES {
        for chain in 0..36u8 {
            let start = keccak(&[seed, DERIVE, &domain, &leaf.to_be_bytes(), &[chain]]);
            secrets.extend_from_slice(&start[..23]);
        }
    }
    sx01::hazmat::SecretKey::from_secrets(&secrets, parameter).expect("a key")
}

fn no(word: &str) -> ! {
    println!("{word}");
    std::process::exit(1);
}

/// One question to Anza's draft crate.
fn answer_anza(args: &[String]) {
    match args[0].as_str() {
        "pk" | "sign" => {
            let seed: [u8; 23] = unhex(&args[2]).try_into().expect("a 23-byte seed");
            let parameter: [u8; 18] = unhex(&args[3]).try_into().expect("an 18-byte parameter");
            if args[0] == "pk" {
                let key = AnzaKey::new(parameter, seed);
                let pk = key.public_key();
                println!("{}{}", hex(pk.root()), hex(pk.parameter()));
                return;
            }
            let leaf: u64 = args[4].parse().expect("a leaf");
            let msg = unhex(&args[5]);
            let mut key = AnzaKey::resume(parameter, seed, leaf);
            let Ok(sig) = key.sign(&msg) else {
                no("refused")
            };
            let mut bytes = vec![0; AnzaSignature::LEN];
            sig.to_bytes(&mut bytes)
                .expect("a signature of the announced length");
            println!("{}", hex(&bytes));
        }
        "verify" => {
            let pk = unhex(&args[2]);
            let msg = unhex(&args[3]);
            assert!(pk.len() == 23 + 18, "a 41-byte public key");
            let root: [u8; 23] = pk[..23].try_into().unwrap();
            let parameter: [u8; 18] = pk[23..].try_into().unwrap();
            let Ok(sig) = AnzaSignature::from_bytes(&unhex(&args[4])) else {
                no("invalid")
            };
            match AnzaPublicKey::new(parameter, root).verify(&msg, &sig) {
                Ok(()) => println!("valid"),
                Err(_) => no("invalid"),
            }
        }
        other => panic!("unknown question: {other}"),
    }
}

/// One question about one key or one signature. Exits 1 on "no".
fn answer(args: &[String]) {
    let scheme = args[1].as_str();
    if scheme == "anza03" {
        return answer_anza(args);
    }
    assert!(
        scheme == "bs03" || scheme == "bs04",
        "scheme is bs03, bs04 or anza03"
    );
    let old = scheme == "bs03";
    match args[0].as_str() {
        "pk" => {
            let seed: [u8; 32] = unhex(&args[2]).try_into().expect("a 32-byte seed");
            if old {
                println!("{}", hex(key_03(&seed).verifying_key().as_bytes()));
            } else {
                println!(
                    "{}",
                    hex(Tree04::from_seed(&seed).verifying_key().as_bytes())
                );
            }
        }
        "sign" => {
            let seed: [u8; 32] = unhex(&args[2]).try_into().expect("a 32-byte seed");
            let leaf: u32 = args[3].parse().expect("a leaf");
            let msg: [u8; 32] = unhex(&args[4]).try_into().expect("a 32-byte message");
            let salt = unhex(&args[5]);
            let sig = if old {
                let salt: [u8; 21] = salt.try_into().expect("a 21-byte salt");
                key_03(&seed)
                    .sign_at_with_salt(leaf, &msg, &salt)
                    .map(|s| s.as_bytes().to_vec())
            } else {
                Tree04::from_seed(&seed).sign_with_salt(leaf, &msg, &salt)
            };
            match sig {
                Some(sig) => println!("{}", hex(&sig)),
                None => {
                    println!("refused");
                    std::process::exit(1);
                }
            }
        }
        "verify" => {
            let pk = unhex(&args[2]);
            let msg: [u8; 32] = unhex(&args[3]).try_into().expect("a 32-byte message");
            let sig = unhex(&args[4]);
            let leaf = if old {
                sx01::VerifyingKey::from_slice(&pk).ok().and_then(|pk| {
                    let sig = sx01::Signature::from_slice(&sig).ok()?;
                    pk.verify(&msg, &sig).ok().map(|()| sig.leaf())
                })
            } else {
                sx02::VerifyingKey::try_from(&pk[..])
                    .ok()
                    .and_then(|pk| pk.verify(&msg, &sig).ok())
            };
            match leaf {
                Some(leaf) => println!("valid at leaf {leaf}"),
                None => {
                    println!("invalid");
                    std::process::exit(1);
                }
            }
        }
        other => panic!("unknown question: {other}"),
    }
}

/// solana-xmss 0.2.0 over solana-winternitz 0.4.0.
fn generation_04(seed_index: u32, full: bool) {
    let seed = pick("seed04", seed_index);
    let sk = Tree04::from_seed(&seed);
    let pk = hex(sk.verifying_key().as_bytes());
    for leaf in leaves_to_sign(seed_index, full) {
        let msg = pick("msg04", seed_index * 1000 + leaf);
        let r0 = keccak(&[&seed, SALT_BASE, &domain(388), &leaf.to_be_bytes(), &msg]);
        let salt = (0..1u32 << 25)
            .map(|c| salt_add(&r0[..25], c))
            .find(|salt| {
                <sx02::TargetSum<388> as sx02::Encoding>::encode::<sx02::Keccak256>(
                    sk.parameter(),
                    leaf,
                    salt,
                    &msg,
                )
                .is_some()
            })
            .expect("an accepted salt");
        let sig = sk.sign_with_salt(leaf, &msg, &salt).expect("a signature");
        let leaf_checked = sk.verifying_key().verify(&msg, &sig).expect("it verifies");
        assert_eq!(leaf_checked, leaf);
        let (seed, msg, sig) = (hex(&seed), hex(&msg), hex(&sig));
        println!("sign bs04 bs hex:{seed} derive {leaf} {msg} auto {sig} {pk}");
        println!("verify bs04 {pk} {msg} {sig} 1");
    }
}

/// solana-xmss 0.1.0 over solana-winternitz 0.3.0, chain starts derived here.
fn generation_03(seed_index: u32, full: bool) {
    let seed = pick("seed03", seed_index);
    let domain = domain(297);
    let sk = key_03(&seed);
    let pk = hex(sk.verifying_key().as_bytes());
    for leaf in leaves_to_sign(seed_index, full) {
        let msg = pick("msg03", seed_index * 1000 + leaf);
        let r0 = keccak(&[&seed, SALT_BASE, &domain, &leaf.to_be_bytes(), &msg]);
        let sig = (0..4096u32)
            .find_map(|c| {
                let salt: [u8; 21] = salt_add(&r0[..21], c).try_into().unwrap();
                sk.sign_at_with_salt(leaf, &msg, &salt)
            })
            .expect("an accepted salt");
        sk.verifying_key().verify(&msg, &sig).expect("it verifies");
        assert_eq!(sig.leaf(), leaf);
        let (seed, msg, sig) = (hex(&seed), hex(&msg), hex(sig.as_bytes()));
        println!("sign bs03 bs hex:{seed} derive {leaf} {msg} auto {sig} {pk}");
        println!("verify bs03 {pk} {msg} {sig} 1");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() >= 2 && !args[0].starts_with("--") {
        return answer(&args);
    }
    let full = args.iter().any(|a| a == "--full");
    println!("# generated by refgen from solana-xmss 0.1.0 and 0.2.0 (f0cf56d)");
    for seed_index in 0..4 {
        generation_03(seed_index, full);
    }
    for seed_index in 0..4 {
        generation_04(seed_index, full);
    }
}
