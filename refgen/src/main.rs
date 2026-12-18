//! Makes Blueshift's reference crates sign and prints the results as cases
//! for `test/kat.c`.
//!
//!     refgen [--full]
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
    let parameter: [u8; 18] = keccak(&[&seed, DERIVE, &domain])[..18].try_into().unwrap();
    let mut secrets = Vec::with_capacity(LEAVES as usize * 36 * 23);
    for leaf in 0..LEAVES {
        for chain in 0..36u8 {
            let start = keccak(&[&seed, DERIVE, &domain, &leaf.to_be_bytes(), &[chain]]);
            secrets.extend_from_slice(&start[..23]);
        }
    }
    let sk = sx01::hazmat::SecretKey::from_secrets(&secrets, parameter).expect("a key");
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
    let full = std::env::args().any(|a| a == "--full");
    println!("# generated by refgen from solana-xmss 0.1.0 and 0.2.0 (f0cf56d)");
    for seed_index in 0..4 {
        generation_03(seed_index, full);
    }
    for seed_index in 0..4 {
        generation_04(seed_index, full);
    }
}
