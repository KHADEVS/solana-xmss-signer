//! The library against answers it did not make: Vector's SDK for what a vote
//! and a migration sign (`../test/vote_cases.txt`, `../test/migrate_cases.txt`,
//! written by `vector-signer` through `demo/squads`), and published test
//! vectors for the signatures (`../test/vectors`).

use std::{fs, path::PathBuf};

use xmss_signer_host::{base58, vector_signed, Migration, Scheme, Vote, NEVER};

fn repository(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(path)
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "hex of odd length");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn bytes32(text: &str) -> [u8; 32] {
    unhex(text).try_into().expect("32 bytes")
}

#[test]
fn a_vote_is_read_as_vectors_sdk_reads_it() {
    let cases = fs::read_to_string(repository("test/vote_cases.txt")).unwrap();
    let (mut votes, mut addresses) = (0, 0);
    for line in cases.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words[0] {
            "vote" => {
                let vote = Vote {
                    member: bytes32(words[1]),
                    nonce: bytes32(words[2]),
                    multisig: bytes32(words[3]),
                    transaction: words[4].parse().unwrap(),
                    bump: words[5].parse().unwrap(),
                    reject: words[6] == "1",
                    valid_until: words[7].parse().unwrap(),
                };
                let leaf: u32 = words[8].parse().unwrap();
                let reading = vote.reading(leaf).expect("a vote that expires");
                assert_eq!(
                    vote.proposal(),
                    Some(bytes32(words[9])),
                    "proposal, case {votes}"
                );
                assert_eq!(reading.digest, bytes32(words[10]), "digest, case {votes}");
                assert_eq!(reading.message, bytes32(words[11]), "message, case {votes}");
                assert_eq!(reading.message, vector_signed(&reading.digest));
                assert_eq!(base58(&vote.multisig), words[12], "multisig, case {votes}");
                // Another leaf is another transaction.
                let other = vote.reading(leaf ^ 1).unwrap();
                assert_ne!(other.digest, reading.digest);
                // What the screens say is what the case says.
                let screens = vote.screens(leaf, 256);
                let said = |title: &str| {
                    let found = screens.iter().find(|(shown, _)| shown == title);
                    found.map(|(_, text)| text.clone()).unwrap_or_default()
                };
                assert_eq!(said("Vote"), if vote.reject { "Reject" } else { "Approve" });
                assert_eq!(said("Multisig"), words[12]);
                assert_eq!(said("Transaction"), format!("#{}", words[4]));
                assert_eq!(said("Valid until"), format!("slot {}", words[7]));
                assert_eq!(said("Leaf"), format!("{leaf} of 256"));
                votes += 1;
            }
            "base58" => {
                assert_eq!(base58(&bytes32(words[1])), words[2]);
                addresses += 1;
            }
            other => panic!("a line that starts with {other:?}"),
        }
    }
    assert!(
        votes >= 64 && addresses >= 5,
        "{votes} votes, {addresses} addresses"
    );
}

#[test]
fn a_vote_that_never_expires_has_no_reading() {
    let vote = Vote {
        member: [1; 32],
        nonce: [2; 32],
        multisig: [3; 32],
        transaction: 1,
        bump: 255,
        reject: false,
        valid_until: NEVER,
    };
    assert_eq!(vote.reading(0), None);
    assert_eq!(vote.proposal(), None);
    let expires = Vote {
        valid_until: NEVER - 1,
        ..vote
    };
    assert!(expires.reading(0).is_some());
}

#[test]
fn a_migration_is_read_as_vectors_sdk_reads_it() {
    let cases = fs::read_to_string(repository("test/migrate_cases.txt")).unwrap();
    let mut migrations = 0;
    for line in cases.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        assert_eq!(words[0], "migrate");
        let migration = Migration {
            account: bytes32(words[1]),
            nonce: bytes32(words[2]),
            payer: bytes32(words[3]),
            valid_until: words[5].parse().unwrap(),
        };
        let new_key: [u8; 41] = unhex(words[4]).try_into().expect("a key of 41 bytes");
        let leaf: u32 = words[6].parse().unwrap();
        let reading = migration
            .reading(&new_key, leaf)
            .expect("a migration that expires");
        assert_eq!(
            Migration::key_hash(&new_key),
            bytes32(words[7]),
            "key hash, case {migrations}"
        );
        assert_eq!(
            reading.digest,
            bytes32(words[8]),
            "digest, case {migrations}"
        );
        assert_eq!(
            reading.message,
            bytes32(words[9]),
            "message, case {migrations}"
        );
        // Another key is another transaction.
        let mut other_key = new_key;
        other_key[40] ^= 1;
        assert_ne!(
            migration.reading(&other_key, leaf).unwrap().digest,
            reading.digest
        );
        let screens = migration.screens(1, leaf, 256);
        let last = if leaf == 255 { ", the last" } else { "" };
        assert_eq!(
            screens[1],
            ("Account".to_string(), base58(&migration.account))
        );
        assert_eq!(
            screens[4],
            ("Leaf".to_string(), format!("{leaf} of 256{last}"))
        );
        migrations += 1;
    }
    assert!(migrations >= 48, "{migrations} migrations");
    let never = Migration {
        account: [1; 32],
        nonce: [2; 32],
        payer: [3; 32],
        valid_until: NEVER,
    };
    assert_eq!(never.reading(&[7; 41], 0), None);
}

/// The published cases of one file, under `scheme`: each has the verdict the
/// file gives it; a valid one is at the leaf it names, holds for no other
/// message, and the search accepts its salt. Returns how many were valid and
/// how many refused.
fn published(scheme: Scheme, file: &str) -> (usize, usize) {
    let text = fs::read_to_string(repository(file)).unwrap();
    let vectors: serde_json::Value = serde_json::from_str(&text).unwrap();
    let public_key = unhex(vectors["public_key"].as_str().unwrap());
    assert_eq!(public_key.len(), scheme.public_key_len());
    let (mut valid, mut refused) = (0, 0);
    for case in vectors["cases"].as_array().unwrap() {
        let message = bytes32(case["message"].as_str().unwrap());
        let signature = unhex(case["signature"].as_str().unwrap());
        // The cross-check file holds signatures made by Anza's draft code,
        // and says of each which of the two message hashes it was made with.
        let expected = match case.get("blueshift_valid") {
            Some(blueshift) => blueshift.as_bool().unwrap() == (scheme == Scheme::Blueshift03),
            None => case["valid"].as_bool().unwrap(),
        };
        let leaf = scheme.verify(&public_key, &message, &signature);
        assert_eq!(leaf.is_some(), expected, "{file}: {}", case["name"]);
        let Some(leaf) = leaf else {
            refused += 1;
            continue;
        };
        assert_eq!(signature.len(), scheme.signature_len());
        assert_eq!(leaf.to_be_bytes(), signature[..4]);
        let mut other = message;
        other[31] ^= 1;
        assert_eq!(scheme.verify(&public_key, &other, &signature), None);
        let mut cut = signature.clone();
        cut.pop();
        assert_eq!(scheme.verify(&public_key, &message, &cut), None);
        let mut flipped = signature.clone();
        flipped[signature.len() / 2] ^= 0x80;
        assert_eq!(scheme.verify(&public_key, &message, &flipped), None);
        // The signature's salt is accepted, so the search from it stops at once.
        let salt = &signature[4..4 + scheme.salt_len()];
        assert_eq!(scheme.search(&public_key, leaf, &message, salt), Some(0));
        // From the salt before it, at the next counter at the latest.
        let mut before = salt.to_vec();
        for byte in before.iter_mut().rev() {
            let (less, borrow) = byte.overflowing_sub(1);
            *byte = less;
            if !borrow {
                break;
            }
        }
        let found = scheme.search(&public_key, leaf, &message, &before);
        assert!(matches!(found, Some(0 | 1)), "{file}: {found:?}");
        // A salt base of another length is not searched.
        assert_eq!(scheme.search(&public_key, leaf, &message, &salt[1..]), None);
        valid += 1;
    }
    (valid, refused)
}

#[test]
fn published_signatures_verify() {
    let blueshift_03 = published(
        Scheme::Blueshift03,
        "test/vectors/solana-xmss-0.1.0/vectors.json",
    );
    let blueshift_04 = published(
        Scheme::Blueshift04,
        "test/vectors/solana-xmss-pr1/vectors.json",
    );
    assert_eq!((blueshift_03, blueshift_04), ((6, 5), (6, 5)));
    // Anza's draft, with each message hash: a case is valid under one scheme only.
    let cross = "test/vectors/solana-xmss-pr2/anza-239.json";
    let (as_blueshift, as_anza) = (
        published(Scheme::Blueshift03, cross),
        published(Scheme::AnzaDraft, cross),
    );
    assert_eq!(
        as_blueshift.0 + as_anza.0,
        8,
        "{as_blueshift:?} {as_anza:?}"
    );
    assert_eq!((as_blueshift.0, as_blueshift.1), (as_anza.1, as_anza.0));
    assert!(
        as_blueshift.0 > 0 && as_anza.0 > 0,
        "one of the two hashes has no case"
    );
}

/// The screens are words about any leaf: none of them is a reason to stop.
#[test]
fn screens_of_a_leaf_the_key_does_not_have() {
    let migration = Migration {
        account: [1; 32],
        nonce: [2; 32],
        payer: [3; 32],
        valid_until: 9,
    };
    let screens = migration.screens(1, u32::MAX, 256);
    assert_eq!(
        screens[4],
        ("Leaf".to_string(), format!("{} of 256", u32::MAX))
    );
    let last = migration.screens(1, 255, 256);
    assert_eq!(
        last[4],
        ("Leaf".to_string(), "255 of 256, the last".to_string())
    );
    assert_eq!(migration.screens(1, 254, 256)[4].1, "254 of 256");
}

#[test]
fn a_scheme_has_the_sizes_the_projects_publish() {
    let sizes = |scheme: Scheme| {
        (
            scheme.public_key_len(),
            scheme.signature_len(),
            scheme.salt_len(),
            scheme.leaves(),
        )
    };
    assert_eq!(sizes(Scheme::Blueshift03), (41, 1037, 21, 256));
    assert_eq!(sizes(Scheme::Blueshift04), (50, 1437, 25, 256));
    assert_eq!(sizes(Scheme::AnzaDraft), (41, 1037, 21, 256));
    assert_eq!(Scheme::Blueshift03.search_bound(), 4096);
    assert_eq!(Scheme::Blueshift04.search_bound(), 1 << 25);
    for scheme in Scheme::ALL {
        assert_eq!(Scheme::from_id(scheme.id()), Some(scheme));
        assert_eq!(
            scheme.node_len() + scheme.parameter_len(),
            scheme.public_key_len()
        );
    }
    assert_eq!(Scheme::from_id(3), None);
}
