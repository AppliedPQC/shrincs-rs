//! Upstream's own published test vectors.
//!
//! `tests/upstream/` holds the CSVs that the reference implementation's
//! `gen_test_vectors.py` writes. Upstream commits only the SHA-256 fingerprint
//! of each; `regenerate-kat.py` regenerates them, checks them against those
//! fingerprints, and copies both here. So a vector that passes below is one
//! upstream itself vouches for, byte for byte.

use sha2::{Digest, Sha256};
use shrincs::{keygen, params::SEED_SIZE, pubkey_from_seckey, sign, verify, Structure};

const KEYGEN: &str = include_str!("upstream/keygen.csv");
const KEYGEN_FP: &str = include_str!("upstream/keygen.csv.fp");
const SIGNATURES: &str = include_str!("upstream/signatures_valid.csv");
const SIGNATURES_FP: &str = include_str!("upstream/signatures_valid.csv.fp");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn rows<'a>(csv: &'a str, header: &str) -> Vec<Vec<&'a str>> {
    let mut lines = csv.lines();
    assert_eq!(lines.next(), Some(header), "column layout");
    let rows: Vec<Vec<&str>> = lines.map(|l| l.split(',').collect()).collect();
    assert!(!rows.is_empty());
    rows
}

#[test]
fn vectors_match_upstream_fingerprints() {
    for (csv, fp) in [(KEYGEN, KEYGEN_FP), (SIGNATURES, SIGNATURES_FP)] {
        let digest: String = Sha256::digest(csv.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, fp.trim());
    }
}

#[test]
fn keygen_matches_upstream() {
    for r in rows(KEYGEN, "seed,structure,seckey,pubkey") {
        let seed: [u8; SEED_SIZE] = hex(r[0]).try_into().unwrap();
        let structure = Structure::from_bytes(hex(r[1]).try_into().unwrap()).unwrap();
        let (sk, pk) = keygen(&seed, structure).unwrap();
        assert_eq!(sk.as_slice(), hex(r[2]), "seckey for structure {}", r[1]);
        assert_eq!(pk.as_slice(), hex(r[3]), "pubkey for structure {}", r[1]);
    }
}

#[test]
fn signatures_match_upstream() {
    let header = "seckey,pubkey,message,ctx,opt_rand,state_ctr,signature";
    for r in rows(SIGNATURES, header) {
        let sk = hex(r[0]).try_into().unwrap();
        let pk = hex(r[1]).try_into().unwrap();
        let (message, ctx, opt_rand) = (hex(r[2]), hex(r[3]), hex(r[4]));
        let opt_rand = (!r[4].is_empty()).then_some(opt_rand.as_slice());
        let state_ctr = (!r[5].is_empty()).then(|| r[5].parse::<u64>().unwrap());
        let expected = hex(r[6]);

        assert_eq!(pubkey_from_seckey(&sk), pk, "pubkey_from_seckey");
        let sig = sign(&message, &ctx, &sk, state_ctr, opt_rand).unwrap();
        assert_eq!(sig, expected, "signature at state_ctr {:?}", state_ctr);
        assert!(
            verify(&message, &expected, &ctx, &pk),
            "verify at state_ctr {:?}",
            state_ctr
        );
    }
}
