//! Prints SHRINCS in the columns used to compare signature schemes: average
//! signing and verification time, signature and public key bytes, and the
//! number of signatures a key allows.
//!
//! Unlike `bench`, signing is repeated, so the averages are per signature.
//! Each signature is over a fresh message, because WOTS+C grinding varies with
//! the message. Each figure is the median of three rounds.

use shrincs::{keygen, params::*, sign, verify, Structure};
use std::hint::black_box;
use std::time::Instant;

const ROUNDS: u64 = 3;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn msg(i: u64) -> [u8; 32] {
    let mut m = [0u8; 32];
    m[..8].copy_from_slice(&i.to_le_bytes());
    m
}

fn main() {
    let seed = [7u8; SEED_SIZE];
    let rows = [
        (
            "stateful, unbalanced d=8, first signature",
            Structure::unbalanced(8).unwrap(),
            Some(0),
            40,
            2000,
            "9, then 2^40 stateless",
        ),
        (
            "stateful, balanced d=10",
            Structure::balanced(10).unwrap(),
            Some(0),
            8,
            2000,
            "1,024, then 2^40 stateless",
        ),
        (
            "stateful, deepest leaf (unbalanced d=255)",
            Structure::unbalanced(255).unwrap(),
            Some(255),
            8,
            2000,
            "256, then 2^40 stateless",
        ),
        (
            "stateless fallback",
            Structure::balanced(5).unwrap(),
            None,
            4,
            400,
            "2^40",
        ),
    ];

    println!("| Configuration | Sign avg (µs) | Verify avg (µs) | Signature (B) | Public key (B) | Sig + PK (B) | Max signatures/key |");
    println!("|---|---:|---:|---:|---:|---:|---|");
    for (name, structure, ctr, sign_iters, verify_iters, max) in rows {
        let (sk, pk) = keygen(&seed, structure).unwrap();
        let sig = sign(&msg(0), b"", &sk, ctr, None).unwrap();
        assert!(verify(&msg(0), &sig, b"", &pk));

        let mut sign_us = Vec::new();
        let mut verify_us = Vec::new();
        for round in 0..ROUNDS {
            let t = Instant::now();
            for i in 0..sign_iters {
                let m = msg(1 + round * 1000 + i);
                black_box(sign(black_box(&m), b"", &sk, ctr, None).unwrap());
            }
            sign_us.push(t.elapsed().as_secs_f64() * 1e6 / sign_iters as f64);

            let t = Instant::now();
            for _ in 0..verify_iters {
                assert!(verify(black_box(&msg(0)), black_box(&sig), b"", &pk));
            }
            verify_us.push(t.elapsed().as_secs_f64() * 1e6 / verify_iters as f64);
        }
        println!(
            "| {} | {:.0} | {:.0} | {} | {} | {} | {} |",
            name,
            median(sign_us),
            median(verify_us),
            sig.len(),
            pk.len(),
            sig.len() + pk.len(),
            max
        );
    }
}
