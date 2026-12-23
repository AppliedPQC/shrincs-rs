# shrincs

A Rust implementation of [SHRINCS](https://github.com/SHRINCS/shrincs-bip), the
hash-based post-quantum signature scheme proposed as a draft BIP for Bitcoin.
One 48-byte public key signs in two ways. The stateful path makes signatures
from 548 bytes and needs a counter that never repeats. The stateless SLH-DSA
fallback makes 5,777-byte signatures and needs no state, so losing the counter
costs bytes rather than funds. The crate implements shrincs-bip at commit
[`72c56c1`](https://github.com/SHRINCS/shrincs-bip/commit/72c56c18557e030ac49fe7ade8ba054685540d03)
(18 December 2026), which is also its version. It reproduces upstream's
published vectors byte for byte, and it cross-verifies against the reference
Python in both directions. The stateless half passes NIST's FIPS 205 vectors.
A stateful signature verifies in about 0.02 ms, the fallback in about 0.12 ms.

> **Not for production.** The draft is experimental and says so: its security
> proof is a work in progress, and its comprehensive test vectors are still to
> come. This crate has had no audit. It is written to be read beside the
> specification and to check claims against.

## Design

```
                            seed (48 B)
                                 |
               +-----------------+-----------------+
               |                                   |
     stateful: FXMSS tree              stateless: SLH-DSA hypertree
     of WOTS+C one-time keys           d=5, h'=9, FORS k=10, a=13
               |                                   |
            sf_root                             sl_root
               +-----------------+-----------------+
                                 |
         public key = pk_seed || sl_root || sf_root      (48 B)

   sign(.., Some(counter), ..)   ->  stateful signature   548 to 4,615 B
   sign(.., None, ..)            ->  stateless signature        5,777 B
```

**Two paths, cross-bound.** Both trees are derived from one seed, and the public
key commits to both roots. Each path's message digest includes the other
path's root, so neither half can be lifted out and verified on its own. The
first byte of a signature says which path made it.

**Stateful: WOTS+C leaves in an FXMSS tree.** Each leaf is a WOTS+C one-time key
of 32 chains of length 16. Plain WOTS appends checksum chains to stop an
attacker from advancing a chain. WOTS+C drops them: the signer grinds a 16-bit
counter until the message digits sum to exactly 240. Every verification then
walks the same 32 × 15 − 240 = 240 chain steps, whatever the message. The
leaves hang in a tree of height 255, in one of two shapes:

| Shape | Signatures | Signature size |
|---|---|---|
| `Structure::unbalanced(d)` | `d + 1` | 548 B, rising by 16 or 17 B per signature |
| `Structure::balanced(d)` | `2^d` | fixed, `531 + 16·d + ⌈d/8⌉` B (612 B at `d = 5`) |

Unbalanced puts the smallest signatures first; balanced keeps every signature
the same size. When the signatures run out, `sign` uses the fallback instead
of failing. A tree has a depth of at least 1, and a balanced one of at most 32,
the draft's `BXMSS_MAX_DEPTH`. Separately, `keygen` and `sign` refuse
a stateful tree of more than 2^16 leaves by default. Building one that large
takes about 24 seconds, so a corrupt or hostile structure fails at once instead
of running for days. `keygen_with_limit` and `sign_with_limit` raise the
ceiling.

**Stateless: SLH-DSA with a smaller budget.** The fallback is FIPS 205 SLH-DSA
with a non-standard parameter set. It cuts the signature budget from 2^64 to
2^40 per key, and the size from 7,856 bytes (SLH-DSA-SHA2-128s) to 5,777 bytes.
The parameter set is a value, not a constant. That is how the same code also
runs at NIST's standard sets, and how it is checked against NIST's vectors.

**One hash.** Every function is built from SHA-256, as FIPS 205 builds its
category-1 SHA2 functions, with 16-byte nodes. `Shrincs256` and the crate-root functions
are the specified scheme. The hash sits behind the `HashSuite` trait, and the
`blake3` feature adds a second suite. A BLAKE3 instance is not SHRINCS, though:
it does not interoperate, and `tests/suites.rs` checks that it doesn't.

| Module | Contents |
|---|---|
| `params` | every constant, re-derived from its formula by `verify_parameter_consistency()` |
| `hash` | the tweakable hashes (`F`, `H`, `T`, `PRF`, `H_msg`, `H_grind`), `HashSuite`, and `PkSeed`, a key's seed block absorbed once |
| `adrs` | the 22-byte compressed address |
| `wots` | WOTS+C (stateful) and WOTS-TW (stateless) one-time signatures |
| `fxmss` | the stateful tree: shapes, leaf selection, authentication paths |
| `stateless` | FORS, XMSS, the hypertree and SLH-DSA |
| `lib.rs` | `keygen`, `sign`, `verify`, `pubkey_from_seckey`, `Structure`, `Error` |

## Performance

| Configuration | Signatures | Size | Key generation | Signing | Verification |
|---|---|---|---|---|---|
| unbalanced, d=8 | 9 | 548 B | 26 ms | 0.4 ms | 0.021 ms |
| unbalanced, d=255 | 256 | 548 B | 36 ms | 11 ms | 0.023 ms |
| balanced, d=5 | 32 | 612 B | 31 ms | 1.8 ms | 0.023 ms |
| balanced, d=8 | 256 | 660 B | 37 ms | 11 ms | 0.026 ms |
| balanced, d=10 | 1,024 | 693 B | 71 ms | 45 ms | 0.022 ms |
| stateless fallback | 2^40 | 5,777 B | — | 151 ms | 0.12 ms |
| deepest stateful leaf | — | 4,615 B | — | — | 0.041 ms |

Signing and key generation are timed once and verification over 200
iterations. The table shows medians of three runs, from
`cargo run --release --example bench` on a shared 16-core Intel Xeon Platinum
8375C (Ubuntu 24.04, `rustc` 1.100), whose SHA extensions make SHA-256 cheap.
Sizes and signature counts are exact. Read the timings as ratios between rows.
Absorbing each key's seed block once (below) took 30% to 50% off every timing
here: before it, a balanced d=10 signature verified in 0.036 ms and a fallback
signed in 264 ms.

- **Verification is almost flat.** The constant sum fixes the chain work, so
  only the authentication path grows with depth. The deepest leaf is eight
  times the size of the smallest signature but costs about twice as much to
  verify, so the worst case is easy to price.
- **Key generation is mostly the stateless tree.** Every key builds the
  fallback's 512-leaf top XMSS tree. A 256-leaf stateful tree costs 37 ms in
  total, against 26 ms for 9 leaves.
- **The fallback costs only when used.** It signs in about 0.15 s and
  verifies at six times the cost of a stateful signature.

This is a reference implementation and is naive on purpose: it allocates
freely and precomputes one thing. The draft pads `pk_seed` to a whole SHA-256
block so that a signer or verifier can absorb it once per key, and every
tweakable hash can continue from that state: one compression instead of two
for `F`, `H`, `PRF` and `H_grind`, which are nearly all of the hashing. The
crate does that, in `hash::PkSeed`, and the bytes hashed are the same.

### In comparison columns

The same shapes in the columns used to compare signature schemes, with
signing averaged over many signatures rather than timed once:

| Configuration | Sign avg (µs) | Verify avg (µs) | Signature (B) | Public key (B) | Sig + PK (B) | Max signatures/key |
|---|---:|---:|---:|---:|---:|---|
| stateful, unbalanced d=8, first signature | 410 | 23 | 548 | 48 | 596 | 9, then 2^40 stateless |
| stateful, balanced d=10 | 47,000 | 24 | 693 | 48 | 741 | 1,024, then 2^40 stateless |
| stateful, deepest leaf (unbalanced d=255) | 12,000 | 44 | 4,615 | 48 | 4,663 | 256, then 2^40 stateless |
| stateless fallback | 149,000 | 138 | 5,777 | 48 | 5,825 | 2^40 |

Medians of three runs of `cargo run --release --example compare`, which
signs a fresh message each time, on the same machine as the table above.
Timings there have moved by up to a quarter between sessions. Sizes are
exact.

Stateful signing time here is almost all tree building. The reference
rebuilds the whole stateful tree for every signature, at about 45 µs per
leaf, so the cost follows the tree's size rather than the signature's: the
deepest leaf of a 256-leaf tree signs four times faster than any leaf of a
1,024-leaf one. A signer that keeps the tree pays only for the one-time
signature.

## Usage

```toml
[dependencies]
shrincs = { git = "https://github.com/AppliedPQC/shrincs-rs" }
```

```rust
use shrincs::{keygen, sign, verify, Error, Structure};

fn main() -> Result<(), Error> {
    let seed = [7u8; 48]; // use 48 random bytes
    let (sk, pk) = keygen(&seed, Structure::balanced(5)?)?; // 32 stateful signatures

    let sig = sign(b"hello", b"", &sk, Some(0), None)?; // stateful, counter 0: 612 B
    assert!(verify(b"hello", &sig, b"", &pk));

    let sig = sign(b"hello", b"", &sk, None, None)?; // stateless fallback: 5,777 B
    assert!(verify(b"hello", &sig, b"", &pk));
    Ok(())
}
```

The arguments are `sign(message, context, secret_key, counter, opt_rand)`. The
context may be up to 255 bytes. `opt_rand` adds randomness to the fallback; with
`None` signing is deterministic.

**You own the counter.** If one counter value signs two messages, anyone who
sees both signatures can forge a third. The crate cannot enforce this, so:

- save the next counter value before you release a signature;
- never restore it from a backup, and never sign with it from two places at once;
- if you are unsure of it, pass `None` and accept the larger signature.

`verify` returns a `bool`. `keygen` and `sign` return `Result<_, shrincs::Error>`:
`InvalidFxmssStructure` and `WotsCGrindExhausted` come from the draft, and
`ContextTooLong` and `TooManyLeaves` from this crate.

## Testing

`cargo test` checks the crate against the draft. The cross-verification and
NIST runs need their inputs fetched first, and all of them run in CI.

| Check | Against | Run |
|---|---|---|
| `tests/upstream.rs` | upstream's published vectors, verified against its SHA-256 fingerprints | `cargo test` |
| `tests/kat.rs` | vectors generated by calling the reference Python's functions directly | `cargo test` |
| `interop.py` | the reference Python: each side verifies the other's signatures, including bit-flipped ones | `./interop.py --cases 40` |
| `tests/acvp.rs` | NIST's FIPS 205 ACVP vectors, for the stateless machinery | `./fetch-vectors.sh && cargo test --release --test acvp` |

`./regenerate-kat.py` rebuilds both vector sets from upstream, and `--check`
confirms the committed copies are current. Other tests cover tampering, the
constant-sum property, and parameter consistency.

## Version

shrincs-bip has no release numbers. It is a draft, numbered BIP 363 in an
[open pull request](https://github.com/bitcoin/bips/pull/2407). So this crate's version records the upstream commit it implements,
as semver build metadata. `0.2.0+72c56c1` is shrincs-bip at `72c56c1`. A test
fails if the version and the commit that `tests/kat.json` came from disagree.
Upstream changed the stateful grinding hash in
[#62](https://github.com/SHRINCS/shrincs-bip/pull/62), so stateful signatures
made against earlier commits do not verify here. In
[#167](https://github.com/SHRINCS/shrincs-bip/pull/167) it cut the leaf index
from 64 bits to 32. That changes signatures from leaves deeper than 32, and
rules out balanced trees deeper than 32. Trees of depth zero are no longer valid
either. Other keys and signatures, and all stateless ones, are unaffected.

## Licence

CC0 1.0 Universal.
