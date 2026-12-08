# shrincs

A Rust reference implementation of [SHRINCS](https://github.com/SHRINCS/shrincs-bip),
the semi-stateful hash-based signature scheme posted to bitcoin-dev on
27 August 2026 as a draft BIP.

> **Not for production.** The draft says so of itself: its security proof is
> a work in progress, its own test vectors are a first handful rather than the
> comprehensive set it lists as required to leave Draft, and it is not yet
> submitted to the BIPs repository. This crate has had no audit. It exists to
> be read beside the specification and to check claims against.
>
> It tracks upstream [`f6ec72b`](https://github.com/SHRINCS/shrincs-bip/commit/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8)
> (7 December 2026). Signatures from 0.1, which tracked an earlier commit, do
> not verify here: upstream changed the stateful grinding hash in
> [#62](https://github.com/SHRINCS/shrincs-bip/pull/62). Keys and stateless
> signatures are unchanged.

## The scheme in one paragraph

One 48-byte public key carries two signing paths. The **stateful** path signs
with a WOTS+C leaf of an FXMSS tree, from 548 bytes, and needs a counter that
must never repeat. The **stateless** fallback is SLH-DSA under a non-standard
parameter set, a fixed 5,777 bytes, and needs no state at all. Either verifies
against the same key, so losing the counter costs signature size rather than
funds. The two are cross-bound — each path's message digest carries the other
path's root — so neither component can be lifted out and used on its own.

## Usage

```rust
use shrincs::{keygen, sign, verify, Structure};

let seed = [7u8; 48];
let (sk, pk) = keygen(&seed, Structure::balanced(3).unwrap()).unwrap();   // budget 2^3 = 8

// Stateful. The caller owns the counter; see the warning below.
let sig = sign(b"hello", b"", &sk, Some(0), None).unwrap();
assert_eq!(sig.len(), 580);
assert!(verify(b"hello", &sig, b"", &pk));

// No counter available: the fallback signs instead, and still verifies.
let fallback = sign(b"hello", b"", &sk, None, None).unwrap();
assert_eq!(fallback.len(), 5777);
assert!(verify(b"hello", &fallback, b"", &pk));

// The public key can be read back out of the secret key without hashing.
assert_eq!(shrincs::pubkey_from_seckey(&sk), pk);
```

`keygen` and `sign` return `Result<_, shrincs::Error>`, with the two errors
the draft names, `InvalidFxmssStructure` and `WotsCGrindExhausted`, and two of
this crate's own: `ContextTooLong` for a context of 256 bytes or more, and
`TooManyLeaves` for the work ceiling described under tree shapes. `verify`
returns `bool` and never errors: a malformed signature is simply invalid.

## The state counter is the sharp edge

Signing twice under one counter value hands anyone who sees both signatures
the ability to forge a third. The draft's rules are MUST-level, and this crate
cannot enforce them for you:

- persist the counter **before** releasing the signature;
- never restore it from a backup, export it, or sign concurrently with it;
- when the counter is uncertain, pass `None` and take the larger signature.

Two things soften this compared with XMSS or LMS. Every key pair carries the
stateless fallback by construction, so lost state costs bytes rather than
funds; and reuse is publicly detectable, since each stateful signature exposes
its leaf position, so a repeat under one key is visible before the second
transaction confirms.

## Tree shapes

| | budget | signature |
|---|---|---|
| `Structure::unbalanced(d)` | `d + 1` | 548 B rising by 16 or 17 per signature |
| `Structure::balanced(d)` | `2^d` | fixed, `531 + 16·d + ⌈d/8⌉` bytes (612 at `d = 5`) |

Shape does not change the cost at a given budget, only the size curve:
unbalanced front-loads the small signatures, balanced flattens them. Exhausting
the budget is not an error — the fallback signs instead.

Two limits apply to the balanced shape, and they answer different questions.
`Structure::balanced(d)` accepts `d` up to 64, the draft's `BXMSS_MAX_DEPTH`
([SHRINCS/shrincs-bip#93](https://github.com/SHRINCS/shrincs-bip/pull/93)):
node indices are at most 64 bits, so every counter a `u64` can hold names a
leaf. The budget `2^64` itself does not fit a `u64`, so
`Structure::budget()` returns a `u128`. A key whose structure bytes name a
deeper tree, or no shape at all, is refused by `sign` with
`InvalidFxmssStructure` on both paths, as the draft does.
Separately, `keygen` and `sign` refuse a tree of more than `2^16` leaves, about
24 seconds of work on the machine measured below, so that a structure from an
untrusted or corrupted source fails at once instead of running for days. For a
deeper tree you mean to pay for, `Shrincs256::keygen_with_limit` and
`sign_with_limit` raise that ceiling. A depth of zero gives a budget of zero:
its one leaf would sit at height 255, the byte that marks a fallback
signature.

## Testing

```sh
cargo test
```

There are two independent cross-checks, against two different authorities.

**Against the draft.** Two sets of vectors come from the draft's reference
Python, `impl/shrincs.py`, so they check this crate against the specification
rather than against itself. `./regenerate-kat.py` rebuilds both from upstream,
and with `--check` confirms the committed copies are still current.

- `tests/upstream/` is upstream's own published set, made by its
  `gen_test_vectors.py`: keys for six tree shapes, and six signatures
  including leaves deeper than 64 levels in a depth-255 unbalanced tree.
  Upstream commits only their SHA-256 fingerprints, so the script checks the
  regenerated files against those before copying them, and `tests/upstream.rs`
  checks them again. Each key and signature must match byte for byte.
- `tests/kat.json` is built by the script calling upstream's functions
  directly. It covers the grinding component, key generation, every stateful
  signature of four trees across both shapes, and the stateless fallback.

Alongside them:

- `verify_parameter_consistency()` re-derives every size the draft states from
  its defining equations, so a mistyped constant fails the suite rather than
  silently producing a scheme that is not SHRINCS;
- the constant-sum property is asserted directly — the verifier walks
  `32 × 15 − 240 = 240` chain steps for every message, which is the whole point
  of WOTS+C over a checksum;
- tampering tests cover message swaps, context swaps, single flipped bits at
  four positions, and verification under the wrong key, on both paths;
- `the_whole_message_is_signed_not_a_prefix` probes for the prefix-truncation
  defect the C++ repository documents, across six message lengths.

There is no comprehensive suite for SHRINCS yet, and will not be until the
draft advances: it lists comprehensive test vectors as still to do, and as
required to move from Draft to Complete. Nothing in Wycheproof covers hash-based signatures
either. What is above is the substitute — the draft's own reference for the
scheme, and NIST's for the half of it that is FIPS 205.

**Cross-verification.** Byte-equality tests only the signer: if both sides
produce the same bytes, nothing has been learned about either verifier.
`./interop.py` points the two implementations at each other instead, over
randomly generated shapes, depths, counters, messages and contexts.

```
upstream f6ec72b, 40 random cases
  rust signs   -> python verifies : 40/40
  python signs -> rust verifies   : 120/120 agree (40 accept, 80 reject)
  explicit opt_rand, byte-identical: 40/40
  opt_rand changes the stateless signature : 11/11
  opt_rand ignored by the stateful path    : 29/29
cross-verification: OK
```

The rejections are the point. Each case is repeated with one bit flipped in the
message and one bit flipped in the signature, and this crate must reject exactly
what upstream rejects — a verifier that accepted too much and one that accepted
too little would both fail, where byte-equality would notice neither.

The last three lines pin the caller-supplied randomness. The draft says
`opt_rand` is "unused in the stateful path", which is two claims rather than
one: on the stateless path a different value must produce a different
signature, and on the stateful path it must produce the same one. Both are
checked against upstream, along with the two implementations agreeing byte for
byte when handed the same explicit value rather than falling back to the
deterministic default.

**Against NIST.** The stateless component is FIPS 205 under a non-standard
parameter set, and that claim is only worth something if the shared machinery
really is FIPS 205. The parameter set is therefore a value rather than a
constant, so the same WOTS-TW, XMSS, hypertree, FORS, address and hash code can
be instantiated at the *standard* sets and run against NIST's ACVP vectors:

```sh
./fetch-vectors.sh      # ~67 MB, not committed; without it the tests skip
cargo test --release --test acvp
```

```
keyGen: 20 NIST vectors reproduced
sigGen:  7 NIST vectors reproduced byte for byte
sigVer:  4 accepted, 24 correctly rejected
           4  invalid signature - too large
           4  invalid signature - too small
           4  modified message
           4  modified signature - R
           4  modified signature - SIGFORS
           4  modified signature - SIGHT
           4  valid signature and message - signature should verify successfully
```

The `sigVer` file is the part a hand-rolled tamper test cannot match: NIST
curates six distinct failure modes and mixes them with valid cases, so passing
means the verifier rejects for the right reasons rather than rejecting
everything.

This works because for the category-1 SHA2 sets the two coincide exactly. `F`,
`H`, `T` and `PRF` are all `SHA256(pk_seed || 0^48 || ADRS_c || .)[..16]`,
`PRF_msg` is HMAC-SHA-256 truncated the same way, `H_msg` is MGF1 over SHA-256,
and the 22-byte address this crate uses *is* FIPS 205's compressed `ADRS_c`.
The draft writes `H_msg` as a single digest with four zero bytes appended, which
is MGF1's first block; writing it as MGF1 is what lets `SLH-DSA-SHA2-128f`, which
needs `m = 34` and so a second block, run through the same code.

## Choosing a hash

The draft specifies SHA-256 and nothing else, deliberately: it is the hash
Bitcoin consensus already has. `Shrincs256`, and the free functions at the crate
root, are that scheme.

The construction itself does not depend on SHA-256, so the primitive sits behind
a trait. A suite supplies a digest, a keyed mode, and how much padding follows
the seed; the nine named functions of the draft are derived from those once.
BLAKE3 is included behind the `blake3` feature as a second instantiation. That
feature needs a newer Rust than the crate otherwise does, since blake3 pulls a
dependency on edition 2024; `rust-version` in the manifest describes the default
build.

```rust
use shrincs::{Shrincs, Shrincs256, hash::Sha256};
type Spec = Shrincs<Sha256>;          // identical to Shrincs256
```

**A scheme instantiated with any suite other than SHA-256 is not SHRINCS.** It
does not interoperate, the draft's security argument does not transfer, and the
known-answer tests do not apply. `tests/suites.rs` asserts the non-interoperability
rather than leaving it to be assumed: same seed and shape give different keys, and
a signature made under one suite fails under the other.

## Performance

`cargo run --release --example bench`. Signing and key generation are timed
once, verification over 200 iterations, since verification is the operation
every node runs and is fast enough that a single sample is noise.

Measured on an Intel Xeon Platinum, 4 vCPU with 2 threads per core, 14 GB of
memory, Ubuntu 24.04.3 with kernel 6.8, `rustc` 1.98.0 targeting
`x86_64-unknown-linux-gnu`. A shared cloud vCPU rather than a dedicated core,
which is worth knowing when comparing against numbers from bare metal.

| Configuration | Budget | Signature | Key generation | Signing | Verification |
|---|---|---|---|---|---|
| UXMSS d=8 | 9 | 548 B | 220 ms | 4 ms | 0.18 ms |
| UXMSS d=255 | 256 | 548 B | 310 ms | 98 ms | 0.18 ms |
| BXMSS d=5 | 32 | 612 B | 225 ms | 12 ms | 0.18 ms |
| BXMSS d=8 | 256 | 660 B | 310 ms | 98 ms | 0.19 ms |
| BXMSS d=10 | 1,024 | 693 B | 600 ms | 390 ms | 0.19 ms |
| stateless fallback | 2⁴⁰ | 5,777 B | — | 1,240 ms | 1.10 ms |
| deepest stateful leaf | — | 4,619 B | — | — | 0.37 ms |

Sizes and budgets are exact. Timings are medians of three runs, rounded to the
run-to-run spread of a few percent.

Three things this shows.

**Verification barely moves with shape.** About 0.18 ms across every stateful
configuration, because the constant-sum encoding fixes the chain work at 240
steps whatever the message, and only the Merkle path grows with depth. The
deepest leaf carries 4,619 bytes against 548, eight times the signature, and
costs roughly twice as much to verify rather than eight times. This is the
property consensus needs: the worst case sits close to the typical one, so it
can be priced without pricing for a rare disaster.

**Key generation is dominated by the component you did not choose.** UXMSS d=255
builds 256 stateful leaves where d=8 builds nine, yet costs 310 ms against 220.
Every key pair also builds the stateless root, whose top XMSS tree is 512
WOTS-TW leaves, and that is the larger part of the work in every row above. The
stateful shape is close to free at key generation until it gets deep.

**The fallback is the expensive one, and only when it is used.** Signing it takes
about a second, three times the slowest stateful signing measured here and some
hundreds of times the cheapest, and verifying it costs six times a stateful
signature. That is the
price of losing the state counter, and it is paid per fallback signature rather
than continuously.

Timings are from one machine and are meant for the ratios between rows, not as
absolutes. This is a reference implementation: it is naive by intent, allocates
freely, and does no precomputation of the cached seed block that the padding in
every tweakable hash exists to permit.

## Licence

CC0 1.0 Universal.
