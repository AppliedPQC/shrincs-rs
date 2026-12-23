//! The two limits on the stateful tree, and the malformed keys they turn away.
//!
//! The first is the draft's: a tree is at least one deep, a balanced tree at
//! most 32 (`BXMSS_MAX_DEPTH`, SHRINCS/shrincs-bip#167), and anything else, or
//! a shape byte the draft does not define, is `InvalidFxmssStructure`. The
//! second is this crate's, a ceiling on work, so that a structure nobody can
//! afford fails at once. None of these tests builds a large tree; each refusal
//! is immediate, and a test that hangs is a test that failed.

use shrincs::fxmss::{index_fits, leaf_select};
use shrincs::{
    keygen, sign, verify, Error, Shrincs256, Structure, BXMSS_MAX_DEPTH, DEFAULT_MAX_LEAVES,
};
use std::time::Instant;

#[test]
fn balanced_depth_is_1_to_32() {
    assert_eq!(BXMSS_MAX_DEPTH, 32);
    assert!(Structure::balanced(1).is_ok());
    assert!(Structure::balanced(32).is_ok());
    for d in [0u8, 33, 64, 100, 255] {
        assert_eq!(
            Structure::balanced(d),
            Err(Error::InvalidFxmssStructure),
            "depth {d} accepted"
        );
    }
}

#[test]
fn from_bytes_admits_only_what_keygen_can_make() {
    assert_eq!(Structure::from_bytes([0, 255]), Structure::unbalanced(255));
    assert!(Structure::unbalanced(255).is_ok());
    assert_eq!(Structure::from_bytes([1, 32]), Structure::balanced(32));
    for bad in [
        [0u8, 0],
        [1, 0],
        [1, 33],
        [1, 64],
        [1, 255],
        [2, 3],
        [0xff, 0],
    ] {
        assert_eq!(
            Structure::from_bytes(bad),
            Err(Error::InvalidFxmssStructure),
            "{bad:?} accepted"
        );
    }
}

#[test]
fn budget_counts_exactly_the_usable_leaves() {
    assert_eq!(Structure::balanced(32).unwrap().budget(), 1 << 32);
    assert_eq!(Structure::balanced(31).unwrap().budget(), 1 << 31);
    assert_eq!(Structure::balanced(10).unwrap().budget(), 1024);
    assert_eq!(Structure::unbalanced(5).unwrap().budget(), 6);
}

/// Every leaf the budget counts is selectable and none beyond it.
#[test]
fn every_counted_leaf_is_selectable_and_none_beyond() {
    for d in [1u8, 5, 16, 31, 32] {
        let s = Structure::balanced(d).unwrap();
        let last = s.budget() - 1;
        assert!(leaf_select(s, last).is_some(), "depth {d}: last leaf");
        assert!(
            leaf_select(s, last + 1).is_none(),
            "depth {d}: past the end"
        );
        assert!(leaf_select(s, u64::MAX).is_none(), "depth {d}: u64::MAX");
    }
    let deepest = Structure::balanced(32).unwrap();
    assert_eq!(leaf_select(deepest, 0), Some((0, 255 - 32)));
    assert_eq!(
        leaf_select(deepest, u32::MAX as u64),
        Some((u32::MAX as u64, 255 - 32))
    );
}

#[test]
fn a_leaf_index_never_passes_32_bits() {
    for depth in [32u32, 33, 64, 255] {
        assert!(index_fits(u32::MAX as u64, depth), "depth {depth}");
        assert!(!index_fits(1 << 32, depth), "depth {depth}");
    }
    assert!(index_fits(7, 3) && !index_fits(8, 3));
}

#[test]
fn the_deepest_signature_has_the_drafts_size() {
    let (sk, pk) = keygen(&[5u8; 48], Structure::unbalanced(255).unwrap()).unwrap();
    let sig = sign(b"m", b"", &sk, Some(255), None).unwrap();
    assert_eq!(sig.len(), 4615);
    assert!(verify(b"m", &sig, b"", &pk));
    let mut wide = sig.clone();
    wide.splice(17..17, [0u8; 4]);
    assert_eq!(wide.len(), 4619);
    assert!(!verify(b"m", &wide, b"", &pk));
}

#[test]
fn keygen_refuses_over_the_ceiling_before_hashing() {
    assert_eq!(DEFAULT_MAX_LEAVES, 1 << 16);
    let seed = [1u8; 48];
    let t = Instant::now();
    for d in [17u8, 31, 32] {
        assert_eq!(
            keygen(&seed, Structure::balanced(d).unwrap()),
            Err(Error::TooManyLeaves),
            "depth {d}"
        );
    }
    // The stateless root alone takes a few hundred milliseconds, so a refusal
    // this fast came before it, not after.
    assert!(
        t.elapsed().as_millis() < 100,
        "refusal took {:?}",
        t.elapsed()
    );
}

#[test]
fn the_ceiling_moves_in_both_directions() {
    let seed = [2u8; 48];
    let s = Structure::balanced(5).unwrap(); // 32 leaves
    assert_eq!(
        Shrincs256::keygen_with_limit(&seed, s, 16),
        Err(Error::TooManyLeaves)
    );
    let (sk, pk) = Shrincs256::keygen_with_limit(&seed, s, 32).unwrap();

    // The same key signs statefully only under a ceiling that admits it...
    assert_eq!(
        Shrincs256::sign_with_limit(b"m", b"", &sk, Some(0), None, 16),
        Err(Error::TooManyLeaves)
    );
    let sig = Shrincs256::sign_with_limit(b"m", b"", &sk, Some(0), None, 32).unwrap();
    assert!(verify(b"m", &sig, b"", &pk));

    // ...while the fallback never touches the tree, so no ceiling binds it.
    let fb = Shrincs256::sign_with_limit(b"m", b"", &sk, None, None, 16).unwrap();
    assert_eq!(fb.len(), 5777);
    assert!(verify(b"m", &fb, b"", &pk));
}

/// A key `keygen` could not have written is refused outright, on both paths,
/// with the draft's own error. A balanced depth of 100 would otherwise send
/// `sign` into a tree it would never finish.
#[test]
fn sign_refuses_a_key_with_a_malformed_structure() {
    let (mut sk, _) = keygen(&[3u8; 48], Structure::balanced(2).unwrap()).unwrap();
    for bad in [[0u8, 0], [1, 0], [1, 33], [1, 100], [1, 255], [2, 3]] {
        sk[64..66].copy_from_slice(&bad);
        assert_eq!(
            sign(b"m", b"", &sk, Some(0), None),
            Err(Error::InvalidFxmssStructure),
            "{bad:?}"
        );
        assert_eq!(
            sign(b"m", b"", &sk, None, None),
            Err(Error::InvalidFxmssStructure),
            "{bad:?} on the fallback"
        );
    }
}

#[test]
fn a_long_context_is_an_error_not_a_panic() {
    let (sk, _) = keygen(&[4u8; 48], Structure::unbalanced(1).unwrap()).unwrap();
    let ctx = [0u8; 256];
    assert_eq!(
        sign(b"m", &ctx, &sk, Some(0), None),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        sign(b"m", &ctx, &sk, None, None),
        Err(Error::ContextTooLong)
    );
}
