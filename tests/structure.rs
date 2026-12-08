//! The two limits on the stateful tree, and the malformed keys they turn away.
//!
//! The first is the draft's: a balanced tree is at most 64 deep
//! (`BXMSS_MAX_DEPTH`, SHRINCS/shrincs-bip#93), and anything deeper, or with a
//! shape byte the draft does not define, is `InvalidFxmssStructure`. The
//! second is this crate's, a ceiling on work, so that a structure nobody can
//! afford fails at once. None of these tests builds a large tree; each refusal
//! is immediate, and a test that hangs is a test that failed.

use shrincs::fxmss::leaf_select;
use shrincs::{
    keygen, sign, verify, Error, Shrincs256, Structure, BXMSS_MAX_DEPTH, DEFAULT_MAX_LEAVES,
};
use std::time::Instant;

#[test]
fn balanced_depth_is_capped_at_64() {
    assert_eq!(BXMSS_MAX_DEPTH, 64);
    assert!(Structure::balanced(64).is_ok());
    for d in [65u8, 100, 255] {
        assert_eq!(
            Structure::balanced(d),
            Err(Error::InvalidFxmssStructure),
            "depth {d} accepted"
        );
    }
}

#[test]
fn from_bytes_admits_only_what_keygen_can_make() {
    assert_eq!(
        Structure::from_bytes([0, 255]),
        Ok(Structure::unbalanced(255))
    );
    assert_eq!(Structure::from_bytes([1, 64]), Structure::balanced(64));
    for bad in [[1u8, 65], [1, 255], [2, 3], [0xff, 0]] {
        assert_eq!(
            Structure::from_bytes(bad),
            Err(Error::InvalidFxmssStructure),
            "{bad:?} accepted"
        );
    }
}

#[test]
fn budget_counts_exactly_the_usable_leaves() {
    assert_eq!(Structure::balanced(64).unwrap().budget(), 1 << 64);
    assert_eq!(Structure::balanced(63).unwrap().budget(), 1 << 63);
    assert_eq!(Structure::balanced(10).unwrap().budget(), 1024);
    assert_eq!(Structure::unbalanced(5).budget(), 6);
    // A depth-zero tree's one leaf would sit at height 255, the fallback's tag.
    assert_eq!(Structure::balanced(0).unwrap().budget(), 0);
    assert_eq!(Structure::unbalanced(0).budget(), 0);
}

/// Every leaf the budget counts is selectable and none beyond it. At depth 64
/// there is no "beyond" for a `u64` counter: the last leaf, `2^64 - 1`, is
/// exactly `u64::MAX`, which the draft's reference also selects.
#[test]
fn every_counted_leaf_is_selectable_and_none_beyond() {
    for d in [1u8, 5, 16, 62, 63] {
        let s = Structure::balanced(d).unwrap();
        let last = (s.budget() - 1) as u64;
        assert!(leaf_select(s, last).is_some(), "depth {d}: last leaf");
        assert!(
            leaf_select(s, last + 1).is_none(),
            "depth {d}: past the end"
        );
    }
    let deepest = Structure::balanced(64).unwrap();
    assert_eq!(leaf_select(deepest, 0), Some((0, 255 - 64)));
    assert_eq!(leaf_select(deepest, u64::MAX), Some((u64::MAX, 255 - 64)));
}

#[test]
fn keygen_refuses_over_the_ceiling_before_hashing() {
    assert_eq!(DEFAULT_MAX_LEAVES, 1 << 16);
    let seed = [1u8; 48];
    let t = Instant::now();
    for d in [17u8, 63, 64] {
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
    for bad in [[1u8, 65], [1, 100], [1, 255], [2, 3]] {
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
    let (sk, _) = keygen(&[4u8; 48], Structure::unbalanced(1)).unwrap();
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
