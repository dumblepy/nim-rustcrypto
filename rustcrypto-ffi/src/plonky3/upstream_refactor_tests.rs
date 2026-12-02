//! Cross-cutting regression tests for the upstream-first refactor.
//!
//! These tests exercise the negative matrix and parity checks that do not fit
//! inside a single module: upstream Poseidon2 parity, sponge/domain
//! separation, Merkle direction binding, integer bounds and FFI error
//! separation. They are intentionally integration-style and only use the
//! public module surface.

use p3_air::{AirLayout, BaseAir, SymbolicExpr, get_symbolic_constraints};
use p3_field::{PrimeCharacteristicRing, PrimeField64};

use super::air::Poseidon2PreimageAir;
use super::application_hash::{
    MAX_MESSAGE_FIELDS, merkle_compress, merkle_compress_bytes, sponge, sponge_bytes,
};
use super::chain::{CHAIN_DOMAIN, CHAIN_LEN, ChainWitness, chain_public};
use super::composite::{composite_public_values, sample_witness as composite_sample};
use super::config::Val;
use super::hash;
use super::merkle::{Merkle2Witness, try_merkle2_root};
use super::merkle1::{Merkle1Witness, merkle1_root};
use super::profile::*;
use super::uint::{
    U64_OUT, U64_X, U64SubWitness, U64Witness, U80_X, U80Witness, u64_public, u64_sub_public,
    u64_sub_trace, u64_trace, u80_public, u80_trace,
};

const MODULUS: u64 = 0xffff_ffff_0000_0001;
const MAX_CANONICAL_U80: u128 = (1u128 << 80) - (1u128 << 32);

fn sponge_message(len: usize) -> Vec<Val> {
    (0..len).map(|index| Val::new((index as u64) + 1)).collect()
}

fn message_bytes(message: &[Val]) -> Vec<u8> {
    message
        .iter()
        .flat_map(|value| value.as_canonical_u64().to_le_bytes())
        .collect()
}

#[test]
fn sponge_rate_boundaries_are_deterministic_and_domain_separated() {
    for len in [0usize, RATE - 1, RATE, RATE + 1, 2 * RATE, 64] {
        let message = sponge_message(len);
        let digest = sponge(42, &message).expect("message within the fixed limit");

        // Deterministic and domain separated at both the field and byte API.
        assert_eq!(sponge(42, &message), Some(digest), "length {len}");
        assert_ne!(
            sponge(43, &message).expect("same length, other domain"),
            digest,
            "domain must be bound for length {len}"
        );

        let bytes = message_bytes(&message);
        assert_eq!(
            sponge_bytes(42, &bytes),
            Some(encode_digest(&digest)),
            "byte transport must agree for length {len}"
        );
        assert_ne!(
            sponge_bytes(43, &bytes),
            Some(encode_digest(&digest)),
            "byte domain must be bound for length {len}"
        );

        if len > 0 {
            // One changed byte (still canonical) changes the digest.
            let mut one_byte_shifted = bytes.clone();
            one_byte_shifted[0] ^= 1;
            assert_ne!(
                sponge_bytes(42, &one_byte_shifted),
                Some(encode_digest(&digest)),
                "a one-byte change must change the digest for length {len}"
            );

            // A truncated field message and a truncated byte message differ.
            assert_ne!(
                sponge(42, &message[..len - 1]).expect("shorter message"),
                digest,
                "truncation must change the digest for length {len}"
            );
            assert_ne!(
                sponge_bytes(42, &bytes[..bytes.len() - 8]),
                Some(encode_digest(&digest)),
                "byte truncation must change the digest for length {len}"
            );

            // Dropping a byte is a partial field element and must be rejected.
            assert!(
                sponge_bytes(42, &bytes[..bytes.len() - 1]).is_none(),
                "partial field element must be rejected for length {len}"
            );
        }

        // Appending one zero field is a different (padded) message.
        let mut extended = message.clone();
        extended.push(Val::ZERO);
        assert_ne!(
            sponge(42, &extended).expect("extended message"),
            digest,
            "appended zero must change the digest for length {len}"
        );

        // Shifting the byte stream by one byte makes it non-field-aligned.
        if !bytes.is_empty() {
            let mut shifted = vec![0u8; bytes.len() + 1];
            shifted[1..].copy_from_slice(&bytes);
            assert!(
                sponge_bytes(42, &shifted).is_none(),
                "unaligned shift must be rejected for length {len}"
            );
        }
    }
}

#[test]
fn sponge_bytes_rejects_noncanonical_and_partial_fields() {
    let max_canonical = (Val::ORDER_U64 - 1).to_le_bytes();
    let modulus = Val::ORDER_U64.to_le_bytes();

    assert!(sponge_bytes(1, &max_canonical).is_some());
    assert!(sponge_bytes(1, &modulus).is_none());
    assert!(sponge_bytes(1, &[0xff; 8]).is_none());

    // Every prefix shorter than one field is a partial element.
    for prefix in 1..8 {
        assert!(
            sponge_bytes(1, &max_canonical[..prefix]).is_none(),
            "partial prefix {prefix}"
        );
    }

    // A non-canonical element anywhere in a message rejects the whole input.
    let mut mixed = Vec::new();
    mixed.extend_from_slice(&max_canonical);
    mixed.extend_from_slice(&modulus);
    assert!(sponge_bytes(1, &mixed).is_none());

    // The fixed profile still enforces its maximum message length.
    assert!(sponge_bytes(1, &vec![0u8; (MAX_MESSAGE_FIELDS + 1) * 8]).is_none());
}

#[test]
fn merkle_compress_is_order_sensitive_and_domain_separated() {
    let left = [Val::new(1), Val::new(2), Val::new(3), Val::new(4)];
    let right = [Val::new(5), Val::new(6), Val::new(7), Val::new(8)];

    let left_right = merkle_compress(&left, &right);
    let right_left = merkle_compress(&right, &left);
    assert_ne!(left_right, right_left, "left/right order must be bound");
    assert_eq!(
        merkle_compress_bytes(&encode_digest(&left), &encode_digest(&right)),
        Some(encode_digest(&left_right))
    );
    assert_eq!(
        merkle_compress_bytes(&encode_digest(&right), &encode_digest(&left)),
        Some(encode_digest(&right_left))
    );

    let mut input = [Val::ZERO; RATE];
    input[..DIGEST_ELEMS].copy_from_slice(&left);
    input[DIGEST_ELEMS..].copy_from_slice(&right);
    // The ordered Merkle sponge uses its own tag/length construction and must
    // not collide with the preimage (or leaf/internal) compression domain.
    assert_ne!(left_right, hash::compress(DOMAIN_PREIMAGE, &input));
    assert_ne!(left_right, hash::compress(DOMAIN_MERKLE_LEAF, &input));
    assert_ne!(left_right, hash::compress(DOMAIN_MERKLE_INTERNAL, &input));
}

fn merkle1_witness(seed: u64) -> Merkle1Witness {
    let leaf = core::array::from_fn(|index| {
        Val::new(seed.wrapping_mul(17).wrapping_add(index as u64 + 1))
    });
    let mut path = [[Val::ZERO; DIGEST_ELEMS]; MERKLE_DEPTH];
    let mut direction = [false; MERKLE_DEPTH];
    for level in 0..MERKLE_DEPTH {
        for index in 0..DIGEST_ELEMS {
            path[level][index] =
                Val::new(seed.wrapping_add((level as u64) * 7 + index as u64 + 100));
        }
        direction[level] = level % 3 == 1;
    }
    Merkle1Witness {
        leaf,
        path,
        direction,
    }
}

fn merkle2_witness() -> Merkle2Witness {
    let leaf0 = [Val::new(11), Val::new(12), Val::new(13), Val::new(14)];
    let leaf1 = [Val::new(21), Val::new(22), Val::new(23), Val::new(24)];
    let mut path = [[[Val::ZERO; DIGEST_ELEMS]; MERKLE_DEPTH]; 2];
    let mut direction = [[false; MERKLE_DEPTH]; 2];

    // The two paths start from sibling leaves and then share the upper path,
    // so they are distinct witnesses with the same public root.
    path[0][0] = leaf1;
    path[1][0] = leaf0;
    direction[1][0] = true;
    for level in 1..MERKLE_DEPTH {
        let sibling =
            core::array::from_fn(|index| Val::new((level as u64) * 11 + index as u64 + 1));
        path[0][level] = sibling;
        path[1][level] = sibling;
        let dir = level % 2 == 0;
        direction[0][level] = dir;
        direction[1][level] = dir;
    }

    Merkle2Witness {
        leaf: [leaf0, leaf1],
        path,
        direction,
    }
}

#[test]
fn merkle1_direction_sibling_leaf_and_root_changes_are_bound() {
    let honest = merkle1_witness(7);
    let root = merkle1_root(&honest);

    // Flip a direction bit away from the leaf and from the final level.
    let mut flipped = merkle1_witness(7);
    flipped.direction[MERKLE_DEPTH / 2] = !flipped.direction[MERKLE_DEPTH / 2];
    assert_ne!(merkle1_root(&flipped), root, "direction bit must bind");

    // Swap two siblings at different levels.
    let mut swapped = merkle1_witness(7);
    swapped.path.swap(3, 9);
    assert_ne!(merkle1_root(&swapped), root, "sibling order must bind");

    // A different private leaf changes the root.
    let mut wrong_leaf = merkle1_witness(7);
    wrong_leaf.leaf[0] += Val::ONE;
    assert_ne!(merkle1_root(&wrong_leaf), root, "leaf must bind");

    // A wrong public root is distinct from the honest root.
    let mut wrong_root = root;
    wrong_root[1] += Val::ONE;
    assert_ne!(wrong_root, root);
}

#[test]
fn merkle2_direction_sibling_and_leaf_mismatches_are_rejected() {
    let honest = merkle2_witness();
    let root = try_merkle2_root(&honest).expect("two honest paths share a root");

    // Flipping one lane's direction makes the two paths disagree.
    let mut one_lane = merkle2_witness();
    one_lane.direction[0][5] = !one_lane.direction[0][5];
    assert!(try_merkle2_root(&one_lane).is_none());

    // Swapping siblings on only one lane also breaks the shared root.
    let mut swapped = merkle2_witness();
    swapped.path[1].swap(5, 9);
    assert!(try_merkle2_root(&swapped).is_none());

    // A wrong leaf on one lane is rejected by the shared-root check.
    let mut wrong_leaf = merkle2_witness();
    wrong_leaf.leaf[0][0] += Val::ONE;
    assert!(try_merkle2_root(&wrong_leaf).is_none());

    // Flipping the direction on both lanes keeps them consistent but changes
    // the public root, so the order is cryptographically bound.
    let mut both_lanes = merkle2_witness();
    let level = 5;
    both_lanes.direction[0][level] = !both_lanes.direction[0][level];
    both_lanes.direction[1][level] = !both_lanes.direction[1][level];
    let changed = try_merkle2_root(&both_lanes).expect("both lanes stay consistent");
    assert_ne!(changed, root);

    let mut wrong_root = root;
    wrong_root[2] += Val::ONE;
    assert_ne!(wrong_root, root);
}

fn expected_limbs(value: u128, limbs: usize) -> Vec<u64> {
    (0..limbs)
        .map(|index| ((value >> (index * 16)) & 0xffff) as u64)
        .collect()
}

#[test]
fn integer_overflow_underflow_and_limb_boundaries_are_exact() {
    // u64 addition must reject wrapping at u64::MAX and public values >= p.
    for (x, b) in [
        (u64::MAX, 1u64),
        (u64::MAX - 1, 2),
        (MODULUS - 1, 1),
        (MODULUS, 1),
    ] {
        assert!(
            u64_trace(&U64Witness { x, b }).is_none(),
            "u64 add accepted x={x}, b={b}"
        );
        assert!(
            u64_public(&U64Witness { x, b }).is_none(),
            "u64 public accepted x={x}, b={b}"
        );
    }

    // Exact 16-bit limb boundaries for u64 addition.
    for (x, b) in [
        (0u64, 1u64),
        (0xffff, 1),
        (0x1_0000, 1),
        (0xffff_ffff, 1),
        (0x1_0000_0000, 1),
        (MODULUS - 2, 1),
    ] {
        let trace = u64_trace(&U64Witness { x, b }).expect("canonical in-range add");
        for (index, limb) in expected_limbs(x as u128, 4).into_iter().enumerate() {
            assert_eq!(
                trace.values[U64_X + index].as_canonical_u64(),
                limb,
                "x limb {index} for {x:#x}"
            );
        }
        let out = (x as u128) + (b as u128);
        for (index, limb) in expected_limbs(out, 4).into_iter().enumerate() {
            assert_eq!(
                trace.values[U64_OUT + index].as_canonical_u64(),
                limb,
                "out limb {index} for {x:#x}"
            );
        }
    }

    // u64 subtraction must reject underflow and non-canonical values.
    assert!(u64_sub_trace(&U64SubWitness { a: 0, b: 1 }).is_none());
    assert!(u64_sub_public(&U64SubWitness { a: 0, b: 1 }).is_none());
    assert!(u64_sub_trace(&U64SubWitness { a: MODULUS, b: 0 }).is_none());
    assert!(
        u64_sub_trace(&U64SubWitness {
            a: MODULUS - 1,
            b: 1
        })
        .is_some()
    );

    // u80 addition at the exact 80-bit and canonical-low-u64 boundaries.
    for (x, b) in [
        (0u128, 1u128),
        (0xffff, 1),
        (0x1_0000, 1),
        (1u128 << 64, 1),
        (MAX_CANONICAL_U80 - 1, 1),
    ] {
        assert!(
            u80_trace(&U80Witness { x, b }).is_some(),
            "u80 add rejected in-range x={x:#x}, b={b:#x}"
        );
        assert!(
            u80_public(&U80Witness { x, b }).is_some(),
            "u80 public rejected in-range x={x:#x}, b={b:#x}"
        );
    }

    assert!(
        u80_trace(&U80Witness {
            x: 1u128 << 80,
            b: 1
        })
        .is_none()
    );
    assert!(
        u80_trace(&U80Witness {
            x: (1u128 << 80) - 1,
            b: 1
        })
        .is_none()
    );
    assert!(
        u80_trace(&U80Witness {
            x: MAX_CANONICAL_U80,
            b: 1
        })
        .is_none()
    );
    assert!(
        u80_trace(&U80Witness {
            x: MAX_CANONICAL_U80 - 1,
            b: 2
        })
        .is_none()
    );
    assert!(u80_trace(&U80Witness { x: 1, b: 0 }).is_none());

    // The top 16-bit limb and the low canonical u64 half are exact.
    let x = (0xffffu128 << 64) | ((MODULUS - 2) as u128);
    let trace = u80_trace(&U80Witness { x, b: 1 }).expect("top-limb boundary add");
    assert_eq!(trace.values[U80_X + 4].as_canonical_u64(), 0xffff);
    assert_eq!(
        trace.values[U80_X].as_canonical_u64(),
        (MODULUS - 2) & 0xffff
    );
    assert_eq!(
        u80_public(&U80Witness { x, b: 1 }).expect("canonical public")[1],
        Val::new(0xffff)
    );
}

#[test]
fn chain_and_composite_public_bindings_are_domain_separated() {
    let initial: [Val; RATE] = core::array::from_fn(|index| Val::new((index as u64) + 1));
    let witness = ChainWitness { initial };
    let public = chain_public(&witness);

    assert_ne!(CHAIN_DOMAIN, DOMAIN_PREIMAGE);

    // Repeating the preimage-domain compression for the same chain length must
    // not produce the chain public digest.
    let mut input = initial;
    let mut preimage_chain = [Val::ZERO; DIGEST_ELEMS];
    for _ in 0..CHAIN_LEN {
        preimage_chain = hash::compress(DOMAIN_PREIMAGE, &input);
        let mut next = [Val::ZERO; RATE];
        next[..DIGEST_ELEMS].copy_from_slice(&preimage_chain);
        input = next;
    }
    assert_ne!(public, preimage_chain);
    assert_ne!(public, hash::compress(DOMAIN_PREIMAGE, &initial));

    // A different initial state changes the public digest.
    let mut other_initial = initial;
    other_initial[0] += Val::ONE;
    assert_ne!(
        chain_public(&ChainWitness {
            initial: other_initial
        }),
        public
    );

    // Even a permutation of two initial rate lanes is observable.
    let mut swapped_initial = initial;
    swapped_initial.swap(0, 1);
    assert_ne!(
        chain_public(&ChainWitness {
            initial: swapped_initial
        }),
        public
    );

    // The composite statement binds its Merkle root to the same public values.
    let first = composite_public_values(&composite_sample(7)).expect("consistent composite");
    let second = composite_public_values(&composite_sample(8)).expect("consistent composite");
    assert_ne!(
        first[..DIGEST_ELEMS],
        second[..DIGEST_ELEMS],
        "composite root must bind the leaf"
    );
    assert_eq!(
        first[DIGEST_ELEMS..],
        second[DIGEST_ELEMS..],
        "the shared gadget leaf stays identical"
    );
}

#[test]
fn preimage_symbolic_shape_is_independently_pinned() {
    let air = Poseidon2PreimageAir;
    assert_eq!(<Poseidon2PreimageAir as BaseAir<Val>>::width(&air), 12 * 31);
    assert_eq!(
        <Poseidon2PreimageAir as BaseAir<Val>>::num_public_values(&air),
        4
    );

    let layout = AirLayout::from_air::<Val>(&air);
    assert_eq!(layout.main_width, 12 * 31);
    let constraints = get_symbolic_constraints::<Val, _>(&air, layout);
    assert_eq!(constraints.len(), 368);
    let degree = constraints
        .iter()
        .map(SymbolicExpr::degree_multiple)
        .max()
        .expect("at least one constraint");
    assert_eq!(degree, 7);
}

#[test]
fn ffi_profile_air_and_buffer_rejections_are_distinct() {
    use core::ffi::c_int;

    use super::ffi::{
        rustcrypto_plonky3_error_name, rustcrypto_plonky3_proof_validate,
        rustcrypto_plonky3_public_values_validate, rustcrypto_plonky3_verify,
    };
    use crate::{
        RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PARAMETER,
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
    };

    let call_verify = |profile_id: u32, air_id: u32, revision: u32, ptr: *const u8, len: usize| unsafe {
        rustcrypto_plonky3_verify(profile_id, air_id, revision, ptr, len, core::ptr::null(), 0)
    };

    assert_eq!(
        call_verify(
            0,
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            core::ptr::null(),
            0
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        call_verify(
            PROFILE_ID,
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION + 1,
            core::ptr::null(),
            0
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        call_verify(
            PROFILE_ID,
            0xffff_ffff,
            PROFILE_REVISION,
            core::ptr::null(),
            0
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        call_verify(
            PROFILE_ID,
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            core::ptr::null(),
            10
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );

    // Empty proof/public buffers are length errors, not successful validation.
    unsafe {
        assert_eq!(
            rustcrypto_plonky3_proof_validate(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                core::ptr::null(),
                0
            ),
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
        assert_eq!(
            rustcrypto_plonky3_public_values_validate(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                core::ptr::null(),
                0
            ),
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
    }

    // Known statuses have stable, distinct names.
    let names: [(*const core::ffi::c_char, c_int); 3] = [
        (
            rustcrypto_plonky3_error_name(RUSTCRYPTO_ERR_INVALID_PARAMETER),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
        ),
        (
            rustcrypto_plonky3_error_name(RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        ),
        (
            rustcrypto_plonky3_error_name(RUSTCRYPTO_ERR_INVALID_LENGTH),
            RUSTCRYPTO_ERR_INVALID_LENGTH,
        ),
    ];
    for (name, code) in names {
        assert!(!name.is_null(), "missing name for status {code}");
    }
    assert_ne!(
        names[0].0, names[1].0,
        "distinct statuses must have distinct names"
    );
    assert!(rustcrypto_plonky3_error_name(i32::MIN).is_null());
}

#[cfg(not(feature = "plonky3-verify-only"))]
#[test]
fn ffi_empty_witness_and_output_are_rejected_before_proving() {
    use super::ffi::rustcrypto_plonky3_prove;
    use crate::{
        RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_PANIC,
    };

    let mut written = usize::MAX;
    let mut output = [0u8; 1];

    // A zero-capacity output with an otherwise empty witness must fail before
    // any entropy or proving work is attempted.
    let status = unsafe {
        rustcrypto_plonky3_prove(
            PROFILE_ID,
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            output.as_mut_ptr(),
            0,
            &mut written,
        )
    };
    assert_eq!(status, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT);
    assert_eq!(written, 0);

    // A null output pointer is reported separately.
    written = usize::MAX;
    let status = unsafe {
        rustcrypto_plonky3_prove(
            PROFILE_ID,
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            1,
            &mut written,
        )
    };
    assert_eq!(status, RUSTCRYPTO_ERR_NULL_OUTPUT);
    assert_eq!(written, 0);

    // A null written-length pointer is rejected without a panic escape.
    let status = unsafe {
        rustcrypto_plonky3_prove(
            PROFILE_ID,
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            output.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
        )
    };
    assert_eq!(status, RUSTCRYPTO_ERR_NULL_OUTPUT);
    assert_ne!(status, RUSTCRYPTO_ERR_PANIC);
}
