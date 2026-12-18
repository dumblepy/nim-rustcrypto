//! Adversarial boundary tests for the standalone BN254 / field-profile C ABI.
//!
//! These tests live outside the crate so they exercise the same exported
//! symbols a C/Nim consumer links against. No external crate is used: all
//! "random" inputs come from a deterministic LCG so failures reproduce in the
//! default (`full` / `minimal`) and `bn254` builds. The pure field_profile
//! checks always compile; the BN254 field roots require the `bn254` feature.

use core::ffi::c_int;

use rust_crypto_ffi::field_profile::{
    FIELD_PROFILE_BLS12_381_SCALAR, FIELD_PROFILE_BN254_FR_LEGACY, FIELD_PROFILE_GOLDILOCKS,
    FIELD_PROFILE_PASTA_FP, rustcrypto_field_profile_canonical_len,
    rustcrypto_field_profile_validate,
};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_PANIC, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
    RUSTCRYPTO_OK,
};

// The standalone BN254 field roots are defined in a private module, so the
// integration test declares the C symbols a consumer actually links against.
#[cfg(feature = "bn254")]
unsafe extern "C" {
    fn rustcrypto_bn254_field_fr_validate(input: *const u8, input_len: usize) -> c_int;
    fn rustcrypto_bn254_field_profile_id() -> u32;
    fn rustcrypto_bn254_field_codec_version() -> u32;
}

/// BN254 `Fr` modulus in big-endian bytes.
const BN254_FR_MODULUS: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Pasta `Fp` modulus in big-endian bytes.
const PASTA_FP_MODULUS: [u8; 32] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x46, 0x98, 0xfc, 0x09, 0x4c, 0xf9, 0x1b, 0x99, 0x2d, 0x30, 0xed, 0x00, 0x00, 0x00, 0x01,
];

/// BLS12-381 scalar modulus in big-endian bytes.
const BLS12_381_SCALAR_MODULUS: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Goldilocks modulus `2^64 - 2^32 + 1`.
const GOLDILOCKS_P: u64 = 0xffff_ffff_0000_0001;

#[derive(Clone, Copy)]
struct Profile {
    id: u32,
    name: &'static str,
    canonical_len: usize,
}

const ALL_PROFILES: [Profile; 4] = [
    Profile {
        id: FIELD_PROFILE_BN254_FR_LEGACY,
        name: "bn254-fr",
        canonical_len: 32,
    },
    Profile {
        id: FIELD_PROFILE_PASTA_FP,
        name: "pasta-fp",
        canonical_len: 32,
    },
    Profile {
        id: FIELD_PROFILE_BLS12_381_SCALAR,
        name: "bls12-381-scalar",
        canonical_len: 32,
    },
    Profile {
        id: FIELD_PROFILE_GOLDILOCKS,
        name: "goldilocks",
        canonical_len: 8,
    },
];

const BE_PROFILES: [(Profile, [u8; 32]); 3] = [
    (ALL_PROFILES[0], BN254_FR_MODULUS),
    (ALL_PROFILES[1], PASTA_FP_MODULUS),
    (ALL_PROFILES[2], BLS12_381_SCALAR_MODULUS),
];

/// Deterministic linear congruential generator (PCG-style constants).
struct Lcg(u64);

impl Lcg {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let value = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
    }
}

fn sub_one_be(mut value: [u8; 32]) -> [u8; 32] {
    for byte in value.iter_mut().rev() {
        if *byte == 0 {
            *byte = 0xff;
        } else {
            *byte -= 1;
            break;
        }
    }
    value
}

fn add_one_be(mut value: [u8; 32]) -> [u8; 32] {
    for byte in value.iter_mut().rev() {
        if *byte == 0xff {
            *byte = 0;
        } else {
            *byte += 1;
            break;
        }
    }
    value
}

fn field_validate(profile_id: u32, input: &[u8]) -> c_int {
    rustcrypto_field_profile_validate(profile_id, input.as_ptr(), input.len())
}

fn field_validate_ptr(profile_id: u32, input: *const u8, input_len: usize) -> c_int {
    rustcrypto_field_profile_validate(profile_id, input, input_len)
}

#[cfg(feature = "bn254")]
fn bn254_validate(input: &[u8]) -> c_int {
    // SAFETY: `input` is a live slice for the duration of the call and
    // `input.len()` is its exact length. The callee only borrows the bytes and
    // never writes through the pointer.
    unsafe { rustcrypto_bn254_field_fr_validate(input.as_ptr(), input.len()) }
}

#[cfg(feature = "bn254")]
fn bn254_validate_ptr(input: *const u8, input_len: usize) -> c_int {
    // SAFETY: `input` is either a live slice pointer or NULL. The callee checks
    // `input_len` before constructing a slice, and a NULL pointer with the
    // canonical length is rejected before any dereference.
    unsafe { rustcrypto_bn254_field_fr_validate(input, input_len) }
}

/// Independent canonical check used to cross-check the ABI implementation.
fn independent_is_canonical(profile_id: u32, bytes: &[u8]) -> bool {
    match profile_id {
        FIELD_PROFILE_BN254_FR_LEGACY => bytes < BN254_FR_MODULUS.as_slice(),
        FIELD_PROFILE_PASTA_FP => bytes < PASTA_FP_MODULUS.as_slice(),
        FIELD_PROFILE_BLS12_381_SCALAR => bytes < BLS12_381_SCALAR_MODULUS.as_slice(),
        FIELD_PROFILE_GOLDILOCKS => {
            let value = u64::from_le_bytes(bytes.try_into().expect("goldilocks is 8 bytes"));
            value < GOLDILOCKS_P
        }
        other => panic!("unexpected profile id {other}"),
    }
}

#[test]
fn canonical_lengths_are_profile_specific() {
    for (profile_id, expected) in [
        (FIELD_PROFILE_BN254_FR_LEGACY, 32usize),
        (FIELD_PROFILE_PASTA_FP, 32),
        (FIELD_PROFILE_BLS12_381_SCALAR, 32),
        (FIELD_PROFILE_GOLDILOCKS, 8),
        (0, 0),
        (5, 0),
        (99, 0),
        (u32::MAX, 0),
    ] {
        let actual = rustcrypto_field_profile_canonical_len(profile_id);
        assert_eq!(
            actual, expected,
            "profile {profile_id} canonical length should be {expected}, got {actual}"
        );
    }
}

#[test]
fn zero_one_and_p_minus_one_are_accepted() {
    for &(profile, modulus) in &BE_PROFILES {
        let zero = [0u8; 32];
        let mut one = [0u8; 32];
        one[31] = 1;
        let p_minus_one = sub_one_be(modulus);

        for (label, bytes) in [("zero", zero), ("one", one), ("p-1", p_minus_one)] {
            let actual = field_validate(profile.id, &bytes);
            assert_eq!(
                actual,
                RUSTCRYPTO_OK,
                "{} (profile {}) should accept {label} (length {})",
                profile.name,
                profile.id,
                bytes.len()
            );
        }
    }

    let zero = 0u64.to_le_bytes();
    let one = 1u64.to_le_bytes();
    let p_minus_one = (GOLDILOCKS_P - 1).to_le_bytes();
    for (label, bytes) in [("zero", zero), ("one", one), ("p-1", p_minus_one)] {
        let actual = field_validate(FIELD_PROFILE_GOLDILOCKS, &bytes);
        assert_eq!(
            actual,
            RUSTCRYPTO_OK,
            "goldilocks (profile {}) should accept {label} in little-endian (length {})",
            FIELD_PROFILE_GOLDILOCKS,
            bytes.len()
        );
    }
}

#[test]
fn modulus_and_above_are_rejected() {
    for &(profile, modulus) in &BE_PROFILES {
        for (label, bytes) in [
            ("p", modulus),
            ("p+1", add_one_be(modulus)),
            ("max", [0xffu8; 32]),
        ] {
            let actual = field_validate(profile.id, &bytes);
            assert_eq!(
                actual,
                RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
                "{} (profile {}) should reject {label} (length {})",
                profile.name,
                profile.id,
                bytes.len()
            );
        }
    }

    for (label, value) in [
        ("p", GOLDILOCKS_P),
        ("p+1", GOLDILOCKS_P + 1),
        ("max", u64::MAX),
    ] {
        let bytes = value.to_le_bytes();
        let actual = field_validate(FIELD_PROFILE_GOLDILOCKS, &bytes);
        assert_eq!(
            actual,
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
            "goldilocks (profile {}) should reject {label} in little-endian (length {})",
            FIELD_PROFILE_GOLDILOCKS,
            bytes.len()
        );
    }
}

#[test]
fn non_canonical_lengths_are_rejected() {
    let zeros = [0u8; 64];
    for &profile in &ALL_PROFILES {
        for length in [0usize, 1, 7, 8, 9, 31, 32, 33, 64] {
            let bytes = &zeros[..length];
            let actual = field_validate(profile.id, bytes);
            if length == profile.canonical_len {
                assert_eq!(
                    actual, RUSTCRYPTO_OK,
                    "{} (profile {}) length {length} is canonical and all-zero",
                    profile.name, profile.id
                );
            } else {
                assert_eq!(
                    actual, RUSTCRYPTO_ERR_INVALID_LENGTH,
                    "{} (profile {}) length {length} is not the canonical length {}",
                    profile.name, profile.id, profile.canonical_len
                );
            }
        }
    }
}

#[test]
fn null_pointer_and_unknown_profile_semantics() {
    for &profile in &ALL_PROFILES {
        let null_zero = field_validate_ptr(profile.id, core::ptr::null(), 0);
        assert_eq!(
            null_zero, RUSTCRYPTO_ERR_INVALID_LENGTH,
            "{} (profile {}) NULL pointer with length 0 must be INVALID_LENGTH",
            profile.name, profile.id
        );

        let null_data = field_validate_ptr(profile.id, core::ptr::null(), profile.canonical_len);
        assert_eq!(
            null_data, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
            "{} (profile {}) NULL pointer with canonical length {} must be NULL_INPUT_WITH_DATA",
            profile.name, profile.id, profile.canonical_len
        );
    }

    for profile_id in [0u32, 5, 99, u32::MAX] {
        for length in [0usize, 32, usize::MAX] {
            let status = field_validate_ptr(profile_id, core::ptr::null(), length);
            assert_eq!(
                status, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
                "unknown profile {profile_id} must be UNSUPPORTED_PROFILE even for NULL length {length}"
            );
        }
    }
}

#[test]
fn random_bytes_match_independent_canonical_check() {
    for &profile in &ALL_PROFILES {
        let mut lcg = Lcg::new(0x9e37_79b9_7f4a_7c15 ^ u64::from(profile.id));
        let mut bytes = vec![0u8; profile.canonical_len];

        for sample in 0..10_000usize {
            lcg.fill(&mut bytes);
            let expected = if independent_is_canonical(profile.id, &bytes) {
                RUSTCRYPTO_OK
            } else {
                RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
            };
            let actual = field_validate(profile.id, &bytes);
            assert_eq!(
                actual,
                expected,
                "{} (profile {}) random sample {sample} length {} bytes {:02x?}",
                profile.name,
                profile.id,
                bytes.len(),
                bytes
            );
        }
    }
}

#[cfg(feature = "bn254")]
#[test]
fn bn254_field_root_agrees_with_profile_one() {
    let mut one = [0u8; 32];
    one[31] = 1;
    let boundaries = [
        [0u8; 32],
        one,
        sub_one_be(BN254_FR_MODULUS),
        BN254_FR_MODULUS,
        add_one_be(BN254_FR_MODULUS),
        [0xffu8; 32],
    ];

    for (index, bytes) in boundaries.iter().enumerate() {
        let bn254_status = bn254_validate(bytes);
        let profile_status = field_validate(FIELD_PROFILE_BN254_FR_LEGACY, bytes);
        assert_eq!(
            bn254_status,
            profile_status,
            "profile {} boundary {index} length {} must agree between field-only and profile roots",
            FIELD_PROFILE_BN254_FR_LEGACY,
            bytes.len()
        );
    }

    let mut lcg = Lcg::new(0x0123_4567_89ab_cdef);
    let mut bytes = [0u8; 32];
    for sample in 0..2_000usize {
        lcg.fill(&mut bytes);
        let bn254_status = bn254_validate(&bytes);
        let profile_status = field_validate(FIELD_PROFILE_BN254_FR_LEGACY, &bytes);
        assert_eq!(
            bn254_status, profile_status,
            "profile {} random sample {sample} length 32 must agree between field-only and profile roots",
            FIELD_PROFILE_BN254_FR_LEGACY
        );
    }

    let zeros = [0u8; 64];
    for length in [0usize, 1, 7, 8, 9, 31, 33, 64] {
        let wrong_length = &zeros[..length];
        let bn254_status = bn254_validate(wrong_length);
        let profile_status = field_validate(FIELD_PROFILE_BN254_FR_LEGACY, wrong_length);
        assert_eq!(
            bn254_status, RUSTCRYPTO_ERR_INVALID_LENGTH,
            "profile {} length {length} must be INVALID_LENGTH",
            FIELD_PROFILE_BN254_FR_LEGACY
        );
        assert_eq!(
            bn254_status, profile_status,
            "profile {} length {length} must agree between field-only and profile roots",
            FIELD_PROFILE_BN254_FR_LEGACY
        );
    }

    for length in [0usize, 1, 7, 8, 9, 31, 33, 64, usize::MAX] {
        let bn254_status = bn254_validate_ptr(core::ptr::null(), length);
        let profile_status =
            field_validate_ptr(FIELD_PROFILE_BN254_FR_LEGACY, core::ptr::null(), length);
        assert_eq!(
            bn254_status, profile_status,
            "profile {} NULL length {length} must agree between field-only and profile roots",
            FIELD_PROFILE_BN254_FR_LEGACY
        );
    }

    assert_eq!(
        bn254_validate_ptr(core::ptr::null(), 32),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        "profile {} NULL canonical length must be NULL_INPUT_WITH_DATA",
        FIELD_PROFILE_BN254_FR_LEGACY
    );
    assert_eq!(
        field_validate_ptr(FIELD_PROFILE_BN254_FR_LEGACY, core::ptr::null(), 32),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        "profile {} NULL canonical length must be NULL_INPUT_WITH_DATA",
        FIELD_PROFILE_BN254_FR_LEGACY
    );
    assert_eq!(
        bn254_validate_ptr(core::ptr::null(), 0),
        RUSTCRYPTO_ERR_INVALID_LENGTH,
        "profile {} NULL zero length must be INVALID_LENGTH",
        FIELD_PROFILE_BN254_FR_LEGACY
    );
}

#[cfg(feature = "bn254")]
#[test]
fn bn254_field_profile_and_codec_ids_are_stable() {
    // SAFETY: both roots take no pointers and only return compile-time
    // constants, so they cannot read caller memory.
    let (profile_id, codec_version) = unsafe {
        (
            rustcrypto_bn254_field_profile_id(),
            rustcrypto_bn254_field_codec_version(),
        )
    };
    assert_eq!(
        profile_id, 1,
        "BN254 field profile id must be 1, got {profile_id}"
    );
    assert_eq!(
        codec_version, 1,
        "BN254 field codec version must be 1, got {codec_version}"
    );
}

#[test]
fn extreme_null_lengths_do_not_panic() {
    let extreme_lengths = [usize::MAX, isize::MAX as usize];

    for &profile in &ALL_PROFILES {
        for &length in &extreme_lengths {
            let status = field_validate_ptr(profile.id, core::ptr::null(), length);
            assert_ne!(
                status, RUSTCRYPTO_ERR_PANIC,
                "{} (profile {}) NULL length {length} leaked a panic",
                profile.name, profile.id
            );
            assert!(
                matches!(
                    status,
                    RUSTCRYPTO_ERR_INVALID_LENGTH | RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
                ),
                "{} (profile {}) NULL length {length} must be INVALID_LENGTH or NULL_INPUT_WITH_DATA, got {status}",
                profile.name,
                profile.id
            );
        }
    }

    for &length in &extreme_lengths {
        let status = field_validate_ptr(
            FIELD_PROFILE_BN254_FR_LEGACY,
            core::ptr::null(),
            length,
        );
        assert_ne!(
            status, RUSTCRYPTO_ERR_PANIC,
            "profile {} NULL length {length} leaked a panic",
            FIELD_PROFILE_BN254_FR_LEGACY
        );
        assert!(
            matches!(
                status,
                RUSTCRYPTO_ERR_INVALID_LENGTH | RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
            ),
            "profile {} NULL length {length} must be INVALID_LENGTH or NULL_INPUT_WITH_DATA, got {status}",
            FIELD_PROFILE_BN254_FR_LEGACY
        );
    }
}

#[cfg(feature = "bn254")]
#[test]
fn bn254_extreme_null_lengths_do_not_panic() {
    let extreme_lengths = [usize::MAX, isize::MAX as usize];

    for &length in &extreme_lengths {
        let status = bn254_validate_ptr(core::ptr::null(), length);
        assert_ne!(
            status, RUSTCRYPTO_ERR_PANIC,
            "profile {} NULL length {length} leaked a panic",
            FIELD_PROFILE_BN254_FR_LEGACY
        );
        assert!(
            matches!(
                status,
                RUSTCRYPTO_ERR_INVALID_LENGTH | RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
            ),
            "profile {} NULL length {length} must be INVALID_LENGTH or NULL_INPUT_WITH_DATA, got {status}",
            FIELD_PROFILE_BN254_FR_LEGACY
        );
    }
}
