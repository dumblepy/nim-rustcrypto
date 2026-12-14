//! R09: negative PK-decode tests for the v2 `RCG16B2K` checked decode.
//!
//! These tests drive the C ABI `prepare` entry so the decode, the R05 memory
//! reservation and the handle registry are exercised together. They add
//! malformed keys that the existing FFI suite does not cover:
//!
//! * non-canonical field encodings in a G1 query and a G2 query,
//! * an on-curve but non-subgroup G1 query point (caught by the deferred
//!   batch check, not by deserialization),
//! * an on-curve, canonical, non-infinity but **non-subgroup** G2 point in a
//!   `b_g2_query` slot and in the `beta_g2`/`gamma_g2`/`delta_g2` VK slots
//!   (also caught by the deferred G2 batch check). The fixed fixture is
//!   independently asserted with arkworks (`is_on_curve` true, subgroup false,
//!   canonical, checked decode rejected) and has a documented derivation,
//! * the point at infinity in verifying-key slots (rejected with the legacy
//!   `INVALID_CIRCUIT_DATA` status) versus a query slot (accepted, because
//!   query points at infinity are valid for the decode),
//! * a verifying-key IC count that does not match `public_count + 1`,
//! * a truncated envelope and a wrong circuit digest.
//!
//! Every failure must leave `prepared_memory_bytes()`, the handle count and the
//! charged envelope bytes at zero: `prepare` reserves the R05 budget *before*
//! decoding, so any early return has to roll it back.
//!
//! The registry is process-global inside this integration-test binary, so each
//! test serializes itself and starts from `prepared_clear`.

#![cfg(feature = "groth16-bls12381-prover")]

use ark_bls12_381::{Fq, Fq2, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::PrimeField;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Valid};
use rust_crypto_ffi::groth16_bls12381_prover::{
    estimate_prepared_memory, prepared_memory_bytes, rustcrypto_groth16_bls12381_prepare,
    rustcrypto_groth16_bls12381_prepared_bytes, rustcrypto_groth16_bls12381_prepared_clear,
    rustcrypto_groth16_bls12381_prepared_count, rustcrypto_groth16_bls12381_prepared_release,
    rustcrypto_groth16_bls12381_setup, PreparedMemoryEstimate,
};
use rust_crypto_ffi::groth16_bls12381::VK_MAX_LEN;
use rust_crypto_ffi::groth16_circuit::{Circuit, MAX_KEY_BYTES};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};
use std::sync::{Mutex, MutexGuard, OnceLock};

unsafe extern "C" fn test_random(output: *mut u8, length: usize) -> i32 {
    if output.is_null() || length != 32 {
        return 1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping([0x5au8; 32].as_ptr(), output, 32);
    }
    0
}

fn square_circuit() -> Circuit {
    let mut circuit = Circuit::new(1, 1).unwrap();
    let secret = circuit.private(0).unwrap();
    let square = circuit.mul(secret, secret).unwrap();
    circuit.equal(square, circuit.public(0).unwrap()).unwrap();
    circuit
}

struct Fixture {
    circuit: Circuit,
    circuit_bytes: Vec<u8>,
    key: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let circuit = square_circuit();
        let circuit_bytes = circuit.to_bytes();

        let mut key = vec![0u8; MAX_KEY_BYTES];
        let mut vk = vec![0u8; VK_MAX_LEN];
        let mut key_len = 0usize;
        let mut vk_len = 0usize;
        assert_eq!(
            rustcrypto_groth16_bls12381_setup(
                circuit_bytes.as_ptr(),
                circuit_bytes.len(),
                Some(test_random),
                key.as_mut_ptr(),
                key.len(),
                &mut key_len,
                vk.as_mut_ptr(),
                vk.len(),
                &mut vk_len,
            ),
            RUSTCRYPTO_OK
        );
        key.truncate(key_len);
        assert!(vk_len <= vk.len());

        Fixture {
            circuit,
            circuit_bytes,
            key,
        }
    })
}

static PK_DECODE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn decode_guard() -> MutexGuard<'static, ()> {
    let guard = PK_DECODE_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    assert_eq!(prepared_memory_bytes(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
    guard
}

fn prepare_c_abi(circuit: &[u8], key: &[u8]) -> (i32, u64) {
    let mut handle = 0u64;
    let status = rustcrypto_groth16_bls12381_prepare(
        circuit.as_ptr(),
        circuit.len(),
        key.as_ptr(),
        key.len(),
        &mut handle,
    );
    (status, handle)
}

fn assert_failed_without_leak(circuit: &[u8], key: &[u8], expected: i32) {
    let (status, handle) = prepare_c_abi(circuit, key);
    assert_eq!(status, expected, "unexpected PK decode status");
    assert_eq!(handle, 0, "a failed prepare must not write a handle");
    assert_eq!(prepared_memory_bytes(), 0, "reservation leaked");
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
}

fn u32_at(bytes: &[u8], offset: usize) -> usize {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
}

/// Offsets of the fields this test mutates inside a canonical `RCG16B2K`.
struct Layout {
    beta_g2: usize,
    gamma_g2: usize,
    delta_g2: usize,
    ic_count_field: usize,
    ic_points: usize,
    ic_count: usize,
    a_query_points: usize,
    b_g2_query_points: usize,
}

fn layout(key: &[u8]) -> Layout {
    let circuit_len = u32_at(key, 52);
    let vk_offset = 56 + circuit_len;
    // alpha_g1 (48) then beta_g2 (96); gamma_g2 follows beta_g2.
    let beta_g2 = vk_offset + 48;
    let gamma_g2 = beta_g2 + 96;
    let delta_g2 = gamma_g2 + 96;
    let ic_count_field = delta_g2 + 96;
    let ic_count = u32_at(key, ic_count_field);
    let ic_points = ic_count_field + 4;
    let mut offset = ic_points + ic_count * 48;
    offset += 48; // beta_g1
    offset += 48; // delta_g1

    let a_query_count = u32_at(key, offset);
    let a_query_points = offset + 4;
    offset = a_query_points + a_query_count * 48;

    let b_g1_count = u32_at(key, offset);
    offset += 4 + b_g1_count * 48;

    let b_g2_count = u32_at(key, offset);
    let b_g2_query_points = offset + 4;
    assert!(b_g2_count > 0);

    Layout {
        beta_g2,
        gamma_g2,
        delta_g2,
        ic_count_field,
        ic_points,
        ic_count,
        a_query_points,
        b_g2_query_points,
    }
}

/// Canonical 48-byte big-endian encoding of `p` (the BLS12-381 Fq modulus).
///
/// `p` is not a canonical field element (`x < p` is required), so a compressed
/// point carrying it must fail during deserialization even in unchecked mode.
fn fq_modulus_bytes() -> [u8; 48] {
    let modulus = <Fq as PrimeField>::MODULUS;
    let mut out = [0u8; 48];
    for (index, limb) in modulus.0.iter().rev().enumerate() {
        out[index * 8..(index + 1) * 8].copy_from_slice(&limb.to_be_bytes());
    }
    // The top bits are the compression flags; p is only 381 bits so they stay 0.
    assert_eq!(out[0] & 0xc0, 0);
    out
}

/// Finds a compressed G1 encoding that deserializes to an on-curve point which
/// is **not** in the prime-order subgroup.
///
/// ark-bls12-381 uses its own compressed layout: the three flags live in the
/// most significant bits of the **first** byte and the compression bit is
/// mandatory. The x-coordinate is the 48-byte big-endian integer with the top
/// three bits masked off.
fn non_subgroup_g1_bytes() -> [u8; 48] {
    for candidate in 1u64..10_000 {
        let mut bytes = [0u8; 48];
        bytes[0] = 0x80; // Compression flag, positive y, not infinity.
        bytes[40..].copy_from_slice(&candidate.to_be_bytes());
        let mut reader = bytes.as_slice();
        if let Ok(point) = G1Affine::deserialize_compressed_unchecked(&mut reader) {
            if !point.is_in_correct_subgroup_assuming_on_curve() {
                return bytes;
            }
        }
    }
    panic!("no non-subgroup G1 point found");
}

fn infinity_g1_bytes() -> [u8; 48] {
    let mut bytes = [0u8; 48];
    G1Affine::identity()
        .serialize_compressed(&mut bytes[..])
        .unwrap();
    bytes
}

fn infinity_g2_bytes() -> [u8; 96] {
    let mut bytes = [0u8; 96];
    G2Affine::identity()
        .serialize_compressed(&mut bytes[..])
        .unwrap();
    bytes
}

/// Compressed encoding of the non-canonical x-coordinate `p` (the modulus).
///
/// `p` itself is encoded in the same big-endian bytes as a canonical element;
/// only the mandatory compression flag in the first byte differs. Since `p`'s
/// top byte is below `0x20`, setting the flag does not disturb the value after
/// the reader masks the top three bits.
fn non_canonical_fq_bytes() -> [u8; 48] {
    let mut bytes = fq_modulus_bytes();
    bytes[0] |= 0x80;
    bytes
}

/// Deterministic arkworks-only derivation of the G2 non-subgroup fixture.
///
/// Rule (documented in `docs/engineering/s10c-g2-decode.md`): take the smallest
/// `c >= 1` such that `x = (c0 = c, c1 = 0)` lifts to a curve point with the
/// non-lexicographically-largest `y`. `Fq2::new(c0, c1)` matches the ordering
/// used by `ark-bls12-381`'s `read_g2_compressed`. The point is then required to
/// be non-infinity and outside the prime-order subgroup; on-curve holds by
/// construction of `get_point_from_x_unchecked`.
fn derived_non_subgroup_g2() -> G2Affine {
    for candidate in 1u64..4096 {
        let x = Fq2::new(Fq::from(candidate), Fq::from(0u64));
        if let Some(point) = G2Affine::get_point_from_x_unchecked(x, false) {
            if !point.is_zero() && !point.is_in_correct_subgroup_assuming_on_curve() {
                return point;
            }
        }
    }
    panic!("no G2 non-subgroup point found in the documented search space");
}

/// Fixed compressed encoding of the G2 point derived by
/// [`derived_non_subgroup_g2`]. Regenerate only with the documented rule.
const NON_SUBGROUP_G2_HEX: &str =
    "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002";

fn hex_96(hex: &str) -> [u8; 96] {
    assert_eq!(hex.len(), 192, "G2 fixture hex must be 96 bytes");
    let mut out = [0u8; 96];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
            .expect("G2 fixture hex must be valid");
    }
    out
}

/// Independent assertions on the fixed G2 fixture.
///
/// The fixture must be canonical, on-curve, non-infinity and outside the
/// prime-order subgroup. Checked deserialization must fail while unchecked
/// deserialization succeeds, which isolates the rejection to the subgroup
/// check. The fixed bytes must also match the documented derivation, so the
/// fixture is reproducible with arkworks alone.
fn non_subgroup_g2_bytes() -> [u8; 96] {
    let bytes = hex_96(NON_SUBGROUP_G2_HEX);
    assert_eq!(bytes[0] & 0xc0, 0x80, "compressed, non-infinity flags");

    let mut reader = bytes.as_slice();
    let point = G2Affine::deserialize_compressed_unchecked(&mut reader)
        .expect("the fixed G2 fixture must decode unchecked");
    assert!(reader.is_empty(), "the fixture must be exactly one point");
    assert!(point.is_on_curve(), "the fixture must be on-curve");
    assert!(!point.is_zero(), "the fixture must not be infinity");
    assert!(
        !point.is_in_correct_subgroup_assuming_on_curve(),
        "the fixture must be outside the prime-order subgroup"
    );

    // The checked decode accepts every step of the unchecked decode and then
    // additionally enforces the subgroup check, so it must reject this point.
    let mut checked = bytes.as_slice();
    assert!(
        G2Affine::deserialize_compressed(&mut checked).is_err(),
        "checked decode must reject a non-subgroup G2 point"
    );

    // Same call the PK `Reader::finish` makes: it must fail for the fixture and
    // pass for a subgroup point.
    assert!(
        G2Affine::batch_check([point].iter()).is_err(),
        "G2 batch_check must reject the fixture"
    );
    assert!(
        G2Affine::batch_check([G2Affine::generator()].iter()).is_ok(),
        "G2 batch_check must accept the generator"
    );

    let mut round = Vec::new();
    point.serialize_compressed(&mut round).unwrap();
    assert_eq!(round, bytes, "the fixture must be canonically encoded");

    let mut derived = Vec::new();
    derived_non_subgroup_g2()
        .serialize_compressed(&mut derived)
        .unwrap();
    assert_eq!(
        derived, bytes,
        "the fixture must match the documented derivation"
    );
    bytes
}

fn subgroup_g2_bytes() -> [u8; 96] {
    let mut bytes = [0u8; 96];
    G2Affine::generator()
        .serialize_compressed(&mut bytes[..])
        .unwrap();
    bytes
}

fn estimate(fixture: &Fixture) -> PreparedMemoryEstimate {
    estimate_prepared_memory(&fixture.circuit, fixture.key.len())
}

#[test]
fn non_canonical_and_non_subgroup_query_points_are_rejected() {
    let _guard = decode_guard();
    let fixture = fixture();
    let layout = layout(&fixture.key);
    let modulus = non_canonical_fq_bytes();

    // Non-canonical x in a G1 query point: rejected by deserialization.
    let mut non_canonical_g1 = fixture.key.clone();
    non_canonical_g1[layout.a_query_points..layout.a_query_points + 48]
        .copy_from_slice(&modulus);
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &non_canonical_g1,
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    );

    // Non-canonical Fq2 x in a G2 query point: c0 must be canonical.
    let mut non_canonical_g2 = fixture.key.clone();
    non_canonical_g2[layout.b_g2_query_points..layout.b_g2_query_points + 48]
        .copy_from_slice(&modulus);
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &non_canonical_g2,
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    );

    // On-curve but not in the prime-order subgroup: unchecked deserialization
    // accepts it, so only the deferred batch check can reject it.
    let mut non_subgroup = fixture.key.clone();
    non_subgroup[layout.a_query_points..layout.a_query_points + 48]
        .copy_from_slice(&non_subgroup_g1_bytes());
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &non_subgroup,
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    );

    // A valid key still decodes and charges exactly the R05 reservation.
    let reservation = estimate(fixture).reservation_bytes;
    let (status, handle) = prepare_c_abi(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(prepared_memory_bytes(), reservation);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(prepared_memory_bytes(), 0);
}

#[test]
fn infinity_placement_and_wrong_vk_count_are_rejected() {
    let _guard = decode_guard();
    let fixture = fixture();
    let layout = layout(&fixture.key);
    let infinity_g1 = infinity_g1_bytes();

    // Infinity in the VK gamma_abc array: invalid, with the legacy
    // INVALID_CIRCUIT_DATA status (not INVALID_CURVE_POINT).
    let mut infinite_ic = fixture.key.clone();
    infinite_ic[layout.ic_points..layout.ic_points + 48].copy_from_slice(&infinity_g1);
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &infinite_ic,
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
    );

    // Infinity in the VK gamma_g2.
    let mut infinite_gamma_g2 = fixture.key.clone();
    infinite_gamma_g2[layout.gamma_g2..layout.gamma_g2 + 96].copy_from_slice(&infinity_g2_bytes());
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &infinite_gamma_g2,
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
    );

    // An IC count that no longer matches `public_count + 1`. The extra point
    // is a copy of a valid VK point, so this fails the structural count check
    // rather than the infinity or curve check.
    let mut wrong_count = fixture.key.clone();
    let extra = fixture.key[layout.ic_points..layout.ic_points + 48].to_vec();
    let insert_at = layout.ic_points + layout.ic_count * 48;
    wrong_count.splice(insert_at..insert_at, extra);
    wrong_count[layout.ic_count_field..layout.ic_count_field + 4]
        .copy_from_slice(&((layout.ic_count + 1) as u32).to_be_bytes());
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &wrong_count,
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
    );

    // Placement control: infinity is allowed outside the verifying key. A key
    // whose beta_g1 is infinity still passes the checked decode (it is simply
    // unusable for a proof, which is not this decode's contract to reject).
    let mut infinity_query_slot = fixture.key.clone();
    let beta_g1 = layout.ic_points + layout.ic_count * 48;
    infinity_query_slot[beta_g1..beta_g1 + 48].copy_from_slice(&infinity_g1);
    let (status, handle) = prepare_c_abi(&fixture.circuit_bytes, &infinity_query_slot);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(prepared_memory_bytes(), 0);
}

/// G2 subgroup negatives in a query slot and in every VK G2 slot.
///
/// The fixture is canonical, on-curve and non-infinity, so it can only be
/// rejected by the G2 subgroup check in `Reader::finish`. Replacing the same
/// slots with the valid subgroup generator must still decode, which proves the
/// failure is about the point and not about the slot/layout.
#[test]
fn non_subgroup_g2_points_are_rejected_in_query_and_vk_slots() {
    let _guard = decode_guard();
    let fixture = fixture();
    let layout = layout(&fixture.key);
    let non_subgroup = non_subgroup_g2_bytes();
    let subgroup = subgroup_g2_bytes();
    let reservation = estimate(fixture).reservation_bytes;

    let slots = [
        ("b_g2_query", layout.b_g2_query_points),
        ("beta_g2", layout.beta_g2),
        ("gamma_g2", layout.gamma_g2),
        ("delta_g2", layout.delta_g2),
    ];

    for (name, offset) in slots {
        let mut bad = fixture.key.clone();
        bad[offset..offset + 96].copy_from_slice(&non_subgroup);
        let (status, handle) = prepare_c_abi(&fixture.circuit_bytes, &bad);
        assert_eq!(
            status, RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
            "{name}: a non-subgroup G2 point must fail the batch check"
        );
        assert_eq!(handle, 0, "{name}: a failed prepare must not write a handle");
        assert_eq!(prepared_memory_bytes(), 0, "{name}: reservation leaked");
        assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
        assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
    }

    // Positive control for the same slots: a valid subgroup G2 point decodes
    // and charges exactly the R05 reservation, so the slot offset itself is
    // not the reason the non-subgroup fixture fails.
    for (name, offset) in slots {
        let mut good = fixture.key.clone();
        good[offset..offset + 96].copy_from_slice(&subgroup);
        let (status, handle) = prepare_c_abi(&fixture.circuit_bytes, &good);
        assert_eq!(status, RUSTCRYPTO_OK, "{name}: valid G2 point must decode");
        assert_eq!(prepared_memory_bytes(), reservation, "{name}: bad charge");
        assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 1);
        assert_eq!(
            rustcrypto_groth16_bls12381_prepared_bytes(),
            good.len(),
            "{name}: envelope bytes must be charged"
        );
        assert_eq!(
            rustcrypto_groth16_bls12381_prepared_release(handle),
            RUSTCRYPTO_OK
        );
        assert_eq!(prepared_memory_bytes(), 0);
        assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
        assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
    }

    // Infinity placement in the same G2 query slot is allowed: query points at
    // infinity are valid for this decode contract (unlike the VK, above).
    let mut infinity_query = fixture.key.clone();
    infinity_query[layout.b_g2_query_points..layout.b_g2_query_points + 96]
        .copy_from_slice(&infinity_g2_bytes());
    let (status, handle) = prepare_c_abi(&fixture.circuit_bytes, &infinity_query);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(prepared_memory_bytes(), reservation);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(prepared_memory_bytes(), 0);
}

#[test]
fn truncated_envelope_and_wrong_digest_do_not_leak() {
    let _guard = decode_guard();
    let fixture = fixture();

    // One byte missing from the last query point.
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &fixture.key[..fixture.key.len() - 1],
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
    );

    // Half a point missing.
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &fixture.key[..fixture.key.len() - 24],
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
    );

    // Shorter than the fixed envelope header.
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &fixture.key[..31],
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
    );

    // Trailing bytes after the last query array are rejected even when they are
    // a well-formed point encoding.
    let mut trailing = fixture.key.clone();
    trailing.push(0);
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &trailing,
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
    );

    let mut trailing_point = fixture.key.clone();
    trailing_point.extend_from_slice(&infinity_g2_bytes());
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &trailing_point,
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
    );

    // Wrong circuit digest.
    let mut wrong_digest = fixture.key.clone();
    wrong_digest[20] ^= 1;
    assert_failed_without_leak(
        &fixture.circuit_bytes,
        &wrong_digest,
        RUSTCRYPTO_ERR_VERSION_MISMATCH,
    );

    // A different circuit for this key.
    let mut other = fixture.circuit.clone();
    other
        .equal(other.public(0).unwrap(), other.public(0).unwrap())
        .unwrap();
    assert_failed_without_leak(
        &other.to_bytes(),
        &fixture.key,
        RUSTCRYPTO_ERR_VERSION_MISMATCH,
    );
}

#[test]
fn repeated_invalid_pk_does_not_panic_or_leak() {
    let _guard = decode_guard();
    let fixture = fixture();
    let layout = layout(&fixture.key);

    let mut non_subgroup = fixture.key.clone();
    non_subgroup[layout.a_query_points..layout.a_query_points + 48]
        .copy_from_slice(&non_subgroup_g1_bytes());
    for _ in 0..64 {
        let (status, handle) = prepare_c_abi(&fixture.circuit_bytes, &non_subgroup);
        assert_eq!(status, RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
        assert_eq!(handle, 0);
        assert_eq!(prepared_memory_bytes(), 0);
    }

    let mut non_canonical = fixture.key.clone();
    non_canonical[layout.a_query_points..layout.a_query_points + 48]
        .copy_from_slice(&non_canonical_fq_bytes());
    for _ in 0..32 {
        let (status, handle) = prepare_c_abi(&fixture.circuit_bytes, &non_canonical);
        assert_eq!(status, RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
        assert_eq!(handle, 0);
        assert_eq!(prepared_memory_bytes(), 0);
    }

    let mut non_subgroup_g2 = fixture.key.clone();
    non_subgroup_g2[layout.b_g2_query_points..layout.b_g2_query_points + 96]
        .copy_from_slice(&non_subgroup_g2_bytes());
    for _ in 0..32 {
        let (status, handle) = prepare_c_abi(&fixture.circuit_bytes, &non_subgroup_g2);
        assert_eq!(status, RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
        assert_eq!(handle, 0);
        assert_eq!(prepared_memory_bytes(), 0);
    }

    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);

    // Accounting still works after the failure storm.
    let reservation = estimate(fixture).reservation_bytes;
    let (status, handle) = prepare_c_abi(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(prepared_memory_bytes(), reservation);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(prepared_memory_bytes(), 0);
}
