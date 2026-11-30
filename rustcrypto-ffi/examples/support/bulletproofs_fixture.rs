//! Shared Bulletproofs R1CS fixture circuits for the interop example, the
//! integration tests, and the capacity sweep.
//!
//! Every fixture is built from the public [`CircuitBuilder`] so the canonical
//! artifact encoding, variable numbering, and limit checks are exercised by the
//! same code path an application would use.
//!
//! Variable layout (fixed for the whole profile):
//! * `0`            = constant one
//! * `1..=public`   = public inputs
//! * `public+1..`   = witness, where the first `committed` entries are
//!                    Pedersen-committed.
//!
//! The helper encoder functions are intentionally public: negative tests need
//! to inject raw canonical scalars (for `2^128`, `-1`, ...) and raw 32-byte
//! values (including non-canonical encodings).

#![allow(dead_code)]

use curve25519_dalek::scalar::Scalar;
use rust_crypto_ffi::bulletproofs_r1cs::CircuitBuilder;

/// A serialized circuit together with the statement values used by examples
/// and tests.
pub struct Fixture {
    pub circuit: Vec<u8>,
    pub public: Vec<u8>,
    pub witness: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

/// Canonical 32-byte little-endian encoding of an integer in `0..2^128`.
pub fn encode_u128(value: u128) -> [u8; 32] {
    Scalar::from(value).to_bytes()
}

/// Canonical 32-byte little-endian encoding of a scalar. Panics for a scalar
/// that is not runs-canonical; all values produced by `Scalar` arithmetic are.
pub fn encode_scalar(value: Scalar) -> [u8; 32] {
    value.to_bytes()
}

/// Encodes a sequence of integers as concatenated 32-byte canonical scalars.
pub fn encode_u128s(values: &[u128]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|&value| encode_u128(value))
        .collect()
}

/// Encodes a sequence of scalars as concatenated 32-byte canonical scalars.
pub fn encode_scalars(values: &[Scalar]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|&value| encode_scalar(value))
        .collect()
}

/// Encodes already-serialized 32-byte elements without canonicality checks.
/// This is the escape hatch used by malformed-input tests.
#[allow(dead_code)]
pub fn encode_raw(values: &[[u8; 32]]) -> Vec<u8> {
    values.iter().flatten().copied().collect()
}

/// Writes an integer into an existing element buffer.
pub fn set_u128(target: &mut [u8], index: usize, value: u128) {
    set_raw(target, index, encode_u128(value));
}

/// Writes a canonical scalar into an existing element buffer.
pub fn set_scalar(target: &mut [u8], index: usize, value: Scalar) {
    set_raw(target, index, encode_scalar(value));
}

/// Writes arbitrary bytes into an existing element buffer. Intended for
/// non-canonical and out-of-range negative vectors.
pub fn set_raw(target: &mut [u8], index: usize, bytes: [u8; 32]) {
    let start = index * 32;
    target[start..start + 32].copy_from_slice(&bytes);
}

/// Builds `2^exponent` as a scalar. `exponent` must be at most 252 so the
/// encoding stays canonical for the Ristretto255 scalar field.
pub fn scalar_pow2(exponent: u32) -> Scalar {
    assert!(exponent <= 252, "exponent out of scalar field range");
    let mut bytes = [0u8; 32];
    bytes[(exponent / 8) as usize] = 1u8 << (exponent % 8);
    Scalar::from_bytes_mod_order(bytes)
}

/// Returns `-1 mod ell`, i.e. the largest canonical scalar. Useful as a
/// negative amount vector.
pub fn scalar_minus_one() -> Scalar {
    -Scalar::ONE
}

fn bit_of_scalar(value: Scalar, bit: u32) -> u64 {
    let bytes = value.to_bytes();
    u64::from((bytes[(bit / 8) as usize] >> (bit % 8)) & 1)
}

fn decompose(value: Scalar, bits: u32) -> Vec<u64> {
    (0..bits).map(|bit| bit_of_scalar(value, bit)).collect()
}

// ---------------------------------------------------------------------------
// Common gadget helpers
// ---------------------------------------------------------------------------

/// Appends the boolean constraint `bit * (bit - 1) = 0`.
fn boolean(builder: &mut CircuitBuilder, bit: u32) {
    builder
        .multiply(
            &[(bit, Scalar::ONE)],
            &[(bit, Scalar::ONE), (builder.constant(), -Scalar::ONE)],
            &[],
        )
        .unwrap();
}

/// Appends a bit-decomposition range check for `value`: one boolean constraint
/// per bit plus a linear reconstruction `value = sum(2^i * bit_i)`.
///
/// `value_index` is the variable holding the value and `first_bit` is the first
/// variable holding the bits. This returns nothing; callers own the witness
/// layout.
fn range_check(
    builder: &mut CircuitBuilder,
    value_index: u32,
    first_bit: u32,
    bits: u32,
    value: Scalar,
) {
    let mut reconstruction = Vec::with_capacity(bits as usize + 1);
    reconstruction.push((value_index, -Scalar::ONE));
    for bit in 0..bits {
        let bit_index = first_bit + bit;
        boolean(builder, bit_index);
        // The witness assignment is produced by the caller, but the
        // reconstruction coefficients are fixed by the gadget.
        let coefficient = Scalar::from(1u128 << bit);
        reconstruction.push((bit_index, coefficient));
        debug_assert!(bit_of_scalar(value, bit) <= 1);
    }
    builder.linear(&reconstruction).unwrap();
}

// ---------------------------------------------------------------------------
// multiplication: committed factors, public product and factor binding
// ---------------------------------------------------------------------------

pub const MULTIPLICATION_PRODUCT_PUBLIC: usize = 0;
pub const MULTIPLICATION_FACTOR_PUBLIC: usize = 1;
pub const MULTIPLICATION_FACTOR_A: usize = 0;
pub const MULTIPLICATION_FACTOR_B: usize = 1;

/// Two committed factors and a public product. Another public input binds the
/// first factor, mirroring the original v1 fixture's statement intent.
pub fn multiplication() -> Fixture {
    let mut builder = CircuitBuilder::new(2, 2, 2).unwrap();
    let product = builder
        .public(MULTIPLICATION_PRODUCT_PUBLIC as u32)
        .unwrap();
    let factor = builder.public(MULTIPLICATION_FACTOR_PUBLIC as u32).unwrap();
    let a = builder.witness(MULTIPLICATION_FACTOR_A as u32).unwrap();
    let b = builder.witness(MULTIPLICATION_FACTOR_B as u32).unwrap();

    builder
        .multiply(
            &[(a, Scalar::ONE)],
            &[(b, Scalar::ONE)],
            &[(product, Scalar::ONE)],
        )
        .unwrap();
    builder
        .linear(&[(a, Scalar::ONE), (factor, -Scalar::ONE)])
        .unwrap();

    Fixture {
        circuit: builder.build_bytes().unwrap(),
        public: encode_u128s(&[42, 6]),
        witness: encode_u128s(&[6, 7]),
    }
}

// ---------------------------------------------------------------------------
// ranged: committed value plus a full bit-decomposition range check
// ---------------------------------------------------------------------------

pub const RANGED_VALUE: usize = 0;
pub const RANGED_FIRST_BIT: usize = 1;

/// Builds a range check for `bits` (32, 64 or 128) over a witness `value`.
/// Witness 0 is `value` (committed), witness 1 is the first bit.
pub fn ranged(bits: u16) -> Fixture {
    assert!(
        matches!(bits, 32 | 64 | 128),
        "canonical ranges are 32, 64 and 128 bits"
    );
    let value = (1u128 << (bits - 1)) | 1;
    ranged_value(bits, value)
}

/// Range-check fixture for an explicit integer.
pub fn ranged_value(bits: u16, value: u128) -> Fixture {
    ranged_scalar(bits, Scalar::from(value))
}

/// Range-check fixture for an explicit scalar. Values at or above `2^bits`
/// (including `2^128` and `ell - 1`) are accepted by the encoder; the resulting
/// witness cannot satisfy the reconstruction and proving fails with
/// `Error::Unsatisfied`.
pub fn ranged_scalar(bits: u16, value: Scalar) -> Fixture {
    assert!(bits <= 128, "range width must be 128 bits or less");
    let bits = u32::from(bits);
    let mut builder = CircuitBuilder::new(0, 1 + bits, 1).unwrap();
    let value_index = builder.witness(RANGED_VALUE as u32).unwrap();
    let first_bit = builder.witness(RANGED_FIRST_BIT as u32).unwrap();

    range_check(&mut builder, value_index, first_bit, bits, value);

    let mut witness = Vec::with_capacity(1 + bits as usize);
    witness.push(value);
    witness.extend(decompose(value, bits).into_iter().map(Scalar::from));

    Fixture {
        circuit: builder.build_bytes().unwrap(),
        public: Vec::new(),
        witness: encode_scalars(&witness),
    }
}

// ---------------------------------------------------------------------------
// bounded_sum: a + b = total with all three values range-checked
// ---------------------------------------------------------------------------

pub const BOUNDED_SUM_A: usize = 0;
pub const BOUNDED_SUM_B: usize = 1;
pub const BOUNDED_SUM_TOTAL: usize = 2;
pub const BOUNDED_SUM_FIRST_BIT: usize = 3;

/// Three values (two addends and a total) with a linear `a + b = total`
/// relation and an individual range check for every value. The two addends are
/// committed; `committed = 2`.
pub fn bounded_sum(bits: u16) -> Fixture {
    assert!(
        matches!(bits, 32 | 64 | 128),
        "canonical ranges are 32, 64 and 128 bits"
    );
    bounded_sum_values(bits, 7, 9, 16)
}

/// Bounded-sum fixture for explicit integer values.
pub fn bounded_sum_values(bits: u16, a: u128, b: u128, total: u128) -> Fixture {
    bounded_sum_scalars(bits, Scalar::from(a), Scalar::from(b), Scalar::from(total))
}

/// Bounded-sum fixture for explicit scalars. A mismatched total, an overflowing
/// addend, or a total at or above `2^bits` yields an unsatisfiable circuit.
pub fn bounded_sum_scalars(bits: u16, a: Scalar, b: Scalar, total: Scalar) -> Fixture {
    assert!(bits <= 128, "range width must be 128 bits or less");
    let bits = u32::from(bits);
    let values = [a, b, total];
    let mut builder = CircuitBuilder::new(0, 3 + 3 * bits, 2).unwrap();

    let a_index = builder.witness(BOUNDED_SUM_A as u32).unwrap();
    let b_index = builder.witness(BOUNDED_SUM_B as u32).unwrap();
    let total_index = builder.witness(BOUNDED_SUM_TOTAL as u32).unwrap();
    builder
        .linear(&[
            (a_index, Scalar::ONE),
            (b_index, Scalar::ONE),
            (total_index, -Scalar::ONE),
        ])
        .unwrap();

    let value_indices = [a_index, b_index, total_index];
    for (offset, value) in values.iter().enumerate() {
        let first_bit = builder
            .witness((BOUNDED_SUM_FIRST_BIT + offset * bits as usize) as u32)
            .unwrap();
        range_check(&mut builder, value_indices[offset], first_bit, bits, *value);
    }

    let mut witness = values.to_vec();
    for value in values {
        witness.extend(decompose(value, bits).into_iter().map(Scalar::from));
    }

    Fixture {
        circuit: builder.build_bytes().unwrap(),
        public: Vec::new(),
        witness: encode_scalars(&witness),
    }
}

// ---------------------------------------------------------------------------
// nonzero: value * inverse = 1
// ---------------------------------------------------------------------------

pub const NONZERO_VALUE: usize = 0;
pub const NONZERO_INVERSE: usize = 1;

/// An ownership/opening gadget: `value * inverse = 1`, which rejects zero.
pub fn nonzero() -> Fixture {
    nonzero_scalar(Scalar::from(7u64))
}

/// Nonzero fixture for an explicit integer. Zero is accepted by construction
/// but the statement is unsatisfiable, which is exactly what the negative tests
/// need.
pub fn nonzero_value(value: u128) -> Fixture {
    nonzero_scalar(Scalar::from(value))
}

/// Nonzero fixture for an explicit scalar.
pub fn nonzero_scalar(value: Scalar) -> Fixture {
    let mut builder = CircuitBuilder::new(0, 2, 1).unwrap();
    let value_index = builder.witness(NONZERO_VALUE as u32).unwrap();
    let inverse_index = builder.witness(NONZERO_INVERSE as u32).unwrap();
    builder
        .multiply(
            &[(value_index, Scalar::ONE)],
            &[(inverse_index, Scalar::ONE)],
            &[(builder.constant(), Scalar::ONE)],
        )
        .unwrap();

    let inverse = if value == Scalar::ZERO {
        Scalar::ZERO
    } else {
        value.invert()
    };
    Fixture {
        circuit: builder.build_bytes().unwrap(),
        public: Vec::new(),
        witness: encode_scalars(&[value, inverse]),
    }
}

// ---------------------------------------------------------------------------
// boolean select gadget
// ---------------------------------------------------------------------------

pub const SELECT_OUT: usize = 0;
pub const SELECT_BIT: usize = 1;
pub const SELECT_A: usize = 2;
pub const SELECT_B: usize = 3;
pub const SELECT_OUT_PUBLIC: usize = 0;

/// One-bit select: `out = b + bit * (a - b)`, with `bit` constrained boolean
/// and `out` bound to a public input. `out` is the committed witness.
pub fn select() -> Fixture {
    select_with(1, 9, 4)
}

/// Select fixture for explicit values; `bit` must be 0 or 1.
pub fn select_with(bit: u8, a: u128, b: u128) -> Fixture {
    assert!(bit <= 1, "select direction is a single bit");
    let bit_scalar = Scalar::from(u64::from(bit));
    let a_scalar = Scalar::from(a);
    let b_scalar = Scalar::from(b);
    let out = if bit == 1 { a_scalar } else { b_scalar };

    let mut builder = CircuitBuilder::new(1, 4, 1).unwrap();
    let out_index = builder.witness(SELECT_OUT as u32).unwrap();
    let bit_index = builder.witness(SELECT_BIT as u32).unwrap();
    let a_index = builder.witness(SELECT_A as u32).unwrap();
    let b_index = builder.witness(SELECT_B as u32).unwrap();
    let public_out = builder.public(SELECT_OUT_PUBLIC as u32).unwrap();

    boolean(&mut builder, bit_index);
    // bit * (a - b) = out - b
    builder
        .multiply(
            &[(bit_index, Scalar::ONE)],
            &[(a_index, Scalar::ONE), (b_index, -Scalar::ONE)],
            &[(out_index, Scalar::ONE), (b_index, -Scalar::ONE)],
        )
        .unwrap();
    builder
        .linear(&[(out_index, Scalar::ONE), (public_out, -Scalar::ONE)])
        .unwrap();

    Fixture {
        circuit: builder.build_bytes().unwrap(),
        public: encode_scalars(&[out]),
        witness: encode_scalars(&[out, bit_scalar, a_scalar, b_scalar]),
    }
}

// ---------------------------------------------------------------------------
// composite: 2-in / 2-out conservation + four u128 ranges + synthetic path
// ---------------------------------------------------------------------------

pub const COMPOSITE_INPUT0: usize = 0;
pub const COMPOSITE_INPUT1: usize = 1;
pub const COMPOSITE_OUTPUT0: usize = 2;
pub const COMPOSITE_OUTPUT1: usize = 3;
pub const COMPOSITE_OWNER_KEY: usize = 4;
pub const COMPOSITE_OWNER_INVERSE: usize = 5;
pub const COMPOSITE_TOTAL_IN: usize = 6;
pub const COMPOSITE_TOTAL_OUT: usize = 7;
pub const COMPOSITE_FIRST_RANGE_BIT: usize = 8;
pub const COMPOSITE_PATH_LEVELS: usize = 32;

pub const COMPOSITE_ROOT_PUBLIC: usize = 0;
pub const COMPOSITE_OUTPUT0_PUBLIC: usize = 1;
pub const COMPOSITE_OUTPUT1_PUBLIC: usize = 2;

/// A single circuit that combines the components a real shielded transfer would
/// need:
///
/// * two inputs and two outputs, each range-checked as a full u128;
/// * `input0 + input1 = totalIn`, `output0 + output1 = totalOut` and
///   `totalIn = totalOut` (integer conservation; all amounts are `< 2^128`, so
///   the sums stay far below the scalar modulus);
/// * `output0` and `output1` are also bound to public inputs;
/// * a 32-level arbitrary-direction select path whose final node is bound to a
///   public root;
/// * an ownership gadget `ownerKey * ownerInverse = 1`.
///
/// **The path is synthetic.** No hash function has been selected for this
/// profile yet, so the path is a chain of boolean select gadgets over synthetic
/// node witnesses. It is explicitly *not* a cryptographic Merkle/ordered
/// membership proof and must not be described as one.
///
/// Shape: 649 constraints (72 linear + 577 multiply), 648 witness values,
/// 5 committed values, 899 actual multiplication gates, padded to 1024. This
/// exceeds the old 512-row capacity while remaining well under every current
/// profile limit.
pub fn composite() -> Fixture {
    let input0 = 1_000_000_000_000_000_000u128;
    let input1 = (1u128 << 64) + 12_345;
    let output0 = 300_000_000_000_000_000u128;
    let output1 = input0 + input1 - output0;
    let owner = Scalar::from(0x1234_5678_9abc_def0u64);
    composite_with(
        Scalar::from(input0),
        Scalar::from(input1),
        Scalar::from(output0),
        Scalar::from(output1),
        owner,
    )
}

/// Composite fixture with explicit amount scalars. Passing an amount at or
/// above `2^128`, a mismatched conservation total, or swapped public outputs
/// produces an unsatisfiable statement.
pub fn composite_with(
    input0: Scalar,
    input1: Scalar,
    output0: Scalar,
    output1: Scalar,
    owner: Scalar,
) -> Fixture {
    let total_in = input0 + input1;
    let total_out = output0 + output1;
    let owner_inverse = if owner == Scalar::ZERO {
        Scalar::ZERO
    } else {
        owner.invert()
    };

    let amount_count = 4usize;
    let bits = 128u32;
    let path_start = COMPOSITE_FIRST_RANGE_BIT + amount_count * bits as usize;
    let witness_count = path_start + COMPOSITE_PATH_LEVELS * 4;

    let mut builder = CircuitBuilder::new(3, witness_count as u32, 5).unwrap();
    let in0 = builder.witness(COMPOSITE_INPUT0 as u32).unwrap();
    let in1 = builder.witness(COMPOSITE_INPUT1 as u32).unwrap();
    let out0 = builder.witness(COMPOSITE_OUTPUT0 as u32).unwrap();
    let out1 = builder.witness(COMPOSITE_OUTPUT1 as u32).unwrap();
    let owner_index = builder.witness(COMPOSITE_OWNER_KEY as u32).unwrap();
    let owner_inverse_index = builder.witness(COMPOSITE_OWNER_INVERSE as u32).unwrap();
    let total_in_index = builder.witness(COMPOSITE_TOTAL_IN as u32).unwrap();
    let total_out_index = builder.witness(COMPOSITE_TOTAL_OUT as u32).unwrap();
    let public_root = builder.public(COMPOSITE_ROOT_PUBLIC as u32).unwrap();
    let public_out0 = builder.public(COMPOSITE_OUTPUT0_PUBLIC as u32).unwrap();
    let public_out1 = builder.public(COMPOSITE_OUTPUT1_PUBLIC as u32).unwrap();

    // Integer conservation. Amounts are each < 2^128, so the sums are below
    // 2^129 and cannot wrap the ~2^252 scalar field.
    builder
        .linear(&[
            (in0, Scalar::ONE),
            (in1, Scalar::ONE),
            (total_in_index, -Scalar::ONE),
        ])
        .unwrap();
    builder
        .linear(&[
            (out0, Scalar::ONE),
            (out1, Scalar::ONE),
            (total_out_index, -Scalar::ONE),
        ])
        .unwrap();
    builder
        .linear(&[
            (total_in_index, Scalar::ONE),
            (total_out_index, -Scalar::ONE),
        ])
        .unwrap();
    builder
        .linear(&[(out0, Scalar::ONE), (public_out0, -Scalar::ONE)])
        .unwrap();
    builder
        .linear(&[(out1, Scalar::ONE), (public_out1, -Scalar::ONE)])
        .unwrap();

    // Ownership gadget.
    builder
        .multiply(
            &[(owner_index, Scalar::ONE)],
            &[(owner_inverse_index, Scalar::ONE)],
            &[(builder.constant(), Scalar::ONE)],
        )
        .unwrap();

    // Four independent u128 range checks over the amount witnesses.
    let amounts = [input0, input1, output0, output1];
    let amount_indices = [in0, in1, out0, out1];
    for (offset, amount) in amounts.iter().enumerate() {
        let first_bit = builder
            .witness((COMPOSITE_FIRST_RANGE_BIT + offset * bits as usize) as u32)
            .unwrap();
        range_check(
            &mut builder,
            amount_indices[offset],
            first_bit,
            bits,
            *amount,
        );
    }

    // Synthetic 32-level arbitrary-direction path. At each level the parent is
    // select(dir, left, right). For levels after the first, left and right are
    // linearly derived from the previous parent, so the chain is genuinely
    // linked even though it is not a hash.
    let mut path_values: Vec<(Scalar, Scalar, Scalar, Scalar)> =
        Vec::with_capacity(COMPOSITE_PATH_LEVELS);
    let mut previous = Scalar::ZERO;
    for level in 0..COMPOSITE_PATH_LEVELS {
        let dir = Scalar::from((level % 2) as u64);
        let (left, right) = if level == 0 {
            (Scalar::from(1_000u64), Scalar::from(2_000u64))
        } else {
            (
                previous + Scalar::from(level as u64),
                previous + Scalar::from((2 * level) as u64),
            )
        };
        let parent = right + dir * (left - right);
        path_values.push((dir, left, right, parent));
        previous = parent;
    }

    let mut path_indices = Vec::with_capacity(COMPOSITE_PATH_LEVELS);
    for level in 0..COMPOSITE_PATH_LEVELS {
        let base = path_start + level * 4;
        path_indices.push((
            builder.witness(base as u32).unwrap(),
            builder.witness((base + 1) as u32).unwrap(),
            builder.witness((base + 2) as u32).unwrap(),
            builder.witness((base + 3) as u32).unwrap(),
        ));
    }
    for level in 0..COMPOSITE_PATH_LEVELS {
        let (dir_index, left_index, right_index, parent_index) = path_indices[level];
        boolean(&mut builder, dir_index);
        // parent = right + dir * (left - right)
        builder
            .multiply(
                &[(dir_index, Scalar::ONE)],
                &[(left_index, Scalar::ONE), (right_index, -Scalar::ONE)],
                &[(parent_index, Scalar::ONE), (right_index, -Scalar::ONE)],
            )
            .unwrap();
        if level > 0 {
            let (_, _, _, previous_parent) = path_indices[level - 1];
            let offset = Scalar::from(level as u64);
            let double = Scalar::from((2 * level) as u64);
            builder
                .linear(&[
                    (left_index, Scalar::ONE),
                    (previous_parent, -Scalar::ONE),
                    (builder.constant(), -offset),
                ])
                .unwrap();
            builder
                .linear(&[
                    (right_index, Scalar::ONE),
                    (previous_parent, -Scalar::ONE),
                    (builder.constant(), -double),
                ])
                .unwrap();
        }
    }
    let (_, _, _, root_index) = path_indices[COMPOSITE_PATH_LEVELS - 1];
    builder
        .linear(&[(root_index, Scalar::ONE), (public_root, -Scalar::ONE)])
        .unwrap();

    // Assemble the witness in the same order as the variables above.
    let mut witness = Vec::with_capacity(witness_count);
    witness.extend([input0, input1, output0, output1, owner, owner_inverse]);
    witness.extend([total_in, total_out]);
    for amount in amounts {
        witness.extend(decompose(amount, bits).into_iter().map(Scalar::from));
    }
    for (dir, left, right, parent) in path_values {
        witness.extend([dir, left, right, parent]);
    }
    assert_eq!(witness.len(), witness_count);

    Fixture {
        circuit: builder.build_bytes().unwrap(),
        public: encode_scalars(&[previous, output0, output1]),
        witness: encode_scalars(&witness),
    }
}

// ---------------------------------------------------------------------------
// synthetic capacity fixture
// ---------------------------------------------------------------------------

/// Builds a valid circuit with exactly `target_gates` multiplication gates and
/// no witness-allocation gates (one committed witness, `witness = committed`).
///
/// Each gate is `w * 1 = w`, so the single witness value is reused. A target of
/// zero produces one linear no-op constraint, which the profile pads to one
/// semantic multiplication gate.
pub fn synthetic_gates(target_gates: usize) -> Fixture {
    assert!(
        target_gates <= 65536,
        "the profile's maximum gate count is 65536"
    );
    let mut builder = CircuitBuilder::new(0, 1, 1).unwrap();
    let value = builder.witness(0).unwrap();
    if target_gates == 0 {
        builder.linear(&[]).unwrap();
    } else {
        for _ in 0..target_gates {
            builder
                .multiply(
                    &[(value, Scalar::ONE)],
                    &[(builder.constant(), Scalar::ONE)],
                    &[(value, Scalar::ONE)],
                )
                .unwrap();
        }
    }

    Fixture {
        circuit: builder.build_bytes().unwrap(),
        public: Vec::new(),
        witness: encode_u128s(&[3]),
    }
}
