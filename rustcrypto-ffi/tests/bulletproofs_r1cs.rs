#![cfg(feature = "bulletproofs-r1cs-poc")]
#[path = "../examples/support/bulletproofs_fixture.rs"]
mod fixture;

use curve25519_dalek::scalar::Scalar;
use rust_crypto_ffi::bulletproofs_r1cs::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

const CONTEXT: &[u8] = b"bulletproofs-r1cs/test/v2";

type Definition = CircuitDefinition;

fn built(fixture: &fixture::Fixture) -> Definition {
    CircuitDefinition::from_bytes(&fixture.circuit)
        .unwrap_or_else(|error| panic!("fixture circuit must parse: {error:?}"))
}

fn prove(fixture: &fixture::Fixture, circuit: &Definition) -> Vec<u8> {
    circuit
        .prove(
            PublicInputs(&fixture.public),
            Witness(&fixture.witness),
            CONTEXT,
        )
        .unwrap_or_else(|error| panic!("fixture proof must succeed: {error:?}"))
}

fn verify(circuit: &Definition, fixture: &fixture::Fixture, proof: &[u8]) -> Result<bool, Error> {
    circuit.verify(PublicInputs(&fixture.public), CONTEXT, Proof(proof))
}

fn assert_rejected(result: Result<bool, Error>) {
    assert!(
        matches!(result, Ok(false) | Err(Error::Encoding)),
        "expected Ok(false) or Encoding, got {result:?}"
    );
}

fn set_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn set_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Fixture round trips and statement binding
// ---------------------------------------------------------------------------

#[test]
fn every_fixture_proves_and_binds_its_statement() {
    let fixtures: Vec<(&str, fixture::Fixture)> = vec![
        ("multiplication", fixture::multiplication()),
        ("range32", fixture::ranged(32)),
        ("range64", fixture::ranged(64)),
        ("range128", fixture::ranged(128)),
        ("sum32", fixture::bounded_sum(32)),
        ("sum64", fixture::bounded_sum(64)),
        ("sum128", fixture::bounded_sum(128)),
        ("nonzero", fixture::nonzero()),
        ("select0", fixture::select_with(0, 9, 4)),
        ("select1", fixture::select()),
        ("composite", fixture::composite()),
    ];

    for (name, example) in fixtures {
        let circuit = built(&example);
        let proof = prove(&example, &circuit);
        assert_eq!(
            proof.len(),
            circuit.proof_len(),
            "{name}: proof length must match proof_len()"
        );
        assert_eq!(validate_proof(Proof(&proof)), Ok(()), "{name}: valid proof");
        assert_eq!(verify(&circuit, &example, &proof), Ok(true), "{name}");

        let inspected = circuit.inspect();
        let expected = proof_commitments(Proof(&proof)).unwrap();
        assert_eq!(
            circuit.verify_with_commitments(
                PublicInputs(&example.public),
                CONTEXT,
                Proof(&proof),
                Commitments(expected.0)
            ),
            Ok(true),
            "{name}: expected commitments"
        );
        if inspected.committed >= 2 {
            let mut reordered = expected.0.to_vec();
            let (first, rest) = reordered.split_at_mut(32);
            let (second, tail) = rest.split_at_mut(32);
            first.swap_with_slice(second);
            let reordered = [first, second, tail].concat();
            assert_eq!(
                circuit.verify_with_commitments(
                    PublicInputs(&example.public),
                    CONTEXT,
                    Proof(&proof),
                    Commitments(&reordered)
                ),
                Ok(false),
                "{name}: commitment order is bound"
            );
        }
        assert_eq!(
            circuit.verify_with_commitments(
                PublicInputs(&example.public),
                CONTEXT,
                Proof(&proof),
                Commitments(&expected.0[..expected.0.len() - 32])
            ),
            Err(Error::Count),
            "{name}: short expected commitments"
        );

        // The first witness value is involved in every fixture's statement, so
        // flipping its low bit must make the witness unsatisfiable.
        let mut witness = example.witness.clone();
        witness[0] ^= 1;
        assert_eq!(
            circuit.prove(PublicInputs(&example.public), Witness(&witness), CONTEXT),
            Err(Error::Unsatisfied),
            "{name}: tampered witness"
        );

        assert_eq!(
            circuit.verify(PublicInputs(&example.public), b"other", Proof(&proof)),
            Ok(false),
            "{name}: context binding"
        );

        let mut changed = proof.clone();
        changed[7] ^= 1;
        assert_eq!(
            verify(&circuit, &example, &changed),
            Ok(false),
            "{name}: circuit id binding"
        );

        let mut changed = proof.clone();
        changed[48] ^= 1;
        assert_rejected(verify(&circuit, &example, &changed));

        if !example.public.is_empty() {
            let mut public = example.public.clone();
            public[0] ^= 1;
            assert_eq!(
                circuit.verify(PublicInputs(&public), CONTEXT, Proof(&proof)),
                Ok(false),
                "{name}: public input binding"
            );
        }

        if inspected.committed >= 2 {
            let mut changed = proof.clone();
            let commitments = changed.len() - inspected.committed as usize * 32;
            let (first, rest) = changed[commitments..].split_at_mut(32);
            let (second, _) = rest.split_at_mut(32);
            first.swap_with_slice(second);
            assert_eq!(
                verify(&circuit, &example, &changed),
                Ok(false),
                "{name}: proof commitment order binding"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Independent reference evaluator (separate from CircuitDefinition internals)
// ---------------------------------------------------------------------------

fn decode_canonical(bytes: &[u8]) -> Scalar {
    Option::from(Scalar::from_canonical_bytes(
        bytes.try_into().expect("32-byte scalar"),
    ))
    .expect("canonical scalar")
}

/// Evaluates the canonical artifact bytes directly. This deliberately does not
/// reuse the production parser/compiler so the negative vectors compare two
/// implementations of the constraint semantics.
fn reference_satisfied(circuit: &[u8], public: &[u8], witness: &[u8]) -> bool {
    let u32_at = |offset: usize| {
        u32::from_le_bytes(circuit[offset..offset + 4].try_into().unwrap()) as usize
    };
    assert_eq!(&circuit[..5], b"BPR1C");
    assert_eq!(
        u16::from_le_bytes(circuit[5..7].try_into().unwrap()),
        SPEC_REVISION
    );
    let public_count = u32_at(7);
    let witness_count = u32_at(11);
    assert_eq!(public.len(), public_count * 32);
    assert_eq!(witness.len(), witness_count * 32);
    let mut values = Vec::with_capacity(1 + public_count + witness_count);
    values.push(Scalar::ONE);
    values.extend(public.chunks_exact(32).map(decode_canonical));
    values.extend(witness.chunks_exact(32).map(decode_canonical));
    let constraint_count = u32_at(19);
    let mut cursor = 23usize;
    let combination = |cursor: &mut usize| {
        let count = u32::from_le_bytes(circuit[*cursor..*cursor + 4].try_into().unwrap()) as usize;
        *cursor += 4;
        let mut sum = Scalar::ZERO;
        for _ in 0..count {
            let index =
                u32::from_le_bytes(circuit[*cursor..*cursor + 4].try_into().unwrap()) as usize;
            *cursor += 4;
            let coefficient = decode_canonical(&circuit[*cursor..*cursor + 32]);
            *cursor += 32;
            sum += coefficient * values[index];
        }
        sum
    };
    for _ in 0..constraint_count {
        let tag = circuit[cursor];
        cursor += 1;
        let satisfied = match tag {
            0 => combination(&mut cursor) == Scalar::ZERO,
            1 => {
                let a = combination(&mut cursor);
                let b = combination(&mut cursor);
                let c = combination(&mut cursor);
                a * b == c
            }
            _ => panic!("unknown constraint tag"),
        };
        if !satisfied {
            return false;
        }
    }
    cursor == circuit.len()
}

#[test]
fn independent_evaluator_agrees_with_prover_semantics() {
    for (name, example) in [
        ("multiplication", fixture::multiplication()),
        ("range32", fixture::ranged(32)),
        ("range128", fixture::ranged(128)),
        ("sum128", fixture::bounded_sum(128)),
        ("nonzero", fixture::nonzero()),
        ("select", fixture::select()),
        ("composite", fixture::composite()),
    ] {
        assert!(
            reference_satisfied(&example.circuit, &example.public, &example.witness),
            "{name}: reference evaluator must accept the honest witness"
        );
        let circuit = built(&example);
        assert!(
            circuit
                .prove(
                    PublicInputs(&example.public),
                    Witness(&example.witness),
                    CONTEXT
                )
                .is_ok(),
            "{name}: prover must accept the same witness"
        );

        let mut tampered = example.witness.clone();
        tampered[0] ^= 1;
        assert!(
            !reference_satisfied(&example.circuit, &example.public, &tampered),
            "{name}: reference evaluator must reject the tampered witness"
        );
        assert_eq!(
            circuit.prove(PublicInputs(&example.public), Witness(&tampered), CONTEXT),
            Err(Error::Unsatisfied),
            "{name}: prover must reject the same witness"
        );
    }
}

// ---------------------------------------------------------------------------
// u128 boundary vectors
// ---------------------------------------------------------------------------

const BOUNDARY_VALUES: [u128; 10] = [
    0,
    1,
    (1u128 << 32) - 1,
    1u128 << 32,
    (1u128 << 64) - 1,
    1u128 << 64,
    1_000_000_000_000_000_000,
    100_000_000_000_000_000_000,
    1u128 << 127,
    u128::MAX,
];

#[test]
fn u128_range_boundaries_are_accepted() {
    for bits in [32u16, 64, 128] {
        for &value in &BOUNDARY_VALUES {
            if bits < 128 && value >= (1u128 << bits) {
                continue;
            }
            let example = fixture::ranged_value(bits, value);
            let circuit = built(&example);
            let proof = circuit
                .prove(
                    PublicInputs(&example.public),
                    Witness(&example.witness),
                    CONTEXT,
                )
                .unwrap_or_else(|error| panic!("range{bits} must accept value {value}: {error:?}"));
            assert_eq!(verify(&circuit, &example, &proof), Ok(true));
        }
    }
}

#[test]
fn u128_nonzero_boundaries_are_accepted_with_zero_rejected() {
    for &value in &BOUNDARY_VALUES {
        if value == 0 {
            continue;
        }
        let example = fixture::nonzero_value(value);
        let circuit = built(&example);
        let proof = circuit
            .prove(
                PublicInputs(&example.public),
                Witness(&example.witness),
                CONTEXT,
            )
            .unwrap_or_else(|error| panic!("nonzero must accept {value}: {error:?}"));
        assert_eq!(verify(&circuit, &example, &proof), Ok(true));
    }

    let zero = fixture::nonzero_value(0);
    let circuit = built(&zero);
    assert_eq!(
        circuit.prove(PublicInputs(&zero.public), Witness(&zero.witness), CONTEXT),
        Err(Error::Unsatisfied),
        "the nonzero gadget must reject zero"
    );
}

// ---------------------------------------------------------------------------
// Rejected amount / witness vectors
// ---------------------------------------------------------------------------

#[test]
fn out_of_range_and_noncanonical_amounts_are_rejected() {
    // 2^128 cannot be represented by 128 bits.
    let amount = fixture::ranged_scalar(128, fixture::scalar_pow2(128));
    let circuit = built(&amount);
    assert_eq!(
        circuit.prove(
            PublicInputs(&amount.public),
            Witness(&amount.witness),
            CONTEXT
        ),
        Err(Error::Unsatisfied)
    );

    // ell - 1 is canonical but far above 2^128.
    let amount = fixture::ranged_scalar(128, fixture::scalar_minus_one());
    let circuit = built(&amount);
    assert_eq!(
        circuit.prove(
            PublicInputs(&amount.public),
            Witness(&amount.witness),
            CONTEXT
        ),
        Err(Error::Unsatisfied)
    );

    // Non-canonical scalar bytes must be rejected before witness evaluation.
    let mut noncanonical = fixture::ranged(32);
    fixture::set_raw(&mut noncanonical.witness, fixture::RANGED_VALUE, [0xff; 32]);
    let circuit = built(&noncanonical);
    assert_eq!(
        circuit.prove(
            PublicInputs(&noncanonical.public),
            Witness(&noncanonical.witness),
            CONTEXT
        ),
        Err(Error::Encoding)
    );

    // A bit witness of 2 is not boolean.
    let mut bad_bit = fixture::ranged(32);
    fixture::set_u128(&mut bad_bit.witness, fixture::RANGED_FIRST_BIT, 2);
    let circuit = built(&bad_bit);
    assert_eq!(
        circuit.prove(
            PublicInputs(&bad_bit.public),
            Witness(&bad_bit.witness),
            CONTEXT
        ),
        Err(Error::Unsatisfied)
    );
}

#[test]
fn bounded_sum_rejects_mismatch_and_overflow() {
    // One base unit mismatch between addends and total.
    let mut mismatch = fixture::bounded_sum(128);
    fixture::set_u128(
        &mut mismatch.witness,
        fixture::BOUNDED_SUM_TOTAL,
        17, // 7 + 9 + 1
    );
    let circuit = built(&mismatch);
    assert_eq!(
        circuit.prove(
            PublicInputs(&mismatch.public),
            Witness(&mismatch.witness),
            CONTEXT
        ),
        Err(Error::Unsatisfied)
    );

    // An individual addend above the declared range.
    let overflow = fixture::bounded_sum_values(32, 1u128 << 32, 0, 1u128 << 32);
    let circuit = built(&overflow);
    assert_eq!(
        circuit.prove(
            PublicInputs(&overflow.public),
            Witness(&overflow.witness),
            CONTEXT
        ),
        Err(Error::Unsatisfied)
    );

    // A total of 2^128 is outside the 128-bit total range even though the
    // two addends are individually valid half-range values.
    let total_overflow = fixture::bounded_sum_scalars(
        128,
        fixture::scalar_pow2(127),
        fixture::scalar_pow2(127),
        fixture::scalar_pow2(128),
    );
    let circuit = built(&total_overflow);
    assert_eq!(
        circuit.prove(
            PublicInputs(&total_overflow.public),
            Witness(&total_overflow.witness),
            CONTEXT
        ),
        Err(Error::Unsatisfied)
    );
}

#[test]
fn public_amount_must_match_witness_and_commitments() {
    let mut mismatch = fixture::multiplication();
    fixture::set_u128(
        &mut mismatch.public,
        fixture::MULTIPLICATION_PRODUCT_PUBLIC,
        43,
    );
    let circuit = built(&mismatch);
    assert_eq!(
        circuit.prove(
            PublicInputs(&mismatch.public),
            Witness(&mismatch.witness),
            CONTEXT
        ),
        Err(Error::Unsatisfied)
    );

    // A proof for the honest public input must not verify against a changed
    // public amount.
    let honest = fixture::composite();
    let circuit = built(&honest);
    let proof = prove(&honest, &circuit);
    let mut public = honest.public.clone();
    fixture::set_u128(
        &mut public,
        fixture::COMPOSITE_OUTPUT0_PUBLIC,
        300_000_000_000_000_001,
    );
    assert_eq!(
        circuit.verify(PublicInputs(&public), CONTEXT, Proof(&proof)),
        Ok(false)
    );
}

#[test]
fn swapped_two_in_two_out_outputs_are_rejected() {
    // The new profile does not use hi/lo limbs, but the analogous ordering
    // error is swapping the two amount witnesses while their public bindings
    // stay fixed.
    let mut swapped = fixture::composite();
    let output0 = swapped.witness[fixture::COMPOSITE_OUTPUT0 * 32..][..32].to_vec();
    let output1 = swapped.witness[fixture::COMPOSITE_OUTPUT1 * 32..][..32].to_vec();
    swapped.witness[fixture::COMPOSITE_OUTPUT0 * 32..][..32].copy_from_slice(&output1);
    swapped.witness[fixture::COMPOSITE_OUTPUT1 * 32..][..32].copy_from_slice(&output0);
    let circuit = built(&swapped);
    assert_eq!(
        circuit.prove(
            PublicInputs(&swapped.public),
            Witness(&swapped.witness),
            CONTEXT
        ),
        Err(Error::Unsatisfied)
    );
}

// ---------------------------------------------------------------------------
// Composite circuit shape
// ---------------------------------------------------------------------------

#[test]
fn composite_exceeds_old_row_limit_and_round_trips() {
    let example = fixture::composite();
    let circuit = built(&example);
    let inspect = circuit.inspect();

    assert!(
        circuit.constraints() > 512,
        "composite must exceed the old MAX_ROWS"
    );
    assert_eq!(circuit.constraints(), 649);
    assert_eq!(circuit.linear_constraints(), 72);
    assert_eq!(circuit.multiply_constraints(), 577);
    assert_eq!(circuit.multiplication_gates(), 899);
    assert!(circuit.multiplication_gates() > 0);
    assert_eq!(circuit.padded_gates(), 1024);
    assert_eq!(inspect.committed, 5);
    assert_eq!(inspect.witness, 648);
    assert_eq!(inspect.public_inputs, 3);
    assert_eq!(inspect.proof_body_len, 1057);
    assert_eq!(inspect.proof_len, 1264);
    assert_eq!(circuit.proof_len(), 1264);

    let proof = prove(&example, &circuit);
    assert_eq!(proof.len(), 1264);
    assert_eq!(verify(&circuit, &example, &proof), Ok(true));

    // An amount that does not fit u128 breaks the range decomposition.
    let mut out_of_range = example.witness.clone();
    fixture::set_scalar(
        &mut out_of_range,
        fixture::COMPOSITE_INPUT0,
        fixture::scalar_pow2(128),
    );
    assert_eq!(
        circuit.prove(
            PublicInputs(&example.public),
            Witness(&out_of_range),
            CONTEXT
        ),
        Err(Error::Unsatisfied)
    );

    // A canonical but enormous scalar (ell - 1) is likewise rejected.
    let mut negative = example.witness.clone();
    fixture::set_scalar(
        &mut negative,
        fixture::COMPOSITE_OUTPUT1,
        fixture::scalar_minus_one(),
    );
    assert_eq!(
        circuit.prove(PublicInputs(&example.public), Witness(&negative), CONTEXT),
        Err(Error::Unsatisfied)
    );
}

// ---------------------------------------------------------------------------
// Gate accounting and proof length
// ---------------------------------------------------------------------------

#[test]
fn gate_accounting_matches_proof_length_formula() {
    for gates in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33, 64] {
        let example = fixture::synthetic_gates(gates);
        let circuit = built(&example);
        assert_eq!(circuit.multiply_constraints(), gates);
        assert_eq!(circuit.linear_constraints(), 0);
        assert_eq!(circuit.multiplication_gates(), gates);
        let padded = gates.next_power_of_two();
        assert_eq!(circuit.padded_gates(), padded);
        let rounds = padded.trailing_zeros() as usize;
        assert_eq!(circuit.proof_body_len(), 1 + (13 + 2 * rounds) * 32);
        assert_eq!(
            circuit.proof_len(),
            PROOF_HEADER_BYTES + circuit.proof_body_len() + 32
        );
        let proof = prove(&example, &circuit);
        assert_eq!(proof.len(), circuit.proof_len());
        assert_eq!(verify(&circuit, &example, &proof), Ok(true));
    }

    // A zero-multiply circuit is padded with one semantic no-op gate.
    let empty = fixture::synthetic_gates(0);
    let circuit = built(&empty);
    assert_eq!(circuit.multiply_constraints(), 0);
    assert_eq!(circuit.linear_constraints(), 1);
    assert_eq!(circuit.multiplication_gates(), 1);
    assert_eq!(circuit.padded_gates(), 1);
    let proof = prove(&empty, &circuit);
    assert_eq!(verify(&circuit, &empty, &proof), Ok(true));
}

// ---------------------------------------------------------------------------
// Artifact parser fail-closed behavior
// ---------------------------------------------------------------------------

/// A small canonical circuit with one linear constraint and three terms.
/// Layout: header 23 bytes, tag 23, LC count 24..28, then 3 * 36-byte terms.
fn tiny_circuit() -> Vec<u8> {
    let mut builder = CircuitBuilder::new(0, 3, 0).unwrap();
    let a = builder.witness(0).unwrap();
    let b = builder.witness(1).unwrap();
    let c = builder.witness(2).unwrap();
    builder
        .linear(&[(a, Scalar::ONE), (b, Scalar::ONE), (c, -Scalar::ONE)])
        .unwrap();
    builder.build_bytes().unwrap()
}

fn term_offset(term: usize) -> usize {
    28 + term * 36
}

fn term_index_offset(term: usize) -> usize {
    term_offset(term)
}

fn term_coefficient_offset(term: usize) -> usize {
    term_offset(term) + 4
}

fn header(witness: u32, committed: u32, constraints: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(CIRCUIT_HEADER_BYTES);
    bytes.extend_from_slice(b"BPR1C");
    bytes.extend_from_slice(&SPEC_REVISION.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&witness.to_le_bytes());
    bytes.extend_from_slice(&committed.to_le_bytes());
    bytes.extend_from_slice(&constraints.to_le_bytes());
    bytes
}

#[test]
fn parser_rejects_old_and_malformed_artifacts() {
    let base = tiny_circuit();
    assert!(CircuitDefinition::from_bytes(&base).is_ok());

    // Old BPC1 artifacts are unsupported.
    let mut old = b"BPC1".to_vec();
    old.extend_from_slice(&[0u8; 8]);
    assert_eq!(
        CircuitDefinition::from_bytes(&old).err(),
        Some(Error::Encoding)
    );

    let mut wrong_magic = base.clone();
    wrong_magic[0] ^= 1;
    assert_eq!(
        CircuitDefinition::from_bytes(&wrong_magic).err(),
        Some(Error::Encoding)
    );

    let mut wrong_revision = base.clone();
    set_u16(&mut wrong_revision, 5, SPEC_REVISION + 1);
    assert_eq!(
        CircuitDefinition::from_bytes(&wrong_revision).err(),
        Some(Error::Encoding)
    );

    for len in 0..base.len() {
        assert!(
            CircuitDefinition::from_bytes(&base[..len]).is_err(),
            "truncated circuit at {len} must be rejected"
        );
    }

    let mut trailing = base.clone();
    trailing.push(0);
    assert_eq!(
        CircuitDefinition::from_bytes(&trailing).err(),
        Some(Error::Encoding)
    );

    // Header count limits and count sanity.
    let mut too_many_public = base.clone();
    set_u32(&mut too_many_public, 7, 129);
    assert_eq!(
        CircuitDefinition::from_bytes(&too_many_public).err(),
        Some(Error::Limit)
    );

    let mut too_many_witness = base.clone();
    set_u32(&mut too_many_witness, 11, 65537);
    assert_eq!(
        CircuitDefinition::from_bytes(&too_many_witness).err(),
        Some(Error::Limit)
    );

    let mut too_many_committed = base.clone();
    set_u32(&mut too_many_committed, 15, 65);
    assert_eq!(
        CircuitDefinition::from_bytes(&too_many_committed).err(),
        Some(Error::Limit)
    );

    let mut too_many_constraints = base.clone();
    set_u32(&mut too_many_constraints, 19, 65537);
    assert_eq!(
        CircuitDefinition::from_bytes(&too_many_constraints).err(),
        Some(Error::Limit)
    );

    let mut committed_gt_witness = base.clone();
    set_u32(&mut committed_gt_witness, 15, 4);
    assert_eq!(
        CircuitDefinition::from_bytes(&committed_gt_witness).err(),
        Some(Error::Count)
    );

    let mut zero_witness = base.clone();
    set_u32(&mut zero_witness, 11, 0);
    set_u32(&mut zero_witness, 15, 0);
    assert_eq!(
        CircuitDefinition::from_bytes(&zero_witness).err(),
        Some(Error::Count)
    );

    let mut zero_constraints = base.clone();
    set_u32(&mut zero_constraints, 19, 0);
    assert_eq!(
        CircuitDefinition::from_bytes(&zero_constraints).err(),
        Some(Error::Count)
    );

    // Unknown constraint tag.
    let mut unknown_tag = base.clone();
    unknown_tag[23] = 2;
    assert_eq!(
        CircuitDefinition::from_bytes(&unknown_tag).err(),
        Some(Error::Encoding)
    );

    // Per-LC count limit and pre-allocation guard.
    let mut huge_lc_count = base.clone();
    set_u32(&mut huge_lc_count, 24, u32::MAX);
    assert_eq!(
        CircuitDefinition::from_bytes(&huge_lc_count).err(),
        Some(Error::Count)
    );

    let mut lc_count_over_max = base.clone();
    set_u32(&mut lc_count_over_max, 24, 5);
    assert_eq!(
        CircuitDefinition::from_bytes(&lc_count_over_max).err(),
        Some(Error::Count)
    );

    // Out-of-range variable index.
    let mut bad_index = base.clone();
    set_u32(&mut bad_index, term_index_offset(2), 4);
    assert_eq!(
        CircuitDefinition::from_bytes(&bad_index).err(),
        Some(Error::Encoding)
    );

    // Duplicate variable index (also violates ascending order).
    let mut duplicate = base.clone();
    let first = read_u32(&duplicate, term_index_offset(0));
    set_u32(&mut duplicate, term_index_offset(1), first);
    assert_eq!(
        CircuitDefinition::from_bytes(&duplicate).err(),
        Some(Error::Encoding)
    );

    // Unsorted terms: swap the first two 36-byte records.
    let mut unsorted = base.clone();
    let (left, right) = unsorted.split_at_mut(term_offset(1));
    left[term_offset(0)..term_offset(1)].swap_with_slice(&mut right[..36]);
    assert_eq!(
        CircuitDefinition::from_bytes(&unsorted).err(),
        Some(Error::Encoding)
    );

    // Zero coefficient.
    let mut zero_coefficient = base.clone();
    zero_coefficient[term_coefficient_offset(0)..term_coefficient_offset(0) + 32].fill(0);
    assert_eq!(
        CircuitDefinition::from_bytes(&zero_coefficient).err(),
        Some(Error::Encoding)
    );

    // Non-canonical scalar coefficient.
    let mut noncanonical = base.clone();
    noncanonical[term_coefficient_offset(0)..term_coefficient_offset(0) + 32].fill(0xff);
    assert_eq!(
        CircuitDefinition::from_bytes(&noncanonical).err(),
        Some(Error::Encoding)
    );

    // One LC may not exceed the number of variables in the circuit.
    let mut too_wide = header(1, 0, 1);
    too_wide.push(0);
    too_wide.extend_from_slice(&131u32.to_le_bytes()); // max is 1 + 128 + 1 = 130
    let mut wide_header = too_wide;
    set_u32(&mut wide_header, 7, 128);
    assert_eq!(
        CircuitDefinition::from_bytes(&wide_header).err(),
        Some(Error::Count)
    );

    // Gate limit is enforced after compilation: 65536 multiply constraints
    // plus 32768 witness-allocation gates exceeds MAX_GATES.
    let mut gate_limited = header(65536, 0, 65536);
    for _ in 0..65536 {
        gate_limited.push(1);
        gate_limited.extend_from_slice(&0u32.to_le_bytes());
        gate_limited.extend_from_slice(&0u32.to_le_bytes());
        gate_limited.extend_from_slice(&0u32.to_le_bytes());
    }
    assert_eq!(
        CircuitDefinition::from_bytes(&gate_limited).err(),
        Some(Error::Limit)
    );
}

#[test]
fn circuit_and_input_limits() {
    assert_eq!(CircuitBuilder::new(129, 1, 0).err(), Some(Error::Limit));
    assert_eq!(CircuitBuilder::new(0, 65537, 0).err(), Some(Error::Limit));
    assert_eq!(CircuitBuilder::new(0, 1, 65).err(), Some(Error::Limit));
    assert_eq!(CircuitBuilder::new(0, 1, 2).err(), Some(Error::Limit));

    // Exact public-input boundary.
    let mut boundary = CircuitBuilder::new(128, 1, 1).unwrap();
    boundary.linear(&[]).unwrap();
    assert!(boundary.build().is_ok());

    assert_eq!(
        validate_public_inputs(PublicInputs(&[0u8; MAX_PUBLIC_INPUTS * 32])),
        Ok(())
    );
    assert_eq!(
        validate_public_inputs(PublicInputs(&[0u8; MAX_PUBLIC_INPUTS * 32 + 1])),
        Err(Error::Limit)
    );
    assert_eq!(
        validate_public_inputs(PublicInputs(&[0u8; 31])),
        Err(Error::Encoding)
    );

    assert_eq!(
        validate_commitments(Commitments(&[0u8; 32])),
        Err(Error::Encoding),
        "identity commitments are rejected"
    );
    assert_eq!(
        validate_commitments(Commitments(&[0u8; (MAX_COMMITTED + 1) * 32])),
        Err(Error::Limit)
    );

    assert_eq!(
        CircuitDefinition::from_bytes(&vec![0u8; MAX_CIRCUIT_BYTES + 1]).err(),
        Some(Error::Limit)
    );

    let example = fixture::multiplication();
    let circuit = built(&example);
    assert_eq!(
        circuit.verify(
            PublicInputs(&example.public),
            &[0u8; MAX_CONTEXT_BYTES + 1],
            Proof(&[])
        ),
        Err(Error::Limit)
    );
    assert_eq!(
        circuit.verify(PublicInputs(&example.public[..32]), CONTEXT, Proof(&[])),
        Err(Error::Count)
    );
    assert_eq!(
        circuit.verify(PublicInputs(&[0xff; 64]), CONTEXT, Proof(&[])),
        Err(Error::Encoding)
    );
}

// ---------------------------------------------------------------------------
// Proof envelope fail-closed behavior
// ---------------------------------------------------------------------------

#[test]
fn proof_envelope_is_strict() {
    let example = fixture::multiplication();
    let circuit = built(&example);
    let proof = prove(&example, &circuit);
    let body_start = PROOF_HEADER_BYTES;
    let body_len = circuit.proof_body_len();
    assert_eq!(read_u32(&proof, 39) as usize, 2);
    assert_eq!(read_u32(&proof, 43) as usize, body_len);

    // Old BPPF v1 envelope.
    let mut old = proof.clone();
    old[..5].copy_from_slice(b"BPPF\0");
    assert_eq!(validate_proof(Proof(&old)), Err(Error::Encoding));

    let mut wrong_revision = proof.clone();
    set_u16(&mut wrong_revision, 5, 1);
    assert_eq!(validate_proof(Proof(&wrong_revision)), Err(Error::Encoding));

    for len in 0..proof.len() {
        assert!(
            validate_proof(Proof(&proof[..len])).is_err(),
            "truncated proof at {len}"
        );
    }

    let mut trailing = proof.clone();
    trailing.push(0);
    assert_eq!(validate_proof(Proof(&trailing)), Err(Error::Encoding));

    let mut bad_version_byte = proof.clone();
    bad_version_byte[body_start] = 1;
    assert_eq!(
        validate_proof(Proof(&bad_version_byte)),
        Err(Error::Encoding)
    );

    let mut short_body = proof.clone();
    set_u32(&mut short_body, 43, (body_len - 1) as u32);
    assert_eq!(validate_proof(Proof(&short_body)), Err(Error::Encoding));

    let mut long_body = proof.clone();
    set_u32(&mut long_body, 43, (body_len + 1) as u32);
    assert_eq!(validate_proof(Proof(&long_body)), Err(Error::Encoding));

    let mut zero_count = proof[..body_start + body_len].to_vec();
    set_u32(&mut zero_count, 39, 0);
    assert_eq!(validate_proof(Proof(&zero_count)), Ok(()));
    assert_eq!(
        circuit.verify(PublicInputs(&example.public), CONTEXT, Proof(&zero_count)),
        Err(Error::Count)
    );

    // Declaring fewer commitments without removing their bytes leaves trailing
    // data inside the envelope.
    let mut zero_count_with_bytes = proof.clone();
    set_u32(&mut zero_count_with_bytes, 39, 0);
    assert_eq!(
        validate_proof(Proof(&zero_count_with_bytes)),
        Err(Error::Encoding)
    );

    let mut too_many_commitments = proof.clone();
    set_u32(&mut too_many_commitments, 39, (MAX_COMMITTED + 1) as u32);
    assert_eq!(
        validate_proof(Proof(&too_many_commitments)),
        Err(Error::Limit)
    );

    // Non-canonical / identity commitment points.
    let mut noncanonical_commitment = proof.clone();
    let last = noncanonical_commitment.len() - 32;
    noncanonical_commitment[last..].fill(0xff);
    assert_eq!(
        validate_proof(Proof(&noncanonical_commitment)),
        Err(Error::Encoding)
    );

    let mut identity_commitment = proof.clone();
    identity_commitment[last..].fill(0);
    assert_eq!(
        validate_proof(Proof(&identity_commitment)),
        Err(Error::Encoding)
    );

    // Non-canonical / identity proof-body points.
    let mut noncanonical_point = proof.clone();
    noncanonical_point[body_start + 1..body_start + 33].fill(0xff);
    assert_eq!(
        validate_proof(Proof(&noncanonical_point)),
        Err(Error::Encoding)
    );

    let mut identity_point = proof.clone();
    identity_point[body_start + 1..body_start + 33].fill(0);
    assert_eq!(validate_proof(Proof(&identity_point)), Err(Error::Encoding));

    // Non-canonical scalar in the body (t_x).
    let mut noncanonical_scalar = proof.clone();
    noncanonical_scalar[body_start + 257..body_start + 289].fill(0xff);
    assert_eq!(
        validate_proof(Proof(&noncanonical_scalar)),
        Err(Error::Encoding)
    );

    // Oversized envelope is rejected before parsing.
    assert_eq!(
        validate_proof(Proof(&vec![0u8; MAX_PROOF_BYTES + 1])),
        Err(Error::Limit)
    );

    // A proof carrying another circuit id must not verify.
    let mut other_id = proof.clone();
    other_id[7] ^= 1;
    assert_eq!(
        circuit.verify(PublicInputs(&example.public), CONTEXT, Proof(&other_id)),
        Ok(false)
    );

    // Reordered commitments must not verify.
    let mut reordered = proof.clone();
    let commitments = reordered.len() - 64;
    let (first, rest) = reordered[commitments..].split_at_mut(32);
    let (second, _) = rest.split_at_mut(32);
    first.swap_with_slice(second);
    assert_eq!(
        circuit.verify(PublicInputs(&example.public), CONTEXT, Proof(&reordered)),
        Ok(false)
    );
}

#[test]
fn proof_commitments_match_pedersen_openings() {
    let example = fixture::multiplication();
    let circuit = built(&example);
    let blindings = [Scalar::from(2u64).to_bytes(), Scalar::from(3u64).to_bytes()].concat();
    let proof = circuit
        .prove_with_blindings(
            PublicInputs(&example.public),
            Witness(&example.witness),
            Blindings(&blindings),
            CONTEXT,
        )
        .unwrap();
    let expected: Vec<u8> = [(6u64, 2u64), (7, 3)]
        .iter()
        .flat_map(|&(value, randomizer)| {
            bulletproofs::PedersenGens::default()
                .commit(Scalar::from(value), Scalar::from(randomizer))
                .compress()
                .to_bytes()
        })
        .collect();
    assert_eq!(proof_commitments(Proof(&proof)).unwrap().0, expected);
    assert_eq!(
        circuit.verify_with_commitments(
            PublicInputs(&example.public),
            CONTEXT,
            Proof(&proof),
            Commitments(&expected)
        ),
        Ok(true)
    );
    let reordered = [&expected[32..], &expected[..32]].concat();
    assert_eq!(
        circuit.verify_with_commitments(
            PublicInputs(&example.public),
            CONTEXT,
            Proof(&proof),
            Commitments(&reordered)
        ),
        Ok(false)
    );
    assert_eq!(
        circuit.verify_with_commitments(
            PublicInputs(&example.public),
            CONTEXT,
            Proof(&proof),
            Commitments(&[0xff; 64])
        ),
        Err(Error::Encoding)
    );
}

// ---------------------------------------------------------------------------
// C ABI entry points
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn rustcrypto_bulletproofs_r1cs_inspect(
        circuit: *const u8,
        circuit_len: usize,
        output: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rustcrypto_bulletproofs_r1cs_required_proof_len(
        circuit: *const u8,
        circuit_len: usize,
    ) -> i32;
    fn rustcrypto_bulletproofs_r1cs_prove(
        circuit: *const u8,
        circuit_len: usize,
        public: *const u8,
        public_len: usize,
        witness: *const u8,
        witness_len: usize,
        blindings: *const u8,
        blindings_len: usize,
        context: *const u8,
        context_len: usize,
        output: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rustcrypto_bulletproofs_r1cs_verify(
        circuit: *const u8,
        circuit_len: usize,
        public: *const u8,
        public_len: usize,
        context: *const u8,
        context_len: usize,
        proof: *const u8,
        proof_len: usize,
    ) -> i32;
    fn rustcrypto_bulletproofs_r1cs_validate(kind: u32, bytes: *const u8, len: usize) -> i32;
}

#[test]
fn ffi_required_len_inspect_and_buffers() {
    let example = fixture::multiplication();
    let circuit = built(&example);
    let needed = circuit.proof_len();
    assert_eq!(
        unsafe {
            rustcrypto_bulletproofs_r1cs_required_proof_len(
                example.circuit.as_ptr(),
                example.circuit.len(),
            )
        },
        needed as i32
    );

    let mut inspected = [0u8; INSPECT_BYTES];
    let written = unsafe {
        rustcrypto_bulletproofs_r1cs_inspect(
            example.circuit.as_ptr(),
            example.circuit.len(),
            inspected.as_mut_ptr(),
            inspected.len(),
        )
    };
    assert_eq!(written, INSPECT_BYTES as i32);
    assert_eq!(Inspect::from_bytes(&inspected).unwrap(), circuit.inspect());
    assert_eq!(
        unsafe {
            rustcrypto_bulletproofs_r1cs_inspect(
                example.circuit.as_ptr(),
                example.circuit.len(),
                inspected.as_mut_ptr(),
                INSPECT_BYTES - 1,
            )
        },
        Error::Buffer as i32
    );
    assert_eq!(
        unsafe {
            rustcrypto_bulletproofs_r1cs_inspect(
                example.circuit.as_ptr(),
                example.circuit.len(),
                std::ptr::null_mut(),
                INSPECT_BYTES,
            )
        },
        Error::Buffer as i32
    );

    let mut output = vec![0xAAu8; needed + 1];
    let mut prove_ffi = |capacity: usize| unsafe {
        rustcrypto_bulletproofs_r1cs_prove(
            example.circuit.as_ptr(),
            example.circuit.len(),
            example.public.as_ptr(),
            example.public.len(),
            example.witness.as_ptr(),
            example.witness.len(),
            std::ptr::null(),
            0,
            CONTEXT.as_ptr(),
            CONTEXT.len(),
            output.as_mut_ptr(),
            capacity,
        )
    };
    assert_eq!(prove_ffi(needed - 1), Error::Buffer as i32);
    assert_eq!(prove_ffi(needed), needed as i32);
    assert_eq!(output[needed], 0xAA);

    assert_eq!(
        unsafe {
            rustcrypto_bulletproofs_r1cs_verify(
                example.circuit.as_ptr(),
                example.circuit.len(),
                example.public.as_ptr(),
                example.public.len(),
                CONTEXT.as_ptr(),
                CONTEXT.len(),
                output.as_ptr(),
                needed,
            )
        },
        1
    );

    assert_eq!(
        unsafe { rustcrypto_bulletproofs_r1cs_validate(0, output.as_ptr(), needed) },
        0
    );
    assert_eq!(
        unsafe {
            rustcrypto_bulletproofs_r1cs_validate(
                3,
                example.circuit.as_ptr(),
                example.circuit.len(),
            )
        },
        0
    );
    assert_eq!(
        unsafe { rustcrypto_bulletproofs_r1cs_validate(0, std::ptr::null(), 1) },
        Error::Buffer as i32
    );
    assert_eq!(
        unsafe { rustcrypto_bulletproofs_r1cs_validate(0, std::ptr::null(), usize::MAX) },
        Error::Limit as i32
    );
    assert_eq!(
        unsafe { rustcrypto_bulletproofs_r1cs_required_proof_len(std::ptr::null(), 1) },
        Error::Buffer as i32
    );
}

// ---------------------------------------------------------------------------
// Fixed new-format proof vector
// ---------------------------------------------------------------------------

fn decode_hex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
#[ignore = "run once with --ignored --nocapture to capture a fresh OS-random proof"]
fn capture_golden_proof() {
    let example = fixture::multiplication();
    let circuit = built(&example);
    let proof = prove(&example, &circuit);
    let hex: String = proof.iter().map(|byte| format!("{byte:02x}")).collect();
    println!("GOLDEN_PROOF_HEX={hex}");
}

#[test]
fn fixed_new_format_proof() {
    // Generated once from `fixture::multiplication()` with the test context
    // using OS randomness. Proofs are randomized, so this vector is a one-time
    // capture for format regression only, not a deterministic RNG in the API.
    let hex = concat!(
        "4250523150020043ff709e6d84a9d8cc5287c404a1683fbd369db27ef81c267a",
        "c9ce1b0a14219b02000000a101000000d64eb112a4ba226895004b5c6f563010",
        "d8dd32c8e99a55410e5a62d8c3a39461ba38fc3f9e42aeca3c17e9aa19a84498",
        "8ba9579fbf7eac76c1a56fe096e1c628e89327e9769087eb3be04d0787e4ba05",
        "1aecd1929e25cf8aa1091bfe0a503f32f8756ee8a9622e155a8bfccf43687e1c",
        "f7c24438f7c0e7b609dbbdea4bda0c4c202d5524b282a40b39d2cbffff16f8d0",
        "78f4401a0a038984259744152bb94a54e875031d3c195fa43c3be3ad2de3dd4b",
        "fd460c829f4d62c25b00a70b8c2e0f36c085315929b8ba75bbf68eda0965f15b",
        "f837076b90cc7fd624aa14a179097e65b27ce0a4258c378977efa83316839c77",
        "33965b5f47701db0186890f837e74862a2bc8284256a3cd4e3067af3162627fa",
        "97998bd16f0381c3e39916c585ddd0027e7064851eafa981f52eb8af779a9292",
        "9f88e0bfe54638689f6d7b74b8b8af09b51c34733b3a746285d20d4e6f173ccf",
        "cfec48b9f6e623448a599defcca58a060f2dfc724a9ef60527e25e0d5c028358",
        "0076b96dfad3be40052580bd5caee5086576dfb76138d0cde67094b96c95a91e",
        "ab730920c5af419709dde155701fd209a899666ee4f945730dfd15a44966912e",
        "6cb1abd60130a88dee92f52cb1ca744600917779b3434cbea448e85e7fbb5257",
        "1cbc79e2a6b07a1c6df6e0073f5b895b",
    );
    let proof = decode_hex(hex);
    let example = fixture::multiplication();
    let circuit = built(&example);
    assert_eq!(validate_proof(Proof(&proof)), Ok(()));
    assert_eq!(
        circuit.verify(PublicInputs(&example.public), CONTEXT, Proof(&proof)),
        Ok(true)
    );
}

// ---------------------------------------------------------------------------
// Mutation smoke test
// ---------------------------------------------------------------------------

#[test]
fn byte_mutations_never_panic() {
    let example = fixture::multiplication();
    let circuit = built(&example);
    let proof = prove(&example, &circuit);

    for index in 0..example.circuit.len() {
        for mask in [0x01u8, 0xff] {
            let mut mutated = example.circuit.clone();
            mutated[index] ^= mask;
            let parsed = catch_unwind(AssertUnwindSafe(|| CircuitDefinition::from_bytes(&mutated)));
            assert!(
                parsed.is_ok(),
                "circuit mutation at byte {index} with mask {mask:#04x} panicked"
            );
        }
    }

    for index in 0..proof.len() {
        let mut mutated = proof.clone();
        mutated[index] ^= 0xff;
        let checked = catch_unwind(AssertUnwindSafe(|| validate_proof(Proof(&mutated))));
        assert!(
            checked.is_ok(),
            "proof mutation at byte {index} panicked in validate_proof"
        );
        let verified = catch_unwind(AssertUnwindSafe(|| verify(&circuit, &example, &mutated)));
        assert!(
            verified.is_ok(),
            "proof mutation at byte {index} panicked in verify"
        );
    }

    for index in 0..example.witness.len() {
        let mut mutated = example.witness.clone();
        mutated[index] ^= 0xff;
        let proved = catch_unwind(AssertUnwindSafe(|| {
            circuit.prove(PublicInputs(&example.public), Witness(&mutated), CONTEXT)
        }));
        assert!(
            proved.is_ok(),
            "witness mutation at byte {index} panicked in prove"
        );
    }

    for index in 0..example.public.len() {
        let mut mutated = example.public.clone();
        mutated[index] ^= 0xff;
        let verified = catch_unwind(AssertUnwindSafe(|| {
            circuit.verify(PublicInputs(&mutated), CONTEXT, Proof(&proof))
        }));
        assert!(
            verified.is_ok(),
            "public mutation at byte {index} panicked in verify"
        );
    }
}
