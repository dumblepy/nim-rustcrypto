//! Asset-independent deposit statement with three scheduled active rows.
//!
//! The expected fields are context, eight amount limbs, four commitment limbs,
//! and four receipt limbs. The witness contains a 16-byte key-like value, a
//! 16-byte nonce, and a 16-byte LE amount. Each is encoded as eight LE u16 limbs.
//! The commitment hashes context, key, nonce, and amount in that order. The
//! receipt hashes context, amount, and commitment under a separate domain.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    application_hash::SpongeLayout,
    application_uint::assert_range_16,
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
};

#[cfg(not(feature = "verify-only"))]
use {
    p3_field::Field,
    p3_matrix::dense::RowMajorMatrix,
    rust_crypto_ffi::plonky3::{
        application::ProverAir,
        application_hash::sponge,
        application_uint::{decode_limbs, fill_range_bits},
        registry::P3Error,
    },
};

use crate::{DEPENDENCY_DIGEST, SOURCE_DIGEST};

pub const AIR_ID: u32 = 3;
pub const AIR_REVISION: u32 = 1;
const ROWS: usize = 128;
const LIMBS: usize = 8;
const PRIVATE_LIMBS: usize = 3 * LIMBS;
const RANGE_BITS: usize = PRIVATE_LIMBS * 16;
const WITNESS_BYTES: usize = PRIVATE_LIMBS * 2;
const PUBLIC_COUNT: usize = 1 + LIMBS + 4 + 4;
const KEY: usize = 0;
const NONCE: usize = KEY + LIMBS;
const AMOUNT: usize = NONCE + LIMBS;
const PUBLIC_AMOUNT: usize = 1;
const PUBLIC_COMMITMENT: usize = PUBLIC_AMOUNT + LIMBS;
const PUBLIC_RECEIPT: usize = PUBLIC_COMMITMENT + 4;
const COMMIT: SpongeLayout = SpongeLayout::new(0x1001, 1 + PRIVATE_LIMBS).unwrap();
const RECEIPT: SpongeLayout = SpongeLayout::new(0x1002, PUBLIC_RECEIPT).unwrap();

const RANGE_PHASE: usize = 0;
const COMMIT_PHASE: usize = 1;
const LIMB_COLUMNS: usize = 2;
const RECEIPT_PHASE: usize = LIMB_COLUMNS + PRIVATE_LIMBS;
const INVERSES: usize = RECEIPT_PHASE + 1;
const PAYLOAD: usize = INVERSES + 3;
const WIDTH: usize = PAYLOAD + COMMIT.width();
const NEXT_COLUMNS: [u32; RECEIPT_PHASE] = {
    let mut columns = [0; RECEIPT_PHASE];
    let mut index = 0;
    while index < columns.len() {
        columns[index] = index as u32;
        index += 1;
    }
    columns
};

static DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: AIR_ID,
    air_revision: AIR_REVISION,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"deposit-like:range+comm+receipt1",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-external-example01",
    public_schema: &[
        SchemaField {
            name: "context",
            encoding: ValueEncoding::Field,
        },
        SchemaField {
            name: "amount",
            encoding: ValueEncoding::U128,
        },
        SchemaField {
            name: "commitment",
            encoding: ValueEncoding::Digest4,
        },
        SchemaField {
            name: "receipt",
            encoding: ValueEncoding::Digest4,
        },
    ],
    witness_schema: &[
        SchemaField {
            name: "key",
            encoding: ValueEncoding::U128,
        },
        SchemaField {
            name: "nonce",
            encoding: ValueEncoding::U128,
        },
        SchemaField {
            name: "amount",
            encoding: ValueEncoding::U128,
        },
    ],
    shape: AirShape {
        trace_rows: ROWS as u32,
        committed_degree_bits: 8,
        trace_width: WIDTH as u32,
        public_count: PUBLIC_COUNT as u32,
        max_constraint_degree: 8,
        constraint_count_bound: 8192,
        quotient_chunks: 16,
        next_row_columns: &NEXT_COLUMNS,
    },
    limits: AirLimits {
        witness_bytes: WITNESS_BYTES as u32,
        public_bytes: 62 + PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 20,
        max_decode_alloc_bytes: 1 << 21,
    },
};

pub struct DepositLike;
pub struct DepositAir;

impl BaseAir<Val> for DepositAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_COUNT
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        NEXT_COLUMNS.iter().map(|&col| col as usize).collect()
    }
}

fn bind<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    computed: impl IntoIterator<Item = AB::Var, IntoIter: ExactSizeIterator>,
    expected: &[AB::Expr],
) {
    let computed = computed.into_iter();
    assert_eq!(computed.len(), expected.len());
    for (computed, expected) in computed.zip(expected) {
        builder.assert_eq(computed, expected.clone());
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for DepositAir {
    fn eval(&self, builder: &mut AB) {
        let window = builder.main();
        let row = window.current_slice();
        let next = window.next_slice();
        let public: [AB::Expr; PUBLIC_COUNT] =
            core::array::from_fn(|i| builder.public_values()[i].into());

        // Boundary selectors are generally unnormalized polynomials. Gate
        // constraints with them and use pinned trace flags for arithmetic.
        let first = row[RANGE_PHASE];
        let commit = row[COMMIT_PHASE];
        let last = row[RECEIPT_PHASE];
        builder.when_first_row().assert_one(first);
        builder.when_first_row().assert_zero(commit);
        builder.when_last_row().assert_one(last);
        let mut transition = builder.when_transition();
        transition.assert_zero(next[RANGE_PHASE]);
        transition.assert_eq(next[COMMIT_PHASE], first);
        transition.assert_zero(last);

        let limbs: [AB::Expr; PRIVATE_LIMBS] =
            core::array::from_fn(|i| row[LIMB_COLUMNS + i].into());

        // Row 0 range-checks and links every private limb. The sum of eight
        // ranged limbs is strictly below p and is zero exactly when all are zero.
        {
            let mut range = builder.when_first_row();
            let bits: [AB::Expr; RANGE_BITS] = core::array::from_fn(|i| row[PAYLOAD + i].into());
            assert_range_16(&mut range, &limbs, &bits);
            for (input, inverse) in limbs.chunks_exact(LIMBS).zip(&row[INVERSES..PAYLOAD]) {
                let sum = input
                    .iter()
                    .cloned()
                    .fold(AB::Expr::ZERO, |sum, limb| sum + limb);
                range.assert_one(sum * *inverse);
            }
            bind(
                &mut range,
                row[LIMB_COLUMNS + AMOUNT..RECEIPT_PHASE].iter().copied(),
                &public[PUBLIC_AMOUNT..PUBLIC_COMMITMENT],
            );
            for col in LIMB_COLUMNS..RECEIPT_PHASE {
                range.assert_eq(row[col], next[col]);
            }
            for &unused in &row[PAYLOAD + RANGE_BITS..] {
                range.assert_zero(unused);
            }
        }

        // Row 1 binds the exact same limbs to the public commitment.
        {
            let mut commitment = builder.when(commit);
            for &unused in &row[INVERSES..PAYLOAD] {
                commitment.assert_zero(unused);
            }
            let inputs: [AB::Expr; 1 + PRIVATE_LIMBS] = core::array::from_fn(|i| {
                if i == 0 {
                    public[0].clone()
                } else {
                    limbs[i - 1].clone()
                }
            });
            let digest = COMMIT.eval(&mut commitment, &row[PAYLOAD..], &inputs);
            bind(
                &mut commitment,
                digest,
                &public[PUBLIC_COMMITMENT..PUBLIC_RECEIPT],
            );
        }

        // The last row reuses the hash columns to bind the receipt.
        {
            let mut receipt = builder.when_last_row();
            let stop = PAYLOAD + RECEIPT.width();
            let digest = RECEIPT.eval(&mut receipt, &row[PAYLOAD..stop], &public[..PUBLIC_RECEIPT]);
            bind(&mut receipt, digest, &public[PUBLIC_RECEIPT..]);
            for &unused in row[LIMB_COLUMNS..RECEIPT_PHASE]
                .iter()
                .chain(&row[INVERSES..PAYLOAD])
                .chain(&row[stop..])
            {
                receipt.assert_zero(unused);
            }
        }

        let mut padding = builder.when(AB::Expr::ONE - first - last - commit);
        for &unused in &row[LIMB_COLUMNS..] {
            padding.assert_zero(unused);
        }
    }
}

impl ApprovedAir for DepositLike {
    type Air = DepositAir;

    fn descriptor() -> &'static AirDescriptor {
        &DESCRIPTOR
    }

    fn air() -> Self::Air {
        DepositAir
    }
}

#[cfg(not(feature = "verify-only"))]
fn commit_message(context: Val, limbs: &[u16; PRIVATE_LIMBS]) -> [Val; 1 + PRIVATE_LIMBS] {
    let mut message = [Val::ZERO; 1 + PRIVATE_LIMBS];
    message[0] = context;
    for (field, &limb) in message[1..].iter_mut().zip(limbs) {
        *field = Val::from_u16(limb);
    }
    message
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for DepositLike {
    type Witness = [u16; PRIVATE_LIMBS];

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        decode_limbs(bytes).ok_or(P3Error::InvalidLength)
    }

    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        if expected.len() != PUBLIC_COUNT {
            return Err(P3Error::InvalidPublicValues);
        }

        let mut trace = vec![Val::ZERO; ROWS * WIDTH];
        let message = commit_message(expected[0], witness);
        let (range, rest) = trace.split_at_mut(WIDTH);
        range[RANGE_PHASE] = Val::ONE;
        range[LIMB_COLUMNS..RECEIPT_PHASE].copy_from_slice(&message[1..]);
        for (limbs, inverse) in witness
            .chunks_exact(LIMBS)
            .zip(&mut range[INVERSES..PAYLOAD])
        {
            let sum = limbs.iter().map(|&limb| u64::from(limb)).sum::<u64>();
            *inverse = Val::new(sum).try_inverse().unwrap_or(Val::ZERO);
        }
        fill_range_bits(witness, &mut range[PAYLOAD..PAYLOAD + RANGE_BITS]);

        let (commit, rest) = rest.split_at_mut(WIDTH);
        commit[COMMIT_PHASE] = Val::ONE;
        commit[LIMB_COLUMNS..RECEIPT_PHASE].copy_from_slice(&message[1..]);
        let _ = COMMIT
            .write(&mut commit[PAYLOAD..], &message)
            .expect("fixed commitment shape");

        let receipt = &mut rest[(ROWS - 3) * WIDTH..];
        receipt[RECEIPT_PHASE] = Val::ONE;
        let _ = RECEIPT
            .write(
                &mut receipt[PAYLOAD..PAYLOAD + RECEIPT.width()],
                &expected[..PUBLIC_RECEIPT],
            )
            .expect("fixed receipt shape");
        Ok(RowMajorMatrix::new(trace, WIDTH))
    }
}

#[cfg(not(feature = "verify-only"))]
fn fixture_public(context: Val, limbs: &[u16; PRIVATE_LIMBS]) -> [Val; PUBLIC_COUNT] {
    let mut public = [Val::ZERO; PUBLIC_COUNT];
    public[0] = context;
    let message = commit_message(context, limbs);
    public[PUBLIC_AMOUNT..PUBLIC_COMMITMENT].copy_from_slice(&message[1 + AMOUNT..]);
    let digest = sponge(0x1001, &message).expect("fixed commitment shape");
    public[PUBLIC_COMMITMENT..PUBLIC_RECEIPT].copy_from_slice(&digest);
    let receipt = sponge(0x1002, &public[..PUBLIC_RECEIPT]).expect("fixed receipt shape");
    public[PUBLIC_RECEIPT..].copy_from_slice(&receipt);
    public
}

/// Deterministic, public demonstration inputs. Proof randomness still comes
/// from the normal system CSPRNG.
#[cfg(not(feature = "verify-only"))]
pub fn fixture() -> ([u8; WITNESS_BYTES], [Val; PUBLIC_COUNT]) {
    let mut witness = [u8::MAX; WITNESS_BYTES];
    for (index, byte) in witness[2 * KEY..2 * AMOUNT].iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(17).wrapping_add(1);
    }
    let limbs = DepositLike::decode_witness(&witness).expect("fixed fixture encoding");
    (witness, fixture_public(Val::new(101), &limbs))
}

#[cfg(all(test, not(feature = "verify-only")))]
mod tests {
    use super::*;
    use p3_air::check_all_constraints;
    use rust_crypto_ffi::plonky3::application;

    #[test]
    fn deposit_proves_full_width_amount_and_binds_every_public_limb() {
        let (witness, public) = fixture();
        assert!(witness[2 * AMOUNT..].iter().all(|&byte| byte == 255));
        let expected = application::encode_public_values::<DepositLike>(&public).unwrap();
        let proof = application::prove::<DepositLike>(&witness, &expected).unwrap();
        assert!(proof.len() <= DESCRIPTOR.limits.max_proof_bytes as usize);
        application::validate_proof::<DepositLike>(&proof).unwrap();
        application::verify::<DepositLike>(&proof, &expected).unwrap();
        for i in 0..public.len() {
            let mut altered = public;
            altered[i] = if (PUBLIC_AMOUNT..PUBLIC_COMMITMENT).contains(&i) {
                Val::ZERO
            } else {
                altered[i] + Val::ONE
            };
            let expected = application::encode_public_values::<DepositLike>(&altered).unwrap();
            assert_eq!(
                application::verify::<DepositLike>(&proof, &expected),
                Err(P3Error::VerificationFailed)
            );
        }
    }

    #[test]
    fn modified_rows_cannot_bypass_copy_range_or_padding_constraints() {
        let (bytes, public) = fixture();
        let witness = DepositLike::decode_witness(&bytes).unwrap();
        let original = DepositLike::build_trace(&witness, &public).unwrap();
        assert!(check_all_constraints(&DepositAir, &original, &public, Some(1)).is_ok());

        // Recompute commitment and receipt from a different opening, then
        // restore row 0. A copied key limb must still reject this trace.
        let mut different = witness;
        different[KEY] ^= 1;
        let modified_public = fixture_public(public[0], &different);
        let mut mixed = DepositLike::build_trace(&different, &modified_public).unwrap();
        mixed.values[..WIDTH].copy_from_slice(&original.values[..WIDTH]);
        assert!(!check_all_constraints(&DepositAir, &mixed, &modified_public, Some(1)).is_ok());

        for column in [PAYLOAD, 2 * WIDTH + PAYLOAD] {
            let mut invalid = original.clone();
            invalid.values[column] += Val::ONE;
            assert!(!check_all_constraints(&DepositAir, &invalid, &public, Some(1)).is_ok());
        }
    }

    #[test]
    fn last_row_receipt_digest_limb_is_bound() {
        let (bytes, public) = fixture();
        let witness = DepositLike::decode_witness(&bytes).unwrap();
        let original = DepositLike::build_trace(&witness, &public).unwrap();
        assert!(check_all_constraints(&DepositAir, &original, &public, Some(1)).is_ok());

        // Mutate exactly one digest limb of the receipt hash on row 127.
        let column = (ROWS - 1) * WIDTH + PAYLOAD + RECEIPT.digest_offset();
        let mut invalid = original.clone();
        invalid.values[column] += Val::ONE;
        assert!(
            !check_all_constraints(&DepositAir, &invalid, &public, Some(1)).is_ok(),
            "receipt digest limb {column} was not bound"
        );
    }

    #[test]
    fn row_one_commitment_digest_limbs_are_bound_individually() {
        let (bytes, public) = fixture();
        let witness = DepositLike::decode_witness(&bytes).unwrap();
        let original = DepositLike::build_trace(&witness, &public).unwrap();
        assert!(check_all_constraints(&DepositAir, &original, &public, Some(1)).is_ok());

        // Row 1 is the COMMIT_PHASE row. Its payload stores the commitment
        // digest at `COMMIT.digest_offset()`. Mutate one digest limb at a time
        // so the commitment hash constraints (and the public binding) must
        // reject each single-cell change.
        for limb in 0..4 {
            let column = WIDTH + PAYLOAD + COMMIT.digest_offset() + limb;
            let mut invalid = original.clone();
            invalid.values[column] += Val::ONE;
            assert!(
                !check_all_constraints(&DepositAir, &invalid, &public, Some(1)).is_ok(),
                "row 1 commitment digest limb {limb} was not bound"
            );
        }
    }

    #[test]
    fn zero_amount_rejected_after_recomputing_hashes() {
        let (mut bytes, _) = fixture();
        bytes[2 * AMOUNT..].fill(0);
        let witness = DepositLike::decode_witness(&bytes).unwrap();
        let public = fixture_public(Val::new(101), &witness);
        let expected = application::encode_public_values::<DepositLike>(&public).unwrap();
        let trace = DepositLike::build_trace(&witness, &public).unwrap();
        assert!(!check_all_constraints(&DepositAir, &trace, &public, Some(1)).is_ok());
        assert_eq!(
            application::prove::<DepositLike>(&bytes, &expected),
            Err(P3Error::InvalidWitness)
        );
    }
}
