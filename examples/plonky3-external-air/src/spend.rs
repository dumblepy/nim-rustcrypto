//! Synthetic spend fixture. Publication, uniqueness, and expiry policy are
//! handled by the application; this AIR binds only its listed relations.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    application_hash::SpongeLayout,
    application_uint::{UIntColumns, assert_all_zero, assert_checked_add},
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
};
#[cfg(not(feature = "verify-only"))]
use {
    p3_field::PrimeField64,
    p3_matrix::dense::RowMajorMatrix,
    rust_crypto_ffi::plonky3::{
        application::ProverAir,
        application_hash::sponge,
        application_uint::{decode_limbs, fill_all_zero, fill_checked_add, fill_range_bits},
        profile::{MERKLE_DEPTH, decode_field_elem},
        error::P3Error,
    },
};

#[cfg(not(feature = "verify-only"))]
use crate::merkle_pair::MembershipPath;
use crate::merkle_pair::MerklePairLayout;
use crate::{DEPENDENCY_DIGEST, SOURCE_DIGEST};

pub const COMMIT_DOMAIN: u32 = 0x1010;
pub const TAG_DOMAIN: u32 = 0x1011;
const COMMIT: SpongeLayout = SpongeLayout::new(COMMIT_DOMAIN, 7).unwrap();
const TAG: SpongeLayout = SpongeLayout::new(TAG_DOMAIN, 7).unwrap();
const MERKLE: MerklePairLayout = MerklePairLayout::new();
const HASH_STEPS: usize = 6;
const PRIVATE_START: usize = HASH_STEPS;
const NOTE_WORDS: usize = 6;
const MERKLE_LEAVES: usize = PRIVATE_START + 4 * NOTE_WORDS;
const DUMMIES: usize = MERKLE_LEAVES + 8;
const PRIVATE_END: usize = DUMMIES + 2;
const AMOUNTS: usize = PRIVATE_END;
const AMOUNT_WIDTH: usize = 4 + 64;
const CARRIES: usize = AMOUNTS + 7 * AMOUNT_WIDTH;
const DISTINCT: usize = CARRIES + 15;
const HASH_START: usize = DISTINCT + 13;
const MERKLE_START: usize = HASH_START + COMMIT.width();
const WIDTH: usize = MERKLE_START + MERKLE.width();
const ROWS: usize = 128;
const PUBLIC_COUNT: usize = 27;
const WITNESS_BYTES: usize = 4 * 24 + 2 + 2 * (32 * 32 + 32);

const CONTEXT: usize = 0;
const ROOT: usize = 1;
const TAGS: usize = 5;
const OUTPUTS: usize = 13;
const FEE: usize = 21;
const RECIPIENT: usize = 25;
const EXPIRY: usize = 26;

const fn schema(name: &'static str, encoding: ValueEncoding) -> SchemaField {
    SchemaField { name, encoding }
}

use ValueEncoding::{Bool, Digest4, Field, U64};

const fn next_columns() -> [u32; WIDTH] {
    let mut cols = [0; WIDTH];
    let mut index = 0;
    while index < WIDTH {
        cols[index] = index as u32;
        index += 1;
    }
    cols
}

static DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: 4,
    air_revision: 1,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"p3-spend-like-layout-version-01!",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-external-example01",
    public_schema: &[
        schema("context", Field),
        schema("root", Digest4),
        schema("tag_0", Digest4),
        schema("tag_1", Digest4),
        schema("output_0", Digest4),
        schema("output_1", Digest4),
        schema("fee", U64),
        schema("recipient", Field),
        schema("expiry", Field),
    ],
    witness_schema: &[
        schema("input_0_key", Field),
        schema("input_0_rho", Field),
        schema("input_0_amount", U64),
        schema("input_1_key", Field),
        schema("input_1_rho", Field),
        schema("input_1_amount", U64),
        schema("output_0_owner", Field),
        schema("output_0_rho", Field),
        schema("output_0_amount", U64),
        schema("output_1_owner", Field),
        schema("output_1_rho", Field),
        schema("output_1_amount", U64),
        schema("dummy_0", Bool),
        schema("dummy_1", Bool),
        // 32 ordered sibling digests and 32 direction bytes per independent path.
        schema("path0_00", Digest4),
        schema("path0_01", Digest4),
        schema("path0_02", Digest4),
        schema("path0_03", Digest4),
        schema("path0_04", Digest4),
        schema("path0_05", Digest4),
        schema("path0_06", Digest4),
        schema("path0_07", Digest4),
        schema("path0_08", Digest4),
        schema("path0_09", Digest4),
        schema("path0_10", Digest4),
        schema("path0_11", Digest4),
        schema("path0_12", Digest4),
        schema("path0_13", Digest4),
        schema("path0_14", Digest4),
        schema("path0_15", Digest4),
        schema("path0_16", Digest4),
        schema("path0_17", Digest4),
        schema("path0_18", Digest4),
        schema("path0_19", Digest4),
        schema("path0_20", Digest4),
        schema("path0_21", Digest4),
        schema("path0_22", Digest4),
        schema("path0_23", Digest4),
        schema("path0_24", Digest4),
        schema("path0_25", Digest4),
        schema("path0_26", Digest4),
        schema("path0_27", Digest4),
        schema("path0_28", Digest4),
        schema("path0_29", Digest4),
        schema("path0_30", Digest4),
        schema("path0_31", Digest4),
        schema("path0_directions", ValueEncoding::Bytes32),
        schema("path1_00", Digest4),
        schema("path1_01", Digest4),
        schema("path1_02", Digest4),
        schema("path1_03", Digest4),
        schema("path1_04", Digest4),
        schema("path1_05", Digest4),
        schema("path1_06", Digest4),
        schema("path1_07", Digest4),
        schema("path1_08", Digest4),
        schema("path1_09", Digest4),
        schema("path1_10", Digest4),
        schema("path1_11", Digest4),
        schema("path1_12", Digest4),
        schema("path1_13", Digest4),
        schema("path1_14", Digest4),
        schema("path1_15", Digest4),
        schema("path1_16", Digest4),
        schema("path1_17", Digest4),
        schema("path1_18", Digest4),
        schema("path1_19", Digest4),
        schema("path1_20", Digest4),
        schema("path1_21", Digest4),
        schema("path1_22", Digest4),
        schema("path1_23", Digest4),
        schema("path1_24", Digest4),
        schema("path1_25", Digest4),
        schema("path1_26", Digest4),
        schema("path1_27", Digest4),
        schema("path1_28", Digest4),
        schema("path1_29", Digest4),
        schema("path1_30", Digest4),
        schema("path1_31", Digest4),
        schema("path1_directions", ValueEncoding::Bytes32),
    ],
    shape: AirShape {
        trace_rows: ROWS as u32,
        committed_degree_bits: 8,
        trace_width: WIDTH as u32,
        public_count: PUBLIC_COUNT as u32,
        max_constraint_degree: 8,
        constraint_count_bound: 8192,
        quotient_chunks: 16,
        next_row_columns: &next_columns(),
    },
    limits: AirLimits {
        witness_bytes: WITNESS_BYTES as u32,
        public_bytes: 62 + PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 20,
        max_decode_alloc_bytes: 2 << 20,
    },
};

pub struct Spend;
pub struct SpendAir;

impl ApprovedAir for Spend {
    type Air = SpendAir;
    fn descriptor() -> &'static AirDescriptor {
        &DESCRIPTOR
    }
    fn air() -> SpendAir {
        SpendAir
    }
}

impl BaseAir<Val> for SpendAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        PUBLIC_COUNT
    }
}

fn note_offset(index: usize) -> usize {
    PRIVATE_START + index * NOTE_WORDS
}

fn amount_offset(index: usize) -> usize {
    AMOUNTS + index * AMOUNT_WIDTH
}

fn note_message<T: Clone>(row: &[T], context: &T, note: usize) -> [T; 7] {
    let offset = note_offset(note);
    core::array::from_fn(|i| {
        if i == 0 {
            context.clone()
        } else {
            row[offset + i - 1].clone()
        }
    })
}

fn tag_message<T: Clone>(row: &[T], public: &[T], input: usize, zero: T) -> [T; 7] {
    let offset = note_offset(input);
    [
        public[CONTEXT].clone(),
        row[offset].clone(),
        row[offset + 1].clone(),
        public[RECIPIENT].clone(),
        public[EXPIRY].clone(),
        zero.clone(),
        zero,
    ]
}

impl<AB: AirBuilder<F = Val>> Air<AB> for SpendAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row = main.current_slice();
        let next = main.next_slice();
        let expr: Vec<AB::Expr> = row[..HASH_START].iter().map(|&x| x.into()).collect();
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let root = core::array::from_fn(|i| public[ROOT + i].clone());
        MERKLE.eval(builder, &row[MERKLE_START..], &next[MERKLE_START..], &root);

        let first = &expr[0];
        builder.when_first_row().assert_one(first.clone());
        for i in 1..HASH_STEPS {
            builder.when_first_row().assert_zero(row[i]);
            builder.when_transition().assert_eq(next[i], row[i - 1]);
        }
        builder.when_transition().assert_zero(next[0]);
        let mut hash_active = AB::Expr::ZERO;
        for selector in &expr[..HASH_STEPS] {
            hash_active += selector.clone();
        }
        let copy = hash_active.clone() - expr[HASH_STEPS - 1].clone();
        for i in PRIVATE_START..PRIVATE_END {
            builder
                .when_transition()
                .when(copy.clone())
                .assert_eq(next[i], row[i]);
            builder
                .when(AB::Expr::ONE - hash_active.clone())
                .assert_zero(row[i]);
        }
        for &cell in &row[AMOUNTS..HASH_START] {
            builder
                .when(AB::Expr::ONE - first.clone())
                .assert_zero(cell);
        }
        for &cell in &row[HASH_START..MERKLE_START] {
            builder
                .when(AB::Expr::ONE - hash_active.clone())
                .assert_zero(cell);
        }

        let mut first_row = builder.when(first.clone());
        for lane in 0..2 {
            let leaf = MERKLE.leaf(&row[MERKLE_START..], lane);
            let dummy = MERKLE.dummy(&row[MERKLE_START..], lane);
            first_row.assert_eq(row[DUMMIES + lane], dummy);
            for i in 0..4 {
                first_row.assert_eq(row[MERKLE_LEAVES + lane * 4 + i], leaf[i]);
            }
            let note = note_offset(lane);
            for &cell in &row[note..note + NOTE_WORDS] {
                first_row.when(dummy).assert_zero(cell);
            }
        }
        for index in 0..5 {
            let amount = amount_offset(index);
            for limb in 0..4 {
                let expected = if index < 4 {
                    expr[note_offset(index) + 2 + limb].clone()
                } else {
                    public[FEE + limb].clone()
                };
                first_row.assert_eq(row[amount + limb], expected);
            }
        }
        let columns = |index| {
            let offset = amount_offset(index);
            UIntColumns {
                limbs: &expr[offset..offset + 4],
                bits: &expr[offset + 4..offset + AMOUNT_WIDTH],
            }
        };
        for (i, (a, b, sum)) in [(0, 1, 5), (2, 3, 6), (6, 4, 5)].into_iter().enumerate() {
            let carries = CARRIES + 5 * i;
            assert_checked_add(
                &mut first_row,
                columns(a),
                columns(b),
                columns(sum),
                &expr[carries..carries + 5],
            );
        }
        let diffs = core::array::from_fn::<_, 4, _>(|i| {
            public[TAGS + i].clone() - public[TAGS + 4 + i].clone()
        });
        let all_zero = assert_all_zero(
            &mut first_row,
            &diffs,
            &expr[DISTINCT..DISTINCT + 4],
            &expr[DISTINCT + 4..DISTINCT + 8],
            &expr[DISTINCT + 8..DISTINCT + 13],
        );
        first_row.assert_zero(all_zero);

        let hash_row = &row[HASH_START..MERKLE_START];
        for index in 0..4 {
            let mut selected = builder.when(expr[index].clone());
            let message = note_message(&expr, &public[CONTEXT], index);
            let digest = COMMIT.eval(&mut selected, hash_row, &message);
            for limb in 0..4 {
                if index < 2 {
                    selected
                        .when(AB::Expr::ONE - row[DUMMIES + index])
                        .assert_eq(digest[limb], row[MERKLE_LEAVES + index * 4 + limb]);
                } else {
                    selected.assert_eq(
                        digest[limb],
                        public[OUTPUTS + 4 * (index - 2) + limb].clone(),
                    );
                }
            }
        }
        for lane in 0..2 {
            let mut selected = builder.when(expr[4 + lane].clone());
            let message = tag_message(&expr, &public, lane, AB::Expr::ZERO);
            let digest = TAG.eval(&mut selected, hash_row, &message);
            for limb in 0..4 {
                selected.assert_eq(digest[limb], public[TAGS + 4 * lane + limb].clone());
            }
        }
    }
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for Spend {
    type Witness = Vec<u8>;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        if bytes.len() != WITNESS_BYTES {
            return Err(P3Error::InvalidLength);
        }
        Ok(bytes.to_vec())
    }

    fn build_trace(
        witness: &Self::Witness,
        public: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        let mut private = [Val::ZERO; PRIVATE_END - PRIVATE_START];
        let mut amounts = [[0u16; 4]; 7];
        for (index, bytes) in witness[..96].chunks_exact(24).enumerate() {
            let offset = index * NOTE_WORDS;
            private[offset] = decode_field_elem(&bytes[..8]).ok_or(P3Error::InvalidWitness)?;
            private[offset + 1] =
                decode_field_elem(&bytes[8..16]).ok_or(P3Error::InvalidWitness)?;
            amounts[index] = decode_limbs(&bytes[16..]).ok_or(P3Error::InvalidWitness)?;
            for (i, limb) in amounts[index].into_iter().enumerate() {
                private[offset + 2 + i] = Val::from_u16(limb);
            }
        }

        let mut paths = [MembershipPath {
            leaf: [Val::ZERO; 4],
            siblings: [[Val::ZERO; 4]; MERKLE_DEPTH],
            directions: [false; MERKLE_DEPTH],
            dummy: false,
        }; 2];
        for (lane, path) in paths.iter_mut().enumerate() {
            let bytes = &witness[98 + lane * 1056..98 + (lane + 1) * 1056];
            path.dummy = witness[96 + lane] == 1;
            private[DUMMIES - PRIVATE_START + lane] = Val::from_bool(path.dummy);
            for (level, encoded) in bytes[..1024].chunks_exact(32).enumerate() {
                for (i, field) in encoded.chunks_exact(8).enumerate() {
                    path.siblings[level][i] =
                        decode_field_elem(field).ok_or(P3Error::InvalidWitness)?;
                }
                path.directions[level] = match bytes[1024 + level] {
                    0 => false,
                    1 => true,
                    _ => return Err(P3Error::InvalidWitness),
                };
            }
            if !path.dummy {
                let message = core::array::from_fn::<_, 7, _>(|i| {
                    if i == 0 {
                        public[CONTEXT]
                    } else {
                        private[lane * NOTE_WORDS + i - 1]
                    }
                });
                path.leaf = sponge(COMMIT_DOMAIN, &message).ok_or(P3Error::InvalidWitness)?;
            }
            let offset = MERKLE_LEAVES - PRIVATE_START + lane * 4;
            private[offset..offset + 4].copy_from_slice(&path.leaf);
        }

        let mut trace = vec![Val::ZERO; ROWS * WIDTH];
        MERKLE
            .write(&mut trace, WIDTH, MERKLE_START, &paths)
            .ok_or(P3Error::InvalidWitness)?;
        for (step, row) in trace.chunks_exact_mut(WIDTH).take(HASH_STEPS).enumerate() {
            row[step] = Val::ONE;
            row[PRIVATE_START..PRIVATE_END].copy_from_slice(&private);
            let (layout, message) = if step < 4 {
                (COMMIT, note_message(row, &public[CONTEXT], step))
            } else {
                (TAG, tag_message(row, public, step - 4, Val::ZERO))
            };
            layout
                .write(&mut row[HASH_START..MERKLE_START], &message)
                .ok_or(P3Error::InvalidWitness)?;
        }

        let row = &mut trace[..WIDTH];
        for i in 0..4 {
            amounts[4][i] = public[FEE + i].as_canonical_u64() as u16;
        }
        amounts[5] = fill_checked_add(&amounts[0], &amounts[1], &mut row[CARRIES..CARRIES + 5])
            .ok_or(P3Error::InvalidWitness)?;
        amounts[6] = fill_checked_add(
            &amounts[2],
            &amounts[3],
            &mut row[CARRIES + 5..CARRIES + 10],
        )
        .ok_or(P3Error::InvalidWitness)?;
        fill_checked_add(
            &amounts[6],
            &amounts[4],
            &mut row[CARRIES + 10..CARRIES + 15],
        )
        .ok_or(P3Error::InvalidWitness)?;
        for (index, amount) in amounts.iter().enumerate() {
            let offset = amount_offset(index);
            for (i, limb) in amount.iter().copied().enumerate() {
                row[offset + i] = Val::from_u16(limb);
            }
            fill_range_bits(amount, &mut row[offset + 4..offset + AMOUNT_WIDTH]);
        }
        let diffs = core::array::from_fn::<_, 4, _>(|i| public[TAGS + i] - public[TAGS + 4 + i]);
        let (flags, tail) = row[DISTINCT..HASH_START].split_at_mut(4);
        let (inverses, prefixes) = tail.split_at_mut(4);
        fill_all_zero(&diffs, flags, inverses, prefixes);
        Ok(RowMajorMatrix::new(trace, WIDTH))
    }
}

/// Synthetic non-adjacent paths and independently constructed public statement.
#[cfg(not(feature = "verify-only"))]
pub fn fixture() -> (Vec<u8>, Vec<u8>) {
    use p3_field::PrimeField64;
    use rust_crypto_ffi::plonky3::{application, application_hash::merkle_compress};

    let notes = [(3u64, 30u64, 100u64), (5, 50, 30), (7, 70, 77), (9, 90, 50)];
    let mut witness = Vec::new();
    let mut leaves = [[Val::ZERO; 4]; 4];
    let context = Val::from_u16(13);
    let recipient = Val::from_u16(4);
    let expiry = Val::from_u16(601);
    for (leaf, (key, rho, amount)) in leaves.iter_mut().zip(notes) {
        for word in [key, rho, amount] {
            witness.extend_from_slice(&word.to_le_bytes());
        }
        let mut message = [Val::ZERO; 7];
        message[..3].copy_from_slice(&[context, Val::new(key), Val::new(rho)]);
        for (value, pair) in message[3..]
            .iter_mut()
            .zip(amount.to_le_bytes().chunks_exact(2))
        {
            *value = Val::from_u16(u16::from_le_bytes([pair[0], pair[1]]));
        }
        *leaf = sponge(COMMIT_DOMAIN, &message).unwrap();
    }
    witness.extend_from_slice(&[0, 0]);

    let mut siblings = [[[Val::ZERO; 4]; MERKLE_DEPTH]; 2];
    let mut directions = [[false; MERKLE_DEPTH]; 2];
    let mut branch = [leaves[0], leaves[1]];
    for lane in 0..2 {
        for level in 0..MERKLE_DEPTH - 1 {
            let sibling =
                core::array::from_fn(|limb| Val::from_usize(1 + lane * 128 + level * 4 + limb));
            let right = (lane + level) % 2 != 0;
            siblings[lane][level] = sibling;
            directions[lane][level] = right;
            branch[lane] = if right {
                merkle_compress(&sibling, &branch[lane])
            } else {
                merkle_compress(&branch[lane], &sibling)
            };
        }
    }
    siblings[0][MERKLE_DEPTH - 1] = branch[1];
    siblings[1][MERKLE_DEPTH - 1] = branch[0];
    directions[1][MERKLE_DEPTH - 1] = true;
    let root = merkle_compress(&branch[0], &branch[1]);

    for lane in 0..2 {
        for word in siblings[lane].iter().flatten() {
            witness.extend_from_slice(&word.as_canonical_u64().to_le_bytes());
        }
        witness.extend(directions[lane].iter().map(|&right| u8::from(right)));
    }
    let mut public = vec![context];
    public.extend(root);
    for (key, rho, _) in &notes[..2] {
        public.extend(
            sponge(
                TAG_DOMAIN,
                &[
                    context,
                    Val::new(*key),
                    Val::new(*rho),
                    recipient,
                    expiry,
                    Val::ZERO,
                    Val::ZERO,
                ],
            )
            .unwrap(),
        );
    }
    public.extend(leaves[2]);
    public.extend(leaves[3]);
    public.extend([
        Val::from_u16(3),
        Val::ZERO,
        Val::ZERO,
        Val::ZERO,
        recipient,
        expiry,
    ]);
    (
        witness,
        application::encode_public_values::<Spend>(&public).unwrap(),
    )
}

#[cfg(all(test, not(feature = "verify-only")))]
mod tests {
    use super::*;
    use p3_air::check_all_constraints;
    use rust_crypto_ffi::plonky3::{
        application, application_hash::Digest, descriptor::APPLICATION_HEADER_BYTES,
    };

    #[test]
    fn independent_paths_and_amount_conservation() {
        let (witness, public) = fixture();
        let values = DESCRIPTOR
            .decode_public_body(&public[APPLICATION_HEADER_BYTES..])
            .unwrap();
        let trace = Spend::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendAir, &trace, &values, Some(1)).is_ok());
        let proof = application::prove::<Spend>(&witness, &public).unwrap();
        application::verify::<Spend>(&proof, &public).unwrap();

        for index in 0..PUBLIC_COUNT {
            let mut wrong_values = values.clone();
            wrong_values[index] += Val::ONE;
            let wrong = application::encode_public_values::<Spend>(&wrong_values).unwrap();
            assert_eq!(
                application::verify::<Spend>(&proof, &wrong),
                Err(P3Error::VerificationFailed)
            );
            assert!(!check_all_constraints(&SpendAir, &trace, &wrong_values, Some(1)).is_ok());
        }
    }

    #[test]
    fn every_private_note_word_is_bound_after_hash_recomputation() {
        let (witness, public) = fixture();
        let values = DESCRIPTOR
            .decode_public_body(&public[APPLICATION_HEADER_BYTES..])
            .unwrap();
        // Each note has independent key, randomness and amount words. Rebuild
        // all dependent hash rows, retaining the independently expected public
        // statement, so rejection cannot rely on an inconsistent round trace.
        for note in 0..4 {
            for word in 0..3 {
                let mut changed = witness.clone();
                changed[note * 24 + word * 8] ^= 1;
                let trace = Spend::build_trace(&changed, &values).unwrap();
                assert!(
                    !check_all_constraints(&SpendAir, &trace, &values, Some(1)).is_ok(),
                    "unbound private note {note}, word {word}"
                );
            }
        }
    }

    #[test]
    fn altered_paths_with_recomputed_hashes_fail_at_each_level() {
        let (witness, public) = fixture();
        let values = DESCRIPTOR
            .decode_public_body(&public[APPLICATION_HEADER_BYTES..])
            .unwrap();
        for lane in 0..2 {
            for level in 0..MERKLE_DEPTH {
                for offset in [level * 32 + 8, 1024 + level] {
                    let mut changed = witness.clone();
                    changed[98 + lane * 1056 + offset] ^= 1;
                    let recomputed = Spend::build_trace(&changed, &values).unwrap();
                    assert!(
                        !check_all_constraints(&SpendAir, &recomputed, &values, Some(1)).is_ok()
                    );
                }
            }
        }
        for (index, value) in [(96, 1), (16, 101), (98 + 1024, 2)] {
            let mut malformed = witness.clone();
            malformed[index] = value;
            assert_eq!(
                application::prove::<Spend>(&malformed, &public),
                Err(P3Error::InvalidWitness)
            );
        }
    }

    const MERKLE_HEADER: usize = 4;
    const LANE_WIDTH: usize = (MERKLE.width() - MERKLE_HEADER) / 2;
    // Header offsets (shared by both lanes).
    const MERKLE_STEP: usize = 0;
    const MERKLE_ACTIVE: usize = 1;
    const MERKLE_TERMINAL: usize = 2;
    const MERKLE_TERMINAL_INV: usize = 3;
    // Lane-local offsets. These mirror the private constants in
    // `application_merkle.rs`, where `HEADER` precedes each `HASH + sponge`
    // lane. Test-only: keep in sync if that layout is revised.
    const MERKLE_CURRENT: usize = 0;
    const MERKLE_SIBLING: usize = 4;
    const MERKLE_DIRECTION: usize = 8;
    const MERKLE_DUMMY: usize = 9;
    const MERKLE_HASH: usize = 10;

    fn merkle_column(lane: usize, within: usize) -> usize {
        MERKLE_START + MERKLE_HEADER + lane * LANE_WIDTH + within
    }

    #[derive(Clone, Copy)]
    struct Note {
        key: u64,
        rho: u64,
        amount: u64,
    }

    const ZERO_NOTE: Note = Note {
        key: 0,
        rho: 0,
        amount: 0,
    };

    fn limbs_of(amount: u64) -> [u16; 4] {
        decode_limbs(&amount.to_le_bytes()).unwrap()
    }

    fn note_leaf(context: Val, note: Note) -> Digest {
        let mut message = [Val::ZERO; 7];
        message[0] = context;
        message[1] = Val::new(note.key);
        message[2] = Val::new(note.rho);
        for (value, limb) in message[3..].iter_mut().zip(limbs_of(note.amount)) {
            *value = Val::from_u16(limb);
        }
        sponge(COMMIT_DOMAIN, &message).unwrap()
    }

    fn note_tag(context: Val, note: Note, recipient: Val, expiry: Val) -> Digest {
        sponge(
            TAG_DOMAIN,
            &[
                context,
                Val::new(note.key),
                Val::new(note.rho),
                recipient,
                expiry,
                Val::ZERO,
                Val::ZERO,
            ],
        )
        .unwrap()
    }

    fn push_note(witness: &mut Vec<u8>, note: Note) {
        witness.extend_from_slice(&Val::new(note.key).as_canonical_u64().to_le_bytes());
        witness.extend_from_slice(&Val::new(note.rho).as_canonical_u64().to_le_bytes());
        witness.extend_from_slice(&note.amount.to_le_bytes());
    }

    fn path_sibling(lane: usize, level: usize) -> Digest {
        core::array::from_fn(|limb| Val::from_usize(1 + lane * 257 + level * 11 + limb))
    }

    /// Rebuild both paths from scratch. A dummy lane has the unique empty
    /// input (zero note, zero leaf, zero siblings and directions) required by
    /// `MerklePairLayout`. The public root is recomputed from the remaining
    /// active lane; the AIR deliberately does not bind a dummy lane's terminal
    /// hash to the root, because a disabled input makes no membership claim.
    fn statement_fixture(
        notes: [Note; 4],
        dummies: [bool; 2],
        context: Val,
        recipient: Val,
        expiry: Val,
        fee: u64,
    ) -> (Vec<u8>, Vec<Val>) {
        use rust_crypto_ffi::plonky3::application_hash::merkle_compress;
        assert!(
            !(dummies[0] && dummies[1]),
            "at least one lane must be active"
        );
        let effective: [Note; 4] = core::array::from_fn(|index| {
            if index < 2 && dummies[index] {
                ZERO_NOTE
            } else {
                notes[index]
            }
        });
        let leaves: [Digest; 4] =
            core::array::from_fn(|index| note_leaf(context, effective[index]));
        let mut witness = Vec::with_capacity(WITNESS_BYTES);
        for note in effective {
            push_note(&mut witness, note);
        }
        witness.extend(dummies.iter().map(|&dummy| u8::from(dummy)));

        let active = [!dummies[0], !dummies[1]];
        let mut siblings = [[[Val::ZERO; 4]; MERKLE_DEPTH]; 2];
        let mut directions = [[false; MERKLE_DEPTH]; 2];
        let mut branch = [leaves[0], leaves[1]];
        for lane in 0..2 {
            if !active[lane] {
                branch[lane] = [Val::ZERO; 4];
                continue;
            }
            for level in 0..MERKLE_DEPTH - 1 {
                let sibling = path_sibling(lane, level);
                let right = (lane + level) % 2 != 0;
                siblings[lane][level] = sibling;
                directions[lane][level] = right;
                branch[lane] = if right {
                    merkle_compress(&sibling, &branch[lane])
                } else {
                    merkle_compress(&branch[lane], &sibling)
                };
            }
        }
        let root = match active {
            [true, true] => {
                siblings[0][MERKLE_DEPTH - 1] = branch[1];
                siblings[1][MERKLE_DEPTH - 1] = branch[0];
                directions[1][MERKLE_DEPTH - 1] = true;
                merkle_compress(&branch[0], &branch[1])
            }
            [true, false] => {
                let sibling = path_sibling(0, MERKLE_DEPTH - 1);
                siblings[0][MERKLE_DEPTH - 1] = sibling;
                merkle_compress(&branch[0], &sibling)
            }
            [false, true] => {
                let sibling = path_sibling(1, MERKLE_DEPTH - 1);
                siblings[1][MERKLE_DEPTH - 1] = sibling;
                merkle_compress(&branch[1], &sibling)
            }
            [false, false] => unreachable!(),
        };
        for lane in 0..2 {
            for word in siblings[lane].iter().flatten() {
                witness.extend_from_slice(&word.as_canonical_u64().to_le_bytes());
            }
            witness.extend(directions[lane].iter().map(|&right| u8::from(right)));
        }
        assert_eq!(witness.len(), WITNESS_BYTES);

        let mut public = vec![context];
        public.extend(root);
        for tag in [
            note_tag(context, effective[0], recipient, expiry),
            note_tag(context, effective[1], recipient, expiry),
        ] {
            public.extend(tag);
        }
        public.extend(leaves[2]);
        public.extend(leaves[3]);
        for limb in limbs_of(fee) {
            public.push(Val::from_u16(limb));
        }
        public.push(recipient);
        public.push(expiry);
        assert_eq!(public.len(), PUBLIC_COUNT);
        (witness, public)
    }

    fn decode_public(public: &[u8]) -> Vec<Val> {
        DESCRIPTOR
            .decode_public_body(&public[APPLICATION_HEADER_BYTES..])
            .unwrap()
    }

    #[test]
    fn honest_dummy_input_lane_proves_with_recomputed_root() {
        let notes = [
            Note {
                key: 3,
                rho: 30,
                amount: 0,
            },
            Note {
                key: 5,
                rho: 50,
                amount: 100,
            },
            Note {
                key: 7,
                rho: 70,
                amount: 77,
            },
            Note {
                key: 9,
                rho: 90,
                amount: 20,
            },
        ];
        let (witness, public_values) = statement_fixture(
            notes,
            [true, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        let public = application::encode_public_values::<Spend>(&public_values).unwrap();
        let values = decode_public(&public);
        let trace = Spend::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendAir, &trace, &values, Some(1)).is_ok());
        assert_eq!(trace.values[DUMMIES], Val::ONE);
        assert_eq!(trace.values[DUMMIES + 1], Val::ZERO);
        for cell in &trace.values[note_offset(0)..note_offset(0) + NOTE_WORDS] {
            assert_eq!(*cell, Val::ZERO, "dummy note word is not zero");
        }
        assert!(
            trace.values[MERKLE_LEAVES..MERKLE_LEAVES + 4]
                .iter()
                .all(|cell| *cell == Val::ZERO),
            "dummy leaf is not the zero digest"
        );
        let proof = application::prove::<Spend>(&witness, &public).unwrap();
        application::verify::<Spend>(&proof, &public).unwrap();
    }

    #[test]
    fn dummy_lane_with_nonzero_note_word_or_amount_is_rejected() {
        let notes = [
            Note {
                key: 3,
                rho: 30,
                amount: 0,
            },
            Note {
                key: 5,
                rho: 50,
                amount: 100,
            },
            Note {
                key: 7,
                rho: 70,
                amount: 77,
            },
            Note {
                key: 9,
                rho: 90,
                amount: 20,
            },
        ];
        let (witness, public_values) = statement_fixture(
            notes,
            [true, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        let values =
            decode_public(&application::encode_public_values::<Spend>(&public_values).unwrap());

        // Nonzero key word for the dummy input. Recompute the tag hash row so
        // the intended violation is the dummy note-zero constraint, not a tag
        // mismatch.
        let mut nonzero_word = witness.clone();
        nonzero_word[0] = 1;
        let mut updated = public_values.clone();
        updated[TAGS..TAGS + 4].copy_from_slice(&note_tag(
            values[CONTEXT],
            Note {
                key: 1,
                rho: 0,
                amount: 0,
            },
            values[RECIPIENT],
            values[EXPIRY],
        ));
        let updated_public = application::encode_public_values::<Spend>(&updated).unwrap();
        let trace = Spend::build_trace(&nonzero_word, &updated).unwrap();
        assert!(
            !check_all_constraints(&SpendAir, &trace, &updated, Some(1)).is_ok(),
            "dummy note word was not forced to zero"
        );
        assert_eq!(
            application::prove::<Spend>(&nonzero_word, &updated_public),
            Err(P3Error::InvalidWitness)
        );

        // Nonzero amount in the dummy input note.
        let mut nonzero_amount = witness.clone();
        nonzero_amount[16..24].copy_from_slice(&1u64.to_le_bytes());
        let public = application::encode_public_values::<Spend>(&public_values).unwrap();
        let trace = Spend::build_trace(&nonzero_amount, &values).unwrap();
        assert!(
            !check_all_constraints(&SpendAir, &trace, &values, Some(1)).is_ok(),
            "dummy amount was not forced to zero"
        );
        assert_eq!(
            application::prove::<Spend>(&nonzero_amount, &public),
            Err(P3Error::InvalidWitness)
        );
    }

    #[test]
    fn direction_byte_two_is_rejected_by_witness_and_trace_boolean() {
        let (witness, public) = fixture();
        let values = decode_public(&public);
        let mut malformed = witness.clone();
        malformed[98 + 1024] = 2;
        assert_eq!(
            Spend::build_trace(&malformed, &values).map(|_| ()),
            Err(P3Error::InvalidWitness)
        );
        assert_eq!(
            application::prove::<Spend>(&malformed, &public),
            Err(P3Error::InvalidWitness)
        );

        let trace = Spend::build_trace(&witness, &values).unwrap();
        for lane in 0..2 {
            let mut invalid = trace.clone();
            let column = MERKLE_START + MERKLE_HEADER + lane * LANE_WIDTH + MERKLE_DIRECTION;
            invalid.values[column] = Val::new(2);
            assert!(
                !check_all_constraints(&SpendAir, &invalid, &values, Some(1)).is_ok(),
                "direction column {column} accepted value 2"
            );
        }
    }

    #[test]
    fn merkle_padding_row_lane_cells_are_constrained() {
        let (witness, public) = fixture();
        let values = decode_public(&public);
        let honest = Spend::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendAir, &honest, &values, Some(1)).is_ok());

        // Rows at/after step 32 are post-terminal padding. `MerklePairLayout`
        // clears the whole lane there and eval re-imposes `lane_row == 0` while
        // ACTIVE is clear. These lane cells are not covered by the Spend-level
        // private/hash/amount padding rules, so mutating one isolates the
        // Merkle inactive-lane rule (and the step>=32 padding shape).
        for row in [33usize, 100] {
            for lane in 0..2 {
                for within in [MERKLE_CURRENT, MERKLE_SIBLING, MERKLE_HASH] {
                    let column = row * WIDTH + merkle_column(lane, within);
                    assert_eq!(
                        honest.values[column],
                        Val::ZERO,
                        "padding lane cell {column} is not zero in the honest trace"
                    );
                    let mut invalid = honest.clone();
                    invalid.values[column] = Val::ONE;
                    assert!(
                        !check_all_constraints(&SpendAir, &invalid, &values, Some(1)).is_ok(),
                        "Merkle padding row {row}, lane {lane}, column {within} was unconstrained"
                    );
                }
            }
        }
    }

    #[test]
    fn merkle_unused_lane_selector_and_zero_cells_are_constrained() {
        // Both fixture lanes are active, so their in-lane DUMMY selectors are
        // zero for the whole honest trace. Flipping the selector on an active
        // row contradicts the dummy-gated zero rules for current/sibling.
        let (witness, public) = fixture();
        let values = decode_public(&public);
        let honest = Spend::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendAir, &honest, &values, Some(1)).is_ok());
        for lane in 0..2 {
            let column = 10 * WIDTH + merkle_column(lane, MERKLE_DUMMY);
            assert_eq!(honest.values[column], Val::ZERO);
            let mut invalid = honest.clone();
            invalid.values[column] = Val::ONE;
            assert!(
                !check_all_constraints(&SpendAir, &invalid, &values, Some(1)).is_ok(),
                "unused DUMMY selector in lane {lane} was unconstrained"
            );
        }

        // A dummy lane is the unique empty input: its siblings and directions
        // stay zero. Mutating the first sibling of the dummy lane must be
        // rejected even though that lane's note and leaf are already zero.
        let notes = [
            Note {
                key: 3,
                rho: 30,
                amount: 0,
            },
            Note {
                key: 5,
                rho: 50,
                amount: 100,
            },
            Note {
                key: 7,
                rho: 70,
                amount: 77,
            },
            Note {
                key: 9,
                rho: 90,
                amount: 20,
            },
        ];
        let (witness, public_values) = statement_fixture(
            notes,
            [true, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        let values =
            decode_public(&application::encode_public_values::<Spend>(&public_values).unwrap());
        let honest = Spend::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendAir, &honest, &values, Some(1)).is_ok());
        let column = 10 * WIDTH + merkle_column(0, MERKLE_SIBLING);
        assert_eq!(honest.values[column], Val::ZERO);
        let mut invalid = honest.clone();
        invalid.values[column] = Val::ONE;
        assert!(
            !check_all_constraints(&SpendAir, &invalid, &values, Some(1)).is_ok(),
            "nonzero sibling in the dummy lane was accepted"
        );
    }

    #[test]
    fn merkle_early_terminal_and_shortened_step_violate_fixed_depth() {
        let (witness, public) = fixture();
        let values = decode_public(&public);
        let honest = Spend::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendAir, &honest, &values, Some(1)).is_ok());

        // Clear ACTIVE at level 5 without changing STEP. The 5 -> 6 transition
        // then demands next STEP = 5 + 0 = 5, while the honest row 6 STEP is 6.
        let column = 5 * WIDTH + MERKLE_START + MERKLE_ACTIVE;
        assert_eq!(honest.values[column], Val::ONE);
        let mut cleared_active = honest.clone();
        cleared_active.values[column] = Val::ZERO;
        assert!(
            !check_all_constraints(&SpendAir, &cleared_active, &values, Some(1)).is_ok(),
            "clearing ACTIVE early did not break the step schedule"
        );

        // Claim the terminal level at row 5 with TERMINAL = 1. STEP is still 5,
        // so distance*terminal is nonzero and the terminal claim is rejected.
        let column = 5 * WIDTH + MERKLE_START + MERKLE_TERMINAL;
        assert_eq!(honest.values[column], Val::ZERO);
        let mut early_terminal = honest.clone();
        early_terminal.values[column] = Val::ONE;
        assert!(
            !check_all_constraints(&SpendAir, &early_terminal, &values, Some(1)).is_ok(),
            "early TERMINAL claim did not violate the distance rule"
        );

        // Attempt to shorten the path: relabel row 5 as STEP = 31 with terminal
        // flags consistent for that row. The row-local terminal equations now
        // hold, but the fixed schedule still rejects the 4 -> 5 transition
        // (next STEP must be 5) and the 5 -> 6 continuation (STEP 31 + active).
        let mut shortened = honest.clone();
        shortened.values[5 * WIDTH + MERKLE_START + MERKLE_STEP] = Val::new(31);
        shortened.values[5 * WIDTH + MERKLE_START + MERKLE_TERMINAL] = Val::ONE;
        shortened.values[5 * WIDTH + MERKLE_START + MERKLE_TERMINAL_INV] = Val::ZERO;
        assert!(
            !check_all_constraints(&SpendAir, &shortened, &values, Some(1)).is_ok(),
            "shortened depth-32 schedule was accepted"
        );

        // The sibling of a post-terminal (padding) row must stay zero.
        let column = 32 * WIDTH + merkle_column(0, MERKLE_SIBLING);
        assert_eq!(honest.values[column], Val::ZERO);
        let mut post_terminal = honest.clone();
        post_terminal.values[column] = Val::ONE;
        assert!(
            !check_all_constraints(&SpendAir, &post_terminal, &values, Some(1)).is_ok(),
            "nonzero sibling after the terminal row was accepted"
        );
    }

    #[test]
    fn spend_padding_row_private_hash_and_amount_cells_are_constrained() {
        let (witness, public) = fixture();
        let values = decode_public(&public);
        let honest = Spend::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendAir, &honest, &values, Some(1)).is_ok());

        // Row 100 is outside the six hash rows and outside the fixed amount and
        // distinctness rows. The private and hash columns are zeroed by the
        // inactive-hash rule, and the amount columns by the non-first-row rule.
        let row = 100usize;
        for (label, within) in [
            ("private note word", PRIVATE_START),
            ("commit/tag hash state", HASH_START),
            ("amount limbs", AMOUNTS),
            ("amount range bits", AMOUNTS + 8),
        ] {
            let column = row * WIDTH + within;
            assert_eq!(
                honest.values[column],
                Val::ZERO,
                "{label} cell {column} is not zero in the honest trace"
            );
            let mut invalid = honest.clone();
            invalid.values[column] = Val::ONE;
            assert!(
                !check_all_constraints(&SpendAir, &invalid, &values, Some(1)).is_ok(),
                "{label} in padding row {row} was unconstrained"
            );
        }
    }

    #[test]
    fn equal_spend_tags_fail_distinctness_with_recomputed_hash_rows() {
        let notes = [
            Note {
                key: 3,
                rho: 30,
                amount: 40,
            },
            Note {
                key: 3,
                rho: 30,
                amount: 40,
            },
            Note {
                key: 7,
                rho: 70,
                amount: 50,
            },
            Note {
                key: 9,
                rho: 90,
                amount: 27,
            },
        ];
        let (witness, public_values) = statement_fixture(
            notes,
            [false, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        assert_eq!(
            public_values[TAGS..TAGS + 4],
            public_values[TAGS + 4..TAGS + 8]
        );
        let public = application::encode_public_values::<Spend>(&public_values).unwrap();
        let values = decode_public(&public);
        // Both tag rows hash the same key/rho, so the hash constraints hold;
        // only the distinctness gadget rejects the equal tags.
        let trace = Spend::build_trace(&witness, &values).unwrap();
        assert!(!check_all_constraints(&SpendAir, &trace, &values, Some(1)).is_ok());
        assert_eq!(
            application::prove::<Spend>(&witness, &public),
            Err(P3Error::InvalidWitness)
        );
    }

    #[test]
    fn amount_overflow_and_underflow_are_rejected() {
        let (witness, public) = fixture();
        let values = decode_public(&public);

        let mut overflow = witness.clone();
        overflow[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        overflow[24 + 16..24 + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            Spend::build_trace(&overflow, &values).map(|_| ()),
            Err(P3Error::InvalidWitness)
        );
        assert_eq!(
            application::prove::<Spend>(&overflow, &public),
            Err(P3Error::InvalidWitness)
        );

        // out0 + out1 exceeds in0 + in1 without overflowing u64.
        let mut underflow = witness.clone();
        underflow[2 * 24 + 16..2 * 24 + 24].copy_from_slice(&1_000u64.to_le_bytes());
        let trace = Spend::build_trace(&underflow, &values).unwrap();
        assert!(
            !check_all_constraints(&SpendAir, &trace, &values, Some(1)).is_ok(),
            "unbalanced amount equation was accepted"
        );
        assert_eq!(
            application::prove::<Spend>(&underflow, &public),
            Err(P3Error::InvalidWitness)
        );
    }
}
