//! Application Poseidon2 sponge and ordered Merkle compression.
//!
//! The sponge starts with a zero rate and capacity
//! `[LE("RCP3SPG2"), domain_u32, message_field_count, 0]`. It absorbs by
//! adding each eight-field block to the rate and permutes all 12 state lanes.
//! A single field element 1 followed by zeros terminates the message. Aligned
//! messages, including the empty message, receive a full terminal block.
//! The digest is lanes 0 through 3 after the last permutation.
//!
//! The Merkle compressor applies one permutation to
//! `[left[0..4], right[0..4], LE("RCP3MRK2"), 0, 8, 0]` and returns the same
//! four lanes. The distinct capacity tags also separate both constructions
//! from legacy small-domain compression.
//!
//! Each AIR invocation consumes a fixed arity known to its public layout. It
//! uses one row and allocates disjoint columns for every intermediate state.
//! Callers compose it by supplying input expressions and using its returned
//! columns for bindings. For a row-oriented schedule, callers must enforce
//! the schedule and bind inputs and outputs across rows themselves.

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
use p3_symmetric::Permutation;

use super::air::{eval_hash_core, permutation_states};
use super::config::Val;
use super::hash::permutation;
use super::profile::{
    DIGEST_BYTES, DIGEST_ELEMS, HASH_COLS, RATE, STATE_WIDTH, decode_field_elem, encode_digest,
};

const SPONGE_TAG: u64 = u64::from_le_bytes(*b"RCP3SPG2");
const MERKLE_TAG: u64 = u64::from_le_bytes(*b"RCP3MRK2");

/// Maximum accepted sponge message in Goldilocks elements (64 KiB in the
/// canonical byte transport). An AIR descriptor can impose a smaller limit.
pub const MAX_MESSAGE_FIELDS: usize = 8192;

pub type Digest = [Val; DIGEST_ELEMS];

/// Initial sponge state for a domain/length pair. `merkle` selects the Merkle
/// compressor tag used by [`SpongeLayout::merkle`].
fn initial_state_for(domain: u32, message_len: usize, merkle: bool) -> [Val; STATE_WIDTH] {
    let mut state = [Val::ZERO; STATE_WIDTH];
    state[RATE] = Val::new(if merkle { MERKLE_TAG } else { SPONGE_TAG });
    state[RATE + 1] = Val::from_u32(domain);
    state[RATE + 2] = Val::from_usize(message_len);
    state
}

/// Absorb exactly one block into `state`, applying the global padding rule.
///
/// `message_block` holds the message fields at positions
/// `block_index * RATE ..` (at most `RATE`). The marker `1` is added when the
/// position equals `total_message_len`; positions beyond it are zero. Only the
/// rate lanes are changed; the capacity is left untouched.
fn absorb_block(
    block_index: usize,
    total_message_len: usize,
    message_block: &[Val],
    state: &mut [Val; STATE_WIDTH],
) {
    for (lane, value) in state[..RATE].iter_mut().enumerate() {
        let position = block_index * RATE + lane;
        let absorbed = if position == total_message_len {
            Val::ONE
        } else if position < total_message_len {
            message_block.get(lane).copied().unwrap_or(Val::ZERO)
        } else {
            Val::ZERO
        };
        *value += absorbed;
    }
}

/// Number of message fields absorbed by block `block_index` of a message with
/// `total_message_len` fields, or `None` if the block starts past the message.
pub const fn block_message_len(block_index: usize, total_message_len: usize) -> Option<usize> {
    let start = match block_index.checked_mul(RATE) {
        Some(start) => start,
        None => return None,
    };
    if start > total_message_len {
        return None;
    }
    Some(if total_message_len - start < RATE {
        total_message_len - start
    } else {
        RATE
    })
}

/// Fixed-arity layout shared by the trace generator and constraint evaluator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpongeLayout {
    domain: u32,
    message_len: usize,
    merkle: bool,
}

impl SpongeLayout {
    pub const fn new(domain: u32, message_len: usize) -> Option<Self> {
        if message_len > MAX_MESSAGE_FIELDS {
            return None;
        }
        Some(Self {
            domain,
            message_len,
            merkle: false,
        })
    }

    pub const fn merkle() -> Self {
        Self {
            domain: 0,
            message_len: 2 * DIGEST_ELEMS,
            merkle: true,
        }
    }

    const fn blocks(&self) -> usize {
        if self.merkle {
            1
        } else {
            self.message_len / RATE + 1
        }
    }

    pub const fn width(&self) -> usize {
        self.blocks() * HASH_COLS
    }

    /// Column offset of the first digest limb in this layout's row slice.
    pub const fn digest_offset(&self) -> usize {
        self.width() - STATE_WIDTH
    }

    /// Initial sponge state, including the domain tag and message length.
    pub fn initial_state(&self) -> [Val; STATE_WIDTH] {
        initial_state_for(self.domain, self.message_len, self.merkle)
    }

    fn absorb(&self, block: usize, state: &mut [Val; STATE_WIDTH], message: &[Val]) {
        let start = block * RATE;
        let end = start.saturating_add(RATE).min(message.len());
        let block_message = message.get(start..end).unwrap_or(&[]);
        absorb_block(block, self.message_len, block_message, state);
    }

    fn native_hash(&self, message: &[Val]) -> Digest {
        let mut state = self.initial_state();
        let perm = permutation();
        for block in 0..self.blocks() {
            self.absorb(block, &mut state, message);
            perm.permute_mut(&mut state);
        }
        core::array::from_fn(|i| state[i])
    }

    /// Write every permutation state and return the digest. The supplied row
    /// slice must be exactly `self.width()` columns; inputs must have the
    /// declared arity. Shape failure leaves the slice unchanged.
    pub fn write(&self, row: &mut [Val], message: &[Val]) -> Option<Digest> {
        if row.len() != self.width() || message.len() != self.message_len {
            return None;
        }
        let mut state = self.initial_state();
        let mut digest = [Val::ZERO; DIGEST_ELEMS];
        for (block, cols) in row.chunks_exact_mut(HASH_COLS).enumerate() {
            let start = block * RATE;
            let end = (start + RATE).min(self.message_len);
            digest = SpongeBlock::write_block(
                cols,
                block,
                self.message_len,
                &state,
                &message[start..end],
            )?;
            state.copy_from_slice(&cols[SpongeBlock::digest_offset()..]);
        }
        Some(digest)
    }

    /// Constrain the absorption, capacity, round states and block links and
    /// return columns for all digest limbs. This runs on trusted AIR layouts;
    /// a row slice or input expression count mismatch is a programming error.
    pub fn eval<AB: AirBuilder<F = Val>>(
        &self,
        builder: &mut AB,
        row: &[AB::Var],
        message: &[AB::Expr],
    ) -> [AB::Var; DIGEST_ELEMS] {
        assert_eq!(row.len(), self.width());
        assert_eq!(message.len(), self.message_len);
        let mut previous: [AB::Expr; STATE_WIDTH] = self.initial_state().map(AB::Expr::from);
        for (block, cols) in row.chunks_exact(HASH_COLS).enumerate() {
            let start = block * RATE;
            let end = (start + RATE).min(self.message_len);
            let _ = SpongeBlock::eval_block(
                builder,
                cols,
                block,
                self.message_len,
                &previous,
                &message[start..end],
            );
            previous = core::array::from_fn(|i| cols[SpongeBlock::digest_offset() + i].into());
        }
        core::array::from_fn(|i| row[self.digest_offset() + i])
    }
}

/// One-block-per-row sponge layout and rules.
///
/// [`SpongeLayout`] packs every block of a message into a single wide row.
/// This type exposes the same absorption, padding and permutation rules for
/// exactly one block, so a compact AIR can place one block on each trace row
/// and chain the rows with transition constraints.
///
/// # Padding and block schedule
///
/// Padding is applied exactly once, at the global message end:
///
/// * A message of `total_message_len` fields uses
///   `total_message_len / RATE + 1` blocks. Every block except the last is
///   full, and an exactly full-rate message still receives a terminal block.
/// * At lane `lane` of block `block`, position `block * RATE + lane` is:
///   * the message field at that position when it is below
///     `total_message_len`,
///   * the padding marker `1` when it equals `total_message_len`,
///   * zero when it is above `total_message_len`.
/// * The empty message is one block whose first rate lane is the marker `1`
///   and whose remaining rate lanes are zero.
///
/// # Chaining
///
/// Block 0 must be supplied [`SpongeBlock::initial_state`]. Every later block
/// must be supplied the previous block's output state, i.e. the last
/// [`STATE_WIDTH`] cells written by [`SpongeBlock::write_block`] (the state
/// starting at [`SpongeBlock::digest_offset`]). The returned digest is lanes
/// `0..DIGEST_ELEMS` of that output state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpongeBlock;

impl SpongeBlock {
    /// Columns written per block (one input state plus every round output).
    pub const fn width() -> usize {
        HASH_COLS
    }

    /// Column offset of the output state's first lane, which is also the
    /// offset of the digest limbs.
    pub const fn digest_offset() -> usize {
        HASH_COLS - STATE_WIDTH
    }

    /// Number of blocks for a message of `total_message_len` fields, including
    /// the terminal padding block.
    pub const fn blocks(total_message_len: usize) -> usize {
        total_message_len / RATE + 1
    }

    /// Initial sponge state for `domain` and the global message length. Callers
    /// that need the Merkle compressor IV can use
    /// [`SpongeLayout::merkle`]`().initial_state()`.
    pub fn initial_state(domain: u32, total_message_len: usize) -> [Val; STATE_WIDTH] {
        initial_state_for(domain, total_message_len, false)
    }

    /// Write one block into `row` and return the digest.
    ///
    /// `row` must be exactly [`SpongeBlock::width`] columns.
    /// `message_block` must contain exactly
    /// [`block_message_len`]`(block_index, total_message_len)` fields (zero
    /// fields for a terminal block of an aligned message). The function writes
    /// every state cell, including all round outputs, and returns the digest.
    /// Shape failure leaves `row` unchanged.
    pub fn write_block(
        row: &mut [Val],
        block_index: usize,
        total_message_len: usize,
        input_state: &[Val; STATE_WIDTH],
        message_block: &[Val],
    ) -> Option<Digest> {
        if row.len() != HASH_COLS || total_message_len > MAX_MESSAGE_FIELDS {
            return None;
        }
        let expected = block_message_len(block_index, total_message_len)?;
        if message_block.len() != expected {
            return None;
        }
        let mut state = *input_state;
        absorb_block(block_index, total_message_len, message_block, &mut state);
        let states = permutation_states(&state);
        for (dst, src) in row.chunks_exact_mut(STATE_WIDTH).zip(&states) {
            dst.copy_from_slice(src);
        }
        Some(core::array::from_fn(|i| states[states.len() - 1][i]))
    }

    /// Constrain one block against a supplied input state and message block.
    ///
    /// The constraints are identical to the corresponding slice of
    /// [`SpongeLayout::eval`]: absorption into the rate, unchanged capacity,
    /// every permutation round and the block's output state. `row` must be
    /// exactly [`SpongeBlock::width`] columns and `message_block` must have the
    /// length given by [`block_message_len`]. A wrong shape is a programming
    /// error in the AIR definition.
    ///
    /// The returned digest expressions address the same cells as
    /// [`SpongeBlock::digest_offset`] and can be bound to a public value or to
    /// the next row's input state.
    pub fn eval_block<AB: AirBuilder<F = Val>>(
        builder: &mut AB,
        row: &[AB::Var],
        block_index: usize,
        total_message_len: usize,
        input_state: &[AB::Expr; STATE_WIDTH],
        message_block: &[AB::Expr],
    ) -> [AB::Expr; DIGEST_ELEMS] {
        assert_eq!(row.len(), HASH_COLS, "one block per row");
        let expected = block_message_len(block_index, total_message_len)
            .expect("block index must not start past the message");
        assert_eq!(message_block.len(), expected, "block message length");
        for lane in 0..STATE_WIDTH {
            let mut expected = input_state[lane].clone();
            if lane < RATE {
                let position = block_index * RATE + lane;
                if position == total_message_len {
                    expected += Val::ONE;
                } else if position < total_message_len {
                    expected += message_block[lane].clone();
                }
            }
            builder.assert_eq(row[lane], expected);
        }
        eval_hash_core(builder, row);
        core::array::from_fn(|i| row[Self::digest_offset() + i].into())
    }
}

/// Hash a field message in a `u32` application domain.
pub fn sponge(domain: u32, message: &[Val]) -> Option<Digest> {
    Some(SpongeLayout::new(domain, message.len())?.native_hash(message))
}

/// Hash whole little-endian canonical Goldilocks elements. Reject partial,
/// noncanonical and overlong inputs. Return four canonical LE elements.
pub fn sponge_bytes(domain: u32, message: &[u8]) -> Option<[u8; DIGEST_BYTES]> {
    let fields = message.chunks_exact(8);
    if !fields.remainder().is_empty() {
        return None;
    }
    let layout = SpongeLayout::new(domain, fields.len())?;
    let message = fields.map(decode_field_elem).collect::<Option<Vec<_>>>()?;
    Some(encode_digest(&layout.native_hash(&message)))
}

/// Hash two ordered, four-field digests in the application Merkle domain.
pub fn merkle_compress(left: &Digest, right: &Digest) -> Digest {
    let mut message = [Val::ZERO; RATE];
    message[..DIGEST_ELEMS].copy_from_slice(left);
    message[DIGEST_ELEMS..].copy_from_slice(right);
    SpongeLayout::merkle().native_hash(&message)
}

/// Canonical byte transport for ordered Merkle compression.
pub fn merkle_compress_bytes(left: &[u8], right: &[u8]) -> Option<[u8; DIGEST_BYTES]> {
    Some(encode_digest(&merkle_compress(
        &super::profile::decode_digest(left)?,
        &super::profile::decode_digest(right)?,
    )))
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use p3_air::{Air, BaseAir, WindowAccess, check_constraints};
    use p3_field::PrimeField64;
    use p3_matrix::dense::RowMajorMatrix;

    use super::*;

    // Independently calculated with integer arithmetic modulo p and explicit
    // Poseidon2 matrix multiplication using the pinned upstream constants.
    const SPONGE_KATS: [(usize, [u64; 4]); 7] = [
        (
            0,
            [
                2959992386282754582,
                9234628817877660643,
                9437890677187350725,
                13118799375374170614,
            ],
        ),
        (
            1,
            [
                12770803240483694262,
                7013806502445024006,
                11822488805510487161,
                6275259621124129190,
            ],
        ),
        (
            7,
            [
                4248801569265091664,
                6495972637378232169,
                824854587196810854,
                913259498024978001,
            ],
        ),
        (
            8,
            [
                4130440539313011314,
                12870993782790204862,
                7956162362051849540,
                8288276176437694129,
            ],
        ),
        (
            9,
            [
                18008504738233780250,
                6974944871398203818,
                17678762948300340340,
                4316694059402415969,
            ],
        ),
        (
            16,
            [
                13427575038943113296,
                10881652203303645337,
                5247062690107579664,
                452736227755918428,
            ],
        ),
        (
            17,
            [
                4546743861040941568,
                4985410204890122868,
                6368916677077797045,
                12939067456880781807,
            ],
        ),
    ];

    #[derive(Clone, Copy)]
    struct HashAir(SpongeLayout);

    impl BaseAir<Val> for HashAir {
        fn width(&self) -> usize {
            self.0.message_len + self.0.width()
        }

        fn num_public_values(&self) -> usize {
            DIGEST_ELEMS
        }

        fn main_next_row_columns(&self) -> Vec<usize> {
            Vec::new()
        }
    }

    impl<AB: AirBuilder<F = Val>> Air<AB> for HashAir {
        fn eval(&self, builder: &mut AB) {
            let local = builder.main().current_slice().to_vec();
            let (message, row) = local.split_at(self.0.message_len);
            let expressions = message.iter().copied().map(Into::into).collect::<Vec<_>>();
            let digest = self.0.eval(builder, row, &expressions);
            let expected: [_; DIGEST_ELEMS] = core::array::from_fn(|i| builder.public_values()[i]);
            let mut first = builder.when_first_row();
            for (limb, value) in digest.into_iter().zip(expected) {
                first.assert_eq(limb, value);
            }
        }
    }

    fn message(len: usize) -> Vec<Val> {
        (1..=len).map(Val::from_usize).collect()
    }

    fn make_row(layout: SpongeLayout, input: &[Val]) -> Vec<Val> {
        let mut row = input.to_vec();
        row.resize(input.len() + layout.width(), Val::ZERO);
        let _digest = layout.write(&mut row[input.len()..], input).unwrap();
        row
    }

    /// One block per row. Each row stores a one-hot block selector, the block's
    /// input state, its message fields and the hash columns. The AIR calls
    /// `SpongeBlock::eval_block` once per block, gated by that block's selector,
    /// and links each row's output state to the next row's input state.
    #[derive(Clone, Copy)]
    struct BlockHashAir {
        domain: u32,
        message_len: usize,
        blocks: usize,
    }

    impl BlockHashAir {
        fn new(domain: u32, message_len: usize) -> Self {
            Self {
                domain,
                message_len,
                blocks: SpongeBlock::blocks(message_len),
            }
        }

        fn input_offset(&self) -> usize {
            self.blocks
        }

        fn message_offset(&self) -> usize {
            self.input_offset() + STATE_WIDTH
        }

        fn hash_offset(&self) -> usize {
            self.message_offset() + RATE
        }

        fn width(&self) -> usize {
            self.hash_offset() + HASH_COLS
        }
    }

    impl BaseAir<Val> for BlockHashAir {
        fn width(&self) -> usize {
            self.hash_offset() + HASH_COLS
        }

        fn num_public_values(&self) -> usize {
            DIGEST_ELEMS
        }
    }

    impl<AB: AirBuilder<F = Val>> Air<AB> for BlockHashAir {
        fn eval(&self, builder: &mut AB) {
            let (local, next) = {
                let window = builder.main();
                (
                    window.current_slice().to_vec(),
                    window.next_slice().to_vec(),
                )
            };
            let row = local.as_slice();
            let public: [AB::Expr; DIGEST_ELEMS] = {
                let values = builder.public_values();
                core::array::from_fn(|i| values[i].into())
            };
            let input: [AB::Expr; STATE_WIDTH] =
                core::array::from_fn(|i| row[self.input_offset() + i].into());

            let mut selectors = AB::Expr::ZERO;
            for block in 0..self.blocks {
                let selector = row[block];
                builder.assert_bool(selector);
                selectors = selectors + selector.into();
            }
            builder.assert_one(selectors);

            let iv = SpongeBlock::initial_state(self.domain, self.message_len);
            {
                let mut first = builder.when_first_row();
                for lane in 0..STATE_WIDTH {
                    first.assert_eq(row[self.input_offset() + lane], iv[lane]);
                }
            }

            for block in 0..self.blocks {
                let used = block_message_len(block, self.message_len).unwrap();
                let message: Vec<AB::Expr> = (0..used)
                    .map(|lane| row[self.message_offset() + lane].into())
                    .collect();
                let hash_row = &row[self.hash_offset()..self.hash_offset() + HASH_COLS];
                {
                    let mut gated = builder.when(row[block]);
                    let digest = SpongeBlock::eval_block(
                        &mut gated,
                        hash_row,
                        block,
                        self.message_len,
                        &input,
                        &message,
                    );
                    if block + 1 == self.blocks {
                        for limb in 0..DIGEST_ELEMS {
                            gated.assert_eq(digest[limb].clone(), public[limb].clone());
                        }
                    }
                }
                if block + 1 < self.blocks {
                    for lane in 0..STATE_WIDTH {
                        builder.when_transition().when(row[block]).assert_eq(
                            next[self.input_offset() + lane],
                            row[self.hash_offset() + SpongeBlock::digest_offset() + lane],
                        );
                    }
                }
            }
        }
    }

    /// Fill selectors and message cells, set the block-0 IV, then recompute the
    /// hash columns starting at `start_block`. Blocks before `start_block` are
    /// kept exactly as they are.
    fn rebuild_from_block(
        trace: &mut [Val],
        air: &BlockHashAir,
        input: &[Val],
        start_block: usize,
    ) -> Digest {
        let width = air.width();
        let mut digest = [Val::ZERO; DIGEST_ELEMS];
        for block in start_block..air.blocks {
            let (block_digest, output) = {
                let row = &mut trace[block * width..(block + 1) * width];
                let input_state: [Val; STATE_WIDTH] = row
                    [air.input_offset()..air.input_offset() + STATE_WIDTH]
                    .try_into()
                    .unwrap();
                let start = block * RATE;
                let used = block_message_len(block, air.message_len).unwrap();
                let digest = SpongeBlock::write_block(
                    &mut row[air.hash_offset()..air.hash_offset() + HASH_COLS],
                    block,
                    air.message_len,
                    &input_state,
                    &input[start..start + used],
                )
                .unwrap();
                let out_start = air.hash_offset() + SpongeBlock::digest_offset();
                let output: [Val; STATE_WIDTH] =
                    row[out_start..out_start + STATE_WIDTH].try_into().unwrap();
                (digest, output)
            };
            digest = block_digest;
            if block + 1 < air.blocks {
                let next = (block + 1) * width + air.input_offset();
                trace[next..next + STATE_WIDTH].copy_from_slice(&output);
            }
        }
        digest
    }

    fn block_trace(air: &BlockHashAir, input: &[Val]) -> Vec<Val> {
        assert_eq!(input.len(), air.message_len);
        let width = air.width();
        let mut trace = vec![Val::ZERO; width * air.blocks];
        for block in 0..air.blocks {
            trace[block * width + block] = Val::ONE;
            let start = block * RATE;
            let used = block_message_len(block, air.message_len).unwrap();
            let offset = block * width + air.message_offset();
            trace[offset..offset + used].copy_from_slice(&input[start..start + used]);
        }
        let iv = SpongeBlock::initial_state(air.domain, air.message_len);
        let offset = air.input_offset();
        trace[offset..offset + STATE_WIDTH].copy_from_slice(&iv);
        let _ = rebuild_from_block(&mut trace, air, input, 0);
        trace
    }

    #[test]
    fn block_api_matches_layout_across_rate_boundaries() {
        for len in [0usize, 1, 7, 8, 9, 16, 17, 24, 25, 32] {
            let input = message(len);
            let layout = SpongeLayout::new(42, len).unwrap();
            let mut expected = vec![Val::ZERO; layout.width()];
            let expected_digest = layout.write(&mut expected, &input).unwrap();

            assert_eq!(SpongeBlock::width(), HASH_COLS);
            assert_eq!(SpongeBlock::digest_offset(), HASH_COLS - STATE_WIDTH);
            assert_eq!(
                layout.digest_offset(),
                (layout.blocks() - 1) * HASH_COLS + SpongeBlock::digest_offset()
            );
            assert_eq!(SpongeBlock::initial_state(42, len), layout.initial_state());
            assert_eq!(SpongeBlock::blocks(len), layout.blocks());
            assert_eq!(
                SpongeBlock::blocks(len) * SpongeBlock::width(),
                layout.width()
            );

            let mut actual = vec![Val::ZERO; layout.width()];
            let mut state = SpongeBlock::initial_state(42, len);
            let mut digest = [Val::ZERO; DIGEST_ELEMS];
            for block in 0..SpongeBlock::blocks(len) {
                let start = block * RATE;
                let used = block_message_len(block, len).unwrap();
                let cols = &mut actual[block * HASH_COLS..(block + 1) * HASH_COLS];
                digest =
                    SpongeBlock::write_block(cols, block, len, &state, &input[start..start + used])
                        .unwrap();
                state.copy_from_slice(&cols[SpongeBlock::digest_offset()..]);
            }
            assert_eq!(actual, expected, "message length {len}");
            assert_eq!(digest, expected_digest, "message length {len}");
        }
    }

    #[test]
    fn block_eval_accepts_honest_trace_and_rejects_mutations() {
        for len in [0usize, 1, 7, 8, 9, 16, 17, 24, 25, 32] {
            let input = message(len);
            let air = BlockHashAir::new(42, len);
            let trace = block_trace(&air, &input);
            let digest = sponge(42, &input).unwrap();
            check_constraints(&air, &RowMajorMatrix::new(trace, air.width()), &digest);
        }

        let input = message(9);
        let air = BlockHashAir::new(42, input.len());
        let width = air.width();
        let honest = block_trace(&air, &input);
        let digest = sponge(42, &input).unwrap();

        // A round output of block 0.
        let mut round = honest.clone();
        round[air.hash_offset() + STATE_WIDTH + 5] += Val::ONE;
        assert!(
            catch_unwind(AssertUnwindSafe(|| check_constraints(
                &air,
                &RowMajorMatrix::new(round, width),
                &digest
            )))
            .is_err()
        );

        // The terminal block's padding marker (position 8 equals the message
        // length for a nine-field message).
        let mut padding = honest;
        padding[width + air.hash_offset()] += Val::ONE;
        assert!(
            catch_unwind(AssertUnwindSafe(|| check_constraints(
                &air,
                &RowMajorMatrix::new(padding, width),
                &digest
            )))
            .is_err()
        );
    }

    #[test]
    fn block_eval_rejects_wrong_chained_input_state() {
        let input = message(9);
        let air = BlockHashAir::new(42, input.len());
        let width = air.width();
        let mut trace = block_trace(&air, &input);

        // Corrupt block 1's input state and recompute that block and every
        // later one from it. Each block remains internally consistent and the
        // public digest matches the rebuilt chain, so only the row 0 -> row 1
        // state link can reject the trace.
        trace[width + air.input_offset()] += Val::ONE;
        let digest = rebuild_from_block(&mut trace, &air, &input, 1);
        assert!(
            catch_unwind(AssertUnwindSafe(|| check_constraints(
                &air,
                &RowMajorMatrix::new(trace, width),
                &digest
            )))
            .is_err()
        );
    }

    #[test]
    fn canonical_vectors_match_native_bytes_and_air() {
        for (len, vector) in SPONGE_KATS {
            let expected = vector.map(Val::new);
            let layout = SpongeLayout::new(42, len).unwrap();
            let input = message(len);
            let bytes = input
                .iter()
                .flat_map(|x| x.as_canonical_u64().to_le_bytes())
                .collect::<Vec<_>>();
            assert_eq!(sponge(42, &input), Some(expected));
            assert_eq!(sponge_bytes(42, &bytes), Some(encode_digest(&expected)));
            let air = HashAir(layout);
            let trace = RowMajorMatrix::new(make_row(layout, &input), air.width());
            check_constraints(&air, &trace, &expected);
        }

        let left = [1, 2, 3, 4].map(Val::new);
        let right = [5, 6, 7, 8].map(Val::new);
        let expected = [
            4117793312934245432,
            8338155105898685685,
            13630239829874699778,
            15614189022137902106,
        ]
        .map(Val::new);
        let reversed = [
            8841631181868213426,
            10628155540812081700,
            12007075126831809560,
            13980716422624094783,
        ]
        .map(Val::new);
        assert_eq!(merkle_compress(&left, &right), expected);
        assert_eq!(merkle_compress(&right, &left), reversed);
        assert_eq!(
            merkle_compress_bytes(&encode_digest(&left), &encode_digest(&right)),
            Some(encode_digest(&expected))
        );
        let layout = SpongeLayout::merkle();
        let air = HashAir(layout);
        let trace = RowMajorMatrix::new(make_row(layout, &message(8)), air.width());
        check_constraints(&air, &trace, &expected);
    }

    #[test]
    fn domain_and_length_are_bound_and_byte_transport_is_canonical() {
        let input = message(RATE);
        let digest = sponge(42, &input).unwrap();
        assert_ne!(sponge(43, &input), Some(digest));
        let mut extended = input;
        extended.push(Val::ZERO);
        assert_ne!(sponge(42, &extended), Some(digest));

        let modulus = Val::ORDER_U64.to_le_bytes();
        let max_field = (Val::ORDER_U64 - 1).to_le_bytes();
        assert!(sponge_bytes(42, &max_field).is_some());
        assert!(sponge_bytes(42, &modulus).is_none());
        assert!(sponge_bytes(42, &max_field[..7]).is_none());
        assert!(sponge_bytes(42, &vec![0; (MAX_MESSAGE_FIELDS + 1) * 8]).is_none());
        assert!(SpongeLayout::new(42, MAX_MESSAGE_FIELDS).is_some());
        assert!(SpongeLayout::new(42, MAX_MESSAGE_FIELDS + 1).is_none());
        assert!(SpongeLayout::new(42, usize::MAX).is_none());
        let mut bad_digest = [0u8; DIGEST_BYTES];
        bad_digest[8..16].copy_from_slice(&modulus);
        assert!(merkle_compress_bytes(&bad_digest, &[0u8; DIGEST_BYTES]).is_none());

        let mut short = [Val::from_u32(12); HASH_COLS - 1];
        let layout = SpongeLayout::new(42, 0).unwrap();
        assert!(layout.write(&mut short, &[]).is_none());
        assert_eq!(short, [Val::from_u32(12); HASH_COLS - 1]);
    }

    // Recompute the attacked block's remaining rounds and every subsequent
    // block from its modified output, including the public digest.
    fn recompute_from(
        layout: SpongeLayout,
        trace: &mut [Val],
        input: &[Val],
        block: usize,
        state_index: usize,
    ) -> Digest {
        let mut previous = None;
        for (i, cols) in trace.chunks_exact_mut(HASH_COLS).enumerate().skip(block) {
            let start = if let Some(mut state) = previous {
                layout.absorb(i, &mut state, input);
                cols[..STATE_WIDTH].copy_from_slice(&state);
                0
            } else {
                state_index
            };
            for r in start..super::super::profile::TOTAL_ROUNDS {
                let mut state: [Val; STATE_WIDTH] = cols[r * STATE_WIDTH..(r + 1) * STATE_WIDTH]
                    .try_into()
                    .unwrap();
                super::super::air::apply_round(&mut state, r);
                cols[(r + 1) * STATE_WIDTH..(r + 2) * STATE_WIDTH].copy_from_slice(&state);
            }
            previous = Some(cols[HASH_COLS - STATE_WIDTH..].try_into().unwrap());
        }
        trace[layout.digest_offset()..layout.digest_offset() + DIGEST_ELEMS]
            .try_into()
            .unwrap()
    }

    #[test]
    fn fully_recomputed_wrong_inputs_and_round_outputs_fail_constraints() {
        let input = message(RATE);
        let layout = SpongeLayout::new(42, input.len()).unwrap();
        let air = HashAir(layout);
        let correct = make_row(layout, &input);
        let expected = sponge(42, &input).unwrap();
        check_constraints(
            &air,
            &RowMajorMatrix::new(correct.clone(), air.width()),
            &expected,
        );
        for (block, round, lane) in [
            (0, 0, 0),        // input message bind
            (0, 0, RATE),     // IV tag
            (0, 0, RATE + 1), // domain
            (0, 0, RATE + 2), // length
            (0, 0, RATE + 3), // capacity tail
            (0, 1, 5),        // round output
            (1, 0, 0),        // terminal bit
            (1, 0, 7),        // padding rate
            (1, 0, RATE + 3), // capacity copy
        ] {
            let mut altered = correct.clone();
            altered[input.len() + block * HASH_COLS + round * STATE_WIDTH + lane] += Val::ONE;
            let malicious_digest =
                recompute_from(layout, &mut altered[input.len()..], &input, block, round);
            assert_ne!(malicious_digest, expected);
            let trace = RowMajorMatrix::new(altered, air.width());
            assert!(
                catch_unwind(AssertUnwindSafe(|| check_constraints(
                    &air,
                    &trace,
                    &malicious_digest
                )))
                .is_err(),
                "block {block}, state {round}, lane {lane}"
            );
        }
        let trace = RowMajorMatrix::new(correct, air.width());
        for limb in 0..DIGEST_ELEMS {
            let mut changed = expected;
            changed[limb] += Val::ONE;
            assert!(
                catch_unwind(AssertUnwindSafe(|| check_constraints(
                    &air, &trace, &changed
                )))
                .is_err()
            );
        }
    }

    #[cfg(not(feature = "plonky3-verify-only"))]
    #[test]
    fn sponge_stark_verifies_against_independent_expected_digest() {
        let input = message(1);
        let layout = SpongeLayout::new(42, input.len()).unwrap();
        let air = HashAir(layout);
        let row = make_row(layout, &input);
        let expected = SPONGE_KATS[1].1.map(Val::new);
        let trace = RowMajorMatrix::new(
            row.repeat(super::super::profile::PADDED_TRACE_ROWS),
            air.width(),
        );
        let config = super::super::config::config_with_seed(101);
        let proof = p3_uni_stark::prove(&config, &air, trace, &expected).unwrap();
        p3_uni_stark::verify(&config, &air, &proof, &expected).unwrap();
        let mut altered = expected;
        altered[3] += Val::ONE;
        assert!(p3_uni_stark::verify(&config, &air, &proof, &altered).is_err());
    }

    // Upstream debug proving deliberately checks constraints before doing
    // polynomial work. A release prover lets this test reach verification.
    #[cfg(all(not(feature = "plonky3-verify-only"), not(debug_assertions)))]
    #[test]
    fn recomputed_wrong_capacity_cannot_verify() {
        let input = message(1);
        let layout = SpongeLayout::new(42, input.len()).unwrap();
        let air = HashAir(layout);
        let mut row = make_row(layout, &input);
        row[input.len() + RATE + 3] += Val::ONE;
        let wrong_digest = recompute_from(layout, &mut row[input.len()..], &input, 0, 0);
        let trace = RowMajorMatrix::new(
            row.repeat(super::super::profile::PADDED_TRACE_ROWS),
            air.width(),
        );
        let config = super::super::config::config_with_seed(102);
        let proof = p3_uni_stark::prove(&config, &air, trace, &wrong_digest).unwrap();
        assert!(p3_uni_stark::verify(&config, &air, &proof, &wrong_digest).is_err());
    }
}
