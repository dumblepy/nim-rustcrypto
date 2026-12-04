//! Application Poseidon2 sponge and ordered Merkle compression.
//!
//! Both constructions are the upstream `p3_symmetric::Pad10Sponge` with a
//! per-domain `Increment` derangement. The sponge starts from the all-zero
//! state and absorbs by overwriting the eight rate lanes with each message
//! block. A partial final block writes the sentinel `d(0)` at the first free
//! rate lane and zeros after it. An exactly full final block instead applies
//! the capacity-domain padding `state[RATE] = d(state[RATE])`.
//!
//! The normal application domain `d` (a `u32`) uses `d(x) = x + (d + 1)`, so
//! the rate sentinel is `d + 1`. The ordered Merkle compressor uses
//! `d(x) = x + (p - 1)`, which cannot collide with any `u32` domain. There is
//! no capacity IV: the domain is carried entirely by the padding increment.
//!
//! A message of `len` fields uses `1` block when empty and `ceil(len / RATE)`
//! blocks otherwise. Thus an exact multiple of `RATE` is absorbed in one final
//! full block with capacity padding instead of an extra terminal block. The
//! digest is lanes 0 through 3 after the last permutation.
//!
//! Each AIR invocation consumes a fixed arity known to its public layout. It
//! uses one row and allocates disjoint columns for every intermediate state.
//! Callers compose it by supplying input expressions and using its returned
//! columns for bindings. For a row-oriented schedule, callers must enforce
//! the schedule and bind inputs and outputs across rows themselves.

use p3_air::AirBuilder;
use p3_field::{Algebra, Field, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL, GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL,
    GOLDILOCKS_POSEIDON2_RC_12_INTERNAL, GenericPoseidon2LinearLayersGoldilocks, Goldilocks,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::{CryptographicHasher, Increment, Pad10Sponge};

use super::config::Val;
use super::hash::permutation;
use super::profile::{
    DIGEST_BYTES, DIGEST_ELEMS, HASH_COLS, RATE, STATE_WIDTH, decode_field_elem, encode_digest,
};

/// Reusable Poseidon2 constraint core.
///
/// The generic application sponge must not depend on the fixed v1 `air` module,
/// which is compiled only with `plonky3-legacy`. This is the same round
/// function and hash-core constraint layout used by the legacy preimage AIR;
/// keep the two copies in sync until the fixed AIR moves to an example crate.
mod poseidon2_core {
    use super::super::profile::{HASH_STATES, INTERNAL_ROUNDS, TOTAL_ROUNDS};
    use super::{
        AirBuilder, Algebra, Field, GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL,
        GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL, GOLDILOCKS_POSEIDON2_RC_12_INTERNAL,
        GenericPoseidon2LinearLayers, GenericPoseidon2LinearLayersGoldilocks, Goldilocks,
        PrimeCharacteristicRing, PrimeField64, STATE_WIDTH, Val,
    };

    fn rc_external<F: PrimeCharacteristicRing>(
        values: &[Goldilocks; STATE_WIDTH],
    ) -> [F; STATE_WIDTH] {
        core::array::from_fn(|i| F::from_u64(values[i].as_canonical_u64()))
    }

    fn sbox7<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(value: &mut E) {
        *value = value.exp_u64(7);
    }

    fn external_linear<E: PrimeCharacteristicRing>(state: &mut [E; STATE_WIDTH]) {
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(state);
    }

    fn internal_linear<E: PrimeCharacteristicRing>(state: &mut [E; STATE_WIDTH]) {
        GenericPoseidon2LinearLayersGoldilocks::internal_linear_layer(state);
    }

    fn external_round<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(
        state: &mut [E; STATE_WIDTH],
        rc: &[F; STATE_WIDTH],
    ) {
        for i in 0..STATE_WIDTH {
            state[i] = state[i].clone() + rc[i].clone();
            sbox7(&mut state[i]);
        }
        external_linear(state);
    }

    fn internal_round<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(
        state: &mut [E; STATE_WIDTH],
        rc: F,
    ) {
        state[0] = state[0].clone() + rc;
        sbox7(&mut state[0]);
        internal_linear(state);
    }

    pub(super) fn apply_round<F>(state: &mut [F; STATE_WIDTH], round: usize)
    where
        F: Algebra<F> + Clone,
    {
        if round == 0 {
            external_linear(state);
        }
        if round < 4 {
            external_round(
                state,
                &rc_external::<F>(&GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL[round]),
            );
        } else if round < 4 + INTERNAL_ROUNDS {
            internal_round(
                state,
                F::from_u64(GOLDILOCKS_POSEIDON2_RC_12_INTERNAL[round - 4].as_canonical_u64()),
            );
        } else {
            external_round(
                state,
                &rc_external::<F>(
                    &GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL[round - 4 - INTERNAL_ROUNDS],
                ),
            );
        }
    }

    pub(super) fn permutation_states(
        input: &[Val; STATE_WIDTH],
    ) -> [[Val; STATE_WIDTH]; HASH_STATES] {
        let mut out = [[Val::new(0); STATE_WIDTH]; HASH_STATES];
        out[0] = *input;
        for r in 0..TOTAL_ROUNDS {
            let mut state = out[r];
            apply_round(&mut state, r);
            out[r + 1] = state;
        }
        out
    }

    pub(super) fn eval_hash_core<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var])
    where
        AB::F: Field,
    {
        for r in 0..TOTAL_ROUNDS {
            let mut state: [AB::Expr; STATE_WIDTH] =
                core::array::from_fn(|i| local[r * STATE_WIDTH + i].into());
            apply_round::<AB::Expr>(&mut state, r);
            for i in 0..STATE_WIDTH {
                builder.assert_eq(state[i].clone(), local[(r + 1) * STATE_WIDTH + i]);
            }
        }
    }
}

use poseidon2_core::{eval_hash_core, permutation_states};

/// Maximum accepted sponge message in Goldilocks elements (64 KiB in the
/// canonical byte transport). An AIR descriptor can impose a smaller limit.
pub const MAX_MESSAGE_FIELDS: usize = 8192;

pub type Digest = [Val; DIGEST_ELEMS];

/// Padding derangement increment for a normal application domain.
///
/// The increment is `d + 1`, which is never zero, so the Pad10 rate sentinel
/// `d(0)` differs from the all-zero initial state.
pub const fn domain_increment(domain: u32) -> Val {
    Val::new(domain as u64 + 1)
}

/// Padding derangement increment for the ordered Merkle compressor.
///
/// `p - 1` is nonzero and larger than every `u32` domain plus one, so the
/// Merkle sentinel cannot collide with a normal application domain.
const fn merkle_increment() -> Val {
    Val::new(Val::ORDER_U64 - 1)
}

/// Number of sponge blocks for a message of `total_message_len` fields.
///
/// Empty messages still require one padded block. Non-empty messages use
/// `ceil(len / RATE)`, so an exact multiple of `RATE` is absorbed in its final
/// full block with capacity padding.
pub const fn block_count(total_message_len: usize) -> usize {
    if total_message_len == 0 {
        1
    } else {
        total_message_len.div_ceil(RATE)
    }
}

/// Absorb exactly one block into `state`, applying the upstream Pad10 rule.
///
/// `message_block` holds the message fields at positions
/// `block_index * RATE ..` (at most `RATE`). Rate lanes are overwritten: message
/// fields below `total_message_len`, the sentinel `increment` at
/// `total_message_len`, and zero after it. Capacity lanes carry the previous
/// state, except that the first capacity lane receives `previous + increment`
/// on the final block of a nonzero exact multiple of `RATE`.
fn absorb_block(
    block_index: usize,
    total_message_len: usize,
    increment: Val,
    message_block: &[Val],
    state: &mut [Val; STATE_WIDTH],
) {
    for lane in 0..RATE {
        let position = block_index * RATE + lane;
        state[lane] = if position < total_message_len {
            message_block.get(lane).copied().unwrap_or(Val::ZERO)
        } else if position == total_message_len {
            increment
        } else {
            Val::ZERO
        };
    }
    if block_index + 1 == block_count(total_message_len)
        && total_message_len != 0
        && total_message_len % RATE == 0
    {
        state[RATE] += increment;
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
        block_count(self.message_len)
    }

    /// Padding derangement increment for this layout's domain.
    const fn increment(&self) -> Val {
        if self.merkle {
            merkle_increment()
        } else {
            domain_increment(self.domain)
        }
    }

    pub const fn width(&self) -> usize {
        self.blocks() * HASH_COLS
    }

    /// Column offset of the first digest limb in this layout's row slice.
    pub const fn digest_offset(&self) -> usize {
        self.width() - STATE_WIDTH
    }

    /// Initial sponge state. `Pad10Sponge` always starts from the all-zero
    /// state; the domain is carried by the padding increment, not an IV tag.
    pub fn initial_state(&self) -> [Val; STATE_WIDTH] {
        [Val::ZERO; STATE_WIDTH]
    }

    #[cfg(test)]
    fn absorb(&self, block: usize, state: &mut [Val; STATE_WIDTH], message: &[Val]) {
        let start = block * RATE;
        let end = start.saturating_add(RATE).min(message.len());
        let block_message = message.get(start..end).unwrap_or(&[]);
        absorb_block(
            block,
            self.message_len,
            self.increment(),
            block_message,
            state,
        );
    }

    fn native_hash(&self, message: &[Val]) -> Digest {
        let sponge = Pad10Sponge::<Val, _, _, STATE_WIDTH, RATE, DIGEST_ELEMS>::new(
            permutation(),
            Increment::new(self.increment()),
        );
        sponge.hash_iter(message.iter().copied())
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
            digest = SpongeBlock::write_block_with_increment(
                cols,
                block,
                self.message_len,
                self.increment(),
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
            let _ = SpongeBlock::eval_block_with_increment(
                builder,
                cols,
                block,
                self.message_len,
                self.increment(),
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
/// This type exposes the same upstream `Pad10Sponge` absorption, padding and
/// permutation rules for exactly one block, so a compact AIR can place one
/// block on each trace row and chain the rows with transition constraints.
///
/// # Padding and block schedule
///
/// Padding is applied exactly once, at the global message end:
///
/// * A message of `total_message_len` fields uses `1` block when empty and
///   `ceil(total_message_len / RATE)` blocks otherwise. Every block except the
///   last is full; an exact multiple of `RATE` is absorbed in its final full
///   block and receives capacity-domain padding instead of a terminal block.
/// * At lane `lane` of block `block`, position `block * RATE + lane` is:
///   * the message field at that position when it is below
///     `total_message_len`,
///   * the derangement sentinel `increment` when it equals
///     `total_message_len`,
///   * zero when it is above `total_message_len`.
/// * On the final block of a nonzero exact multiple of `RATE`, lane `RATE`
///   becomes `previous[RATE] + increment`; every other capacity lane carries
///   the previous state unchanged.
/// * The empty message is one block whose first rate lane is the sentinel and
///   whose remaining rate lanes are zero.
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

    /// Number of blocks for a message of `total_message_len` fields.
    pub const fn blocks(total_message_len: usize) -> usize {
        block_count(total_message_len)
    }

    /// Initial sponge state for `domain` and the global message length.
    ///
    /// `Pad10Sponge` always starts from the all-zero state, so both arguments
    /// are informational; the domain is carried by [`domain_increment`] in the
    /// padding rule. Callers that need the Merkle increment can use
    /// [`SpongeLayout::merkle`].
    pub fn initial_state(_domain: u32, _total_message_len: usize) -> [Val; STATE_WIDTH] {
        [Val::ZERO; STATE_WIDTH]
    }

    /// Write one block into `row` and return the digest.
    ///
    /// `domain` selects the normal application padding increment `domain + 1`.
    /// The Merkle compressor uses [`SpongeLayout`], which supplies its own
    /// increment internally. `row` must be exactly [`SpongeBlock::width`]
    /// columns. `message_block` must contain exactly
    /// [`block_message_len`]`(block_index, total_message_len)` fields (zero
    /// fields for the empty-message block). The function writes every state
    /// cell, including all round outputs, and returns the digest. Shape failure
    /// leaves `row` unchanged.
    pub fn write_block(
        row: &mut [Val],
        block_index: usize,
        total_message_len: usize,
        domain: u32,
        input_state: &[Val; STATE_WIDTH],
        message_block: &[Val],
    ) -> Option<Digest> {
        Self::write_block_with_increment(
            row,
            block_index,
            total_message_len,
            domain_increment(domain),
            input_state,
            message_block,
        )
    }

    fn write_block_with_increment(
        row: &mut [Val],
        block_index: usize,
        total_message_len: usize,
        increment: Val,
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
        absorb_block(
            block_index,
            total_message_len,
            increment,
            message_block,
            &mut state,
        );
        let states = permutation_states(&state);
        for (dst, src) in row.chunks_exact_mut(STATE_WIDTH).zip(&states) {
            dst.copy_from_slice(src);
        }
        Some(core::array::from_fn(|i| states[states.len() - 1][i]))
    }

    /// Constrain one block against a supplied input state and message block.
    ///
    /// The constraints are identical to the corresponding slice of
    /// [`SpongeLayout::eval`]: overwrite absorption, the Pad10 sentinel, the
    /// capacity padding lane, every permutation round and the block's output
    /// state. `domain` selects the normal application padding increment.
    /// `row` must be exactly [`SpongeBlock::width`] columns and `message_block`
    /// must have the length given by [`block_message_len`]. A wrong shape is a
    /// programming error in the AIR definition.
    ///
    /// The returned digest expressions address the same cells as
    /// [`SpongeBlock::digest_offset`] and can be bound to a public value or to
    /// the next row's input state.
    pub fn eval_block<AB: AirBuilder<F = Val>>(
        builder: &mut AB,
        row: &[AB::Var],
        block_index: usize,
        total_message_len: usize,
        domain: u32,
        input_state: &[AB::Expr; STATE_WIDTH],
        message_block: &[AB::Expr],
    ) -> [AB::Expr; DIGEST_ELEMS] {
        Self::eval_block_with_increment(
            builder,
            row,
            block_index,
            total_message_len,
            domain_increment(domain),
            input_state,
            message_block,
        )
    }

    fn eval_block_with_increment<AB: AirBuilder<F = Val>>(
        builder: &mut AB,
        row: &[AB::Var],
        block_index: usize,
        total_message_len: usize,
        increment: Val,
        input_state: &[AB::Expr; STATE_WIDTH],
        message_block: &[AB::Expr],
    ) -> [AB::Expr; DIGEST_ELEMS] {
        assert_eq!(row.len(), HASH_COLS, "one block per row");
        let expected = block_message_len(block_index, total_message_len)
            .expect("block index must not start past the message");
        assert_eq!(message_block.len(), expected, "block message length");
        for lane in 0..RATE {
            let position = block_index * RATE + lane;
            let expected = if position < total_message_len {
                message_block[lane].clone()
            } else if position == total_message_len {
                increment.into()
            } else {
                AB::Expr::ZERO
            };
            builder.assert_eq(row[lane], expected);
        }
        let capacity_padded = block_index + 1 == block_count(total_message_len)
            && total_message_len != 0
            && total_message_len % RATE == 0;
        for lane in RATE..STATE_WIDTH {
            let expected = if lane == RATE && capacity_padded {
                input_state[lane].clone() + increment
            } else {
                input_state[lane].clone()
            };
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

    // Application-profile revision 1 KATs after the non-compatible identity
    // cutover. The Pad10Sponge construction is unchanged. These are the
    // domain-42 digests of the upstream `Pad10Sponge` construction with
    // `Increment::new(43)`; changing any value means the profile hash changed
    // and the identity must be revisited.
    const SPONGE_KATS: [(usize, [u64; 4]); 7] = [
        (
            0,
            [
                10403775036377189414,
                8637731213742906456,
                6204678513625362465,
                7698917349853579260,
            ],
        ),
        (
            1,
            [
                15279258719213578037,
                1640679024807167424,
                7118154064408083478,
                15915628894965903655,
            ],
        ),
        (
            7,
            [
                12643775271566211422,
                15406767867886330285,
                4120599955294089662,
                15449486568275823870,
            ],
        ),
        (
            8,
            [
                12639684444579640174,
                3881448637705996106,
                14626717867528893376,
                12377882155294681233,
            ],
        ),
        (
            9,
            [
                6053625476408762287,
                4369542903344776983,
                5179168257446227231,
                1534179533825678957,
            ],
        ),
        (
            16,
            [
                3843396724129933368,
                17861589151661720647,
                16954772384446896856,
                10384754560498240640,
            ],
        ),
        (
            17,
            [
                12988456933149785565,
                6993860504226052165,
                13202152493296837781,
                4110523026915850851,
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
                        self.domain,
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
                    air.domain,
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
                digest = SpongeBlock::write_block(
                    cols,
                    block,
                    len,
                    42,
                    &state,
                    &input[start..start + used],
                )
                .unwrap();
                state.copy_from_slice(&cols[SpongeBlock::digest_offset()..]);
            }
            assert_eq!(actual, expected, "message length {len}");
            assert_eq!(digest, expected_digest, "message length {len}");
        }
    }

    #[test]
    fn block_counts_match_the_registered_descriptor_widths() {
        // External AIR message lengths. `25 / 8 + 1 == 4`, `13 / 8 + 1 == 2`,
        // `9 / 8 + 1 == 2` and `7 / 8 + 1 == 1`, so replacing the terminal
        // block with capacity padding leaves every descriptor width unchanged.
        for (len, blocks) in [(7usize, 1usize), (9, 2), (13, 2), (25, 4)] {
            assert_eq!(SpongeBlock::blocks(len), blocks, "length {len}");
            let layout = SpongeLayout::new(42, len).unwrap();
            assert_eq!(layout.blocks(), blocks);
            assert_eq!(layout.width(), blocks * HASH_COLS);
        }
        // Exact multiples now use one fewer block than the old terminal-block
        // schedule, and the Merkle compressor stays a single block.
        assert_eq!(SpongeBlock::blocks(0), 1);
        assert_eq!(SpongeBlock::blocks(RATE), 1);
        assert_eq!(SpongeBlock::blocks(2 * RATE), 2);
        assert_eq!(SpongeLayout::merkle().blocks(), 1);
        assert_eq!(SpongeLayout::merkle().width(), HASH_COLS);
    }

    #[test]
    fn native_hash_matches_explicit_upstream_pad10_sponge() {
        let lengths = [
            0,
            RATE - 1,
            RATE,
            RATE + 1,
            2 * RATE,
            2 * RATE + 1,
            MAX_MESSAGE_FIELDS - 1,
            MAX_MESSAGE_FIELDS,
        ];
        let upstream = Pad10Sponge::<Val, _, _, STATE_WIDTH, RATE, DIGEST_ELEMS>::new(
            permutation(),
            Increment::new(domain_increment(42)),
        );
        for len in lengths {
            let input = message(len);
            let layout = SpongeLayout::new(42, len).unwrap();
            assert_eq!(
                layout.native_hash(&input),
                upstream.hash_iter(input.iter().copied()),
                "application domain length {len}"
            );
        }

        let input = message(RATE);
        let merkle = SpongeLayout::merkle();
        let upstream = Pad10Sponge::<Val, _, _, STATE_WIDTH, RATE, DIGEST_ELEMS>::new(
            permutation(),
            Increment::new(merkle_increment()),
        );
        assert_eq!(
            merkle.native_hash(&input),
            upstream.hash_iter(input.iter().copied()),
            "Merkle increment"
        );
    }

    #[test]
    fn wrong_domain_increment_is_rejected() {
        let input = message(0);
        let air = BlockHashAir::new(42, input.len());
        // A trace absorbed under domain 43 uses sentinel 44, while this AIR
        // expects domain 42's sentinel 43. Supply the trace's own digest as the
        // public value so only the absorption rule can reject it.
        let wrong_trace = block_trace(&BlockHashAir::new(43, input.len()), &input);
        let wrong_digest = sponge(43, &input).unwrap();
        assert!(
            catch_unwind(AssertUnwindSafe(|| check_constraints(
                &air,
                &RowMajorMatrix::new(wrong_trace, air.width()),
                &wrong_digest
            )))
            .is_err()
        );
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

        // The terminal block's rate sentinel. For a nine-field message the
        // sentinel is at position 9, i.e. lane 1 of block 1.
        let mut padding = honest;
        padding[width + air.hash_offset() + 1] += Val::ONE;
        assert!(
            catch_unwind(AssertUnwindSafe(|| check_constraints(
                &air,
                &RowMajorMatrix::new(padding, width),
                &digest
            )))
            .is_err()
        );

        // An exact-rate message uses capacity-domain padding on its single
        // final block, not a terminal rate block.
        let input = message(RATE);
        let air = BlockHashAir::new(42, input.len());
        assert_eq!(air.blocks, 1);
        let honest = block_trace(&air, &input);
        let digest = sponge(42, &input).unwrap();
        check_constraints(
            &air,
            &RowMajorMatrix::new(honest.clone(), air.width()),
            &digest,
        );
        let mut capacity = honest;
        capacity[air.hash_offset() + RATE] += Val::ONE;
        assert!(
            catch_unwind(AssertUnwindSafe(|| check_constraints(
                &air,
                &RowMajorMatrix::new(capacity, air.width()),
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
            13177513231656103337,
            652627866327198020,
            6261513013230386375,
            9851803982939972527,
        ]
        .map(Val::new);
        let reversed = [
            4272959029301065908,
            2420401999453341712,
            2890676166650347208,
            3047445972460646496,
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
                super::poseidon2_core::apply_round(&mut state, r);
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
        // (message length, attacked (block, state, lane) triples). The cases
        // cover an exact multiple (capacity padding), a partial final block
        // (rate sentinel), and the empty message.
        let scenarios: [(usize, &[(usize, usize, usize)]); 3] = [
            (
                RATE,
                &[
                    (0, 0, 0),        // message overwrite
                    (0, 0, RATE),     // capacity padding lane
                    (0, 0, RATE + 3), // capacity tail
                    (0, 1, 5),        // round output
                ],
            ),
            (
                RATE + 1,
                &[
                    (0, 0, 0),        // first block message overwrite
                    (1, 0, 1),        // rate sentinel (position RATE + 1)
                    (1, 0, 7),        // zero rate tail
                    (1, 0, RATE),     // capacity carry
                    (1, 0, RATE + 3), // capacity carry tail
                    (1, 1, 5),        // round output
                ],
            ),
            (
                0,
                &[
                    (0, 0, 0), // empty-message sentinel
                    (0, 0, 1), // zero rate tail
                    (0, 1, 5), // round output
                ],
            ),
        ];
        for (len, attacks) in scenarios {
            let input = message(len);
            let layout = SpongeLayout::new(42, len).unwrap();
            let air = HashAir(layout);
            let correct = make_row(layout, &input);
            let expected = sponge(42, &input).unwrap();
            check_constraints(
                &air,
                &RowMajorMatrix::new(correct.clone(), air.width()),
                &expected,
            );
            for &(block, round, lane) in attacks {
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
                    "len {len}, block {block}, state {round}, lane {lane}"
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
                    .is_err(),
                    "len {len}, digest limb {limb}"
                );
            }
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
