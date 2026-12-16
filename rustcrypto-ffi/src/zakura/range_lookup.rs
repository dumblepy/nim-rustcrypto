//! Experimental Pasta (`Fp`) running-sum lookup range gadget.
//!
//! This module is an opt-in prototype for external `ApprovedCircuit`-style
//! circuits in the Zakura namespace.  It is **not** wired into any built-in
//! circuit id, the C ABI, Nim, or the profile registry, and it does not change
//! the existing boolean-decomposition range circuits.  There are no BN254 /
//! `halo2-axiom` imports; all constraints use `zakura-halo2-proofs` 4.0.0 and
//! its Pasta `Fp` field.
//!
//! # Design
//!
//! A check decomposes `x` in little-endian base `B = 2^W` (`W` is 4 or 8):
//!
//! ```text
//! z_0 = x
//! z_i = B * z_{i+1} + a_i,  0 <= a_i < B
//! ```
//!
//! For `W`-bit words the lookup input on row `i` is
//! `q_lookup * (q_running * (z_i - B * z_{i+1}) + (1 - q_running) * z_i)`,
//! which must appear in the fixed table `{0, ..., B - 1}`.  This is the same
//! combined running-sum/short-lookup equation used by upstream Zakura
//! `LookupRangeCheckConfig`, but the configuration, table loader and selector
//! columns are owned here so external circuits can inspect the layout and so
//! adversarial MockProver tests can construct malformed witnesses directly.
//!
//! * `range_check_u64` / `range_check_u128`: `64` or `128` bits are an exact
//!   multiple of `W` (bits 4 or 8), so the final running sum `z_m` is
//!   constrained to canonical zero (`z_m = 0`).  Out-of-range values leave a
//!   non-zero final sum and are rejected by the zero constraint and the
//!   disabled-row canonical-zero gate.
//! * `range_check_bits(bits)` supports remainder bits when `bits % W != 0`.
//!   After `num_words = bits / W` running-sum words, the remainder short check
//!   looks up `z_m` and `z_m * 2^(W - r)` (`r = bits % W`), and a degree-3
//!   gate ties the shifted cell to the fixed `2^-r` coefficient.  Thus
//!   `z_m < 2^r` and `x < 2^bits`.
//!
//! # Table and disabled-row contract
//!
//! * [`RangeLookupConfig::load_table`] must be called exactly once per circuit
//!   (the underlying layouter rejects assigning the same table column twice).
//! * Table row 0 **must** be canonical zero and rows `1..2^W` are
//!   `1..2^W - 1`.  The halo2 table layouter fills every row beyond the
//!   assigned table length with the value from row 0; because row 0 is zero,
//!   inactive lookup rows resolve to zero.
//! * On a row where `q_lookup = 0` the lookup input is zero (which is in the
//!   table at row 0).  Disabled rows owned by the gadget (the final strict
//!   running-sum row) also enable `q_zero`, and the gate `q_zero * z_cur = 0`
//!   rejects non-zero advice there rather than silently ignoring it.
//! * On running-sum word rows the gadget enables `q_lookup` and `q_running`;
//!   the limb is derived by the lookup equation, not by a boolean gate.
//! * On remainder short-check rows `q_lookup` is enabled and `q_running` is
//!   disabled; the raw `z_m` and shifted value are looked up directly and
//!   `q_bitshift` enables the shift relation at the shifted row.
//!
//! Selectors are fixed circuit configuration columns, not prover-chosen
//! witness values.  A circuit that directly uses the public raw columns must
//! enable `q_lookup`/`q_running`/`q_bitshift` at the contract rows and
//! `q_zero` on any disabled running-sum row it wants constrained to zero; the
//! high-level methods below do this automatically.  Row overlap between
//! multiple calls is the caller's responsibility.
//!
//! # Upstream audit summary (4.0.0)
//!
//! Upstream `zakura-halo2-gadgets` 4.0.0 exports
//! `LookupRangeCheckConfig<F, const K: usize>`, the `LookupRangeCheck` trait,
//! `PallasLookupRangeCheckConfig` (K = 10 Sinsemilla word size) and
//! `PallasLookupRangeCheck4_5BConfig` (10-bit table plus 4/5-bit tag rows,
//! requiring a pre-loaded Sinsemilla generator table).  Its production table
//! loader is tied to `GeneratorTableConfig` and the `#[cfg(test)]` range-table
//! loader is not available outside upstream tests.  Its selector/running-sum
//! fields are private, so an integration-test adversary cannot inject excess
//! limbs or wrong recomposition through that API.  This prototype keeps the
//! upstream running-sum/short-lookup math while exposing an explicit Pasta
//! `Fp`, 4/8-bit table configuration and raw columns for constraint-level
//! testing.  See `docs/engineering/zakura-range-lookup-evaluation.md`.
//!
//! # Limitations
//!
//! Experimental, unaudited prototype; canonical field/witness decoding remains
//! the caller/codec responsibility.  `bits` is limited to `1..=128`.  Only
//! finite `Fp` witnesses are handled; non-canonical byte encodings never reach
//! the gadget because `Fp` itself is canonical.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{AssignedCell, Layouter, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::{PrimeField, PrimeFieldBits};
use halo2_proofs::plonk::{
    Advice, Column, ConstraintSystem, Error, Expression, Fixed, Selector, TableColumn,
};
use halo2_proofs::poly::Rotation;

/// Approved 4-bit limb/table width (table `{0, ..., 15}`).
pub const RANGE_LOOKUP_WIDTH_4: usize = 4;
/// Approved 8-bit limb/table width (table `{0, ..., 255}`).
pub const RANGE_LOOKUP_WIDTH_8: usize = 8;
/// Number of rows in the 4-bit fixed table.
pub const RANGE_LOOKUP_4BIT_TABLE_LEN: usize = 1 << RANGE_LOOKUP_WIDTH_4;
/// Number of rows in the 8-bit fixed table.
pub const RANGE_LOOKUP_8BIT_TABLE_LEN: usize = 1 << RANGE_LOOKUP_WIDTH_8;
/// Bit width of the u64 range check.
pub const RANGE_CHECK_U64_BITS: usize = 64;
/// Bit width of the u128 range check.
pub const RANGE_CHECK_U128_BITS: usize = 128;

fn assert_supported_width<const W: usize>() {
    assert!(
        W == RANGE_LOOKUP_WIDTH_4 || W == RANGE_LOOKUP_WIDTH_8,
        "RangeLookupConfig only supports W = 4 or W = 8 (got {W})"
    );
}

fn assert_supported_bits(bits: usize) {
    assert!(
        (1..=RANGE_CHECK_U128_BITS).contains(&bits),
        "range lookup supports 1..=128 bits (got {bits})"
    );
}

/// `2^-exponent` in `Fp`, built from `TWO_INV` for small exponents.
fn inverse_power_of_two(exponent: usize) -> Fp {
    let mut value = Fp::ONE;
    for _ in 0..exponent {
        value *= Fp::TWO_INV;
    }
    value
}

/// Returns the `index`-th little-endian `width`-bit limb of the canonical bit
/// representation of `value`.
fn limb_at(value: Fp, index: usize, width: usize) -> Fp {
    let bits = value.to_le_bits();
    let mut limb = 0u64;
    for bit in 0..width {
        if bits[index * width + bit] {
            limb |= 1u64 << bit;
        }
    }
    Fp::from(limb)
}

/// Running sum cells `z_0 ..= z_m` produced by a range check.
#[derive(Clone, Debug)]
pub struct RunningSum {
    cells: Vec<AssignedCell<Fp, Fp>>,
}

impl RunningSum {
    /// Returns the running sum cells `z_0 ..= z_m` (length `words + 1`).
    pub fn cells(&self) -> &[AssignedCell<Fp, Fp>] {
        &self.cells
    }

    /// Returns `z_0`, the cell that was witnessed or copied and range-checked.
    pub fn initial(&self) -> &AssignedCell<Fp, Fp> {
        &self.cells[0]
    }

    /// Returns `z_m`, the final running sum.
    pub fn final_sum(&self) -> &AssignedCell<Fp, Fp> {
        self.cells.last().expect("running sum is non-empty")
    }

    /// Number of running sum cells (`words + 1`).
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    /// Always false; a running sum contains at least `z_0`.
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }
}

impl std::ops::Deref for RunningSum {
    type Target = [AssignedCell<Fp, Fp>];

    fn deref(&self) -> &Self::Target {
        &self.cells
    }
}

/// Columns, fixed coefficients, selectors and table of a Pasta range gadget.
///
/// The fields are public so callers can compose the gadget into an external
/// `ApprovedCircuit` and so constraint-level adversarial tests can assign raw
/// cells/selectors.  Normal circuits should use [`Self::load_table`] plus
/// [`Self::range_check_u64`], [`Self::range_check_u128`] or
/// [`Self::range_check_bits`] and must follow the table/selectors contract in
/// the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeLookupConfig<const W: usize> {
    /// Running sum `z` advice column (equality-enabled).
    pub running_sum: Column<Advice>,
    /// Fixed lookup table column containing `0 .. 2^W`.
    pub table: TableColumn,
    /// Fixed column with `enable_constant`, used by `constrain_constant`.
    pub constants: Column<Fixed>,
    /// Fixed coefficient column holding `2^-r` for remainder checks.
    pub inv_coeff: Column<Fixed>,
    /// Complex lookup-enabling selector.
    pub q_lookup: Selector,
    /// Complex running-sum enabling selector.
    pub q_running: Selector,
    /// Simple bitshift gate selector for remainder checks.
    pub q_bitshift: Selector,
    /// Simple selector enforcing canonical zero on disabled running-sum rows.
    pub q_zero: Selector,
}

impl<const W: usize> RangeLookupConfig<W> {
    /// The configured limb width (`W`).
    pub const WIDTH: usize = W;
    /// The number of rows in the fixed table (`2^W`).
    pub const TABLE_LEN: usize = 1usize << W;

    /// Configures the advice/fixed columns, table, selectors, lookup argument,
    /// remainder bitshift gate and disabled-row canonical-zero gate.
    ///
    /// Panics unless `W` is 4 or 8.  Creates one advice column, two fixed
    /// columns, one lookup table column and four selectors.
    pub fn configure(meta: &mut ConstraintSystem<Fp>) -> Self {
        assert_supported_width::<W>();

        let running_sum = meta.advice_column();
        // Required for copy_check, constrain_constant and instance binding.
        meta.enable_equality(running_sum);
        let constants = meta.fixed_column();
        meta.enable_constant(constants);
        let inv_coeff = meta.fixed_column();
        let table = meta.lookup_table_column();

        // Selectors used in lookup inputs must be complex selectors.
        let q_lookup = meta.complex_selector();
        let q_running = meta.complex_selector();
        let q_bitshift = meta.selector();
        let q_zero = meta.selector();

        let two_pow_w = Fp::from(1u64 << W);
        meta.lookup(|meta| {
            let q_lookup = meta.query_selector(q_lookup);
            let q_running = meta.query_selector(q_running);
            let z_cur = meta.query_advice(running_sum, Rotation::cur());
            let z_next = meta.query_advice(running_sum, Rotation::next());
            let one = Expression::Constant(Fp::ONE);
            let running_word = z_cur.clone() - z_next * Expression::Constant(two_pow_w);
            let short_word = z_cur;
            let input = q_lookup
                * (q_running.clone() * running_word + (one - q_running) * short_word);
            vec![(input, table)]
        });

        // Remainder shift relation: shifted = word * 2^(W-r)
        //   word * 2^W * 2^-r - shifted = 0.
        meta.create_gate("range lookup remainder bitshift", |meta| {
            let q = meta.query_selector(q_bitshift);
            let word = meta.query_advice(running_sum, Rotation::prev());
            let shifted = meta.query_advice(running_sum, Rotation::cur());
            let inv = meta.query_fixed(inv_coeff);
            vec![
                q * (word * Expression::Constant(two_pow_w) * inv - shifted),
            ]
        });

        // Explicitly disabled rows must hold canonical zero in the
        // running-sum column.  Using a selector (rather than `1 - q_lookup`)
        // keeps halo2 blinding/unusable rows out of the constraint: a disabled
        // selector multiplies poisoned advice by zero in MockProver.
        meta.create_gate("range lookup disabled row zero", |meta| {
            let q_zero = meta.query_selector(q_zero);
            let z_cur = meta.query_advice(running_sum, Rotation::cur());
            vec![q_zero * z_cur]
        });

        Self {
            running_sum,
            table,
            constants,
            inv_coeff,
            q_lookup,
            q_running,
            q_bitshift,
            q_zero,
        }
    }

    /// Number of `W`-bit running-sum words for a bit width.
    pub fn words_for_bits(bits: usize) -> usize {
        assert_supported_width::<W>();
        assert_supported_bits(bits);
        bits / W
    }

    /// Number of remainder bits (`bits % W`) for a bit width.
    pub fn remainder_bits(bits: usize) -> usize {
        assert_supported_width::<W>();
        assert_supported_bits(bits);
        bits % W
    }

    /// Number of rows used by one range check over `bits` bits, inclusive of
    /// the final running-sum/remainder row(s).
    pub fn rows_for_bits(bits: usize) -> usize {
        let words = Self::words_for_bits(bits);
        if Self::remainder_bits(bits) == 0 {
            words + 1
        } else {
            words + 2
        }
    }

    /// Rows used by one u64 range check (`bits = 64`).
    pub fn rows_u64(&self) -> usize {
        Self::rows_for_bits(RANGE_CHECK_U64_BITS)
    }

    /// Rows used by one u128 range check (`bits = 128`).
    pub fn rows_u128(&self) -> usize {
        Self::rows_for_bits(RANGE_CHECK_U128_BITS)
    }

    /// Number of rows in the fixed lookup table (`2^W`).
    pub fn table_len(&self) -> usize {
        Self::TABLE_LEN
    }

    /// Loads the fixed table `0 .. 2^W` once via `Layouter::assign_table`.
    ///
    /// Row 0 is canonical zero, so the halo2 table layouter's default fill
    /// beyond the assigned range is also zero.  Calling this more than once on
    /// the same table column is rejected by the layouter.
    pub fn load_table(&self, layouter: &mut impl Layouter<Fp>) -> Result<(), Error> {
        assert_supported_width::<W>();
        layouter.assign_table(
            || format!("range lookup table W={W}"),
            |mut table| {
                for row in 0..Self::TABLE_LEN {
                    table.assign_cell(
                        || format!("range lookup table row {row}"),
                        self.table,
                        row,
                        || Value::known(Fp::from(row as u64)),
                    )?;
                }
                Ok(())
            },
        )
    }

    /// Range-checks a freshly witnessed value over `bits` bits and returns its
    /// running sum cells.
    ///
    /// The initial cell [`RunningSum::initial`] can be bound to a public
    /// instance with `Layouter::constrain_instance`.
    pub fn range_check_bits(
        &self,
        layouter: impl Layouter<Fp>,
        value: Value<Fp>,
        bits: usize,
    ) -> Result<RunningSum, Error> {
        self.assign_range_check(layouter, RangeInput::Value(value), bits)
    }

    /// Range-checks a freshly witnessed u64 value.
    pub fn range_check_u64(
        &self,
        layouter: impl Layouter<Fp>,
        value: Value<Fp>,
    ) -> Result<RunningSum, Error> {
        self.range_check_bits(layouter, value, RANGE_CHECK_U64_BITS)
    }

    /// Range-checks a freshly witnessed u128 value.
    pub fn range_check_u128(
        &self,
        layouter: impl Layouter<Fp>,
        value: Value<Fp>,
    ) -> Result<RunningSum, Error> {
        self.range_check_bits(layouter, value, RANGE_CHECK_U128_BITS)
    }

    /// Range-checks an existing cell over `bits` bits by copying it into the
    /// `running_sum` column at row 0.
    ///
    /// `cell` must live in an equality-enabled column; `running_sum` is
    /// equality-enabled by [`Self::configure`].
    pub fn copy_check(
        &self,
        layouter: impl Layouter<Fp>,
        cell: AssignedCell<Fp, Fp>,
        bits: usize,
    ) -> Result<RunningSum, Error> {
        self.assign_range_check(layouter, RangeInput::Cell(cell), bits)
    }

    /// Range-checks a freshly witnessed value via the explicit
    /// [`LookupRangeCheck`](self::range_check_bits)-style API.
    pub fn witness_check(
        &self,
        layouter: impl Layouter<Fp>,
        value: Value<Fp>,
        bits: usize,
    ) -> Result<RunningSum, Error> {
        self.range_check_bits(layouter, value, bits)
    }

    fn assign_range_check(
        &self,
        mut layouter: impl Layouter<Fp>,
        input: RangeInput,
        bits: usize,
    ) -> Result<RunningSum, Error> {
        assert_supported_width::<W>();
        assert_supported_bits(bits);
        let num_words = bits / W;
        let remainder = bits % W;
        let inv_two_pow_w = inverse_power_of_two(W);

        layouter.assign_region(
            || format!("range lookup W={W} bits={bits}"),
            |mut region| {
                let z0 = match &input {
                    RangeInput::Value(value) => {
                        region.assign_advice(|| "z_0", self.running_sum, 0, || *value)?
                    }
                    RangeInput::Cell(cell) => {
                        cell.copy_advice(|| "copy z_0", &mut region, self.running_sum, 0)?
                    }
                };
                let initial_value = z0.value().copied();
                let mut z_value = initial_value;
                let mut zs = Vec::with_capacity(num_words + 1);
                zs.push(z0);

                for index in 0..num_words {
                    self.q_lookup.enable(&mut region, index)?;
                    self.q_running.enable(&mut region, index)?;
                    let limb = initial_value.map(|v| limb_at(v, index, W));
                    let next_value = z_value
                        .zip(limb)
                        .map(|(z, limb)| (z - limb) * inv_two_pow_w);
                    let z_next = region.assign_advice(
                        || format!("z_{}", index + 1),
                        self.running_sum,
                        index + 1,
                        || next_value,
                    )?;
                    zs.push(z_next);
                    z_value = next_value;
                }

                if remainder == 0 {
                    // Strict check: the final running sum must be zero.
                    let final_z = zs.last().expect("z_0 is present").clone();
                    region.constrain_constant(final_z.cell(), Fp::ZERO)?;
                    self.q_zero.enable(&mut region, num_words)?;
                } else {
                    let m = num_words;
                    // Short lookup on z_m itself (row m already holds z_m).
                    self.q_lookup.enable(&mut region, m)?;
                    let shifted_value =
                        z_value.map(|z| z * Fp::from(1u64 << (W - remainder)));
                    region.assign_advice(
                        || "remainder shifted",
                        self.running_sum,
                        m + 1,
                        || shifted_value,
                    )?;
                    self.q_lookup.enable(&mut region, m + 1)?;
                    self.q_bitshift.enable(&mut region, m + 1)?;
                    region.assign_fixed(
                        || format!("2^-{remainder}"),
                        self.inv_coeff,
                        m + 1,
                        || Value::known(inverse_power_of_two(remainder)),
                    )?;
                }

                Ok(RunningSum { cells: zs })
            },
        )
    }
}

enum RangeInput {
    Value(Value<Fp>),
    Cell(AssignedCell<Fp, Fp>),
}

/// Type alias for compatibility with the older chip naming style.
pub type RangeLookupChip<const W: usize> = RangeLookupConfig<W>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_and_rows_are_stable() {
        assert_eq!(RANGE_LOOKUP_4BIT_TABLE_LEN, 16);
        assert_eq!(RANGE_LOOKUP_8BIT_TABLE_LEN, 256);
        assert_eq!(RangeLookupConfig::<4>::words_for_bits(64), 16);
        assert_eq!(RangeLookupConfig::<4>::rows_for_bits(64), 17);
        assert_eq!(RangeLookupConfig::<4>::rows_for_bits(128), 33);
        assert_eq!(RangeLookupConfig::<4>::rows_for_bits(10), 4);
        assert_eq!(RangeLookupConfig::<8>::rows_for_bits(64), 9);
        assert_eq!(RangeLookupConfig::<8>::rows_for_bits(128), 17);
        assert_eq!(RangeLookupConfig::<8>::rows_for_bits(70), 10);
        assert_eq!(RangeLookupConfig::<4>::remainder_bits(70), 2);
        assert_eq!(RangeLookupConfig::<8>::remainder_bits(70), 6);
    }
}
