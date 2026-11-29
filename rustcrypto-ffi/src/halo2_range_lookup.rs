//! Opt-in `W`-bit Range Lookup Chip for the transparent IPA (BN254 `Fr`)
//! profile.
//!
//! This module is a standalone addition: it does not modify
//! [`crate::poseidon2_chip::GadgetConfig`], [`crate::poseidon2_halo2`] or any
//! existing circuit. A circuit opts in by calling [`RangeLookupChip::configure`]
//! in its own [`ConstraintSystem`], loading the fixed table once with
//! [`RangeLookupChip::load_table`], and then calling
//! [`RangeLookupChip::range_check_u64`] / [`RangeLookupChip::range_check_u128`].
//!
//! # Circuit
//!
//! Let `B = 2^W` and `m = bits / W` for `bits in {64, 128}`. For a secret input
//! `x` the chip assigns little-endian base-`B` digits `d_0 .. d_{m-1}` and a
//! running accumulator `a_0 .. a_m` in `m + 1` rows (`base ..= base + m`):
//!
//! ```text
//! a_0     = 0
//! a_{i+1} = a_i + d_i * B^i          (custom gate, `s_acc`)
//! a_m     = x                        (copy constraint to the input cell)
//! d_i     in {0, ..., B - 1}         (lookup argument, `q_range`)
//! ```
//!
//! The coefficient `B^i` lives in a fixed column, never in a witness. The
//! lookup input is `q_range * d_i`; `q_range` is only enabled on the `m` digit
//! rows, so every other row contributes `0`, which is present in the table.
//!
//! Because `2^128 < p`, a valid digit decomposition whose sum is a field
//! element below `2^bits` is an integer range proof: the digits are all
//! in-range and the weighted sum is exactly the value bound to the input cell.
//!
//! The accumulator gate has degree 3. The full [`ConstraintSystem`] degree is
//! 5, which is what the vendored lookup argument requires
//! (`2 + input_degree + table_degree` with `q_range * d_i` of degree 2 and the
//! table column of degree 1).
//!
//! # Fixed table and selector
//!
//! The table is a [`TableColumn`] in `0 ..= 2^W - 1` (row 0 is `0`). It is
//! assigned only through [`Layouter::assign_table`] and never comes from a
//! witness. `halo2-axiom`'s table layouter fills unused rows from the value in
//! row 0, so rows above the table stay `0`; this is what lets inactive lookup
//! rows map to a table value. The lookup-enabling selector is a
//! [`ConstraintSystem::complex_selector`]: simple selectors are rejected inside
//! lookup inputs by the vendored API.
//!
//! # Layout contract
//!
//! * All rows of a call are `base ..= base + m`; `base + m` is used, so the next
//!   non-overlapping call must start at `base + rows_u64()` /
//!   `base + rows_u128()`.
//! * The caller must not place two calls on overlapping rows of the shared
//!   `digit`/`acc` columns; the chip does not detect overlaps.
//! * The caller must call [`RangeLookupChip::load_table`] exactly once per
//!   circuit. A second `assign_table` for the same column fails.
//! * The input [`GadgetValue::cell`] must live in an equality-enabled advice
//!   column (the chip copies the final accumulator to it). The chip enables
//!   equality on its own accumulator and constant columns only; the digit
//!   column needs no equality.
//!
//! # Security notes
//!
//! * `Value::unknown()` works for key generation: every advice cell is assigned
//!   and every selector/fixed coefficient is written independently of the
//!   witness, so `without_witnesses()` has exactly the same shape.
//! * The input cell is bound with a copy constraint; substituting the reported
//!   value after the check is rejected by the permutation argument.
//! * Digits and the input are not exposed as instances by the chip.
//! * This is an opt-in frontend over the vendored `halo2-axiom 0.5.3` lookup
//!   argument; it is not an independently audited gadget library.
//!
//! # Widths
//!
//! Only [`RANGE_LOOKUP_WIDTH_4`] (table `0..=15`) and
//! [`RANGE_LOOKUP_WIDTH_8`] (table `0..=255`) are accepted. `W = 8` needs a
//! domain of at least the 256 table rows plus blinding (in practice `k >= 9`);
//! `W = 4` fits `k >= 6` for single small checks.
//!
//! # Limitations
//!
//! * Non-canonical field encodings are a codec-level property and are not
//!   re-implemented here; `Fr::to_repr` always produces the canonical
//!   little-endian representation used for the digit witnesses.
//! * Arbitrary bit widths (`u80`, ...), 12/16-bit tables and checked
//!   limb-addition helpers are out of scope for this module.
//! * Row-overlap detection is the caller's responsibility: one chip instance
//!   shares its `digit`/`acc` columns across every call.
//! * This module makes no performance claim; before/after measurements belong
//!   to the benchmark fixtures, not to the gadget implementation.

use crate::poseidon2_chip::GadgetValue;
use halo2_axiom::circuit::{Layouter, Region, Value};
use halo2_axiom::halo2curves::bn256::Fr;
use halo2_axiom::halo2curves::ff::PrimeField as _;
use halo2_axiom::plonk::{Advice, Column, ConstraintSystem, Error, Fixed, Selector, TableColumn};
use halo2_axiom::poly::Rotation;

/// Approved 4-bit range-lookup width (table `{0, ..., 15}`).
pub const RANGE_LOOKUP_WIDTH_4: usize = 4;
/// Approved 8-bit range-lookup width (table `{0, ..., 255}`).
pub const RANGE_LOOKUP_WIDTH_8: usize = 8;

/// Digit `index` of the canonical little-endian representation of `value`.
///
/// `width` must be 4 or 8. Digits past the 32-byte canonical representation
/// read as zero, so this never panics.
fn digit_at(value: Fr, index: usize, width: usize) -> Fr {
    let repr = value.to_repr();
    let bytes = repr.as_ref();
    let digit = match width {
        RANGE_LOOKUP_WIDTH_4 => {
            let byte = bytes.get(index / 2).copied().unwrap_or(0);
            if index % 2 == 0 {
                byte & 0x0f
            } else {
                byte >> 4
            }
        }
        RANGE_LOOKUP_WIDTH_8 => bytes.get(index).copied().unwrap_or(0),
        _ => unreachable!("range lookup width is validated in configure"),
    };
    Fr::from(u64::from(digit))
}

/// Columns, fixed coefficients, table and selectors of a [`RangeLookupChip`].
///
/// The fields are private; callers obtain the config from
/// [`RangeLookupChip::configure`] and pass it to [`RangeLookupChip::new`].
#[derive(Clone, Debug)]
pub struct RangeLookupConfig<const W: usize> {
    digit: Column<Advice>,
    acc: Column<Advice>,
    coeff: Column<Fixed>,
    table: TableColumn,
    q_range: Selector,
    s_acc: Selector,
}

/// A generic `W`-bit range lookup chip over `u64` / `u128` values.
///
/// See the [module documentation](self) for the constraint layout and the
/// equality/layout contract.
#[derive(Clone, Debug)]
pub struct RangeLookupChip<const W: usize> {
    config: RangeLookupConfig<W>,
}

impl<const W: usize> RangeLookupChip<W> {
    /// Configures the chip's advice/fixed columns, table column, selectors,
    /// accumulator gate and lookup argument.
    ///
    /// Panics unless `W` is [`RANGE_LOOKUP_WIDTH_4`] or
    /// [`RANGE_LOOKUP_WIDTH_8`]. This may be called in the same
    /// [`ConstraintSystem`] as other chips; it adds only its own columns.
    pub fn configure(meta: &mut ConstraintSystem<Fr>) -> RangeLookupConfig<W> {
        assert!(
            W == RANGE_LOOKUP_WIDTH_4 || W == RANGE_LOOKUP_WIDTH_8,
            "RangeLookupChip only supports W = 4 or W = 8 (got {W})"
        );

        let digit = meta.advice_column();
        // `acc` is copied to the caller's input cell and to the zero constant.
        let acc = meta.advice_column();
        meta.enable_equality(acc);

        // Fixed, witness-independent base powers `B^i`.
        let coeff = meta.fixed_column();

        // Fixed column used by `assign_advice_from_constant` for `a_0 = 0`.
        let constants = meta.fixed_column();
        meta.enable_constant(constants);

        let table = meta.lookup_table_column();
        meta.annotate_lookup_column(table, || format!("range lookup table W={W}"));

        // A simple selector cannot appear in a lookup input; use a complex
        // selector for the lookup-enabling `q_range`.
        let q_range = meta.complex_selector();
        let s_acc = meta.selector();

        // s_acc * (acc_next - acc_cur - digit * coeff) = 0, degree 3.
        meta.create_gate("range lookup accumulator", |meta| {
            let enabled = meta.query_selector(s_acc);
            let acc_cur = meta.query_advice(acc, Rotation::cur());
            let acc_next = meta.query_advice(acc, Rotation::next());
            let digit = meta.query_advice(digit, Rotation::cur());
            let coeff = meta.query_fixed(coeff, Rotation::cur());
            vec![enabled * (acc_next - acc_cur - digit * coeff)]
        });

        // q_range * digit in T_W; inactive rows contribute 0 (row 0 of the
        // table), so they are accepted without enabling any selector.
        meta.lookup(format!("range lookup W={W}"), |meta| {
            let enabled = meta.query_selector(q_range);
            let digit = meta.query_advice(digit, Rotation::cur());
            vec![(enabled * digit, table)]
        });

        RangeLookupConfig {
            digit,
            acc,
            coeff,
            table,
            q_range,
            s_acc,
        }
    }

    /// Wraps a configured chip.
    pub fn new(config: RangeLookupConfig<W>) -> Self {
        Self { config }
    }

    /// Returns the underlying configuration.
    pub fn config(&self) -> &RangeLookupConfig<W> {
        &self.config
    }

    /// Loads the fixed table `0 ..= 2^W - 1` once via
    /// [`Layouter::assign_table`].
    ///
    /// The caller must invoke this exactly once per circuit. Row 0 holds `0`,
    /// so the vendored table layouter fills every row beyond the assigned range
    /// with `0` automatically.
    pub fn load_table(&self, layouter: &mut impl Layouter<Fr>) -> Result<(), Error> {
        layouter.assign_table(
            || format!("range lookup table W={W}"),
            |mut table| {
                for row in 0..(1usize << W) {
                    table.assign_cell(
                        || format!("range lookup table row {row}"),
                        self.config.table,
                        row,
                        || Value::known(Fr::from(row as u64)),
                    )?;
                }
                Ok(())
            },
        )
    }

    /// Number of rows occupied by [`Self::range_check_u64`] (digits + final
    /// accumulator).
    pub fn rows_u64(&self) -> usize {
        64 / W + 1
    }

    /// Number of rows occupied by [`Self::range_check_u128`] (digits + final
    /// accumulator).
    pub fn rows_u128(&self) -> usize {
        128 / W + 1
    }

    /// Constrains `input < 2^64` and returns the final accumulator cell bound
    /// to `input`.
    ///
    /// `input.cell` must be in an equality-enabled advice column. Rows
    /// `base ..= base + rows_u64() - 1` are used; `base + m` is included.
    pub fn range_check_u64(
        &self,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error> {
        self.range_check(region, base, input, 64)
    }

    /// Constrains `input < 2^128` and returns the final accumulator cell bound
    /// to `input`.
    ///
    /// `input.cell` must be in an equality-enabled advice column. Rows
    /// `base ..= base + rows_u128() - 1` are used; `base + m` is included.
    pub fn range_check_u128(
        &self,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error> {
        self.range_check(region, base, input, 128)
    }

    fn range_check(
        &self,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
        bits: usize,
    ) -> Result<GadgetValue, Error> {
        debug_assert_eq!(bits % W, 0);
        let digits = bits / W;
        // `base + digits` is the final accumulator row and is inclusive.
        let final_row = base.checked_add(digits).ok_or(Error::Synthesis)?;

        let mut acc_cell = region
            .assign_advice_from_constant(
                || "range lookup acc0",
                self.config.acc,
                base,
                Fr::from(0u64),
            )?
            .cell();
        let mut acc_value = Value::known(Fr::from(0u64));
        let radix = Fr::from(1u64 << W);
        let mut coeff = Fr::from(1u64);

        for index in 0..digits {
            let row = base + index;
            let digit_value = input.value.map(move |value| digit_at(value, index, W));
            region.assign_advice(self.config.digit, row, digit_value);
            region.assign_fixed(self.config.coeff, row, coeff);
            self.config.q_range.enable(region, row)?;
            self.config.s_acc.enable(region, row)?;

            acc_value = acc_value + digit_value * Value::known(coeff);
            acc_cell = region
                .assign_advice(self.config.acc, row + 1, acc_value)
                .cell();
            coeff *= radix;
        }

        // The recomposed value is exactly the checked input.
        region.constrain_equal(acc_cell, input.cell);
        debug_assert_eq!(acc_cell.row_offset, final_row);
        Ok(GadgetValue {
            cell: acc_cell,
            value: input.value,
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon2_chip::GadgetConfig;
    use halo2_axiom::circuit::SimpleFloorPlanner;
    use halo2_axiom::dev::{MockProver, VerifyFailure};
    use halo2_axiom::halo2curves::bn256::G1Affine;
    use halo2_axiom::plonk::{
        Circuit, Instance, ProvingKey, VerifyingKey, create_proof, keygen_pk, keygen_vk,
        verify_proof,
    };
    use halo2_axiom::poly::VerificationStrategy;
    use halo2_axiom::poly::commitment::ParamsProver;
    use halo2_axiom::poly::ipa::commitment::{IPACommitmentScheme, ParamsIPA};
    use halo2_axiom::poly::ipa::multiopen::{ProverIPA, VerifierIPA};
    use halo2_axiom::poly::ipa::strategy::SingleStrategy;
    use halo2_axiom::transcript::{
        Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
    };
    use rand_core::OsRng;

    /// `2^exp` in `Fr` (no panic for the exponents used here).
    fn fr_pow2(exp: usize) -> Fr {
        let mut value = Fr::from(1u64);
        for _ in 0..exp {
            value = value + value;
        }
        value
    }

    /// The field element `-1 = p - 1`.
    fn minus_one() -> Fr {
        Fr::from(0u64) - Fr::from(1u64)
    }

    fn mock_verify<C: Circuit<Fr>>(
        k: u32,
        circuit: &C,
        instances: Vec<Vec<Fr>>,
    ) -> Result<(), Vec<VerifyFailure>> {
        MockProver::run(k, circuit, instances)
            .expect("mock prover")
            .verify()
    }

    fn has_lookup_failure(failures: &[VerifyFailure]) -> bool {
        failures
            .iter()
            .any(|failure| matches!(failure, VerifyFailure::Lookup { .. }))
    }

    fn has_permutation_failure(failures: &[VerifyFailure]) -> bool {
        failures
            .iter()
            .any(|failure| matches!(failure, VerifyFailure::Permutation { .. }))
    }

    fn has_gate_failure(failures: &[VerifyFailure]) -> bool {
        failures
            .iter()
            .any(|failure| matches!(failure, VerifyFailure::ConstraintNotSatisfied { .. }))
    }

    // -- Honest circuit used by the positive and IPA tests -------------------

    #[derive(Clone)]
    struct LookupTestConfig<const W: usize> {
        chip: RangeLookupChip<W>,
        input: Column<Advice>,
        instance: Column<Instance>,
    }

    fn configure_test<const W: usize>(meta: &mut ConstraintSystem<Fr>) -> LookupTestConfig<W> {
        let chip = RangeLookupChip::<W>::new(RangeLookupChip::<W>::configure(meta));
        let input = meta.advice_column();
        meta.enable_equality(input);
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        LookupTestConfig {
            chip,
            input,
            instance,
        }
    }

    #[derive(Clone)]
    struct RangeCircuit<const W: usize> {
        u64_values: Vec<Fr>,
        u128_values: Vec<Fr>,
        unknown: bool,
    }

    impl<const W: usize> RangeCircuit<W> {
        fn new(u64_values: Vec<Fr>, u128_values: Vec<Fr>) -> Self {
            Self {
                u64_values,
                u128_values,
                unknown: false,
            }
        }

        fn witness(&self, value: Fr) -> Value<Fr> {
            if self.unknown {
                Value::unknown()
            } else {
                Value::known(value)
            }
        }
    }

    impl<const W: usize> Circuit<Fr> for RangeCircuit<W> {
        type Config = LookupTestConfig<W>;
        type FloorPlanner = SimpleFloorPlanner;
        type Params = ();

        fn without_witnesses(&self) -> Self {
            Self {
                u64_values: self.u64_values.clone(),
                u128_values: self.u128_values.clone(),
                unknown: true,
            }
        }

        fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
            configure_test::<W>(meta)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fr>,
        ) -> Result<(), Error> {
            config.chip.load_table(&mut layouter)?;
            let cells = layouter.assign_region(
                || "range lookup happy path",
                |mut region| {
                    let mut base = 0usize;
                    let mut cells = Vec::new();
                    for value in &self.u64_values {
                        let witness = self.witness(*value);
                        let cell = region.assign_advice(config.input, base, witness).cell();
                        let checked = config.chip.range_check_u64(
                            &mut region,
                            base,
                            GadgetValue {
                                cell,
                                value: witness,
                            },
                        )?;
                        cells.push(checked.cell);
                        base += config.chip.rows_u64();
                    }
                    for value in &self.u128_values {
                        let witness = self.witness(*value);
                        let cell = region.assign_advice(config.input, base, witness).cell();
                        let checked = config.chip.range_check_u128(
                            &mut region,
                            base,
                            GadgetValue {
                                cell,
                                value: witness,
                            },
                        )?;
                        cells.push(checked.cell);
                        base += config.chip.rows_u128();
                    }
                    Ok(cells)
                },
            )?;
            for (row, cell) in cells.iter().enumerate() {
                layouter.constrain_instance(*cell, config.instance, row);
            }
            Ok(())
        }
    }

    // -- Tampering circuit (test-only; production never exposes these) -------

    #[derive(Clone, Debug)]
    struct TamperCircuit<const W: usize> {
        bits: usize,
        /// Value used as the witness of the input cell (unless `acc0_nonzero`
        /// shifts it by one so that only the `a_0 = 0` binding fails).
        value: Fr,
        /// If set, digits are derived from this value instead of `value`
        /// (models a forged `GadgetValue::value`).
        digit_value: Option<Fr>,
        /// Override one digit while keeping the accumulator consistent.
        digit_override: Option<(usize, Fr)>,
        /// Assign `a_0 = 1` (the constant binding must reject it).
        acc0_nonzero: bool,
        /// Override the accumulator assigned at digit index `i` (the gate or
        /// the final copy must reject it).
        acc_override: Option<(usize, Fr)>,
        /// Write `B^(i+1)` instead of `B^i` to the fixed coefficient column.
        wrong_coeff: bool,
        /// Disable the lookup selector (test-only "missing constraint" variant).
        skip_lookup: bool,
        /// Load `{1, ..., 2^W}` instead of `{0, ..., 2^W - 1}`.
        bad_table: bool,
        /// Swap two digit witnesses (the accumulator is recomputed from the
        /// swapped digits, so the final copy no longer matches the input).
        swap: Option<(usize, usize)>,
        /// Ask for a row range that overflows `usize`.
        overflow: bool,
    }

    impl<const W: usize> TamperCircuit<W> {
        fn new(bits: usize, value: Fr) -> Self {
            Self {
                bits,
                value,
                digit_value: None,
                digit_override: None,
                acc0_nonzero: false,
                acc_override: None,
                wrong_coeff: false,
                skip_lookup: false,
                bad_table: false,
                swap: None,
                overflow: false,
            }
        }

        fn assign(
            &self,
            chip: &RangeLookupChip<W>,
            region: &mut Region<'_, Fr>,
            base: usize,
            input: GadgetValue,
        ) -> Result<GadgetValue, Error> {
            let config = chip.config();
            let digits = self.bits / W;
            let _last = base.checked_add(digits).ok_or(Error::Synthesis)?;

            let mut digit_values: Vec<Value<Fr>> = (0..digits)
                .map(|index| input.value.map(move |value| digit_at(value, index, W)))
                .collect();
            if let Some((index, value)) = self.digit_override {
                digit_values[index] = Value::known(value);
            }
            if let Some((a, b)) = self.swap {
                digit_values.swap(a, b);
            }

            let acc0_value = if self.acc0_nonzero {
                Fr::from(1u64)
            } else {
                Fr::from(0u64)
            };
            let acc0 = region
                .assign_advice(config.acc, base, Value::known(acc0_value))
                .cell();
            // The production chip uses `assign_advice_from_constant`; keep the
            // same `a_0 = 0` copy so a nonzero initial accumulator is rejected.
            region.constrain_constant(acc0, Fr::from(0u64))?;

            let mut acc_cell = acc0;
            let mut acc_value = Value::known(acc0_value);
            let radix = Fr::from(1u64 << W);
            let mut coeff = Fr::from(1u64);
            for index in 0..digits {
                let row = base + index;
                region.assign_advice(config.digit, row, digit_values[index]);
                let written_coeff = if self.wrong_coeff {
                    coeff * radix
                } else {
                    coeff
                };
                region.assign_fixed(config.coeff, row, written_coeff);
                if !self.skip_lookup {
                    config.q_range.enable(region, row)?;
                }
                config.s_acc.enable(region, row)?;

                acc_value = acc_value + digit_values[index] * Value::known(coeff);
                let assigned = match self.acc_override {
                    Some((at, value)) if at == index + 1 => Value::known(value),
                    _ => acc_value,
                };
                acc_cell = region.assign_advice(config.acc, row + 1, assigned).cell();
                coeff *= radix;
            }

            region.constrain_equal(acc_cell, input.cell);
            Ok(GadgetValue {
                cell: acc_cell,
                value: input.value,
            })
        }
    }

    impl<const W: usize> Circuit<Fr> for TamperCircuit<W> {
        type Config = LookupTestConfig<W>;
        type FloorPlanner = SimpleFloorPlanner;
        type Params = ();

        fn without_witnesses(&self) -> Self {
            self.clone()
        }

        fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
            configure_test::<W>(meta)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fr>,
        ) -> Result<(), Error> {
            if self.bad_table {
                layouter.assign_table(
                    || "bad range lookup table",
                    |mut table| {
                        for row in 0..(1usize << W) {
                            table.assign_cell(
                                || "bad row",
                                config.chip.config().table,
                                row,
                                || Value::known(Fr::from(row as u64 + 1)),
                            )?;
                        }
                        Ok(())
                    },
                )?;
            } else {
                config.chip.load_table(&mut layouter)?;
            }

            layouter.assign_region(
                || "range lookup tamper",
                |mut region| {
                    let cell_value = if self.acc0_nonzero {
                        self.value + Fr::from(1u64)
                    } else {
                        self.value
                    };
                    let cell = region
                        .assign_advice(config.input, 0, Value::known(cell_value))
                        .cell();
                    let digit_source = self.digit_value.unwrap_or(self.value);
                    let input = GadgetValue {
                        cell,
                        value: Value::known(digit_source),
                    };
                    let base = if self.overflow { usize::MAX } else { 0 };
                    self.assign(&config.chip, &mut region, base, input)?;
                    Ok(())
                },
            )?;
            Ok(())
        }
    }

    // -- Configuration and layout -------------------------------------------

    #[test]
    fn supported_widths_and_row_counts() {
        let mut cs = ConstraintSystem::<Fr>::default();
        let chip4 = RangeLookupChip::<4>::new(RangeLookupChip::<4>::configure(&mut cs));
        assert_eq!(chip4.rows_u64(), 17);
        assert_eq!(chip4.rows_u128(), 33);

        let mut cs = ConstraintSystem::<Fr>::default();
        let chip8 = RangeLookupChip::<8>::new(RangeLookupChip::<8>::configure(&mut cs));
        assert_eq!(chip8.rows_u64(), 9);
        assert_eq!(chip8.rows_u128(), 17);
    }

    #[test]
    fn configured_shape_is_minimal_and_low_degree() {
        let mut cs = ConstraintSystem::<Fr>::default();
        let _ = RangeLookupChip::<8>::configure(&mut cs);
        // digit, acc; fixed: coefficients, constants, table.
        assert_eq!(cs.num_advice_columns(), 2);
        assert_eq!(cs.num_fixed_columns(), 3);
        // q_range (complex) and s_acc (simple).
        assert_eq!(cs.num_selectors(), 2);
        // The custom gate is degree 3; the vendored lookup argument requires
        // `2 + input_degree (q_range * digit = 2) + table_degree (1)` = 5.
        assert_eq!(cs.degree(), 5);
        assert!(cs.degree() <= 5);
    }

    #[test]
    #[should_panic(expected = "only supports W = 4 or W = 8")]
    fn unsupported_width_panics() {
        let mut cs = ConstraintSystem::<Fr>::default();
        let _ = RangeLookupChip::<5>::configure(&mut cs);
    }

    #[test]
    fn adjacent_and_repeated_calls_share_one_table() {
        let values64 = vec![
            Fr::from(42u64),
            Fr::from(42u64),
            fr_pow2(64) - Fr::from(1u64),
        ];
        let values128 = vec![fr_pow2(127), Fr::from(7u64)];

        let mut instances = values64.clone();
        instances.extend(values128.iter().copied());
        let circuit = RangeCircuit::<8>::new(values64.clone(), values128.clone());
        assert_eq!(mock_verify(9, &circuit, vec![instances.clone()]), Ok(()));

        let circuit = RangeCircuit::<4>::new(values64, values128);
        assert_eq!(mock_verify(8, &circuit, vec![instances]), Ok(()));
    }

    // -- Positive boundaries -------------------------------------------------

    #[test]
    fn mock_accepts_u64_boundaries() {
        let values = vec![
            Fr::from(0u64),
            Fr::from(1u64),
            Fr::from(15u64),
            Fr::from(16u64),
            fr_pow2(63),
            fr_pow2(64) - Fr::from(1u64),
        ];
        let circuit = RangeCircuit::<4>::new(values.clone(), vec![]);
        assert_eq!(mock_verify(7, &circuit, vec![values.clone()]), Ok(()));

        let circuit = RangeCircuit::<8>::new(values.clone(), vec![]);
        assert_eq!(mock_verify(9, &circuit, vec![values]), Ok(()));
    }

    #[test]
    fn mock_accepts_u128_boundaries() {
        let values = vec![
            Fr::from(0u64),
            Fr::from(1u64),
            fr_pow2(127),
            fr_pow2(128) - Fr::from(1u64),
        ];
        let circuit = RangeCircuit::<4>::new(vec![], values.clone());
        assert_eq!(mock_verify(8, &circuit, vec![values.clone()]), Ok(()));

        let circuit = RangeCircuit::<8>::new(vec![], values.clone());
        assert_eq!(mock_verify(9, &circuit, vec![values]), Ok(()));
    }

    // -- Out-of-range values -------------------------------------------------

    #[test]
    fn mock_rejects_u64_out_of_range() {
        let values = vec![fr_pow2(64), fr_pow2(64) + Fr::from(1u64)];
        let circuit = RangeCircuit::<4>::new(values.clone(), vec![]);
        assert!(mock_verify(6, &circuit, vec![values.clone()]).is_err());

        let circuit = RangeCircuit::<8>::new(values.clone(), vec![]);
        assert!(mock_verify(9, &circuit, vec![values]).is_err());
    }

    #[test]
    fn mock_rejects_u128_out_of_range() {
        // Non-canonical `Fr` encodings are rejected by the codec layer; they
        // are not re-implemented by this circuit test. Here the values are
        // canonical but outside `[0, 2^128)`.
        let values = vec![
            fr_pow2(128),
            fr_pow2(128) + Fr::from(1u64),
            minus_one(),
            fr_pow2(135),
        ];
        let circuit = RangeCircuit::<4>::new(vec![], values.clone());
        assert!(mock_verify(8, &circuit, vec![values.clone()]).is_err());

        let circuit = RangeCircuit::<8>::new(vec![], values.clone());
        assert!(mock_verify(9, &circuit, vec![values]).is_err());
    }

    // -- Malicious digits and the lookup selector ---------------------------

    #[test]
    fn malicious_digit_is_rejected_by_the_lookup() {
        // W = 4, u64: input 2^64 = 16 * 16^15; all-digit-16 witness keeps the
        // accumulator gate and the final copy consistent.
        let mut circuit = TamperCircuit::<4>::new(64, fr_pow2(64));
        circuit.digit_value = Some(Fr::from(0u64));
        circuit.digit_override = Some((15, Fr::from(16u64)));
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_lookup_failure(&failures), "{failures:?}");
        assert!(!has_gate_failure(&failures), "{failures:?}");

        // With the lookup selector disabled the same witness satisfies the
        // gate and the copy, which shows the lookup is what rejects it.
        circuit.skip_lookup = true;
        assert_eq!(mock_verify(6, &circuit, vec![vec![]]), Ok(()));

        // W = 8, u64: digit 256 is not in {0, ..., 255}.
        let mut circuit = TamperCircuit::<8>::new(64, fr_pow2(64));
        circuit.digit_value = Some(Fr::from(0u64));
        circuit.digit_override = Some((7, Fr::from(256u64)));
        let failures = mock_verify(9, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_lookup_failure(&failures), "{failures:?}");
    }

    #[test]
    fn malicious_field_digit_is_rejected_by_the_lookup() {
        // d_0 = p - 1 with a consistent accumulator and input p - 1.
        let mut circuit = TamperCircuit::<4>::new(64, minus_one());
        circuit.digit_value = Some(Fr::from(0u64));
        circuit.digit_override = Some((0, minus_one()));
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_lookup_failure(&failures), "{failures:?}");

        // Arbitrary out-of-table digit.
        let mut circuit = TamperCircuit::<4>::new(64, Fr::from(1000u64) * fr_pow2(4 * 15));
        circuit.digit_value = Some(Fr::from(0u64));
        circuit.digit_override = Some((15, Fr::from(1000u64)));
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_lookup_failure(&failures), "{failures:?}");

        // An 8-bit digit (255) must be rejected by the 4-bit table.
        let mut circuit = TamperCircuit::<4>::new(64, Fr::from(255u64) * fr_pow2(4 * 15));
        circuit.digit_value = Some(Fr::from(0u64));
        circuit.digit_override = Some((15, Fr::from(255u64)));
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_lookup_failure(&failures), "{failures:?}");
    }

    #[test]
    fn table_without_zero_is_rejected() {
        let mut circuit = TamperCircuit::<4>::new(64, Fr::from(0u64));
        circuit.bad_table = true;
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_lookup_failure(&failures), "{failures:?}");
    }

    #[derive(Clone)]
    struct DoubleTableCircuit<const W: usize>;

    impl<const W: usize> Circuit<Fr> for DoubleTableCircuit<W> {
        type Config = RangeLookupChip<W>;
        type FloorPlanner = SimpleFloorPlanner;
        type Params = ();

        fn without_witnesses(&self) -> Self {
            Self
        }

        fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
            RangeLookupChip::new(RangeLookupChip::<W>::configure(meta))
        }

        fn synthesize(
            &self,
            chip: Self::Config,
            mut layouter: impl Layouter<Fr>,
        ) -> Result<(), Error> {
            chip.load_table(&mut layouter)?;
            // The vendored table layouter rejects a second assignment.
            chip.load_table(&mut layouter)
        }
    }

    #[test]
    fn table_can_only_be_loaded_once() {
        assert!(MockProver::run(6, &DoubleTableCircuit::<4>, vec![]).is_err());
    }

    // -- Coexistence with the existing bit-decomposition gadgets -------------

    #[derive(Clone)]
    struct CombinedConfig<const W: usize> {
        gadget: GadgetConfig,
        chip: RangeLookupChip<W>,
        input: Column<Advice>,
    }

    #[derive(Clone)]
    struct CombinedCircuit<const W: usize> {
        bit_value: Fr,
        lookup_value: Fr,
    }

    impl<const W: usize> Circuit<Fr> for CombinedCircuit<W> {
        type Config = CombinedConfig<W>;
        type FloorPlanner = SimpleFloorPlanner;
        type Params = ();

        fn without_witnesses(&self) -> Self {
            self.clone()
        }

        fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
            let gadget = GadgetConfig::configure(meta);
            let chip = RangeLookupChip::new(RangeLookupChip::<W>::configure(meta));
            let input = meta.advice_column();
            meta.enable_equality(input);
            CombinedConfig {
                gadget,
                chip,
                input,
            }
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fr>,
        ) -> Result<(), Error> {
            config.chip.load_table(&mut layouter)?;
            layouter.assign_region(
                || "bit + lookup",
                |mut region| {
                    let bit_value = Value::known(self.bit_value);
                    let bit_cell = region.assign_advice(config.input, 0, bit_value).cell();
                    config.gadget.range_check_u64(
                        &mut region,
                        0,
                        GadgetValue {
                            cell: bit_cell,
                            value: bit_value,
                        },
                    )?;

                    // Different rows and columns; the chip and the existing
                    // gadget do not share advice/fixed columns.
                    let base = 70;
                    let lookup_value = Value::known(self.lookup_value);
                    let lookup_cell = region
                        .assign_advice(config.input, base, lookup_value)
                        .cell();
                    config.chip.range_check_u64(
                        &mut region,
                        base,
                        GadgetValue {
                            cell: lookup_cell,
                            value: lookup_value,
                        },
                    )?;
                    Ok(())
                },
            )
        }
    }

    #[test]
    fn coexists_with_the_bit_decomposition_gadget() {
        let circuit = CombinedCircuit::<8> {
            bit_value: fr_pow2(64) - Fr::from(1u64),
            lookup_value: Fr::from(255u64),
        };
        assert_eq!(mock_verify(9, &circuit, vec![]), Ok(()));

        let circuit = CombinedCircuit::<4> {
            bit_value: fr_pow2(64) - Fr::from(1u64),
            lookup_value: Fr::from(15u64),
        };
        assert_eq!(mock_verify(7, &circuit, vec![]), Ok(()));
    }

    // -- Recomposition negatives --------------------------------------------

    #[test]
    fn rejects_nonzero_initial_accumulator() {
        let mut circuit = TamperCircuit::<4>::new(64, Fr::from(0x1234u64));
        circuit.acc0_nonzero = true;
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_permutation_failure(&failures), "{failures:?}");
    }

    #[test]
    fn rejects_tampered_accumulators_and_coefficients() {
        // Middle accumulator: the running-sum gate must fail.
        let mut circuit = TamperCircuit::<4>::new(64, Fr::from(0x1234u64));
        circuit.acc_override = Some((8, Fr::from(99u64)));
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_gate_failure(&failures), "{failures:?}");

        // Final accumulator: both the last gate and the input copy fail.
        let mut circuit = TamperCircuit::<4>::new(64, Fr::from(0x1234u64));
        circuit.acc_override = Some((16, Fr::from(99u64)));
        assert!(mock_verify(6, &circuit, vec![vec![]]).is_err());

        // Fixed coefficient substitution: the witness uses B^i while the fixed
        // column holds B^(i+1), so the gate must fail.
        let mut circuit = TamperCircuit::<4>::new(64, Fr::from(0x1234u64));
        circuit.wrong_coeff = true;
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_gate_failure(&failures), "{failures:?}");

        // Digit order swap: the accumulator (and the final copy) no longer
        // matches the input value, so the witness is rejected.
        let mut circuit = TamperCircuit::<4>::new(64, Fr::from(0x21u64));
        circuit.swap = Some((0, 1));
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_permutation_failure(&failures), "{failures:?}");
    }

    #[test]
    fn rejects_forged_input_value_and_substituted_instance() {
        // The cell holds 2^64 but the forged `value` says 0: the copy from the
        // accumulator to the cell must reject it.
        let mut circuit = TamperCircuit::<4>::new(64, fr_pow2(64));
        circuit.digit_value = Some(Fr::from(0u64));
        let failures = mock_verify(6, &circuit, vec![vec![]]).unwrap_err();
        assert!(has_permutation_failure(&failures), "{failures:?}");

        // The same class of attack through a public instance: the circuit
        // range-checks 5 but the instance claims 6.
        let values = vec![Fr::from(5u64)];
        let circuit = RangeCircuit::<8>::new(values, vec![]);
        let failures = mock_verify(9, &circuit, vec![vec![Fr::from(6u64)]]).unwrap_err();
        assert!(has_permutation_failure(&failures), "{failures:?}");

        // A correct instance is accepted.
        let circuit = RangeCircuit::<8>::new(vec![Fr::from(5u64)], vec![]);
        assert_eq!(mock_verify(9, &circuit, vec![vec![Fr::from(5u64)]]), Ok(()));
    }

    #[test]
    fn row_overflow_is_a_synthesis_error() {
        let mut circuit = TamperCircuit::<4>::new(64, Fr::from(0u64));
        circuit.overflow = true;
        assert!(MockProver::run(6, &circuit, vec![vec![]]).is_err());
    }

    // -- Acceptance set vs. the existing bit decomposition -------------------

    #[derive(Clone)]
    struct BitTestConfig {
        gadget: GadgetConfig,
        input: Column<Advice>,
    }

    #[derive(Clone)]
    struct BitRangeCircuit {
        bits: usize,
        value: Fr,
    }

    impl Circuit<Fr> for BitRangeCircuit {
        type Config = BitTestConfig;
        type FloorPlanner = SimpleFloorPlanner;
        type Params = ();

        fn without_witnesses(&self) -> Self {
            self.clone()
        }

        fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
            let gadget = GadgetConfig::configure(meta);
            let input = meta.advice_column();
            meta.enable_equality(input);
            BitTestConfig { gadget, input }
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fr>,
        ) -> Result<(), Error> {
            layouter.assign_region(
                || "bit range",
                |mut region| {
                    let value = Value::known(self.value);
                    let cell = region.assign_advice(config.input, 0, value).cell();
                    let input = GadgetValue { cell, value };
                    if self.bits == 64 {
                        config.gadget.range_check_u64(&mut region, 0, input)?;
                    } else {
                        config.gadget.range_check_u128(&mut region, 0, input)?;
                    }
                    Ok(())
                },
            )
        }
    }

    fn bit_accepts(bits: usize, value: Fr) -> bool {
        let k = if bits == 64 { 7 } else { 8 };
        mock_verify(k, &BitRangeCircuit { bits, value }, vec![]).is_ok()
    }

    fn lookup_accepts<const W: usize>(bits: usize, value: Fr) -> bool {
        let circuit = if bits == 64 {
            RangeCircuit::<W>::new(vec![value], vec![])
        } else {
            RangeCircuit::<W>::new(vec![], vec![value])
        };
        let k = match (W, bits) {
            (4, 64) => 6,
            (4, 128) => 7,
            _ => 9,
        };
        mock_verify(k, &circuit, vec![vec![value]]).is_ok()
    }

    fn deterministic_samples(bits: usize) -> Vec<Fr> {
        let max = fr_pow2(bits);
        let mut samples = vec![
            Fr::from(0u64),
            Fr::from(1u64),
            max - Fr::from(1u64),
            max,
            max + Fr::from(1u64),
            minus_one(),
            fr_pow2(bits + 7),
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..4 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            samples.push(Fr::from(state));
        }
        samples
    }

    #[test]
    fn lookup_acceptance_matches_bit_decomposition() {
        for bits in [64usize, 128] {
            for value in deterministic_samples(bits) {
                let expected = bit_accepts(bits, value);
                assert_eq!(
                    lookup_accepts::<4>(bits, value),
                    expected,
                    "W=4 bits={bits} value={value:?}"
                );
                assert_eq!(
                    lookup_accepts::<8>(bits, value),
                    expected,
                    "W=8 bits={bits} value={value:?}"
                );
            }
        }
    }

    // -- Key generation shape ------------------------------------------------

    #[test]
    fn without_witnesses_has_the_same_vk() {
        let params = ParamsIPA::<G1Affine>::new(7);
        let circuit =
            RangeCircuit::<4>::new(vec![Fr::from(1u64), fr_pow2(64) - Fr::from(1u64)], vec![]);
        let vk_known = keygen_vk(&params, &circuit).expect("vk");
        let vk_unknown = keygen_vk(&params, &circuit.without_witnesses()).expect("vk unknown");
        assert_eq!(vk_known.transcript_repr(), vk_unknown.transcript_repr());

        // The same shape also keygens a proving key without witnesses.
        assert!(
            keygen_pk(&params, vk_known, &circuit.without_witnesses()).is_ok(),
            "keygen_pk must accept the witness-free circuit"
        );
    }

    // -- IPA prove / verify --------------------------------------------------

    fn prove<const W: usize>(
        params: &ParamsIPA<G1Affine>,
        pk: &ProvingKey<G1Affine>,
        circuit: &RangeCircuit<W>,
        instances: &[Fr],
    ) -> Vec<u8> {
        let mut transcript =
            Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(Vec::new());
        let columns: [&[Fr]; 1] = [instances];
        let instance_slices: [&[&[Fr]]; 1] = [&columns[..]];
        create_proof::<IPACommitmentScheme<G1Affine>, ProverIPA<_>, _, _, _, _>(
            params,
            pk,
            &[circuit.clone()],
            &instance_slices,
            OsRng,
            &mut transcript,
        )
        .expect("create proof");
        transcript.finalize()
    }

    fn verify(
        params: &ParamsIPA<G1Affine>,
        vk: &VerifyingKey<G1Affine>,
        proof: &[u8],
        instances: &[Fr],
    ) -> bool {
        let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<G1Affine>>::init(proof);
        let columns: [&[Fr]; 1] = [instances];
        let instance_slices: [&[&[Fr]]; 1] = [&columns[..]];
        verify_proof::<IPACommitmentScheme<G1Affine>, VerifierIPA<_>, _, _, SingleStrategy<_>>(
            params.verifier_params(),
            vk,
            SingleStrategy::new(params.verifier_params()),
            &instance_slices,
            &mut transcript,
        )
        .is_ok()
    }

    #[test]
    fn ipa_roundtrip_and_rejections_w4_u64() {
        const K: u32 = 7;
        let values = vec![
            Fr::from(0u64),
            Fr::from(1u64),
            Fr::from(15u64),
            Fr::from(16u64),
            fr_pow2(63),
            fr_pow2(64) - Fr::from(1u64),
        ];
        let circuit = RangeCircuit::<4>::new(values.clone(), vec![]);
        let params = ParamsIPA::<G1Affine>::new(K);
        let vk = keygen_vk(&params, &circuit).expect("vk");
        let pk = keygen_pk(&params, vk.clone(), &circuit).expect("pk");

        let proof = prove(&params, &pk, &circuit, &values);
        assert!(verify(&params, &vk, &proof, &values));

        // Wrong public instance.
        let mut wrong = values.clone();
        wrong[2] = Fr::from(14u64);
        assert!(!verify(&params, &vk, &proof, &wrong));

        // Tampered transcript.
        let mut tampered = proof.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(!verify(&params, &vk, &tampered, &values));

        // Out-of-range witness with the same layout: prove, then reject.
        let mut out_of_range = values.clone();
        out_of_range[1] = fr_pow2(64);
        let bad_circuit = RangeCircuit::<4>::new(out_of_range.clone(), vec![]);
        let bad_proof = prove(&params, &pk, &bad_circuit, &out_of_range);
        assert!(!verify(&params, &vk, &bad_proof, &out_of_range));
    }

    #[test]
    fn ipa_roundtrip_w4_u128() {
        const K: u32 = 7;
        let values = vec![Fr::from(0u64), fr_pow2(127), fr_pow2(128) - Fr::from(1u64)];
        let circuit = RangeCircuit::<4>::new(vec![], values.clone());
        let params = ParamsIPA::<G1Affine>::new(K);
        let vk = keygen_vk(&params, &circuit).expect("vk");
        let pk = keygen_pk(&params, vk.clone(), &circuit).expect("pk");
        let proof = prove(&params, &pk, &circuit, &values);
        assert!(verify(&params, &vk, &proof, &values));
    }

    #[test]
    fn ipa_roundtrip_and_rejections_w8() {
        const K: u32 = 9;
        let u64_values = vec![
            Fr::from(0u64),
            Fr::from(255u64),
            Fr::from(256u64),
            fr_pow2(63),
            fr_pow2(64) - Fr::from(1u64),
        ];
        let u128_values = vec![fr_pow2(127), fr_pow2(128) - Fr::from(1u64)];
        let circuit = RangeCircuit::<8>::new(u64_values.clone(), u128_values.clone());
        let mut values = u64_values.clone();
        values.extend(u128_values.iter().copied());

        let params = ParamsIPA::<G1Affine>::new(K);
        let vk = keygen_vk(&params, &circuit).expect("vk");
        let pk = keygen_pk(&params, vk.clone(), &circuit).expect("pk");

        let proof = prove(&params, &pk, &circuit, &values);
        assert!(verify(&params, &vk, &proof, &values));

        let mut wrong = values.clone();
        wrong[1] = Fr::from(254u64);
        assert!(!verify(&params, &vk, &proof, &wrong));

        let mut tampered = proof.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(!verify(&params, &vk, &tampered, &values));

        // Out-of-range u128 witness with the same layout.
        let bad_u64 = u64_values;
        let mut bad_u128 = u128_values;
        bad_u128[1] = fr_pow2(128);
        let mut out_of_range = bad_u64.clone();
        out_of_range.extend(bad_u128.iter().copied());
        let bad_circuit = RangeCircuit::<8>::new(bad_u64, bad_u128);
        let bad_proof = prove(&params, &pk, &bad_circuit, &out_of_range);
        assert!(!verify(&params, &vk, &bad_proof, &out_of_range));
    }
}
