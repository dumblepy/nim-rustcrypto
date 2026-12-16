//! Integration tests for the experimental Pasta range-lookup prototype.
//!
//! Run the normal suite with:
//! ```text
//! cargo test --locked --release --no-default-features --features zakura \
//!   --test zakura_range_lookup
//! ```
//!
//! Run the comparison benchmark (runs >= 20, warmup >= 3) with:
//! ```text
//! cargo test --locked --release --no-default-features --features zakura \
//!   --test zakura_range_lookup -- --ignored --nocapture
//! ```

#![cfg(feature = "zakura")]

use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::dev::{MockProver, VerifyFailure};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::{PrimeField, PrimeFieldBits};
use halo2_proofs::plonk::{
    Circuit, Column, ConstraintSystem, Error, Instance, ProvingKey, VerifyingKey,
};
use rust_crypto_ffi::zakura::circuits::{RangeU64Circuit, RangeU128Circuit};
use rust_crypto_ffi::zakura::range_lookup::{
    RANGE_CHECK_U128_BITS, RANGE_CHECK_U64_BITS, RANGE_LOOKUP_4BIT_TABLE_LEN,
    RANGE_LOOKUP_8BIT_TABLE_LEN, RANGE_LOOKUP_WIDTH_4, RANGE_LOOKUP_WIDTH_8, RangeLookupConfig,
    RangeLookupChip, RunningSum,
};

fn pow2(exp: usize) -> Fp {
    let mut value = Fp::from(1u64);
    for _ in 0..exp {
        value += value;
    }
    value
}

fn minus_one() -> Fp {
    Fp::from(0u64) - Fp::from(1u64)
}

fn inverse_pow2(exp: usize) -> Fp {
    let mut value = Fp::ONE;
    for _ in 0..exp {
        value *= Fp::TWO_INV;
    }
    value
}

fn native_limb(value: Fp, index: usize, width: usize) -> Fp {
    let bits = value.to_le_bits();
    let mut limb = 0u64;
    for bit in 0..width {
        if bits[index * width + bit] {
            limb |= 1u64 << bit;
        }
    }
    Fp::from(limb)
}

fn honest_running_sum(value: Fp, width: usize, num_words: usize) -> Vec<Fp> {
    let inv = inverse_pow2(width);
    let mut z = value;
    let mut zs = Vec::with_capacity(num_words + 1);
    zs.push(z);
    for index in 0..num_words {
        let limb = native_limb(value, index, width);
        z = (z - limb) * inv;
        zs.push(z);
    }
    zs
}

fn has_lookup_failure(failures: &[VerifyFailure]) -> bool {
    failures
        .iter()
        .any(|failure| matches!(failure, VerifyFailure::Lookup { .. }))
}

fn has_gate_failure(failures: &[VerifyFailure]) -> bool {
    failures
        .iter()
        .any(|failure| matches!(failure, VerifyFailure::ConstraintNotSatisfied { .. }))
}

fn has_permutation_failure(failures: &[VerifyFailure]) -> bool {
    failures
        .iter()
        .any(|failure| matches!(failure, VerifyFailure::Permutation { .. }))
}

// ---------------------------------------------------------------------------
// High-level test circuits
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct LookupTestConfig<const W: usize> {
    lookup: RangeLookupConfig<W>,
    instance: Column<Instance>,
}

#[derive(Clone)]
enum RangeCheck {
    U64(Fp),
    U128(Fp),
    Bits(Fp, usize),
}

#[derive(Clone)]
struct LookupRangeCircuit<const W: usize> {
    checks: Vec<RangeCheck>,
    unknown: bool,
}

impl<const W: usize> LookupRangeCircuit<W> {
    fn new(checks: Vec<RangeCheck>) -> Self {
        Self {
            checks,
            unknown: false,
        }
    }

    fn witness(&self, value: Fp) -> Value<Fp> {
        if self.unknown {
            Value::unknown()
        } else {
            Value::known(value)
        }
    }
}

impl<const W: usize> Circuit<Fp> for LookupRangeCircuit<W> {
    type Config = LookupTestConfig<W>;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            checks: self.checks.clone(),
            unknown: true,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let lookup = RangeLookupConfig::<W>::configure(meta);
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        LookupTestConfig { lookup, instance }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        config.lookup.load_table(&mut layouter)?;
        let mut cells = Vec::with_capacity(self.checks.len());
        for (index, check) in self.checks.iter().enumerate() {
            let namespace = layouter.namespace(|| format!("range lookup check {index}"));
            let sum: RunningSum = match check {
                RangeCheck::U64(value) => {
                    config
                        .lookup
                        .range_check_u64(namespace, self.witness(*value))?
                }
                RangeCheck::U128(value) => {
                    config
                        .lookup
                        .range_check_u128(namespace, self.witness(*value))?
                }
                RangeCheck::Bits(value, bits) => config.lookup.range_check_bits(
                    namespace,
                    self.witness(*value),
                    *bits,
                )?,
            };
            cells.push(sum.initial().clone());
        }
        for (row, cell) in cells.iter().enumerate() {
            layouter.constrain_instance(cell.cell(), config.instance, row)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct RunningSumCheckCircuit<const W: usize> {
    value: Fp,
    bits: usize,
    expected: Vec<Fp>,
}

impl<const W: usize> Circuit<Fp> for RunningSumCheckCircuit<W> {
    type Config = LookupTestConfig<W>;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            value: Fp::ZERO,
            bits: self.bits,
            expected: Vec::new(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <LookupRangeCircuit<W> as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        config.lookup.load_table(&mut layouter)?;
        let sum = config.lookup.range_check_bits(
            layouter.namespace(|| "running sum shape"),
            Value::known(self.value),
            self.bits,
        )?;
        if !self.expected.is_empty() {
            assert_eq!(sum.len(), self.expected.len());
            for (cell, expected) in sum.cells().iter().zip(self.expected.iter()) {
                cell.value()
                    .assert_if_known(|actual| *actual == expected);
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct SecretRangeCircuit<const W: usize> {
    public: Fp,
    secret: Fp,
}

impl<const W: usize> Circuit<Fp> for SecretRangeCircuit<W> {
    type Config = LookupTestConfig<W>;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            public: Fp::ZERO,
            secret: Fp::ZERO,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <LookupRangeCircuit<W> as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        config.lookup.load_table(&mut layouter)?;
        let public_sum = config.lookup.range_check_u64(
            layouter.namespace(|| "public value"),
            Value::known(self.public),
        )?;
        let _secret_sum = config.lookup.range_check_u64(
            layouter.namespace(|| "secret value"),
            Value::known(self.secret),
        )?;
        // Only the public value is bound to the single public instance row.
        layouter.constrain_instance(public_sum.initial().cell(), config.instance, 0)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Raw / adversarial test circuit
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RawRangeCircuit<const W: usize> {
    rows: Vec<Fp>,
    q_lookup: Vec<bool>,
    q_running: Vec<bool>,
    q_bitshift: Vec<bool>,
    q_zero: Vec<bool>,
    inv_rows: Vec<(usize, Fp)>,
    instance: Option<Fp>,
    bad_table: bool,
    double_load: bool,
}

impl<const W: usize> RawRangeCircuit<W> {
    fn instances(&self) -> Vec<Vec<Fp>> {
        vec![self.instance.into_iter().collect()]
    }
}

impl<const W: usize> Circuit<Fp> for RawRangeCircuit<W> {
    type Config = LookupTestConfig<W>;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            rows: vec![Fp::ZERO; self.rows.len()],
            q_lookup: self.q_lookup.clone(),
            q_running: self.q_running.clone(),
            q_bitshift: self.q_bitshift.clone(),
            q_zero: self.q_zero.clone(),
            inv_rows: self.inv_rows.clone(),
            instance: self.instance,
            bad_table: self.bad_table,
            double_load: self.double_load,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <LookupRangeCircuit<W> as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        if self.bad_table {
            layouter.assign_table(
                || "bad range lookup table without zero",
                |mut table| {
                    for row in 0..(1usize << W) {
                        table.assign_cell(
                            || format!("bad table row {row}"),
                            config.lookup.table,
                            row,
                            || Value::known(Fp::from(row as u64 + 1)),
                        )?;
                    }
                    Ok(())
                },
            )?;
        } else {
            config.lookup.load_table(&mut layouter)?;
            if self.double_load {
                config.lookup.load_table(&mut layouter)?;
            }
        }

        let first_cell = layouter.assign_region(
            || "raw range lookup rows",
            |mut region| {
                let mut first = None;
                for row in 0..self.rows.len() {
                    let cell = region.assign_advice(
                        || format!("z_{row}"),
                        config.lookup.running_sum,
                        row,
                        || Value::known(self.rows[row]),
                    )?;
                    if row == 0 {
                        first = Some(cell.cell());
                    }
                    if self.q_lookup.get(row).copied().unwrap_or(false) {
                        config.lookup.q_lookup.enable(&mut region, row)?;
                    }
                    if self.q_running.get(row).copied().unwrap_or(false) {
                        config.lookup.q_running.enable(&mut region, row)?;
                    }
                    if self.q_bitshift.get(row).copied().unwrap_or(false) {
                        config.lookup.q_bitshift.enable(&mut region, row)?;
                    }
                    if self.q_zero.get(row).copied().unwrap_or(false) {
                        config.lookup.q_zero.enable(&mut region, row)?;
                    }
                }
                for &(row, value) in &self.inv_rows {
                    region.assign_fixed(
                        || format!("remainder inv row {row}"),
                        config.lookup.inv_coeff,
                        row,
                        || Value::known(value),
                    )?;
                }
                Ok(first)
            },
        )?;

        if let (Some(cell), Some(_)) = (first_cell, self.instance) {
            layouter.constrain_instance(cell, config.instance, 0)?;
        }
        Ok(())
    }
}

fn honest_raw_rows<const W: usize>(value: Fp, bits: usize) -> RawRangeCircuit<W> {
    assert!(bits <= RANGE_CHECK_U128_BITS);
    let words = bits / W;
    let remainder = bits % W;
    let mut rows = honest_running_sum(value, W, words);
    let mut q_lookup = vec![false; rows.len()];
    let mut q_running = vec![false; rows.len()];
    let mut q_bitshift = vec![false; rows.len()];
    let mut q_zero = vec![false; rows.len()];
    for row in 0..words {
        q_lookup[row] = true;
        q_running[row] = true;
    }
    let mut inv_rows = Vec::new();
    if remainder > 0 {
        let m = words;
        q_lookup[m] = true;
        let shifted = rows[m] * Fp::from(1u64 << (W - remainder));
        rows.push(shifted);
        q_lookup.push(true);
        q_running.push(false);
        q_bitshift.push(true);
        q_zero.push(false);
        inv_rows.push((m + 1, inverse_pow2(remainder)));
    } else {
        q_zero[words] = true;
    }
    RawRangeCircuit {
        rows,
        q_lookup,
        q_running,
        q_bitshift,
        q_zero,
        inv_rows,
        instance: Some(value),
        bad_table: false,
        double_load: false,
    }
}

fn mock_verify<C: Circuit<Fp>>(
    k: u32,
    circuit: &C,
    instances: Vec<Vec<Fp>>,
) -> Result<(), Vec<VerifyFailure>> {
    MockProver::run(k, circuit, instances)
        .expect("mock prover setup")
        .verify()
}

// ---------------------------------------------------------------------------
// Constants, layout and positive boundaries
// ---------------------------------------------------------------------------

#[test]
fn constants_rows_and_table_sizes_match_contract() {
    assert_eq!(RANGE_LOOKUP_WIDTH_4, 4);
    assert_eq!(RANGE_LOOKUP_WIDTH_8, 8);
    assert_eq!(RANGE_LOOKUP_4BIT_TABLE_LEN, 16);
    assert_eq!(RANGE_LOOKUP_8BIT_TABLE_LEN, 256);
    assert_eq!(RANGE_CHECK_U64_BITS, 64);
    assert_eq!(RANGE_CHECK_U128_BITS, 128);

    let mut cs = ConstraintSystem::<Fp>::default();
    let chip4 = RangeLookupChip::<4>::configure(&mut cs);
    assert_eq!(chip4.table_len(), 16);
    assert_eq!(chip4.rows_u64(), 17);
    assert_eq!(chip4.rows_u128(), 33);
    assert_eq!(RangeLookupConfig::<4>::rows_for_bits(10), 4);
    assert_eq!(RangeLookupConfig::<4>::remainder_bits(10), 2);

    let mut cs = ConstraintSystem::<Fp>::default();
    let chip8 = RangeLookupConfig::<8>::configure(&mut cs);
    assert_eq!(chip8.table_len(), 256);
    assert_eq!(chip8.rows_u64(), 9);
    assert_eq!(chip8.rows_u128(), 17);
    assert_eq!(RangeLookupConfig::<8>::rows_for_bits(70), 10);
    assert_eq!(RangeLookupConfig::<8>::remainder_bits(70), 6);
    assert!(cs.degree() >= 3);
}

#[test]
#[should_panic(expected = "only supports W = 4 or W = 8")]
fn unsupported_width_is_rejected_at_configure() {
    let mut cs = ConstraintSystem::<Fp>::default();
    let _ = RangeLookupConfig::<5>::configure(&mut cs);
}

#[test]
fn mock_accepts_u64_and_u128_boundaries_for_both_widths() {
    let u64_values = [
        Fp::from(0u64),
        Fp::from(1u64),
        Fp::from(15u64),
        pow2(63),
        pow2(64) - Fp::from(1u64),
    ];
    let u128_values = [
        Fp::from(0u64),
        Fp::from(1u64),
        pow2(64),
        pow2(127),
        pow2(128) - Fp::from(1u64),
    ];

    for check_width in [4usize, 8] {
        let mut checks = Vec::new();
        let mut instances = Vec::new();
        for value in u64_values {
            checks.push(RangeCheck::U64(value));
            instances.push(value);
        }
        for value in u128_values {
            checks.push(RangeCheck::U128(value));
            instances.push(value);
        }
        if check_width == 4 {
            let circuit = LookupRangeCircuit::<4>::new(checks);
            assert_eq!(
                mock_verify(9, &circuit, vec![instances.clone()]),
                Ok(())
            );
        } else {
            let circuit = LookupRangeCircuit::<8>::new(checks);
            assert_eq!(
                mock_verify(9, &circuit, vec![instances.clone()]),
                Ok(())
            );
        }
    }
}

#[test]
fn mock_accepts_remainder_bit_ranges_and_running_sum_recomposition() {
    let cases: Vec<(usize, usize, Vec<Fp>)> = vec![
        (
            4,
            10,
            vec![Fp::from(0u64), Fp::from(1u64), pow2(10) - Fp::from(1u64)],
        ),
        (4, 6, vec![Fp::from(0u64), Fp::from(63u64)]),
        (8, 11, vec![Fp::from(0u64), Fp::from(2047u64)]),
        (8, 70, vec![Fp::from(0u64), pow2(70) - Fp::from(1u64)]),
    ];

    for (width, bits, values) in cases {
        for value in values {
            let expected = honest_running_sum(value, width, bits / width);
            if width == 4 {
                let shape = RunningSumCheckCircuit::<4> {
                    value,
                    bits,
                    expected,
                };
                assert_eq!(mock_verify(9, &shape, vec![vec![]]), Ok(()));
                let circuit =
                    LookupRangeCircuit::<4>::new(vec![RangeCheck::Bits(value, bits)]);
                assert_eq!(
                    mock_verify(9, &circuit, vec![vec![value]]),
                    Ok(()),
                    "W=4 bits={bits} value={value:?}"
                );
            } else {
                let shape = RunningSumCheckCircuit::<8> {
                    value,
                    bits,
                    expected,
                };
                assert_eq!(mock_verify(9, &shape, vec![vec![]]), Ok(()));
                let circuit =
                    LookupRangeCircuit::<8>::new(vec![RangeCheck::Bits(value, bits)]);
                assert_eq!(
                    mock_verify(9, &circuit, vec![vec![value]]),
                    Ok(()),
                    "W=8 bits={bits} value={value:?}"
                );
            }
        }

        let invalid = pow2(bits);
        let failures = if width == 4 {
            let circuit = LookupRangeCircuit::<4>::new(vec![RangeCheck::Bits(invalid, bits)]);
            mock_verify(9, &circuit, vec![vec![invalid]]).unwrap_err()
        } else {
            let circuit = LookupRangeCircuit::<8>::new(vec![RangeCheck::Bits(invalid, bits)]);
            mock_verify(9, &circuit, vec![vec![invalid]]).unwrap_err()
        };
        assert!(
            has_lookup_failure(&failures),
            "width={width} bits={bits} must fail lookup: {failures:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Out-of-range and noncanonical witness rejection
// ---------------------------------------------------------------------------

#[test]
fn mock_rejects_out_of_range_u64_for_both_widths() {
    let values = [pow2(64), pow2(64) + Fp::ONE, minus_one()];
    for value in values {
        for width in [4usize, 8] {
            let (result, label) = if width == 4 {
                let circuit = LookupRangeCircuit::<4>::new(vec![RangeCheck::U64(value)]);
                (mock_verify(9, &circuit, vec![vec![value]]), "W=4")
            } else {
                let circuit = LookupRangeCircuit::<8>::new(vec![RangeCheck::U64(value)]);
                (mock_verify(9, &circuit, vec![vec![value]]), "W=8")
            };
            let failures = result.expect_err("out-of-range u64 must be rejected");
            assert!(
                has_gate_failure(&failures)
                    || has_lookup_failure(&failures)
                    || has_permutation_failure(&failures),
                "{label} value={value:?}: {failures:?}"
            );
        }
    }
}

#[test]
fn mock_rejects_out_of_range_u128_for_both_widths() {
    let values = [pow2(128), pow2(128) + Fp::ONE, minus_one()];
    for value in values {
        for width in [4usize, 8] {
            let (result, label) = if width == 4 {
                let circuit = LookupRangeCircuit::<4>::new(vec![RangeCheck::U128(value)]);
                (mock_verify(9, &circuit, vec![vec![value]]), "W=4")
            } else {
                let circuit = LookupRangeCircuit::<8>::new(vec![RangeCheck::U128(value)]);
                (mock_verify(9, &circuit, vec![vec![value]]), "W=8")
            };
            let failures = result.expect_err("out-of-range u128 must be rejected");
            assert!(
                has_gate_failure(&failures)
                    || has_lookup_failure(&failures)
                    || has_permutation_failure(&failures),
                "{label} value={value:?}: {failures:?}"
            );
        }
    }
}

#[test]
fn noncanonical_and_malformed_witness_decodings_are_rejected() {
    use rust_crypto_ffi::zakura::ZakuraError;
    use rust_crypto_ffi::zakura::circuits::{decode_range, decode_range_u128};
    use rust_crypto_ffi::zakura::codec::decode_field;

    assert!(decode_field(&[0u8; 32]).is_ok());
    assert!(matches!(
        decode_field(&[0xffu8; 32]),
        Err(ZakuraError::InvalidFieldElement)
    ));

    assert!(matches!(
        decode_range(&[0u8; 7]),
        Err(ZakuraError::InvalidLength)
    ));
    assert!(matches!(
        decode_range(&[0u8; 9]),
        Err(ZakuraError::InvalidLength)
    ));
    assert!(matches!(
        decode_range_u128(&[0u8; 15]),
        Err(ZakuraError::InvalidLength)
    ));
    assert!(matches!(
        decode_range_u128(&[0u8; 17]),
        Err(ZakuraError::InvalidLength)
    ));
    assert!(decode_range(&[0u8; 8]).is_ok());
    assert!(decode_range_u128(&[0xffu8; 16]).is_ok());
}

// ---------------------------------------------------------------------------
// Constraint-level adversarial witnesses
// ---------------------------------------------------------------------------

#[test]
fn constraint_rejects_excess_and_noncanonical_limbs() {
    let two64 = pow2(64);

    // W=4 u64: limb 0 is 16 (out of table) while all remaining limbs are 15.
    // The recomposition still equals 2^64 and the final sum is zero, so only
    // the lookup rejects the excess limb.
    let mut raw4 = honest_raw_rows::<4>(Fp::ZERO, 64);
    raw4.rows[0] = two64;
    for (index, row) in raw4.rows.iter_mut().enumerate().take(16).skip(1) {
        *row = pow2(4 * (16 - index)) - Fp::from(1u64);
    }
    raw4.rows[16] = Fp::ZERO;
    raw4.instance = Some(two64);
    let failures = mock_verify(9, &raw4, vec![vec![two64]]).unwrap_err();
    assert!(has_lookup_failure(&failures), "{failures:?}");

    // W=8 u64: limb 0 is 256 while all remaining limbs are 255.
    let mut raw8 = honest_raw_rows::<8>(Fp::ZERO, 64);
    raw8.rows[0] = two64;
    for (index, row) in raw8.rows.iter_mut().enumerate().take(8).skip(1) {
        *row = pow2(8 * (8 - index)) - Fp::from(1u64);
    }
    raw8.rows[8] = Fp::ZERO;
    raw8.instance = Some(two64);
    let failures = mock_verify(9, &raw8, vec![vec![two64]]).unwrap_err();
    assert!(has_lookup_failure(&failures), "{failures:?}");

    // A non-canonical field-sized limb (p - 1) is outside the table even
    // though the running-sum cells satisfy the zero constraints.
    let mut raw_field = honest_raw_rows::<4>(Fp::ZERO, 64);
    for row in raw_field.rows.iter_mut() {
        *row = Fp::ZERO;
    }
    raw_field.rows[0] = minus_one();
    raw_field.instance = Some(minus_one());
    let failures = mock_verify(9, &raw_field, vec![vec![minus_one()]]).unwrap_err();
    assert!(has_lookup_failure(&failures), "{failures:?}");
}

#[test]
fn constraint_rejects_wrong_recomposition_and_running_sum_mismatch() {
    let value = Fp::from(0x21u64);

    // Sanity: the raw honest witness is accepted.
    let honest = honest_raw_rows::<4>(value, 64);
    assert_eq!(mock_verify(9, &honest, honest.instances()), Ok(()));

    // Tamper an intermediate running sum cell: the lookup difference is no
    // longer a 4-bit word.
    let mut tampered = honest_raw_rows::<4>(value, 64);
    tampered.rows[8] += Fp::ONE;
    let failures = mock_verify(9, &tampered, tampered.instances()).unwrap_err();
    assert!(has_lookup_failure(&failures), "{failures:?}");

    // Recomposition mismatch against the public instance is rejected by the
    // permutation copy between the public instance and z_0.
    let honest = honest_raw_rows::<4>(value, 64);
    let failures =
        mock_verify(9, &honest, vec![vec![value + Fp::ONE]]).unwrap_err();
    assert!(has_permutation_failure(&failures), "{failures:?}");

    // Remainder check: bits=10, W=4, value=0x355 -> z_2=3, shifted=12.
    let mut remainder = honest_raw_rows::<4>(Fp::from(0x355u64), 10);
    assert_eq!(remainder.rows[2], Fp::from(3u64));
    assert_eq!(remainder.rows[3], Fp::from(12u64));
    assert_eq!(
        mock_verify(9, &remainder, remainder.instances()),
        Ok(())
    );
    // Both cells stay in the 4-bit table, but the bitshift gate rejects the
    // wrong shifted value.
    remainder.rows[3] = Fp::from(4u64);
    let failures = mock_verify(9, &remainder, remainder.instances()).unwrap_err();
    assert!(has_gate_failure(&failures), "{failures:?}");
    assert!(!has_lookup_failure(&failures), "{failures:?}");

    // 2^10 is outside the 10-bit remainder range: z_2=4 is in table, but the
    // shifted value 16 is not.
    let overflow = honest_raw_rows::<4>(pow2(10), 10);
    let failures = mock_verify(9, &overflow, overflow.instances()).unwrap_err();
    assert!(has_lookup_failure(&failures), "{failures:?}");
}

#[test]
fn disabled_row_bad_table_and_selector_manipulation_are_rejected() {
    // A non-zero running-sum cell on an isolated disabled row violates the
    // canonical-zero disabled-row gate.
    let mut disabled = honest_raw_rows::<4>(Fp::from(1u64), 64);
    disabled.rows.push(Fp::ONE);
    disabled.q_lookup.push(false);
    disabled.q_running.push(false);
    disabled.q_bitshift.push(false);
    disabled.q_zero.push(true);
    let failures = mock_verify(9, &disabled, disabled.instances()).unwrap_err();
    assert!(has_gate_failure(&failures), "{failures:?}");

    let two64 = pow2(64);
    let excess_witness = || {
        let mut raw = honest_raw_rows::<4>(Fp::ZERO, 64);
        raw.rows[0] = two64;
        for (index, row) in raw.rows.iter_mut().enumerate().take(16).skip(1) {
            *row = pow2(4 * (16 - index)) - Fp::from(1u64);
        }
        raw.rows[16] = Fp::ZERO;
        raw.instance = Some(two64);
        raw
    };

    // Selector manipulation 1: disable q_lookup on the excess-limb row while
    // marking the row as a disabled canonical-zero row. The lookup then
    // ignores the row, but the disabled-row zero gate rejects the non-zero
    // z_0 cell.
    let mut skip_lookup = excess_witness();
    skip_lookup.q_lookup[0] = false;
    skip_lookup.q_zero[0] = true;
    let failures = mock_verify(9, &skip_lookup, vec![vec![two64]]).unwrap_err();
    assert!(has_gate_failure(&failures), "{failures:?}");

    // Selector manipulation 2: disable q_running on the first word row so the
    // lookup sees z_0=2^64 directly instead of the limb difference.
    let mut skip_running = excess_witness();
    skip_running.q_running[0] = false;
    let failures = mock_verify(9, &skip_running, vec![vec![two64]]).unwrap_err();
    assert!(has_lookup_failure(&failures), "{failures:?}");

    // A table that omits canonical zero breaks the disabled-row contract:
    // unused lookup rows contribute zero and are rejected by the lookup.
    let mut bad_table = honest_raw_rows::<4>(Fp::ZERO, 64);
    bad_table.bad_table = true;
    let failures = mock_verify(9, &bad_table, bad_table.instances()).unwrap_err();
    assert!(has_lookup_failure(&failures), "{failures:?}");

    // Loading the fixed table twice is rejected by the layouter.
    let mut double_load = honest_raw_rows::<4>(Fp::ZERO, 64);
    double_load.double_load = true;
    assert!(MockProver::run(9, &double_load, double_load.instances()).is_err());
}

#[test]
fn secret_witness_is_not_exposed_except_expected_public_value() {
    let public = Fp::from(0x1111u64);
    let secret = Fp::from(0x9876_5432u64);
    assert_ne!(public, secret);

    let circuit = SecretRangeCircuit::<4> { public, secret };
    // Exactly one public instance value is supplied/accepted; the second
    // private range-checked value (secret) never appears in the instance.
    assert_eq!(mock_verify(9, &circuit, vec![vec![public]]), Ok(()));
    let failures = mock_verify(9, &circuit, vec![vec![secret]]).unwrap_err();
    assert!(has_permutation_failure(&failures), "{failures:?}");
}

// ---------------------------------------------------------------------------
// Real prover roundtrip (positive and negative)
// ---------------------------------------------------------------------------

use halo2_proofs::pasta::vesta::Affine as VestaAffine;
use halo2_proofs::plonk::{SingleVerifier, create_proof, keygen_pk, keygen_vk, verify_proof};
use halo2_proofs::poly::commitment::Params;
use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255};
use rand10::SeedableRng;

fn create_proof_for<C>(
    params: &Params<VestaAffine>,
    pk: &ProvingKey<VestaAffine>,
    circuit: &C,
    instances: &[Fp],
    seed: u64,
) -> Vec<u8>
where
    C: Circuit<Fp> + Sync,
    C::Config: Send,
{
    let mut rng = rand10::rngs::StdRng::seed_from_u64(seed);
    let mut transcript =
        Blake2bWrite::<Vec<u8>, VestaAffine, Challenge255<VestaAffine>>::init(Vec::new());
    let columns = [instances];
    let instance_sets: [&[&[Fp]]; 1] = [&columns[..]];
    create_proof(
        params,
        pk,
        std::slice::from_ref(circuit),
        &instance_sets,
        &mut rng,
        &mut transcript,
    )
    .expect("create proof");
    transcript.finalize()
}

fn verify_proof_for(
    params: &Params<VestaAffine>,
    vk: &VerifyingKey<VestaAffine>,
    proof: &[u8],
    instances: &[Fp],
) -> bool {
    let mut transcript =
        Blake2bRead::<_, VestaAffine, Challenge255<VestaAffine>>::init(proof);
    let columns = [instances];
    let instance_sets: [&[&[Fp]]; 1] = [&columns[..]];
    verify_proof(
        params,
        vk,
        SingleVerifier::new(params),
        &instance_sets,
        &mut transcript,
    )
    .is_ok()
}

fn real_proof_roundtrip_width<const W: usize>(params: &Params<VestaAffine>) {
    let u64_value = Fp::from(0x1234_5678u64);
    let u128_value = pow2(128) - Fp::from(1u64);
    let circuit = LookupRangeCircuit::<W>::new(vec![
        RangeCheck::U64(u64_value),
        RangeCheck::U128(u128_value),
    ]);
    let instances = vec![u64_value, u128_value];

    let vk = keygen_vk(params, &circuit).expect("vk");
    let pk = keygen_pk(params, vk.clone(), &circuit).expect("pk");
    let proof = create_proof_for(params, &pk, &circuit, &instances, 0xa11ce);
    assert!(verify_proof_for(params, &vk, &proof, &instances));

    let wrong = vec![u64_value + Fp::ONE, u128_value];
    assert!(!verify_proof_for(params, &vk, &proof, &wrong));

    let mut tampered = proof.clone();
    *tampered.last_mut().expect("non-empty proof") ^= 1;
    assert!(!verify_proof_for(params, &vk, &tampered, &instances));

    // Out-of-range u64=2^64 produces a proof that verifies false.
    let bad_u64 = pow2(64);
    let bad_u64_circuit = LookupRangeCircuit::<W>::new(vec![
        RangeCheck::U64(bad_u64),
        RangeCheck::U128(u128_value),
    ]);
    let bad_u64_instances = vec![bad_u64, u128_value];
    let bad_u64_proof = create_proof_for(
        params,
        &pk,
        &bad_u64_circuit,
        &bad_u64_instances,
        0xbad1,
    );
    assert!(!verify_proof_for(
        params,
        &vk,
        &bad_u64_proof,
        &bad_u64_instances
    ));

    // Out-of-range u128=2^128 produces a proof that verifies false.
    let bad_u128 = pow2(128);
    let bad_u128_circuit = LookupRangeCircuit::<W>::new(vec![
        RangeCheck::U64(u64_value),
        RangeCheck::U128(bad_u128),
    ]);
    let bad_u128_instances = vec![u64_value, bad_u128];
    let bad_u128_proof = create_proof_for(
        params,
        &pk,
        &bad_u128_circuit,
        &bad_u128_instances,
        0xbad2,
    );
    assert!(!verify_proof_for(
        params,
        &vk,
        &bad_u128_proof,
        &bad_u128_instances
    ));
}

#[test]
fn real_proof_roundtrip_and_rejects_out_of_range_for_4_and_8_bit_lookups() {
    let params = Params::<VestaAffine>::new(9);
    real_proof_roundtrip_width::<4>(&params);
    real_proof_roundtrip_width::<8>(&params);
}

// ---------------------------------------------------------------------------
// Comparison benchmark: boolean decomposition vs lookup prototype
// ---------------------------------------------------------------------------

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    assert!(!sorted.is_empty());
    let rank = (pct * sorted.len() as f64 / 100.0).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[index]
}

fn find_min_k<C: Circuit<Fp>>(circuit: &C, instances: &[Fp]) -> Option<u32> {
    for k in 5..=10 {
        if let Ok(prover) = MockProver::run(k, circuit, vec![instances.to_vec()]) {
            if prover.verify().is_ok() {
                return Some(k);
            }
        }
    }
    None
}

fn proc_status_kb(key: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn bench_case<C>(
    params: &Params<VestaAffine>,
    label: &str,
    statement: &str,
    k: u32,
    rows: usize,
    table_rows: usize,
    circuit: &C,
    instances: &[Fp],
    runs: usize,
    warmup: usize,
) where
    C: Circuit<Fp> + Sync,
    C::Config: Send,
{
    let min_k = find_min_k(circuit, instances);
    let keygen_start = std::time::Instant::now();
    let vk = keygen_vk(params, circuit).expect("keygen vk");
    let pk = keygen_pk(params, vk.clone(), circuit).expect("keygen pk");
    let keygen_ms = keygen_start.elapsed().as_secs_f64() * 1000.0;

    for iteration in 0..warmup {
        let proof = create_proof_for(
            params,
            &pk,
            circuit,
            instances,
            0x1000 + iteration as u64,
        );
        assert!(verify_proof_for(params, &vk, &proof, instances));
    }

    let mut prove_ms = Vec::with_capacity(runs);
    let mut verify_ms = Vec::with_capacity(runs);
    let mut proof_bytes = 0usize;
    let mut last_proof = Vec::new();
    for iteration in 0..runs {
        let started = std::time::Instant::now();
        let proof = create_proof_for(
            params,
            &pk,
            circuit,
            instances,
            0x2000 + iteration as u64,
        );
        prove_ms.push(started.elapsed().as_secs_f64() * 1000.0);
        let started = std::time::Instant::now();
        assert!(verify_proof_for(params, &vk, &proof, instances));
        verify_ms.push(started.elapsed().as_secs_f64() * 1000.0);
        proof_bytes = proof.len();
        last_proof = proof;
    }

    let mut invalid_ms = Vec::with_capacity(runs);
    let mut invalid_proof = last_proof;
    *invalid_proof.last_mut().expect("non-empty proof") ^= 1;
    for _ in 0..runs {
        let started = std::time::Instant::now();
        assert!(!verify_proof_for(params, &vk, &invalid_proof, instances));
        invalid_ms.push(started.elapsed().as_secs_f64() * 1000.0);
    }

    prove_ms.sort_by(|a, b| a.total_cmp(b));
    verify_ms.sort_by(|a, b| a.total_cmp(b));
    invalid_ms.sort_by(|a, b| a.total_cmp(b));

    println!(
        "BENCH label={label} statement={statement} k={k} k_min={:?} rows={rows} \
         table_rows={table_rows} proof_bytes={proof_bytes} keygen_ms={keygen_ms:.3} \
         prove_p50_ms={:.3} prove_p95_ms={:.3} verify_p50_ms={:.3} verify_p95_ms={:.3} \
         invalid_verify_p50_ms={:.3} invalid_verify_p95_ms={:.3}",
        min_k,
        percentile(&prove_ms, 50.0),
        percentile(&prove_ms, 95.0),
        percentile(&verify_ms, 50.0),
        percentile(&verify_ms, 95.0),
        percentile(&invalid_ms, 50.0),
        percentile(&invalid_ms, 95.0),
    );
}

#[test]
#[ignore = "comparison benchmark; run explicitly with --ignored --nocapture"]
fn benchmark_range_lookup_vs_boolean() {
    let runs = std::env::var("ZAKURA_RANGE_BENCH_RUNS")
        .ok()
        .map(|value| value.parse::<usize>().expect("valid runs"))
        .unwrap_or(20);
    let warmup = std::env::var("ZAKURA_RANGE_BENCH_WARMUP")
        .ok()
        .map(|value| value.parse::<usize>().expect("valid warmup"))
        .unwrap_or(3);
    assert!(runs >= 20, "benchmark requires runs >= 20");
    assert!(warmup >= 2, "benchmark requires warmup >= 2");

    const K: u32 = 9;
    let params_started = std::time::Instant::now();
    let params = Params::<VestaAffine>::new(K);
    let params_new_ms = params_started.elapsed().as_secs_f64() * 1000.0;

    println!(
        "BENCH_ENV runs={runs} warmup={warmup} k={K} params_new_ms={params_new_ms:.3} \
         os={} arch={}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    let u64_amount = 0x0123_4567_89ab_cdefu64;
    let u64_fp = Fp::from(u64_amount);
    let boolean_u64 = RangeU64Circuit {
        amount: Value::known(u64_amount),
    };
    bench_case(
        &params,
        "boolean-u64",
        "u64",
        K,
        65,
        0,
        &boolean_u64,
        &[u64_fp],
        runs,
        warmup,
    );
    let lookup4_u64 = LookupRangeCircuit::<4>::new(vec![RangeCheck::U64(u64_fp)]);
    bench_case(
        &params,
        "lookup-w4-u64",
        "u64",
        K,
        17,
        16,
        &lookup4_u64,
        &[u64_fp],
        runs,
        warmup,
    );
    let lookup8_u64 = LookupRangeCircuit::<8>::new(vec![RangeCheck::U64(u64_fp)]);
    bench_case(
        &params,
        "lookup-w8-u64",
        "u64",
        K,
        9,
        256,
        &lookup8_u64,
        &[u64_fp],
        runs,
        warmup,
    );

    let u128_amount = (1u128 << 100) + 0x1234_5678_9abc_def0u128;
    let u128_fp = Fp::from_u128(u128_amount);
    let boolean_u128 = RangeU128Circuit {
        amount: Value::known(u128_amount),
    };
    bench_case(
        &params,
        "boolean-u128",
        "u128",
        K,
        129,
        0,
        &boolean_u128,
        &[u128_fp],
        runs,
        warmup,
    );
    let lookup4_u128 = LookupRangeCircuit::<4>::new(vec![RangeCheck::U128(u128_fp)]);
    bench_case(
        &params,
        "lookup-w4-u128",
        "u128",
        K,
        33,
        16,
        &lookup4_u128,
        &[u128_fp],
        runs,
        warmup,
    );
    let lookup8_u128 = LookupRangeCircuit::<8>::new(vec![RangeCheck::U128(u128_fp)]);
    bench_case(
        &params,
        "lookup-w8-u128",
        "u128",
        K,
        17,
        256,
        &lookup8_u128,
        &[u128_fp],
        runs,
        warmup,
    );

    println!(
        "BENCH_RSS VmRSS_kB={:?} VmHWM_kB={:?}",
        proc_status_kb("VmRSS:"),
        proc_status_kb("VmHWM:")
    );
}
