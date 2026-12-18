//! Constraint-level (MockProver) tests for all three migrated IPA circuits.
//!
//! Production circuits are checked directly with honest and adversarial
//! witnesses/public inputs, and trace circuits reuse the exact production
//! `Config` types to exercise individual gate/selector/copy constraints.
#![cfg(not(feature = "verify-only"))]

use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::dev::MockProver;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use halo2_proofs::plonk::{Circuit, ConstraintSystem, Error};

use plonk_bn254_migration::add::{AddCircuit, AddConfig};
use plonk_bn254_migration::mul_add::{MulAddCircuit, MulAddConfig};
use plonk_bn254_migration::u128_conservation::{
    decompose_u128, U128ConservationCircuit, U128ConservationConfig, LIMBS, RANGE_VALUES,
};

#[test]
fn add_constraints_and_selector_copy_attribution() {
    let honest_instances = || vec![vec![Fp::from(8u64)]];

    // Production circuit: honest passes, wrong witness/public fails.
    let honest = AddCircuit::new(Fp::from(3u64), Fp::from(5u64));
    assert!(
        MockProver::run(8, &honest, honest_instances())
            .unwrap()
            .verify()
            .is_ok()
    );
    assert!(
        MockProver::run(8, &honest, vec![vec![Fp::from(9u64)]])
            .unwrap()
            .verify()
            .is_err()
    );
    let wrong_witness = AddCircuit::new(Fp::from(3u64), Fp::from(6u64));
    assert!(
        MockProver::run(8, &wrong_witness, honest_instances())
            .unwrap()
            .verify()
            .is_err()
    );

    // Trace: row0 a=3,b=5,c=8; row1 copies with flags.
    #[derive(Clone, Debug)]
    struct TraceAdd {
        rows: [[Fp; 3]; 2],
        enable_add: bool,
        enable_reuse: bool,
        copy_a: bool,
        copy_b: bool,
        copy_c: bool,
        constrain_instance: bool,
    }
    impl TraceAdd {
        fn honest() -> Self {
            Self {
                rows: [
                    [Fp::from(3u64), Fp::from(5u64), Fp::from(8u64)],
                    [Fp::from(3u64), Fp::from(5u64), Fp::from(8u64)],
                ],
                enable_add: true,
                enable_reuse: true,
                copy_a: true,
                copy_b: true,
                copy_c: true,
                constrain_instance: true,
            }
        }
    }
    impl Circuit<Fp> for TraceAdd {
        type Config = AddConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            self.clone()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            <AddCircuit as Circuit<Fp>>::configure(meta)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            let c0 = layouter.assign_region(
                || "trace add",
                |mut region| {
                    let a0 = region.assign_advice(
                        || "a",
                        config.advice_a,
                        0,
                        || Value::known(self.rows[0][0]),
                    )?;
                    let b0 = region.assign_advice(
                        || "b",
                        config.advice_b,
                        0,
                        || Value::known(self.rows[0][1]),
                    )?;
                    let c0 = region.assign_advice(
                        || "c",
                        config.advice_c,
                        0,
                        || Value::known(self.rows[0][2]),
                    )?;
                    let a1 = region.assign_advice(
                        || "a copy",
                        config.advice_a,
                        1,
                        || Value::known(self.rows[1][0]),
                    )?;
                    let b1 = region.assign_advice(
                        || "b copy",
                        config.advice_b,
                        1,
                        || Value::known(self.rows[1][1]),
                    )?;
                    let c1 = region.assign_advice(
                        || "c copy",
                        config.advice_c,
                        1,
                        || Value::known(self.rows[1][2]),
                    )?;
                    if self.enable_add {
                        config.s_add.enable(&mut region, 0)?;
                    }
                    if self.enable_reuse {
                        config.s_reuse.enable(&mut region, 1)?;
                    }
                    if self.copy_a {
                        region.constrain_equal(a0.cell(), a1.cell())?;
                    }
                    if self.copy_b {
                        region.constrain_equal(b0.cell(), b1.cell())?;
                    }
                    if self.copy_c {
                        region.constrain_equal(c0.cell(), c1.cell())?;
                    }
                    Ok(c0)
                },
            )?;
            if self.constrain_instance {
                layouter.constrain_instance(c0.cell(), config.instance, 0)?;
            }
            Ok(())
        }
    }

    let run = |trace: TraceAdd, public: u64| {
        MockProver::run(8, &trace, vec![vec![Fp::from(public)]])
            .unwrap()
            .verify()
            .is_ok()
    };
    assert!(run(TraceAdd::honest(), 8));

    // Row-0 add gate attribution.
    let mut bad_add = TraceAdd::honest();
    bad_add.rows[0][2] = Fp::from(7u64);
    bad_add.copy_c = false;
    assert!(!run(bad_add.clone(), 7));
    bad_add.enable_add = false;
    assert!(run(bad_add, 7));

    // Row-1 reuse gate attribution.
    let mut bad_reuse = TraceAdd::honest();
    bad_reuse.rows[1][2] = Fp::from(9u64);
    bad_reuse.copy_c = false;
    assert!(!run(bad_reuse.clone(), 8));
    bad_reuse.enable_reuse = false;
    assert!(run(bad_reuse, 8));

    // Copy constraint on reused `a`: row1 still satisfies 4+4=8, but a_copy != a.
    let mut bad_copy_a = TraceAdd::honest();
    bad_copy_a.rows[1][0] = Fp::from(4u64);
    bad_copy_a.rows[1][1] = Fp::from(4u64);
    bad_copy_a.copy_b = false;
    assert!(!run(bad_copy_a.clone(), 8));
    bad_copy_a.copy_a = false;
    assert!(run(bad_copy_a, 8));

    // Public instance binding.
    let mut no_instance = TraceAdd::honest();
    assert!(!run(no_instance.clone(), 9));
    no_instance.constrain_instance = false;
    assert!(run(no_instance, 9));
}

#[test]
fn mul_add_constraints_and_selector_copy_attribution() {
    let honest_instances = || vec![vec![Fp::from(18u64)]];

    let honest = MulAddCircuit::new(Fp::from(3u64), Fp::from(5u64));
    assert!(
        MockProver::run(8, &honest, honest_instances())
            .unwrap()
            .verify()
            .is_ok()
    );
    assert!(
        MockProver::run(8, &honest, vec![vec![Fp::from(19u64)]])
            .unwrap()
            .verify()
            .is_err()
    );
    let wrong_witness = MulAddCircuit::new(Fp::from(4u64), Fp::from(5u64));
    assert!(
        MockProver::run(8, &wrong_witness, honest_instances())
            .unwrap()
            .verify()
            .is_err()
    );

    #[derive(Clone, Debug)]
    struct TraceMulAdd {
        row0: [Fp; 3], // a, b, m
        row1: [Fp; 3], // a_copy, m_copy, c
        enable_mul: bool,
        enable_add: bool,
        copy_a: bool,
        copy_m: bool,
        constrain_instance: bool,
    }
    impl TraceMulAdd {
        fn honest() -> Self {
            Self {
                row0: [Fp::from(3u64), Fp::from(5u64), Fp::from(15u64)],
                row1: [Fp::from(3u64), Fp::from(15u64), Fp::from(18u64)],
                enable_mul: true,
                enable_add: true,
                copy_a: true,
                copy_m: true,
                constrain_instance: true,
            }
        }
    }
    impl Circuit<Fp> for TraceMulAdd {
        type Config = MulAddConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            self.clone()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            <MulAddCircuit as Circuit<Fp>>::configure(meta)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            let c1 = layouter.assign_region(
                || "trace mul-add",
                |mut region| {
                    let a0 = region.assign_advice(
                        || "a",
                        config.advice_a,
                        0,
                        || Value::known(self.row0[0]),
                    )?;
                    let _b0 = region.assign_advice(
                        || "b",
                        config.advice_b,
                        0,
                        || Value::known(self.row0[1]),
                    )?;
                    let m0 = region.assign_advice(
                        || "m",
                        config.advice_m,
                        0,
                        || Value::known(self.row0[2]),
                    )?;
                    let a1 = region.assign_advice(
                        || "a copy",
                        config.advice_a,
                        1,
                        || Value::known(self.row1[0]),
                    )?;
                    let m1 = region.assign_advice(
                        || "m copy",
                        config.advice_m,
                        1,
                        || Value::known(self.row1[1]),
                    )?;
                    let c1 = region.assign_advice(
                        || "c",
                        config.advice_c,
                        1,
                        || Value::known(self.row1[2]),
                    )?;
                    if self.enable_mul {
                        config.s_mul.enable(&mut region, 0)?;
                    }
                    if self.enable_add {
                        config.s_add.enable(&mut region, 1)?;
                    }
                    if self.copy_a {
                        region.constrain_equal(a0.cell(), a1.cell())?;
                    }
                    if self.copy_m {
                        region.constrain_equal(m0.cell(), m1.cell())?;
                    }
                    Ok(c1)
                },
            )?;
            if self.constrain_instance {
                layouter.constrain_instance(c1.cell(), config.instance, 0)?;
            }
            Ok(())
        }
    }

    let run = |trace: TraceMulAdd, public: u64| {
        MockProver::run(8, &trace, vec![vec![Fp::from(public)]])
            .unwrap()
            .verify()
            .is_ok()
    };
    assert!(run(TraceMulAdd::honest(), 18));

    // Product gate attribution: m=14 and c=17 keep row1 add gate/public valid.
    let mut bad_mul = TraceMulAdd::honest();
    bad_mul.row0[2] = Fp::from(14u64);
    bad_mul.row1[1] = Fp::from(14u64);
    bad_mul.row1[2] = Fp::from(17u64);
    assert!(!run(bad_mul.clone(), 17));
    bad_mul.enable_mul = false;
    assert!(run(bad_mul, 17));

    // Reuse add gate attribution.
    let mut bad_add = TraceMulAdd::honest();
    bad_add.row1[2] = Fp::from(19u64);
    assert!(!run(bad_add.clone(), 19));
    bad_add.enable_add = false;
    assert!(run(bad_add, 19));

    // Copy constraint on reused a (4+15=19, so only copy fails).
    let mut bad_copy_a = TraceMulAdd::honest();
    bad_copy_a.row1[0] = Fp::from(4u64);
    bad_copy_a.row1[2] = Fp::from(19u64);
    assert!(!run(bad_copy_a.clone(), 19));
    bad_copy_a.copy_a = false;
    assert!(run(bad_copy_a, 19));

    // Public instance binding.
    let mut no_instance = TraceMulAdd::honest();
    assert!(!run(no_instance.clone(), 19));
    no_instance.constrain_instance = false;
    assert!(run(no_instance, 19));
}

fn check_u128<C: Circuit<Fp>>(
    circuit: &C,
    public: Vec<Vec<Fp>>,
) -> Result<(), Vec<halo2_proofs::dev::VerifyFailure>> {
    MockProver::run(9, circuit, public).unwrap().verify()
}

#[test]
fn u128_honest_and_production_negative_cases() {
    let honest = U128ConservationCircuit::new([7, 11, 5, 13]);
    let public = vec![vec![Fp::from(18u64), Fp::from(18u64)]];
    assert!(check_u128(&honest, public.clone()).is_ok());

    // Wrong public totals, including one-unit increase and unsymmetric values.
    for wrong in [
        vec![vec![Fp::from(18u64), Fp::from(19u64)]],
        vec![vec![Fp::from(19u64), Fp::from(18u64)]],
        vec![vec![Fp::from(18u64), Fp::from(18u64)], vec![]],
    ] {
        let attempt = MockProver::run(9, &honest, wrong);
        match attempt {
            Ok(prover) => assert!(prover.verify().is_err(), "wrong public must fail"),
            Err(_) => {}
        }
    }

    // Wrong witness sum against same public.
    let wrong_in = U128ConservationCircuit::new([7, 12, 5, 13]);
    assert!(check_u128(&wrong_in, public.clone()).is_err());
    let wrong_out = U128ConservationCircuit::new([7, 11, 5, 14]);
    assert!(check_u128(&wrong_out, public).is_err());

    // carry[8]=1 overflow: max+max wraps to 2^128-2, all add/carry boolean
    // gates hold, and public/equality match the wrapped totals; only the
    // carry[8]=0 boundary gate rejects it.
    let wrapped = u128::MAX - 1;
    let overflow = U128ConservationCircuit::new([u128::MAX, u128::MAX, u128::MAX, u128::MAX]);
    let overflow_public = vec![vec![
        Fp::from_u128(wrapped),
        Fp::from_u128(wrapped),
    ]];
    assert!(
        check_u128(&overflow, overflow_public).is_err(),
        "max+max u128 overflow must fail carry[8]=0"
    );

    // Decomposition helper and bounds.
    assert_eq!(decompose_u128(7), [7, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(decompose_u128(u128::MAX), [0xffff; 8]);
}

#[derive(Clone, Debug)]
struct TraceU128 {
    values: [u128; 4],
    bit_override: Option<(usize, usize, Fp)>, // (range row, bit index, value)
    carry_override: Option<(usize, usize, Fp)>, // (add index, carry row, value)
    part_override: Option<(usize, usize, Fp)>, // (value index, limb index, value)
    value_override: Option<(usize, Fp)>,
    disable_bool: bool,
    disable_recompose: bool,
    disable_assemble: bool,
    disable_add: bool,
    disable_carry_bool: bool,
    disable_carry_zero: bool,
    disable_total_eq: bool,
    skip_copy_limbs: bool,
    constrain_instances: bool,
}

impl TraceU128 {
    fn honest() -> Self {
        Self {
            values: [7, 11, 5, 13],
            bit_override: None,
            carry_override: None,
            part_override: None,
            value_override: None,
            disable_bool: false,
            disable_recompose: false,
            disable_assemble: false,
            disable_add: false,
            disable_carry_bool: false,
            disable_carry_zero: false,
            disable_total_eq: false,
            skip_copy_limbs: false,
            constrain_instances: true,
        }
    }
}

impl Circuit<Fp> for TraceU128 {
    type Config = U128ConservationConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        self.clone()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <U128ConservationCircuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let amounts = [
            self.values[0],
            self.values[1],
            self.values[2],
            self.values[3],
            self.values[0].wrapping_add(self.values[1]),
            self.values[2].wrapping_add(self.values[3]),
        ];
        let limb_fp = |value_index: usize, limb_index: usize| -> Fp {
            Fp::from(((amounts[value_index] >> (16 * limb_index)) & 0xffff) as u64)
        };

        let limb_cells: Vec<_> = layouter.assign_region(
            || "trace u128 range",
            |mut region| {
                let mut cells = Vec::with_capacity(RANGE_VALUES * LIMBS);
                for value_index in 0..RANGE_VALUES {
                    for limb_index in 0..LIMBS {
                        let row = value_index * LIMBS + limb_index;
                        let base_limb = limb_fp(value_index, limb_index);
                        let limb_cell = region.assign_advice(
                            || "limb",
                            config.limb,
                            row,
                            || Value::known(base_limb),
                        )?;
                        let base_limb_u64 =
                            ((amounts[value_index] >> (16 * limb_index)) & 0xffff) as u64;
                        for bit_index in 0..16 {
                            let mut bit = if ((base_limb_u64 >> bit_index) & 1) == 1 {
                                Fp::ONE
                            } else {
                                Fp::ZERO
                            };
                            if let Some((ov_row, ov_bit, ov_value)) = self.bit_override {
                                if ov_row == row && ov_bit == bit_index {
                                    bit = ov_value;
                                }
                            }
                            region.assign_advice(
                                || "bit",
                                config.bit_columns[bit_index],
                                row,
                                || Value::known(bit),
                            )?;
                        }
                        if !self.disable_bool {
                            config.s_bool.enable(&mut region, row)?;
                        }
                        if !self.disable_recompose {
                            config.s_recompose.enable(&mut region, row)?;
                        }
                        cells.push(limb_cell);
                    }
                }
                Ok(cells)
            },
        )?;

        let value_cells: Vec<_> = layouter.assign_region(
            || "trace u128 assemble",
            |mut region| {
                let mut cells = Vec::with_capacity(RANGE_VALUES);
                for value_index in 0..RANGE_VALUES {
                    let mut assembled = Fp::ZERO;
                    for limb_index in 0..LIMBS {
                        let mut part = limb_fp(value_index, limb_index);
                        if let Some((ov_value, ov_limb, ov_part)) = self.part_override {
                            if ov_value == value_index && ov_limb == limb_index {
                                part = ov_part;
                            }
                        }
                        let part_cell = region.assign_advice(
                            || "part",
                            config.part_columns[limb_index],
                            value_index,
                            || Value::known(part),
                        )?;
                        if !self.skip_copy_limbs {
                            region.constrain_equal(
                                part_cell.cell(),
                                limb_cells[value_index * LIMBS + limb_index].cell(),
                            )?;
                        }
                        assembled += part * Fp::from_u128(1u128 << (16 * limb_index));
                    }
                    let mut value = assembled;
                    if let Some((ov_value, ov_field)) = self.value_override {
                        if ov_value == value_index {
                            value = ov_field;
                        }
                    }
                    let cell = region.assign_advice(
                        || "value",
                        config.value,
                        value_index,
                        || Value::known(value),
                    )?;
                    if !self.disable_assemble {
                        config.s_assemble.enable(&mut region, value_index)?;
                    }
                    cells.push(cell);
                }
                Ok(cells)
            },
        )?;

        for (add_index, (a_index, b_index, c_index)) in
            [(0usize, 1usize, 4usize), (2usize, 3usize, 5usize)]
                .into_iter()
                .enumerate()
        {
            let mut carries = [0u64; LIMBS + 1];
            let mut carry = 0u64;
            for limb_index in 0..LIMBS {
                let a = ((amounts[a_index] >> (16 * limb_index)) & 0xffff) as u64;
                let b = ((amounts[b_index] >> (16 * limb_index)) & 0xffff) as u64;
                let sum = a + b + carry;
                carry = sum >> 16;
                carries[limb_index + 1] = carry;
            }
            layouter.assign_region(
                || "trace u128 add",
                |mut region| {
                    for row in 0..=LIMBS {
                        let mut carry_fp = Fp::from(carries[row]);
                        if let Some((ov_add, ov_row, ov_carry)) = self.carry_override {
                            if ov_add == add_index && ov_row == row {
                                carry_fp = ov_carry;
                            }
                        }
                        region.assign_advice(
                            || "carry",
                            config.carry,
                            row,
                            || Value::known(carry_fp),
                        )?;
                        if !self.disable_carry_bool {
                            config.s_carry_bool.enable(&mut region, row)?;
                        }
                        if row < LIMBS {
                            limb_cells[a_index * LIMBS + row].copy_advice(
                                || "a limb",
                                &mut region,
                                config.add_a,
                                row,
                            )?;
                            limb_cells[b_index * LIMBS + row].copy_advice(
                                || "b limb",
                                &mut region,
                                config.add_b,
                                row,
                            )?;
                            limb_cells[c_index * LIMBS + row].copy_advice(
                                || "c limb",
                                &mut region,
                                config.add_c,
                                row,
                            )?;
                            if !self.disable_add {
                                config.s_add.enable(&mut region, row)?;
                            }
                        }
                    }
                    if !self.disable_carry_zero {
                        config.s_carry_zero.enable(&mut region, 0)?;
                        config.s_carry_zero.enable(&mut region, LIMBS)?;
                    }
                    Ok(())
                },
            )?;
        }

        let total_in = value_cells[4].clone();
        let total_out = value_cells[5].clone();
        if !self.disable_total_eq {
            layouter.assign_region(
                || "trace u128 total equality",
                |mut region| region.constrain_equal(total_in.cell(), total_out.cell()),
            )?;
        }
        if self.constrain_instances {
            layouter.constrain_instance(total_in.cell(), config.instance, 0)?;
            layouter.constrain_instance(total_out.cell(), config.instance, 1)?;
        }
        Ok(())
    }
}

#[test]
fn u128_trace_range_carry_copy_and_selector_attribution() {
    let honest_public = || vec![vec![Fp::from(18u64), Fp::from(18u64)]];
    let run = |trace: TraceU128, public: Vec<Vec<Fp>>| -> bool {
        MockProver::run(9, &trace, public)
            .unwrap()
            .verify()
            .is_ok()
    };
    let run_trace = |trace: TraceU128| run(trace, honest_public());
    assert!(run_trace(TraceU128::honest()));

    // Range bit recomposition tamper: clear bit 0 of in0 limb 0 (7 -> 6)
    // while the limb cell stays 7; disabling only s_recompose makes it pass.
    let mut bad_bit = TraceU128::honest();
    bad_bit.bit_override = Some((0, 0, Fp::ZERO));
    assert!(!run_trace(bad_bit.clone()));
    bad_bit.disable_recompose = true;
    assert!(run_trace(bad_bit));

    // Non-boolean bit (value 2) with recomposition disabled: only s_bool
    // rejects; disabling s_bool too makes it pass.
    let mut non_boolean = TraceU128::honest();
    non_boolean.bit_override = Some((0, 1, Fp::from(2u64)));
    non_boolean.disable_recompose = true;
    assert!(!run_trace(non_boolean.clone()));
    non_boolean.disable_bool = true;
    assert!(run_trace(non_boolean));

    // Missing limb->part copy constraint: override in0 limb0 part to 8 and
    // its assembled value to 8 so the assemble gate passes; with copy
    // constraints enabled it fails, while skipping copies and assemble passes
    // when s_assemble is disabled as well.
    let mut bad_copy = TraceU128::honest();
    bad_copy.part_override = Some((0, 0, Fp::from(8u64)));
    bad_copy.value_override = Some((0, Fp::from(8u64)));
    assert!(!run_trace(bad_copy.clone()));
    bad_copy.skip_copy_limbs = true;
    assert!(run_trace(bad_copy.clone()));
    bad_copy.disable_assemble = true;
    assert!(run_trace(bad_copy));

    // Assemble gate attribution: wrong value cell for in0 while parts honest.
    let mut bad_assemble = TraceU128::honest();
    bad_assemble.value_override = Some((0, Fp::from(8u64)));
    assert!(!run_trace(bad_assemble.clone()));
    bad_assemble.disable_assemble = true;
    assert!(run_trace(bad_assemble));

    // Add gate attribution: corrupt carry row 1 to 1, breaking the row 0/1
    // add equations; disabling only s_add makes it pass.
    let mut bad_add = TraceU128::honest();
    bad_add.carry_override = Some((0, 1, Fp::from(1u64)));
    assert!(!run_trace(bad_add.clone()));
    bad_add.disable_add = true;
    bad_add.disable_total_eq = true;
    assert!(run_trace(bad_add));

    // Carry boolean gate: carry value 2 at an interior row, add gates disabled.
    let mut non_boolean_carry = TraceU128::honest();
    non_boolean_carry.disable_add = true;
    non_boolean_carry.carry_override = Some((0, 1, Fp::from(2u64)));
    assert!(!run_trace(non_boolean_carry.clone()));
    non_boolean_carry.disable_carry_bool = true;
    assert!(run_trace(non_boolean_carry));

    // Carry boundary gate: carry[0]=1 with add gates disabled and bool still
    // satisfied; disabling s_carry_zero makes it pass.
    let mut bad_carry_zero = TraceU128::honest();
    bad_carry_zero.disable_add = true;
    bad_carry_zero.carry_override = Some((0, 0, Fp::from(1u64)));
    assert!(!run_trace(bad_carry_zero.clone()));
    bad_carry_zero.disable_carry_zero = true;
    assert!(run_trace(bad_carry_zero));

    // Total conservation equality gate: totals differ 18 vs 19, public [18,19].
    let mut bad_total_eq = TraceU128::honest();
    bad_total_eq.values = [7, 11, 5, 14];
    let public_18_19 = vec![vec![Fp::from(18u64), Fp::from(19u64)]];
    assert!(!run(bad_total_eq.clone(), public_18_19.clone()));
    bad_total_eq.disable_total_eq = true;
    assert!(run(bad_total_eq, public_18_19));

    // Public instance binding: honest trace with wrong public [18,19], then
    // no instance constraints (and no conservation eq) makes it pass.
    let mut no_instances = TraceU128::honest();
    assert!(!run(no_instances.clone(), vec![vec![Fp::from(18u64), Fp::from(19u64)]]));
    no_instances.disable_total_eq = true;
    no_instances.constrain_instances = false;
    assert!(run(no_instances, vec![vec![Fp::from(18u64), Fp::from(19u64)]]));
}
