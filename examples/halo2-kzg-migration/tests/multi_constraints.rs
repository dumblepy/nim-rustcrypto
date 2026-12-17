//! Constraint-level (MockProver) tests for the version-2 common multi IPA
//! circuit `0x2_1002` revision 2.
//!
//! These tests exercise the circuit constraints directly with adversarial
//! traces, not only witness-encoder rejection.  The custom [`TraceCircuit`]
//! reuses the production [`MultiConfig`] from [`MultiInstanceCircuit`], so
//! copying/altering its synthesized trace tests the exact same gate/selector
//! layout.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::dev::MockProver;
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{Circuit, ConstraintSystem, Error};
use rust_crypto_ffi::zakura::codec::{encode_field, sha256};
use rust_crypto_ffi::zakura::external::ApprovedCircuit;

use halo2_kzg_migration::multi::{
    CIRCUIT_DIGEST, CIRCUIT_ID, CIRCUIT_VERSION, DIGEST_FRAMING, INSTANCE_COLUMNS, MAX_K,
    MAX_START, MIN_K, NAME, ROWS, RANGE_BITS, WITNESS_LEN, MultiConfig, MultiInstanceCircuit,
    low16_bits,
};

const K: u32 = 10;

fn honest_instances(start: u64) -> Vec<Vec<Fp>> {
    let s = Fp::from(start);
    let a0 = s;
    let a1 = s + Fp::ONE;
    vec![vec![a0, a1], vec![a0 + a0, a1 + a1]]
}

#[derive(Clone, Debug)]
struct TraceCircuit {
    a: [Fp; ROWS],
    b: [Fp; ROWS],
    bits: [[Fp; RANGE_BITS]; ROWS],
    s_relation: [bool; ROWS],
    s_step: [bool; ROWS],
    s_bool: [bool; ROWS],
    s_recompose: [bool; ROWS],
    constrain_copies: bool,
}

impl TraceCircuit {
    fn honest(start: u64) -> Self {
        let s = Fp::from(start);
        let mut a = [Fp::ZERO; ROWS];
        let mut b = [Fp::ZERO; ROWS];
        let mut bits = [[Fp::ZERO; RANGE_BITS]; ROWS];
        for row in 0..ROWS {
            let value = s + Fp::from(row as u64);
            a[row] = value;
            b[row] = value + value;
            bits[row] = low16_bits(value);
        }
        let mut s_step = [true; ROWS];
        s_step[ROWS - 1] = false;
        Self {
            a,
            b,
            bits,
            s_relation: [true; ROWS],
            s_step,
            s_bool: [true; ROWS],
            s_recompose: [true; ROWS],
            constrain_copies: true,
        }
    }
}

impl Circuit<Fp> for TraceCircuit {
    type Config = MultiConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        self.clone()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <MultiInstanceCircuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let mut first = None;
        let mut second = None;
        layouter.assign_region(
            || "adversarial multi trace",
            |mut region| {
                for row in 0..ROWS {
                    let cell0 = region.assign_advice(
                        || "advice0",
                        config.advice0,
                        row,
                        || Value::known(self.a[row]),
                    )?;
                    let cell1 = region.assign_advice(
                        || "advice1",
                        config.advice1,
                        row,
                        || Value::known(self.b[row]),
                    )?;
                    for (index, &column) in config.bit_columns.iter().enumerate() {
                        region.assign_advice(
                            || "range bit",
                            column,
                            row,
                            || Value::known(self.bits[row][index]),
                        )?;
                    }
                    if row == 0 {
                        first = Some((cell0.cell(), cell1.cell()));
                    } else if row == 1 {
                        second = Some((cell0.cell(), cell1.cell()));
                    }
                    if self.s_relation[row] {
                        config.s_relation.enable(&mut region, row)?;
                    }
                    if self.s_step[row] {
                        config.s_step.enable(&mut region, row)?;
                    }
                    if self.s_bool[row] {
                        config.s_bool.enable(&mut region, row)?;
                    }
                    if self.s_recompose[row] {
                        config.s_recompose.enable(&mut region, row)?;
                    }
                }
                Ok(())
            },
        )?;
        if self.constrain_copies {
            let (a0, b0) = first.expect("row 0");
            let (a1, b1) = second.expect("row 1");
            layouter.constrain_instance(a0, config.instance0, 0)?;
            layouter.constrain_instance(a1, config.instance0, 1)?;
            layouter.constrain_instance(b0, config.instance1, 0)?;
            layouter.constrain_instance(b1, config.instance1, 1)?;
        }
        Ok(())
    }
}

fn verify_trace(k: u32, circuit: &TraceCircuit, instances: Vec<Vec<Fp>>) -> Result<(), Vec<halo2_proofs::dev::VerifyFailure>> {
    MockProver::run(k, circuit, instances)
        .expect("mock prover")
        .verify()
}

fn verify_circuit(
    k: u32,
    circuit: &MultiInstanceCircuit,
    instances: Vec<Vec<Fp>>,
) -> Result<(), Vec<halo2_proofs::dev::VerifyFailure>> {
    MockProver::run(k, circuit, instances)
        .expect("mock prover")
        .verify()
}

#[test]
fn digest_framing_and_profile_constants() {
    assert_eq!(CIRCUIT_ID, 0x2_1002);
    assert_eq!(CIRCUIT_VERSION, 2);
    assert_eq!(NAME, "halo2-kzg-multi-ipa-migration-v2");
    assert_eq!(MIN_K, 10);
    assert_eq!(MAX_K, 12);
    assert_eq!(WITNESS_LEN, 32);
    assert_eq!(INSTANCE_COLUMNS, &[2, 2]);
    assert_eq!(ROWS, 256);
    assert_eq!(RANGE_BITS, 16);
    assert_eq!(MAX_START, 65_280);
    assert_ne!(CIRCUIT_DIGEST, [0xB2; 32]);
    assert!(!DIGEST_FRAMING.ends_with('\n'));
    assert_eq!(
        sha256(DIGEST_FRAMING.as_bytes()),
        CIRCUIT_DIGEST,
        "hardcoded CIRCUIT_DIGEST must equal SHA-256 of the canonical framing"
    );
    assert_eq!(MultiInstanceCircuit::PROFILE.circuit_version, 2);
    assert_eq!(MultiInstanceCircuit::PROFILE.circuit_digest, CIRCUIT_DIGEST);
    assert_eq!(
        MultiInstanceCircuit::PROFILE.validate_binding(10),
        Ok(())
    );
    assert!(MultiInstanceCircuit::PROFILE.validate_binding(9).is_err());
    assert!(MultiInstanceCircuit::PROFILE.validate_binding(13).is_err());
    assert_eq!(
        MultiInstanceCircuit::from_witness(&[0u8; 31]).unwrap_err(),
        rust_crypto_ffi::zakura::ZakuraError::InvalidLength
    );
    assert_eq!(
        MultiInstanceCircuit::from_witness(&[0u8; 33]).unwrap_err(),
        rust_crypto_ffi::zakura::ZakuraError::InvalidLength
    );
    assert_eq!(
        MultiInstanceCircuit::from_witness(&[0xff; 32]).unwrap_err(),
        rust_crypto_ffi::zakura::ZakuraError::InvalidFieldElement
    );
}

#[test]
fn honest_starts_zero_one_and_max_boundary_satisfy_constraints() {
    for start in [0u64, 1, MAX_START] {
        let circuit = MultiInstanceCircuit::new(Fp::from(start));
        let result = verify_circuit(K, &circuit, honest_instances(start));
        assert!(
            result.is_ok(),
            "honest start={start} must satisfy all constraints: {result:?}"
        );
        let trace = TraceCircuit::honest(start);
        assert!(verify_trace(K, &trace, honest_instances(start)).is_ok());
    }

    // Fixture statement s=1, public columns [1,2] and [2,4].
    let circuit = MultiInstanceCircuit::from_witness(&encode_field(Fp::from(1))).unwrap();
    let fixture_instances = vec![
        vec![Fp::from(1), Fp::from(2)],
        vec![Fp::from(2), Fp::from(4)],
    ];
    assert!(verify_circuit(K, &circuit, fixture_instances).is_ok());
}

#[test]
fn s_65281_and_out_of_range_starts_are_rejected_by_circuit() {
    // from_witness accepts any canonical Fp (only length/canonicality check).
    let too_large = encode_field(Fp::from(65_281));
    assert!(MultiInstanceCircuit::from_witness(&too_large).is_ok());
    assert!(MultiInstanceCircuit::from_witness(&encode_field(Fp::from(70_000))).is_ok());

    // s=65280 is positive; s=65281 makes row 255 equal 65536 so the low-16
    // bits recompose to 0 and the range gate fails at row 255.
    assert!(
        verify_circuit(
            K,
            &MultiInstanceCircuit::new(Fp::from(MAX_START)),
            honest_instances(MAX_START),
        )
        .is_ok()
    );
    let boundary_fail = verify_circuit(
        K,
        &MultiInstanceCircuit::new(Fp::from(65_281)),
        honest_instances(65_281),
    );
    assert!(
        boundary_fail.is_err(),
        "s=65281 must fail range constraints at row 255"
    );

    for start in [65_281u64, 65_536, 70_000] {
        let result = verify_circuit(
            K,
            &MultiInstanceCircuit::new(Fp::from(start)),
            honest_instances(start),
        );
        assert!(result.is_err(), "s={start} must fail in-circuit range checks");
    }
}

#[test]
fn intermediate_row_transition_and_relation_mutations_fail() {
    let honest = TraceCircuit::honest(1);

    // Intermediate row r=100: keep b=2a and low-16 bits consistent and in
    // range, but change a by +2 so progression is broken at rows 99/100.
    let mut broken_progression = honest.clone();
    let mutated = broken_progression.a[100] + Fp::from(2);
    broken_progression.a[100] = mutated;
    broken_progression.b[100] = mutated + mutated;
    broken_progression.bits[100] = low16_bits(mutated);
    assert!(broken_progression.bits[100].iter().all(|bit| *bit == Fp::ZERO || *bit == Fp::ONE));
    let result = verify_trace(K, &broken_progression, honest_instances(1));
    assert!(result.is_err(), "broken transition must be rejected");

    // Removing the transition selector proves the failure above came from
    // the row-selected progression gate (all other constraints still hold).
    let mut no_step = broken_progression.clone();
    no_step.s_step = [false; ROWS];
    assert!(
        verify_trace(K, &no_step, honest_instances(1)).is_ok(),
        "only the progression selector should catch this mutation"
    );

    // Gate b = 2a failure: only b at row 100 is changed.
    let mut bad_gate = honest.clone();
    bad_gate.b[100] += Fp::ONE;
    assert!(verify_trace(K, &bad_gate, honest_instances(1)).is_err());
    let mut disabled_relation = bad_gate.clone();
    disabled_relation.s_relation[100] = false;
    assert!(
        verify_trace(K, &disabled_relation, honest_instances(1)).is_ok(),
        "moving/disabling the relation selector at the violating row would omit the constraint"
    );

    // Range recomposition mismatch: keep a/b/transition valid, zero bits.
    let mut bad_recompose = honest.clone();
    bad_recompose.bits[100] = [Fp::ZERO; RANGE_BITS];
    assert_eq!(bad_recompose.a[100], Fp::from(101));
    assert!(verify_trace(K, &bad_recompose, honest_instances(1)).is_err());

    // Non-boolean range bit (value 2).
    let mut non_boolean = honest.clone();
    non_boolean.bits[100][0] = Fp::from(2);
    assert!(verify_trace(K, &non_boolean, honest_instances(1)).is_err());
}

#[test]
fn out_of_range_trace_with_valid_relation_progression_and_zero_bits_fails() {
    // a=70000..70255, b=2a, full progression, copies correct, all bits zero.
    let start = 70_000u64;
    let s = Fp::from(start);
    let mut trace = TraceCircuit::honest(start);
    trace.bits = [[Fp::ZERO; RANGE_BITS]; ROWS];
    for row in 0..ROWS {
        let value = s + Fp::from(row as u64);
        trace.a[row] = value;
        trace.b[row] = value + value;
    }
    // Public instances match rows 0/1 so copy constraints hold.
    let instances = honest_instances(start);
    assert_eq!(instances[0][0], Fp::from(70_000));
    assert_eq!(instances[1][0], Fp::from(140_000));
    let result = verify_trace(K, &trace, instances.clone());
    assert!(
        result.is_err(),
        "a=70000 with zero bits must fail range recomposition"
    );

    // All zero bits are boolean; progression/gate/copies hold, so disabling
    // only the recomposition selector makes this otherwise-invalid trace pass.
    let mut no_recompose = trace;
    no_recompose.s_recompose = [false; ROWS];
    assert!(verify_trace(K, &no_recompose, instances).is_ok());
}

#[test]
fn copy_and_public_column_order_mutations_fail() {
    let trace = TraceCircuit::honest(1);

    // Wrong public value in column 1 row 1.
    let wrong_value = vec![
        vec![Fp::from(1), Fp::from(2)],
        vec![Fp::from(2), Fp::from(5)],
    ];
    assert!(verify_trace(K, &trace, wrong_value.clone()).is_err());

    // Swapped public columns.
    let swapped_columns = vec![
        vec![Fp::from(2), Fp::from(4)],
        vec![Fp::from(1), Fp::from(2)],
    ];
    assert!(verify_trace(K, &trace, swapped_columns).is_err());

    // Reordered values within a public column.
    let reordered = vec![
        vec![Fp::from(2), Fp::from(1)],
        vec![Fp::from(2), Fp::from(4)],
    ];
    assert!(verify_trace(K, &trace, reordered).is_err());

    // Without copy constraints the same wrong public input would be
    // accepted; with copies enabled (the production layout) it is rejected.
    let mut no_copy = trace.clone();
    no_copy.constrain_copies = false;
    assert!(verify_trace(K, &no_copy, wrong_value).is_ok());
}

#[test]
fn last_row_transition_and_no_wraparound_boundary() {
    let honest = TraceCircuit::honest(1);
    assert!(verify_trace(K, &honest, honest_instances(1)).is_ok());
    assert!(!honest.s_step[ROWS - 1], "row 255 must not enable s_step");
    assert!(honest.s_step[..ROWS - 1].iter().all(|enabled| *enabled));

    // Row 255 is not copied to public instances, but is constrained by the
    // range/gate constraints and by the last transition r=254.  Change only
    // row 255 consistently (valid range, b=2a, bits), breaking r=254.
    let mut last_row_broken = honest.clone();
    let mutated = honest.a[ROWS - 1] + Fp::ONE; // 257 instead of 256
    assert!(mutated == Fp::from(257));
    last_row_broken.a[ROWS - 1] = mutated;
    last_row_broken.b[ROWS - 1] = mutated + mutated;
    last_row_broken.bits[ROWS - 1] = low16_bits(mutated);
    let result = verify_trace(K, &last_row_broken, honest_instances(1));
    assert!(result.is_err(), "breaking the last transition must fail");

    // Only disabling the step selector at row 254 (the selector gating the
    // r=254 -> r=255 transition) makes this trace pass.
    let mut no_last_step = last_row_broken;
    no_last_step.s_step[ROWS - 2] = false;
    assert!(verify_trace(K, &no_last_step, honest_instances(1)).is_ok());

    // There is no cyclic/wraparound constraint a[0] = a[255] + 1:
    // the honest trace itself satisfies all constraints even though
    // a[0]=1 != a[255]+1=257.  Enabling the step selector at row 255 would
    // introduce that wraparound and must fail on the honest trace.
    assert_eq!(honest.a[0], Fp::from(1));
    assert_eq!(honest.a[ROWS - 1], Fp::from(256));
    assert_ne!(honest.a[0], honest.a[ROWS - 1] + Fp::ONE);
    let mut wrapped = honest.clone();
    wrapped.s_step[ROWS - 1] = true;
    assert!(
        verify_trace(K, &wrapped, honest_instances(1)).is_err(),
        "erroneously enabling progression at row 255 must impose a failing wraparound"
    );
}
