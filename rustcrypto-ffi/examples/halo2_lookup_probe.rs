//! Minimal Halo2 IPA / BN254 probe for the vendored lookup argument.
//!
//! The goal is narrow: show that the `halo2-axiom 0.5.3` copy vendored in this
//! repository actually supports
//!
//! * `ConstraintSystem::lookup` with a `lookup_table_column`,
//! * a `complex_selector` in the lookup input expression, and
//! * `Layouter::assign_table` for the fixed table,
//!
//! under the transparent IPA / BN254 / Blake2b profile, on native **and** on
//! `wasm32-wasip1`. It does **not** implement a range chip and makes no
//! performance or security claim.
//!
//! Circuit shape (one advice column, one fixed table column, one complex
//! selector, one instance column):
//!
//! ```text
//! lookup "range probe":  q_range * value  in  table
//! table                  = {0, 1, 2, 3}
//! instance[0]            = value          (equality-constrained copy)
//! ```
//!
//! `value` is a private witness. The selector is enabled on the single active
//! row and stays 0 everywhere else, so the lookup input of every inactive row
//! is `0`, which is present in the (zero-padded) table.
//!
//! The example prints one compact JSON object with the layout, k, artifact
//! sizes, the accepted/rejected cases and the negative controls. A test-only
//! variant with the lookup selector disabled shows that the same invalid
//! witness (`value = 4`) can then pass, which demonstrates that the lookup
//! argument is what rejects it. That variant is private to this example.
//!
//! ```text
//! cargo run --locked --release --example halo2_lookup_probe
//! cargo build --locked --release --example halo2_lookup_probe --target wasm32-wasip1
//! ```
//!
//! No proof randomness is drawn from OS entropy: proving uses a fixed-seed
//! `StdRng` fixture RNG, exactly like the other branch-88 probe examples. This
//! is a test fixture only and is not the production proving RNG. The wasm
//! build still imports `random_get` because std seeds `HashMap`'s SipHash key
//! from it; the CI script counts those calls and documents them separately.
//! See `docs/engineering/halo2-ipa-performance.md`.

use halo2_axiom::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_axiom::dev::MockProver;
use halo2_axiom::halo2curves::bn256::{Fr, G1Affine};
use halo2_axiom::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Instance, Selector, TableColumn,
    VerifyingKey, create_proof, keygen_pk, keygen_vk, verify_proof,
};
use halo2_axiom::poly::Rotation;
use halo2_axiom::poly::VerificationStrategy;
use halo2_axiom::poly::commitment::ParamsProver;
use halo2_axiom::poly::ipa::commitment::{IPACommitmentScheme, ParamsIPA};
use halo2_axiom::poly::ipa::multiopen::{ProverIPA, VerifierIPA};
use halo2_axiom::poly::ipa::strategy::SingleStrategy;
use halo2_axiom::transcript::{
    Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::time::Instant;

/// Fixed range table. The first entry is `0`, which is also the value that
/// `assign_table` uses to pad the rest of the domain.
const TABLE: [u64; 4] = [0, 1, 2, 3];

/// Domain size used for the IPA round-trip. The minimum k is derived from the
/// constraint system at runtime; this value keeps a couple of spare usable rows
/// and matches the branch-88 note that a 4-row table needs about `k = 5`.
const K: u32 = 5;

/// Number of rows on which the lookup selector is enabled. One row carries the
/// private value; all other rows map to `0` through the selector.
const ACTIVE_ROWS: usize = 1;

const TARGET: &str = if cfg!(target_os = "wasi") {
    "wasm32-wasip1"
} else {
    "native"
};

#[derive(Clone, Debug)]
struct LookupProbeConfig {
    value: Column<Advice>,
    table: TableColumn,
    selector: Selector,
    instance: Column<Instance>,
}

#[derive(Clone, Debug)]
struct LookupProbeCircuit {
    value: Value<Fr>,
    /// Test-only control. When `false` the complex selector is never enabled,
    /// so the lookup input is `0` on every row. This exists solely to show
    /// that the lookup argument, not the instance copy, enforces the table
    /// membership.
    enforce_lookup: bool,
}

impl LookupProbeCircuit {
    fn new(value: u64) -> Self {
        Self {
            value: Value::known(Fr::from(value)),
            enforce_lookup: true,
        }
    }

    fn without_lookup(value: u64) -> Self {
        Self {
            value: Value::known(Fr::from(value)),
            enforce_lookup: false,
        }
    }
}

impl Circuit<Fr> for LookupProbeCircuit {
    type Config = LookupProbeConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self {
            value: Value::unknown(),
            enforce_lookup: self.enforce_lookup,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let value = meta.advice_column();
        let table = meta.lookup_table_column();
        let selector = meta.complex_selector();
        let instance = meta.instance_column();

        // Both the advice cell and the instance column participate in the
        // permutation argument so that `constrain_instance` can copy the
        // witness into the public input.
        meta.enable_equality(value);
        meta.enable_equality(instance);

        // A simple selector cannot appear in a lookup input, so `selector`
        // must be a complex selector (`Selector(_, false)`).
        meta.lookup("range probe", |cells| {
            let enabled = cells.query_selector(selector);
            let digit = cells.query_advice(value, Rotation::cur());
            vec![(enabled * digit, table)]
        });

        LookupProbeConfig {
            value,
            table,
            selector,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        // The table is loaded once, from fixed constants only. Rows past
        // `TABLE.len()` are filled by the layouter with the row-0 default (0),
        // which keeps the unused lookup inputs (`0`) inside the table.
        layouter.assign_table(
            || "range table",
            |mut table| {
                for (offset, entry) in TABLE.iter().enumerate() {
                    table.assign_cell(
                        || format!("table row {offset}"),
                        config.table,
                        offset,
                        || Value::known(Fr::from(*entry)),
                    )?;
                }
                Ok(())
            },
        )?;

        let value = layouter.assign_region(
            || "range probe",
            |mut region| {
                if self.enforce_lookup {
                    config.selector.enable(&mut region, 0)?;
                }
                Ok::<_, Error>(region.assign_advice(config.value, 0, self.value).cell())
            },
        )?;

        layouter.constrain_instance(value, config.instance, 0);
        Ok(())
    }
}

fn mock_satisfied(circuit: &LookupProbeCircuit, instance: &[Fr], k: u32) -> bool {
    MockProver::run(k, circuit, vec![instance.to_vec()])
        .map(|prover| prover.verify().is_ok())
        .unwrap_or(false)
}

fn prove(
    params: &ParamsIPA<G1Affine>,
    pk: &halo2_axiom::plonk::ProvingKey<G1Affine>,
    circuit: &LookupProbeCircuit,
    instance: &[Fr],
    seed: u8,
) -> Result<Vec<u8>, Error> {
    let mut rng = StdRng::from_seed([seed; 32]);
    let columns: [&[Fr]; 1] = [instance];
    let instances: [&[&[Fr]]; 1] = [&columns];
    let mut transcript =
        Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(Vec::new());
    create_proof::<IPACommitmentScheme<G1Affine>, ProverIPA<_>, _, _, _, _>(
        params,
        pk,
        &[circuit.clone()],
        &instances,
        &mut rng,
        &mut transcript,
    )?;
    Ok(transcript.finalize())
}

fn verify(
    params: &ParamsIPA<G1Affine>,
    vk: &VerifyingKey<G1Affine>,
    proof: &[u8],
    instance: &[Fr],
) -> bool {
    let verifier_params = params.verifier_params();
    let columns: [&[Fr]; 1] = [instance];
    let instances: [&[&[Fr]]; 1] = [&columns];
    let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<G1Affine>>::init(proof);
    verify_proof::<IPACommitmentScheme<G1Affine>, VerifierIPA<_>, _, _, SingleStrategy<_>>(
        verifier_params,
        vk,
        SingleStrategy::new(verifier_params),
        &instances,
        &mut transcript,
    )
    .is_ok()
}

fn serialize_vk(vk: &VerifyingKey<G1Affine>) -> Vec<u8> {
    let mut bytes = Vec::new();
    vk.write(&mut bytes, halo2_axiom::SerdeFormat::Processed)
        .expect("serialize vk");
    bytes
}

fn minimum_k(table_rows: usize, active_rows: usize, blinding: usize) -> u32 {
    let required = table_rows.max(active_rows) + blinding + 1;
    let mut k = 1u32;
    while (1usize << k) < required {
        k += 1;
    }
    k
}

struct AcceptedCase {
    value: u64,
    mock_satisfied: bool,
    proof_verified: bool,
    proof_bytes: usize,
}

fn main() {
    let mut failures: Vec<String> = Vec::new();

    let mut cs = ConstraintSystem::<Fr>::default();
    let _config = <LookupProbeCircuit as Circuit<Fr>>::configure(&mut cs);
    let blinding = cs.blinding_factors();
    let min_k = minimum_k(TABLE.len(), ACTIVE_ROWS, blinding);
    let k = K.max(min_k);
    let n = 1u64 << k;
    let usable_rows = n as usize - (blinding + 1);

    if usable_rows < TABLE.len() {
        failures.push(format!(
            "usable_rows {usable_rows} < table rows {} at k={k}",
            TABLE.len()
        ));
    }
    if usable_rows < ACTIVE_ROWS {
        failures.push(format!(
            "usable_rows {usable_rows} < active rows {ACTIVE_ROWS} at k={k}"
        ));
    }

    // The minimum k derived from `ConstraintSystem::blinding_factors()` must
    // be accepted by the MockProver as well (the contract for downstream
    // chips: table rows + blinding + 1 must fit in 2^k).
    let min_k_mock_satisfied = mock_satisfied(&LookupProbeCircuit::new(2), &[Fr::from(2)], min_k);
    if !min_k_mock_satisfied {
        failures.push(format!(
            "MockProver rejected the probe at the derived minimum k={min_k}"
        ));
    }

    // ---- keygen (witness-independent) ----------------------------------
    let keygen_start = Instant::now();
    let params = ParamsIPA::<G1Affine>::new(k);
    let keygen_circuit = LookupProbeCircuit::new(2).without_witnesses();
    let vk = keygen_vk(&params, &keygen_circuit).expect("keygen_vk");
    let pk = keygen_pk(&params, vk.clone(), &keygen_circuit).expect("keygen_pk");
    let keygen_ms = keygen_start.elapsed().as_secs_f64() * 1000.0;

    // A keygen over the witness-carrying circuit must produce the same VK, so
    // the layout is witness independent.
    let vk_with_witness =
        keygen_vk(&params, &LookupProbeCircuit::new(2)).expect("keygen_vk with witness");
    let vk_bytes = serialize_vk(&vk);
    let vk_independent_of_witness = vk_bytes == serialize_vk(&vk_with_witness);
    if !vk_independent_of_witness {
        failures.push("VK changed when keygen ran with a witness".to_string());
    }

    let mut pk_bytes = Vec::new();
    pk.write(&mut pk_bytes, halo2_axiom::SerdeFormat::Processed)
        .expect("serialize pk");

    // ---- accepted values ------------------------------------------------
    let mut accepted: Vec<AcceptedCase> = Vec::new();
    let mut value_two_proof: Option<Vec<u8>> = None;
    let mut prove_ms = 0.0f64;
    let mut verify_ms = 0.0f64;
    for value in 0..TABLE.len() as u64 {
        let circuit = LookupProbeCircuit::new(value);
        let instance = [Fr::from(value)];
        let mock = mock_satisfied(&circuit, &instance, k);
        let prove_start = Instant::now();
        let proof = prove(&params, &pk, &circuit, &instance, value as u8 + 1)
            .expect("prove accepted value");
        let elapsed = prove_start.elapsed().as_secs_f64() * 1000.0;
        let verify_start = Instant::now();
        let verified = verify(&params, &vk, &proof, &instance);
        let verify_elapsed = verify_start.elapsed().as_secs_f64() * 1000.0;
        if value == 2 {
            prove_ms = elapsed;
            verify_ms = verify_elapsed;
            value_two_proof = Some(proof.clone());
        }
        if !mock {
            failures.push(format!("MockProver rejected valid value {value}"));
        }
        if !verified {
            failures.push(format!("IPA verification rejected valid value {value}"));
        }
        accepted.push(AcceptedCase {
            value,
            mock_satisfied: mock,
            proof_verified: verified,
            proof_bytes: proof.len(),
        });
    }

    let Some(value_two_proof) = value_two_proof else {
        eprintln!("internal error: missing value-2 proof");
        std::process::exit(1);
    };
    let value_two_instance = [Fr::from(2u64)];

    // ---- invalid value --------------------------------------------------
    let invalid_value = TABLE.len() as u64; // 4
    let invalid_circuit = LookupProbeCircuit::new(invalid_value);
    let invalid_instance = [Fr::from(invalid_value)];
    let invalid_mock_satisfied = mock_satisfied(&invalid_circuit, &invalid_instance, k);
    if invalid_mock_satisfied {
        failures.push(format!(
            "MockProver accepted out-of-table value {invalid_value}"
        ));
    }
    let (invalid_proof_generated, invalid_proof_rejected, invalid_proof_bytes) =
        match prove(&params, &pk, &invalid_circuit, &invalid_instance, 0x40) {
            Ok(proof) => {
                let verified = verify(&params, &vk, &proof, &invalid_instance);
                (true, !verified, proof.len())
            }
            Err(_) => (false, true, 0),
        };
    if !invalid_proof_rejected {
        failures.push(format!(
            "IPA verification accepted out-of-table value {invalid_value}"
        ));
    }

    // ---- wrong instance and tampered proof ------------------------------
    let wrong_instance = [Fr::from(3u64)];
    let wrong_instance_rejected = !verify(&params, &vk, &value_two_proof, &wrong_instance);
    if !wrong_instance_rejected {
        failures.push("IPA verification accepted a wrong instance".to_string());
    }

    let mut tampered = value_two_proof.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    let tampered_proof_rejected = !verify(&params, &vk, &tampered, &value_two_instance);
    if !tampered_proof_rejected {
        failures.push("IPA verification accepted a tampered proof".to_string());
    }

    // ---- test-only control: lookup selector disabled --------------------
    // With the selector never enabled the lookup input is 0 on every row, so
    // the same out-of-table witness (4) satisfies the circuit. This is not a
    // production configuration; it proves that the selector/lookup argument is
    // what enforces the constraint.
    let disabled_circuit = LookupProbeCircuit::without_lookup(invalid_value);
    let disabled_keygen = disabled_circuit.without_witnesses();
    let disabled_vk = keygen_vk(&params, &disabled_keygen).expect("disabled keygen_vk");
    let disabled_pk =
        keygen_pk(&params, disabled_vk.clone(), &disabled_keygen).expect("disabled keygen_pk");
    let disabled_mock_satisfied = mock_satisfied(&disabled_circuit, &invalid_instance, k);
    let disabled_proof_verified = match prove(
        &params,
        &disabled_pk,
        &disabled_circuit,
        &invalid_instance,
        0x41,
    ) {
        Ok(proof) => verify(&params, &disabled_vk, &proof, &invalid_instance),
        Err(_) => false,
    };
    if !disabled_mock_satisfied {
        failures.push(
            "control circuit with the lookup selector disabled rejected the invalid value"
                .to_string(),
        );
    }
    if !disabled_proof_verified {
        failures.push(
            "control circuit with the lookup selector disabled did not verify the invalid value"
                .to_string(),
        );
    }

    // ---- report ---------------------------------------------------------
    let table_json = TABLE
        .iter()
        .map(|entry| entry.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let accepted_json = accepted
        .iter()
        .map(|case| {
            format!(
                "{{\"value\":{},\"mock_satisfied\":{},\"proof_verified\":{},\"proof_bytes\":{}}}",
                case.value, case.mock_satisfied, case.proof_verified, case.proof_bytes
            )
        })
        .collect::<Vec<_>>()
        .join(",");

    println!("{{");
    println!("  \"schema\": \"branch88/halo2-lookup-probe-v1\",");
    println!("  \"target\": \"{TARGET}\",");
    println!("  \"pcs\": \"ipa\",");
    println!("  \"curve\": \"bn254\",");
    println!("  \"transcript\": \"blake2b\",");
    println!("  \"table\": [{table_json}],");
    println!("  \"table_size\": {},", TABLE.len());
    println!("  \"k\": {k},");
    println!("  \"n\": {n},");
    println!("  \"usable_rows\": {usable_rows},");
    println!("  \"minimum_k\": {min_k},");
    println!("  \"minimum_k_mock_satisfied\": {min_k_mock_satisfied},");
    println!("  \"blinding_factors\": {blinding},");
    println!("  \"active_rows\": {ACTIVE_ROWS},");
    println!("  \"advice_columns\": {},", cs.num_advice_columns());
    println!("  \"fixed_columns\": {},", cs.num_fixed_columns());
    println!("  \"instance_columns\": {},", cs.num_instance_columns());
    println!("  \"selectors\": {},", cs.num_selectors());
    println!("  \"lookup_arguments\": {},", cs.lookups().len());
    println!("  \"gate_degree\": {},", cs.degree());
    println!("  \"without_witnesses_keygen\": true,");
    println!("  \"vk_independent_of_witness\": {vk_independent_of_witness},");
    println!(
        "  \"vk_fixed_commitments\": {},",
        vk.fixed_commitments().len()
    );
    println!("  \"vk_bytes\": {},", vk_bytes.len());
    println!("  \"pk_bytes\": {},", pk_bytes.len());
    println!("  \"keygen_ms\": {keygen_ms:.3},");
    println!("  \"timed_value\": 2,");
    println!("  \"prove_ms\": {prove_ms:.3},");
    println!("  \"verify_ms\": {verify_ms:.3},");
    println!("  \"accepted\": [{accepted_json}],");
    let invalid_mock_rejected = !invalid_mock_satisfied;
    println!(
        "  \"invalid\": {{\"value\":{invalid_value},\"mock_rejected\":{invalid_mock_rejected},\"proof_generated\":{invalid_proof_generated},\"proof_rejected\":{invalid_proof_rejected},\"proof_bytes\":{invalid_proof_bytes}}},"
    );
    println!("  \"wrong_instance_rejected\": {wrong_instance_rejected},");
    println!("  \"tampered_proof_rejected\": {tampered_proof_rejected},");
    println!(
        "  \"disabled_selector_control\": {{\"value\":{invalid_value},\"mock_accepted\":{disabled_mock_satisfied},\"proof_verified\":{disabled_proof_verified},\"test_only\":true}},"
    );
    println!("  \"test_only_rng\": \"StdRng fixed seed (not production)\"");
    println!("}}");

    if failures.is_empty() {
        eprintln!("halo2 lookup probe: ok");
    } else {
        eprintln!("halo2 lookup probe failures:");
        for failure in &failures {
            eprintln!("  - {failure}");
        }
        std::process::exit(1);
    }
}
