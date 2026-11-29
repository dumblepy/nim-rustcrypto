//! Native Halo2 IPA / BN254 comparison of the 17-column Poseidon2 gate and the
//! packed (two partial rounds per row) variant.
//!
//! The example measures, with the same statement and security settings:
//!
//! - sponge hashes for arity 3 and arity 12,
//! - two independent depth-32 binary Merkle paths (an example-local circuit
//!   built only from the public `Poseidon2Chip` / `Poseidon2PackedChip` and
//!   `GadgetConfig` APIs).
//!
//! For every case it records the row count, minimum `k`, advice/selector
//! counts, gate degree, VK/PK/proof sizes and keygen/prove/verify wall time.
//! The default circuit and fixtures are not changed: this example instantiates
//! the packed variant explicitly.
//!
//! ```text
//! cargo run --locked --release --example poseidon2_packed_ipa
//! ```
//!
//! The proving RNG uses a fixed test-only seed. Production proving uses
//! `OsRng`.

use halo2_axiom::SerdeFormat;
use halo2_axiom::circuit::{Cell, Layouter, Region, SimpleFloorPlanner, Value};
use halo2_axiom::halo2curves::bn256::{Fr, G1Affine};
use halo2_axiom::halo2curves::ff::PrimeField as _;
use halo2_axiom::plonk::{
    Circuit, ConstraintSystem, Error, ProvingKey, VerifyingKey, create_proof, keygen_pk, keygen_vk,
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
use rand::SeedableRng;
use rand::rngs::StdRng;
use rust_crypto_ffi::poseidon2_chip::{GadgetConfig, GadgetValue, merkle_root};
use rust_crypto_ffi::poseidon2_halo2::{
    Poseidon2Chip, Poseidon2Halo2Config, Poseidon2HashCircuit, Poseidon2Input, Poseidon2PackedChip,
    Poseidon2PackedHalo2Config, Poseidon2PackedHashCircuit, hash_circuit_rows, hash_output,
    hash_public_inputs, packed_hash_circuit_rows,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

const MERKLE_DEPTH: usize = 32;

// ---------------------------------------------------------------------------
// Small abstraction over the two chips (example-local only)
// ---------------------------------------------------------------------------

trait HashChipBackend {
    fn hash_circuit(
        &self,
        region: &mut Region<'_, Fr>,
        base: usize,
        inputs: &[Poseidon2Input],
    ) -> Result<[Cell; 4], Error>;
}

impl HashChipBackend for Poseidon2Chip {
    fn hash_circuit(
        &self,
        region: &mut Region<'_, Fr>,
        base: usize,
        inputs: &[Poseidon2Input],
    ) -> Result<[Cell; 4], Error> {
        self.hash(region, base, inputs)
    }
}

impl HashChipBackend for Poseidon2PackedChip {
    fn hash_circuit(
        &self,
        region: &mut Region<'_, Fr>,
        base: usize,
        inputs: &[Poseidon2Input],
    ) -> Result<[Cell; 4], Error> {
        self.hash(region, base, inputs)
    }
}

#[allow(clippy::too_many_arguments)]
fn assign_merkle_path<const DEPTH: usize, C: HashChipBackend>(
    region: &mut Region<'_, Fr>,
    chip: &C,
    gadgets: &GadgetConfig,
    hash_base: usize,
    gadget_base: usize,
    hash_rows: usize,
    leaf: Value<Fr>,
    siblings: &[Value<Fr>; DEPTH],
    directions: &[Value<Fr>; DEPTH],
) -> Result<Cell, Error> {
    let mut current = gadgets.assign_value(region, gadget_base + 4 * DEPTH, leaf)?;

    for level in 0..DEPTH {
        let row = gadget_base + 4 * level;
        let sibling = gadgets.assign_value(region, row + 3, siblings[level])?;
        let direction = gadgets.assign_boolean(region, row, directions[level])?;
        let left = gadgets.select(region, row + 1, direction, sibling, current)?;
        let right = gadgets.select(region, row + 2, direction, current, sibling)?;

        let digest = chip.hash_circuit(
            region,
            hash_base + level * hash_rows,
            &[
                Poseidon2Input {
                    cell: left.cell,
                    value: left.value,
                },
                Poseidon2Input {
                    cell: right.cell,
                    value: right.value,
                },
            ],
        )?;

        let digest_value = left
            .value
            .zip(right.value)
            .map(|(left, right)| hash_output(&[left, right]));
        current = GadgetValue {
            cell: digest[0],
            value: digest_value,
        };
    }

    Ok(current.cell)
}

fn merkle_inputs() -> ([Fr; 2], [[Fr; MERKLE_DEPTH]; 2], [[Fr; MERKLE_DEPTH]; 2]) {
    let leaves = [Fr::from(11u64), Fr::from(22u64)];
    let mut siblings = [[Fr::from(0u64); MERKLE_DEPTH]; 2];
    let mut directions = [[Fr::from(0u64); MERKLE_DEPTH]; 2];
    for path in 0..2 {
        for level in 0..MERKLE_DEPTH {
            siblings[path][level] = Fr::from(1000u64 + 100 * path as u64 + level as u64);
            let bit = if (level + path) % 2 == 0 { 0 } else { 1 };
            directions[path][level] = Fr::from(bit as u64);
        }
    }
    (leaves, siblings, directions)
}

// ---------------------------------------------------------------------------
// Default 17-column two-path Merkle circuit
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct DefaultTwoPathMerkleCircuit<const DEPTH: usize> {
    leaves: [Value<Fr>; 2],
    siblings: [[Value<Fr>; DEPTH]; 2],
    directions: [[Value<Fr>; DEPTH]; 2],
}

impl<const DEPTH: usize> DefaultTwoPathMerkleCircuit<DEPTH> {
    fn new(leaves: [Fr; 2], siblings: [[Fr; DEPTH]; 2], directions: [[Fr; DEPTH]; 2]) -> Self {
        Self {
            leaves: leaves.map(Value::known),
            siblings: siblings.map(|path| path.map(Value::known)),
            directions: directions.map(|path| path.map(Value::known)),
        }
    }
}

impl<const DEPTH: usize> Default for DefaultTwoPathMerkleCircuit<DEPTH> {
    fn default() -> Self {
        Self {
            leaves: [Value::unknown(); 2],
            siblings: [[Value::unknown(); DEPTH]; 2],
            directions: [[Value::unknown(); DEPTH]; 2],
        }
    }
}

#[derive(Clone, Debug)]
struct DefaultMerkleConfig {
    poseidon2: Poseidon2Halo2Config,
    gadgets: GadgetConfig,
}

impl<const DEPTH: usize> Circuit<Fr> for DefaultTwoPathMerkleCircuit<DEPTH> {
    type Config = DefaultMerkleConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        DefaultMerkleConfig {
            poseidon2: Poseidon2Chip::configure(meta),
            gadgets: GadgetConfig::configure(meta),
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        let chip = Poseidon2Chip::new(config.poseidon2.clone());
        let (root_a, root_b) = layouter.assign_region(
            || "default two-path poseidon2 merkle",
            |mut region| {
                let span = DEPTH * hash_circuit_rows(2);
                let root_a = assign_merkle_path::<DEPTH, _>(
                    &mut region,
                    &chip,
                    &config.gadgets,
                    0,
                    0,
                    hash_circuit_rows(2),
                    self.leaves[0],
                    &self.siblings[0],
                    &self.directions[0],
                )?;
                let root_b = assign_merkle_path::<DEPTH, _>(
                    &mut region,
                    &chip,
                    &config.gadgets,
                    span,
                    span,
                    hash_circuit_rows(2),
                    self.leaves[1],
                    &self.siblings[1],
                    &self.directions[1],
                )?;
                Ok((root_a, root_b))
            },
        )?;

        layouter.constrain_instance(root_a, config.poseidon2.instance_column(), 0);
        layouter.constrain_instance(root_b, config.poseidon2.instance_column(), 1);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Packed two-path Merkle circuit
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PackedTwoPathMerkleCircuit<const DEPTH: usize> {
    leaves: [Value<Fr>; 2],
    siblings: [[Value<Fr>; DEPTH]; 2],
    directions: [[Value<Fr>; DEPTH]; 2],
}

impl<const DEPTH: usize> PackedTwoPathMerkleCircuit<DEPTH> {
    fn new(leaves: [Fr; 2], siblings: [[Fr; DEPTH]; 2], directions: [[Fr; DEPTH]; 2]) -> Self {
        Self {
            leaves: leaves.map(Value::known),
            siblings: siblings.map(|path| path.map(Value::known)),
            directions: directions.map(|path| path.map(Value::known)),
        }
    }
}

impl<const DEPTH: usize> Default for PackedTwoPathMerkleCircuit<DEPTH> {
    fn default() -> Self {
        Self {
            leaves: [Value::unknown(); 2],
            siblings: [[Value::unknown(); DEPTH]; 2],
            directions: [[Value::unknown(); DEPTH]; 2],
        }
    }
}

#[derive(Clone, Debug)]
struct PackedMerkleConfig {
    poseidon2: Poseidon2PackedHalo2Config,
    gadgets: GadgetConfig,
}

impl<const DEPTH: usize> Circuit<Fr> for PackedTwoPathMerkleCircuit<DEPTH> {
    type Config = PackedMerkleConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        PackedMerkleConfig {
            poseidon2: Poseidon2PackedChip::configure(meta),
            gadgets: GadgetConfig::configure(meta),
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        let chip = Poseidon2PackedChip::new(config.poseidon2.clone());
        let (root_a, root_b) = layouter.assign_region(
            || "packed two-path poseidon2 merkle",
            |mut region| {
                let span = DEPTH * packed_hash_circuit_rows(2);
                let root_a = assign_merkle_path::<DEPTH, _>(
                    &mut region,
                    &chip,
                    &config.gadgets,
                    0,
                    0,
                    packed_hash_circuit_rows(2),
                    self.leaves[0],
                    &self.siblings[0],
                    &self.directions[0],
                )?;
                let root_b = assign_merkle_path::<DEPTH, _>(
                    &mut region,
                    &chip,
                    &config.gadgets,
                    span,
                    span,
                    packed_hash_circuit_rows(2),
                    self.leaves[1],
                    &self.siblings[1],
                    &self.directions[1],
                )?;
                Ok((root_a, root_b))
            },
        )?;

        layouter.constrain_instance(root_a, config.poseidon2.instance_column(), 0);
        layouter.constrain_instance(root_b, config.poseidon2.instance_column(), 1);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

fn minimum_k<C: Circuit<Fr>>(rows: usize, instance_rows: usize) -> u32 {
    let mut cs = ConstraintSystem::<Fr>::default();
    let _ = C::configure(&mut cs);
    let mut k = 1u32;
    loop {
        let n = 1usize << k;
        if n >= cs.minimum_rows() && rows.max(instance_rows) <= n - (cs.blinding_factors() + 1) {
            return k;
        }
        k += 1;
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn fr_hex_be(value: Fr) -> String {
    let mut le = value.to_repr().as_ref().to_vec();
    le.reverse();
    hex(&le)
}

fn verify_bytes(
    params: &ParamsIPA<G1Affine>,
    vk: &VerifyingKey<G1Affine>,
    proof: &[u8],
    instance: &[Fr],
) -> bool {
    let inner = || {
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
    };
    matches!(catch_unwind(AssertUnwindSafe(inner)), Ok(true))
}

struct Measurement {
    label: &'static str,
    rows: usize,
    instance_rows: usize,
    minimum_k: u32,
    advice: usize,
    fixed: usize,
    selectors: usize,
    degree: usize,
    blinding: usize,
    vk_bytes: usize,
    pk_bytes: usize,
    proof_bytes: usize,
    keygen_ms: f64,
    prove_ms: f64,
    verify_ms: f64,
    proof_verified: bool,
    wrong_instance_rejected: bool,
    tampered_proof_rejected: bool,
    digest: Option<Fr>,
}

fn measure<C: Circuit<Fr, Params = ()>>(
    label: &'static str,
    circuit: C,
    instance: Vec<Fr>,
    rows: usize,
) -> Measurement {
    let mut cs = ConstraintSystem::<Fr>::default();
    let _ = C::configure(&mut cs);
    let k = minimum_k::<C>(rows, instance.len());

    let keygen_start = Instant::now();
    let params = ParamsIPA::<G1Affine>::new(k);
    let keygen_circuit = circuit.without_witnesses();
    let vk = keygen_vk(&params, &keygen_circuit).expect("keygen_vk");
    let pk = keygen_pk(&params, vk.clone(), &keygen_circuit).expect("keygen_pk");
    let keygen_ms = keygen_start.elapsed().as_secs_f64() * 1000.0;

    let mut vk_bytes = Vec::new();
    vk.write(&mut vk_bytes, SerdeFormat::Processed)
        .expect("serialize vk");
    let mut pk_bytes = Vec::new();
    pk.write(&mut pk_bytes, SerdeFormat::Processed)
        .expect("serialize pk");

    let mut rng = StdRng::from_seed([42u8; 32]);
    let instance_columns: [&[Fr]; 1] = [&instance];
    let instances: [&[&[Fr]]; 1] = [&instance_columns];
    let prove_start = Instant::now();
    let mut transcript =
        Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(Vec::new());
    create_proof::<IPACommitmentScheme<G1Affine>, ProverIPA<_>, _, _, _, _>(
        &params,
        &pk,
        &[circuit],
        &instances,
        &mut rng,
        &mut transcript,
    )
    .expect("create_proof");
    let proof = transcript.finalize();
    let prove_ms = prove_start.elapsed().as_secs_f64() * 1000.0;

    let verify_start = Instant::now();
    let proof_verified = verify_bytes(&params, &vk, &proof, &instance);
    let verify_ms = verify_start.elapsed().as_secs_f64() * 1000.0;

    let mut wrong_instance = instance.clone();
    if let Some(first) = wrong_instance.first_mut() {
        *first += Fr::from(1u64);
    }
    let wrong_instance_rejected = !verify_bytes(&params, &vk, &proof, &wrong_instance);

    let mut tampered_proof = proof.clone();
    if let Some(last) = tampered_proof.last_mut() {
        *last ^= 0x01;
    }
    let tampered_proof_rejected = !verify_bytes(&params, &vk, &tampered_proof, &instance);

    // PK round-trip through the same processed codec the C ABI uses.
    let mut cursor = pk_bytes.as_slice();
    let _pk = ProvingKey::<G1Affine>::read::<_, C>(&mut cursor, SerdeFormat::Processed, ())
        .expect("pk round-trip");
    assert!(cursor.is_empty(), "pk trailing bytes");

    Measurement {
        label,
        rows,
        instance_rows: instance.len(),
        minimum_k: k,
        advice: cs.num_advice_columns(),
        fixed: cs.num_fixed_columns(),
        selectors: cs.num_selectors(),
        degree: cs.degree(),
        blinding: cs.blinding_factors(),
        vk_bytes: vk_bytes.len(),
        pk_bytes: pk_bytes.len(),
        proof_bytes: proof.len(),
        keygen_ms,
        prove_ms,
        verify_ms,
        proof_verified,
        wrong_instance_rejected,
        tampered_proof_rejected,
        digest: instance.first().copied(),
    }
}

fn print_measurement(measurement: &Measurement, first: bool) {
    if !first {
        println!(",");
    }
    println!("  {{");
    println!("    \"label\": \"{}\",", measurement.label);
    println!("    \"rows\": {},", measurement.rows);
    println!("    \"instance_rows\": {},", measurement.instance_rows);
    println!("    \"minimum_k\": {},", measurement.minimum_k);
    println!("    \"advice_columns\": {},", measurement.advice);
    println!("    \"fixed_columns\": {},", measurement.fixed);
    println!("    \"selectors\": {},", measurement.selectors);
    println!("    \"gate_degree\": {},", measurement.degree);
    println!("    \"blinding\": {},", measurement.blinding);
    println!("    \"vk_bytes\": {},", measurement.vk_bytes);
    println!("    \"pk_bytes\": {},", measurement.pk_bytes);
    println!("    \"proof_bytes\": {},", measurement.proof_bytes);
    println!("    \"keygen_ms\": {:.3},", measurement.keygen_ms);
    println!("    \"prove_ms\": {:.3},", measurement.prove_ms);
    println!("    \"verify_ms\": {:.3},", measurement.verify_ms);
    println!("    \"proof_verified\": {},", measurement.proof_verified);
    println!(
        "    \"wrong_instance_rejected\": {},",
        measurement.wrong_instance_rejected
    );
    println!(
        "    \"tampered_proof_rejected\": {}{}",
        measurement.tampered_proof_rejected,
        if measurement.digest.is_some() {
            ","
        } else {
            ""
        }
    );
    if let Some(digest) = measurement.digest {
        println!("    \"digest\": \"{}\"", fr_hex_be(digest));
    }
    println!("  }}");
}

fn main() {
    let hash3: Vec<Fr> = (1..=3u64).map(Fr::from).collect();
    let hash12: Vec<Fr> = (1..=12u64).map(Fr::from).collect();
    let (leaves, siblings, directions) = merkle_inputs();
    let roots = [
        merkle_root(leaves[0], &siblings[0], &directions[0]).expect("boolean directions"),
        merkle_root(leaves[1], &siblings[1], &directions[1]).expect("boolean directions"),
    ];

    let default_two_path_rows = 2 * MERKLE_DEPTH * hash_circuit_rows(2);
    let packed_two_path_rows = 2 * MERKLE_DEPTH * packed_hash_circuit_rows(2);

    let measurements = vec![
        measure(
            "default_hash3",
            Poseidon2HashCircuit::new(&hash3),
            hash_public_inputs(&hash3),
            hash_circuit_rows(3),
        ),
        measure(
            "packed_hash3",
            Poseidon2PackedHashCircuit::new(&hash3),
            hash_public_inputs(&hash3),
            packed_hash_circuit_rows(3),
        ),
        measure(
            "default_hash12",
            Poseidon2HashCircuit::new(&hash12),
            hash_public_inputs(&hash12),
            hash_circuit_rows(12),
        ),
        measure(
            "packed_hash12",
            Poseidon2PackedHashCircuit::new(&hash12),
            hash_public_inputs(&hash12),
            packed_hash_circuit_rows(12),
        ),
        measure(
            "default_two_path_depth32",
            DefaultTwoPathMerkleCircuit::<MERKLE_DEPTH>::new(leaves, siblings, directions),
            roots.to_vec(),
            default_two_path_rows,
        ),
        measure(
            "packed_two_path_depth32",
            PackedTwoPathMerkleCircuit::<MERKLE_DEPTH>::new(leaves, siblings, directions),
            roots.to_vec(),
            packed_two_path_rows,
        ),
    ];

    let default_hash3_k = measurements
        .iter()
        .find(|m| m.label == "default_hash3")
        .map(|m| m.minimum_k);
    let packed_hash3_k = measurements
        .iter()
        .find(|m| m.label == "packed_hash3")
        .map(|m| m.minimum_k);
    let default_hash12_k = measurements
        .iter()
        .find(|m| m.label == "default_hash12")
        .map(|m| m.minimum_k);
    let packed_hash12_k = measurements
        .iter()
        .find(|m| m.label == "packed_hash12")
        .map(|m| m.minimum_k);
    let default_two_path_k = measurements
        .iter()
        .find(|m| m.label == "default_two_path_depth32")
        .map(|m| m.minimum_k);
    let packed_two_path_k = measurements
        .iter()
        .find(|m| m.label == "packed_two_path_depth32")
        .map(|m| m.minimum_k);

    println!("{{");
    println!("  \"measurements\": [");
    for (index, measurement) in measurements.iter().enumerate() {
        print_measurement(measurement, index == 0);
    }
    let opt = |value: Option<u32>| match value {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    };
    println!("  ],");
    println!("  \"default_hash3_k\": {},", opt(default_hash3_k));
    println!("  \"packed_hash3_k\": {},", opt(packed_hash3_k));
    println!("  \"default_hash12_k\": {},", opt(default_hash12_k));
    println!("  \"packed_hash12_k\": {},", opt(packed_hash12_k));
    println!("  \"default_two_path_k\": {},", opt(default_two_path_k));
    println!("  \"packed_two_path_k\": {},", opt(packed_two_path_k));
    println!(
        "  \"two_path_k_improved\": {}",
        matches!(
            (default_two_path_k, packed_two_path_k),
            (Some(default), Some(packed)) if packed < default
        )
    );
    println!("}}");
}
