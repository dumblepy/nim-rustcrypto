//! Application-independent Halo2 IPA / BN254 scaling and composite-circuit
//! benchmark for branch 88.
//!
//! This example measures, on the native release build only:
//!
//! - the optimized Poseidon2 sponge hash circuit ([`Poseidon2HashCircuit`])
//!   for arity 3 and arity 12 at every allowed `k`,
//! - an example-local [`RepeatedHashCircuit`] that chains `N` independent
//!   `Poseidon2Chip::hash` calls in one region (explicit `hash_circuit_rows`
//!   offsets) so the assigned rows actually scale with `k` (capped, see
//!   [`REPEATED_MAX_ROWS`]),
//! - the composite sample circuits [`Poseidon2U128ExampleCircuit`] and
//!   [`Poseidon2MerkleCircuit<32>`] from the library,
//! - two example-local composites built only on the public `Poseidon2Chip` /
//!   `GadgetConfig` APIs: [`TwoPathMerkleCircuit<32>`] (two independent depth-32
//!   binary Merkle paths in one circuit) and [`SecretChainedHashCircuit`]
//!   (`h1 = Poseidon2(preimage)`, `h2 = Poseidon2(h1 || tail)` with private
//!   inputs).
//!
//! Nothing here is an asset/ledger statement. The circuits are synthetic and
//! application-independent. The proving RNG uses fixed test-only seeds; the
//! production C ABI / prover still uses `OsRng`. No host-computed digest is
//! used as a witness shortcut: `hash_output` is only used to compute the public
//! instance values and the expected witness value that the chip itself
//! constrains.
//!
//! Usage:
//!
//! ```text
//! cargo run --locked --release --example halo2_ipa_scaling_bench
//! ```
//!
//! JSON goes to stdout (one object), the human-readable table to stderr.

use halo2_axiom::SerdeFormat;
use halo2_axiom::circuit::{Cell, Layouter, Region, SimpleFloorPlanner, Value};
use halo2_axiom::dev::MockProver;
use halo2_axiom::halo2curves::bn256::{Fr, G1Affine};
use halo2_axiom::halo2curves::ff::PrimeField as _;
use halo2_axiom::plonk::{
    Circuit, ConstraintSystem, Error, create_proof, keygen_pk, keygen_vk, verify_proof,
};
use halo2_axiom::poly::VerificationStrategy;
use halo2_axiom::poly::commitment::{Params, ParamsProver};
use halo2_axiom::poly::ipa::commitment::{IPACommitmentScheme, ParamsIPA};
use halo2_axiom::poly::ipa::multiopen::{ProverIPA, VerifierIPA};
use halo2_axiom::poly::ipa::strategy::SingleStrategy;
use halo2_axiom::transcript::{
    Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use rust_crypto_ffi::poseidon2_chip::{
    GadgetConfig, GadgetValue, Poseidon2MerkleCircuit, Poseidon2U128ExampleCircuit, merkle_root,
};
use rust_crypto_ffi::poseidon2_halo2::{
    Poseidon2Chip, Poseidon2Halo2Config, Poseidon2HashCircuit, Poseidon2Input, hash_circuit_rows,
    hash_output, hash_public_inputs,
};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

/// Upper bound for the example-local repeated-hash circuit.
///
/// The circuits for `k >= 13` could otherwise grow to `~2^k` rows (the k=15
/// domain is 32768 rows). We cap the assigned rows and document the cap in the
/// JSON (`repeated_max_rows`) and in `docs/engineering/halo2-ipa-performance.md`; at least one
/// k=15 case is still measured on this bounded circuit.
const REPEATED_MAX_ROWS: usize = 8_192;

/// Rows assigned by the library u128 example (last row is the equality gadget
/// at offset 417).
const U128_EXAMPLE_ROWS: usize = 418;

/// Merkle depth used by both the library and the example-local path circuits.
const MERKLE_DEPTH: usize = 32;

/// Rows assigned by a depth-32 Merkle circuit: 32 hash blocks plus the gadget
/// rows (`4 * depth + 4`), as in `poseidon2_chip::tests::merkle_rows`.
fn merkle_rows(depth: usize) -> usize {
    depth * hash_circuit_rows(2) + 4 * depth + 4
}

/// Rows assigned by the example-local two-path Merkle circuit. Both paths use
/// disjoint hash and gadget base offsets, so the second path starts at one full
/// single-path hash span.
fn two_path_merkle_rows(depth: usize) -> usize {
    2 * depth * hash_circuit_rows(2)
}

// ---------------------------------------------------------------------------
// Example-local circuits (no library/module changes)
// ---------------------------------------------------------------------------

/// `N` independent Poseidon2 sponge hashes in one region.
///
/// Each hash is placed at `base += hash_circuit_rows(len)`, so blocks never
/// overlap and the final digest of every hash is exposed to the instance
/// column in order.
#[derive(Clone, Debug)]
struct RepeatedHashCircuit {
    hashes: Vec<Vec<Fr>>,
    with_witness: bool,
}

impl RepeatedHashCircuit {
    fn new(hashes: Vec<Vec<Fr>>) -> Self {
        Self {
            hashes,
            with_witness: true,
        }
    }

    fn rows(&self) -> usize {
        self.hashes
            .iter()
            .map(|values| hash_circuit_rows(values.len()))
            .sum()
    }
}

#[derive(Clone, Debug)]
struct RepeatedHashConfig {
    poseidon2: Poseidon2Halo2Config,
    gadgets: GadgetConfig,
}

impl Circuit<Fr> for RepeatedHashCircuit {
    type Config = RepeatedHashConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self {
            hashes: self.hashes.clone(),
            with_witness: false,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let poseidon2 = Poseidon2Chip::configure(meta);
        let gadgets = GadgetConfig::configure(meta);
        RepeatedHashConfig { poseidon2, gadgets }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        let chip = Poseidon2Chip::new(config.poseidon2.clone());
        let gadgets = &config.gadgets;
        let hashes = &self.hashes;
        let with_witness = self.with_witness;

        let digests = layouter.assign_region(
            || "repeated poseidon2 chip",
            |mut region| {
                let mut digests = Vec::with_capacity(hashes.len());
                let mut base = 0usize;
                for values in hashes {
                    let mut inputs = Vec::with_capacity(values.len());
                    for (index, value) in values.iter().enumerate() {
                        let assigned = if with_witness {
                            Value::known(*value)
                        } else {
                            Value::unknown()
                        };
                        let cell = gadgets
                            .assign_value(&mut region, base + index, assigned)?
                            .cell;
                        inputs.push(Poseidon2Input {
                            cell,
                            value: assigned,
                        });
                    }
                    digests.push(chip.hash(&mut region, base, &inputs)?);
                    base += hash_circuit_rows(values.len());
                }
                Ok(digests)
            },
        )?;

        for (index, digest) in digests.iter().enumerate() {
            layouter.constrain_instance(digest[0], config.poseidon2.instance_column(), index);
        }
        Ok(())
    }
}

/// Two independent depth-`DEPTH` binary Merkle paths in one circuit.
///
/// The leaves, siblings and direction bits are private; both roots are exposed
/// to the instance column. Path A uses hash/gadget base 0; path B uses
/// `DEPTH * hash_circuit_rows(2)` as its hash base and the same value as its
/// gadget base, so no two assignments collide in any column and the layout is
/// witness-independent.
#[derive(Clone, Debug)]
struct TwoPathMerkleCircuit<const DEPTH: usize> {
    leaves: [Value<Fr>; 2],
    siblings: [[Value<Fr>; DEPTH]; 2],
    directions: [[Value<Fr>; DEPTH]; 2],
}

impl<const DEPTH: usize> TwoPathMerkleCircuit<DEPTH> {
    fn new(leaves: [Fr; 2], siblings: [[Fr; DEPTH]; 2], directions: [[Fr; DEPTH]; 2]) -> Self {
        Self {
            leaves: leaves.map(Value::known),
            siblings: siblings.map(|path| path.map(Value::known)),
            directions: directions.map(|path| path.map(Value::known)),
        }
    }
}

impl<const DEPTH: usize> Default for TwoPathMerkleCircuit<DEPTH> {
    fn default() -> Self {
        Self {
            leaves: [Value::unknown(); 2],
            siblings: [[Value::unknown(); DEPTH]; 2],
            directions: [[Value::unknown(); DEPTH]; 2],
        }
    }
}

#[derive(Clone, Debug)]
struct TwoPathConfig {
    poseidon2: Poseidon2Halo2Config,
    gadgets: GadgetConfig,
}

#[allow(clippy::too_many_arguments)]
fn assign_merkle_path<const DEPTH: usize>(
    region: &mut Region<'_, Fr>,
    chip: &Poseidon2Chip,
    gadgets: &GadgetConfig,
    hash_base: usize,
    gadget_base: usize,
    leaf: Value<Fr>,
    siblings: &[Value<Fr>; DEPTH],
    directions: &[Value<Fr>; DEPTH],
) -> Result<Cell, Error> {
    // The leaf is placed after the per-level gadget rows, exactly like the
    // library Merkle circuit.
    let mut current = gadgets.assign_value(region, gadget_base + 4 * DEPTH, leaf)?;

    for level in 0..DEPTH {
        let row = gadget_base + 4 * level;
        let sibling = gadgets.assign_value(region, row + 3, siblings[level])?;
        let direction = gadgets.assign_boolean(region, row, directions[level])?;
        let left = gadgets.select(region, row + 1, direction, sibling, current)?;
        let right = gadgets.select(region, row + 2, direction, current, sibling)?;

        let digest = chip.hash(
            region,
            hash_base + level * hash_circuit_rows(2),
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

        // This is the witness value of the chip's own constrained output cell,
        // not a shortcut around the gate.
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

impl<const DEPTH: usize> Circuit<Fr> for TwoPathMerkleCircuit<DEPTH> {
    type Config = TwoPathConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let poseidon2 = Poseidon2Chip::configure(meta);
        let gadgets = GadgetConfig::configure(meta);
        TwoPathConfig { poseidon2, gadgets }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        let chip = Poseidon2Chip::new(config.poseidon2.clone());
        let gadgets = &config.gadgets;
        let leaves = self.leaves;
        let siblings = self.siblings;
        let directions = self.directions;

        let (root_a, root_b) = layouter.assign_region(
            || "two-path poseidon2 merkle",
            |mut region| {
                let span = DEPTH * hash_circuit_rows(2);
                let root_a = assign_merkle_path::<DEPTH>(
                    &mut region,
                    &chip,
                    gadgets,
                    0,
                    0,
                    leaves[0],
                    &siblings[0],
                    &directions[0],
                )?;
                let root_b = assign_merkle_path::<DEPTH>(
                    &mut region,
                    &chip,
                    gadgets,
                    span,
                    span,
                    leaves[1],
                    &siblings[1],
                    &directions[1],
                )?;
                Ok((root_a, root_b))
            },
        )?;

        layouter.constrain_instance(root_a, config.poseidon2.instance_column(), 0);
        layouter.constrain_instance(root_b, config.poseidon2.instance_column(), 1);
        Ok(())
    }
}

/// `h1 = Poseidon2(preimage)`, `h2 = Poseidon2(h1 || tail)` with private inputs.
///
/// The instance column is `[h2, h1]`. Only digest cells are published; the
/// preimage and tail cells live in the chip's `raw` advice column.
#[derive(Clone, Debug)]
struct SecretChainedHashCircuit {
    preimage: Vec<Fr>,
    tail: Vec<Fr>,
    with_witness: bool,
}

impl SecretChainedHashCircuit {
    fn new(preimage: Vec<Fr>, tail: Vec<Fr>) -> Self {
        Self {
            preimage,
            tail,
            with_witness: true,
        }
    }

    fn rows(&self) -> usize {
        hash_circuit_rows(self.preimage.len()) + hash_circuit_rows(1 + self.tail.len())
    }
}

#[derive(Clone, Debug)]
struct SecretChainedHashConfig {
    poseidon2: Poseidon2Halo2Config,
    gadgets: GadgetConfig,
}

impl Circuit<Fr> for SecretChainedHashCircuit {
    type Config = SecretChainedHashConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self {
            preimage: self.preimage.clone(),
            tail: self.tail.clone(),
            with_witness: false,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let poseidon2 = Poseidon2Chip::configure(meta);
        let gadgets = GadgetConfig::configure(meta);
        SecretChainedHashConfig { poseidon2, gadgets }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        let chip = Poseidon2Chip::new(config.poseidon2.clone());
        let gadgets = &config.gadgets;
        let preimage = &self.preimage;
        let tail = &self.tail;
        let with_witness = self.with_witness;

        let (h1_cell, h2_cell) = layouter.assign_region(
            || "secret chained poseidon2",
            |mut region| {
                let mut first_inputs = Vec::with_capacity(preimage.len());
                for (index, value) in preimage.iter().enumerate() {
                    let assigned = if with_witness {
                        Value::known(*value)
                    } else {
                        Value::unknown()
                    };
                    let cell = gadgets.assign_value(&mut region, index, assigned)?.cell;
                    first_inputs.push(Poseidon2Input {
                        cell,
                        value: assigned,
                    });
                }
                let h1 = chip.hash(&mut region, 0, &first_inputs)?;

                let base = hash_circuit_rows(preimage.len());
                let h1_value = first_inputs
                    .iter()
                    .map(|input| input.value)
                    .collect::<Value<Vec<Fr>>>()
                    .map(|values| hash_output(&values));
                let mut chained_inputs = Vec::with_capacity(1 + tail.len());
                chained_inputs.push(Poseidon2Input {
                    cell: h1[0],
                    value: h1_value,
                });
                for (index, value) in tail.iter().enumerate() {
                    let assigned = if with_witness {
                        Value::known(*value)
                    } else {
                        Value::unknown()
                    };
                    let cell = gadgets
                        .assign_value(&mut region, base + index, assigned)?
                        .cell;
                    chained_inputs.push(Poseidon2Input {
                        cell,
                        value: assigned,
                    });
                }
                let h2 = chip.hash(&mut region, base, &chained_inputs)?;
                Ok((h1[0], h2[0]))
            },
        )?;

        layouter.constrain_instance(h2_cell, config.poseidon2.instance_column(), 0);
        layouter.constrain_instance(h1_cell, config.poseidon2.instance_column(), 1);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Params cache and measurement harness
// ---------------------------------------------------------------------------

fn params_for<'a>(
    cache: &'a mut BTreeMap<u32, (ParamsIPA<G1Affine>, f64)>,
    k: u32,
) -> (&'a ParamsIPA<G1Affine>, f64) {
    if !cache.contains_key(&k) {
        let start = Instant::now();
        let params = ParamsIPA::<G1Affine>::new(k);
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        cache.insert(k, (params, ms));
    }
    let entry = &cache[&k];
    (&entry.0, entry.1)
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
    vk: &halo2_axiom::plonk::VerifyingKey<G1Affine>,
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

struct BenchResult {
    category: &'static str,
    name: String,
    k: u32,
    rows: usize,
    n: u64,
    usable_rows: usize,
    blinding_factors: usize,
    advice_columns: usize,
    selectors: usize,
    gate_degree: usize,
    instance_values: Vec<String>,
    vk_bytes: usize,
    pk_bytes: usize,
    proof_bytes: usize,
    params_ms: f64,
    keygen_ms: f64,
    prove_ms: f64,
    verify_ms: f64,
    verified: bool,
    wrong_instance_rejected: bool,
    tampered_proof_rejected: bool,
    mock_prover_checked: bool,
    mock_prover_verified: bool,
}

#[allow(clippy::too_many_arguments)]
fn run_circuit<C: Circuit<Fr>>(
    category: &'static str,
    name: String,
    circuit: C,
    instance: Vec<Fr>,
    k: u32,
    rows: usize,
    mock_check: bool,
    params: &ParamsIPA<G1Affine>,
    params_ms: f64,
) -> BenchResult {
    let n = params.n();
    let empty = circuit.without_witnesses();

    let (blinding_factors, advice_columns, selectors, gate_degree) = {
        let mut cs = ConstraintSystem::<Fr>::default();
        let _ = C::configure(&mut cs);
        (
            cs.blinding_factors(),
            cs.num_advice_columns(),
            cs.num_selectors(),
            cs.degree(),
        )
    };
    let usable_rows = n as usize - (blinding_factors + 1);
    assert!(
        rows <= usable_rows,
        "{name}: assigned rows {rows} exceed usable rows {usable_rows} at k={k}"
    );

    let mock_prover_checked = mock_check;
    let mock_prover_verified = if mock_check {
        let mock = MockProver::run(k, &circuit, vec![instance.clone()])
            .expect("MockProver::run should accept the circuit shape");
        mock.verify().is_ok()
    } else {
        false
    };

    eprintln!("[{name} k={k} rows={rows}] keygen ...");
    let start = Instant::now();
    let vk = keygen_vk(params, &empty).expect("keygen_vk should succeed");
    let pk = keygen_pk(params, vk.clone(), &empty).expect("keygen_pk should succeed");
    let keygen_ms = start.elapsed().as_secs_f64() * 1000.0;

    let mut vk_bytes = Vec::new();
    vk.write(&mut vk_bytes, SerdeFormat::Processed)
        .expect("serialize vk");
    let mut pk_bytes = Vec::new();
    pk.write(&mut pk_bytes, SerdeFormat::Processed)
        .expect("serialize pk");

    let instance_columns: [&[Fr]; 1] = [&instance];
    let instances: [&[&[Fr]]; 1] = [&instance_columns];

    eprintln!("[{name} k={k} rows={rows}] prove ...");
    let mut rng = StdRng::from_seed([0x58u8; 32]);
    let mut transcript =
        Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(Vec::new());
    let start = Instant::now();
    create_proof::<IPACommitmentScheme<G1Affine>, ProverIPA<_>, _, _, _, _>(
        params,
        &pk,
        &[circuit],
        &instances,
        &mut rng,
        &mut transcript,
    )
    .expect("create_proof should succeed");
    let prove_ms = start.elapsed().as_secs_f64() * 1000.0;
    let proof = transcript.finalize();

    let start = Instant::now();
    let verified = verify_bytes(params, &vk, &proof, &instance);
    let verify_ms = start.elapsed().as_secs_f64() * 1000.0;

    let mut wrong_instance = instance.clone();
    wrong_instance[0] += Fr::from(1u64);
    let wrong_instance_rejected = !verify_bytes(params, &vk, &proof, &wrong_instance);

    let mut tampered_proof = proof.clone();
    let last = tampered_proof.len().saturating_sub(1);
    tampered_proof[last] ^= 0x01;
    let tampered_proof_rejected = !verify_bytes(params, &vk, &tampered_proof, &instance);

    black_box(&proof);

    BenchResult {
        category,
        name,
        k,
        rows,
        n,
        usable_rows,
        blinding_factors,
        advice_columns,
        selectors,
        gate_degree,
        instance_values: instance.iter().copied().map(fr_hex_be).collect(),
        vk_bytes: vk_bytes.len(),
        pk_bytes: pk_bytes.len(),
        proof_bytes: proof.len(),
        params_ms,
        keygen_ms,
        prove_ms,
        verify_ms,
        verified,
        wrong_instance_rejected,
        tampered_proof_rejected,
        mock_prover_checked,
        mock_prover_verified,
    }
}

// ---------------------------------------------------------------------------
// Deterministic inputs
// ---------------------------------------------------------------------------

fn sample(seed: u64, count: usize) -> Vec<Fr> {
    (0..count)
        .map(|index| Fr::from(seed.wrapping_mul(1_000_003).wrapping_add(index as u64 + 1)))
        .collect()
}

fn repeated_hash_count(k: u32) -> usize {
    let n = 1usize << k;
    // Leave room for blinding factors even before the config is known.
    let row_budget = n.saturating_sub(16).min(REPEATED_MAX_ROWS);
    (row_budget / hash_circuit_rows(3)).max(1)
}

fn repeated_instance(hashes: &[Vec<Fr>]) -> Vec<Fr> {
    hashes.iter().map(|values| hash_output(values)).collect()
}

fn command_stdout(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_else(|| "unavailable".to_string())
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

fn main() {
    let rustc = command_stdout("rustc", &["--version"]);
    let uname = command_stdout("uname", &["-srm"]);
    let nproc = command_stdout("nproc", &[]);
    let generated_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);

    let mut cache: BTreeMap<u32, (ParamsIPA<G1Affine>, f64)> = BTreeMap::new();
    let mut results: Vec<BenchResult> = Vec::new();

    // ---- hash scaling ---------------------------------------------------
    for k in [7u32, 8, 9, 10, 11, 12, 13, 14, 15] {
        let inputs = sample(1, 3);
        let instance = hash_public_inputs(&inputs);
        let rows = hash_circuit_rows(inputs.len());
        let (params, params_ms) = params_for(&mut cache, k);
        results.push(run_circuit(
            "hash3_scaling",
            "Poseidon2HashCircuit arity=3".to_string(),
            Poseidon2HashCircuit::new(&inputs),
            instance,
            k,
            rows,
            k <= 12,
            params,
            params_ms,
        ));
    }

    for k in [9u32, 10, 11, 12, 13, 14, 15] {
        let inputs = sample(2, 12);
        let instance = hash_public_inputs(&inputs);
        let rows = hash_circuit_rows(inputs.len());
        let (params, params_ms) = params_for(&mut cache, k);
        results.push(run_circuit(
            "hash12_scaling",
            "Poseidon2HashCircuit arity=12".to_string(),
            Poseidon2HashCircuit::new(&inputs),
            instance,
            k,
            rows,
            k <= 11,
            params,
            params_ms,
        ));
    }

    // ---- repeated independent hashes (fills k with real rows) -----------
    for k in [8u32, 9, 10, 11, 12, 13, 14, 15] {
        let count = repeated_hash_count(k);
        let hashes: Vec<Vec<Fr>> = (0..count)
            .map(|index| sample(10_000 + index as u64, 3))
            .collect();
        let instance = repeated_instance(&hashes);
        let circuit = RepeatedHashCircuit::new(hashes);
        let rows = circuit.rows();
        let (params, params_ms) = params_for(&mut cache, k);
        results.push(run_circuit(
            "repeated_hash",
            format!("RepeatedHashCircuit arity=3 hashes={count}"),
            circuit,
            instance,
            k,
            rows,
            k <= 11,
            params,
            params_ms,
        ));
    }

    // ---- composite: u128 range/select/equality --------------------------
    {
        let a = Fr::from(1u64 << 50) * Fr::from(1u64 << 50) + Fr::from(12_345u64);
        let b = Fr::from(987_654_321u64);
        let cond = Fr::from(1u64);
        let instance = vec![a + b, a];
        let k = 9u32;
        let (params, params_ms) = params_for(&mut cache, k);
        results.push(run_circuit(
            "composite",
            "Poseidon2U128ExampleCircuit".to_string(),
            Poseidon2U128ExampleCircuit::new(a, b, cond),
            instance,
            k,
            U128_EXAMPLE_ROWS,
            true,
            params,
            params_ms,
        ));
    }

    // ---- composite: one depth-32 Merkle path ----------------------------
    {
        let leaf = Fr::from(0x1234_5678u64);
        let siblings: [Fr; MERKLE_DEPTH] =
            core::array::from_fn(|index| Fr::from(1_000 + index as u64));
        let directions: [Fr; MERKLE_DEPTH] =
            core::array::from_fn(|index| Fr::from((index % 2) as u64));
        let root = merkle_root(leaf, &siblings, &directions).expect("boolean directions");
        let rows = merkle_rows(MERKLE_DEPTH);
        let k = 12u32;
        let (params, params_ms) = params_for(&mut cache, k);
        results.push(run_circuit(
            "composite",
            format!("Poseidon2MerkleCircuit depth={MERKLE_DEPTH}"),
            Poseidon2MerkleCircuit::<MERKLE_DEPTH>::new(leaf, siblings, directions),
            vec![root],
            k,
            rows,
            true,
            params,
            params_ms,
        ));
    }

    // ---- composite: two depth-32 Merkle paths ---------------------------
    {
        let leaves = [Fr::from(0xAAAA_1111u64), Fr::from(0xBBBB_2222u64)];
        let siblings: [[Fr; MERKLE_DEPTH]; 2] = core::array::from_fn(|path| {
            core::array::from_fn(|index| Fr::from(7_000 + (path * 1_000 + index) as u64))
        });
        let directions: [[Fr; MERKLE_DEPTH]; 2] = core::array::from_fn(|path| {
            core::array::from_fn(|index| Fr::from(((index + path) % 2) as u64))
        });
        let roots = [
            merkle_root(leaves[0], &siblings[0], &directions[0]).expect("boolean directions"),
            merkle_root(leaves[1], &siblings[1], &directions[1]).expect("boolean directions"),
        ];
        let rows = two_path_merkle_rows(MERKLE_DEPTH);
        let k = 13u32;
        let (params, params_ms) = params_for(&mut cache, k);
        results.push(run_circuit(
            "composite",
            format!("TwoPathMerkleCircuit depth={MERKLE_DEPTH} paths=2"),
            TwoPathMerkleCircuit::<MERKLE_DEPTH>::new(leaves, siblings, directions),
            roots.to_vec(),
            k,
            rows,
            true,
            params,
            params_ms,
        ));
    }

    // ---- composite: secret chained hash ---------------------------------
    {
        let preimage = sample(51, 3);
        let tail = sample(52, 2);
        let h1 = hash_output(&preimage);
        let h2 = hash_output(&[h1, tail[0], tail[1]]);
        let circuit = SecretChainedHashCircuit::new(preimage, tail);
        let rows = circuit.rows();
        let k = 8u32;
        let (params, params_ms) = params_for(&mut cache, k);
        results.push(run_circuit(
            "composite",
            "SecretChainedHashCircuit preimage=3 tail=2".to_string(),
            circuit,
            vec![h2, h1],
            k,
            rows,
            true,
            params,
            params_ms,
        ));
    }

    // ---- human table ----------------------------------------------------
    eprintln!(
        "{:<48} {:>3} {:>7} {:>9} {:>10} {:>8} {:>8} {:>9} {:>8} {:>8} {:>7}",
        "circuit",
        "k",
        "rows",
        "vk_bytes",
        "pk_bytes",
        "proof_B",
        "keygen",
        "prove",
        "verify",
        "neg",
        "ok"
    );
    for result in &results {
        let negative_ok = result.wrong_instance_rejected && result.tampered_proof_rejected;
        eprintln!(
            "{:<48} {:>3} {:>7} {:>9} {:>10} {:>8} {:>9.1} {:>9.1} {:>8.1} {:>7} {:>8}",
            result.name,
            result.k,
            result.rows,
            result.vk_bytes,
            result.pk_bytes,
            result.proof_bytes,
            result.keygen_ms,
            result.prove_ms,
            result.verify_ms,
            if negative_ok { "pass" } else { "FAIL" },
            result.verified && negative_ok
        );
    }

    // ---- JSON -----------------------------------------------------------
    println!("{{");
    println!("  \"schema\": \"benchmarks-branch88/halo2-ipa-scaling-v1\",");
    println!("  \"generated_unix\": {generated_unix},");
    println!("  \"environment\": {{");
    println!("    \"rustc\": \"{}\",", json_escape(&rustc));
    println!("    \"uname\": \"{}\",", json_escape(&uname));
    println!("    \"nproc\": \"{}\",", json_escape(&nproc));
    println!("    \"profile\": \"release\"");
    println!("  }},");
    println!("  \"profile\": {{");
    println!("    \"implementation\": \"halo2-axiom 0.5.3 (vendored)\",");
    println!("    \"curve\": \"BN254 G1\",");
    println!("    \"scalar_field\": \"BN254 Fr\",");
    println!("    \"pcs\": \"IPA (BGH19)\",");
    println!("    \"transcript\": \"Blake2b\",");
    println!("    \"verification_strategy\": \"SingleStrategy\",");
    println!(
        "    \"poseidon2\": \"width=4 rate=3 RF=8 RP=56 x^5, 65 rows/permutation, 17 advice columns\""
    );
    println!("  }},");
    println!("  \"scope\": {{");
    println!("    \"application_independent\": true,");
    println!("    \"repeated_max_rows\": {REPEATED_MAX_ROWS},");
    println!("    \"merkle_depth\": {MERKLE_DEPTH},");
    println!(
        "    \"description\": \"Synthetic Poseidon2 hash/repeated-hash, u128 range/select, depth-32 Merkle, two-path depth-32 Merkle, and secret chained-hash circuits. Not an asset/ledger statement. Proving RNG is a fixed test-only seed; production APIs are unchanged.\""
    );
    println!("  }},");
    println!("  \"limitations\": [");
    println!("    \"Native Linux release build only; not wasm/PocketIC.\",");
    println!(
        "    \"ICP instruction counts and cycles for these composite circuits are not measured by this example (see docs/engineering/halo2-ipa-performance.md).\","
    );
    println!("    \"Timings are a single run on the recorded host and are not medians.\",");
    println!(
        "    \"RepeatedHashCircuit assigned rows are capped at REPEATED_MAX_ROWS, so k=13..15 do not fill the whole domain.\","
    );
    println!("    \"Proof bytes are raw IPA transcript bytes, not the C ABI envelope.\",");
    println!(
        "    \"MockProver is only run for the small/medium circuits (documented per result via mock_prover_checked).\""
    );
    println!("  ],");
    println!("  \"results\": [");
    for (index, result) in results.iter().enumerate() {
        let comma = if index + 1 == results.len() { "" } else { "," };
        println!("    {{");
        println!("      \"category\": \"{}\",", result.category);
        println!("      \"circuit\": \"{}\",", json_escape(&result.name));
        println!("      \"k\": {},", result.k);
        println!("      \"rows\": {},", result.rows);
        println!("      \"n\": {},", result.n);
        println!("      \"usable_rows\": {},", result.usable_rows);
        println!(
            "      \"rows_used_fraction\": {:.6},",
            result.rows as f64 / result.usable_rows as f64
        );
        println!("      \"blinding_factors\": {},", result.blinding_factors);
        println!("      \"advice_columns\": {},", result.advice_columns);
        println!("      \"selectors\": {},", result.selectors);
        println!("      \"gate_degree\": {},", result.gate_degree);
        print!("      \"instance_values\": [");
        for (value_index, value) in result.instance_values.iter().enumerate() {
            if value_index > 0 {
                print!(", ");
            }
            print!("\"{value}\"");
        }
        println!("],");
        println!("      \"vk_bytes\": {},", result.vk_bytes);
        println!("      \"pk_bytes\": {},", result.pk_bytes);
        println!("      \"proof_bytes\": {},", result.proof_bytes);
        println!("      \"params_ms\": {:.3},", result.params_ms);
        println!("      \"keygen_ms\": {:.3},", result.keygen_ms);
        println!("      \"prove_ms\": {:.3},", result.prove_ms);
        println!("      \"verify_ms\": {:.3},", result.verify_ms);
        println!("      \"verified\": {},", result.verified);
        println!(
            "      \"wrong_instance_rejected\": {},",
            result.wrong_instance_rejected
        );
        println!(
            "      \"tampered_proof_rejected\": {},",
            result.tampered_proof_rejected
        );
        println!(
            "      \"mock_prover_checked\": {},",
            result.mock_prover_checked
        );
        println!(
            "      \"mock_prover_verified\": {}",
            result.mock_prover_verified
        );
        println!("    }}{comma}");
    }
    println!("  ]");
    println!("}}");
}
