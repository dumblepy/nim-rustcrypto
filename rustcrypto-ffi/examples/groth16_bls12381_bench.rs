//! Development benchmark for the experimental Groth16/BLS12-381 v2 profile.
//!
//! This is **not** a production setup: the RNG seed is fixed so runs are
//! reproducible. It measures this machine only and makes no cross-device
//! claim. Output is a single JSON object on stdout.
//!
//! Cases (all `RCCIRB2`, `RCG16B2K`/`RCG16B2P`/`RCG16B2V`):
//!
//! * `arithmetic` — `bounded_sum(values, 64)` + equality (hash-free synthetic)
//! * `poseidon` — one tag-7 pinned-profile Poseidon (arity 2)
//! * `merkle32` — one tag-8 fixed-depth-32 Merkle path
//! * `merkle32_x2` — two independent depth-32 Merkle paths (2-path composite)
//!
//! Setup, prove and verify are measured with `warmup = 2` and `runs >= 20`.
//! Invalid-proof rejection is measured by flipping one byte of the final
//! proof and verifying it `runs` times.
//!
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover --example groth16_bls12381_bench -- 20
//! ```
use ark_bls12_381::Fr;
use rust_crypto_ffi::groth16_bls12381::VK_MAX_LEN;
use rust_crypto_ffi::groth16_bls12381_hash::{
    MERKLE_DEPTH, native_merkle_root32, native_poseidon,
};
use rust_crypto_ffi::groth16_bls12381_prover::{ProverRng, field_bytes, prove, setup, verify};
use rust_crypto_ffi::groth16_circuit::Circuit;
use std::time::Instant;

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[index]
}

fn stats(mut values: Vec<f64>) -> (f64, f64, f64) {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    (percentile(&values, 0.5), percentile(&values, 0.95), mean)
}

fn fr(value: u64) -> Fr {
    Fr::from(value)
}

struct Case {
    name: &'static str,
    statement: &'static str,
    circuit: Circuit,
    public: Vec<u8>,
    private: Vec<u8>,
}

fn arithmetic_case() -> Result<Case, Box<dyn std::error::Error>> {
    let mut circuit = Circuit::new(1, 4).map_err(|e| format!("circuit: {e}"))?;
    let values: Vec<_> = (0..4)
        .map(|i| circuit.private(i).map_err(|e| format!("circuit: {e}")))
        .collect::<Result<_, _>>()?;
    let sum = circuit
        .bounded_sum(&values, 64)
        .map_err(|e| format!("circuit: {e}"))?;
    circuit
        .equal(sum, circuit.public(0).map_err(|e| format!("circuit: {e}"))?)
        .map_err(|e| format!("circuit: {e}"))?;
    let public = [field_bytes(&fr(18))].concat();
    let private = [fr(7), fr(11), fr(0), fr(0)]
        .iter()
        .map(|v| field_bytes(v))
        .collect::<Vec<_>>()
        .concat();
    Ok(Case {
        name: "arithmetic",
        statement: "bounded_sum(values, 64) + equality (hash-free synthetic)",
        circuit,
        public,
        private,
    })
}

fn poseidon_case() -> Result<Case, Box<dyn std::error::Error>> {
    let mut circuit = Circuit::new(1, 2).map_err(|e| format!("circuit: {e}"))?;
    let output = circuit
        .poseidon([
            circuit.private(0).map_err(|e| format!("circuit: {e}"))?,
            circuit.private(1).map_err(|e| format!("circuit: {e}"))?,
        ])
        .map_err(|e| format!("circuit: {e}"))?;
    circuit
        .equal(
            output,
            circuit.public(0).map_err(|e| format!("circuit: {e}"))?,
        )
        .map_err(|e| format!("circuit: {e}"))?;
    let left = fr(1);
    let right = fr(2);
    let digest = native_poseidon([left, right]);
    Ok(Case {
        name: "poseidon",
        statement: "poseidon([private0, private1]) == public0 (arity 2)",
        circuit,
        public: [field_bytes(&digest)].concat(),
        private: [field_bytes(&left), field_bytes(&right)].concat(),
    })
}

fn merkle_fixture(
    base: u64,
    directions: &[bool; MERKLE_DEPTH],
) -> ([Fr; MERKLE_DEPTH], Fr) {
    let leaf = fr(base);
    let siblings: [Fr; MERKLE_DEPTH] =
        core::array::from_fn(|i| fr(base.wrapping_mul(1000) + i as u64 + 100));
    let root = native_merkle_root32(leaf, &siblings, directions);
    (siblings, root)
}

fn push_merkle_witness(
    private: &mut Vec<u8>,
    leaf: Fr,
    siblings: &[Fr; MERKLE_DEPTH],
    directions: &[bool; MERKLE_DEPTH],
) {
    private.extend_from_slice(&field_bytes(&leaf));
    for sibling in siblings {
        private.extend_from_slice(&field_bytes(sibling));
    }
    for direction in directions {
        private.extend_from_slice(&field_bytes(&fr(u64::from(*direction))));
    }
}

fn merkle32_case() -> Result<Case, Box<dyn std::error::Error>> {
    let mut circuit = Circuit::new(1, 65).map_err(|e| format!("circuit: {e}"))?;
    let leaf = circuit.private(0).map_err(|e| format!("circuit: {e}"))?;
    let siblings: Vec<_> = (1..=MERKLE_DEPTH)
        .map(|i| circuit.private(i).map_err(|e| format!("circuit: {e}")))
        .collect::<Result<_, _>>()?;
    let directions: Vec<_> = (0..MERKLE_DEPTH)
        .map(|i| circuit.private(1 + MERKLE_DEPTH + i).map_err(|e| format!("circuit: {e}")))
        .collect::<Result<_, _>>()?;
    let root = circuit
        .merkle_root32(leaf, &siblings, &directions)
        .map_err(|e| format!("circuit: {e}"))?;
    circuit
        .equal(
            root,
            circuit.public(0).map_err(|e| format!("circuit: {e}"))?,
        )
        .map_err(|e| format!("circuit: {e}"))?;
    let directions: [bool; MERKLE_DEPTH] =
        core::array::from_fn(|i| i % 3 == 0 || i % 7 == 5);
    let (siblings, root) = merkle_fixture(42, &directions);
    let mut private = Vec::new();
    push_merkle_witness(&mut private, fr(42), &siblings, &directions);
    Ok(Case {
        name: "merkle32",
        statement: "merkle_root32(leaf, 32 siblings, 32 directions) == public0",
        circuit,
        public: [field_bytes(&root)].concat(),
        private,
    })
}

fn merkle32_x2_case() -> Result<Case, Box<dyn std::error::Error>> {
    let mut circuit = Circuit::new(2, 130).map_err(|e| format!("circuit: {e}"))?;
    let leaf0 = circuit.private(0).map_err(|e| format!("circuit: {e}"))?;
    let siblings0: Vec<_> = (1..=MERKLE_DEPTH)
        .map(|i| circuit.private(i).map_err(|e| format!("circuit: {e}")))
        .collect::<Result<_, _>>()?;
    let directions0: Vec<_> = (0..MERKLE_DEPTH)
        .map(|i| circuit.private(1 + MERKLE_DEPTH + i).map_err(|e| format!("circuit: {e}")))
        .collect::<Result<_, _>>()?;
    let leaf1 = circuit
        .private(1 + 2 * MERKLE_DEPTH)
        .map_err(|e| format!("circuit: {e}"))?;
    let siblings1: Vec<_> = (0..MERKLE_DEPTH)
        .map(|i| {
            circuit
                .private(2 + 2 * MERKLE_DEPTH + i)
                .map_err(|e| format!("circuit: {e}"))
        })
        .collect::<Result<_, _>>()?;
    let directions1: Vec<_> = (0..MERKLE_DEPTH)
        .map(|i| {
            circuit
                .private(2 + 3 * MERKLE_DEPTH + i)
                .map_err(|e| format!("circuit: {e}"))
        })
        .collect::<Result<_, _>>()?;
    let root0 = circuit
        .merkle_root32(leaf0, &siblings0, &directions0)
        .map_err(|e| format!("circuit: {e}"))?;
    let root1 = circuit
        .merkle_root32(leaf1, &siblings1, &directions1)
        .map_err(|e| format!("circuit: {e}"))?;
    circuit
        .equal(
            root0,
            circuit.public(0).map_err(|e| format!("circuit: {e}"))?,
        )
        .map_err(|e| format!("circuit: {e}"))?;
    circuit
        .equal(
            root1,
            circuit.public(1).map_err(|e| format!("circuit: {e}"))?,
        )
        .map_err(|e| format!("circuit: {e}"))?;
    let directions0: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 2 == 0);
    let directions1: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 5 == 1);
    let (siblings0, root0) = merkle_fixture(7, &directions0);
    let (siblings1, root1) = merkle_fixture(9, &directions1);
    let mut private = Vec::new();
    push_merkle_witness(&mut private, fr(7), &siblings0, &directions0);
    push_merkle_witness(&mut private, fr(9), &siblings1, &directions1);
    let mut public = Vec::new();
    public.extend_from_slice(&field_bytes(&root0));
    public.extend_from_slice(&field_bytes(&root1));
    Ok(Case {
        name: "merkle32_x2",
        statement: "two depth-32 Merkle paths, each root == its public input",
        circuit,
        public,
        private,
    })
}

fn run_case(case: &Case, runs: usize) -> Result<String, Box<dyn std::error::Error>> {
    let constraints = case.circuit.estimated_constraints();
    let circuit_bytes = case.circuit.to_bytes().len();

    // Setup warmup (>= 2) and timed samples.
    for warmup in 0..2 {
        let mut seed = [0x55u8; 32];
        seed[0] = warmup as u8;
        let _ = setup(
            &case.circuit,
            &mut ProverRng::from_entropy(&seed),
        )
        .map_err(|e| format!("{} setup: {e}", case.name))?;
    }
    let mut setup_times = Vec::with_capacity(runs);
    let mut last_pk = Vec::new();
    let mut last_vk = Vec::new();
    for run in 0..runs {
        let mut seed = [0x55u8; 32];
        seed[..8].copy_from_slice(&(run as u64).to_le_bytes());
        let start = Instant::now();
        let (pk, vk) = setup(&case.circuit, &mut ProverRng::from_entropy(&seed))
            .map_err(|e| format!("{} setup: {e}", case.name))?;
        setup_times.push(start.elapsed().as_secs_f64() * 1e3);
        assert!(vk.len() <= VK_MAX_LEN);
        last_pk = pk;
        last_vk = vk;
    }

    // Prove/verify warmup (>= 2).
    let mut last_proof = Vec::new();
    for warmup in 0..2 {
        let mut seed = [0x66u8; 32];
        seed[0] = warmup as u8;
        last_proof = prove(
            &case.circuit,
            &last_pk,
            &case.public,
            &case.private,
            &mut ProverRng::from_entropy(&seed),
        )
        .map_err(|e| format!("{} prove: {e}", case.name))?;
        assert_eq!(
            verify(&case.circuit, &last_vk, &last_proof, &case.public),
            0,
            "{} warmup proof did not verify",
            case.name
        );
    }
    let mut prove_times = Vec::with_capacity(runs);
    let mut verify_times = Vec::with_capacity(runs);
    for run in 0..runs {
        let mut seed = [0x66u8; 32];
        seed[..8].copy_from_slice(&(run as u64).to_le_bytes());
        let start = Instant::now();
        last_proof = prove(
            &case.circuit,
            &last_pk,
            &case.public,
            &case.private,
            &mut ProverRng::from_entropy(&seed),
        )
        .map_err(|e| format!("{} prove: {e}", case.name))?;
        prove_times.push(start.elapsed().as_secs_f64() * 1e3);
        let start = Instant::now();
        let status = verify(&case.circuit, &last_vk, &last_proof, &case.public);
        verify_times.push(start.elapsed().as_secs_f64() * 1e3);
        assert_eq!(status, 0, "{} honest proof did not verify", case.name);
    }

    // Invalid-proof rejection: flip one byte of the encoded proof body. This
    // may be rejected during envelope decode or during the pairing check.
    let mut tampered = last_proof.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let mut invalid_times = Vec::with_capacity(runs);
    let mut invalid_status = 0;
    let mut all_rejected = true;
    for _ in 0..runs {
        let start = Instant::now();
        invalid_status = verify(&case.circuit, &last_vk, &tampered, &case.public);
        invalid_times.push(start.elapsed().as_secs_f64() * 1e3);
        all_rejected &= invalid_status != 0;
    }
    assert!(all_rejected, "{} tampered proof was accepted", case.name);

    // Well-formed but wrong public input: this reaches the pairing equation.
    let mut wrong_public = case.public.clone();
    let last = wrong_public.len() - 1;
    wrong_public[last] ^= 0x01;
    let mut wrong_public_times = Vec::with_capacity(runs);
    let mut wrong_public_status = 0;
    let mut wrong_public_rejected = true;
    for _ in 0..runs {
        let start = Instant::now();
        wrong_public_status = verify(&case.circuit, &last_vk, &last_proof, &wrong_public);
        wrong_public_times.push(start.elapsed().as_secs_f64() * 1e3);
        wrong_public_rejected &= wrong_public_status != 0;
    }
    assert!(
        wrong_public_rejected,
        "{} wrong public input was accepted",
        case.name
    );

    let (setup_p50, setup_p95, setup_mean) = stats(setup_times);
    let (prove_p50, prove_p95, prove_mean) = stats(prove_times);
    let (verify_p50, verify_p95, verify_mean) = stats(verify_times);
    let (invalid_p50, invalid_p95, invalid_mean) = stats(invalid_times);
    let (wrong_p50, wrong_p95, wrong_mean) = stats(wrong_public_times);

    Ok(format!(
        "{{\"name\":\"{}\",\"statement\":\"{}\",\
\"public_inputs\":{},\"private_inputs\":{},\
\"constraints\":{constraints},\"circuit_bytes\":{circuit_bytes},\
\"proof_bytes\":{},\"vk_bytes\":{},\"pk_bytes\":{},\
\"setup_ms_p50\":{setup_p50},\"setup_ms_p95\":{setup_p95},\"setup_ms_mean\":{setup_mean},\
\"prove_ms_p50\":{prove_p50},\"prove_ms_p95\":{prove_p95},\"prove_ms_mean\":{prove_mean},\
\"verify_ms_p50\":{verify_p50},\"verify_ms_p95\":{verify_p95},\"verify_ms_mean\":{verify_mean},\
\"invalid_status\":{invalid_status},\"invalid_rejected\":{all_rejected},\
\"invalid_verify_ms_p50\":{invalid_p50},\"invalid_verify_ms_p95\":{invalid_p95},\
\"invalid_verify_ms_mean\":{invalid_mean},\
\"wrong_public_status\":{wrong_public_status},\"wrong_public_rejected\":{wrong_public_rejected},\
\"wrong_public_verify_ms_p50\":{wrong_p50},\"wrong_public_verify_ms_p95\":{wrong_p95},\
\"wrong_public_verify_ms_mean\":{wrong_mean}}}",
        case.name,
        case.statement,
        case.circuit.public_count(),
        case.circuit.private_count(),
        last_proof.len(),
        last_vk.len(),
        last_pk.len(),
    ))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runs: usize = std::env::args()
        .nth(1)
        .map(|v| v.parse())
        .transpose()?
        .unwrap_or(20);
    if runs < 20 {
        return Err("runs must be >= 20 (smoke runs are not a benchmark)".into());
    }

    let cases = [
        arithmetic_case()?,
        poseidon_case()?,
        merkle32_case()?,
        merkle32_x2_case()?,
    ];

    let rustc = std::process::Command::new("rustc")
        .arg("-V")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .unwrap_or_else(|| "NOT MEASURED".into())
        .trim()
        .to_string();

    let mut records = Vec::with_capacity(cases.len());
    for case in &cases {
        eprintln!("benchmarking {} ...", case.name);
        records.push(run_case(case, runs)?);
    }

    println!(
        "{{\"profile\":\"groth16-bls12381-rccirb2-rcg16b2\",\
\"setup\":\"development-fixed-seed-NOT-PRODUCTION\",\
\"runs\":{runs},\"warmup\":2,\
\"rustc\":\"{rustc}\",\
\"icp_instructions\":\"NOT MEASURED\",\"mobile\":\"NOT MEASURED\",\
\"security_note\":\"experimental; no independent audit; not a production approval\",\
\"cases\":[{}]}}",
        records.join(","),
    );
    Ok(())
}
