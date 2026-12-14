//! Native p50/p95 benchmark for the Groth16/BLS12-381 v2 optimization surface:
//! checked `prove` (PK envelope parsed on every call) versus
//! `prepare` + `prove_prepared` (parsed proving key cached in Rust), with
//! optional parallel MSM via the `groth16-bls12381-parallel` feature.
//!
//! This is **not** a production setup: the RNG seeds are fixed so runs are
//! reproducible. It measures this machine only and makes no cross-device
//! claim. Output is one JSON object on stdout and, optionally, a file.
//!
//! Cases (all canonical `RCCIRB2`, identical to `groth16_bls12381_h3_bench`):
//!
//! * `prf` — one H3 keyed-sponge PRF (`tag 9`): domain is a circuit constant,
//!   key/context are private, output is bound to a public input. Actual
//!   synthesized constraints: **235**.
//! * `t10` — 2 real Merkle32 memberships, 2 PRFs, u128 bounded sums and
//!   2-in/2-out conservation (5 public / 140 private). Actual synthesized
//!   constraints: **21,212**. This case is heavy; use 3–5 runs.
//!
//! For each case the example measures setup, `prepare`, `prove` (parse every
//! call), and `prepare` + `prove_prepared` (cache). Direct and cached proofs
//! use the same seed policy, so with the same cached key the proof bytes must
//! be identical; the JSON records `proofs_match_canonical_prove`.
//!
//! The actual constraint count is measured once per case with
//! [`circuit_constraint_count`] and must equal the frozen value; a change in
//! the constraint system makes the benchmark fail instead of silently
//! reporting a different profile. This is the guard that the synthesis
//! allocation optimization stayed non-semantic.
//!
//! Reproduce (PRF: 20 runs; T10: 3 runs):
//!
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover \
//!   --example groth16_bls12381_opt_bench -- \
//!   --case prf --runs 20 --warmup 2 --out /tmp/opencode/opt_prf_serial.json
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover,groth16-bls12381-parallel \
//!   --example groth16_bls12381_opt_bench -- \
//!   --case prf --runs 20 --warmup 2 --out /tmp/opencode/opt_prf_parallel.json
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover \
//!   --example groth16_bls12381_opt_bench -- \
//!   --case t10 --runs 3 --warmup 1 --out /tmp/opencode/opt_t10_serial.json
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover,groth16-bls12381-parallel \
//!   --example groth16_bls12381_opt_bench -- \
//!   --case t10 --runs 3 --warmup 1 --out /tmp/opencode/opt_t10_parallel.json
//! ```
use ark_bls12_381::Fr;
use rust_crypto_ffi::groth16_bls12381::VK_MAX_LEN;
use rust_crypto_ffi::groth16_bls12381_hash::{MERKLE_DEPTH, native_merkle_root32, native_prf};
use rust_crypto_ffi::groth16_bls12381_prover::{
    ProverRng, circuit_constraint_count, field_bytes, prepare, prove, prove_prepared, setup, verify,
};
use rust_crypto_ffi::groth16_circuit::{Circuit, Wire};
use std::fmt::Write as _;
use std::time::Instant;

/// Actual `cs.num_constraints()` for the `prf` case (constant domain + PRF +
/// one public binding). Frozen by the integration test.
const PRF_ACTUAL_CONSTRAINTS: usize = 235;
/// Actual `cs.num_constraints()` for the T10 composite. Frozen by the
/// integration test.
const T10_ACTUAL_CONSTRAINTS: usize = 21_212;

/// Whether this binary was built with the native-only parallel feature.
const PARALLEL_FEATURE: bool = cfg!(feature = "groth16-bls12381-parallel");

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[index]
}

struct Stats {
    p50: f64,
    p95: f64,
    mean: f64,
    min: f64,
    max: f64,
}

fn stats(mut values: Vec<f64>) -> Stats {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    Stats {
        p50: percentile(&values, 0.5),
        p95: percentile(&values, 0.95),
        mean,
        min: *values.first().unwrap(),
        max: *values.last().unwrap(),
    }
}

fn fr(value: u64) -> Fr {
    Fr::from(value)
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                write!(&mut out, "\\u{:04x}", ch as u32).unwrap();
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn sample_array(values: &[f64]) -> String {
    values
        .iter()
        .map(|value| format!("{value}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Peak resident set size of this process from Linux `/proc/self/status`
/// (`VmHWM`). Returns `None` when the file or field is unavailable, which the
/// JSON reports as `null` (NOT MEASURED).
fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kib = rest.trim().trim_end_matches("kB").trim();
            return kib.parse::<u64>().ok();
        }
    }
    None
}

struct Case {
    name: &'static str,
    statement: &'static str,
    circuit: Circuit,
    public: Vec<u8>,
    private: Vec<u8>,
    expected_actual_constraints: usize,
}

fn prf_case() -> Result<Case, Box<dyn std::error::Error>> {
    let mut circuit = Circuit::new(1, 2).map_err(err)?;

    // Domain is a fixed circuit constant; key/context are private.
    let domain_value = fr(0x2222);
    let domain = circuit.constant(field_bytes(&domain_value)).map_err(err)?;
    let key = circuit.private(0).map_err(err)?;
    let context = circuit.private(1).map_err(err)?;
    let output = circuit.prf(domain, key, context).map_err(err)?;
    circuit
        .equal(output, circuit.public(0).map_err(err)?)
        .map_err(err)?;

    let key_value = fr(0x1111);
    let context_value = fr(0x3333);
    let digest = native_prf(key_value, domain_value, context_value);

    Ok(Case {
        name: "prf",
        statement: "prf(domain=const 0x2222, key=private0, context=private1) == public0 (tag 9)",
        circuit,
        public: field_bytes(&digest).to_vec(),
        private: [field_bytes(&key_value), field_bytes(&context_value)].concat(),
        expected_actual_constraints: PRF_ACTUAL_CONSTRAINTS,
    })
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

/// T10 composite, identical shape to the integration test fixture.
fn t10_case() -> Result<Case, Box<dyn std::error::Error>> {
    let mut circuit = Circuit::new(5, 140).map_err(err)?;

    let leaf0 = circuit.private(0).map_err(err)?;
    let siblings0: Vec<Wire> = (1..33)
        .map(|i| circuit.private(i).map_err(err))
        .collect::<Result<_, _>>()?;
    let directions0: Vec<Wire> = (33..65)
        .map(|i| circuit.private(i).map_err(err))
        .collect::<Result<_, _>>()?;

    let leaf1 = circuit.private(65).map_err(err)?;
    let siblings1: Vec<Wire> = (66..98)
        .map(|i| circuit.private(i).map_err(err))
        .collect::<Result<_, _>>()?;
    let directions1: Vec<Wire> = (98..130)
        .map(|i| circuit.private(i).map_err(err))
        .collect::<Result<_, _>>()?;

    let prf0_domain = circuit.private(130).map_err(err)?;
    let prf0_key = circuit.private(131).map_err(err)?;
    let prf0_context = circuit.private(132).map_err(err)?;
    let prf1_domain = circuit.private(133).map_err(err)?;
    let prf1_key = circuit.private(134).map_err(err)?;
    let prf1_context = circuit.private(135).map_err(err)?;

    let a0 = circuit.private(136).map_err(err)?;
    let a1 = circuit.private(137).map_err(err)?;
    let b0 = circuit.private(138).map_err(err)?;
    let b1 = circuit.private(139).map_err(err)?;

    let root0 = circuit
        .merkle_root32(leaf0, &siblings0, &directions0)
        .map_err(err)?;
    circuit
        .equal(root0, circuit.public(0).map_err(err)?)
        .map_err(err)?;
    let root1 = circuit
        .merkle_root32(leaf1, &siblings1, &directions1)
        .map_err(err)?;
    circuit
        .equal(root1, circuit.public(1).map_err(err)?)
        .map_err(err)?;

    let prf0 = circuit
        .prf(prf0_domain, prf0_key, prf0_context)
        .map_err(err)?;
    circuit
        .equal(prf0, circuit.public(2).map_err(err)?)
        .map_err(err)?;
    let prf1 = circuit
        .prf(prf1_domain, prf1_key, prf1_context)
        .map_err(err)?;
    circuit
        .equal(prf1, circuit.public(3).map_err(err)?)
        .map_err(err)?;

    let input_sum = circuit.bounded_sum(&[a0, a1], 128).map_err(err)?;
    let output_sum = circuit.bounded_sum(&[b0, b1], 128).map_err(err)?;
    circuit
        .equal(input_sum, circuit.public(4).map_err(err)?)
        .map_err(err)?;
    circuit
        .equal(output_sum, circuit.public(4).map_err(err)?)
        .map_err(err)?;

    let leaf0_value = fr(7);
    let siblings0_values: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| fr(100 + i as u64));
    let directions0_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);
    let leaf1_value = fr(9);
    let siblings1_values: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| fr(200 + i as u64));
    let directions1_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 2 == 0);

    let root0_value = native_merkle_root32(leaf0_value, &siblings0_values, &directions0_bits);
    let root1_value = native_merkle_root32(leaf1_value, &siblings1_values, &directions1_bits);

    let prf0_values = (fr(0x2222), fr(0x1111), fr(0x3333));
    let prf1_values = (fr(0x5555), fr(0x4444), fr(0x6666));
    let prf0_output = native_prf(prf0_values.1, prf0_values.0, prf0_values.2);
    let prf1_output = native_prf(prf1_values.1, prf1_values.0, prf1_values.2);

    let amounts = [fr(1000), fr(2000), fr(1500), fr(1500)];
    let total = fr(3000);

    let public_values = [root0_value, root1_value, prf0_output, prf1_output, total];

    let mut private = Vec::with_capacity(140);
    for (leaf, siblings, bits) in [
        (leaf0_value, siblings0_values, directions0_bits),
        (leaf1_value, siblings1_values, directions1_bits),
    ] {
        push_merkle_witness(&mut private, leaf, &siblings, &bits);
    }
    private.extend_from_slice(&field_bytes(&prf0_values.0));
    private.extend_from_slice(&field_bytes(&prf0_values.1));
    private.extend_from_slice(&field_bytes(&prf0_values.2));
    private.extend_from_slice(&field_bytes(&prf1_values.0));
    private.extend_from_slice(&field_bytes(&prf1_values.1));
    private.extend_from_slice(&field_bytes(&prf1_values.2));
    for amount in amounts {
        private.extend_from_slice(&field_bytes(&amount));
    }

    let public: Vec<u8> = public_values
        .iter()
        .flat_map(|value| field_bytes(value))
        .collect();

    Ok(Case {
        name: "t10",
        statement: "2 Merkle32 + 2 PRF + u128 bounded_sum 2-in/2-out conservation (5 public)",
        circuit,
        public,
        private,
        expected_actual_constraints: T10_ACTUAL_CONSTRAINTS,
    })
}

fn err(code: i32) -> String {
    format!("circuit op rejected with status {code}")
}

fn seeded_rng(tag: u8, index: u8, run: u64) -> ProverRng {
    let mut seed = [tag; 32];
    seed[0] = index;
    seed[1] = tag;
    seed[2..10].copy_from_slice(&run.to_le_bytes());
    ProverRng::from_entropy(&seed)
}

fn run_case(case: &Case, runs: usize, warmup: usize) -> Result<String, Box<dyn std::error::Error>> {
    let estimated_constraints = case.circuit.estimated_constraints();
    let circuit_bytes = case.circuit.to_bytes().len();

    // Constraint-count guard: a semantic change to synthesis must fail this
    // benchmark rather than silently measure a different profile.
    let actual_constraints = circuit_constraint_count(&case.circuit, &case.public, &case.private)
        .map_err(|e| format!("{} constraint count: {e}", case.name))?;
    if actual_constraints != case.expected_actual_constraints {
        return Err(format!(
            "{} actual constraints changed: {} != {}",
            case.name, actual_constraints, case.expected_actual_constraints
        )
        .into());
    }

    // ---- setup (measured `runs` times) ----
    for index in 0..warmup {
        setup(
            &case.circuit,
            &mut seeded_rng(0x55, index as u8, index as u64),
        )
        .map_err(|e| format!("{} setup warmup: {e}", case.name))?;
    }
    let mut setup_times = Vec::with_capacity(runs);
    let mut last_pk = Vec::new();
    let mut last_vk = Vec::new();
    for run in 0..runs {
        let start = Instant::now();
        let (pk, vk) = setup(&case.circuit, &mut seeded_rng(0x55, 0, run as u64))
            .map_err(|e| format!("{} setup: {e}", case.name))?;
        setup_times.push(start.elapsed().as_secs_f64() * 1e3);
        assert!(vk.len() <= VK_MAX_LEN);
        last_pk = pk;
        last_vk = vk;
    }

    // ---- prepare (measured `runs` times; the last key is reused) ----
    for _ in 0..warmup {
        prepare(&case.circuit, &last_pk)
            .map_err(|e| format!("{} prepare warmup: {e}", case.name))?;
    }
    let mut prepare_times = Vec::with_capacity(runs);
    let mut prepared = None;
    for _ in 0..runs {
        let start = Instant::now();
        let key =
            prepare(&case.circuit, &last_pk).map_err(|e| format!("{} prepare: {e}", case.name))?;
        prepare_times.push(start.elapsed().as_secs_f64() * 1e3);
        prepared = Some(key);
    }
    let prepared = prepared.ok_or("prepare produced no key")?;

    // ---- prove via checked `prove` (PK parsed on every call) ----
    let mut last_proof = Vec::new();
    for index in 0..warmup {
        last_proof = prove(
            &case.circuit,
            &last_pk,
            &case.public,
            &case.private,
            &mut seeded_rng(0x66, index as u8, index as u64),
        )
        .map_err(|e| format!("{} prove warmup: {e}", case.name))?;
        assert_eq!(
            verify(&case.circuit, &last_vk, &last_proof, &case.public),
            0,
            "{} prove warmup proof did not verify",
            case.name
        );
    }
    let mut prove_parse_times = Vec::with_capacity(runs);
    let mut verify_parse_times = Vec::with_capacity(runs);
    let mut verify_parse_all_ok = true;
    for run in 0..runs {
        let start = Instant::now();
        last_proof = prove(
            &case.circuit,
            &last_pk,
            &case.public,
            &case.private,
            &mut seeded_rng(0x66, 0, run as u64),
        )
        .map_err(|e| format!("{} prove: {e}", case.name))?;
        prove_parse_times.push(start.elapsed().as_secs_f64() * 1e3);
        let start = Instant::now();
        let status = verify(&case.circuit, &last_vk, &last_proof, &case.public);
        verify_parse_times.push(start.elapsed().as_secs_f64() * 1e3);
        verify_parse_all_ok &= status == 0;
    }
    if !verify_parse_all_ok {
        return Err(format!("{} honest `prove` proof did not verify", case.name).into());
    }

    // ---- prove via `prove_prepared` (cached PK) ----
    let mut last_prepared_proof = Vec::new();
    for index in 0..warmup {
        last_prepared_proof = prove_prepared(
            &case.circuit,
            &prepared,
            &case.public,
            &case.private,
            &mut seeded_rng(0x66, index as u8, index as u64),
        )
        .map_err(|e| format!("{} prove_prepared warmup: {e}", case.name))?;
        assert_eq!(
            verify(&case.circuit, &last_vk, &last_prepared_proof, &case.public),
            0,
            "{} prove_prepared warmup proof did not verify",
            case.name
        );
    }
    let mut prove_prepared_times = Vec::with_capacity(runs);
    let mut verify_prepared_times = Vec::with_capacity(runs);
    let mut verify_prepared_all_ok = true;
    for run in 0..runs {
        let start = Instant::now();
        last_prepared_proof = prove_prepared(
            &case.circuit,
            &prepared,
            &case.public,
            &case.private,
            &mut seeded_rng(0x66, 0, run as u64),
        )
        .map_err(|e| format!("{} prove_prepared: {e}", case.name))?;
        prove_prepared_times.push(start.elapsed().as_secs_f64() * 1e3);
        let start = Instant::now();
        let status = verify(&case.circuit, &last_vk, &last_prepared_proof, &case.public);
        verify_prepared_times.push(start.elapsed().as_secs_f64() * 1e3);
        verify_prepared_all_ok &= status == 0;
    }
    // Both paths used the same key and the same per-run seed, so the final
    // canonical and cached proofs must be byte-identical.
    let proofs_match = last_prepared_proof == last_proof;
    if !verify_prepared_all_ok {
        return Err(format!("{} honest `prove_prepared` proof did not verify", case.name).into());
    }

    let setup_stats = stats(setup_times.clone());
    let prepare_stats = stats(prepare_times.clone());
    let parse_stats = stats(prove_parse_times.clone());
    let prepared_stats = stats(prove_prepared_times.clone());
    let verify_parse_stats = stats(verify_parse_times.clone());
    let verify_prepared_stats = stats(verify_prepared_times.clone());
    let rss = peak_rss_kib();

    let rss_field = match rss {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    };
    let speedup_p50 = parse_stats.p50 / prepared_stats.p50;
    let speedup_p95 = parse_stats.p95 / prepared_stats.p95;

    Ok(format!(
        "{{\"name\":{name},\"statement\":{statement},\
\"public_inputs\":{public_inputs},\"private_inputs\":{private_inputs},\
\"estimated_constraints\":{estimated_constraints},\
\"actual_constraints\":{actual_constraints},\
\"circuit_bytes\":{circuit_bytes},\"proof_bytes\":{proof_bytes},\
\"vk_bytes\":{vk_bytes},\"pk_bytes\":{pk_bytes},\
\"setup_runs\":{runs},\"prepare_runs\":{runs},\
\"prove_parse_runs\":{runs},\"prove_prepared_runs\":{runs},\
\"setup_ms_p50\":{setup_p50},\"setup_ms_p95\":{setup_p95},\
\"setup_ms_mean\":{setup_mean},\"setup_ms_min\":{setup_min},\
\"setup_ms_max\":{setup_max},\"setup_ms_samples\":[{setup_samples}],\
\"prepare_ms_p50\":{prepare_p50},\"prepare_ms_p95\":{prepare_p95},\
\"prepare_ms_mean\":{prepare_mean},\"prepare_ms_min\":{prepare_min},\
\"prepare_ms_max\":{prepare_max},\"prepare_ms_samples\":[{prepare_samples}],\
\"prove_parse_ms_p50\":{parse_p50},\"prove_parse_ms_p95\":{parse_p95},\
\"prove_parse_ms_mean\":{parse_mean},\"prove_parse_ms_min\":{parse_min},\
\"prove_parse_ms_max\":{parse_max},\"prove_parse_ms_samples\":[{parse_samples}],\
\"prove_prepared_ms_p50\":{prepared_p50},\"prove_prepared_ms_p95\":{prepared_p95},\
\"prove_prepared_ms_mean\":{prepared_mean},\
\"prove_prepared_ms_min\":{prepared_min},\
\"prove_prepared_ms_max\":{prepared_max},\
\"prove_prepared_ms_samples\":[{prepared_samples}],\
\"prove_speedup_p50\":{speedup_p50},\"prove_speedup_p95\":{speedup_p95},\
\"verify_parse_ms_p50\":{verify_parse_p50},\
\"verify_parse_ms_p95\":{verify_parse_p95},\
\"verify_parse_ms_mean\":{verify_parse_mean},\
\"verify_parse_ms_samples\":[{verify_parse_samples}],\
\"verify_prepared_ms_p50\":{verify_prepared_p50},\
\"verify_prepared_ms_p95\":{verify_prepared_p95},\
\"verify_prepared_ms_mean\":{verify_prepared_mean},\
\"verify_prepared_ms_samples\":[{verify_prepared_samples}],\
\"verify_parse_all_ok\":{verify_parse_all_ok},\
\"verify_prepared_all_ok\":{verify_prepared_all_ok},\
\"proofs_match_canonical_prove\":{proofs_match},\
\"peak_rss_kib_at_case_end\":{rss_field}}}",
        name = json_string(case.name),
        statement = json_string(case.statement),
        public_inputs = case.circuit.public_count(),
        private_inputs = case.circuit.private_count(),
        proof_bytes = last_proof.len(),
        vk_bytes = last_vk.len(),
        pk_bytes = last_pk.len(),
        runs = runs,
        setup_p50 = setup_stats.p50,
        setup_p95 = setup_stats.p95,
        setup_mean = setup_stats.mean,
        setup_min = setup_stats.min,
        setup_max = setup_stats.max,
        setup_samples = sample_array(&setup_times),
        prepare_p50 = prepare_stats.p50,
        prepare_p95 = prepare_stats.p95,
        prepare_mean = prepare_stats.mean,
        prepare_min = prepare_stats.min,
        prepare_max = prepare_stats.max,
        prepare_samples = sample_array(&prepare_times),
        parse_p50 = parse_stats.p50,
        parse_p95 = parse_stats.p95,
        parse_mean = parse_stats.mean,
        parse_min = parse_stats.min,
        parse_max = parse_stats.max,
        parse_samples = sample_array(&prove_parse_times),
        prepared_p50 = prepared_stats.p50,
        prepared_p95 = prepared_stats.p95,
        prepared_mean = prepared_stats.mean,
        prepared_min = prepared_stats.min,
        prepared_max = prepared_stats.max,
        prepared_samples = sample_array(&prove_prepared_times),
        speedup_p50 = speedup_p50,
        speedup_p95 = speedup_p95,
        verify_parse_p50 = verify_parse_stats.p50,
        verify_parse_p95 = verify_parse_stats.p95,
        verify_parse_mean = verify_parse_stats.mean,
        verify_parse_samples = sample_array(&verify_parse_times),
        verify_prepared_p50 = verify_prepared_stats.p50,
        verify_prepared_p95 = verify_prepared_stats.p95,
        verify_prepared_mean = verify_prepared_stats.mean,
        verify_prepared_samples = sample_array(&verify_prepared_times),
        verify_parse_all_ok = verify_parse_all_ok,
        verify_prepared_all_ok = verify_prepared_all_ok,
        proofs_match = proofs_match,
    ))
}

struct Args {
    case: String,
    runs: usize,
    warmup: usize,
    out: Option<String>,
}

fn parse_args() -> Result<Args, Box<dyn std::error::Error>> {
    let mut args = Args {
        case: "all".to_string(),
        runs: 20,
        warmup: 2,
        out: None,
    };
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--case" => {
                args.case = iter.next().ok_or("--case requires prf|t10|all")?;
            }
            "--runs" => {
                args.runs = iter
                    .next()
                    .ok_or("--runs requires a value")?
                    .parse()
                    .map_err(|_| "--runs must be an integer")?;
            }
            "--warmup" => {
                args.warmup = iter
                    .next()
                    .ok_or("--warmup requires a value")?
                    .parse()
                    .map_err(|_| "--warmup must be an integer")?;
            }
            "--out" => {
                args.out = Some(iter.next().ok_or("--out requires a path")?);
            }
            "--help" | "-h" => {
                return Err(
                    "usage: --case prf|t10|all [--runs N] [--warmup N] [--out PATH]".into(),
                );
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    if !matches!(args.case.as_str(), "prf" | "t10" | "all") {
        return Err("--case must be prf, t10 or all".into());
    }
    if args.runs == 0 {
        return Err("--runs must be >= 1".into());
    }
    Ok(args)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args()?;
    let rustc = std::process::Command::new("rustc")
        .arg("-V")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .unwrap_or_else(|| "NOT MEASURED".into())
        .trim()
        .to_string();
    let target = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);

    let mut cases = Vec::new();
    if args.case == "prf" || args.case == "all" {
        eprintln!("benchmarking prf ...");
        cases.push(prf_case()?);
    }
    if args.case == "t10" || args.case == "all" {
        eprintln!("benchmarking t10 ...");
        cases.push(t10_case()?);
    }

    let mut records = Vec::with_capacity(cases.len());
    for case in &cases {
        eprintln!(
            "  {} estimated_constraints={} circuit_bytes={} parallel={}",
            case.name,
            case.circuit.estimated_constraints(),
            case.circuit.to_bytes().len(),
            PARALLEL_FEATURE
        );
        records.push(run_case(case, args.runs, args.warmup)?);
    }

    let final_rss = match peak_rss_kib() {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    };
    let benchmark_grade = args.runs >= 20 && args.warmup >= 2;
    let json = format!(
        "{{\"profile\":\"groth16-bls12381-rccirb2-rcg16b2\",\
\"benchmark\":\"pk-cache-parallel-msm-native-p50-p95\",\
\"setup\":\"development-fixed-seed-NOT-PRODUCTION\",\
\"seed_policy\":\"ChaCha20 ProverRng seeded per run index; reproducible, not secure\",\
\"case_selection\":{case_selection},\"runs\":{runs},\"warmup\":{warmup},\
\"benchmark_grade\":{benchmark_grade},\
\"parallel_feature\":{parallel_feature},\
\"rustc\":{rustc},\"target\":{target},\
\"peak_rss_kib\":{final_rss},\
\"peak_rss_source\":\"Linux /proc/self/status VmHWM; run each --case in its own process for a case-specific value\",\
\"constraints_note\":\"actual cs.num_constraints() is measured once per case and must equal the frozen 235 (prf) / 21212 (t10)\",\
\"security_note\":\"experimental; no independent audit; not a production approval\",\
\"cases\":[{records}]}}",
        case_selection = json_string(&args.case),
        runs = args.runs,
        warmup = args.warmup,
        benchmark_grade = benchmark_grade,
        parallel_feature = PARALLEL_FEATURE,
        rustc = json_string(&rustc),
        target = json_string(&target),
        records = records.join(","),
    );

    if let Some(path) = &args.out {
        std::fs::write(path, &json)?;
        eprintln!("wrote {path}");
    }
    println!("{json}");
    Ok(())
}
