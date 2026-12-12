//! Native p50/p95 benchmark for the Groth16/BLS12-381 `RCG16B2K` checked decode
//! (`prepare`, i.e. the PK decode) before and after the batched point check.
//!
//! This example is intentionally narrower than `groth16_bls12381_opt_bench`:
//! it measures only [`prepare`] (PK decode), then produces one proof through
//! [`prove_prepared`] to record the proof size, verify it, and compare it with
//! the canonical [`prove`] path. Setup is performed once per case (fixed seed)
//! and is not part of the reported samples.
//!
//! Cases (canonical `RCCIRB2`, same shape as the integration tests):
//!
//! * `prf` — one H3 keyed-sponge PRF (`tag 9`). Actual constraints: **235**.
//! * `t10` — 2 real Merkle32 memberships, 2 PRFs, u128 bounded sums and
//!   2-in/2-out conservation. Actual constraints: **21,212**. Heavy: use 3 runs.
//!
//! `--release` is expected. Build without `groth16-bls12381-parallel` for the
//! serial batch check and with it for the rayon batch check; the JSON records
//! which one was measured. The actual constraint count is checked against the
//! frozen value so a semantic synthesis change fails the benchmark.
//!
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover \
//!   --example groth16_bls12381_pk_decode_bench -- --case t10 --runs 3
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover,groth16-bls12381-parallel \
//!   --example groth16_bls12381_pk_decode_bench -- --case t10 --runs 3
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

const PRF_ACTUAL_CONSTRAINTS: usize = 235;
const T10_ACTUAL_CONSTRAINTS: usize = 21_212;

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

    let actual_constraints = circuit_constraint_count(&case.circuit, &case.public, &case.private)
        .map_err(|e| format!("{} constraint count: {e}", case.name))?;
    if actual_constraints != case.expected_actual_constraints {
        return Err(format!(
            "{} actual constraints changed: {} != {}",
            case.name, actual_constraints, case.expected_actual_constraints
        )
        .into());
    }

    // One development setup per case. Not measured.
    let (pk, vk) = setup(&case.circuit, &mut seeded_rng(0x55, 0, 0))
        .map_err(|e| format!("{} setup: {e}", case.name))?;
    assert!(vk.len() <= VK_MAX_LEN);

    for _ in 0..warmup {
        prepare(&case.circuit, &pk).map_err(|e| format!("{} prepare warmup: {e}", case.name))?;
    }
    let mut decode_times = Vec::with_capacity(runs);
    let mut prepared = None;
    for _ in 0..runs {
        let start = Instant::now();
        let key = prepare(&case.circuit, &pk).map_err(|e| format!("{} prepare: {e}", case.name))?;
        decode_times.push(start.elapsed().as_secs_f64() * 1e3);
        prepared = Some(key);
    }
    let prepared = prepared.ok_or("prepare produced no key")?;

    // Same seed for both paths: the proof bytes must match.
    let prepared_proof = prove_prepared(
        &case.circuit,
        &prepared,
        &case.public,
        &case.private,
        &mut seeded_rng(0x66, 0, 0),
    )
    .map_err(|e| format!("{} prove_prepared: {e}", case.name))?;
    let canonical_proof = prove(
        &case.circuit,
        &pk,
        &case.public,
        &case.private,
        &mut seeded_rng(0x66, 0, 0),
    )
    .map_err(|e| format!("{} prove: {e}", case.name))?;
    let proofs_match = prepared_proof == canonical_proof;
    let verified = verify(&case.circuit, &vk, &prepared_proof, &case.public) == 0;
    if !proofs_match || !verified {
        return Err(format!(
            "{} prepared proof mismatch (match={proofs_match}, verified={verified})",
            case.name
        )
        .into());
    }

    let decode_stats = stats(decode_times.clone());
    let rss = peak_rss_kib();
    let rss_field = match rss {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    };

    Ok(format!(
        "{{\"name\":{name},\"statement\":{statement},\
\"public_inputs\":{public_inputs},\"private_inputs\":{private_inputs},\
\"estimated_constraints\":{estimated_constraints},\
\"actual_constraints\":{actual_constraints},\
\"circuit_bytes\":{circuit_bytes},\"proof_bytes\":{proof_bytes},\
\"vk_bytes\":{vk_bytes},\"pk_bytes\":{pk_bytes},\
\"decode_runs\":{runs},\"decode_warmup\":{warmup},\
\"prepare_ms_p50\":{p50},\"prepare_ms_p95\":{p95},\
\"prepare_ms_mean\":{mean},\"prepare_ms_min\":{min},\
\"prepare_ms_max\":{max},\"prepare_ms_samples\":[{samples}],\
\"proofs_match_canonical_prove\":{proofs_match},\
\"proof_verifies\":{verified},\
\"peak_rss_kib_at_case_end\":{rss_field}}}",
        name = json_string(case.name),
        statement = json_string(case.statement),
        public_inputs = case.circuit.public_count(),
        private_inputs = case.circuit.private_count(),
        proof_bytes = prepared_proof.len(),
        vk_bytes = vk.len(),
        pk_bytes = pk.len(),
        runs = runs,
        warmup = warmup,
        p50 = decode_stats.p50,
        p95 = decode_stats.p95,
        mean = decode_stats.mean,
        min = decode_stats.min,
        max = decode_stats.max,
        samples = sample_array(&decode_times),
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
        runs: 10,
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
        eprintln!("benchmarking prf PK decode ...");
        cases.push(prf_case()?);
    }
    if args.case == "t10" || args.case == "all" {
        eprintln!("benchmarking t10 PK decode ...");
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
\"benchmark\":\"pk-decode-batch-check-native-p50-p95\",\
\"setup\":\"development-fixed-seed-NOT-PRODUCTION\",\
\"seed_policy\":\"ChaCha20 ProverRng seeded per run index; reproducible, not secure\",\
\"case_selection\":{case_selection},\"runs\":{runs},\"warmup\":{warmup},\
\"benchmark_grade\":{benchmark_grade},\
\"parallel_feature\":{parallel_feature},\
\"rustc\":{rustc},\"target\":{target},\
\"peak_rss_kib\":{final_rss},\
\"peak_rss_source\":\"Linux /proc/self/status VmHWM; run each --case in its own process for a case-specific value\",\
\"constraints_note\":\"actual cs.num_constraints() is measured once per case and must equal the frozen 235 (prf) / 21212 (t10)\",\
\"decode_note\":\"prepare() is the checked RCG16B2K decode; parallel_feature selects ark-serialize/parallel for the batched point check\",\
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
