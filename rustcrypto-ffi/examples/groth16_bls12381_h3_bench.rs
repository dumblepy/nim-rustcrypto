//! Native p50/p95 benchmark for the experimental H3 PRF and T10 composite.
//!
//! This is **not** a production setup: the RNG seeds are fixed so runs are
//! reproducible. It measures this machine only and makes no cross-device
//! claim. Output is one JSON object on stdout and, optionally, a file.
//!
//! Cases (all canonical `RCCIRB2`):
//!
//! * `prf` — one H3 keyed-sponge PRF (`tag 9`). The domain is a circuit
//!   constant, key/context are private witness wires, and the PRF output is
//!   enforced equal to a public input. The expected public value is computed
//!   with the native reference helper `native_prf` (not injected into the
//!   gadget witness).
//! * `t10` — the T10 composite: 2 real fixed-depth-32 Merkle memberships,
//!   2 H3 PRFs, u128 bounded sums and 2-in/2-out conservation, 5 public inputs.
//!   The construction is the same as
//!   `tests/groth16_bls12381_prover.rs::t10_fixture`.
//!
//! Setup is measured `runs` times (not once); prove and verify are measured
//! `runs` times after `warmup` untimed iterations. p50/p95 are computed by
//! sorting the samples (nearest-rank, `round((n-1)*p)`), not confidence
//! intervals.
//!
//! Actual synthesized constraint counts are **not** re-recorded here: a
//! separate workstream owns automatic `cs.num_constraints()` capture. For T10
//! the frozen, independently measured value **21,212** is cited from
//! `tests/groth16_bls12381_prover.rs`; for the PRF gadget the measured value is
//! **237** (gadget alone, see `tests/groth16_bls12381_hash.rs`). The
//! `estimated_constraints` field is the conservative builder cost.
//!
//! Peak RSS is read from Linux `/proc/self/status` `VmHWM` at the end of the
//! case. Run each case in a separate process to get a case-specific value:
//!
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover --example groth16_bls12381_h3_bench -- \
//!   --case prf --runs 20 --warmup 2 --out /tmp/opencode/h3_bench_prf.json
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover --example groth16_bls12381_h3_bench -- \
//!   --case t10 --runs 20 --warmup 2 --out /tmp/opencode/h3_bench_t10.json
//! ```
use ark_bls12_381::Fr;
use rust_crypto_ffi::groth16_bls12381::VK_MAX_LEN;
use rust_crypto_ffi::groth16_bls12381_hash::{MERKLE_DEPTH, native_merkle_root32, native_prf};
use rust_crypto_ffi::groth16_bls12381_prover::{ProverRng, field_bytes, prove, setup, verify};
use rust_crypto_ffi::groth16_circuit::{Circuit, Wire};
use std::fmt::Write as _;
use std::time::Instant;

const PRF_ACTUAL_GADGET_CONSTRAINTS: usize = 237;
const T10_ACTUAL_CONSTRAINTS: usize = 21_212;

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
    actual_constraints_cited: Option<usize>,
    actual_constraints_source: &'static str,
}

fn prf_case() -> Result<Case, Box<dyn std::error::Error>> {
    let mut circuit = Circuit::new(1, 2).map_err(err)?;

    // Domain is a fixed circuit constant (public Fr bound into the circuit).
    let domain = fr(0x2222);
    let domain_wire = circuit.constant(field_bytes(&domain)).map_err(err)?;
    let key = circuit.private(0).map_err(err)?;
    let context = circuit.private(1).map_err(err)?;
    let output = circuit.prf(domain_wire, key, context).map_err(err)?;
    circuit
        .equal(
            output,
            circuit.public(0).map_err(err)?,
        )
        .map_err(err)?;

    // Test/reference values. The public digest comes from the native reference
    // helper; the witness holds only key/context and never the hash result.
    let key_value = fr(0x1111);
    let context_value = fr(0x3333);
    let digest = native_prf(key_value, domain, context_value);

    Ok(Case {
        name: "prf",
        statement:
            "prf(domain=const 0x2222, key=private0, context=private1) == public0 (tag 9)",
        circuit,
        public: field_bytes(&digest).to_vec(),
        private: [field_bytes(&key_value), field_bytes(&context_value)].concat(),
        actual_constraints_cited: Some(PRF_ACTUAL_GADGET_CONSTRAINTS),
        actual_constraints_source:
            "gadget-only cs.num_constraints()=237 measured in tests/groth16_bls12381_hash.rs; whole-circuit actual NOT MEASURED",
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

/// T10 composite, identical shape to the integration test fixture:
/// public = [root0, root1, prf0, prf1, total]
/// private = 65+65 Merkle wires + 3+3 PRF wires + 4 amounts = 140.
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

    // Deterministic test values, in private-slot order.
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
        statement:
            "2 Merkle32 + 2 PRF + u128 bounded_sum 2-in/2-out conservation (5 public)",
        circuit,
        public,
        private,
        actual_constraints_cited: Some(T10_ACTUAL_CONSTRAINTS),
        actual_constraints_source:
            "frozen test assert assert_eq!(actual, 21212) in tests/groth16_bls12381_prover.rs; not re-recorded by this example",
    })
}

fn run_case(
    case: &Case,
    runs: usize,
    warmup: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let estimated_constraints = case.circuit.estimated_constraints();
    let circuit_bytes = case.circuit.to_bytes().len();

    // ---- setup (measured `runs` times) ----
    for index in 0..warmup {
        let mut seed = [0x55u8; 32];
        seed[0] = index as u8;
        setup(&case.circuit, &mut ProverRng::from_entropy(&seed))
            .map_err(|e| format!("{} setup warmup: {e}", case.name))?;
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

    // ---- prove / verify (measured `runs` times) ----
    let mut last_proof = Vec::new();
    for index in 0..warmup {
        let mut seed = [0x66u8; 32];
        seed[0] = index as u8;
        last_proof = prove(
            &case.circuit,
            &last_pk,
            &case.public,
            &case.private,
            &mut ProverRng::from_entropy(&seed),
        )
        .map_err(|e| format!("{} prove warmup: {e}", case.name))?;
        assert_eq!(
            verify(&case.circuit, &last_vk, &last_proof, &case.public),
            0,
            "{} warmup proof did not verify",
            case.name
        );
    }
    let mut prove_times = Vec::with_capacity(runs);
    let mut verify_times = Vec::with_capacity(runs);
    let mut verify_all_ok = true;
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
        verify_all_ok &= status == 0;
    }
    if !verify_all_ok {
        return Err(format!("{} honest proof did not verify", case.name).into());
    }

    let setup_stats = stats(setup_times.clone());
    let prove_stats = stats(prove_times.clone());
    let verify_stats = stats(verify_times.clone());
    let rss = peak_rss_kib();

    let actual_field = match case.actual_constraints_cited {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    };
    let rss_field = match rss {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    };

    Ok(format!(
        "{{\"name\":{name},\"statement\":{statement},\
\"public_inputs\":{public_inputs},\"private_inputs\":{private_inputs},\
\"estimated_constraints\":{estimated_constraints},\
\"actual_constraints_cited\":{actual_field},\
\"actual_constraints_source\":{actual_source},\
\"circuit_bytes\":{circuit_bytes},\"proof_bytes\":{proof_bytes},\
\"vk_bytes\":{vk_bytes},\"pk_bytes\":{pk_bytes},\
\"setup_runs\":{runs},\"prove_runs\":{runs},\"verify_runs\":{runs},\
\"setup_ms_p50\":{setup_p50},\"setup_ms_p95\":{setup_p95},\
\"setup_ms_mean\":{setup_mean},\"setup_ms_min\":{setup_min},\
\"setup_ms_max\":{setup_max},\"setup_ms_samples\":[{setup_samples}],\
\"prove_ms_p50\":{prove_p50},\"prove_ms_p95\":{prove_p95},\
\"prove_ms_mean\":{prove_mean},\"prove_ms_min\":{prove_min},\
\"prove_ms_max\":{prove_max},\"prove_ms_samples\":[{prove_samples}],\
\"verify_ms_p50\":{verify_p50},\"verify_ms_p95\":{verify_p95},\
\"verify_ms_mean\":{verify_mean},\"verify_ms_min\":{verify_min},\
\"verify_ms_max\":{verify_max},\"verify_ms_samples\":[{verify_samples}],\
\"verify_all_ok\":{verify_all_ok},\
\"peak_rss_kib_at_case_end\":{rss_field}}}",
        name = json_string(case.name),
        statement = json_string(case.statement),
        public_inputs = case.circuit.public_count(),
        private_inputs = case.circuit.private_count(),
        actual_source = json_string(case.actual_constraints_source),
        proof_bytes = last_proof.len(),
        vk_bytes = last_vk.len(),
        pk_bytes = last_pk.len(),
        setup_p50 = setup_stats.p50,
        setup_p95 = setup_stats.p95,
        setup_mean = setup_stats.mean,
        setup_min = setup_stats.min,
        setup_max = setup_stats.max,
        setup_samples = sample_array(&setup_times),
        prove_p50 = prove_stats.p50,
        prove_p95 = prove_stats.p95,
        prove_mean = prove_stats.mean,
        prove_min = prove_stats.min,
        prove_max = prove_stats.max,
        prove_samples = sample_array(&prove_times),
        verify_p50 = verify_stats.p50,
        verify_p95 = verify_stats.p95,
        verify_mean = verify_stats.mean,
        verify_min = verify_stats.min,
        verify_max = verify_stats.max,
        verify_samples = sample_array(&verify_times),
    ))
}

fn err(code: i32) -> String {
    format!("circuit op rejected with status {code}")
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
            "  {} estimated_constraints={} circuit_bytes={}",
            case.name,
            case.circuit.estimated_constraints(),
            case.circuit.to_bytes().len()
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
\"benchmark\":\"h3-prf-native-p50-p95\",\
\"setup\":\"development-fixed-seed-NOT-PRODUCTION\",\
\"seed_policy\":\"ChaCha20 ProverRng seeded per run index; reproducible, not secure\",\
\"case_selection\":{case_selection},\"runs\":{runs},\"warmup\":{warmup},\
\"benchmark_grade\":{benchmark_grade},\
\"rustc\":{rustc},\"target\":{target},\
\"peak_rss_kib\":{final_rss},\
\"peak_rss_source\":\"Linux /proc/self/status VmHWM; run each --case in its own process for a case-specific value\",\
\"actual_constraints_note\":\"T10 actual 21212 is cited from the frozen integration test; this example does not auto-record cs.num_constraints()\",\
\"security_note\":\"experimental; no independent audit; not a production approval\",\
\"cases\":[{records}]}}",
        case_selection = json_string(&args.case),
        runs = args.runs,
        warmup = args.warmup,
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
