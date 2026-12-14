//! Native p50/p95 benchmark for the Groth16/BLS12-381 `RCG16B2K` checked decode
//! (`prepare`, i.e. the PK decode) with **cold vs warm** separation, a
//! `canonical prove` vs `prove_prepared` **decode share**, and the R05
//! prepared-memory estimate.
//!
//! This example is intentionally narrower than `groth16_bls12381_opt_bench`:
//! it measures the PK decode itself, then proves the same statement through
//! [`prove`] (which decodes the key on every call) and [`prove_prepared`]
//! (which does not). Because both paths use the same PK envelope, witness,
//! public inputs and per-run seed, the difference in prove time isolates the
//! decode cost on top of the prepared proof and the two proofs must be
//! byte-identical. Setup is performed once per case (fixed seed) and is not
//! part of the reported samples.
//!
//! Cases (canonical `RCCIRB2`, same shape as the integration tests):
//!
//! * `prf` — one H3 keyed-sponge PRF (`tag 9`). Actual constraints: **235**.
//! * `t10` — 2 real Merkle32 memberships, 2 PRFs, u128 bounded sums and
//!   2-in/2-out conservation. Actual constraints: **21,212**. Heavy: use 3 runs.
//!
//! This is profiling only. It does not claim a serial decode improvement; the
//! measurements are recorded as-is. The optional `--split` phase additionally
//! re-decodes the same envelope with an **example-local** mirror of the canonical
//! layout to separate unchecked point deserialization (including `x` recovery)
//! from the G1/G2 `Valid::batch_check` (on-curve/subgroup) that the production
//! `Reader` performs. It is not a production hook and does not change
//! `prepare`/`prove`; it is run after the prove samples so it cannot perturb
//! them. `--release` is expected. Build without
//! `groth16-bls12381-parallel` for the serial batch check and with it for the
//! rayon batch check; the JSON records which one was measured. The actual
//! constraint count is checked against the frozen value so a semantic
//! synthesis change fails the benchmark.
//!
//! Cold decode is the **first** `prepare` call in this process (1 sample);
//! warm decode is every later call. Run each `--case` in its own process so
//! the cold sample is not borrowed from a previous case.
//!
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover \
//!   --example groth16_bls12381_pk_decode_bench -- --case t10 --runs 3 --warmup 1
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover,groth16-bls12381-parallel \
//!   --example groth16_bls12381_pk_decode_bench -- --case t10 --runs 3 --warmup 1
//! # Optional deserialize/check split (adds one more decode per sample):
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover \
//!   --example groth16_bls12381_pk_decode_bench -- --case prf --runs 20 --warmup 2 --split
//! ```
use ark_bls12_381::{Fr, G1Affine, G2Affine};
use ark_serialize::{CanonicalDeserialize, Valid};
use rust_crypto_ffi::groth16_bls12381::VK_MAX_LEN;
use rust_crypto_ffi::groth16_bls12381_hash::{MERKLE_DEPTH, native_merkle_root32, native_prf};
use rust_crypto_ffi::groth16_bls12381_prover::{
    ProverRng, circuit_constraint_count, estimate_prepared_memory, field_bytes, prepare, prove,
    prove_prepared, setup, verify,
};
use rust_crypto_ffi::groth16_circuit::{Circuit, Wire};
use std::fmt::Write as _;
use std::time::Instant;

const PRF_ACTUAL_CONSTRAINTS: usize = 235;
const T10_ACTUAL_CONSTRAINTS: usize = 21_212;

const PARALLEL_FEATURE: bool = cfg!(feature = "groth16-bls12381-parallel");

/// BLS12-381 compressed point sizes from the canonical `RCG16B2K` layout.
/// These are only used by the example-local split mirror; the production
/// `Reader` uses the same 48/96-byte fields.
const SPLIT_G1_COMPRESSED_LEN: usize = 48;
const SPLIT_G2_COMPRESSED_LEN: usize = 96;
const SPLIT_DIGEST_LEN: usize = 32;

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

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1e3
}

/// Example-only cursor over the canonical `RCG16B2K` envelope. It parses only
/// the fixed header plus point counts; it does not validate anything and is
/// never used by the library. Its sole purpose is to let the benchmark mirror
/// the production `Reader` phases (unchecked deserialize, then batch check).
struct SplitCursor<'a> {
    bytes: &'a [u8],
}

impl<'a> SplitCursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.bytes.len() {
            return Err(format!(
                "split decode: need {n} bytes, only {} remain",
                self.bytes.len()
            ));
        }
        let (out, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(out)
    }

    fn u32(&mut self) -> Result<usize, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes(
            bytes
                .try_into()
                .map_err(|_| "split decode: invalid u32 field".to_string())?,
        ) as usize)
    }
}

struct SplitPointSlices<'a> {
    g1: Vec<&'a [u8]>,
    g2: Vec<&'a [u8]>,
}

/// Mirrors the point order of `load_key` (alpha, beta/gamma/delta, IC,
/// beta/delta G1, a/b_g1 query, b_g2 query, h/l query) without decoding.
fn collect_split_point_slices(bytes: &[u8]) -> Result<SplitPointSlices<'_>, String> {
    let mut r = SplitCursor { bytes };
    if r.take(8)? != b"RCG16B2K" {
        return Err("split decode: unexpected PK magic".to_string());
    }
    let _codec_version = r.u32()?;
    let _profile = r.u32()?;
    let _revision = r.u32()?;
    let _digest = r.take(SPLIT_DIGEST_LEN)?;
    let definition_len = r.u32()?;
    let _definition = r.take(definition_len)?;

    let mut slices = SplitPointSlices {
        g1: Vec::new(),
        g2: Vec::new(),
    };
    // alpha_g1
    slices.g1.push(r.take(SPLIT_G1_COMPRESSED_LEN)?);
    // beta_g2 / gamma_g2 / delta_g2
    for _ in 0..3 {
        slices.g2.push(r.take(SPLIT_G2_COMPRESSED_LEN)?);
    }
    // gamma_abc_g1
    let ic_count = r.u32()?;
    for _ in 0..ic_count {
        slices.g1.push(r.take(SPLIT_G1_COMPRESSED_LEN)?);
    }
    // beta_g1 / delta_g1
    for _ in 0..2 {
        slices.g1.push(r.take(SPLIT_G1_COMPRESSED_LEN)?);
    }
    // a_query / b_g1_query
    for _ in 0..2 {
        let count = r.u32()?;
        for _ in 0..count {
            slices.g1.push(r.take(SPLIT_G1_COMPRESSED_LEN)?);
        }
    }
    // b_g2_query
    let count = r.u32()?;
    for _ in 0..count {
        slices.g2.push(r.take(SPLIT_G2_COMPRESSED_LEN)?);
    }
    // h_query / l_query
    for _ in 0..2 {
        let count = r.u32()?;
        for _ in 0..count {
            slices.g1.push(r.take(SPLIT_G1_COMPRESSED_LEN)?);
        }
    }
    if !r.bytes.is_empty() {
        return Err(format!(
            "split decode: {} trailing bytes after the last query",
            r.bytes.len()
        ));
    }
    Ok(slices)
}

struct SplitSample {
    deserialize_g1_ms: f64,
    deserialize_g2_ms: f64,
    deserialize_ms: f64,
    check_g1_ms: f64,
    check_g2_ms: f64,
    check_ms: f64,
    total_ms: f64,
}

fn decode_split_once(slices: &SplitPointSlices<'_>) -> Result<SplitSample, String> {
    let total_start = Instant::now();

    let deserialize_start = Instant::now();
    let g1_start = Instant::now();
    let mut g1_points = Vec::with_capacity(slices.g1.len());
    for bytes in &slices.g1 {
        let mut reader = *bytes;
        let point = G1Affine::deserialize_compressed_unchecked(&mut reader)
            .map_err(|_| "split decode: G1 unchecked deserialize failed".to_string())?;
        if !reader.is_empty() {
            return Err("split decode: G1 point left trailing bytes".to_string());
        }
        g1_points.push(point);
    }
    let deserialize_g1_ms = elapsed_ms(g1_start);
    let g2_start = Instant::now();
    let mut g2_points = Vec::with_capacity(slices.g2.len());
    for bytes in &slices.g2 {
        let mut reader = *bytes;
        let point = G2Affine::deserialize_compressed_unchecked(&mut reader)
            .map_err(|_| "split decode: G2 unchecked deserialize failed".to_string())?;
        if !reader.is_empty() {
            return Err("split decode: G2 point left trailing bytes".to_string());
        }
        g2_points.push(point);
    }
    let deserialize_g2_ms = elapsed_ms(g2_start);
    let deserialize_ms = elapsed_ms(deserialize_start);

    let check_start = Instant::now();
    let check_g1_start = Instant::now();
    G1Affine::batch_check(g1_points.iter())
        .map_err(|_| "split decode: G1 batch check failed".to_string())?;
    let check_g1_ms = elapsed_ms(check_g1_start);
    let check_g2_start = Instant::now();
    G2Affine::batch_check(g2_points.iter())
        .map_err(|_| "split decode: G2 batch check failed".to_string())?;
    let check_g2_ms = elapsed_ms(check_g2_start);
    let check_ms = elapsed_ms(check_start);

    Ok(SplitSample {
        deserialize_g1_ms,
        deserialize_g2_ms,
        deserialize_ms,
        check_g1_ms,
        check_g2_ms,
        check_ms,
        total_ms: elapsed_ms(total_start),
    })
}

struct SplitReport {
    g1_points: usize,
    g2_points: usize,
    runs: usize,
    warmup: usize,
    deserialize_g1: Stats,
    deserialize_g2: Stats,
    deserialize: Stats,
    check_g1: Stats,
    check_g2: Stats,
    check: Stats,
    total: Stats,
}

fn measure_decode_split(
    pk: &[u8],
    runs: usize,
    warmup: usize,
) -> Result<SplitReport, Box<dyn std::error::Error>> {
    let slices = collect_split_point_slices(pk)?;
    let mut deserialize_g1 = Vec::with_capacity(runs);
    let mut deserialize_g2 = Vec::with_capacity(runs);
    let mut deserialize = Vec::with_capacity(runs);
    let mut check_g1 = Vec::with_capacity(runs);
    let mut check_g2 = Vec::with_capacity(runs);
    let mut check = Vec::with_capacity(runs);
    let mut total = Vec::with_capacity(runs);
    for index in 0..(runs + warmup) {
        let sample = decode_split_once(&slices)?;
        if index < warmup {
            continue;
        }
        deserialize_g1.push(sample.deserialize_g1_ms);
        deserialize_g2.push(sample.deserialize_g2_ms);
        deserialize.push(sample.deserialize_ms);
        check_g1.push(sample.check_g1_ms);
        check_g2.push(sample.check_g2_ms);
        check.push(sample.check_ms);
        total.push(sample.total_ms);
    }
    Ok(SplitReport {
        g1_points: slices.g1.len(),
        g2_points: slices.g2.len(),
        runs,
        warmup,
        deserialize_g1: stats(deserialize_g1),
        deserialize_g2: stats(deserialize_g2),
        deserialize: stats(deserialize),
        check_g1: stats(check_g1),
        check_g2: stats(check_g2),
        check: stats(check),
        total: stats(total),
    })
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

fn run_case(
    case: &Case,
    runs: usize,
    warmup: usize,
    split: bool,
) -> Result<String, Box<dyn std::error::Error>> {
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

    // ---- cold decode: the first `prepare` call in this process ----
    let cold_start = Instant::now();
    let mut prepared = prepare(&case.circuit, &pk)
        .map_err(|e| format!("{} prepare cold: {e}", case.name))?;
    let prepare_cold_ms = cold_start.elapsed().as_secs_f64() * 1e3;

    // Warm up the allocator/batch-check path after the single cold sample.
    for _ in 0..warmup {
        prepare(&case.circuit, &pk)
            .map_err(|e| format!("{} prepare warmup: {e}", case.name))?;
    }
    let mut prepare_warm_times = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        let key =
            prepare(&case.circuit, &pk).map_err(|e| format!("{} prepare: {e}", case.name))?;
        prepare_warm_times.push(start.elapsed().as_secs_f64() * 1e3);
        // Drop the previous key after the timing boundary.
        prepared = key;
    }

    // Warm up both prove paths with the same key material. The warmup proofs
    // are verified but not reported.
    for index in 0..warmup {
        let canonical = prove(
            &case.circuit,
            &pk,
            &case.public,
            &case.private,
            &mut seeded_rng(0x66, index as u8, index as u64),
        )
        .map_err(|e| format!("{} prove warmup: {e}", case.name))?;
        if verify(&case.circuit, &vk, &canonical, &case.public) != 0 {
            return Err(format!("{} prove warmup did not verify", case.name).into());
        }
        let cached = prove_prepared(
            &case.circuit,
            &prepared,
            &case.public,
            &case.private,
            &mut seeded_rng(0x67, index as u8, index as u64),
        )
        .map_err(|e| format!("{} prove_prepared warmup: {e}", case.name))?;
        if verify(&case.circuit, &vk, &cached, &case.public) != 0 {
            return Err(format!("{} prove_prepared warmup did not verify", case.name).into());
        }
    }

    // ---- same-run canonical prove vs prepared prove (decode share) ----
    //
    // Each run uses the same public/private assignment, the same PK envelope
    // and the same seed for both calls, so the only difference in work is the
    // checked `load_key` inside `prove`. The per-run difference is therefore
    // the decode cost paid by the canonical path; its ratio to the canonical
    // prove time is the decode share of a prove-every-call workload.
    let mut prove_canonical_times = Vec::with_capacity(runs);
    let mut prove_prepared_times = Vec::with_capacity(runs);
    let mut decode_share_ms = Vec::with_capacity(runs);
    let mut decode_share_ratio = Vec::with_capacity(runs);
    let mut all_canonical_verified = true;
    let mut all_prepared_verified = true;
    let mut proofs_match = true;
    let mut last_proof_len = 0usize;
    for run in 0..runs {
        let start = Instant::now();
        let canonical = prove(
            &case.circuit,
            &pk,
            &case.public,
            &case.private,
            &mut seeded_rng(0x66, 0, run as u64),
        )
        .map_err(|e| format!("{} prove: {e}", case.name))?;
        let canonical_ms = start.elapsed().as_secs_f64() * 1e3;
        prove_canonical_times.push(canonical_ms);
        all_canonical_verified &= verify(&case.circuit, &vk, &canonical, &case.public) == 0;
        last_proof_len = canonical.len();

        let start = Instant::now();
        let cached = prove_prepared(
            &case.circuit,
            &prepared,
            &case.public,
            &case.private,
            &mut seeded_rng(0x66, 0, run as u64),
        )
        .map_err(|e| format!("{} prove_prepared: {e}", case.name))?;
        let cached_ms = start.elapsed().as_secs_f64() * 1e3;
        prove_prepared_times.push(cached_ms);
        all_prepared_verified &= verify(&case.circuit, &vk, &cached, &case.public) == 0;
        proofs_match &= canonical == cached;

        let share_ms = canonical_ms - cached_ms;
        decode_share_ms.push(share_ms);
        decode_share_ratio.push(if canonical_ms > 0.0 {
            share_ms / canonical_ms
        } else {
            0.0
        });
    }
    if !all_canonical_verified || !all_prepared_verified {
        return Err(format!(
            "{} honest proof did not verify (canonical={}, prepared={})",
            case.name, all_canonical_verified, all_prepared_verified
        )
        .into());
    }
    if !proofs_match {
        return Err(format!(
            "{} prove and prove_prepared proof bytes differ",
            case.name
        )
        .into());
    }

    let cold_stats = stats(vec![prepare_cold_ms]);
    let warm_stats = stats(prepare_warm_times.clone());
    let canonical_stats = stats(prove_canonical_times.clone());
    let prepared_stats = stats(prove_prepared_times.clone());
    let share_ms_stats = stats(decode_share_ms.clone());
    let share_ratio_stats = stats(decode_share_ratio.clone());
    let warm_over_cold = if prepare_cold_ms > 0.0 {
        warm_stats.p50 / prepare_cold_ms
    } else {
        0.0
    };

    // ---- optional example-local deserialize / batch-check split ----
    //
    // This runs *after* every prove sample so it cannot perturb the decode
    // share. It mirrors the production point order, decodes with the same
    // `deserialize_compressed_unchecked` and validates with `Valid::batch_check`,
    // but it is not the library `Reader`: it excludes the structural header
    // checks, circuit byte comparison, circuit digest and PK envelope SHA-256.
    let split_json = if split {
        let report = measure_decode_split(&pk, runs, warmup)?;
        let total_over_prepare = if warm_stats.p50 > 0.0 {
            report.total.p50 / warm_stats.p50
        } else {
            0.0
        };
        format!(
            "{{\"g1_points\":{},\"g2_points\":{},\"runs\":{},\"warmup\":{},\
\"deserialize_g1_ms_p50\":{},\"deserialize_g1_ms_p95\":{},\
\"deserialize_g2_ms_p50\":{},\"deserialize_g2_ms_p95\":{},\
\"deserialize_ms_p50\":{},\"deserialize_ms_p95\":{},\
\"batch_check_g1_ms_p50\":{},\"batch_check_g1_ms_p95\":{},\
\"batch_check_g2_ms_p50\":{},\"batch_check_g2_ms_p95\":{},\
\"batch_check_ms_p50\":{},\"batch_check_ms_p95\":{},\
\"total_ms_p50\":{},\"total_ms_p95\":{},\
\"split_total_over_prepare_p50\":{},\
\"note\":\"example-local mirror of the RCG16B2K point order; excludes structural header/digest checks and the prepare() PK SHA-256; not a production hook\"}}",
            report.g1_points,
            report.g2_points,
            report.runs,
            report.warmup,
            report.deserialize_g1.p50,
            report.deserialize_g1.p95,
            report.deserialize_g2.p50,
            report.deserialize_g2.p95,
            report.deserialize.p50,
            report.deserialize.p95,
            report.check_g1.p50,
            report.check_g1.p95,
            report.check_g2.p50,
            report.check_g2.p95,
            report.check.p50,
            report.check.p95,
            report.total.p50,
            report.total.p95,
            total_over_prepare,
        )
    } else {
        "null".to_string()
    };

    // R05 conservative accounting estimate. These are budget bytes, not RSS.
    let estimate = estimate_prepared_memory(&case.circuit, pk.len());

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
\"prepare_cold_runs\":1,\"prepare_cold_ms\":{cold_ms},\
\"prepare_warm_runs\":{runs},\"prepare_warmup\":{warmup},\
\"prepare_warm_ms_p50\":{warm_p50},\"prepare_warm_ms_p95\":{warm_p95},\
\"prepare_warm_ms_mean\":{warm_mean},\"prepare_warm_ms_min\":{warm_min},\
\"prepare_warm_ms_max\":{warm_max},\"prepare_warm_ms_samples\":[{warm_samples}],\
\"prepare_warm_over_cold_ratio_p50\":{warm_over_cold},\
\"prepare_ms_p50\":{warm_p50},\"prepare_ms_p95\":{warm_p95},\
\"prepare_ms_mean\":{warm_mean},\"prepare_ms_min\":{warm_min},\
\"prepare_ms_max\":{warm_max},\"prepare_ms_samples\":[{warm_samples}],\
\"prove_canonical_runs\":{runs},\
\"prove_canonical_ms_p50\":{canonical_p50},\"prove_canonical_ms_p95\":{canonical_p95},\
\"prove_canonical_ms_mean\":{canonical_mean},\"prove_canonical_ms_min\":{canonical_min},\
\"prove_canonical_ms_max\":{canonical_max},\
\"prove_canonical_ms_samples\":[{canonical_samples}],\
\"prove_prepared_runs\":{runs},\
\"prove_prepared_ms_p50\":{prepared_p50},\"prove_prepared_ms_p95\":{prepared_p95},\
\"prove_prepared_ms_mean\":{prepared_mean},\"prove_prepared_ms_min\":{prepared_min},\
\"prove_prepared_ms_max\":{prepared_max},\
\"prove_prepared_ms_samples\":[{prepared_samples}],\
\"decode_share_ms_p50\":{share_p50},\"decode_share_ms_p95\":{share_p95},\
\"decode_share_ms_mean\":{share_mean},\"decode_share_ms_min\":{share_min},\
\"decode_share_ms_max\":{share_max},\"decode_share_ms_samples\":[{share_samples}],\
\"decode_share_ratio_p50\":{ratio_p50},\"decode_share_ratio_p95\":{ratio_p95},\
\"decode_share_ratio_mean\":{ratio_mean},\
\"decode_share_ratio_samples\":[{ratio_samples}],\
\"decode_share_from_p50\":{share_from_p50},\
\"decode_split\":{split_json},\
\"estimated_memory\":{{\"reservation_bytes\":{reservation_bytes},\
\"parsed_bytes\":{parsed_bytes},\"decode_scratch_bytes\":{decode_scratch_bytes},\
\"prepared_envelope_bytes\":{envelope_bytes}}},\
\"all_canonical_proofs_verify\":{all_canonical_verified},\
\"all_prepared_proofs_verify\":{all_prepared_verified},\
\"proofs_match_canonical_prove\":{proofs_match},\
\"peak_rss_kib_at_case_end\":{rss_field}}}",
        name = json_string(case.name),
        statement = json_string(case.statement),
        public_inputs = case.circuit.public_count(),
        private_inputs = case.circuit.private_count(),
        proof_bytes = last_proof_len,
        vk_bytes = vk.len(),
        pk_bytes = pk.len(),
        cold_ms = cold_stats.p50,
        runs = runs,
        warmup = warmup,
        warm_p50 = warm_stats.p50,
        warm_p95 = warm_stats.p95,
        warm_mean = warm_stats.mean,
        warm_min = warm_stats.min,
        warm_max = warm_stats.max,
        warm_samples = sample_array(&prepare_warm_times),
        warm_over_cold = warm_over_cold,
        canonical_p50 = canonical_stats.p50,
        canonical_p95 = canonical_stats.p95,
        canonical_mean = canonical_stats.mean,
        canonical_min = canonical_stats.min,
        canonical_max = canonical_stats.max,
        canonical_samples = sample_array(&prove_canonical_times),
        prepared_p50 = prepared_stats.p50,
        prepared_p95 = prepared_stats.p95,
        prepared_mean = prepared_stats.mean,
        prepared_min = prepared_stats.min,
        prepared_max = prepared_stats.max,
        prepared_samples = sample_array(&prove_prepared_times),
        share_p50 = share_ms_stats.p50,
        share_p95 = share_ms_stats.p95,
        share_mean = share_ms_stats.mean,
        share_min = share_ms_stats.min,
        share_max = share_ms_stats.max,
        share_samples = sample_array(&decode_share_ms),
        ratio_p50 = share_ratio_stats.p50,
        ratio_p95 = share_ratio_stats.p95,
        ratio_mean = share_ratio_stats.mean,
        ratio_samples = sample_array(&decode_share_ratio),
        share_from_p50 = if canonical_stats.p50 > 0.0 {
            share_ms_stats.p50 / canonical_stats.p50
        } else {
            0.0
        },
        reservation_bytes = estimate.reservation_bytes,
        parsed_bytes = estimate.parsed_bytes,
        decode_scratch_bytes = estimate.decode_scratch_bytes,
        envelope_bytes = pk.len(),
        all_canonical_verified = all_canonical_verified,
        all_prepared_verified = all_prepared_verified,
        proofs_match = proofs_match,
        split_json = split_json,
    ))
}

struct Args {
    case: String,
    runs: usize,
    warmup: usize,
    out: Option<String>,
    split: bool,
}

fn parse_args() -> Result<Args, Box<dyn std::error::Error>> {
    let mut args = Args {
        case: "all".to_string(),
        runs: 10,
        warmup: 2,
        out: None,
        split: false,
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
            "--split" => {
                args.split = true;
            }
            "--help" | "-h" => {
                return Err(
                    "usage: --case prf|t10|all [--runs N] [--warmup N] [--out PATH] [--split]"
                        .into(),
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
        records.push(run_case(case, args.runs, args.warmup, args.split)?);
    }

    let final_rss = match peak_rss_kib() {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    };
    let benchmark_grade = args.runs >= 20 && args.warmup >= 2;
    let json = format!(
        "{{\"profile\":\"groth16-bls12381-rccirb2-rcg16b2\",\
\"benchmark\":\"pk-decode-cold-warm-decode-share-native-p50-p95\",\
\"setup\":\"development-fixed-seed-NOT-PRODUCTION\",\
\"seed_policy\":\"ChaCha20 ProverRng seeded per run index; reproducible, not secure\",\
\"case_selection\":{case_selection},\"runs\":{runs},\"warmup\":{warmup},\
\"benchmark_grade\":{benchmark_grade},\
\"parallel_feature\":{parallel_feature},\
\"rustc\":{rustc},\"target\":{target},\
\"peak_rss_kib\":{final_rss},\
\"peak_rss_source\":\"Linux /proc/self/status VmHWM; run each --case in its own process for a case-specific value\",\
\"constraints_note\":\"actual cs.num_constraints() is measured once per case and must equal the frozen 235 (prf) / 21212 (t10)\",\
\"cold_note\":\"prepare_cold_ms is the first prepare() call in this process (1 sample, includes cold page/allocator effects); prepare_warm_* is every later call. Run one --case per process for a process-cold sample.\",\
\"decode_note\":\"prepare() is the checked RCG16B2K decode; parallel_feature selects ark-serialize/parallel for the batched point check\",\
\"decode_share_note\":\"per run, decode_share_ms = prove() - prove_prepared() with the same PK envelope, public/private assignment and seed; decode_share_ratio = decode_share_ms / prove(). It isolates load_key on top of the prepared proof, not synthesis/FFT/MSM alone.\",\
\"decode_split_note\":\"set by --split; example-local mirror of the RCG16B2K point order that times unchecked deserialize vs G1/G2 Valid::batch_check after all prove samples. It excludes structural header/digest checks and the prepare() PK SHA-256, and is not a production hook. Only present when --split is passed.\",\
\"split_requested\":{split_requested},\
\"memory_note\":\"estimated_memory is the R05 conservative accounting budget (parsed_bytes + decode_scratch_bytes + envelope), not RSS or WASM linear memory; it excludes prove-time MSM/FFT scratch, caller buffers and allocator fragmentation\",\
\"security_note\":\"experimental; no independent audit; not a production approval\",\
\"cases\":[{records}]}}",
        case_selection = json_string(&args.case),
        runs = args.runs,
        warmup = args.warmup,
        benchmark_grade = benchmark_grade,
        split_requested = args.split,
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
