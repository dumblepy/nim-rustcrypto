//! Cold/warm/k and params-cache interaction matrix for the opt-in Zakura
//! namespace.
//!
//! This is a measurement probe, not an acceptance gate and not a security
//! evaluation. Everything runs in one native process, so "cold prepare" below
//! means "first prepare for this k inside this process", not a cold OS page
//! cache, a fresh allocator, or a fresh CPU state.
//!
//! Run:
//!
//! ```bash
//! cd rustcrypto-ffi
//! cargo run --locked --release --no-default-features --features zakura \
//!   --example zakura_matrix_bench
//! ```
//!
//! Environment:
//!
//! - `ZAKURA_MATRIX_RUNS` (default `3`): measured warm prove/verify runs.
//! - `ZAKURA_MATRIX_WARM_RUNS` (default `5`): explicit warm-repeat runs.
//! - `ZAKURA_MATRIX_WARMUP` (default `1`): untimed warmup prove/verify
//!   iterations per measured handle.
//! - `ZAKURA_MATRIX_ZERO_CHECK_KS` (default empty): optional comma-separated
//!   `k` values for an upstream `prepare_zero_checks` capability probe.
//! - `ZAKURA_MATRIX_RESOURCE_PROBE` (default `0`): when `1`, run an explicit
//!   witness-length and `MAX_HANDLES` resource-limit probe at the end.
//! - `ZAKURA_MATRIX_SKIP_AUX` (default `0`): when `1`, skip the explicit
//!   warm-repeat and multi-handle scenarios for shorter measurement runs.
//! - `ZAKURA_MATRIX_KS` (default `8,9,10,11,12`): cubic and range-u64 k sweep.
//! - `ZAKURA_MATRIX_MERKLE_KS` (default `11`): fixed depth-32 Merkle k sweep.
//! - `ZAKURA_MATRIX_ARB_MERKLE_KS` (default `11`): arbitrary-depth Merkle k
//!   sweep. Set `11,12,13` to opt in to the expensive k=12/13 cases; k>=12
//!   uses a single measured iteration.
//! - `ZAKURA_MATRIX_INTERLEAVE_KS` (default `8,9,10,11,8`): params-cache
//!   probe. The final `8` is the repeated prepare.
//! - `ZAKURA_MATRIX_MAX_PREPARES` (default `32`): hard cap on `prepare`
//!   calls. If the cap is reached the remaining cases are recorded as skipped
//!   and the process exits nonzero instead of silently truncating.
//! - `ZAKURA_MATRIX_JSONL` (optional): write JSONL to this path instead of
//!   stdout. The table always goes to stdout.
//!
//! Output is one table plus JSONL records with the stable schema
//! `zakura-matrix/v1`. Honest proof/verify failures, unexpected acceptance of
//! the tampered proof, release failures, and skipped cases make the process
//! exit nonzero.
//!
//! The registry caches deterministic params for at most four `k` values
//! (`MAX_PARAMS_CACHE`). The interleave probe runs before the sweeps so its
//! `8,9,10,11,8` sequence sees a deterministic four-entry cache. Later
//! `repeat_for_k` labels only mean "a prepare for this k already happened in
//! this process"; they do not assert that the params entry survived eviction.
//! No timing is attributed to a cache hit beyond what the API exposes.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::circuits::{MERKLE_DEPTH, cubic_output, merkle_root};
use rust_crypto_ffi::zakura::codec::{EnvelopeHeader, encode_field, encode_instances};
use rust_crypto_ffi::zakura::gadget_circuits::{
    ARBITRARY_DEPTH_MERKLE_MAX_DEPTH, native_arbitrary_merkle_root,
};
use rust_crypto_ffi::zakura::profile::{
    CIRCUIT_ARBITRARY_DEPTH_MERKLE, CIRCUIT_CUBIC, CIRCUIT_MERKLE_MEMBERSHIP, CIRCUIT_RANGE_U64,
    MAX_WITNESS_LEN, PROFILE_VESTA_IPA, profile_for,
};
use rust_crypto_ffi::zakura::registry::{
    DigestKind, MAX_HANDLES, digest_for_handle, prepare, prepare_zero_checks, prove, release,
    verify,
};
use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::time::Instant;

const SCHEMA: &str = "zakura-matrix/v1";

fn instances_for(circuit_id: u32, k: u32, values: &[Fp]) -> Vec<u8> {
    let profile = profile_for(circuit_id).expect("built-in profile");
    assert_eq!(profile.instance_columns.len(), 1);
    assert_eq!(profile.instance_columns[0], values.len());
    let header = EnvelopeHeader::new(PROFILE_VESTA_IPA, circuit_id, profile.circuit_version, k)
        .expect("profile id");
    encode_instances(&header, &[values.to_vec()]).expect("encode instances")
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[(byte >> 4) as usize]));
        out.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    out
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out
}

fn json_u32_list(values: &[u32]) -> String {
    let joined = values
        .iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(",");
    format!("[{joined}]")
}

fn env_usize(name: &str, default: usize) -> usize {
    match std::env::var(name) {
        Ok(value) => match value.parse::<usize>() {
            Ok(parsed) if parsed > 0 => parsed,
            _ => {
                eprintln!("warning: invalid {name}={value:?}; using {default}");
                default
            }
        },
        Err(_) => default,
    }
}

fn env_u32_list(name: &str, default: &str) -> Result<Vec<u32>, String> {
    let raw = std::env::var(name).unwrap_or_else(|_| default.to_string());
    let mut values = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let value = part
            .parse::<u32>()
            .map_err(|_| format!("{name} contains a non-u32 value: {part:?}"))?;
        values.push(value);
    }
    Ok(values)
}

struct Stats {
    runs: usize,
    p50_ms: f64,
    p95_ms: f64,
    min_ms: f64,
    max_ms: f64,
}

fn percentile_nearest_rank(sorted: &[f64], pct: usize) -> f64 {
    assert!(!sorted.is_empty(), "percentile requires at least one value");
    assert!((1..=100).contains(&pct), "percentile must be in 1..=100");
    let rank = (pct * sorted.len() + 99) / 100;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn stats(mut values: Vec<f64>) -> Stats {
    assert!(!values.is_empty(), "stats requires at least one value");
    values.sort_by(|left, right| left.total_cmp(right));
    let runs = values.len();
    let p50_ms = if runs % 2 == 1 {
        values[runs / 2]
    } else {
        (values[runs / 2 - 1] + values[runs / 2]) / 2.0
    };
    Stats {
        runs,
        p50_ms,
        p95_ms: percentile_nearest_rank(&values, 95),
        min_ms: values[0],
        max_ms: values[runs - 1],
    }
}

struct Case {
    name: &'static str,
    circuit_id: u32,
    witness: Vec<u8>,
    public_values: Vec<Fp>,
}

impl Case {
    fn instances(&self, k: u32) -> Vec<u8> {
        instances_for(self.circuit_id, k, &self.public_values)
    }
}

fn cubic_case() -> Case {
    let x = Fp::from(3);
    Case {
        name: "cubic",
        circuit_id: CIRCUIT_CUBIC,
        witness: encode_field(x).to_vec(),
        public_values: vec![cubic_output(x)],
    }
}

fn range_u64_case() -> Case {
    let amount = 1_234_567_890u64;
    Case {
        name: "range-u64",
        circuit_id: CIRCUIT_RANGE_U64,
        witness: amount.to_le_bytes().to_vec(),
        public_values: vec![Fp::from(amount)],
    }
}

fn merkle_membership_case() -> Case {
    let leaf = Fp::from(0x1234);
    let mut siblings = [Fp::ZERO; MERKLE_DEPTH];
    let mut directions = [false; MERKLE_DEPTH];
    for index in 0..MERKLE_DEPTH {
        siblings[index] = Fp::from((index as u64) + 7);
        directions[index] = index % 2 == 0;
    }
    let root = merkle_root(leaf, &siblings, &directions);
    let mut witness = encode_field(leaf).to_vec();
    for sibling in siblings {
        witness.extend_from_slice(&encode_field(sibling));
    }
    for direction in directions {
        witness.push(u8::from(direction));
    }
    Case {
        name: "merkle-membership-32",
        circuit_id: CIRCUIT_MERKLE_MEMBERSHIP,
        witness,
        public_values: vec![root],
    }
}

fn arbitrary_depth_merkle_case() -> Case {
    let depth = 3usize;
    let leaf = Fp::from(0x77);
    let mut siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
    let mut directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
    siblings[0] = Fp::from(11);
    siblings[1] = Fp::from(12);
    siblings[2] = Fp::from(13);
    directions[0] = true;
    directions[2] = true;
    let root = native_arbitrary_merkle_root(leaf, &siblings, &directions, depth);
    let mut witness = vec![depth as u8];
    witness.extend_from_slice(&encode_field(leaf));
    for sibling in siblings {
        witness.extend_from_slice(&encode_field(sibling));
    }
    for direction in directions {
        witness.push(u8::from(direction));
    }
    Case {
        name: "arbitrary-depth-merkle",
        circuit_id: CIRCUIT_ARBITRARY_DEPTH_MERKLE,
        witness,
        public_values: vec![root, Fp::from(depth as u64)],
    }
}

struct Row {
    scenario: &'static str,
    circuit: &'static str,
    circuit_id: u32,
    k: u32,
    prepare_kind: &'static str,
    prepare_ms: Option<f64>,
    prove: Option<Stats>,
    verify: Option<Stats>,
    proof_bytes: Option<usize>,
    params_digest: Option<String>,
    vk_digest: Option<String>,
    verify_expected: Option<&'static str>,
    verify_observed_accepts: Option<usize>,
    post_release_verify_ms: Option<f64>,
    post_release_verify_ok: Option<bool>,
    zero_check_armed: Option<bool>,
    ok: bool,
    note: String,
}

impl Row {
    fn skeleton(scenario: &'static str, case: &Case, k: u32) -> Self {
        Self {
            scenario,
            circuit: case.name,
            circuit_id: case.circuit_id,
            k,
            prepare_kind: "not_prepared",
            prepare_ms: None,
            prove: None,
            verify: None,
            proof_bytes: None,
            params_digest: None,
            vk_digest: None,
            verify_expected: None,
            verify_observed_accepts: None,
            post_release_verify_ms: None,
            post_release_verify_ok: None,
            zero_check_armed: None,
            ok: false,
            note: String::new(),
        }
    }

    fn skipped(scenario: &'static str, case: &Case, k: u32, note: impl Into<String>) -> Self {
        let mut row = Self::skeleton(scenario, case, k);
        row.note = note.into();
        row
    }

    fn stamp_prepare(&mut self, prepared: &Prepared) {
        self.prepare_kind = prepared.kind;
        self.prepare_ms = Some(prepared.ms);
        self.params_digest = Some(prepared.params_digest.clone());
        self.vk_digest = Some(prepared.vk_digest.clone());
    }

    fn to_json(&self) -> String {
        let (prove_runs, prove_p50, prove_p95, prove_min, prove_max) =
            stats_json(self.prove.as_ref());
        let (verify_runs, verify_p50, verify_p95, verify_min, verify_max) =
            stats_json(self.verify.as_ref());
        format!(
            concat!(
                "{{\"schema\":\"{}\",\"record\":\"measurement\",",
                "\"scenario\":\"{}\",\"circuit\":\"{}\",\"circuit_id\":{},",
                "\"k\":{},\"prepare_kind\":\"{}\",\"prepare_scope\":\"within_process\",",
                "\"prepare_ms\":{},",
                "\"prove_runs\":{},\"prove_p50_ms\":{},\"prove_p95_ms\":{},",
                "\"prove_min_ms\":{},\"prove_max_ms\":{},",
                "\"verify_runs\":{},\"verify_p50_ms\":{},\"verify_p95_ms\":{},",
                "\"verify_min_ms\":{},\"verify_max_ms\":{},",
                "\"proof_bytes\":{},\"params_digest\":{},\"vk_digest\":{},",
                "\"verify_expected\":{},\"verify_observed_accepts\":{},",
                "\"post_release_verify_ms\":{},\"post_release_verify_ok\":{},",
                "\"zero_check_armed\":{},",
                "\"ok\":{},\"note\":\"{}\"}}"
            ),
            SCHEMA,
            json_escape(self.scenario),
            json_escape(self.circuit),
            self.circuit_id,
            self.k,
            self.prepare_kind,
            opt_f64(self.prepare_ms),
            prove_runs,
            prove_p50,
            prove_p95,
            prove_min,
            prove_max,
            verify_runs,
            verify_p50,
            verify_p95,
            verify_min,
            verify_max,
            opt_usize(self.proof_bytes),
            opt_str(self.params_digest.as_deref()),
            opt_str(self.vk_digest.as_deref()),
            opt_str(self.verify_expected),
            opt_usize(self.verify_observed_accepts),
            opt_f64(self.post_release_verify_ms),
            opt_bool(self.post_release_verify_ok),
            opt_bool(self.zero_check_armed),
            self.ok,
            json_escape(&self.note),
        )
    }
}

fn stats_json(stats: Option<&Stats>) -> (usize, String, String, String, String) {
    match stats {
        Some(stats) => (
            stats.runs,
            format!("{:.3}", stats.p50_ms),
            format!("{:.3}", stats.p95_ms),
            format!("{:.3}", stats.min_ms),
            format!("{:.3}", stats.max_ms),
        ),
        None => (
            0,
            "null".to_string(),
            "null".to_string(),
            "null".to_string(),
            "null".to_string(),
        ),
    }
}

fn opt_f64(value: Option<f64>) -> String {
    value
        .map(|value| format!("{value:.3}"))
        .unwrap_or_else(|| "null".to_string())
}

fn opt_usize(value: Option<usize>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_string())
}

fn opt_bool(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    }
}

fn opt_str(value: Option<&str>) -> String {
    match value {
        Some(value) => format!("\"{}\"", json_escape(value)),
        None => "null".to_string(),
    }
}

struct Prepared {
    handle: u64,
    ms: f64,
    kind: &'static str,
    params_digest: String,
    vk_digest: String,
}

struct Runner {
    rows: Vec<Row>,
    jsonl: Vec<String>,
    prepare_calls: usize,
    max_prepares: usize,
    params_seen: HashSet<u32>,
    failures: usize,
    unexpected_accepts: usize,
    skipped: usize,
    start: Instant,
}

impl Runner {
    fn new(header: String, max_prepares: usize) -> Self {
        Self {
            rows: Vec::new(),
            jsonl: vec![header],
            prepare_calls: 0,
            max_prepares,
            params_seen: HashSet::new(),
            failures: 0,
            unexpected_accepts: 0,
            skipped: 0,
            start: Instant::now(),
        }
    }

    fn cap_reached(&self) -> bool {
        self.prepare_calls >= self.max_prepares
    }

    fn prepare_one(&mut self, circuit_id: u32, k: u32) -> Result<Prepared, String> {
        if self.cap_reached() {
            return Err(format!(
                "prepared-handle cap reached ({}/{})",
                self.prepare_calls, self.max_prepares
            ));
        }
        let first_for_k = !self.params_seen.contains(&k);
        self.prepare_calls += 1;
        let start = Instant::now();
        let handle =
            prepare(circuit_id, 1, k).map_err(|error| format!("prepare failed: {error:?}"))?;
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        self.params_seen.insert(k);

        let params_digest = match digest_for_handle(handle, DigestKind::Params) {
            Ok(digest) => digest,
            Err(error) => {
                let _ = release(handle);
                return Err(format!("params digest failed: {error:?}"));
            }
        };
        let vk_digest = match digest_for_handle(handle, DigestKind::VerifyingKey) {
            Ok(digest) => digest,
            Err(error) => {
                let _ = release(handle);
                return Err(format!("vk digest failed: {error:?}"));
            }
        };
        Ok(Prepared {
            handle,
            ms,
            kind: if first_for_k {
                "first_for_k"
            } else {
                "repeat_for_k"
            },
            params_digest: hex(&params_digest),
            vk_digest: hex(&vk_digest),
        })
    }

    fn push(&mut self, row: Row) {
        self.jsonl.push(row.to_json());
        self.rows.push(row);
    }

    fn success(&mut self, row: Row) {
        debug_assert!(row.ok, "success row must be marked ok");
        self.push(row);
    }

    fn failure(&mut self, row: Row) {
        self.failures += 1;
        self.push(row);
    }

    fn skip(&mut self, row: Row) {
        self.skipped += 1;
        self.push(row);
    }

    fn unexpected_accept(&mut self, row: Row) {
        self.unexpected_accepts += 1;
        self.push(row);
    }
}

struct Measured {
    prove: Stats,
    verify: Stats,
    proof_bytes: usize,
    accepts: usize,
    last_proof: Vec<u8>,
}

fn measure_handle(
    handle: u64,
    witness: &[u8],
    instances: &[u8],
    runs: usize,
    warmup_runs: usize,
) -> Result<Measured, String> {
    // Untimed warm-up proofs so measured iterations do not carry one-time
    // per-handle proving caches.
    for warmup_index in 0..warmup_runs {
        let warmup = prove(handle, witness, instances)
            .map_err(|error| format!("warmup prove {}: {error:?}", warmup_index + 1))?;
        let warmup_ok = verify(handle, &warmup, instances)
            .map_err(|error| format!("warmup verify {}: {error:?}", warmup_index + 1))?;
        if !warmup_ok {
            return Err(format!(
                "warmup proof {} did not verify",
                warmup_index + 1
            ));
        }
    }

    let mut prove_times = Vec::with_capacity(runs);
    let mut verify_times = Vec::with_capacity(runs);
    let mut proof = Vec::new();
    let mut accepts = 0usize;
    for index in 0..runs {
        let start = Instant::now();
        proof = prove(handle, witness, instances)
            .map_err(|error| format!("prove run {}: {error:?}", index + 1))?;
        prove_times.push(start.elapsed().as_secs_f64() * 1000.0);

        let start = Instant::now();
        let accepted = verify(handle, &proof, instances)
            .map_err(|error| format!("verify run {}: {error:?}", index + 1))?;
        verify_times.push(start.elapsed().as_secs_f64() * 1000.0);
        if accepted {
            accepts += 1;
        } else {
            return Err(format!("verify run {} returned false", index + 1));
        }
    }

    Ok(Measured {
        proof_bytes: proof.len(),
        last_proof: proof,
        prove: stats(prove_times),
        verify: stats(verify_times),
        accepts,
    })
}

fn profile_accepts(case: &Case, k: u32) -> bool {
    profile_for(case.circuit_id)
        .map(|profile| profile.validate_k(k).is_ok())
        .unwrap_or(false)
}

fn profile_k_bounds(case: &Case) -> Option<(u32, u32)> {
    profile_for(case.circuit_id).map(|profile| (profile.min_k, profile.max_k))
}

fn run_prepare_only(
    runner: &mut Runner,
    case: &Case,
    k: u32,
    scenario: &'static str,
    note: String,
) {
    if !profile_accepts(case, k) {
        let bounds = profile_k_bounds(case)
            .map(|(min, max)| format!("{min}..={max}"))
            .unwrap_or_else(|| "unknown".to_string());
        runner.skip(Row::skipped(
            scenario,
            case,
            k,
            format!("{note}; k rejected by profile (supported {bounds})"),
        ));
        return;
    }

    match runner.prepare_one(case.circuit_id, k) {
        Ok(prepared) => {
            let release_result =
                release(prepared.handle).map_err(|error| format!("release failed: {error:?}"));
            let mut row = Row::skeleton(scenario, case, k);
            row.stamp_prepare(&prepared);
            row.note = match &release_result {
                Ok(()) => format!("{note}; handle released"),
                Err(error) => format!("{note}; {error}"),
            };
            if release_result.is_ok() {
                row.ok = true;
                runner.success(row);
            } else {
                runner.failure(row);
            }
        }
        Err(error) => {
            let mut row = Row::skeleton(scenario, case, k);
            row.note = format!("{note}; {error}");
            runner.failure(row);
        }
    }
}

fn measure_case_k(
    runner: &mut Runner,
    case: &Case,
    k: u32,
    runs: usize,
    warmup: usize,
    scenario: &'static str,
    note: String,
) {
    if runner.cap_reached() {
        runner.skip(Row::skipped(
            scenario,
            case,
            k,
            format!(
                "prepared-handle cap reached ({}/{}); case skipped",
                runner.prepare_calls, runner.max_prepares
            ),
        ));
        return;
    }
    if !profile_accepts(case, k) {
        let bounds = profile_k_bounds(case)
            .map(|(min, max)| format!("{min}..={max}"))
            .unwrap_or_else(|| "unknown".to_string());
        runner.skip(Row::skipped(
            scenario,
            case,
            k,
            format!("k rejected by profile (supported {bounds})"),
        ));
        return;
    }

    let instances = case.instances(k);
    let prepared = match runner.prepare_one(case.circuit_id, k) {
        Ok(prepared) => prepared,
        Err(error) => {
            let mut row = Row::skeleton(scenario, case, k);
            row.note = format!("{error}");
            runner.failure(row);
            return;
        }
    };

    let measured = measure_handle(prepared.handle, &case.witness, &instances, runs, warmup);
    let release_result =
        release(prepared.handle).map_err(|error| format!("release failed: {error:?}"));

    let mut row = Row::skeleton(scenario, case, k);
    row.stamp_prepare(&prepared);
    row.note = if note.is_empty() {
        "warm prove/verify repeated on one handle".to_string()
    } else {
        note
    };

    match (measured, release_result) {
        (Ok(measured), Ok(())) => {
            row.prove = Some(measured.prove);
            row.verify = Some(measured.verify);
            row.proof_bytes = Some(measured.proof_bytes);
            row.verify_expected = Some("accept");
            row.verify_observed_accepts = Some(measured.accepts);
            row.ok = true;
            runner.success(row);
        }
        (Ok(measured), Err(error)) => {
            row.prove = Some(measured.prove);
            row.verify = Some(measured.verify);
            row.proof_bytes = Some(measured.proof_bytes);
            row.verify_expected = Some("accept");
            row.verify_observed_accepts = Some(measured.accepts);
            row.note.push_str(&format!("; {error}"));
            runner.failure(row);
        }
        (Err(error), release_result) => {
            row.note.push_str(&format!("; {error}"));
            if let Err(release_error) = release_result {
                row.note.push_str(&format!("; {release_error}"));
            }
            runner.failure(row);
        }
    }
}

fn sweep(
    runner: &mut Runner,
    case: &Case,
    ks: &[u32],
    runs: usize,
    warmup: usize,
    scenario: &'static str,
) {
    for &k in ks {
        if runner.cap_reached() {
            runner.skip(Row::skipped(
                scenario,
                case,
                k,
                format!(
                    "prepared-handle cap reached ({}/{}); remaining k values skipped",
                    runner.prepare_calls, runner.max_prepares
                ),
            ));
            break;
        }
        // Merkle keygen/params dominate at k>=12. Keep the opt-in case to a
        // single measured iteration so an accidental large list stays bounded.
        let expensive_merkle = matches!(
            case.circuit_id,
            CIRCUIT_MERKLE_MEMBERSHIP | CIRCUIT_ARBITRARY_DEPTH_MERKLE
        ) && k >= 12;
        let case_runs = if expensive_merkle { 1 } else { runs };
        let note = if expensive_merkle {
            "single measured iteration for expensive Merkle k>=12".to_string()
        } else {
            String::new()
        };
        measure_case_k(runner, case, k, case_runs, warmup, scenario, note);
    }
}

fn run_multi_handle(runner: &mut Runner, case: &Case, k: u32, runs: usize, warmup: usize) {
    if !profile_accepts(case, k) {
        runner.skip(Row::skipped(
            "multi_handle",
            case,
            k,
            "k rejected by profile",
        ));
        return;
    }
    if runner.prepare_calls + 2 > runner.max_prepares {
        runner.skip(Row::skipped(
            "multi_handle",
            case,
            k,
            format!(
                "needs two prepares; cap is {}/{}",
                runner.prepare_calls, runner.max_prepares
            ),
        ));
        return;
    }

    let instances = case.instances(k);
    let first = match runner.prepare_one(case.circuit_id, k) {
        Ok(prepared) => prepared,
        Err(error) => {
            let mut row = Row::skeleton("multi_handle", case, k);
            row.note = format!("first handle prepare failed: {error}");
            runner.failure(row);
            return;
        }
    };
    let second = match runner.prepare_one(case.circuit_id, k) {
        Ok(prepared) => prepared,
        Err(error) => {
            let _ = release(first.handle);
            let mut row = Row::skeleton("multi_handle", case, k);
            row.note = format!("second handle prepare failed: {error}");
            runner.failure(row);
            return;
        }
    };

    // Both handles are live while each proves.
    let first_measured = measure_handle(first.handle, &case.witness, &instances, runs, warmup);
    let second_measured = measure_handle(second.handle, &case.witness, &instances, runs, warmup);
    let first_release =
        release(first.handle).map_err(|error| format!("release handle A failed: {error:?}"));

    // After releasing A, B must still verify its proof on the same handle.
    let post_release = match &second_measured {
        Ok(measured) => {
            let start = Instant::now();
            let result = verify(second.handle, &measured.last_proof, &instances);
            Some((start.elapsed().as_secs_f64() * 1000.0, result))
        }
        Err(_) => None,
    };

    let second_release =
        release(second.handle).map_err(|error| format!("release handle B failed: {error:?}"));

    let (first_ok, first_measured, first_error) = match first_measured {
        Ok(measured) => (true, Some(measured), None),
        Err(error) => (false, None, Some(error)),
    };
    let (second_ok, second_measured, second_error) = match second_measured {
        Ok(measured) => (true, Some(measured), None),
        Err(error) => (false, None, Some(error)),
    };

    let mut row_a = Row::skeleton("multi_handle", case, k);
    row_a.stamp_prepare(&first);
    row_a.note = "handle A of two live handles; released before B was re-verified".to_string();
    if let Some(measured) = first_measured {
        row_a.prove = Some(measured.prove);
        row_a.verify = Some(measured.verify);
        row_a.proof_bytes = Some(measured.proof_bytes);
        row_a.verify_expected = Some("accept");
        row_a.verify_observed_accepts = Some(measured.accepts);
    }
    if let Some(error) = first_error {
        row_a.note.push_str(&format!("; {error}"));
    }
    if let Err(error) = &first_release {
        row_a.note.push_str(&format!("; {error}"));
    }
    if first_ok && first_release.is_ok() {
        row_a.ok = true;
        runner.success(row_a);
    } else {
        runner.failure(row_a);
    }

    let mut row_b = Row::skeleton("multi_handle", case, k);
    row_b.stamp_prepare(&second);
    row_b.note = "handle B of two live handles; retained after A release".to_string();
    if let Some(measured) = second_measured {
        row_b.prove = Some(measured.prove);
        row_b.verify = Some(measured.verify);
        row_b.proof_bytes = Some(measured.proof_bytes);
        row_b.verify_expected = Some("accept");
        row_b.verify_observed_accepts = Some(measured.accepts);
    }
    if let Some(error) = second_error {
        row_b.note.push_str(&format!("; {error}"));
    }

    let mut post_release_ok = false;
    match post_release {
        Some((ms, Ok(true))) => {
            row_b.post_release_verify_ms = Some(ms);
            row_b.post_release_verify_ok = Some(true);
            row_b
                .note
                .push_str(&format!("; post-release verify ok ({ms:.2} ms)"));
            post_release_ok = true;
        }
        Some((ms, Ok(false))) => {
            row_b.post_release_verify_ms = Some(ms);
            row_b.post_release_verify_ok = Some(false);
            row_b.note.push_str(&format!(
                "; post-release verify returned false ({ms:.2} ms)"
            ));
        }
        Some((ms, Err(error))) => {
            row_b.post_release_verify_ms = Some(ms);
            row_b.post_release_verify_ok = Some(false);
            row_b.note.push_str(&format!(
                "; post-release verify error: {error:?} ({ms:.2} ms)"
            ));
        }
        None => {
            row_b.note.push_str("; post-release verify not run");
        }
    }
    if let Err(error) = &second_release {
        row_b.note.push_str(&format!("; {error}"));
    }
    if second_ok && post_release_ok && second_release.is_ok() {
        row_b.ok = true;
        runner.success(row_b);
    } else {
        runner.failure(row_b);
    }
}

fn tampered_verify_measurement(
    handle: u64,
    witness: &[u8],
    instances: &[u8],
    runs: usize,
) -> Result<(usize, Stats, usize), String> {
    let honest =
        prove(handle, witness, instances).map_err(|error| format!("honest prove: {error:?}"))?;
    let honest_ok =
        verify(handle, &honest, instances).map_err(|error| format!("honest verify: {error:?}"))?;
    if !honest_ok {
        return Err("honest proof did not verify before tampering".to_string());
    }
    if honest.is_empty() {
        return Err("honest proof is empty".to_string());
    }

    let mut tampered = honest;
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let proof_bytes = tampered.len();

    let mut times = Vec::with_capacity(runs);
    let mut accepts = 0usize;
    for index in 0..runs {
        let start = Instant::now();
        let result = verify(handle, &tampered, instances);
        times.push(start.elapsed().as_secs_f64() * 1000.0);
        match result {
            Ok(true) => accepts += 1,
            Ok(false) => {}
            Err(error) => return Err(format!("verify run {}: {error:?}", index + 1)),
        }
    }
    Ok((proof_bytes, stats(times), accepts))
}

fn run_invalid_proof(runner: &mut Runner, case: &Case, k: u32, runs: usize) {
    if !profile_accepts(case, k) {
        runner.skip(Row::skipped(
            "invalid_proof",
            case,
            k,
            "k rejected by profile",
        ));
        return;
    }
    if runner.cap_reached() {
        runner.skip(Row::skipped(
            "invalid_proof",
            case,
            k,
            "prepared-handle cap reached",
        ));
        return;
    }

    let instances = case.instances(k);
    let prepared = match runner.prepare_one(case.circuit_id, k) {
        Ok(prepared) => prepared,
        Err(error) => {
            let mut row = Row::skeleton("invalid_proof", case, k);
            row.note = format!("prepare failed: {error}");
            runner.failure(row);
            return;
        }
    };

    let measured = tampered_verify_measurement(prepared.handle, &case.witness, &instances, runs);
    let release_result =
        release(prepared.handle).map_err(|error| format!("release failed: {error:?}"));

    let mut row = Row::skeleton("invalid_proof", case, k);
    row.stamp_prepare(&prepared);
    row.note = format!(
        "tampered last proof byte; verify expected reject ({runs} runs); \
         invalid-path budget, not a measured worst case"
    );
    row.verify_expected = Some("reject");

    match (measured, release_result) {
        (Ok((proof_bytes, stats, accepts)), Ok(())) => {
            row.proof_bytes = Some(proof_bytes);
            row.verify = Some(stats);
            row.verify_observed_accepts = Some(accepts);
            if accepts == 0 {
                row.ok = true;
                runner.success(row);
            } else {
                row.note
                    .push_str(&format!("; tampered proof accepted {accepts}/{runs} times"));
                runner.unexpected_accept(row);
            }
        }
        (Ok((proof_bytes, stats, accepts)), Err(error)) => {
            row.proof_bytes = Some(proof_bytes);
            row.verify = Some(stats);
            row.verify_observed_accepts = Some(accepts);
            row.note.push_str(&format!("; {error}"));
            if accepts > 0 {
                row.note
                    .push_str(&format!("; tampered proof accepted {accepts}/{runs} times"));
                runner.unexpected_accept(row);
            } else {
                runner.failure(row);
            }
        }
        (Err(error), release_result) => {
            row.note.push_str(&format!("; {error}"));
            if let Err(release_error) = release_result {
                row.note.push_str(&format!("; {release_error}"));
            }
            runner.failure(row);
        }
    }
}

fn run_zero_check_probe(runner: &mut Runner, case: &Case, k: u32) {
    if !profile_accepts(case, k) {
        runner.skip(Row::skipped(
            "zero_check_capability",
            case,
            k,
            "k rejected by profile",
        ));
        return;
    }
    if runner.cap_reached() {
        runner.skip(Row::skipped(
            "zero_check_capability",
            case,
            k,
            "prepared-handle cap reached",
        ));
        return;
    }
    let prepared = match runner.prepare_one(case.circuit_id, k) {
        Ok(prepared) => prepared,
        Err(error) => {
            let mut row = Row::skeleton("zero_check_capability", case, k);
            row.note = format!("prepare failed: {error}");
            runner.failure(row);
            return;
        }
    };
    let first = prepare_zero_checks(prepared.handle);
    let second = prepare_zero_checks(prepared.handle);
    let released = release(prepared.handle).map_err(|error| format!("release failed: {error:?}"));
    let mut row = Row::skeleton("zero_check_capability", case, k);
    row.stamp_prepare(&prepared);
    match (first, second, released) {
        (Ok(first), Ok(second), Ok(())) => {
            row.zero_check_armed = Some(first);
            row.note = format!(
                "prepare_zero_checks first={first} second={second} (repeat is cached capability probe)"
            );
            if first == second {
                row.ok = true;
                runner.success(row);
            } else {
                row.note.push_str("; non-deterministic capability result");
                runner.failure(row);
            }
        }
        (first, second, released) => {
            row.note = format!(
                "prepare_zero_checks first={first:?} second={second:?} release={released:?}"
            );
            runner.failure(row);
        }
    }
}

fn run_resource_limit_probe(runner: &mut Runner, case: &Case, k: u32) {
    if !profile_accepts(case, k) {
        runner.skip(Row::skipped(
            "resource_limit_probe",
            case,
            k,
            "k rejected by profile",
        ));
        return;
    }
    let instances = case.instances(k);
    let mut ok = true;
    let mut parts = Vec::new();

    runner.prepare_calls += 1;
    match prepare(case.circuit_id, 1, k) {
        Ok(handle) => {
            let oversized = vec![0u8; MAX_WITNESS_LEN + 1];
            match prove(handle, &oversized, &instances) {
                Err(ZakuraError::ResourceLimit) => parts.push(format!(
                    "witness_cap={MAX_WITNESS_LEN} oversized_rejected=ResourceLimit"
                )),
                other => {
                    ok = false;
                    parts.push(format!("oversized witness unexpected={other:?}"));
                }
            }
            if let Err(error) = release(handle) {
                ok = false;
                parts.push(format!("witness probe release failed: {error:?}"));
            }
        }
        Err(error) => {
            ok = false;
            parts.push(format!("witness probe prepare failed: {error:?}"));
        }
    }

    let mut handles = Vec::with_capacity(MAX_HANDLES);
    let mut rejection = None;
    for index in 0..=MAX_HANDLES {
        runner.prepare_calls += 1;
        match prepare(case.circuit_id, 1, k) {
            Ok(handle) => handles.push(handle),
            Err(error) => {
                rejection = Some((index, error));
                break;
            }
        }
    }
    let cap_ok = handles.len() == MAX_HANDLES
        && matches!(
            &rejection,
            Some((index, ZakuraError::ResourceLimit)) if *index == MAX_HANDLES
        );
    if cap_ok {
        parts.push(format!(
            "handle_cap={MAX_HANDLES} extra_rejected=ResourceLimit"
        ));
    } else {
        ok = false;
        parts.push(format!(
            "handle cap unexpected live={} rejection={rejection:?}",
            handles.len()
        ));
    }
    let live = handles.len();
    let mut release_failures = 0usize;
    for handle in handles {
        if release(handle).is_err() {
            release_failures += 1;
        }
    }
    if release_failures == 0 {
        parts.push(format!("released_all={live}"));
    } else {
        ok = false;
        parts.push(format!("release_failures={release_failures}"));
    }

    let mut row = Row::skeleton("resource_limit_probe", case, k);
    row.note = parts.join("; ");
    if ok {
        row.ok = true;
        runner.success(row);
    } else {
        runner.failure(row);
    }
}

fn fmt_ms(value: Option<f64>) -> String {
    value
        .map(|value| format!("{value:.2}"))
        .unwrap_or_else(|| "-".to_string())
}

fn fmt_count(value: Option<usize>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "-".to_string())
}

fn row_runs(row: &Row) -> usize {
    row.prove
        .as_ref()
        .map(|stats| stats.runs)
        .or_else(|| row.verify.as_ref().map(|stats| stats.runs))
        .unwrap_or(0)
}

fn print_table(rows: &[Row], runs: usize, warm_runs: usize, warmup: usize) {
    println!(
        "Zakura matrix benchmark ({SCHEMA}, runs={runs}, warm_runs={warm_runs}, warmup={warmup})"
    );
    println!("single-process scope; no OS/page-cache isolation and no WASM/ICP path");
    println!();
    println!(
        "{:<18} {:<24} {:>3} {:<14} {:>11} {:>10} {:>10} {:>9} {:>10} {:>10} {:>9} {:>8} {:>4}  note",
        "scenario",
        "circuit",
        "k",
        "prepare_for_k",
        "prepare_ms",
        "prove_p50",
        "prove_p95",
        "prove_min",
        "verify_p50",
        "verify_p95",
        "verify_min",
        "proof_B",
        "runs"
    );
    for row in rows {
        println!(
            "{:<18} {:<24} {:>3} {:<14} {:>11} {:>10} {:>10} {:>9} {:>10} {:>10} {:>9} {:>8} {:>4}  {}",
            row.scenario,
            row.circuit,
            row.k,
            row.prepare_kind,
            fmt_ms(row.prepare_ms),
            fmt_ms(row.prove.as_ref().map(|stats| stats.p50_ms)),
            fmt_ms(row.prove.as_ref().map(|stats| stats.p95_ms)),
            fmt_ms(row.prove.as_ref().map(|stats| stats.min_ms)),
            fmt_ms(row.verify.as_ref().map(|stats| stats.p50_ms)),
            fmt_ms(row.verify.as_ref().map(|stats| stats.p95_ms)),
            fmt_ms(row.verify.as_ref().map(|stats| stats.min_ms)),
            fmt_count(row.proof_bytes),
            row_runs(row),
            row.note
        );
    }
}

fn main() {
    let runs = env_usize("ZAKURA_MATRIX_RUNS", 3).clamp(1, 50);
    let warm_runs = env_usize("ZAKURA_MATRIX_WARM_RUNS", 5).clamp(1, 20);
    let warmup = env_usize("ZAKURA_MATRIX_WARMUP", 1).clamp(1, 20);
    let max_prepares = env_usize("ZAKURA_MATRIX_MAX_PREPARES", 32).clamp(1, 256);
    let resource_probe = std::env::var("ZAKURA_MATRIX_RESOURCE_PROBE")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let skip_aux = std::env::var("ZAKURA_MATRIX_SKIP_AUX")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let zero_check_ks = match env_u32_list("ZAKURA_MATRIX_ZERO_CHECK_KS", "") {
        Ok(values) => values,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    };
    let ks = match env_u32_list("ZAKURA_MATRIX_KS", "8,9,10,11,12") {
        Ok(values) => values,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    };
    let merkle_ks = match env_u32_list("ZAKURA_MATRIX_MERKLE_KS", "11") {
        Ok(values) => values,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    };
    let arb_merkle_ks = match env_u32_list("ZAKURA_MATRIX_ARB_MERKLE_KS", "11") {
        Ok(values) => values,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    };
    let interleave_ks = match env_u32_list("ZAKURA_MATRIX_INTERLEAVE_KS", "8,9,10,11,8") {
        Ok(values) => values,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    };

    let header = format!(
        concat!(
            "{{\"schema\":\"{}\",\"record\":\"run\",",
            "\"runs\":{},\"warm_runs\":{},\"warmup\":{},\"ks\":{},\"merkle_ks\":{},",
            "\"arb_merkle_ks\":{},\"interleave_ks\":{},\"max_prepares\":{},",
            "\"zero_check_ks\":{},\"resource_probe\":{},\"skip_aux\":{},",
            "\"target_arch\":\"{}\",\"target_os\":\"{}\",\"debug_assertions\":{},",
            "\"prepare_scope\":\"within_process\"}}"
        ),
        SCHEMA,
        runs,
        warm_runs,
        warmup,
        json_u32_list(&ks),
        json_u32_list(&merkle_ks),
        json_u32_list(&arb_merkle_ks),
        json_u32_list(&interleave_ks),
        max_prepares,
        json_u32_list(&zero_check_ks),
        resource_probe,
        skip_aux,
        std::env::consts::ARCH,
        std::env::consts::OS,
        cfg!(debug_assertions),
    );

    let cubic = cubic_case();
    let range_u64 = range_u64_case();
    let merkle = merkle_membership_case();
    let arbitrary_merkle = arbitrary_depth_merkle_case();

    let mut runner = Runner::new(header, max_prepares);

    // Run the params-cache interleave first so its four distinct k values fit
    // in the registry's four-entry cache and the final repeated k is a real
    // in-process repeat rather than an eviction artifact.
    for (index, &k) in interleave_ks.iter().enumerate() {
        if runner.cap_reached() {
            runner.skip(Row::skipped(
                "params_interleave",
                &cubic,
                k,
                "prepared-handle cap reached before interleave completed",
            ));
            break;
        }
        run_prepare_only(
            &mut runner,
            &cubic,
            k,
            "params_interleave",
            format!("interleave index {} of {}", index + 1, interleave_ks.len()),
        );
    }

    // Main k sweeps: cubic and u64 range, k=8..12 by default.
    sweep(&mut runner, &cubic, &ks, runs, warmup, "k_sweep");
    sweep(&mut runner, &range_u64, &ks, runs, warmup, "k_sweep");

    // Merkle sweeps: fixed depth-32 is enabled at k=11 by default; k=12/13 and
    // the arbitrary-depth circuit are opt-in because keygen/params dominate.
    sweep(&mut runner, &merkle, &merkle_ks, runs, warmup, "k_sweep");
    sweep(
        &mut runner,
        &arbitrary_merkle,
        &arb_merkle_ks,
        runs,
        warmup,
        "k_sweep",
    );

    // Explicit warm prove/verify repetition on one handle.
    let representative_k = ks.first().copied().unwrap_or(8);
    if !skip_aux {
        measure_case_k(
            &mut runner,
            &cubic,
            representative_k,
            warm_runs,
            warmup,
            "warm_repeat",
            format!("explicit {warm_runs} warm iterations on one handle"),
        );
        measure_case_k(
            &mut runner,
            &range_u64,
            representative_k,
            warm_runs,
            warmup,
            "warm_repeat",
            format!("explicit {warm_runs} warm iterations on one handle"),
        );

        // Two live handles for the same circuit/k, then release one and re-verify
        // the other on the same handle.
        run_multi_handle(&mut runner, &cubic, representative_k, runs, warmup);
    }

    // Tampered-proof verify budget (not a worst-case claim).
    run_invalid_proof(&mut runner, &cubic, representative_k, runs);

    // Optional capability and resource-limit probes used by the T11 evidence
    // script. They are off by default so existing measurements are unchanged.
    for &k in &zero_check_ks {
        run_zero_check_probe(&mut runner, &cubic, k);
    }
    if resource_probe {
        run_resource_limit_probe(&mut runner, &cubic, representative_k);
    }

    let elapsed_ms = runner.start.elapsed().as_secs_f64() * 1000.0;
    let ok = runner.failures == 0 && runner.unexpected_accepts == 0 && runner.skipped == 0;
    let summary = format!(
        concat!(
            "{{\"schema\":\"{}\",\"record\":\"summary\",\"measurements\":{},",
            "\"prepares\":{},\"failures\":{},\"unexpected_accepts\":{},",
            "\"skipped\":{},\"elapsed_ms\":{:.3},\"ok\":{}}}"
        ),
        SCHEMA,
        runner.rows.len(),
        runner.prepare_calls,
        runner.failures,
        runner.unexpected_accepts,
        runner.skipped,
        elapsed_ms,
        ok,
    );
    runner.jsonl.push(summary);

    print_table(&runner.rows, runs, warm_runs, warmup);

    let jsonl_path = std::env::var("ZAKURA_MATRIX_JSONL")
        .ok()
        .filter(|path| !path.is_empty());
    if let Some(path) = jsonl_path {
        match File::create(&path) {
            Ok(mut file) => {
                let mut write_failed = false;
                for line in &runner.jsonl {
                    if let Err(error) = writeln!(file, "{line}") {
                        eprintln!("error: writing {path}: {error}");
                        write_failed = true;
                        break;
                    }
                }
                if write_failed {
                    std::process::exit(1);
                }
                eprintln!("==> wrote {} JSONL lines to {}", runner.jsonl.len(), path);
            }
            Err(error) => {
                eprintln!("error: creating {path}: {error}");
                std::process::exit(1);
            }
        }
    } else {
        println!();
        for line in &runner.jsonl {
            println!("{line}");
        }
    }

    if !ok {
        eprintln!(
            "==> FAILED: failures={} unexpected_accepts={} skipped={}",
            runner.failures, runner.unexpected_accepts, runner.skipped
        );
        std::process::exit(1);
    }
    eprintln!(
        "==> ok: {} measurements, {} prepares, {:.2}s",
        runner.rows.len(),
        runner.prepare_calls,
        elapsed_ms / 1000.0
    );
}
