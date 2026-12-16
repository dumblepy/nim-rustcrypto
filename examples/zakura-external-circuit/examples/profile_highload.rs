//! Profiling-only probe for the T18 high-load external profiles
//! (`0x2_0002` two-path-u128 and `0x2_0003` two-path-u128-prf).
//!
//! This example is not a product ABI and does not modify either circuit. It
//! reuses the public `ApprovedCircuit` adapters, `prepare_external`,
//! `prove_external`, `registry::{verify,verify_pinned,params_for,...}` and
//! upstream `halo2_proofs` dev APIs (`CircuitGates`, `CircuitCost`,
//! `MockProver`) to record:
//!
//! - phase breakdown in fresh processes / single-worker control;
//! - gate/constraint/row metadata and MockProver fit at k=12/13/14;
//! - a formal Native candidate run (`runs >= 20`, `warmup >= 2`, p50/p95,
//!   every proof verified with `verify` and `verifyPinned`, tampered/wrong
//!   instance/wrong pin rejection).
//!
//! Witnesses are deterministic synthetic inputs constructed in memory only
//! and are never written to disk or logged. Output is JSONL on stdout.
//!
//! Usage:
//!   profile_highload <profile> <command> [args...]
//!   profile_highload two-path-u128 metadata
//!   profile_highload two-path-u128 artifact <dir>
//!   profile_highload two-path-u128 validate <artifact_path> <digest_hex>
//!   profile_highload two-path-u128 load <artifact_path> <digest_hex>
//!   profile_highload two-path-u128 keygen
//!   profile_highload two-path-u128 probe
//!   profile_highload two-path-u128 formal <runs> <warmup>

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use halo2_proofs::arithmetic::Field;
use halo2_proofs::dev::{CircuitCost, CircuitGates, MockProver};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use halo2_proofs::plonk::{Circuit, keygen_pk, keygen_vk};
use rust_crypto_ffi::zakura::circuits::merkle_root;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::profile::FIELD_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind, ParamsCacheStats};
use zakura_external_circuit::prf::prf_native;
use zakura_external_circuit::two_path_u128::{
    LIMBS as U128_LIMBS, MERKLE_DEPTH as U128_DEPTH, MIN_K as U128_MIN_K,
    TwoPathU128Circuit, WITNESS_LEN as U128_WITNESS_LEN, fp_from_u128,
};
use zakura_external_circuit::two_path_u128_prf::{
    CIRCUIT_DIGEST as PRF_CIRCUIT_DIGEST, LIMBS as PRF_LIMBS, MERKLE_DEPTH as PRF_DEPTH,
    MIN_K as PRF_MIN_K, PRF_DOMAIN, TwoPathU128PrfCircuit, WITNESS_LEN as PRF_WITNESS_LEN,
    fp_from_u128 as prf_fp_from_u128,
};

const SCHEMA: &str = "zakura-highload-profiling-122-v1";
const SECURITY_MODEL: &str =
    "classical-128-bit target; transparent Pasta IPA; not post-quantum; experimental";
const FIXTURE_REVISION: &str = "zakura-external-consumer-fixtures-v1";
const KEY0: Fp = Fp::from_raw([
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x0011_2233_4455_6677,
]);
const KEY1: Fp = Fp::from_raw([
    0x8899_aabb_ccdd_eeff,
    0x1020_3040_5060_7080,
    0x90a0_b0c0_d0e0_f001,
    0x0022_4466_88aa_cc01,
]);

struct CaseInputs {
    witness: Vec<u8>,
    instances_blob: Vec<u8>,
    columns: Vec<Vec<Fp>>,
}

trait HighloadProfile: ApprovedCircuit + Sized + std::fmt::Debug {
    const PROFILE_NAME: &'static str;
    fn make_inputs(k: u32) -> Result<CaseInputs, String>;
}

struct U128Case;
impl U128Case {
    fn statement() -> (
        [Fp; 2],
        [[Fp; U128_DEPTH]; 2],
        [[bool; U128_DEPTH]; 2],
        [u128; 4],
        u128,
        [[u8; U128_LIMBS]; 2],
        Fp,
        u128,
        u128,
    ) {
        let leaf0 = Fp::from(11);
        let leaf1 = Fp::from(22);
        let mut siblings = [[Fp::ZERO; U128_DEPTH]; 2];
        siblings[0][0] = leaf1;
        siblings[1][0] = leaf0;
        for level in 1..U128_DEPTH {
            let sibling = Fp::from(1000 + level as u64);
            siblings[0][level] = sibling;
            siblings[1][level] = sibling;
        }
        let mut dirs = [[false; U128_DEPTH]; 2];
        dirs[0][0] = false;
        dirs[1][0] = true;
        for level in 1..U128_DEPTH {
            let d = level % 2 == 0;
            dirs[0][level] = d;
            dirs[1][level] = d;
        }
        let root0 = merkle_root(leaf0, &siblings[0], &dirs[0]);
        let root1 = merkle_root(leaf1, &siblings[1], &dirs[1]);
        assert_eq!(root0, root1);
        let amounts = [1_000u128, 2_500, 1_200, 1_800];
        let fee = 500u128;
        let total_in = amounts[0] + amounts[1];
        let total_out = amounts[2] + amounts[3];
        let carries = [
            sum_carries(amounts[0], amounts[1]),
            sum3_carries(amounts[2], amounts[3], fee),
        ];
        (
            [leaf0, leaf1],
            siblings,
            dirs,
            amounts,
            fee,
            carries,
            root0,
            total_in,
            total_out,
        )
    }
}

impl HighloadProfile for TwoPathU128Circuit {
    const PROFILE_NAME: &'static str = "two-path-u128";

    fn make_inputs(_k: u32) -> Result<CaseInputs, String> {
        let (leaves, siblings, bool_dirs, amounts, fee, carries, root, total_in, total_out) =
            U128Case::statement();
        let mut directions = [[Fp::ZERO; U128_DEPTH]; 2];
        for path in 0..2 {
            for level in 0..U128_DEPTH {
                directions[path][level] = if bool_dirs[path][level] {
                    Fp::ONE
                } else {
                    Fp::ZERO
                };
            }
        }
        let mut witness = Vec::with_capacity(U128_WITNESS_LEN);
        for path in 0..2 {
            witness.extend_from_slice(&encode_field(leaves[path]));
            for level in 0..U128_DEPTH {
                witness.extend_from_slice(&encode_field(siblings[path][level]));
            }
            for level in 0..U128_DEPTH {
                witness.push(u8::from(bool_dirs[path][level]));
            }
        }
        for amount in amounts {
            witness.extend_from_slice(&amount.to_le_bytes());
        }
        for carry in carries[0] {
            witness.push(carry);
        }
        for carry in carries[1] {
            witness.push(carry);
        }
        if witness.len() != U128_WITNESS_LEN {
            return Err(format!("unexpected witness length {}", witness.len()));
        }
        let columns = vec![vec![
            root,
            fp_from_u128(total_in),
            fp_from_u128(total_out),
            fp_from_u128(fee),
        ]];
        let instances_blob = encode_external_instances::<TwoPathU128Circuit>(
            U128_MIN_K,
            &columns,
        )
        .map_err(|error| format!("encode instances: {error:?}"))?;
        Ok(CaseInputs {
            witness,
            instances_blob,
            columns,
        })
    }
}

struct PrfCase;
impl PrfCase {
    fn witness_and_columns() -> Result<(Vec<u8>, Vec<Vec<Fp>>), String> {
        let (leaves, siblings, bool_dirs, amounts, fee, carries, root, total_in, total_out) =
            U128Case::statement();
        let keys = [KEY0, KEY1];
        let prf0 = prf_native(keys[0], PRF_DOMAIN, leaves[0]);
        let prf1 = prf_native(keys[1], PRF_DOMAIN, leaves[1]);
        let mut witness = Vec::with_capacity(PRF_WITNESS_LEN);
        for path in 0..2 {
            witness.extend_from_slice(&encode_field(leaves[path]));
            for level in 0..PRF_DEPTH {
                witness.extend_from_slice(&encode_field(siblings[path][level]));
            }
            for level in 0..PRF_DEPTH {
                witness.push(u8::from(bool_dirs[path][level]));
            }
        }
        for amount in amounts {
            witness.extend_from_slice(&amount.to_le_bytes());
        }
        for carry in carries[0] {
            witness.push(carry);
        }
        for carry in carries[1] {
            witness.push(carry);
        }
        for key in keys {
            witness.extend_from_slice(key.to_repr().as_ref());
        }
        if witness.len() != PRF_WITNESS_LEN {
            return Err(format!("unexpected witness length {}", witness.len()));
        }
        let columns = vec![vec![
            root,
            prf_fp_from_u128(total_in),
            prf_fp_from_u128(total_out),
            prf_fp_from_u128(fee),
            prf0,
            prf1,
        ]];
        Ok((witness, columns))
    }
}

impl HighloadProfile for TwoPathU128PrfCircuit {
    const PROFILE_NAME: &'static str = "two-path-u128-prf";

    fn make_inputs(_k: u32) -> Result<CaseInputs, String> {
        let (witness, columns) = PrfCase::witness_and_columns()?;
        let instances_blob = encode_external_instances::<TwoPathU128PrfCircuit>(
            PRF_MIN_K,
            &columns,
        )
        .map_err(|error| format!("encode instances: {error:?}"))?;
        Ok(CaseInputs {
            witness,
            instances_blob,
            columns,
        })
    }
}

fn limb(value: u128, index: usize) -> u128 {
    (value >> (16 * index)) & 0xffff
}

fn sum_carries(a: u128, b: u128) -> [u8; U128_LIMBS] {
    let mut carry = 0u128;
    let mut out = [0u8; U128_LIMBS];
    for (index, byte) in out.iter_mut().enumerate() {
        let total = limb(a, index) + limb(b, index) + carry;
        *byte = (total >> 16) as u8;
        carry = total >> 16;
    }
    out
}

fn sum3_carries(a: u128, b: u128, c: u128) -> [u8; U128_LIMBS] {
    let mut carry = 0u128;
    let mut out = [0u8; U128_LIMBS];
    for (index, byte) in out.iter_mut().enumerate() {
        let total = limb(a, index) + limb(b, index) + limb(c, index) + carry;
        *byte = (total >> 16) as u8;
        carry = total >> 16;
    }
    out
}

struct Stats {
    runs: usize,
    p50_ms: f64,
    p95_ms: f64,
    mean_ms: f64,
    min_ms: f64,
    max_ms: f64,
}

impl Stats {
    fn summarize(samples: &[Duration]) -> Self {
        assert!(!samples.is_empty());
        let mut values: Vec<f64> = samples
            .iter()
            .map(|value| value.as_secs_f64() * 1_000.0)
            .collect();
        values.sort_by(|left, right| left.total_cmp(right));
        let runs = values.len();
        let mean_ms = values.iter().sum::<f64>() / runs as f64;
        Self {
            runs,
            p50_ms: percentile_ms(&values, 50),
            p95_ms: percentile_ms(&values, 95),
            mean_ms,
            min_ms: values[0],
            max_ms: values[runs - 1],
        }
    }
}

fn percentile_ms(sorted: &[f64], pct: usize) -> f64 {
    let rank = (pct * sorted.len() + 99) / 100;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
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

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    let value = value.trim();
    if value.len() % 2 != 0 {
        return Err("odd-length hex string".to_string());
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_string())?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_string())?;
        out.push(((high << 4) | low) as u8);
    }
    Ok(out)
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn command_output(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn file_trim(path: &str) -> String {
    fs::read_to_string(path)
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn proc_status_value(key: &str) -> Option<String> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return Some(rest.trim().trim_end_matches("kB").trim().to_string());
        }
    }
    None
}

fn peak_rss_kib() -> Option<u64> {
    proc_status_value("VmHWM:")
        .and_then(|value| value.parse::<u64>().ok())
}

fn lock_hash() -> String {
    if Path::new("rustcrypto-ffi/Cargo.lock").exists() {
        command_output("sha256sum", &["rustcrypto-ffi/Cargo.lock"])
            .split_whitespace()
            .next()
            .unwrap_or("unknown")
            .to_string()
    } else if Path::new("../../rustcrypto-ffi/Cargo.lock").exists() {
        command_output("sha256sum", &["../../rustcrypto-ffi/Cargo.lock"])
            .split_whitespace()
            .next()
            .unwrap_or("unknown")
            .to_string()
    } else {
        "unknown".to_string()
    }
}

fn rayon_env() -> String {
    match std::env::var("RAYON_NUM_THREADS") {
        Ok(value) if !value.trim().is_empty() => format!("\"{}\"", json_escape(value.trim())),
        _ => "null".to_string(),
    }
}

fn available_parallelism() -> usize {
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(0)
}

fn cache_stats_json(stats: Result<ParamsCacheStats, rust_crypto_ffi::zakura::ZakuraError>) -> String {
    match stats {
        Ok(stats) => format!(
            "{{\"entries\":{},\"bytes\":{}}}",
            stats.entries, stats.bytes
        ),
        Err(error) => format!("{{\"error\":\"{}\"}}", json_escape(&format!("{error:?}"))),
    }
}

struct ThreadSampler {
    stop: Arc<AtomicBool>,
    max: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl ThreadSampler {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let max = Arc::new(AtomicUsize::new(0));
        let stop_thread = Arc::clone(&stop);
        let max_thread = Arc::clone(&max);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                let count = fs::read_dir("/proc/self/task")
                    .map(|entries| entries.count())
                    .unwrap_or(0);
                max_thread.fetch_max(count, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(10));
            }
        });
        Self {
            stop,
            max,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> usize {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.max.load(Ordering::Relaxed)
    }
}

fn parse_debug_usize(debug: &str, key: &str) -> Option<usize> {
    let needle = format!("{key}: ");
    let start = debug.find(&needle)? + needle.len();
    let rest = &debug[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn circuit_gates_counts<P: ApprovedCircuit>() -> (usize, usize, usize, usize, usize) {
    let text = CircuitGates::collect::<Fp, P>().to_string();
    let parse = |prefix: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0)
    };
    (
        parse("Total gates: "),
        parse("Total custom constraint polynomials: "),
        parse("Total negations: "),
        parse("Total additions: "),
        parse("Total multiplications: "),
    )
}

fn mock_result<P: ApprovedCircuit>(
    k: u32,
    circuit: &P,
    columns: &[Vec<Fp>],
) -> (bool, bool, String) {
    match MockProver::<Fp>::run(k, circuit, columns.to_vec()) {
        Ok(prover) => match prover.verify() {
            Ok(()) => (true, true, "ok".to_string()),
            Err(failures) => (true, false, format!("verify_failures={}", failures.len())),
        },
        Err(error) => (false, false, format!("run_error={error:?}")),
    }
}

fn common_prefix<P: HighloadProfile>() -> String {
    let profile = P::PROFILE;
    format!(
        concat!(
            "\"schema\":\"{}\",\"target\":\"native\",\"feature\":\"zakura\",",
            "\"circuit\":\"{}\",\"profile_name\":\"{}\",\"circuit_id\":{},",
            "\"circuit_version\":{},\"circuit_digest\":\"{}\",\"k\":{},",
            "\"security_model\":\"{}\",\"fixture_revision\":\"{}\",",
            "\"witness_bytes\":{},\"public_values\":{},",
            "\"commit\":\"{}\",\"toolchain\":\"{}\",\"cargo_lock_sha256\":\"{}\",",
            "\"host\":\"{}\",\"date_utc\":\"{}\""
        ),
        SCHEMA,
        json_escape(P::PROFILE_NAME),
        json_escape(profile.name),
        profile.circuit_id,
        profile.circuit_version,
        hex(&profile.circuit_digest),
        P::PROFILE.min_k,
        SECURITY_MODEL,
        FIXTURE_REVISION,
        P::PROFILE.witness_len,
        P::PROFILE.total_instance_values(),
        commit(),
        json_escape(&command_output("rustc", &["--version"])),
        lock_hash(),
        json_escape(&command_output("uname", &["-a"])),
        command_output("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"]),
    )
}

fn commit() -> String {
    let value = command_output("git", &["rev-parse", "HEAD"]);
    json_escape(&value)
}

fn emit_prefix<P: HighloadProfile>(record: &str, extra: &str) {
    println!(
        "{{\"record\":\"{record}\",{},{extra}}}",
        common_prefix::<P>()
    );
}

fn run_metadata<P: HighloadProfile>() -> Result<(), String>
where
    <P as Circuit<Fp>>::Config: Send,
{
    let inputs = P::make_inputs(P::PROFILE.min_k)?;
    let circuit = P::from_witness(&inputs.witness)
        .map_err(|error| format!("decode witness: {error:?}"))?;
    let (gates, constraints, negations, additions, multiplications) =
        circuit_gates_counts::<P>();
    let cost: CircuitCost<halo2_proofs::pasta::Eq, P> =
        CircuitCost::measure(P::PROFILE.min_k, &circuit);
    let cost_debug = format!("{cost:?}");
    let cost_json = format!(
        concat!(
            "{{\"max_rows\":{},\"max_advice_rows\":{},\"max_fixed_rows\":{},\"max_deg\":{},",
            "\"advice_columns\":{},\"num_advice_columns\":{},\"num_fixed_columns\":{},",
            "\"num_instance_columns\":{},\"num_total_columns\":{},\"lookups\":{},",
            "\"permutation_cols\":{},\"point_sets\":{},\"raw_debug\":\"{}\"}}"
        ),
        json_opt_usize(parse_debug_usize(&cost_debug, "max_rows")),
        json_opt_usize(parse_debug_usize(&cost_debug, "max_advice_rows")),
        json_opt_usize(parse_debug_usize(&cost_debug, "max_fixed_rows")),
        json_opt_usize(parse_debug_usize(&cost_debug, "max_deg")),
        json_opt_usize(parse_debug_usize(&cost_debug, "advice_columns")),
        json_opt_usize(parse_debug_usize(&cost_debug, "num_advice_columns")),
        json_opt_usize(parse_debug_usize(&cost_debug, "num_fixed_columns")),
        json_opt_usize(parse_debug_usize(&cost_debug, "num_instance_columns")),
        json_opt_usize(parse_debug_usize(&cost_debug, "num_total_columns")),
        json_opt_usize(parse_debug_usize(&cost_debug, "lookups")),
        json_opt_usize(parse_debug_usize(&cost_debug, "permutation_cols")),
        json_opt_usize(parse_debug_usize(&cost_debug, "point_sets")),
        json_escape(&cost_debug),
    );
    let (k14_run, k14_satisfied, k14_detail) =
        mock_result(P::PROFILE.min_k, &circuit, &inputs.columns);
    let (k13_run, k13_satisfied, k13_detail) = mock_result(13, &circuit, &inputs.columns);
    let (k12_run, k12_satisfied, k12_detail) = mock_result(12, &circuit, &inputs.columns);
    let (k11_run, k11_satisfied, k11_detail) = mock_result(11, &circuit, &inputs.columns);
    let mut wrong_columns = inputs.columns.clone();
    if let Some(first) = wrong_columns.first_mut().and_then(|column| column.first_mut()) {
        *first += Fp::ONE;
    }
    let (k14_wrong_run, k14_wrong_satisfied, k14_wrong_detail) =
        mock_result(P::PROFILE.min_k, &circuit, &wrong_columns);
    let below_min = match prepare_external::<P>(13) {
        Ok(handle) => {
            let _ = registry::release(handle);
            "unexpected_ok".to_string()
        }
        Err(error) => format!("{error:?}"),
    };
    let extra = format!(
        concat!(
            "\"command\":\"metadata\",\"measurement_label\":\"profiling\",",
            "\"domain_rows\":{},\"gate_count\":{},\"constraint_count\":{},",
            "\"constraint_count_source\":\"halo2_CircuitGates_custom_constraint_polynomials\",",
            "\"negations\":{},\"additions\":{},\"multiplications\":{},",
            "\"circuit_cost\":{},",
            "\"mock_prover\":{{",
            "\"k11_run\":{},\"k11_satisfied\":{},\"k11_detail\":\"{}\",",
            "\"k12_run\":{},\"k12_satisfied\":{},\"k12_detail\":\"{}\",",
            "\"k13_run\":{},\"k13_satisfied\":{},\"k13_detail\":\"{}\",",
            "\"k14_run\":{},\"k14_satisfied\":{},\"k14_detail\":\"{}\",",
            "\"k14_wrong_instance_run\":{},\"k14_wrong_instance_satisfied\":{},",
            "\"k14_wrong_instance_detail\":\"{}\"}},",
            "\"minimum_feasible_k_observed\":{},",
            "\"profile_min_k\":{},\"profile_max_k\":{},\"profile_k13_prepare\":\"{}\""
        ),
        1u64 << P::PROFILE.min_k,
        gates,
        constraints,
        negations,
        additions,
        multiplications,
        cost_json,
        k11_run,
        k11_satisfied,
        json_escape(&k11_detail),
        k12_run,
        k12_satisfied,
        json_escape(&k12_detail),
        k13_run,
        k13_satisfied,
        json_escape(&k13_detail),
        k14_run,
        k14_satisfied,
        json_escape(&k14_detail),
        k14_wrong_run,
        k14_wrong_satisfied,
        json_escape(&k14_wrong_detail),
        if k11_run && k11_satisfied {
            11
        } else if k12_run && k12_satisfied {
            12
        } else if k13_run && k13_satisfied {
            13
        } else {
            14
        },
        P::PROFILE.min_k,
        P::PROFILE.max_k,
        json_escape(&below_min),
    );
    emit_prefix::<P>("circuit_metadata", &extra);
    Ok(())
}

fn json_opt_usize(value: Option<usize>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_string())
}

fn run_artifact<P: HighloadProfile>(dir: &str) -> Result<(), String>
where
    <P as Circuit<Fp>>::Config: Send,
{
    fs::create_dir_all(dir).map_err(|error| format!("create dir {dir}: {error}"))?;
    let before = registry::params_cache_stats();
    let start = Instant::now();
    let _params = registry::params_for(P::PROFILE.min_k)
        .map_err(|error| format!("params_for: {error:?}"))?;
    let params_generation_ms = ms(start);
    let after_generation = registry::params_cache_stats();
    let start = Instant::now();
    let _params2 = registry::params_for(P::PROFILE.min_k)
        .map_err(|error| format!("params_for cache hit: {error:?}"))?;
    let params_cache_hit_ms = ms(start);
    let start = Instant::now();
    let artifact = registry::params_artifact(P::PROFILE.min_k)
        .map_err(|error| format!("params_artifact: {error:?}"))?;
    let artifact_encode_ms = ms(start);
    let digest = registry::params_digest(P::PROFILE.min_k)
        .map_err(|error| format!("params_digest: {error:?}"))?;
    let after = registry::params_cache_stats();
    let artifact_path = format!("{dir}/{}.params.bin", P::PROFILE_NAME);
    let digest_path = format!("{dir}/{}.params.digest", P::PROFILE_NAME);
    fs::write(&artifact_path, &artifact).map_err(|error| format!("write artifact: {error}"))?;
    fs::write(&digest_path, format!("{}\n", hex(&digest)))
        .map_err(|error| format!("write digest: {error}"))?;
    let extra = format!(
        concat!(
            "\"command\":\"artifact\",\"phase\":\"params_generation_and_artifact_encode\",",
            "\"measurement_label\":\"profiling\",",
            "\"params_generation_ms\":{:.3},\"params_cache_hit_ms\":{:.3},",
            "\"params_artifact_encode_ms\":{:.3},\"params_artifact_bytes\":{},",
            "\"params_digest\":\"{}\",\"artifact_path\":\"{}\",",
            "\"params_cache_before\":{},\"params_cache_after_generation\":{},",
            "\"params_cache_after\":{},",
            "\"scope_note\":\"fresh process; params_artifact measured after params cache warm; includes body write + header + hashes\""
        ),
        params_generation_ms,
        params_cache_hit_ms,
        artifact_encode_ms,
        artifact.len(),
        hex(&digest),
        json_escape(&artifact_path),
        cache_stats_json(before),
        cache_stats_json(after_generation),
        cache_stats_json(after),
    );
    emit_prefix::<P>("phase", &extra);
    Ok(())
}

fn run_validate<P: HighloadProfile>(artifact_path: &str, digest_hex: &str) -> Result<(), String>
where
    <P as Circuit<Fp>>::Config: Send,
{
    let artifact = fs::read(artifact_path).map_err(|error| format!("read artifact: {error}"))?;
    let expected = decode_hex(digest_hex)?;
    let start = Instant::now();
    let digest = registry::validate_params_artifact(&artifact)
        .map_err(|error| format!("validate_params_artifact: {error:?}"))?;
    let validate_ms = ms(start);
    if digest.as_slice() != expected.as_slice() {
        return Err("validate digest mismatch".to_string());
    }
    let start = Instant::now();
    let digest2 = registry::validate_params_artifact(&artifact)
        .map_err(|error| format!("validate repeated: {error:?}"))?;
    let validate_repeat_ms = ms(start);
    if digest2 != digest {
        return Err("repeat validate digest mismatch".to_string());
    }
    let extra = format!(
        concat!(
            "\"command\":\"validate\",\"phase\":\"params_validate_cold_decode\",",
            "\"measurement_label\":\"profiling\",",
            "\"params_validate_decode_cold_ms\":{:.3},",
            "\"params_validate_repeat_no_cache_ms\":{:.3},",
            "\"params_artifact_bytes\":{},\"params_digest\":\"{}\",",
            "\"params_cache_after\":{},",
            "\"scope_note\":\"fresh process; validate decodes canonically and does not insert into cache, so the repeat is also decode (documented API behavior)\""
        ),
        validate_ms,
        validate_repeat_ms,
        artifact.len(),
        hex(&digest),
        cache_stats_json(registry::params_cache_stats()),
    );
    emit_prefix::<P>("phase", &extra);
    Ok(())
}

fn run_load<P: HighloadProfile>(artifact_path: &str, digest_hex: &str) -> Result<(), String>
where
    <P as Circuit<Fp>>::Config: Send,
{
    let artifact = fs::read(artifact_path).map_err(|error| format!("read artifact: {error}"))?;
    let expected = decode_hex(digest_hex)?;
    let start = Instant::now();
    let digest = registry::load_params_artifact(&artifact, &expected)
        .map_err(|error| format!("load_params_artifact cold: {error:?}"))?;
    let load_cold_ms = ms(start);
    if digest.as_slice() != expected.as_slice() {
        return Err("load digest mismatch".to_string());
    }
    let after_cold = registry::params_cache_stats();
    let start = Instant::now();
    let digest2 = registry::load_params_artifact(&artifact, &expected)
        .map_err(|error| format!("load_params_artifact cache hit: {error:?}"))?;
    let load_hit_ms = ms(start);
    let start = Instant::now();
    let digest3 = registry::validate_params_artifact(&artifact)
        .map_err(|error| format!("validate cache hit: {error:?}"))?;
    let validate_hit_ms = ms(start);
    if digest2 != digest || digest3 != digest {
        return Err("cache hit digest mismatch".to_string());
    }
    let extra = format!(
        concat!(
            "\"command\":\"load\",\"phase\":\"params_load_decode_and_cache_hit\",",
            "\"measurement_label\":\"profiling\",",
            "\"params_load_decode_cold_ms\":{:.3},",
            "\"params_load_cache_hit_ms\":{:.3},",
            "\"params_validate_cache_hit_ms\":{:.3},",
            "\"params_artifact_bytes\":{},\"params_digest\":\"{}\",",
            "\"params_cache_after_cold_load\":{},\"params_cache_after\":{},",
            "\"scope_note\":\"fresh process; cold load = header/SHA/canonical pin + checked curve decode + cache insert; hit = header/SHA/canonical pin + cache lookup without decode\""
        ),
        load_cold_ms,
        load_hit_ms,
        validate_hit_ms,
        artifact.len(),
        hex(&digest),
        cache_stats_json(after_cold),
        cache_stats_json(registry::params_cache_stats()),
    );
    emit_prefix::<P>("phase", &extra);
    Ok(())
}

fn run_keygen<P: HighloadProfile>() -> Result<(), String>
where
    <P as Circuit<Fp>>::Config: Send,
{
    let inputs = P::make_inputs(P::PROFILE.min_k)?;
    let start = Instant::now();
    let params = registry::params_for(P::PROFILE.min_k)
        .map_err(|error| format!("params_for: {error:?}"))?;
    let params_generation_ms = ms(start);
    let circuit = P::from_witness(&inputs.witness)
        .map_err(|error| format!("decode witness: {error:?}"))?;
    let start = Instant::now();
    let vk = keygen_vk(params.as_ref(), &circuit)
        .map_err(|error| format!("keygen_vk: {error:?}"))?;
    let keygen_vk_ms = ms(start);
    let start = Instant::now();
    let pk = keygen_pk(params.as_ref(), vk.clone(), &circuit)
        .map_err(|error| format!("keygen_pk: {error:?}"))?;
    let keygen_pk_ms = ms(start);
    drop(pk);
    drop(vk);
    drop(circuit);
    let start = Instant::now();
    let handle = prepare_external::<P>(P::PROFILE.min_k)
        .map_err(|error| format!("prepare_external: {error:?}"))?;
    let prepare_external_params_hit_ms = ms(start);
    let params_digest = registry::digest_for_handle(handle, DigestKind::Params)
        .map_err(|error| format!("params digest: {error:?}"))?;
    let vk_digest = registry::digest_for_handle(handle, DigestKind::VerifyingKey)
        .map_err(|error| format!("vk digest: {error:?}"))?;
    let pk_digest = registry::digest_for_handle(handle, DigestKind::ProvingKey)
        .map_err(|error| format!("pk digest: {error:?}"))?;
    let first = registry::prepare_zero_checks(handle)
        .map_err(|error| format!("prepare_zero_checks: {error:?}"))?;
    let second = registry::prepare_zero_checks(handle)
        .map_err(|error| format!("prepare_zero_checks repeat: {error:?}"))?;
    registry::release(handle).map_err(|error| format!("release: {error:?}"))?;
    let extra = format!(
        concat!(
            "\"command\":\"keygen\",\"phase\":\"prepared_keygen_vk_pk\",",
            "\"measurement_label\":\"profiling\",",
            "\"params_generation_for_keygen_ms\":{:.3},",
            "\"keygen_vk_ms\":{:.3},\"keygen_pk_ms\":{:.3},",
            "\"keygen_vk_pk_total_ms\":{:.3},",
            "\"prepare_external_params_hit_ms\":{:.3},",
            "\"prepare_external_params_hit_scope\":\"params cache hit; includes keygen_vk+keygen_pk, digests, handle admission\",",
            "\"params_digest\":\"{}\",\"vk_digest\":\"{}\",\"pk_digest\":\"{}\",",
            "\"prepared_zero_checks_first\":{},\"prepared_zero_checks_second\":{},",
            "\"keygen_split_scope\":\"profiling example calls public upstream halo2_proofs::plonk::keygen_vk/keygen_pk directly with params from registry::params_for; product ABI unchanged\""
        ),
        params_generation_ms,
        keygen_vk_ms,
        keygen_pk_ms,
        keygen_vk_ms + keygen_pk_ms,
        prepare_external_params_hit_ms,
        hex(&params_digest),
        hex(&vk_digest),
        hex(&pk_digest),
        first,
        second,
    );
    emit_prefix::<P>("phase", &extra);
    Ok(())
}

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1_000.0
}

fn tampered_last_byte(proof: &[u8]) -> Result<Vec<u8>, String> {
    if proof.is_empty() {
        return Err("empty proof".to_string());
    }
    let mut tampered = proof.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    Ok(tampered)
}

fn run_probe<P: HighloadProfile>() -> Result<(), String>
where
    <P as Circuit<Fp>>::Config: Send,
{
    let inputs = P::make_inputs(P::PROFILE.min_k)?;
    let start = Instant::now();
    let handle = prepare_external::<P>(P::PROFILE.min_k)
        .map_err(|error| format!("prepare_external: {error:?}"))?;
    let prepare_cold_ms = ms(start);
    let start = Instant::now();
    let decoded = P::from_witness(&inputs.witness)
        .map_err(|error| format!("witness decode: {error:?}"))?;
    let witness_decode_ms = ms(start);
    drop(decoded);
    let params_digest = registry::digest_for_handle(handle, DigestKind::Params)
        .map_err(|error| format!("params digest: {error:?}"))?;
    let vk_digest = registry::digest_for_handle(handle, DigestKind::VerifyingKey)
        .map_err(|error| format!("vk digest: {error:?}"))?;
    let pk_digest = registry::digest_for_handle(handle, DigestKind::ProvingKey)
        .map_err(|error| format!("pk digest: {error:?}"))?;

    let warmup_proof = prove_external::<P>(handle, &inputs.witness, &inputs.instances_blob)
        .map_err(|error| format!("warmup prove: {error:?}"))?;
    if !registry::verify(handle, &warmup_proof, &inputs.instances_blob)
        .map_err(|error| format!("warmup verify: {error:?}"))?
    {
        return Err("warmup proof did not verify".to_string());
    }
    drop(warmup_proof);

    let start = Instant::now();
    let proof = prove_external::<P>(handle, &inputs.witness, &inputs.instances_blob)
        .map_err(|error| format!("prove: {error:?}"))?;
    let proof_ms = ms(start);
    let start = Instant::now();
    if !registry::verify(handle, &proof, &inputs.instances_blob)
        .map_err(|error| format!("verify: {error:?}"))?
    {
        return Err("proof did not verify".to_string());
    }
    let verify_ms = ms(start);
    let start = Instant::now();
    if !registry::verify_pinned(handle, &vk_digest, &proof, &inputs.instances_blob)
        .map_err(|error| format!("verify_pinned: {error:?}"))?
    {
        return Err("proof did not verify pinned".to_string());
    }
    let verify_pinned_ms = ms(start);
    let tampered = tampered_last_byte(&proof)?;
    let start = Instant::now();
    let invalid_rejected = matches!(
        registry::verify(handle, &tampered, &inputs.instances_blob),
        Ok(false) | Err(_)
    );
    let invalid_rejection_ms = ms(start);
    if !invalid_rejected {
        return Err("tampered proof was accepted".to_string());
    }
    let mut wrong_columns = inputs.columns.clone();
    if let Some(first) = wrong_columns
        .first_mut()
        .and_then(|column| column.first_mut())
    {
        *first += Fp::ONE;
    }
    let wrong_instances = encode_external_instances::<P>(P::PROFILE.min_k, &wrong_columns)
        .map_err(|error| format!("encode wrong instances: {error:?}"))?;
    let wrong_instance_rejected = matches!(
        registry::verify(handle, &proof, &wrong_instances),
        Ok(false) | Err(_)
    );
    if !wrong_instance_rejected {
        return Err("wrong public instance was accepted".to_string());
    }
    let mut wrong_pin = vk_digest;
    wrong_pin[0] ^= 1;
    let wrong_pin_rejected = matches!(
        registry::verify_pinned(handle, &wrong_pin, &proof, &inputs.instances_blob),
        Err(_) | Ok(false)
    );
    if !wrong_pin_rejected {
        return Err("wrong VK pin was accepted".to_string());
    }
    let artifact = registry::params_artifact(P::PROFILE.min_k)
        .map_err(|error| format!("params_artifact: {error:?}"))?;
    let zero_check = registry::prepare_zero_checks(handle)
        .map_err(|error| format!("prepare_zero_checks: {error:?}"))?;
    let cache = registry::params_cache_stats();
    registry::release(handle).map_err(|error| format!("release: {error:?}"))?;
    let extra = format!(
        concat!(
            "\"command\":\"probe\",\"phase\":\"single_worker_phase_probe\",",
            "\"measurement_label\":\"profiling\",",
            "\"prepare_cold_ms\":{:.3},",
            "\"prepare_cold_scope\":\"fresh process; params cache miss + keygen_vk + keygen_pk + digests + handle admission\",",
            "\"params_generation_separate_ms\":null,",
            "\"params_artifact_encode_separate_ms\":null,",
            "\"params_validate_decode_separate_ms\":null,",
            "\"params_load_decode_separate_ms\":null,",
            "\"params_cache_hit_separate_ms\":null,",
            "\"keygen_vk_pk_separate_ms\":null,",
            "\"witness_decode_ms\":{:.3},",
            "\"witness_assignment_ms\":null,",
            "\"witness_assignment_null_reason\":\"no public seam separates halo2 circuit synthesis/witness assignment from create_proof; prove_external timer includes decode, assignment, FFT/MSM/Poseidon, transcript and proof envelope\",",
            "\"upstream_fft_ms\":null,\"upstream_msm_ms\":null,\"upstream_poseidon_ms\":null,",
            "\"upstream_breakdown_null_reason\":\"pinned upstream 4.0.0 exposes no per-phase tracing/measurement API or wrapper seam; instrumentation was not added to product code/ABI\",",
            "\"proof_ms\":{:.3},\"verify_ms\":{:.3},\"verify_pinned_ms\":{:.3},",
            "\"invalid_rejection_ms\":{:.3},",
            "\"invalid_rejected\":{},\"wrong_instance_rejected\":{},\"wrong_pin_rejected\":{},",
            "\"proof_bytes\":{},\"public_bytes\":{},\"params_artifact_bytes\":{},",
            "\"params_digest\":\"{}\",\"vk_digest\":\"{}\",\"pk_digest\":\"{}\",",
            "\"prepared_zero_checks_armed\":{},",
            "\"params_cache_after\":{},",
            "\"rayon_num_threads\":{},\"available_parallelism\":{},",
            "\"peak_rss_kib\":{},",
            "\"scope_note\":\"single measured proof after one warmup; profiling sample, not formal p50/p95; formal candidate record has runs>=20/warmup>=2\""
        ),
        prepare_cold_ms,
        witness_decode_ms,
        proof_ms,
        verify_ms,
        verify_pinned_ms,
        invalid_rejection_ms,
        invalid_rejected,
        wrong_instance_rejected,
        wrong_pin_rejected,
        proof.len(),
        inputs.instances_blob.len(),
        artifact.len(),
        hex(&params_digest),
        hex(&vk_digest),
        hex(&pk_digest),
        zero_check,
        cache_stats_json(cache),
        rayon_env(),
        available_parallelism(),
        proc_status_value("VmHWM:")
            .map(|value| value.parse::<u64>().ok())
            .map(|value| value
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string()))
            .unwrap_or_else(|| "null".to_string()),
    );
    emit_prefix::<P>("phase", &extra);
    Ok(())
}

fn run_formal<P: HighloadProfile>(runs: usize, warmup: usize) -> Result<(), String>
where
    <P as Circuit<Fp>>::Config: Send,
{
    if runs < 20 || warmup < 2 {
        return Err(format!(
            "formal candidate requires runs>=20 and warmup>=2 (got runs={runs} warmup={warmup})"
        ));
    }
    let sampler = ThreadSampler::start();
    let inputs = P::make_inputs(P::PROFILE.min_k)?;
    let start = Instant::now();
    let handle = prepare_external::<P>(P::PROFILE.min_k)
        .map_err(|error| format!("prepare_external: {error:?}"))?;
    let prepare_ms = ms(start);
    let params_digest = registry::digest_for_handle(handle, DigestKind::Params)
        .map_err(|error| format!("params digest: {error:?}"))?;
    let vk_digest = registry::digest_for_handle(handle, DigestKind::VerifyingKey)
        .map_err(|error| format!("vk digest: {error:?}"))?;
    let pk_digest = registry::digest_for_handle(handle, DigestKind::ProvingKey)
        .map_err(|error| format!("pk digest: {error:?}"))?;

    let mut last_proof = Vec::new();
    for index in 0..warmup {
        let proof = prove_external::<P>(handle, &inputs.witness, &inputs.instances_blob)
            .map_err(|error| format!("warmup {index} prove: {error:?}"))?;
        if !registry::verify(handle, &proof, &inputs.instances_blob)
            .map_err(|error| format!("warmup {index} verify: {error:?}"))?
        {
            return Err(format!("warmup {index} proof did not verify"));
        }
        if !registry::verify_pinned(handle, &vk_digest, &proof, &inputs.instances_blob)
            .map_err(|error| format!("warmup {index} verify_pinned: {error:?}"))?
        {
            return Err(format!("warmup {index} proof did not verify pinned"));
        }
        last_proof = proof;
    }

    let mut prove_samples = Vec::with_capacity(runs);
    let mut verify_samples = Vec::with_capacity(runs);
    let mut verify_pinned_all = true;
    let mut verify_all = true;
    for index in 0..runs {
        let start = Instant::now();
        let proof = prove_external::<P>(handle, &inputs.witness, &inputs.instances_blob)
            .map_err(|error| format!("measured {index} prove: {error:?}"))?;
        prove_samples.push(start.elapsed());
        let start = Instant::now();
        let verified = registry::verify(handle, &proof, &inputs.instances_blob)
            .map_err(|error| format!("measured {index} verify: {error:?}"))?;
        verify_samples.push(start.elapsed());
        verify_all &= verified;
        let pinned = registry::verify_pinned(handle, &vk_digest, &proof, &inputs.instances_blob)
            .map_err(|error| format!("measured {index} verify_pinned: {error:?}"))?;
        verify_pinned_all &= pinned;
        last_proof = proof;
    }
    if !verify_all || !verify_pinned_all {
        return Err(format!(
            "measured proof verification failed verify_all={verify_all} verify_pinned_all={verify_pinned_all}"
        ));
    }

    let tampered = tampered_last_byte(&last_proof)?;
    let mut invalid_samples = Vec::with_capacity(runs);
    let mut invalid_accepts = 0usize;
    for _index in 0..runs {
        let start = Instant::now();
        let result = registry::verify(handle, &tampered, &inputs.instances_blob);
        invalid_samples.push(start.elapsed());
        match result {
            Ok(false) | Err(_) => {}
            Ok(true) => invalid_accepts += 1,
        }
    }
    if invalid_accepts != 0 {
        return Err(format!(
            "tampered proof accepted {invalid_accepts}/{runs}"
        ));
    }

    let mut wrong_columns = inputs.columns.clone();
    if let Some(first) = wrong_columns
        .first_mut()
        .and_then(|column| column.first_mut())
    {
        *first += Fp::ONE;
    }
    let wrong_instances = encode_external_instances::<P>(P::PROFILE.min_k, &wrong_columns)
        .map_err(|error| format!("encode wrong instances: {error:?}"))?;
    let wrong_instance_rejected = matches!(
        registry::verify(handle, &last_proof, &wrong_instances),
        Ok(false) | Err(_)
    );
    if !wrong_instance_rejected {
        return Err("wrong public instance was accepted".to_string());
    }
    let mut wrong_pin = vk_digest;
    wrong_pin[0] ^= 1;
    let wrong_pin_rejected = matches!(
        registry::verify_pinned(handle, &wrong_pin, &last_proof, &inputs.instances_blob),
        Err(_) | Ok(false)
    );
    if !wrong_pin_rejected {
        return Err("wrong VK pin was accepted".to_string());
    }

    let artifact = registry::params_artifact(P::PROFILE.min_k)
        .map_err(|error| format!("params_artifact: {error:?}"))?;
    let zero_check = registry::prepare_zero_checks(handle)
        .map_err(|error| format!("prepare_zero_checks: {error:?}"))?;
    let cache = registry::params_cache_stats();
    let max_threads = sampler.finish();
    let peak_rss = peak_rss_kib();
    registry::release(handle).map_err(|error| format!("release: {error:?}"))?;

    let prove = Stats::summarize(&prove_samples);
    let verify = Stats::summarize(&verify_samples);
    let invalid = Stats::summarize(&invalid_samples);
    let gate_counts = circuit_gates_counts::<P>();
    let extra = format!(
        concat!(
            "\"command\":\"formal\",\"measurement_label\":\"formal\",",
            "\"candidate\":\"native_default_multicore\",",
            "\"execution_mode\":\"native_default_rayon_global_pool\",",
            "\"runs\":{},\"warmup\":{},\"warmup_policy\":\">=2\",",
            "\"percentile_method\":\"nearest_rank\",",
            "\"prepare_ms\":{:.3},",
            "\"prepare_scope\":\"fresh_process_params_miss_keygen\",",
            "\"prove_p50_ms\":{:.3},\"prove_p95_ms\":{:.3},\"prove_mean_ms\":{:.3},",
            "\"prove_min_ms\":{:.3},\"prove_max_ms\":{:.3},",
            "\"verify_p50_ms\":{:.3},\"verify_p95_ms\":{:.3},\"verify_mean_ms\":{:.3},",
            "\"verify_min_ms\":{:.3},\"verify_max_ms\":{:.3},",
            "\"invalid_verify_runs\":{},",
            "\"invalid_verify_p50_ms\":{:.3},\"invalid_verify_p95_ms\":{:.3},",
            "\"invalid_verify_mean_ms\":{:.3},",
            "\"invalid_proof_rejected\":{},\"invalid_verify_accepts\":{},",
            "\"all_samples_verified\":{},\"all_samples_verified_pinned\":{},",
            "\"wrong_instance_rejected\":{},\"wrong_pin_rejected\":{},",
            "\"proof_bytes\":{},\"public_bytes\":{},\"params_artifact_bytes\":{},",
            "\"params_digest\":\"{}\",\"vk_digest\":\"{}\",\"pk_digest\":\"{}\",",
            "\"prepared_zero_checks_armed\":{},",
            "\"params_cache_after\":{},",
            "\"gate_count\":{},\"constraint_count\":{},",
            "\"rayon_num_threads\":{},\"available_parallelism\":{},",
            "\"observed_max_process_threads\":{},",
            "\"peak_rss_kib\":{},",
            "\"cgroup_cpu_max\":\"{}\",\"cgroup_memory_max\":\"{}\",",
            "\"cgroup_cpuset\":\"{}\",\"cpu_affinity_list\":\"{}\",",
            "\"provider\":\"rustcrypto-ffi external consumer example (external id, no built-in registry)\",",
            "\"note\":\"formal candidate scope is Native-only multicore default; WASI formal baseline remains T08 external JSONL\""
        ),
        prove.runs,
        warmup,
        prepare_ms,
        prove.p50_ms,
        prove.p95_ms,
        prove.mean_ms,
        prove.min_ms,
        prove.max_ms,
        verify.p50_ms,
        verify.p95_ms,
        verify.mean_ms,
        verify.min_ms,
        verify.max_ms,
        invalid.runs,
        invalid.p50_ms,
        invalid.p95_ms,
        invalid.mean_ms,
        invalid_accepts == 0,
        invalid_accepts,
        verify_all,
        verify_pinned_all,
        wrong_instance_rejected,
        wrong_pin_rejected,
        last_proof.len(),
        inputs.instances_blob.len(),
        artifact.len(),
        hex(&params_digest),
        hex(&vk_digest),
        hex(&pk_digest),
        zero_check,
        cache_stats_json(cache),
        gate_counts.0,
        gate_counts.1,
        rayon_env(),
        available_parallelism(),
        max_threads,
        json_opt_u64(peak_rss),
        json_escape(&file_trim("/sys/fs/cgroup/cpu.max")),
        json_escape(&file_trim("/sys/fs/cgroup/memory.max")),
        json_escape(&file_trim("/sys/fs/cgroup/cpuset.cpus.effective")),
        json_escape(&proc_status_value("Cpus_allowed_list:".trim_end_matches(':')).unwrap_or_else(|| "unknown".to_string())),
    );
    emit_prefix::<P>("formal_candidate", &extra);
    Ok(())
}

fn json_opt_u64(value: Option<u64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_string())
}

fn dispatch<P: HighloadProfile>(args: &[String]) -> Result<(), String>
where
    <P as Circuit<Fp>>::Config: Send,
{
    if args.len() < 3 {
        return Err("usage: profile_highload <profile> <command> [args...]".to_string());
    }
    match args[2].as_str() {
        "metadata" => run_metadata::<P>(),
        "artifact" => {
            let dir = args
                .get(3)
                .ok_or_else(|| "artifact requires <dir>".to_string())?;
            run_artifact::<P>(dir)
        }
        "validate" => {
            let artifact = args
                .get(3)
                .ok_or_else(|| "validate requires <artifact_path>".to_string())?;
            let digest = args
                .get(4)
                .ok_or_else(|| "validate requires <digest_hex>".to_string())?;
            run_validate::<P>(artifact, digest)
        }
        "load" => {
            let artifact = args
                .get(3)
                .ok_or_else(|| "load requires <artifact_path>".to_string())?;
            let digest = args
                .get(4)
                .ok_or_else(|| "load requires <digest_hex>".to_string())?;
            run_load::<P>(artifact, digest)
        }
        "keygen" => run_keygen::<P>(),
        "probe" => run_probe::<P>(),
        "formal" => {
            let runs = args
                .get(3)
                .ok_or_else(|| "formal requires <runs>".to_string())?
                .parse::<usize>()
                .map_err(|_| "invalid runs".to_string())?;
            let warmup = args
                .get(4)
                .ok_or_else(|| "formal requires <warmup>".to_string())?
                .parse::<usize>()
                .map_err(|_| "invalid warmup".to_string())?;
            run_formal::<P>(runs, warmup)
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let profile = match args.get(1).map(String::as_str) {
        Some("two-path-u128") => "two-path-u128",
        Some("two-path-u128-prf") => "two-path-u128-prf",
        _ => {
            eprintln!("usage: profile_highload <two-path-u128|two-path-u128-prf> <command> [args...]");
            std::process::exit(2);
        }
    };
    let result = if profile == "two-path-u128" {
        dispatch::<TwoPathU128Circuit>(&args)
    } else {
        dispatch::<TwoPathU128PrfCircuit>(&args)
    };
    if let Err(error) = result {
        eprintln!("profile_highload: ERROR: {error}");
        std::process::exit(1);
    }
}

// Keep the digest constants referenced for provenance checks.
#[allow(dead_code)]
fn _unused_digest_checks() {
    let _ = (U128_MIN_K, PRF_MIN_K, PRF_LIMBS, PRF_CIRCUIT_DIGEST, FIELD_LEN);
}
