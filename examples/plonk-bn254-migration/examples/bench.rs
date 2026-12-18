//! Native/WASI container performance measurement for the three Pasta/IPA
//! migration statements (`plonk-bn254-migration-bench-v2` JSONL schema).
//!
//! Deterministic synthetic witnesses are constructed in memory; honest proofs
//! are produced with the normal CSPRNG and every honest proof is verified
//! before being recorded.  This example emits one complete v2 JSONL record per
//! circuit and target; provenance and toolchain metadata are passed by
//! `ci/bench_plonk_bn254_migration.sh` so nothing is fabricated here.
//!
//! Usage (normally invoked by the benchmark shell script):
//!   bench --label native|wasi --runs 20 --warmup 2
//!         --cold-runs 20 --invalid-runs 20 [--wasm-bytes N]
//!         --measured-at-utc ... --commit ... --source-tree-dirty ...
//!         --source-tree-dirty-count ... --source-tree-note ...
//!         --core-lock-sha ... --example-lock-sha ...
//!         --rust-version ... --cargo-version ... --nim-version ...
//!         --wasi-sdk-version ... --wasmer-version ... --host-clang-version ...
//!         --host-os ... --host-kernel ... --host-arch ... --host-cpu-model ...
//!         --host-cpu-count ... --host-cpu-limit ...
//!         --host-memory-limit-bytes ... --host-memory-limit-scope ...
//!         --profile ... --features ... --build-command ...
//!         --execution-mode ... --measurement-layer ...
//!         --fixture-revision ... --fixture-manifest-path ...
//!         --fixture-manifest-sha256 ...

use std::collections::BTreeMap;
use std::time::Instant;

use halo2_proofs::pasta::Fp;
use plonk_bn254_migration::add::AddCircuit;
use plonk_bn254_migration::mul_add::MulAddCircuit;
use plonk_bn254_migration::u128_conservation::U128ConservationCircuit;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::registry::{self, DigestKind};

const SCHEMA_VERSION: &str = "plonk-bn254-migration-bench-v2";
const BACKEND: &str = "pasta-ipa-zakura";
const SCHEME: &str = "zakura-vesta-ipa";
const CURVE_FIELD: &str = "pasta-fp/vesta-fp";
const PERCENTILE_METHOD: &str =
    "nearest-rank on ascending samples: rank=ceil(p/100*n), 0-based index=rank-1 (min/max are raw extremes)";

struct Args {
    values: BTreeMap<String, String>,
}

impl Args {
    fn parse() -> Self {
        let raw: Vec<String> = std::env::args().skip(1).collect();
        assert!(
            !raw.is_empty(),
            "bench requires provenance arguments from ci/bench_plonk_bn254_migration.sh"
        );
        let mut values = BTreeMap::new();
        let mut index = 0;
        while index < raw.len() {
            let key = raw[index].clone();
            assert!(key.starts_with("--"), "unexpected argument: {key}");
            assert!(index + 1 < raw.len(), "missing value for {key}");
            let value = raw[index + 1].clone();
            assert!(
                values.insert(key.clone(), value).is_none(),
                "duplicate argument: {key}"
            );
            index += 2;
        }
        Self { values }
    }

    fn take(&mut self, key: &str) -> String {
        self.values
            .remove(key)
            .unwrap_or_else(|| panic!("missing required argument: {key}"))
    }

    fn take_optional(&mut self, key: &str) -> Option<String> {
        self.values.remove(key)
    }

    fn take_usize(&mut self, key: &str) -> usize {
        let text = self.take(key);
        text.parse::<usize>()
            .unwrap_or_else(|_| panic!("invalid integer for {key}: {text}"))
    }

    fn take_u64(&mut self, key: &str) -> u64 {
        let text = self.take(key);
        text.parse::<u64>()
            .unwrap_or_else(|_| panic!("invalid integer for {key}: {text}"))
    }

    fn ensure_empty(&self) {
        assert!(
            self.values.is_empty(),
            "unknown arguments remain: {:?}",
            self.values.keys().collect::<Vec<_>>()
        );
    }
}

struct Provenance {
    target: String,
    runs: usize,
    warmup: usize,
    cold_runs: usize,
    invalid_runs: usize,
    wasm_bytes: Option<usize>,
    measured_at_utc: String,
    commit: String,
    source_tree_dirty: bool,
    source_tree_dirty_count: u64,
    source_tree_note: String,
    core_lock_sha: String,
    example_lock_sha: String,
    rust_version: String,
    cargo_version: String,
    nim_version: String,
    wasi_sdk_version: String,
    wasmer_version: String,
    host_clang_version: String,
    host_os: String,
    host_kernel: String,
    host_arch: String,
    host_cpu_model: String,
    host_cpu_count: u64,
    host_cpu_limit: String,
    host_memory_limit_bytes: u64,
    host_memory_limit_scope: String,
    profile: String,
    features: String,
    build_command: String,
    execution_mode: String,
    measurement_layer: String,
    fixture_revision: String,
    fixture_manifest_path: String,
    fixture_manifest_sha256: String,
}

struct CircuitSpec<'a> {
    statement: &'a str,
    circuit_or_air_id: &'a str,
    statement_description: &'a str,
    constraints: &'a str,
    rows: usize,
}

struct Stats {
    min: f64,
    p50: f64,
    p95: f64,
    max: f64,
}

impl Stats {
    fn from_samples(samples: &[f64]) -> Self {
        assert!(!samples.is_empty(), "empty timing sample set");
        for value in samples {
            assert!(
                value.is_finite() && *value >= 0.0,
                "non-finite or negative timing value: {value}"
            );
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let p50 = percentile(&sorted, 50);
        let p95 = percentile(&sorted, 95);
        assert!(p95 >= p50, "p95 < p50: {p95} < {p50}");
        Self {
            min: sorted[0],
            p50,
            p95,
            max: sorted[sorted.len() - 1],
        }
    }
}

fn percentile(sorted: &[f64], pct: usize) -> f64 {
    assert!(!sorted.is_empty());
    assert!((1..=100).contains(&pct));
    let rank = (pct * sorted.len() + 99) / 100;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[index]
}

fn json_number(value: f64) -> String {
    assert!(
        value.is_finite() && value >= 0.0,
        "non-finite or negative number cannot be serialized: {value}"
    );
    format!("{:.6}", if value == 0.0 { 0.0 } else { value })
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_bool(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn json_f64_array(values: &[f64]) -> String {
    let mut out = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&json_number(*value));
    }
    out.push(']');
    out
}

fn json_usize_array(values: &[usize]) -> String {
    let mut out = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&value.to_string());
    }
    out.push(']');
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn field_pair(a: u64, b: u64) -> Vec<u8> {
    let mut out = encode_field(Fp::from(a)).to_vec();
    out.extend_from_slice(&encode_field(Fp::from(b)));
    out
}

fn u128_le(values: [u128; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

fn target_triple(target: &str) -> &'static str {
    match target {
        "native" => "x86_64-unknown-linux-gnu",
        "wasi" => "wasm32-wasip1",
        other => panic!("unsupported label/target: {other}"),
    }
}

fn target_runtime_text(target: &str) -> &'static str {
    match target {
        "native" => {
            "native release example binary directly executed as an isolated child process (no Wasmer)"
        }
        "wasi" => {
            "wasm32-wasip1 release example wasm executed under Wasmer 7.6.0 \
             (run --disable-cache --deny-multiple-wasi-versions --stack-size=1048576)"
        }
        other => panic!("unsupported target: {other}"),
    }
}

fn measurement_boundary_text(target: &str) -> &'static str {
    match target {
        "native" => {
            "Native timing boundary: Rust std::time::Instant inside the release example around the \
             public rust_crypto_ffi::zakura calls only. Warm prove/verify time only the single \
             prove_external / registry::verify call (proof and instances encoding, setup handle \
             preparation, handle release and process startup are excluded). Cold prepare times \
             prepare_external; cold_prove times the first prove_external on a fresh never-used \
             handle; cold_verify times registry::verify of that proof; cold_total times \
             prepare_external + first prove_external + verify consecutively (excludes instance \
             encoding, release and process startup). Invalid verify times one registry::verify \
             call on a fresh tampered proof clone. Clock: Instant monotonic; units: milliseconds."
        }
        "wasi" => {
            "WASI timing boundary: same Rust release example source compiled for wasm32-wasip1 and \
             executed inside Wasmer 7.6.0; Rust std::time::Instant inside the guest measures wall \
             time around the identical public rust_crypto_ffi::zakura calls as Native. Warm \
             prove/verify time only the single prove_external / registry::verify call; cold \
             prepare/prove/verify/total boundaries are identical to Native; invalid verify times \
             one registry::verify call on a fresh tampered proof clone. Wasmer process launch and \
             guest startup are excluded from per-operation timings and reflected only in the \
             wrapper-measured peak RSS. Clock: Instant monotonic; units: milliseconds."
        }
        other => panic!("unsupported target: {other}"),
    }
}

fn warm_definition_text() -> &'static str {
    "Warm: a separate warm prepared handle is created before warmup; after warmup>=2 measured \
     iterations on that same handle, runs>=20 independent prove_external/registry::verify samples \
     are timed and every honest warmup and measured proof must verify. Warm samples are disjoint \
     from cold and invalid samples; p50/p95 use nearest-rank on ascending samples."
}

fn cold_definition_text() -> &'static str {
    "Fresh-handle cold (not process-cold): process/Wasmer startup is excluded and a single target \
     process is already running. For each independent cold_runs>=20 cold sample a brand-new \
     prepare_external::<C>(k) handle is created (the first sample for a k may perform deterministic \
     params initialization while later samples may hit the in-process deterministic params cache, \
     but every sample still performs fresh deterministic keygen); then the first prove_external on \
     that never-used handle is timed as cold_prove_ms, its honest proof is verified by \
     registry::verify as cold_verify_ms, and cold_total_ms times prepare_external + first prove + \
     verify consecutively. The handle is released afterwards and never reused. No warmup is run on \
     cold handles and cold samples never overlap warm samples. prepare_ms is measured on these \
     same independent fresh-handle prepare calls (prepare_runs=cold_runs>=20). Every cold proof \
     must verify; p50/p95 use nearest-rank on ascending samples."
}

fn process_isolation_text() -> &'static str {
    "One target process per benchmark invocation runs the 3 circuits sequentially; Native child \
     process and Wasmer/WASI host process are separate invocations measured by wait4(2). \
     peak_memory_kib is the whole-invocation direct-child max RSS shared across the 3 records for \
     that target, not per-circuit or per-operation; Native scope is the Native benchmark child \
     process, WASI scope is the Wasmer host process (includes Wasmer runtime, not guest linear \
     memory). Cold samples use fresh prepare handles in the same process; warm samples use a \
     separate handle after warmup; invalid rejection uses separate tampered-proof calls."
}

fn security_model_text() -> &'static str {
    "Classical elliptic-curve discrete-log assumption over Pasta/Vesta for the Zakura IPA \
     polynomial commitment; transparent with no trusted setup/SRS; NOT post-quantum and NOT \
     AI-safe; experimental and unaudited; distinct from FRI/hash-based security assumptions. \
     128-bit target is a design target only, not a verified guarantee."
}

fn security_parameters_text(k: u32) -> String {
    format!(
        "Pasta Fp / Vesta IPA via zakura-halo2-proofs 4.0.0; circuit k={k}; domain_rows={} ; \
         classical 128-bit design target only (not verified); transparent no SRS; not PQ/AI-safe; \
         experimental/unaudited",
        1u64 << k
    )
}

fn measure<C: ApprovedCircuit>(
    prov: &Provenance,
    spec: &CircuitSpec<'_>,
    k: u32,
    witness: &[u8],
    columns: &[Vec<Fp>],
) -> String
where
    C::Config: Send,
{
    assert!(prov.runs >= 20, "runs must be >= 20");
    assert!(prov.warmup >= 2, "warmup must be >= 2");
    assert!(prov.cold_runs >= 20, "cold-runs must be >= 20");
    assert!(prov.invalid_runs >= 20, "invalid-runs must be >= 20");
    assert_eq!(witness.len(), C::PROFILE.witness_len, "witness length mismatch");

    let instances = encode_external_instances::<C>(k, columns).expect("encode instances");
    assert!(!instances.is_empty(), "empty instances envelope");

    let mut proof_len_seen: Option<usize> = None;
    let mut record_proof_len = |proof: &[u8]| {
        let len = proof.len();
        assert!(len > 0, "empty proof");
        match proof_len_seen {
            Some(previous) => assert_eq!(previous, len, "proof length unexpectedly changed"),
            None => proof_len_seen = Some(len),
        }
    };

    // ---- fresh-handle cold samples (independent prepare + first prove/verify) ----
    let mut prepare_samples = Vec::with_capacity(prov.cold_runs);
    let mut cold_prove_samples = Vec::with_capacity(prov.cold_runs);
    let mut cold_verify_samples = Vec::with_capacity(prov.cold_runs);
    let mut cold_total_samples = Vec::with_capacity(prov.cold_runs);
    let mut cold_verified = 0usize;
    for _ in 0..prov.cold_runs {
        let total_start = Instant::now();
        let start = Instant::now();
        let handle = prepare_external::<C>(k).expect("cold prepare_external");
        let prepare_ms = start.elapsed().as_secs_f64() * 1000.0;

        let start = Instant::now();
        let proof = prove_external::<C>(handle, witness, &instances).expect("cold prove_external");
        let prove_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_proof_len(&proof);

        let start = Instant::now();
        let ok = registry::verify(handle, &proof, &instances).expect("cold registry::verify");
        let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
        let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;
        assert!(ok, "{}: cold honest proof must verify", spec.statement);
        cold_verified += 1;

        registry::release(handle).expect("cold release");
        prepare_samples.push(prepare_ms);
        cold_prove_samples.push(prove_ms);
        cold_verify_samples.push(verify_ms);
        cold_total_samples.push(total_ms);
    }

    // ---- separate warm handle: warmup then measured warm samples ----
    let warm_handle = prepare_external::<C>(k).expect("warm prepare_external");
    let params_digest =
        registry::digest_for_handle(warm_handle, DigestKind::Params).expect("params digest");
    let vk_digest = registry::digest_for_handle(warm_handle, DigestKind::VerifyingKey)
        .expect("vk digest");
    let pk_digest = registry::digest_for_handle(warm_handle, DigestKind::ProvingKey)
        .expect("pk digest");

    let mut warmup_verified = 0usize;
    for _ in 0..prov.warmup {
        let proof = prove_external::<C>(warm_handle, witness, &instances).expect("warmup prove");
        record_proof_len(&proof);
        let ok = registry::verify(warm_handle, &proof, &instances).expect("warmup verify");
        assert!(ok, "{}: warmup honest proof must verify", spec.statement);
        warmup_verified += 1;
    }

    let mut warm_prove_samples = Vec::with_capacity(prov.runs);
    let mut warm_verify_samples = Vec::with_capacity(prov.runs);
    let mut warm_verified = 0usize;
    let mut last_proof = Vec::new();
    for _ in 0..prov.runs {
        let start = Instant::now();
        let proof = prove_external::<C>(warm_handle, witness, &instances).expect("warm prove");
        let prove_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_proof_len(&proof);
        let start = Instant::now();
        let ok = registry::verify(warm_handle, &proof, &instances).expect("warm verify");
        let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
        assert!(ok, "{}: warm honest proof must verify", spec.statement);
        warm_verified += 1;
        warm_prove_samples.push(prove_ms);
        warm_verify_samples.push(verify_ms);
        last_proof = proof;
    }
    assert_eq!(warmup_verified, prov.warmup);
    assert_eq!(warm_verified, prov.runs);
    assert!(!last_proof.is_empty());

    // ---- independent tampered-proof rejection samples ----
    let mut invalid_samples = Vec::with_capacity(prov.invalid_runs);
    let mut invalid_rejected = 0usize;
    let mut invalid_ok_false = 0usize;
    let mut invalid_err = 0usize;
    for _ in 0..prov.invalid_runs {
        let mut tampered = last_proof.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let start = Instant::now();
        let result = registry::verify(warm_handle, &tampered, &instances);
        let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
        match result {
            Ok(true) => panic!("{}: tampered proof was accepted", spec.statement),
            Ok(false) => {
                invalid_rejected += 1;
                invalid_ok_false += 1;
            }
            Err(_) => {
                invalid_rejected += 1;
                invalid_err += 1;
            }
        }
        invalid_samples.push(verify_ms);
    }
    assert_eq!(invalid_rejected, prov.invalid_runs);
    assert_eq!(invalid_ok_false + invalid_err, prov.invalid_runs);

    registry::release(warm_handle).expect("warm release");

    // ---- serialized params artifact and digest consistency ----
    let params_artifact = registry::params_artifact(k).expect("params_artifact");
    assert!(!params_artifact.is_empty(), "empty params artifact");
    let artifact_digest =
        registry::validate_params_artifact(&params_artifact).expect("validate params artifact");
    assert_eq!(
        artifact_digest.as_slice(),
        params_digest.as_slice(),
        "params artifact digest differs from prepared handle params digest"
    );
    let params_artifact_bytes = params_artifact.len();

    let proof_bytes = proof_len_seen.expect("no proof measured");

    let prepare_stats = Stats::from_samples(&prepare_samples);
    let warm_prove_stats = Stats::from_samples(&warm_prove_samples);
    let warm_verify_stats = Stats::from_samples(&warm_verify_samples);
    let cold_prove_stats = Stats::from_samples(&cold_prove_samples);
    let cold_verify_stats = Stats::from_samples(&cold_verify_samples);
    let cold_total_stats = Stats::from_samples(&cold_total_samples);
    let invalid_stats = Stats::from_samples(&invalid_samples);

    let domain_rows = 1u64 << k;
    let public_values: usize = C::PROFILE.instance_columns.iter().sum();
    let wasi_linear_reason =
        "not sampled: this benchmark records only wait4(2) process peak RSS; WASI guest linear memory \
         capacity/allocator usage is not instrumented and must not be conflated with host process RSS";
    let bare_reason =
        "not applicable: Bare wasm32-unknown-unknown target is not built or executed by this \
         Native/WASI benchmark";
    let vk_artifact_reason =
        "not applicable: upstream zakura-halo2-proofs 4.0.0 exposes no canonical serialized VK wire \
         artifact; the VK is a process-local prepared handle and only vk_digest is recorded";
    let pk_artifact_reason =
        "not applicable: upstream zakura-halo2-proofs 4.0.0 exposes no canonical serialized PK wire \
         artifact; prepared keys are process-local handles and only pk_digest is recorded";
    let srs_reason =
        "not applicable: transparent Pasta IPA has no trusted setup or SRS artifact";
    let descriptor_reason =
        "not applicable: Pasta IPA circuit identity uses circuit_digest plus VK/params/PK digests; \
         there is no Plonky3 AIR descriptor manifest";
    let setup_reason =
        "not separately exposed: deterministic params initialization and deterministic keygen are \
         combined inside the public prepare_external call and measured in prepare_ms";
    let keygen_reason =
        "not separately exposed: deterministic keygen is included in each public prepare_external \
         call and measured in prepare_ms; no keygen-only public API exists";
    let constraint_count_reason =
        "not exposed by the public ApprovedCircuit/registry API; the exact gate/constraint \
         description is pinned from the fixture manifest in constraints";

    let source_tree_identity = if prov.source_tree_dirty {
        format!(
            "git:{}:dirty-worktree(paths={})",
            prov.commit, prov.source_tree_dirty_count
        )
    } else {
        format!("git:{}:clean-worktree", prov.commit)
    };

    let mut na_reasons: Vec<(&str, String)> = vec![
        ("air_id", "not applicable: this is a Pasta IPA circuit identified by circuit_or_air_id/circuit_id/circuit_version, not a Plonky3 AIR".to_string()),
        ("air_revision", "not applicable: Pasta IPA has no Plonky3 AIR revision".to_string()),
        ("descriptor_digest", descriptor_reason.to_string()),
        ("setup_ms_p50", setup_reason.to_string()),
        ("setup_ms_p95", setup_reason.to_string()),
        ("keygen_ms_p50", keygen_reason.to_string()),
        ("keygen_ms_p95", keygen_reason.to_string()),
        ("constraint_count", constraint_count_reason.to_string()),
        ("vk_artifact_bytes", vk_artifact_reason.to_string()),
        ("pk_artifact_bytes", pk_artifact_reason.to_string()),
        ("srs_artifact_bytes", srs_reason.to_string()),
        ("bare_wasm_bytes", bare_reason.to_string()),
        ("peak_memory_kib", "measured after child exit by the parent wait4(2) wrapper; direct bench invocation leaves this null rather than inventing a value".to_string()),
        ("wasi_linear_memory_bytes", wasi_linear_reason.to_string()),
    ];
    if prov.target == "native" {
        na_reasons.push((
            "wasm_bytes",
            "not applicable: Native target is not Wasm; no Wasm binary is produced for the Native run".to_string(),
        ));
    }
    na_reasons.sort_by(|a, b| a.0.cmp(b.0));

    let mut na_reasons_json = String::from("{");
    for (index, (key, reason)) in na_reasons.iter().enumerate() {
        if index > 0 {
            na_reasons_json.push(',');
        }
        na_reasons_json.push_str(&json_string(key));
        na_reasons_json.push(':');
        na_reasons_json.push_str(&json_string(reason));
    }
    na_reasons_json.push('}');

    let wasm_bytes_json = match (&prov.wasm_bytes, prov.target.as_str()) {
        (Some(bytes), "wasi") => {
            assert!(*bytes > 0, "wasm bytes must be > 0");
            bytes.to_string()
        }
        (None, "native") => "null".to_string(),
        (Some(_), "native") => panic!("--wasm-bytes must not be passed for Native target"),
        (None, "wasi") => panic!("--wasm-bytes is required for WASI target"),
        _ => unreachable!(),
    };

    let raw_samples = format!(
        "{{\"warm_prove_ms\":{},\"warm_verify_ms\":{},\"cold_prepare_ms\":{},\"cold_prove_ms\":{},\"cold_verify_ms\":{},\"cold_total_ms\":{},\"invalid_verify_ms\":{}}}",
        json_f64_array(&warm_prove_samples),
        json_f64_array(&warm_verify_samples),
        json_f64_array(&prepare_samples),
        json_f64_array(&cold_prove_samples),
        json_f64_array(&cold_verify_samples),
        json_f64_array(&cold_total_samples),
        json_f64_array(&invalid_samples)
    );

    let cargo_lock_files = format!(
        "{{\"rustcrypto-ffi/Cargo.lock\":{},\"examples/plonk-bn254-migration/Cargo.lock\":{}}}",
        json_string(&prov.core_lock_sha),
        json_string(&prov.example_lock_sha)
    );
    let toolchain = format!(
        "{{\"rust\":{},\"cargo\":{},\"nim\":{},\"wasi_sdk\":{},\"wasmer\":{},\"host_clang\":{}}}",
        json_string(&prov.rust_version),
        json_string(&prov.cargo_version),
        json_string(&prov.nim_version),
        json_string(&prov.wasi_sdk_version),
        json_string(&prov.wasmer_version),
        json_string(&prov.host_clang_version)
    );
    let host = format!(
        "{{\"os\":{},\"kernel\":{},\"arch\":{},\"cpu_model\":{},\"cpu_count\":{},\"cpu_limit\":{},\"memory_limit_bytes\":{},\"memory_limit_scope\":{}}}",
        json_string(&prov.host_os),
        json_string(&prov.host_kernel),
        json_string(&prov.host_arch),
        json_string(&prov.host_cpu_model),
        prov.host_cpu_count,
        json_string(&prov.host_cpu_limit),
        prov.host_memory_limit_bytes,
        json_string(&prov.host_memory_limit_scope)
    );

    let peak_scope = match prov.target.as_str() {
        "native" => {
            "whole-invocation Native benchmark child process max RSS (wait4 rusage.ru_maxrss, Linux KiB); \
             shared across the 3 circuits run sequentially by that child; includes process startup and all \
             allocations/proofs/invalid samples, not per-circuit and not allocator usage"
        }
        "wasi" => {
            "whole-invocation Wasmer host process max RSS (wait4 rusage.ru_maxrss, Linux KiB) running this \
             wasm32-wasip1 benchmark; shared across the 3 circuits run sequentially in one guest invocation; \
             includes Wasmer runtime and guest memory, not per-circuit and not guest linear-memory-only usage"
        }
        other => panic!("unsupported target: {other}"),
    };
    let peak_scope_kind = match prov.target.as_str() {
        "native" => "native-child-process",
        "wasi" => "wasmer-host-process",
        other => panic!("unsupported target: {other}"),
    };
    let target_resolved = target_triple(&prov.target);

    let mut out = String::new();
    out.push('{');
    let mut push = |key: &str, value: String| {
        out.push_str(&json_string(key));
        out.push(':');
        out.push_str(&value);
        out.push(',');
    };

    push("schema_version", json_string(SCHEMA_VERSION));
    push("backend", json_string(BACKEND));
    push("scheme", json_string(SCHEME));
    push("curve_field", json_string(CURVE_FIELD));
    push("statement", json_string(spec.statement));
    push("circuit_or_air_id", json_string(spec.circuit_or_air_id));
    push("circuit_id", C::PROFILE.circuit_id.to_string());
    push("circuit_version", C::PROFILE.circuit_version.to_string());
    push("air_id", "null".to_string());
    push("air_revision", "null".to_string());
    push("revision", json_string(&prov.fixture_revision));
    push("fixture_revision", json_string(&prov.fixture_revision));
    push("fixture_manifest_path", json_string(&prov.fixture_manifest_path));
    push("fixture_manifest_sha256", json_string(&prov.fixture_manifest_sha256));
    push("target", json_string(&prov.target));
    push("target_triple", json_string(target_resolved));
    push("runtime", json_string(target_runtime_text(&prov.target)));
    push("measurement_layer", json_string(&prov.measurement_layer));
    push(
        "measurement_boundary",
        json_string(measurement_boundary_text(&prov.target)),
    );
    push("process_isolation", json_string(process_isolation_text()));
    push("execution_mode", json_string(&prov.execution_mode));
    push("measurement_date_utc", json_string(&prov.measured_at_utc));
    push("commit", json_string(&prov.commit));
    push("source_tree_identity", json_string(&source_tree_identity));
    push("source_tree_dirty", json_bool(prov.source_tree_dirty).to_string());
    push(
        "source_tree_dirty_path_count",
        prov.source_tree_dirty_count.to_string(),
    );
    push("source_tree_note", json_string(&prov.source_tree_note));
    push("cargo_lock_sha256", json_string(&prov.core_lock_sha));
    push("example_cargo_lock_sha256", json_string(&prov.example_lock_sha));
    push("cargo_lock_files", cargo_lock_files);
    push("features", json_string(&prov.features));
    push("profile", json_string(&prov.profile));
    push("build_command", json_string(&prov.build_command));
    push("toolchain", toolchain);
    push("host", host);
    push("statement_description", json_string(spec.statement_description));
    push("constraints", json_string(spec.constraints));
    push("constraint_count", "null".to_string());
    push("rows", spec.rows.to_string());
    push(
        "rows_scope",
        json_string(
            "rows is the maximum rows assigned in a single Halo2 region by the pinned circuit source \
             (add/mul_add: 2-row gate/copy region; u128: 48-row 6-values x 8-limb range region); \
             domain_rows=2^k is the proof-system domain; exact symbolic constraint count is not \
             exposed through the public API",
        ),
    );
    push("domain_rows", domain_rows.to_string());
    push("k", k.to_string());
    push(
        "instance_columns",
        json_usize_array(C::PROFILE.instance_columns),
    );
    push("public_values", public_values.to_string());
    push("witness_bytes", C::PROFILE.witness_len.to_string());
    push("security_target_bits", "128".to_string());
    push(
        "security_target_kind",
        json_string("classical-design-target-not-verified-guarantee"),
    );
    push("security_model", json_string(security_model_text()));
    push(
        "security_parameters",
        json_string(&security_parameters_text(k)),
    );
    push("post_quantum", "false".to_string());
    push("ai_safe", "false".to_string());
    push("audit_status", json_string("experimental-unaudited"));
    push("full_zk", "true".to_string());
    push("descriptor_digest", "null".to_string());
    push(
        "circuit_digest",
        json_string(&hex(&C::PROFILE.circuit_digest)),
    );
    push("vk_digest", json_string(&hex(&vk_digest)));
    push("params_digest", json_string(&hex(&params_digest)));
    push("pk_digest", json_string(&hex(&pk_digest)));
    push("proof_bytes", proof_bytes.to_string());
    push("proof_bytes_min", proof_bytes.to_string());
    push("proof_bytes_max", proof_bytes.to_string());
    push("instances_bytes", instances.len().to_string());
    push("params_artifact_bytes", params_artifact_bytes.to_string());
    push("vk_artifact_bytes", "null".to_string());
    push("pk_artifact_bytes", "null".to_string());
    push("srs_artifact_bytes", "null".to_string());
    push("wasm_bytes", wasm_bytes_json);
    push("bare_wasm_bytes", "null".to_string());
    push("timing_units", json_string("ms"));
    push("size_units", json_string("bytes"));
    push("percentile_method", json_string(PERCENTILE_METHOD));
    push("warm_definition", json_string(warm_definition_text()));
    push("cold_definition", json_string(cold_definition_text()));
    push(
        "prepare_scope",
        json_string(
            "prepare_external::<C>(k) measured on each independent fresh-handle cold sample \
             (prepare_runs=cold_runs>=20); covers deterministic params lookup/generation (cache state \
             may transition on the first sample) plus deterministic keygen; separate setup and keygen \
             timings are not exposed and are null with reasons",
        ),
    );
    push("setup_ms_p50", "null".to_string());
    push("setup_ms_p95", "null".to_string());
    push("keygen_ms_p50", "null".to_string());
    push("keygen_ms_p95", "null".to_string());
    push("prepare_p50_ms", json_number(prepare_stats.p50));
    push("prepare_p95_ms", json_number(prepare_stats.p95));
    push("prepare_min_ms", json_number(prepare_stats.min));
    push("prepare_max_ms", json_number(prepare_stats.max));
    push("prepare_runs", prov.cold_runs.to_string());
    push("runs", prov.runs.to_string());
    push("warmup", prov.warmup.to_string());
    push("valid_samples", prov.runs.to_string());
    push("warm_valid_samples", prov.runs.to_string());
    push("warm_honest_proofs_verified", warm_verified.to_string());
    push("valid_samples_all_verified", "true".to_string());
    push("warm_prove_ms_p50", json_number(warm_prove_stats.p50));
    push("warm_prove_ms_p95", json_number(warm_prove_stats.p95));
    push("warm_prove_ms_min", json_number(warm_prove_stats.min));
    push("warm_prove_ms_max", json_number(warm_prove_stats.max));
    push("warm_verify_ms_p50", json_number(warm_verify_stats.p50));
    push("warm_verify_ms_p95", json_number(warm_verify_stats.p95));
    push("warm_verify_ms_min", json_number(warm_verify_stats.min));
    push("warm_verify_ms_max", json_number(warm_verify_stats.max));
    push("cold_runs", prov.cold_runs.to_string());
    push("cold_valid_samples", prov.cold_runs.to_string());
    push("cold_honest_proofs_verified", cold_verified.to_string());
    push("cold_all_proofs_verified", "true".to_string());
    push("cold_prove_ms_p50", json_number(cold_prove_stats.p50));
    push("cold_prove_ms_p95", json_number(cold_prove_stats.p95));
    push("cold_prove_ms_min", json_number(cold_prove_stats.min));
    push("cold_prove_ms_max", json_number(cold_prove_stats.max));
    push("cold_verify_ms_p50", json_number(cold_verify_stats.p50));
    push("cold_verify_ms_p95", json_number(cold_verify_stats.p95));
    push("cold_verify_ms_min", json_number(cold_verify_stats.min));
    push("cold_verify_ms_max", json_number(cold_verify_stats.max));
    push("cold_total_ms_p50", json_number(cold_total_stats.p50));
    push("cold_total_ms_p95", json_number(cold_total_stats.p95));
    push("cold_total_ms_min", json_number(cold_total_stats.min));
    push("cold_total_ms_max", json_number(cold_total_stats.max));
    push("invalid_runs", prov.invalid_runs.to_string());
    push("invalid_rejected_count", invalid_rejected.to_string());
    push("invalid_accepted_count", "0".to_string());
    push("invalid_proof_accepted", "false".to_string());
    push(
        "invalid_proof_rejection_mode",
        json_string("registry::verify returned Ok(false) or Err for every tampered proof (final byte XOR 0x01)"),
    );
    push(
        "invalid_rejected_ok_false_count",
        invalid_ok_false.to_string(),
    );
    push("invalid_rejected_error_count", invalid_err.to_string());
    push(
        "invalid_definition",
        json_string(
            "independent tampered-proof rejection runs (invalid_runs>=20): each run clones an honest \
             warm proof, XORs its final byte with 0x01, and times one registry::verify call; any \
             Ok(true) aborts the benchmark; Ok(false) or Err counts as rejected; tampered proofs are \
             never included in warm/cold/valid samples",
        ),
    );
    push("invalid_verify_ms_p50", json_number(invalid_stats.p50));
    push("invalid_verify_ms_p95", json_number(invalid_stats.p95));
    push("invalid_verify_ms_min", json_number(invalid_stats.min));
    push("invalid_verify_ms_max", json_number(invalid_stats.max));
    push("peak_memory_kib", "null".to_string());
    push("peak_memory_units", json_string("KiB"));
    push(
        "peak_memory_source",
        json_string("wait4(2) rusage.ru_maxrss for the isolated direct child process (Linux KiB)"),
    );
    push("peak_memory_scope", json_string(peak_scope));
    push("peak_memory_scope_kind", json_string(peak_scope_kind));
    push("peak_memory_shared_across_circuits", "true".to_string());
    push("wasi_linear_memory_bytes", "null".to_string());
    push("raw_sample_units", json_string("ms"));
    push("raw_samples", raw_samples);
    push("na_reasons", na_reasons_json);
    // Replace final trailing comma with closing brace.
    out.pop();
    out.push('}');
    out
}

fn main() {
    let mut args = Args::parse();
    let target = args.take("--label");
    assert!(
        target == "native" || target == "wasi",
        "unsupported --label: {target}"
    );
    let runs = args.take_usize("--runs");
    let warmup = args.take_usize("--warmup");
    let cold_runs = args.take_usize("--cold-runs");
    let invalid_runs = args.take_usize("--invalid-runs");
    let wasm_bytes = args.take_optional("--wasm-bytes").map(|text| {
        text.parse::<usize>()
            .unwrap_or_else(|_| panic!("invalid --wasm-bytes: {text}"))
    });
    assert!(runs >= 20, "runs must be >= 20");
    assert!(warmup >= 2, "warmup must be >= 2");
    assert!(cold_runs >= 20, "cold-runs must be >= 20");
    assert!(invalid_runs >= 20, "invalid-runs must be >= 20");

    let dirty_text = args.take("--source-tree-dirty");
    let source_tree_dirty = match dirty_text.as_str() {
        "true" => true,
        "false" => false,
        _ => panic!("invalid --source-tree-dirty: {dirty_text}"),
    };
    let prov = Provenance {
        target,
        runs,
        warmup,
        cold_runs,
        invalid_runs,
        wasm_bytes,
        measured_at_utc: args.take("--measured-at-utc"),
        commit: args.take("--commit"),
        source_tree_dirty,
        source_tree_dirty_count: args.take_u64("--source-tree-dirty-count"),
        source_tree_note: args.take("--source-tree-note"),
        core_lock_sha: args.take("--core-lock-sha"),
        example_lock_sha: args.take("--example-lock-sha"),
        rust_version: args.take("--rust-version"),
        cargo_version: args.take("--cargo-version"),
        nim_version: args.take("--nim-version"),
        wasi_sdk_version: args.take("--wasi-sdk-version"),
        wasmer_version: args.take("--wasmer-version"),
        host_clang_version: args.take("--host-clang-version"),
        host_os: args.take("--host-os"),
        host_kernel: args.take("--host-kernel"),
        host_arch: args.take("--host-arch"),
        host_cpu_model: args.take("--host-cpu-model"),
        host_cpu_count: args.take_u64("--host-cpu-count"),
        host_cpu_limit: args.take("--host-cpu-limit"),
        host_memory_limit_bytes: args.take_u64("--host-memory-limit-bytes"),
        host_memory_limit_scope: args.take("--host-memory-limit-scope"),
        profile: args.take("--profile"),
        features: args.take("--features"),
        build_command: args.take("--build-command"),
        execution_mode: args.take("--execution-mode"),
        measurement_layer: args.take("--measurement-layer"),
        fixture_revision: args.take("--fixture-revision"),
        fixture_manifest_path: args.take("--fixture-manifest-path"),
        fixture_manifest_sha256: args.take("--fixture-manifest-sha256"),
    };
    args.ensure_empty();

    assert!(!prov.commit.is_empty());
    assert!(!prov.core_lock_sha.is_empty());
    assert!(!prov.example_lock_sha.is_empty());

    let add_spec = CircuitSpec {
        statement: "add",
        circuit_or_air_id: "0x2_2001",
        statement_description:
            "k=8 synthetic witness a=3,b=5 (canonical Fp), public c=a+b=8; row0 addition gate plus row1 copied-cell reuse gate.",
        constraints:
            "row0 gate a+b-c=0; row0 cells a,b,c copied to row1 via constrain_equal; row1 reuse gate a_copy+b_copy-c_copy=0; public c",
        rows: 2,
    };
    let mul_add_spec = CircuitSpec {
        statement: "mul_add",
        circuit_or_air_id: "0x2_2002",
        statement_description:
            "k=8 synthetic witness a=3,b=5 (canonical Fp), public c=a*b+a=18; product gate a*b=m plus copied a/m add gate m+a=c.",
        constraints:
            "row0 gate a*b-m=0; row1 copies a and m via constrain_equal; row1 gate m_copy+a_copy-c=0; public c",
        rows: 2,
    };
    let u128_spec = CircuitSpec {
        statement: "u128_conservation",
        circuit_or_air_id: "0x2_2003",
        statement_description:
            "k=9 synthetic witness in0=7,in1=11,out0=5,out1=13 (four LE u128), public [total_in,total_out]=[18,18]; all limbs 16-bit range checked; carries boolean with carry[0]=carry[8]=0 rejecting u128 overflow; totals equal and range constrained; wrong public [18,19] or max+max overflow rejected.",
        constraints:
            "four amounts and two totals decomposed into 8 x 16-bit limbs; 16 boolean bit columns plus recomposition gate per limb; assembled values; two checked 8-limb additions with boolean carries, carry[0]=0 and carry[8]=0 rejecting overflow; total_in == total_out via constrain_equal; both totals constrained to public instances",
        rows: 48,
    };

    let add_record = measure::<AddCircuit>(
        &prov,
        &add_spec,
        8,
        &field_pair(3, 5),
        &[vec![Fp::from(8)]],
    );
    let mul_add_record = measure::<MulAddCircuit>(
        &prov,
        &mul_add_spec,
        8,
        &field_pair(3, 5),
        &[vec![Fp::from(18)]],
    );
    let u128_values = [7u128, 11, 5, 13];
    let witness = u128_le(u128_values);
    let public = [Fp::from(18u64), Fp::from(18u64)];
    let u128_record = measure::<U128ConservationCircuit>(
        &prov,
        &u128_spec,
        9,
        &witness,
        &[public.to_vec()],
    );

    println!("{add_record}");
    println!("{mul_add_record}");
    println!("{u128_record}");
}
