#!/usr/bin/env bash
# Reproducible T18 high-load profiling / optimization evidence for #122.
#
# This is measurement/profiling evidence, not a product acceptance gate and
# not a production SLO benchmark. It does not modify the product ABI, the
# external circuit structure, circuit IDs/digests, or pinned fixtures.
#
# What it records in one JSONL file:
#   * T18a phase probes for two-path-u128 (0x2_0002) and
#     two-path-u128-prf (0x2_0003), k=14, Native single-worker control:
#     process-cold prepare, params generation/artifact encode/validate/load/
#     cache hit, keygen_vk/keygen_pk split via public upstream APIs, witness
#     decode, one measured proof/verify/invalid-rejection sample, explicit
#     null + reason for witness assignment and upstream FFT/MSM/Poseidon
#     breakdowns;
#   * T18b CircuitGates / CircuitCost / MockProver k=11..14 fit and negative
#     checks (used rows / gates / constraints / minimum feasible k);
#   * T18d formal Native candidate (multicore default) runs>=20 / warmup>=2
#     per profile with p50/p95 nearest-rank, every proof verified by verify
#     and verifyPinned, tampered/wrong-instance/wrong-pin rejection, proof/
#     public/params sizes, digests, peak RSS and observed max OS threads.
#     The formal baseline is the existing T08 external JSONL (unchanged);
#     this script only measures a Native candidate scope;
#   * T18c additional profiling-smoke k=11/12/13 orbits on/off and Native
#     worker-control matrix runs plus k=11..14 prepared zero-check capability
#     probes (wrapped raw matrix records), launched as separate processes.
#
# Environment:
#   ZAKURA_HIGHLOAD_OUT             output JSONL path
#                                   (default docs/engineering/zakura-highload-profiling-122.jsonl)
#   ZAKURA_HIGHLOAD_RUNS            formal candidate runs (default 20, >=20)
#   ZAKURA_HIGHLOAD_WARMUP          formal candidate warmup (default 2, >=2)
#   ZAKURA_HIGHLOAD_TIMEOUT         per-command timeout seconds (default 3600)
#   ZAKURA_HIGHLOAD_T18C            run T18c matrix probes (default 1)
#   ZAKURA_HIGHLOAD_T18C_RUNS       matrix profiling runs per circuit/k (default 3)
#   ZAKURA_HIGHLOAD_T18C_WARMUP     matrix profiling warmup (default 1)
#
# Fails closed on missing tools, build/run/timeout failure, invalid/empty
# JSONL, failed proof verification, or unexpected matrix failure.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

for tool in cargo rustc python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    printf 'bench_zakura_highload_profiling: ERROR: required tool not found: %s\n' "$tool" >&2
    exit 1
  }
done

out="${ZAKURA_HIGHLOAD_OUT:-$repo_root/docs/engineering/zakura-highload-profiling-122.jsonl}"
case "$out" in
  /*) ;;
  *) out="$repo_root/$out" ;;
esac
mkdir -p "$(dirname "$out")"

runs="${ZAKURA_HIGHLOAD_RUNS:-20}"
warmup="${ZAKURA_HIGHLOAD_WARMUP:-2}"
timeout_secs="${ZAKURA_HIGHLOAD_TIMEOUT:-3600}"
t18c_enabled="${ZAKURA_HIGHLOAD_T18C:-1}"
t18c_runs="${ZAKURA_HIGHLOAD_T18C_RUNS:-3}"
t18c_warmup="${ZAKURA_HIGHLOAD_T18C_WARMUP:-1}"

if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  printf 'bench_zakura_highload_profiling: ERROR: ZAKURA_HIGHLOAD_RUNS must be >=20\n' >&2
  exit 1
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  printf 'bench_zakura_highload_profiling: ERROR: ZAKURA_HIGHLOAD_WARMUP must be >=2\n' >&2
  exit 1
fi
if ! [[ "$timeout_secs" =~ ^[1-9][0-9]*$ ]]; then
  printf 'bench_zakura_highload_profiling: ERROR: invalid timeout: %s\n' "$timeout_secs" >&2
  exit 1
fi

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/zakura-highload.XXXXXX")"
cleanup() {
  rm -rf -- "$tmp"
}
trap cleanup EXIT

echo "==> T18 high-load profiling: runs=$runs warmup=$warmup t18c=$t18c_enabled out=$out" >&2

python3 - "$repo_root" "$out" "$runs" "$warmup" "$timeout_secs" "$t18c_enabled" "$t18c_runs" "$t18c_warmup" "$tmp" <<'PY'
import datetime
import hashlib
import json
import os
import pathlib
import platform
import resource
import shutil
import signal
import subprocess
import sys
import time

(
    repo_root,
    out_path,
    runs_s,
    warmup_s,
    timeout_s,
    t18c_enabled_s,
    t18c_runs_s,
    t18c_warmup_s,
    tmp,
) = sys.argv[1:]
repo = pathlib.Path(repo_root)
tmp_path = pathlib.Path(tmp)
out_path = pathlib.Path(out_path)
runs = int(runs_s)
warmup = int(warmup_s)
timeout_secs = float(timeout_s)
t18c_enabled = t18c_enabled_s not in ("0", "false", "False", "")
t18c_runs = int(t18c_runs_s)
t18c_warmup = int(t18c_warmup_s)


def fail(message):
    raise SystemExit(f"bench_zakura_highload_profiling: ERROR: {message}")


def run_text(args, cwd, timeout=600, env=None):
    proc = subprocess.run(
        args,
        cwd=str(cwd),
        text=True,
        capture_output=True,
        timeout=timeout,
        env=env,
    )
    if proc.returncode != 0:
        fail(
            f"command failed rc={proc.returncode}: {' '.join(map(str, args))}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc.stdout.strip()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_trim(path):
    try:
        return pathlib.Path(path).read_text().strip()
    except OSError:
        return "unknown"


def child_run(args, cwd, env, stdout_path, stderr_path, timeout):
    stdout_path = pathlib.Path(stdout_path)
    stderr_path = pathlib.Path(stderr_path)
    start = time.monotonic()
    pid = os.fork()
    if pid == 0:
        try:
            in_fd = os.open(os.devnull, os.O_RDONLY)
            out_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            err_fd = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.dup2(in_fd, 0)
            os.dup2(out_fd, 1)
            os.dup2(err_fd, 2)
            os.execvpe(args[0], args, env)
        except BaseException as error:  # pragma: no cover
            print(f"exec failed: {error}", file=sys.stderr)
            os._exit(127)
    deadline = start + timeout
    status = None
    usage = None
    timed_out = False
    while True:
        try:
            waited, child_status, child_usage = os.wait4(pid, os.WNOHANG)
        except InterruptedError:
            continue
        if waited == pid:
            status = child_status
            usage = child_usage
            break
        if time.monotonic() >= deadline:
            timed_out = True
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass
                time.sleep(0.2)
                try:
                    waited, child_status, child_usage = os.wait4(pid, os.WNOHANG)
                    if waited == pid:
                        status = child_status
                        usage = child_usage
                        break
                except ChildProcessError:
                    break
            if status is None:
                try:
                    _, status, usage = os.wait4(pid, 0)
                except ChildProcessError:
                    status = 1 << 8
                    usage = None
            break
        time.sleep(0.02)
    wall_ms = (time.monotonic() - start) * 1000.0
    if os.WIFEXITED(status):
        rc = os.WEXITSTATUS(status)
    elif os.WIFSIGNALED(status):
        rc = 128 + os.WTERMSIG(status)
    else:
        rc = 1
    maxrss = usage.ru_maxrss if usage is not None else None
    return {
        "rc": rc,
        "timed_out": timed_out,
        "wall_ms": wall_ms,
        "peak_rss_kib_wait4": maxrss,
    }


def parse_json_lines(path):
    records = []
    for index, line in enumerate(pathlib.Path(path).read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            fail(f"invalid JSON at {path}:{index}: {error}")
        if not isinstance(value, dict):
            fail(f"non-object JSON at {path}:{index}")
        records.append(value)
    return records


all_records = []
run_context = {
    "schema": "zakura-highload-profiling-122-v1",
    "record": "run_context",
    "issue": "#122",
    "task": "T18",
    "date_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "commit": run_text(["git", "rev-parse", "HEAD"], repo),
    "toolchain": {
        "rustc": run_text(["rustc", "--version"], repo),
        "cargo": run_text(["cargo", "--version"], repo),
        "toolchain_env": {
            line.split("=", 1)[0]: line.split("=", 1)[1]
            for line in (repo / "ci/toolchain.env").read_text().splitlines()
            if line and not line.startswith("#") and "=" in line
        },
    },
    "host": {
        "uname": run_text(["uname", "-a"], repo),
        "python": platform.python_version(),
        "cgroup_cpu_max": read_trim("/sys/fs/cgroup/cpu.max"),
        "cgroup_memory_max": read_trim("/sys/fs/cgroup/memory.max"),
        "cgroup_cpuset": read_trim("/sys/fs/cgroup/cpuset.cpus.effective"),
    },
    "cargo_lock_sha256": sha256_file(repo / "rustcrypto-ffi/Cargo.lock"),
    "rustcrypto_ffi_cargo_toml_sha256": sha256_file(repo / "rustcrypto-ffi/Cargo.toml"),
    "external_example_cargo_toml_sha256": sha256_file(
        repo / "examples/zakura-external-circuit/Cargo.toml"
    ),
    "fixture_manifest_sha256": sha256_file(
        repo / "tests/fixtures/zakura/external/manifest.json"
    ),
    "baseline_references": {
        "external_baseline_jsonl": "docs/engineering/zakura-benchmark-122-expanded.jsonl",
        "external_baseline_jsonl_sha256": sha256_file(
            repo / "docs/engineering/zakura-benchmark-122-expanded.jsonl"
        ),
        "t17_modes_jsonl": "docs/engineering/zakura-native-execution-modes.jsonl",
        "t17_modes_jsonl_sha256": sha256_file(
            repo / "docs/engineering/zakura-native-execution-modes.jsonl"
        ),
        "t11_optimization_jsonl": "docs/engineering/zakura-optimization-evaluation.jsonl",
        "t11_optimization_jsonl_sha256": sha256_file(
            repo / "docs/engineering/zakura-optimization-evaluation.jsonl"
        ),
    },
    "formal_candidate_scope": "Native only; existing T08 external JSONL is formal baseline",
    "profile_highload_example": "examples/zakura-external-circuit/examples/profile_highload.rs",
    "product_abi_or_circuit_changes": False,
}
all_records.append(run_context)

# ---------------------------------------------------------------------------
# Build profiling example and T18c matrix binaries.
# ---------------------------------------------------------------------------
external_dir = repo / "examples/zakura-external-circuit"
ffi_dir = repo / "rustcrypto-ffi"
run_text(
    ["cargo", "build", "--locked", "--release", "--example", "profile_highload"],
    external_dir,
    timeout=900,
)
profile_bin = external_dir / "target/release/examples/profile_highload"
if not profile_bin.exists():
    fail(f"profile binary missing: {profile_bin}")

matrix_bins = {}
if t18c_enabled:
    for label, feature in (
        ("baseline", "zakura"),
        ("orbits", "zakura-orbits-experimental"),
    ):
        run_text(
            [
                "cargo",
                "build",
                "--locked",
                "--release",
                "--no-default-features",
                "--features",
                feature,
                "--example",
                "zakura_matrix_bench",
            ],
            ffi_dir,
            timeout=900,
        )
        built = ffi_dir / "target/release/examples/zakura_matrix_bench"
        if not built.exists():
            fail(f"matrix binary missing after build ({feature}): {built}")
        copied = tmp_path / f"zakura_matrix_bench_{label}"
        shutil.copy2(built, copied)
        matrix_bins[label] = copied


def base_env(threads):
    env = os.environ.copy()
    env.pop("RAYON_NUM_THREADS", None)
    if threads is not None:
        env["RAYON_NUM_THREADS"] = str(threads)
    return env


def run_example(profile, command_args, threads, label):
    stdout_path = tmp_path / f"{label}.stdout"
    stderr_path = tmp_path / f"{label}.stderr"
    args = [str(profile_bin), profile, *command_args]
    env = base_env(threads)
    result = child_run(args, repo, env, stdout_path, stderr_path, timeout_secs)
    if result["timed_out"] or result["rc"] != 0:
        fail(
            f"{label} failed rc={result['rc']} timed_out={result['timed_out']}\n"
            f"stderr:\n{pathlib.Path(stderr_path).read_text()[-4000:]}"
        )
    records = parse_json_lines(stdout_path)
    if len(records) != 1:
        fail(f"{label}: expected exactly one JSON record, got {len(records)}")
    record = records[0]
    record["subprocess_label"] = label
    record["subprocess_command"] = args
    record["subprocess_cwd"] = str(repo)
    record["subprocess_env_rayon_num_threads"] = (
        None if threads is None else str(threads)
    )
    record["subprocess_exit_code"] = result["rc"]
    record["process_wall_ms"] = round(result["wall_ms"], 3)
    record["peak_rss_kib_wait4"] = result["peak_rss_kib_wait4"]
    all_records.append(record)
    return record


profiles = ["two-path-u128", "two-path-u128-prf"]
for profile in profiles:
    print(f"==> {profile}: metadata", file=sys.stderr)
    run_example(profile, ["metadata"], 1, f"{profile}_metadata")

    artifact_dir = tmp_path / "artifacts" / profile
    artifact_dir.mkdir(parents=True, exist_ok=True)
    print(f"==> {profile}: params artifact", file=sys.stderr)
    artifact_record = run_example(
        profile, ["artifact", str(artifact_dir)], 1, f"{profile}_artifact"
    )
    digest = artifact_record["params_digest"]
    artifact_path = artifact_record["artifact_path"]
    print(f"==> {profile}: params validate cold", file=sys.stderr)
    run_example(
        profile,
        ["validate", artifact_path, digest],
        1,
        f"{profile}_validate",
    )
    print(f"==> {profile}: params load/cache hit", file=sys.stderr)
    run_example(
        profile,
        ["load", artifact_path, digest],
        1,
        f"{profile}_load",
    )
    print(f"==> {profile}: keygen split", file=sys.stderr)
    run_example(profile, ["keygen"], 1, f"{profile}_keygen")
    print(f"==> {profile}: single-worker probe", file=sys.stderr)
    probe_record = run_example(profile, ["probe"], 1, f"{profile}_probe")
    if not (
        probe_record.get("invalid_rejected")
        and probe_record.get("wrong_instance_rejected")
        and probe_record.get("wrong_pin_rejected")
    ):
        fail(f"{profile} probe negative checks failed")
    print(
        f"==> {profile}: formal Native default candidate (runs={runs} warmup={warmup})",
        file=sys.stderr,
    )
    formal = run_example(
        profile,
        ["formal", str(runs), str(warmup)],
        None,
        f"{profile}_formal_candidate",
    )
    if formal.get("runs") != runs or formal.get("warmup") != warmup:
        fail(f"{profile}: formal run metadata mismatch")
    if not (
        formal.get("all_samples_verified")
        and formal.get("all_samples_verified_pinned")
        and formal.get("invalid_proof_rejected")
        and formal.get("wrong_instance_rejected")
        and formal.get("wrong_pin_rejected")
    ):
        fail(f"{profile}: formal verification/negative checks failed")

# ---------------------------------------------------------------------------
# T18c additional matrix profiling smoke (not formal adoption evidence) and
# zero-check capability probes. Each run is a separate process.
# ---------------------------------------------------------------------------
if t18c_enabled:
    zero_records = []
    for feature_label, binary in matrix_bins.items():
        for threads_value in (None,):
            label = f"t18c_zero_check_{feature_label}"
            out_jsonl = tmp_path / f"{label}.jsonl"
            stdout_path = tmp_path / f"{label}.stdout"
            stderr_path = tmp_path / f"{label}.stderr"
            env = base_env(threads_value)
            env.update(
                {
                    "ZAKURA_MATRIX_RUNS": "1",
                    "ZAKURA_MATRIX_WARMUP": "1",
                    "ZAKURA_MATRIX_WARM_RUNS": "1",
                    "ZAKURA_MATRIX_KS": "",
                    "ZAKURA_MATRIX_MERKLE_KS": "",
                    "ZAKURA_MATRIX_ARB_MERKLE_KS": "",
                    "ZAKURA_MATRIX_INTERLEAVE_KS": "",
                    "ZAKURA_MATRIX_MAX_PREPARES": "128",
                    "ZAKURA_MATRIX_SKIP_AUX": "1",
                    "ZAKURA_MATRIX_ZERO_CHECK_KS": "11,12,13,14",
                    "ZAKURA_MATRIX_JSONL": str(out_jsonl),
                }
            )
            print(f"==> {label}", file=sys.stderr)
            result = child_run(
                [str(binary)], repo, env, stdout_path, stderr_path, timeout_secs
            )
            if result["timed_out"] or result["rc"] != 0:
                fail(
                    f"{label} failed rc={result['rc']} timed_out={result['timed_out']}\n"
                    f"stderr:\n{pathlib.Path(stderr_path).read_text()[-4000:]}"
                )
            matrix_records = parse_json_lines(out_jsonl)
            summaries = [item for item in matrix_records if item.get("record") == "summary"]
            if len(summaries) != 1 or not summaries[0].get("ok"):
                fail(f"{label}: matrix summary missing or not ok")
            for item in matrix_records:
                all_records.append(
                    {
                        "schema": "zakura-highload-profiling-122-v1",
                        "record": "t18c_zero_check_raw",
                        "measurement_label": "capability_probe",
                        "matrix_feature": feature_label,
                        "matrix_feature_name": (
                            "zakura" if feature_label == "baseline" else "zakura-orbits-experimental"
                        ),
                        "rayon_num_threads": None,
                        "subprocess_label": label,
                        "process_wall_ms": round(result["wall_ms"], 3),
                        "peak_rss_kib_wait4": result["peak_rss_kib_wait4"],
                        "matrix_record": item,
                    }
                )
            zero_records.extend(matrix_records)
    if not zero_records:
        fail("no T18c zero-check records collected")

    matrix_runs = []
    configurations = [
        ("baseline", "1", 1),
        ("baseline", "2", 2),
        ("baseline", "4", 4),
        ("baseline", None, 0),
        ("orbits", "1", 1),
        ("orbits", None, 0),
    ]
    for feature_label, threads_text, threads_value in configurations:
        label = (
            f"t18c_matrix_{feature_label}_"
            f"{'default' if threads_text is None else threads_text + 't'}"
        )
        out_jsonl = tmp_path / f"{label}.jsonl"
        stdout_path = tmp_path / f"{label}.stdout"
        stderr_path = tmp_path / f"{label}.stderr"
        env = base_env(threads_value if threads_text is not None else None)
        env.update(
            {
                "ZAKURA_MATRIX_RUNS": str(t18c_runs),
                "ZAKURA_MATRIX_WARMUP": str(t18c_warmup),
                "ZAKURA_MATRIX_WARM_RUNS": "1",
                "ZAKURA_MATRIX_KS": "11,12,13",
                "ZAKURA_MATRIX_MERKLE_KS": "",
                "ZAKURA_MATRIX_ARB_MERKLE_KS": "",
                "ZAKURA_MATRIX_INTERLEAVE_KS": "",
                "ZAKURA_MATRIX_MAX_PREPARES": "128",
                "ZAKURA_MATRIX_SKIP_AUX": "1",
                "ZAKURA_MATRIX_JSONL": str(out_jsonl),
            }
        )
        print(f"==> {label}", file=sys.stderr)
        result = child_run(
            [str(matrix_bins[feature_label])],
            repo,
            env,
            stdout_path,
            stderr_path,
            timeout_secs,
        )
        if result["timed_out"] or result["rc"] != 0:
            fail(
                f"{label} failed rc={result['rc']} timed_out={result['timed_out']}\n"
                f"stderr:\n{pathlib.Path(stderr_path).read_text()[-4000:]}"
            )
        matrix_records = parse_json_lines(out_jsonl)
        summaries = [item for item in matrix_records if item.get("record") == "summary"]
        if (
            len(summaries) != 1
            or not summaries[0].get("ok")
            or summaries[0].get("failures") != 0
            or summaries[0].get("skipped") != 0
        ):
            fail(f"{label}: matrix summary missing or not ok")
        for item in matrix_records:
            augmented = {
                "schema": "zakura-highload-profiling-122-v1",
                "record": "t18c_matrix_raw",
                "measurement_label": "t18c_profiling_smoke",
                "matrix_feature": feature_label,
                "matrix_feature_name": (
                    "zakura" if feature_label == "baseline" else "zakura-orbits-experimental"
                ),
                "rayon_num_threads": threads_text,
                "matrix_runs": t18c_runs,
                "matrix_warmup": t18c_warmup,
                "subprocess_label": label,
                "process_wall_ms": round(result["wall_ms"], 3),
                "peak_rss_kib_wait4": result["peak_rss_kib_wait4"],
                "matrix_record": item,
            }
            all_records.append(augmented)
        matrix_runs.append((label, result, summaries[0]))
    if not matrix_runs:
        fail("no T18c matrix runs collected")

# ---------------------------------------------------------------------------
# Write and validate final JSONL.
# ---------------------------------------------------------------------------
out_path.parent.mkdir(parents=True, exist_ok=True)
with open(out_path, "w", encoding="utf-8") as handle:
    for record in all_records:
        handle.write(json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n")

parsed = parse_json_lines(out_path)
counts = {}
for record in parsed:
    key = record.get("record", "unknown")
    counts[key] = counts.get(key, 0) + 1
if counts.get("formal_candidate", 0) != 2:
    fail(f"expected 2 formal candidate records, got {counts.get('formal_candidate', 0)}")
if counts.get("circuit_metadata", 0) != 2:
    fail(f"expected 2 circuit metadata records, got {counts.get('circuit_metadata', 0)}")
for record in parsed:
    if record.get("record") == "formal_candidate":
        if record.get("runs", 0) < 20 or record.get("warmup", 0) < 2:
            fail("formal record violates runs>=20/warmup>=2")
        if not record.get("all_samples_verified") or not record.get("all_samples_verified_pinned"):
            fail("formal record missing all_samples_verified")
print(
    json.dumps(
        {
            "output": str(out_path),
            "records": len(parsed),
            "record_counts": counts,
            "bytes": out_path.stat().st_size,
            "sha256": sha256_file(out_path),
        },
        sort_keys=True,
    )
)
PY
