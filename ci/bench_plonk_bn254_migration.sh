#!/usr/bin/env bash
# Native/WASI container performance measurement for the #120 PLONK/BN254
# migration example statements:
#   * Pasta/Vesta IPA Zakura backend (Rust example public API layer), and
#   * Plonky3 external AIR HidingFRI over Goldilocks backend (Nim consumer
#     typed public API layer: PlonkBn254AddFri / PlonkBn254MulAddFri /
#     PlonkBn254U128Fri inspect/prove/verify/verifyPinned).
#
# Emits complete `plonk-bn254-migration-bench-v2` JSONL records:
#   * IPA: 3 statements (add, mul_add, u128_conservation) x 2 targets
#     (Native, WASI); FRI: the same 3 statements x 2 targets -> 12 records.
#   * warm: setup/prepare done, warmup >= 2, runs >= 20 measured samples, every
#     honest proof verified
#   * cold: independent fresh-sample cold >= 20 with explicit measurement
#     boundary (IPA fresh prepare_external + first prove + verify; FRI fresh
#     descriptor inspect + pin validation + fresh CSPRNG prove + verifyPinned;
#     process/Wasmer startup excluded and documented); p50/p95
#   * prepare: IPA measured on fresh-handle prepare calls (setup/keygen
#     combined, null + reasons); FRI has no prepare/keygen and records null +
#     reasons while measuring descriptor setup in setup_ms_*
#   * invalid rejection: independent tampered-proof verify runs >= 20
#   * proof/public/descriptor/digest bytes, Wasm binary bytes (WASI), params/
#     VK/PK digests, N/A artifact size reasons, security parameters,
#     provenance/lock/toolchain/host metadata, wait4 child max RSS
#   * raw per-sample timing arrays for every measured group
#
# The legacy v1 history file docs/engineering/plonk-bn254-migration-benchmark.jsonl
# is never modified. New evidence is written to the v2 file only after both
# backends and targets finish and `ci/validate_plonk_bn254_bench.py` passes on
# the complete 12-record candidate (atomic replace; failures leave previous
# evidence intact).
#
# Environment:
#   PLONK_BN254_BENCH_RUNS         measured warm runs (default 20; >=20)
#   PLONK_BN254_BENCH_WARMUP       warmup iterations (default 2; >=2)
#   PLONK_BN254_BENCH_COLD_RUNS    independent cold samples (default 20; >=20)
#   PLONK_BN254_BENCH_INVALID_RUNS independent tampered rejection runs (default 20; >=20)
#   PLONK_BN254_BENCH_TIMEOUT      per-process run timeout seconds (default 7200)
#   PLONK_BN254_BENCH_BUILD_TIMEOUT build timeout seconds (default 1800)
#   PLONK_BN254_BENCH_OUT          optional output JSONL path (default
#                                  docs/engineering/plonk-bn254-migration-benchmark-v2.jsonl)
#   PLONK_BN254_BENCH_APPEND_FRI_ONLY=1
#                                  preserve the existing 6 IPA v2 records
#                                  byte-for-byte from the output file (or default
#                                  v2 path), run FRI only, then validate and
#                                  atomically write the combined 12 records.
#                                  Default 0 runs both IPA and FRI fresh.
#   WASI_SDK_PATH                  WASI SDK 35 path (default /tmp/opencode/wasi-sdk
#                                  if present, otherwise /opt/wasi-sdk)
#   WASMER                         Wasmer 7.6.0 executable (default
#                                  /tmp/opencode/wasmer-extract/bin/wasmer if
#                                  present, otherwise `wasmer` on PATH)
#   NIM                            Nim 2.2.12 executable (default `nim` on PATH)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$repo_root"

# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

fail() {
  printf 'bench_plonk_bn254_migration: ERROR: %s\n' "$*" >&2
  exit 1
}

# Resolve pinned toolchain defaults without requiring a specific hardcoded path
# when explicit overrides are provided.
if [[ -z "${WASI_SDK_PATH:-}" ]]; then
  for candidate in /tmp/opencode/wasi-sdk /opt/wasi-sdk; do
    if [[ -d "$candidate" ]]; then
      WASI_SDK_PATH="$candidate"
      break
    fi
  done
fi
if [[ -z "${WASI_SDK_PATH:-}" || ! -d "$WASI_SDK_PATH" ]]; then
  fail "WASI SDK not found; set WASI_SDK_PATH (tried /tmp/opencode/wasi-sdk, /opt/wasi-sdk)"
fi
WASI_SDK_PATH="$(cd "$WASI_SDK_PATH" && pwd -P)"

if [[ -z "${WASMER:-${WASMER_BIN:-}}" ]]; then
  if [[ -x /tmp/opencode/wasmer-extract/bin/wasmer ]]; then
    WASMER=/tmp/opencode/wasmer-extract/bin/wasmer
  elif command -v wasmer >/dev/null 2>&1; then
    WASMER="$(command -v wasmer)"
  fi
fi
wasmer="${WASMER:-${WASMER_BIN:-}}"
if [[ -z "$wasmer" || ! -x "$wasmer" ]]; then
  fail "Wasmer executable missing or not executable: '${wasmer}' (set WASMER)"
fi

nim_bin="${NIM:-}"
if [[ -z "$nim_bin" ]]; then
  nim_bin="$(command -v nim 2>/dev/null || true)"
fi
if [[ -z "$nim_bin" || ! -x "$nim_bin" ]]; then
  fail "Nim executable missing or not executable: '${nim_bin}' (set NIM)"
fi

for tool in cargo rustc python3 timeout sha256sum git; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found on PATH: $tool"
done

# shellcheck source=ci/toolchain.env
source "$repo_root/ci/toolchain.env"

rust_version="$(rustc --version | head -n 1 | tr -d '\r')"
cargo_version="$(cargo --version | head -n 1 | tr -d '\r')"
nim_version="$("$nim_bin" --version | head -n 1 | tr -d '\r')"
wasmer_version="$("$wasmer" --version | head -n 1 | tr -d '\r' | sed 's/[[:space:]]*$//')"
case "$rust_version" in
  "rustc ${RUST_TEST_VERSION} "*) ;;
  *) fail "unexpected rustc version: $rust_version (expected rustc $RUST_TEST_VERSION)" ;;
esac
case "$cargo_version" in
  "cargo ${RUST_TEST_VERSION} "*) ;;
  *) fail "unexpected cargo version: $cargo_version (expected cargo $RUST_TEST_VERSION)" ;;
esac
case "$nim_version" in
  "Nim Compiler Version ${NIM_TEST_VERSION} "*) ;;
  *) fail "unexpected nim version: $nim_version (expected Nim Compiler Version $NIM_TEST_VERSION)" ;;
esac
if [[ "$wasmer_version" != "wasmer $WASMER_TEST_VERSION" ]]; then
  fail "unexpected Wasmer version: $wasmer_version (expected wasmer $WASMER_TEST_VERSION)"
fi

sdk_version_file="$WASI_SDK_PATH/VERSION"
[[ -f "$sdk_version_file" ]] || fail "WASI SDK VERSION file missing: $sdk_version_file"
sdk_version="$(head -n 1 "$sdk_version_file" | tr -d '[:space:]')"
case "$sdk_version" in
  "${WASI_SDK_TEST_VERSION}"|"${WASI_SDK_TEST_VERSION}".*) ;;
  *) fail "unexpected WASI SDK version: $sdk_version (expected ${WASI_SDK_TEST_VERSION}.x)" ;;
esac
sdk_llvm_version="$(sed -n 's/^llvm-version:[[:space:]]*//p' "$sdk_version_file" | head -n 1 | tr -d '[:space:]')"
if [[ "$sdk_llvm_version" != "$WASI_SDK_TEST_LLVM_VERSION" ]]; then
  fail "unexpected WASI SDK LLVM version: '$sdk_llvm_version' (expected $WASI_SDK_TEST_LLVM_VERSION)"
fi
wasi_sdk_version="wasi-sdk $sdk_version (llvm $sdk_llvm_version)"
if command -v clang >/dev/null 2>&1; then
  host_clang_version="$(clang --version 2>&1 | head -n 1 | tr -d '\r')"
else
  host_clang_version="not-installed"
fi

runs="${PLONK_BN254_BENCH_RUNS:-20}"
warmup="${PLONK_BN254_BENCH_WARMUP:-2}"
cold_runs="${PLONK_BN254_BENCH_COLD_RUNS:-20}"
invalid_runs="${PLONK_BN254_BENCH_INVALID_RUNS:-20}"
bench_timeout="${PLONK_BN254_BENCH_TIMEOUT:-7200}"
build_timeout="${PLONK_BN254_BENCH_BUILD_TIMEOUT:-1800}"
if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  fail "PLONK_BN254_BENCH_RUNS must be an integer >= 20 (got '$runs')"
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  fail "PLONK_BN254_BENCH_WARMUP must be an integer >= 2 (got '$warmup')"
fi
if ! [[ "$cold_runs" =~ ^[0-9]+$ ]] || [[ "$cold_runs" -lt 20 ]]; then
  fail "PLONK_BN254_BENCH_COLD_RUNS must be an integer >= 20 (got '$cold_runs')"
fi
if ! [[ "$invalid_runs" =~ ^[0-9]+$ ]] || [[ "$invalid_runs" -lt 20 ]]; then
  fail "PLONK_BN254_BENCH_INVALID_RUNS must be an integer >= 20 (got '$invalid_runs')"
fi
if ! [[ "$bench_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "PLONK_BN254_BENCH_TIMEOUT must be a positive integer (got '$bench_timeout')"
fi
if ! [[ "$build_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "PLONK_BN254_BENCH_BUILD_TIMEOUT must be a positive integer (got '$build_timeout')"
fi

legacy_history="$repo_root/docs/engineering/plonk-bn254-migration-benchmark.jsonl"
default_out="$repo_root/docs/engineering/plonk-bn254-migration-benchmark-v2.jsonl"
out="${PLONK_BN254_BENCH_OUT:-$default_out}"
case "$out" in
  /*) ;;
  *) out="$repo_root/$out" ;;
esac
if [[ "$out" == "$legacy_history" ]]; then
  fail "refusing to overwrite legacy v1 history JSONL: $out"
fi
out_dir="$(dirname "$out")"
mkdir -p "$out_dir" || fail "failed to create output directory: $out_dir"

example="$repo_root/examples/plonk-bn254-migration"
plonky3_example="$repo_root/examples/plonky3-external-air"
fixture_manifest="$repo_root/tests/fixtures/plonk_bn254_migration/manifest.json"
fri_fixture_manifest="$repo_root/tests/fixtures/plonk_bn254_migration/fri/manifest.json"
validator="$repo_root/ci/validate_plonk_bn254_bench.py"
[[ -f "$fixture_manifest" ]] || fail "IPA fixture manifest missing: $fixture_manifest"
[[ -f "$fri_fixture_manifest" ]] || fail "FRI fixture manifest missing: $fri_fixture_manifest"
[[ -f "$validator" ]] || fail "benchmark validator missing: $validator"

python3 - "$fixture_manifest" <<'PY' || fail "IPA fixture manifest validation failed"
import json
import sys
path = sys.argv[1]
try:
    manifest = json.load(open(path, "r", encoding="utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
    raise SystemExit(f"invalid fixture manifest: {exc}")
if manifest.get("schemaVersion") != 1:
    raise SystemExit("fixture manifest schemaVersion mismatch")
if manifest.get("revision") != "plonk-bn254-migration-pasta-ipa-fixtures-v1":
    raise SystemExit("fixture manifest revision mismatch")
if set(manifest.get("circuits", {})) != {"add", "mul_add", "u128"}:
    raise SystemExit("fixture manifest circuit set mismatch")
PY

fixture_revision="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["revision"])' "$fixture_manifest")"
fixture_manifest_sha="$(sha256sum "$fixture_manifest" | awk '{print $1}')"
fixture_manifest_rel="tests/fixtures/plonk_bn254_migration/manifest.json"

python3 - "$fri_fixture_manifest" <<'PY' || fail "FRI fixture manifest validation failed"
import hashlib
import json
import os
import sys

root = os.path.dirname(sys.argv[1])
path = sys.argv[1]
expected_manifest_sha = "4de8ccbf742dbe9d0c73ba7df9cd519f982c6283045eb336976f0bc0d431b8ea"
expected_entries = {
    "add": {
        "air_id": 11,
        "air_revision": 1,
        "public_values": 1,
        "witness_bytes": 16,
        "descriptor_bytes": 261,
        "descriptor_sha256": "ad5dcba0fd97a759cc142b86e3f001622660179fce24db592801ff0004603742",
        "public_bytes": 70,
    },
    "mul_add": {
        "air_id": 12,
        "air_revision": 1,
        "public_values": 1,
        "witness_bytes": 16,
        "descriptor_bytes": 257,
        "descriptor_sha256": "7fff79cad6c75a75c7d5cc17429a215a62d4308e9904f38929e6622ccae63efe",
        "public_bytes": 70,
    },
    "u128": {
        "air_id": 13,
        "air_revision": 1,
        "public_values": 16,
        "witness_bytes": 64,
        "descriptor_bytes": 1102,
        "descriptor_sha256": "cd3a0658899e58607805701800128000c5a3ef23258853d51cf0d30e34ae715a",
        "public_bytes": 190,
    },
}
try:
    raw = open(path, "rb").read()
    manifest = json.loads(raw.decode("utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
    raise SystemExit(f"invalid FRI fixture manifest: {exc}")
if hashlib.sha256(raw).hexdigest() != expected_manifest_sha:
    raise SystemExit("FRI fixture manifest sha256 mismatch")
if manifest.get("schemaVersion") != 1:
    raise SystemExit("FRI fixture manifest schemaVersion mismatch")
if manifest.get("revision") != "plonk-bn254-migration-fri-fixtures-v1":
    raise SystemExit("FRI fixture manifest revision mismatch")
if manifest.get("air_revision") != 1:
    raise SystemExit("FRI fixture manifest air_revision mismatch")
profile = manifest.get("profile")
if not isinstance(profile, dict) or profile.get("id") != 1345519619 or profile.get("revision") != 1:
    raise SystemExit("FRI fixture manifest profile mismatch")
entries = manifest.get("entries")
if not isinstance(entries, dict) or set(entries) != set(expected_entries):
    raise SystemExit("FRI fixture manifest entry set mismatch")
for name, expected in expected_entries.items():
    entry = entries[name]
    if not isinstance(entry, dict):
        raise SystemExit(f"FRI {name}: entry is not an object")
    for key in ("air_id", "air_revision", "public_values", "witness_bytes"):
        if entry.get(key) != expected[key]:
            raise SystemExit(f"FRI {name}: {key} mismatch")
    descriptor = entry.get("descriptor")
    digest = entry.get("descriptor_digest")
    public = entry.get("public")
    proof = entry.get("proof")
    if not all(isinstance(item, dict) for item in (descriptor, digest, public, proof)):
        raise SystemExit(f"FRI {name}: missing artifact metadata")
    if descriptor.get("bytes") != expected["descriptor_bytes"] or descriptor.get("sha256") != expected["descriptor_sha256"]:
        raise SystemExit(f"FRI {name}: descriptor metadata mismatch")
    if digest.get("hex") != expected["descriptor_sha256"] or digest.get("bytes") != 65:
        raise SystemExit(f"FRI {name}: descriptor_digest metadata mismatch")
    if public.get("bytes") != expected["public_bytes"]:
        raise SystemExit(f"FRI {name}: public metadata mismatch")
    for key, meta in (
        ("descriptor", descriptor),
        ("descriptor_digest", digest),
        ("public", public),
        ("proof", proof),
    ):
        filename = meta.get("file")
        if not isinstance(filename, str) or not filename or "/" in filename or ".." in filename:
            raise SystemExit(f"FRI {name}: invalid {key} file name")
        artifact = open(os.path.join(root, filename), "rb").read()
        if len(artifact) != meta.get("bytes"):
            raise SystemExit(f"FRI {name}: {key} byte length mismatch")
        if hashlib.sha256(artifact).hexdigest() != meta.get("sha256"):
            raise SystemExit(f"FRI {name}: {key} sha256 mismatch")
        if key == "descriptor" and artifact[:8] != b"RCP3AIR2":
            raise SystemExit(f"FRI {name}: descriptor magic mismatch")
        if key == "descriptor_digest" and artifact.decode("ascii") != expected["descriptor_sha256"] + "\n":
            raise SystemExit(f"FRI {name}: descriptor digest text mismatch")
        if key == "public":
            if artifact[:8] != b"RCP3PUB2":
                raise SystemExit(f"FRI {name}: public magic mismatch")
            if int.from_bytes(artifact[18:22], "little") != expected["air_id"]:
                raise SystemExit(f"FRI {name}: public AIR id mismatch")
            if int.from_bytes(artifact[22:26], "little") != 1:
                raise SystemExit(f"FRI {name}: public AIR revision mismatch")
        if key == "proof":
            if artifact[:8] != b"RCP3PRF2":
                raise SystemExit(f"FRI {name}: proof magic mismatch")
            if int.from_bytes(artifact[18:22], "little") != expected["air_id"]:
                raise SystemExit(f"FRI {name}: proof AIR id mismatch")
            if int.from_bytes(artifact[22:26], "little") != 1:
                raise SystemExit(f"FRI {name}: proof AIR revision mismatch")
PY
fri_fixture_revision="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["revision"])' "$fri_fixture_manifest")"
fri_fixture_manifest_sha="$(sha256sum "$fri_fixture_manifest" | awk '{print $1}')"
fri_fixture_manifest_rel="tests/fixtures/plonk_bn254_migration/fri/manifest.json"
[[ "$fri_fixture_manifest_sha" =~ ^[0-9a-f]{64}$ ]] || fail "invalid FRI fixture manifest sha256"

core_lock_sha="$(sha256sum "$repo_root/rustcrypto-ffi/Cargo.lock" | awk '{print $1}')"
example_lock_sha="$(sha256sum "$example/Cargo.lock" | awk '{print $1}')"
fri_example_lock_sha="$(sha256sum "$plonky3_example/Cargo.lock" | awk '{print $1}')"
[[ "$core_lock_sha" =~ ^[0-9a-f]{64}$ ]] || fail "invalid core Cargo.lock sha256"
[[ "$example_lock_sha" =~ ^[0-9a-f]{64}$ ]] || fail "invalid example Cargo.lock sha256"
[[ "$fri_example_lock_sha" =~ ^[0-9a-f]{64}$ ]] || fail "invalid FRI example Cargo.lock sha256"

commit="$(git -C "$repo_root" rev-parse HEAD)" || fail "git rev-parse HEAD failed"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "invalid git commit: $commit"
git_status_porcelain="$(git -C "$repo_root" status --porcelain)" || fail "git status --porcelain failed"
if [[ -n "$git_status_porcelain" ]]; then
  source_tree_dirty=true
  source_tree_dirty_count="$(printf '%s\n' "$git_status_porcelain" | wc -l | tr -d '[:space:]')"
  source_tree_note="worktree was intentionally uncommitted/dirty at measurement time (git status --porcelain showed ${source_tree_dirty_count} path(s)); records are not claimed as a clean commit"
  source_tree_identity="git:${commit}:dirty-worktree(paths=${source_tree_dirty_count})"
else
  source_tree_dirty=false
  source_tree_dirty_count=0
  source_tree_note="clean worktree at measurement time (git status --porcelain empty)"
  source_tree_identity="git:${commit}:clean-worktree"
fi
measured_at_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

host_os="$(uname -s)"
host_kernel="$(uname -r)"
host_arch="$(uname -m)"
if [[ "$host_os-$host_arch" != "Linux-x86_64" ]]; then
  fail "unsupported Native benchmark host: $host_os-$host_arch (expected container Ubuntu Linux x86_64)"
fi
native_target="linux-x86_64"
host_cpu_model="$(awk -F: '/^model name/{gsub(/^[ \t]+/, "", $2); print $2; exit}' /proc/cpuinfo 2>/dev/null || true)"
[[ -n "$host_cpu_model" ]] || host_cpu_model="unknown"
host_cpu_count="$(nproc 2>/dev/null || python3 -c 'import os; print(os.cpu_count() or 1)')"
host_cpu_limit="$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || true)"
[[ -n "$host_cpu_limit" ]] || host_cpu_limit="unavailable"
mapfile -t host_mem_lines < <(python3 - <<'PY'
import os
def read_text(path):
    try:
        return open(path, "r", encoding="utf-8").read().strip()
    except OSError:
        return "unavailable"
limit = None
scope = None
cgroup_max = read_text("/sys/fs/cgroup/memory.max")
if cgroup_max.isdigit():
    limit = int(cgroup_max)
    scope = "cgroup v2 /sys/fs/cgroup/memory.max"
if limit is None:
    total_kib = None
    try:
        for line in open("/proc/meminfo", "r", encoding="utf-8"):
            if line.startswith("MemTotal:"):
                total_kib = int(line.split()[1])
                break
    except OSError:
        pass
    if total_kib is not None:
        limit = total_kib * 1024
        scope = "/proc/meminfo MemTotal in bytes (cgroup v2 memory.max=max, no cgroup memory cap)"
if limit is None:
    raise SystemExit("unable to determine host memory limit from cgroup v2 or /proc/meminfo")
print(limit)
print(scope)
PY
)
host_memory_limit_bytes="${host_mem_lines[0]:-}"
host_memory_limit_scope="${host_mem_lines[1]:-}"
if ! [[ "$host_memory_limit_bytes" =~ ^[1-9][0-9]*$ ]]; then
  fail "invalid host memory limit probe: '$host_memory_limit_bytes'"
fi
[[ -n "$host_memory_limit_scope" ]] || fail "empty host memory limit scope"

append_fri_only="${PLONK_BN254_BENCH_APPEND_FRI_ONLY:-0}"
case "$append_fri_only" in
  0|1) ;;
  *) fail "PLONK_BN254_BENCH_APPEND_FRI_ONLY must be 0 or 1 (got '$append_fri_only')" ;;
esac

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base" || fail "failed to create temporary base directory: $temp_base"
work_root="$(mktemp -d "$temp_base/plonk-bn254-migration-bench.XXXXXX")" || \
  fail "failed to create temporary workspace under: $temp_base"
out_tmp="$out.tmp.$$"
ipa_candidate="$work_root/ipa.jsonl"
fri_candidate="$work_root/fri.jsonl"
cleanup() {
  local status=$?
  if ! rm -rf -- "$work_root"; then
    printf 'bench_plonk_bn254_migration: ERROR: failed to remove workspace: %s\n' "$work_root" >&2
    status=1
  fi
  if ! rm -f -- "$out_tmp"; then
    printf 'bench_plonk_bn254_migration: ERROR: failed to remove candidate: %s\n' "$out_tmp" >&2
    status=1
  fi
  if ! shared_archive_lock_release; then
    status=1
  fi
  return "$status"
}
trap cleanup EXIT
unset CARGO_TARGET_DIR

# Isolated per-command wait4(2) helper with hard timeout and direct rusage.
measure_helper="$work_root/measure_command.py"
cat > "$measure_helper" <<'PY'
#!/usr/bin/env python3
"""Run one direct child command with a hard timeout and wait4 rusage."""
import json
import os
import signal
import sys
import time

rss_path, stdout_path, stderr_path, timeout_text = sys.argv[1:5]
timeout_seconds = float(timeout_text)
command = sys.argv[5:]
if not command:
    raise SystemExit("measure_command: empty command")

pid = os.fork()
if pid == 0:
    try:
        in_fd = os.open(os.devnull, os.O_RDONLY)
        out_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        err_fd = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.dup2(in_fd, 0)
        os.dup2(out_fd, 1)
        os.dup2(err_fd, 2)
        os.execvpe(command[0], command, os.environ)
    except BaseException as error:  # pragma: no cover - failure path
        print(f"measure_command: exec failed: {error}", file=sys.stderr)
        os._exit(127)

deadline = time.monotonic() + timeout_seconds
status = None
rusage = None
timed_out = False
while True:
    try:
        waited, child_status, child_usage = os.wait4(pid, os.WNOHANG)
    except InterruptedError:
        continue
    if waited == pid:
        status = child_status
        rusage = child_usage
        break
    if time.monotonic() >= deadline:
        timed_out = True
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        time.sleep(0.2)
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        _, status, rusage = os.wait4(pid, 0)
        break
    time.sleep(0.02)

if os.WIFEXITED(status):
    exit_code = os.WEXITSTATUS(status)
elif os.WIFSIGNALED(status):
    exit_code = 128 + os.WTERMSIG(status)
else:
    exit_code = 1
if timed_out:
    exit_code = 124
try:
    with open(rss_path, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "peak_rss_kib": int(rusage.ru_maxrss),
                "source": "wait4(2) rusage.ru_maxrss for the isolated direct child process (Linux KiB)",
                "timed_out": timed_out,
                "timeout_seconds": timeout_seconds,
                "exit_code": exit_code,
            },
            handle,
        )
except OSError as error:
    print(f"measure_command: failed to write rss json: {error}", file=sys.stderr)
    if exit_code == 0:
        exit_code = 1
raise SystemExit(exit_code)
PY

run_measured() {
  local label="$1"
  shift
  local stdout="$work_root/${label}.stdout"
  local stderr="$work_root/${label}.stderr"
  local rss_json="$work_root/${label}-rss.json"
  if ! python3 "$measure_helper" "$rss_json" "$stdout" "$stderr" \
      "$bench_timeout" "$@"; then
    cat "$stdout" >&2 || true
    cat "$stderr" >&2 || true
    fail "$label failed or timed out"
  fi
  [[ -s "$rss_json" ]] || fail "$label RSS json missing"
  [[ -s "$stdout" ]] || fail "$label stdout empty"
}

if [[ "$append_fri_only" == "1" ]]; then
  echo "==> Preserving existing IPA v2 records byte-for-byte (append FRI only)" >&2
  ipa_source="$out"
  if [[ ! -f "$ipa_source" ]]; then
    ipa_source="$default_out"
  fi
  [[ -f "$ipa_source" ]] || fail "append FRI only requires existing v2 JSONL with 6 IPA records: $ipa_source"
  python3 - "$ipa_source" "$ipa_candidate" <<'PY' || fail "failed to preserve existing IPA v2 records"
import json
import sys

src, dst = sys.argv[1:3]
try:
    raw = open(src, "rb").read()
except OSError as error:
    raise SystemExit(f"cannot read existing JSONL {src}: {error}")
ipa_lines = []
for number, line in enumerate(raw.splitlines(keepends=True), start=1):
    if not line.endswith(b"\n"):
        raise SystemExit(f"existing JSONL line {number} has no trailing newline")
    if not line.strip():
        raise SystemExit(f"existing JSONL line {number} is blank")
    try:
        obj = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SystemExit(f"existing JSONL line {number} invalid: {error}")
    if not isinstance(obj, dict):
        raise SystemExit(f"existing JSONL line {number} is not an object")
    if obj.get("schema_version") != "plonk-bn254-migration-bench-v2":
        raise SystemExit(f"existing JSONL line {number} has wrong schema")
    if obj.get("backend") == "pasta-ipa-zakura":
        ipa_lines.append(line)
if len(ipa_lines) != 6:
    raise SystemExit(f"expected exactly 6 existing IPA records to preserve, got {len(ipa_lines)}")
with open(dst, "wb") as handle:
    handle.write(b"".join(ipa_lines))
    handle.flush()
    import os
    os.fsync(handle.fileno())
print(f"preserved {len(ipa_lines)} IPA records byte-for-byte from {src}", file=sys.stderr)
PY
  if ! python3 "$validator" "$ipa_candidate" --backend "pasta-ipa-zakura" --expected-records 6 --quiet; then
    fail "preserved IPA records failed v2 validation"
  fi
else
echo "==> Building Native IPA migration benchmark (timeout=${build_timeout}s)" >&2
if ! (
  cd "$example"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    cargo build --locked --release --example bench
) >"$work_root/build-native.log" 2>&1; then
  cat "$work_root/build-native.log" >&2
  fail "Native bench build failed or timed out"
fi
native_bin="$example/target/release/examples/bench"
[[ -x "$native_bin" ]] || fail "Native bench binary missing: $native_bin"

echo "==> Building WASI IPA migration benchmark (wasm32-wasip1, timeout=${build_timeout}s)" >&2
if ! (
  cd "$example"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    cargo build --locked --release --target wasm32-wasip1 --example bench
) >"$work_root/build-wasi.log" 2>&1; then
  cat "$work_root/build-wasi.log" >&2
  fail "WASI bench build failed or timed out"
fi
wasi_wasm="$example/target/wasm32-wasip1/release/examples/bench.wasm"
[[ -s "$wasi_wasm" ]] || fail "WASI bench wasm missing: $wasi_wasm"
wasm_bytes="$(wc -c < "$wasi_wasm" | tr -d '[:space:]')"
[[ "$wasm_bytes" =~ ^[1-9][0-9]*$ ]] || fail "invalid wasm byte size: $wasm_bytes"
"$wasmer" validate "$wasi_wasm" >/dev/null 2>&1 || fail "Wasmer rejected benchmark wasm: $wasi_wasm"
wasmer_inspect="$("$wasmer" inspect "$wasi_wasm" 2>&1)" || fail "wasmer inspect failed for $wasi_wasm"
printf '%s\n' "$wasmer_inspect" | grep -Fq 'wasi_snapshot_preview1' || \
  fail "benchmark wasm missing wasi_snapshot_preview1 imports"
printf '%s\n' "$wasmer_inspect" | grep -Fq '"_start":' || \
  fail "benchmark wasm missing _start export"

measurement_layer="Rust example public API layer: rust_crypto_ffi::zakura::{encode_external_instances,prepare_external,prove_external,registry::verify,registry::digest_for_handle,registry::params_artifact,registry::validate_params_artifact}; same Rust release source compiled for Native (linux x86_64) and WASI (wasm32-wasip1). This is the Rust backend/FFI crate API layer, not the Nim consumer typed API layer used by the FRI benchmark; cross-backend absolute timings are not claimed to be equivalent measurement layers."

make_bench_args() {
  local target="$1"
  local features="$2"
  local build_command="$3"
  local execution_mode="$4"
  local wasm_bytes_arg="${5:-}"
  bench_args=(
    --label "$target"
    --runs "$runs"
    --warmup "$warmup"
    --cold-runs "$cold_runs"
    --invalid-runs "$invalid_runs"
    --measured-at-utc "$measured_at_utc"
    --commit "$commit"
    --source-tree-dirty "$source_tree_dirty"
    --source-tree-dirty-count "$source_tree_dirty_count"
    --source-tree-note "$source_tree_note"
    --core-lock-sha "$core_lock_sha"
    --example-lock-sha "$example_lock_sha"
    --rust-version "$rust_version"
    --cargo-version "$cargo_version"
    --nim-version "$nim_version"
    --wasi-sdk-version "$wasi_sdk_version"
    --wasmer-version "$wasmer_version"
    --host-clang-version "$host_clang_version"
    --host-os "$host_os"
    --host-kernel "$host_kernel"
    --host-arch "$host_arch"
    --host-cpu-model "$host_cpu_model"
    --host-cpu-count "$host_cpu_count"
    --host-cpu-limit "$host_cpu_limit"
    --host-memory-limit-bytes "$host_memory_limit_bytes"
    --host-memory-limit-scope "$host_memory_limit_scope"
    --profile "release"
    --features "$features"
    --build-command "$build_command"
    --execution-mode "$execution_mode"
    --measurement-layer "$measurement_layer"
    --fixture-revision "$fixture_revision"
    --fixture-manifest-path "$fixture_manifest_rel"
    --fixture-manifest-sha256 "$fixture_manifest_sha"
  )
  if [[ -n "$wasm_bytes_arg" ]]; then
    bench_args+=(--wasm-bytes "$wasm_bytes_arg")
  fi
}

echo "==> Running Native IPA benchmark (runs=$runs warmup=$warmup cold=$cold_runs invalid=$invalid_runs timeout=${bench_timeout}s)" >&2
make_bench_args "native" \
  "rustcrypto-ffi feature zakura (default-features=false); plonk-bn254-migration example default prover (rlib+staticlib); native zakura-halo2-proofs batch+multicore with RAYON_NUM_THREADS=1" \
  "cargo build --locked --release --example bench" \
  "native release example binary executed directly as an isolated child process; RAYON_NUM_THREADS=1 serial worker control; one process runs all 3 circuits sequentially"
run_measured "native" env "RAYON_NUM_THREADS=1" "$native_bin" "${bench_args[@]}"

echo "==> Running WASI IPA benchmark under Wasmer (runs=$runs warmup=$warmup cold=$cold_runs invalid=$invalid_runs timeout=${bench_timeout}s)" >&2
make_bench_args "wasi" \
  "rustcrypto-ffi feature zakura (default-features=false); plonk-bn254-migration example default prover (rlib+staticlib); wasm32-wasip1 zakura-halo2-proofs batch serial" \
  "cargo build --locked --release --target wasm32-wasip1 --example bench" \
  "wasm32-wasip1 release example wasm executed serially under Wasmer 7.6.0 (run --disable-cache --deny-multiple-wasi-versions --stack-size=1048576); one guest invocation runs all 3 circuits sequentially" \
  "$wasm_bytes"
run_measured "wasi" "$wasmer" run --disable-cache --deny-multiple-wasi-versions \
  --stack-size=1048576 "$wasi_wasm" -- "${bench_args[@]}"

# Merge wait4 peak RSS into records, validate structure/values, write the
# candidate in the destination directory, then atomically replace after the
# external validator accepts the complete 6-record coverage.
echo "==> Post-processing and validating benchmark JSONL candidate" >&2
PLONK_BENCH_NATIVE_STDOUT="$work_root/native.stdout" \
PLONK_BENCH_NATIVE_RSS="$work_root/native-rss.json" \
PLONK_BENCH_WASI_STDOUT="$work_root/wasi.stdout" \
PLONK_BENCH_WASI_RSS="$work_root/wasi-rss.json" \
PLONK_BENCH_OUT_TMP="$ipa_candidate" \
PLONK_BENCH_BACKEND="pasta-ipa-zakura" \
PLONK_BENCH_RUNS="$runs" \
PLONK_BENCH_WARMUP="$warmup" \
PLONK_BENCH_COLD_RUNS="$cold_runs" \
PLONK_BENCH_INVALID_RUNS="$invalid_runs" \
python3 - <<'PY' || fail "benchmark JSONL post-processing failed"
import json
import math
import os
import sys

SCHEMA = "plonk-bn254-migration-bench-v2"
BACKEND = os.environ["PLONK_BENCH_BACKEND"]
EXPECTED_STATEMENTS = ["add", "mul_add", "u128_conservation"]


def fail(message):
    print(f"bench_plonk_bn254_migration: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def reject_constant(token):
    raise ValueError(f"non-standard JSON constant {token} is forbidden")


def no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def parse_records(path, expected_target):
    try:
        text = open(path, "r", encoding="utf-8").read()
    except OSError as error:
        fail(f"cannot read benchmark stdout {path}: {error}")
    records = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(
                line,
                object_pairs_hook=no_duplicates,
                parse_constant=reject_constant,
            )
        except (json.JSONDecodeError, ValueError) as error:
            fail(f"malformed benchmark output {path}:{line_number}: {error}")
        if not isinstance(record, dict):
            fail(f"benchmark output {path}:{line_number} is not a JSON object")
        if record.get("schema_version") != SCHEMA:
            fail(f"wrong schema in {path}:{line_number}: {record.get('schema_version')!r}")
        if record.get("backend") != BACKEND:
            fail(f"wrong backend in {path}:{line_number}: {record.get('backend')!r}")
        if record.get("target") != expected_target:
            fail(f"target mismatch in {path}:{line_number}: {record.get('target')!r}")
        records.append(record)
    if len(records) != 3:
        fail(f"expected exactly 3 records in {path}, got {len(records)}")
    statements = [r.get("statement") for r in records]
    if statements != EXPECTED_STATEMENTS:
        fail(f"unexpected statement set/order in {path}: {statements}")
    for record in records:
        if record.get("runs") != int(os.environ["PLONK_BENCH_RUNS"]):
            fail(f"record runs mismatch in {path}")
        if record.get("warmup") != int(os.environ["PLONK_BENCH_WARMUP"]):
            fail(f"record warmup mismatch in {path}")
        if record.get("cold_runs") != int(os.environ["PLONK_BENCH_COLD_RUNS"]):
            fail(f"record cold_runs mismatch in {path}")
        if record.get("invalid_runs") != int(os.environ["PLONK_BENCH_INVALID_RUNS"]):
            fail(f"record invalid_runs mismatch in {path}")
    return records


def load_rss(path, label):
    try:
        data = json.load(open(path, "r", encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"missing/invalid RSS JSON for {label}: {error}")
    if not isinstance(data, dict):
        fail(f"RSS JSON for {label} is not an object")
    peak = data.get("peak_rss_kib")
    if not isinstance(peak, int) or isinstance(peak, bool) or peak <= 0:
        fail(f"invalid peak_rss_kib for {label}: {peak!r}")
    source = data.get("source")
    if not isinstance(source, str) or "wait4" not in source.lower() or "child" not in source.lower():
        fail(f"invalid RSS source for {label}: {source!r}")
    if data.get("timed_out") is not False:
        fail(f"{label} measurement reported timeout or missing timed_out marker")
    if data.get("exit_code") != 0:
        fail(f"{label} measurement exit_code nonzero: {data.get('exit_code')!r}")
    return peak, source


native_records = parse_records(os.environ["PLONK_BENCH_NATIVE_STDOUT"], "native")
wasi_records = parse_records(os.environ["PLONK_BENCH_WASI_STDOUT"], "wasi")
native_peak, native_source = load_rss(os.environ["PLONK_BENCH_NATIVE_RSS"], "native")
wasi_peak, wasi_source = load_rss(os.environ["PLONK_BENCH_WASI_RSS"], "wasi")


def check_finite_tree(value, path):
    if isinstance(value, float) and not math.isfinite(value):
        fail(f"non-finite benchmark value at {path}: {value!r}")
    elif isinstance(value, dict):
        for key, item in value.items():
            check_finite_tree(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            check_finite_tree(item, f"{path}[{index}]")


ordered = []
for records, peak, source in (
    (native_records, native_peak, native_source),
    (wasi_records, wasi_peak, wasi_source),
):
    for record in records:
        check_finite_tree(record, f"{record.get('target')}/{record.get('statement')}")
        reasons = record.get("na_reasons")
        if not isinstance(reasons, dict):
            fail("record na_reasons is not an object")
        if record.get("peak_memory_kib") is not None:
            fail("raw bench output unexpectedly already contains peak_memory_kib")
        record["peak_memory_kib"] = peak
        record["peak_memory_source"] = source
        reasons.pop("peak_memory_kib", None)
        ordered.append(record)

tmp_path = os.environ["PLONK_BENCH_OUT_TMP"]
try:
    with open(tmp_path, "w", encoding="utf-8") as handle:
        for record in ordered:
            handle.write(
                json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
                + "\n"
            )
        handle.flush()
        os.fsync(handle.fileno())
except (OSError, ValueError) as error:
    fail(f"failed to write candidate JSONL {tmp_path}: {error}")
print(f"candidate JSONL written: {len(ordered)} records ({tmp_path})", file=sys.stderr)
PY

if ! python3 "$validator" "$ipa_candidate" --backend "pasta-ipa-zakura" --expected-records 6; then
  fail "validator rejected IPA benchmark candidate; existing output not replaced"
fi
fi

# ---------------------------------------------------------------------------
# FRI Native/WASI benchmark (Plonky3 external AIRs (11,1)/(12,1)/(13,1))
# ---------------------------------------------------------------------------
echo "==> Building Plonky3 FRI prover bundles (Native + wasm32-wasip1, timeout=${build_timeout}s)" >&2
if ! shared_archive_lock_acquire "$repo_root"; then
  fail "failed to acquire shared archive lock for FRI builds"
fi
for target in "$native_target" wasm32-wasip1; do
  log="$work_root/build-fri-bundle-${target}.log"
  if ! timeout --signal=TERM --kill-after=15 "$build_timeout" \
      bash "$repo_root/ci/build_plonky3_example_bundle.sh" "$target" prover \
      >"$log" 2>&1; then
    cat "$log" >&2
    fail "FRI prover bundle build failed or timed out for $target"
  fi
done
for archive in \
  "$repo_root/rustcrypto-ffi/dist/$native_target/plonky3-app/librust_crypto_ffi_plonky3_app.a" \
  "$repo_root/rustcrypto-ffi/dist/$native_target/plonky3-app/librust_crypto_ffi_common.a" \
  "$repo_root/rustcrypto-ffi/dist/wasm32-wasip1/plonky3-app/librust_crypto_ffi_plonky3_app.a" \
  "$repo_root/rustcrypto-ffi/dist/wasm32-wasip1/plonky3-app/librust_crypto_ffi_common.a"; do
  [[ -s "$archive" ]] || fail "FRI staticlib archive missing: $archive"
done

echo "==> Compiling Native FRI migration benchmark (timeout=${build_timeout}s)" >&2
fri_native_bin="$work_root/bench_plonk_bn254_migration_fri_native"
if ! (
  cd "$repo_root"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    "$nim_bin" c --hints:off --warnings:off \
    "--path:$repo_root/src" "--path:$plonky3_example/nim" \
    -d:rustCryptoProfile=plonky3-app -d:release \
    "-o:$fri_native_bin" \
    "$plonky3_example/nim/plonk_bn254_migration_fri_bench.nim"
) >"$work_root/build-fri-native.log" 2>&1; then
  cat "$work_root/build-fri-native.log" >&2
  fail "Native FRI migration benchmark compile failed or timed out"
fi
[[ -x "$fri_native_bin" ]] || fail "Native FRI migration benchmark binary missing: $fri_native_bin"

echo "==> Compiling WASI FRI migration benchmark (wasm32-wasip1, timeout=${build_timeout}s)" >&2
WASI_CLANG="$WASI_SDK_PATH/bin/clang"
WASI_SYSROOT="$WASI_SDK_PATH/share/wasi-sysroot"
WASMER_BIN="$wasmer"
export WASI_CLANG WASI_SYSROOT WASMER_BIN
[[ -x "$WASI_CLANG" ]] || fail "WASI SDK clang missing: $WASI_CLANG"
[[ -d "$WASI_SYSROOT" ]] || fail "WASI SDK sysroot missing: $WASI_SYSROOT"
wrapper_c="$work_root/fri_wasi_main.c"
wrapper_o="$work_root/fri_wasi_main.o"
if ! wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"; then
  fail "failed to build WASI entry wrapper for FRI benchmark"
fi
fri_wasi_wasm="$work_root/bench_plonk_bn254_migration_fri.wasm"
if ! (
  cd "$repo_root"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    "$nim_bin" c \
    --os:linux --cpu:wasm32 --cc:clang \
    "--clang.exe:$WASI_CLANG" \
    "--clang.linkerexe:$WASI_CLANG" \
    "--passC:--target=wasm32-wasip1" \
    "--passC:--sysroot=$WASI_SYSROOT" \
    "--passL:--target=wasm32-wasip1" \
    "--passL:--sysroot=$WASI_SYSROOT" \
    --mm:arc --threads:off --exceptions:goto \
    -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi -d:release \
    -d:rustCryptoProfile=plonky3-app \
    --noMain "--passL:$wrapper_o" \
    "--path:$repo_root/src" "--path:$plonky3_example/nim" \
    "--nimcache:$work_root/nimcache-wasi-fri" \
    "-o:$fri_wasi_wasm" \
    "$plonky3_example/nim/plonk_bn254_migration_fri_bench.nim"
) >"$work_root/build-fri-wasi.log" 2>&1; then
  cat "$work_root/build-fri-wasi.log" >&2
  fail "WASI FRI migration benchmark compile/link failed or timed out"
fi
[[ -s "$fri_wasi_wasm" ]] || fail "WASI FRI migration benchmark wasm missing: $fri_wasi_wasm"
if ! wasi_validate_wasm_imports "$fri_wasi_wasm"; then
  fail "WASI FRI benchmark wasm validation failed"
fi
llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
[[ -x "$llvm_nm" ]] || fail "WASI SDK llvm-nm missing: $llvm_nm"
if ! "$llvm_nm" "$fri_wasi_wasm" >"$work_root/fri-wasi.nm" 2>&1; then
  fail "llvm-nm failed for WASI FRI benchmark wasm"
fi
if grep -Fq 'undefined_weak:' "$work_root/fri-wasi.nm"; then
  fail "WASI FRI benchmark wasm contains unresolved weak symbol stubs"
fi
if ! shared_archive_lock_release; then
  fail "failed to release shared archive lock after FRI compiles"
fi

fri_wasm_bytes="$(wc -c < "$fri_wasi_wasm" | tr -d '[:space:]')"
[[ "$fri_wasm_bytes" =~ ^[1-9][0-9]*$ ]] || fail "invalid FRI wasm byte size: $fri_wasm_bytes"

echo "==> Generating FRI benchmark metadata" >&2
PLONK_FRI_NATIVE_META="$work_root/fri-meta-native.json" \
PLONK_FRI_WASI_META="$work_root/fri-meta-wasi.json" \
PLONK_FRI_CORE_LOCK_SHA="$core_lock_sha" \
PLONK_FRI_EXAMPLE_LOCK_SHA="$fri_example_lock_sha" \
PLONK_FRI_COMMIT="$commit" \
PLONK_FRI_SOURCE_TREE_DIRTY="$source_tree_dirty" \
PLONK_FRI_SOURCE_TREE_DIRTY_COUNT="$source_tree_dirty_count" \
PLONK_FRI_SOURCE_TREE_NOTE="$source_tree_note" \
PLONK_FRI_SOURCE_TREE_IDENTITY="$source_tree_identity" \
PLONK_FRI_MEASURED_AT="$measured_at_utc" \
PLONK_FRI_RUST_VERSION="$rust_version" \
PLONK_FRI_CARGO_VERSION="$cargo_version" \
PLONK_FRI_NIM_VERSION="$nim_version" \
PLONK_FRI_WASI_SDK_VERSION="$wasi_sdk_version" \
PLONK_FRI_WASMER_VERSION="$wasmer_version" \
PLONK_FRI_HOST_CLANG_VERSION="$host_clang_version" \
PLONK_FRI_HOST_OS="$host_os" \
PLONK_FRI_HOST_KERNEL="$host_kernel" \
PLONK_FRI_HOST_ARCH="$host_arch" \
PLONK_FRI_HOST_CPU_MODEL="$host_cpu_model" \
PLONK_FRI_HOST_CPU_COUNT="$host_cpu_count" \
PLONK_FRI_HOST_CPU_LIMIT="$host_cpu_limit" \
PLONK_FRI_HOST_MEM_BYTES="$host_memory_limit_bytes" \
PLONK_FRI_HOST_MEM_SCOPE="$host_memory_limit_scope" \
PLONK_FRI_FIXTURE_REVISION="$fri_fixture_revision" \
PLONK_FRI_MANIFEST_REL="$fri_fixture_manifest_rel" \
PLONK_FRI_MANIFEST_SHA="$fri_fixture_manifest_sha" \
PLONK_FRI_WASM_BYTES="$fri_wasm_bytes" \
python3 - <<'PY' || fail "failed to generate FRI benchmark metadata"
import json
import os
import sys

env = os.environ


def s(key):
    value = env.get(key)
    if value is None:
        raise SystemExit(f"missing metadata variable {key}")
    return value


def b(value):
    if value == "true":
        return True
    if value == "false":
        return False
    raise SystemExit(f"invalid boolean metadata value {value!r}")


def i(key):
    try:
        return int(s(key))
    except ValueError as error:
        raise SystemExit(f"invalid integer metadata variable {key}: {error}")


fixture_revision = s("PLONK_FRI_FIXTURE_REVISION")
if fixture_revision != "plonk-bn254-migration-fri-fixtures-v1":
    raise SystemExit("unexpected FRI fixture revision")

toolchain = {
    "rust": s("PLONK_FRI_RUST_VERSION"),
    "cargo": s("PLONK_FRI_CARGO_VERSION"),
    "nim": s("PLONK_FRI_NIM_VERSION"),
    "wasi_sdk": s("PLONK_FRI_WASI_SDK_VERSION"),
    "wasmer": s("PLONK_FRI_WASMER_VERSION"),
    "host_clang": s("PLONK_FRI_HOST_CLANG_VERSION"),
}
host = {
    "os": s("PLONK_FRI_HOST_OS"),
    "kernel": s("PLONK_FRI_HOST_KERNEL"),
    "arch": s("PLONK_FRI_HOST_ARCH"),
    "cpu_model": s("PLONK_FRI_HOST_CPU_MODEL"),
    "cpu_count": i("PLONK_FRI_HOST_CPU_COUNT"),
    "cpu_limit": s("PLONK_FRI_HOST_CPU_LIMIT"),
    "memory_limit_bytes": i("PLONK_FRI_HOST_MEM_BYTES"),
    "memory_limit_scope": s("PLONK_FRI_HOST_MEM_SCOPE"),
}
cargo_lock_files = {
    "rustcrypto-ffi/Cargo.lock": s("PLONK_FRI_CORE_LOCK_SHA"),
    "examples/plonky3-external-air/Cargo.lock": s("PLONK_FRI_EXAMPLE_LOCK_SHA"),
}

measurement_layer = (
    "Nim consumer typed public API layer: PlonkBn254AddFri / PlonkBn254MulAddFri / "
    "PlonkBn254U128Fri inspect/prove/verify/verifyPinned over the Plonky3 FRI "
    "external AIR provider; same Nim release source compiled for Native (linux "
    "x86_64) and WASI (wasm32-wasip1). This is the Nim typed public API layer, "
    "not the Rust rust_crypto_ffi::zakura API layer used by the IPA benchmark; "
    "cross-backend absolute timings are not claimed to be equivalent."
)
measurement_boundary = (
    "Nim benchmark timing boundary: std/monotimes getMonoTime monotonic ticks "
    "converted to ms around typed PlonkBn254*Fri calls only. Warm prove/verify "
    "time single prove and verify calls; cold setup times inspect + reviewed "
    "pin/schema/limit validation; cold_prove times prove; cold_verify times "
    "verifyPinned; cold_total times setup+prove+verify consecutively; "
    "invalid_verify times verify on a tampered proof clone. Process/Wasmer "
    "startup, witness construction, JSON emission and RSS accounting are "
    "excluded. Clock monotonic; units ms."
)
process_isolation = (
    "One target process per benchmark invocation runs the 3 AIRs sequentially; "
    "Native child process and Wasmer/WASI host process are separate invocations "
    "measured by wait4(2). peak_memory_kib is the whole-invocation direct-child "
    "max RSS shared across the 3 records for that target, not per-AIR or "
    "per-operation; Native scope is the Native benchmark child process, WASI "
    "scope is the Wasmer host process (includes Wasmer runtime, not guest linear "
    "memory). Warm/cold/invalid samples are disjoint within each AIR; each cold "
    "sample re-inspects the descriptor and revalidates the reviewed pin."
)
percentile_method = (
    "nearest-rank on ascending samples: rank=ceil(p/100*n), 0-based "
    "index=rank-1 (min/max are raw extremes)"
)
warm_definition = (
    "Warm: after descriptor setup + pin validation for the AIR, warmup>=2 fresh "
    "CSPRNG prove/verify iterations are executed and verified; then runs>=20 "
    "independent measured iterations each call prove(witness, expectedPublic) "
    "with fresh OS CSPRNG entropy, verify the honest proof with typed verify "
    "and verifyPinned, and time prove and verify separately. Warm samples are "
    "disjoint from cold and invalid samples; p50/p95 use nearest-rank on "
    "ascending raw ms samples."
)
cold_definition = (
    "Fresh-sample cold (not process/Wasmer-cold): process/Wasmer startup is "
    "excluded and a single target process is already running. For each "
    "independent cold_runs>=20 sample a fresh descriptor inspect + independent "
    "reviewed-pin/schema/limit validation is performed (timed as setup_ms and "
    "cold_prepare_ms), then a fresh CSPRNG proof is generated with prove "
    "(cold_prove), the honest proof is verified with typed verifyPinned "
    "(cold_verify), and cold_total times inspect+pin validation+prove+verify "
    "consecutively. No warmup is run on cold samples; cold samples reuse no warm "
    "proof or timing and never overlap warm or invalid samples; every cold "
    "proof must verify; p50/p95 use nearest-rank on ascending samples."
)
prepare_scope = (
    "Transparent stateless FRI has no SRS/params preparation, prepared handle, "
    "keygen or release lifecycle; prepare_* and keygen_* are null with reasons. "
    "setup_ms_* times descriptor inspect + reviewed pin/schema/limit validation "
    "on each independent cold sample (setup_runs=cold_runs>=20; "
    "raw_samples.setup_ms and raw_samples.cold_prepare_ms hold the same fresh "
    "setup timings); setup is repeated per cold sample to define fresh setup "
    "state."
)
invalid_definition = (
    "independent tampered-proof rejection runs (invalid_runs>=20): each run "
    "times one typed verify call on a fresh clone of an honest measured proof "
    "whose final byte is XORed with 0x01; any true result aborts the benchmark; "
    "false or ValueError counts as rejected; tampered proofs are never included "
    "in warm/cold/valid samples; verifyPinned tampered rejection is also "
    "asserted per AIR."
)
invalid_proof_rejection_mode = (
    "typed PlonkBn254*Fri verify returned false or raised ValueError for every "
    "tampered proof (final byte XOR 0x01); verifyPinned also rejected tampered "
    "proofs"
)
security_model = (
    "Classical hash-based Fiat-Shamir / HidingFRI argument over Goldilocks64 "
    "with Poseidon2 and degree-5 extension challenge; transparent and "
    "stateless; NOT post-quantum and NOT AI-safe; experimental and unaudited; "
    "distinct from the Pasta IPA classical elliptic-curve DLP assumption. "
    "128-bit classical target is a design target only, not a verified guarantee."
)
security_parameters = (
    "Goldilocks64 base field; binomial extension challenge degree 5 (320 bits); "
    "Poseidon2 width 12 rate 8 capacity 4; HidingFRI log_blowup=5 (32x), "
    "num_queries=48, log_final_poly_len=0, max_log_arity=1, "
    "batch_proof_of_work_bits=16, query_proof_of_work_bits=16, "
    "ood_proof_of_work_bits=16, commit_proof_of_work_bits=0, "
    "hiding_random_codewords=5, hiding_salt_elems=4, mmcs_cap_height=0; "
    "application security floor 127 bits; proven security report 127 bits; "
    "classical 128-bit target is a design target only, not a verified guarantee; "
    "not PQ/AI-safe; experimental/unaudited"
)

common_reasons = {
    "bare_wasm_bytes": (
        "not applicable: Bare wasm32-unknown-unknown target is not built or "
        "executed by this Native/WASI FRI benchmark"
    ),
    "circuit_digest": (
        "not applicable: FRI circuit identity uses the pinned descriptor_digest "
        "(SHA-256 of the canonical RCP3AIR2 descriptor); there is no separate "
        "Pasta IPA circuit_digest"
    ),
    "circuit_id": (
        "not applicable: this is a Plonky3 external AIR identified by "
        "circuit_or_air_id/air_id/air_revision and descriptor_digest, not a "
        "Pasta IPA circuit"
    ),
    "circuit_version": (
        "not applicable: this is a Plonky3 external AIR identified by air_id and "
        "air_revision, not a Pasta IPA circuit version"
    ),
    "constraint_count": (
        "not exposed by the public typed API; the descriptor exposes "
        "constraint_count_bound (128 for add/mul_add, 1024 for u128) and the "
        "pinned constraints description records the reviewed symbolic constraints"
    ),
    "keygen_ms_p50": (
        "not applicable: transparent stateless FRI has no trusted setup or "
        "keygen phase"
    ),
    "keygen_ms_p95": (
        "not applicable: transparent stateless FRI has no trusted setup or "
        "keygen phase"
    ),
    "params_artifact_bytes": (
        "not applicable: transparent HidingFRI has no SRS/params artifact; the "
        "verifier holds only the pinned static AIR descriptor"
    ),
    "params_digest": (
        "not applicable: transparent HidingFRI has no SRS/params artifact; fixed "
        "profile parameters are compiled into the prover and verifier"
    ),
    "pk_artifact_bytes": (
        "not applicable: transparent HidingFRI has no PK/SRS artifact; the prover "
        "uses only the fixed profile and OS CSPRNG entropy per proof"
    ),
    "pk_digest": (
        "not applicable: transparent HidingFRI has no PK/SRS artifact; the prover "
        "uses only the fixed profile and OS CSPRNG entropy per proof"
    ),
    "prepare_max_ms": (
        "not applicable: transparent stateless FRI has no SRS/prepare phase or "
        "prepared handle; descriptor inspect + pin validation is measured in "
        "setup_ms_* and fresh per cold sample"
    ),
    "prepare_min_ms": (
        "not applicable: transparent stateless FRI has no SRS/prepare phase or "
        "prepared handle; descriptor inspect + pin validation is measured in "
        "setup_ms_* and fresh per cold sample"
    ),
    "prepare_p50_ms": (
        "not applicable: transparent stateless FRI has no SRS/prepare phase or "
        "prepared handle; descriptor inspect + pin validation is measured in "
        "setup_ms_* and fresh per cold sample"
    ),
    "prepare_p95_ms": (
        "not applicable: transparent stateless FRI has no SRS/prepare phase or "
        "prepared handle; descriptor inspect + pin validation is measured in "
        "setup_ms_* and fresh per cold sample"
    ),
    "prepare_runs": (
        "not applicable: transparent stateless FRI has no SRS/prepare phase or "
        "prepared handle; setup_ms_* uses cold_runs fresh samples"
    ),
    "srs_artifact_bytes": (
        "not applicable: transparent FRI has no trusted setup or SRS artifact"
    ),
    "vk_artifact_bytes": (
        "not applicable: transparent HidingFRI has no VK wire artifact; verifier "
        "configuration is derived from the pinned descriptor and fixed profile"
    ),
    "vk_digest": (
        "not applicable: transparent HidingFRI has no VK artifact; verifier "
        "configuration is derived from the pinned descriptor and fixed profile"
    ),
}

base = {
    "scheme": "plonky3-hiding-fri-goldilocks",
    "curve_field": "goldilocks64/320-bit-challenge",
    "revision": fixture_revision,
    "fixture_revision": fixture_revision,
    "fixture_manifest_path": s("PLONK_FRI_MANIFEST_REL"),
    "fixture_manifest_sha256": s("PLONK_FRI_MANIFEST_SHA"),
    "measurement_layer": measurement_layer,
    "measurement_boundary": measurement_boundary,
    "process_isolation": process_isolation,
    "measurement_date_utc": s("PLONK_FRI_MEASURED_AT"),
    "commit": s("PLONK_FRI_COMMIT"),
    "source_tree_identity": s("PLONK_FRI_SOURCE_TREE_IDENTITY"),
    "source_tree_dirty": b(s("PLONK_FRI_SOURCE_TREE_DIRTY")),
    "source_tree_dirty_path_count": i("PLONK_FRI_SOURCE_TREE_DIRTY_COUNT"),
    "source_tree_note": s("PLONK_FRI_SOURCE_TREE_NOTE"),
    "cargo_lock_sha256": s("PLONK_FRI_CORE_LOCK_SHA"),
    "example_cargo_lock_sha256": s("PLONK_FRI_EXAMPLE_LOCK_SHA"),
    "cargo_lock_files": cargo_lock_files,
    "features": (
        "examples/plonky3-external-air prover bundle (profile plonky3-app, "
        "verify-only disabled); Nim release compile -d:rustCryptoProfile=plonky3-app; "
        "WASI serial --threads:off -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi; "
        "HidingFRI/Poseidon2 over Goldilocks; no IPA zakura backend"
    ),
    "profile": "release",
    "toolchain": toolchain,
    "host": host,
    "security_target_bits": 128,
    "security_target_kind": "classical-design-target-not-verified-guarantee",
    "security_model": security_model,
    "security_parameters": security_parameters,
    "post_quantum": False,
    "ai_safe": False,
    "audit_status": "experimental-unaudited",
    "full_zk": True,
    "circuit_id": None,
    "circuit_version": None,
    "circuit_digest": None,
    "vk_digest": None,
    "params_digest": None,
    "pk_digest": None,
    "constraint_count": None,
    "params_artifact_bytes": None,
    "vk_artifact_bytes": None,
    "pk_artifact_bytes": None,
    "srs_artifact_bytes": None,
    "bare_wasm_bytes": None,
    "prepare_p50_ms": None,
    "prepare_p95_ms": None,
    "prepare_min_ms": None,
    "prepare_max_ms": None,
    "prepare_runs": None,
    "keygen_ms_p50": None,
    "keygen_ms_p95": None,
    "timing_units": "ms",
    "size_units": "bytes",
    "percentile_method": percentile_method,
    "warm_definition": warm_definition,
    "cold_definition": cold_definition,
    "prepare_scope": prepare_scope,
    "invalid_definition": invalid_definition,
    "invalid_proof_rejection_mode": invalid_proof_rejection_mode,
}


def write_meta(path, target_fields):
    meta = dict(base)
    meta.update(target_fields)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(meta, handle, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


native_reasons = dict(common_reasons)
native_reasons["wasm_bytes"] = (
    "not applicable: Native target is not Wasm; no Wasm binary is produced for "
    "the Native run"
)
native_reasons["wasi_linear_memory_bytes"] = (
    "not applicable: Native host process has no Wasm linear memory"
)
write_meta(
    s("PLONK_FRI_NATIVE_META"),
    {
        "target_triple": "x86_64-unknown-linux-gnu",
        "runtime": (
            "native Nim release benchmark binary directly executed as an isolated "
            "child process (no Wasmer)"
        ),
        "execution_mode": (
            "native Nim release benchmark binary executed directly as an isolated "
            "child process; RAYON_NUM_THREADS=1 serial worker control; one "
            "process runs all 3 AIRs sequentially"
        ),
        "build_command": (
            "bash ci/build_plonky3_example_bundle.sh linux-x86_64 prover; nim c "
            "--hints:off --warnings:off --path:src "
            "--path:examples/plonky3-external-air/nim "
            "-d:rustCryptoProfile=plonky3-app -d:release "
            "examples/plonky3-external-air/nim/plonk_bn254_migration_fri_bench.nim"
        ),
        "wasm_bytes": None,
        "na_reasons": native_reasons,
    },
)
write_meta(
    s("PLONK_FRI_WASI_META"),
    {
        "target_triple": "wasm32-wasip1",
        "runtime": (
            "wasm32-wasip1 Nim release benchmark wasm executed under Wasmer "
            "7.6.0"
        ),
        "execution_mode": (
            "wasm32-wasip1 Nim release wasm executed serially under Wasmer "
            "7.6.0 (run --disable-cache --deny-multiple-wasi-versions "
            "--stack-size=1048576); one guest invocation runs all 3 AIRs "
            "sequentially"
        ),
        "build_command": (
            "bash ci/build_plonky3_example_bundle.sh wasm32-wasip1 prover; "
            "nim c --os:linux --cpu:wasm32 --cc:clang --target=wasm32-wasip1 "
            "--threads:off -d:rustcryptoWasi -d:rustCryptoProfile=plonky3-app "
            "-d:release --noMain "
            "examples/plonky3-external-air/nim/plonk_bn254_migration_fri_bench.nim"
        ),
        "wasm_bytes": i("PLONK_FRI_WASM_BYTES"),
        "na_reasons": dict(common_reasons),
    },
)
print("FRI benchmark metadata written for Native and WASI", file=sys.stderr)
PY

fresh_meta_native="$(cat "$work_root/fri-meta-native.json")"
fresh_meta_wasi="$(cat "$work_root/fri-meta-wasi.json")"

echo "==> Running Native FRI benchmark (runs=$runs warmup=$warmup cold=$cold_runs invalid=$invalid_runs timeout=${bench_timeout}s)" >&2
run_measured "fri-native" env "RAYON_NUM_THREADS=1" \
  "PLONK_BN254_FRI_BENCH_RUNS=$runs" \
  "PLONK_BN254_FRI_BENCH_WARMUP=$warmup" \
  "PLONK_BN254_FRI_BENCH_COLD_RUNS=$cold_runs" \
  "PLONK_BN254_FRI_BENCH_INVALID_RUNS=$invalid_runs" \
  "PLONK_BN254_FRI_BENCH_META=$fresh_meta_native" \
  "$fri_native_bin"

echo "==> Running WASI FRI benchmark under Wasmer (runs=$runs warmup=$warmup cold=$cold_runs invalid=$invalid_runs timeout=${bench_timeout}s)" >&2
run_measured "fri-wasi" "$wasmer" run --disable-cache --deny-multiple-wasi-versions \
  --stack-size=1048576 \
  --env "PLONK_BN254_FRI_BENCH_RUNS=$runs" \
  --env "PLONK_BN254_FRI_BENCH_WARMUP=$warmup" \
  --env "PLONK_BN254_FRI_BENCH_COLD_RUNS=$cold_runs" \
  --env "PLONK_BN254_FRI_BENCH_INVALID_RUNS=$invalid_runs" \
  --env "PLONK_BN254_FRI_BENCH_META=$fresh_meta_wasi" \
  --env "PLONK_BN254_FRI_BENCH_WASM_BYTES=$fri_wasm_bytes" \
  "$fri_wasi_wasm"

echo "==> Post-processing FRI benchmark JSONL candidate" >&2
PLONK_FRI_NATIVE_STDOUT="$work_root/fri-native.stdout" \
PLONK_FRI_NATIVE_RSS="$work_root/fri-native-rss.json" \
PLONK_FRI_WASI_STDOUT="$work_root/fri-wasi.stdout" \
PLONK_FRI_WASI_RSS="$work_root/fri-wasi-rss.json" \
PLONK_FRI_OUT="$fri_candidate" \
PLONK_FRI_BACKEND="plonky3-hiding-fri-goldilocks" \
PLONK_FRI_RUNS="$runs" \
PLONK_FRI_WARMUP="$warmup" \
PLONK_FRI_COLD_RUNS="$cold_runs" \
PLONK_FRI_INVALID_RUNS="$invalid_runs" \
python3 - <<'PY' || fail "FRI benchmark JSONL post-processing failed"
import json
import math
import os
import sys

SCHEMA = "plonk-bn254-migration-bench-v2"
BACKEND = os.environ["PLONK_FRI_BACKEND"]
EXPECTED_STATEMENTS = ["add", "mul_add", "u128_conservation"]


def fail(message):
    print(f"bench_plonk_bn254_migration: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def reject_constant(token):
    raise ValueError(f"non-standard JSON constant {token} is forbidden")


def no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def parse_records(path, expected_target):
    try:
        text = open(path, "r", encoding="utf-8").read()
    except OSError as error:
        fail(f"cannot read FRI benchmark stdout {path}: {error}")
    records = []
    executed = 0
    failed = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("PLONK_BN254_FRI_BENCH_JSON "):
            payload = stripped[len("PLONK_BN254_FRI_BENCH_JSON "):]
            try:
                record = json.loads(
                    payload,
                    object_pairs_hook=no_duplicates,
                    parse_constant=reject_constant,
                )
            except (json.JSONDecodeError, ValueError) as error:
                fail(f"malformed FRI benchmark output {path}:{line_number}: {error}")
            if not isinstance(record, dict):
                fail(f"FRI benchmark output {path}:{line_number} is not a JSON object")
            if record.get("schema_version") != SCHEMA:
                fail(f"wrong schema in {path}:{line_number}: {record.get('schema_version')!r}")
            if record.get("backend") != BACKEND:
                fail(f"wrong backend in {path}:{line_number}: {record.get('backend')!r}")
            if record.get("target") != expected_target:
                fail(f"target mismatch in {path}:{line_number}: {record.get('target')!r}")
            records.append(record)
        elif stripped == "PLONK_BN254_FRI_BENCH_EXECUTED 3":
            executed += 1
        elif stripped == "PLONK_BN254_FRI_BENCH_FAILED 0":
            failed += 1
        elif stripped.startswith("PLONK_BN254_FRI_BENCH_ERROR "):
            fail(f"FRI benchmark reported error in {path}: {stripped}")
        else:
            fail(f"unexpected FRI benchmark output line in {path}:{line_number}: {stripped}")
    if len(records) != 3:
        fail(f"expected exactly 3 FRI records in {path}, got {len(records)}")
    statements = [r.get("statement") for r in records]
    if statements != EXPECTED_STATEMENTS:
        fail(f"unexpected FRI statement set/order in {path}: {statements}")
    if executed != 1 or failed != 1:
        fail(f"expected one FRI EXECUTED 3 and FAILED 0 in {path}")
    for record in records:
        if record.get("runs") != int(os.environ["PLONK_FRI_RUNS"]):
            fail(f"FRI record runs mismatch in {path}")
        if record.get("warmup") != int(os.environ["PLONK_FRI_WARMUP"]):
            fail(f"FRI record warmup mismatch in {path}")
        if record.get("cold_runs") != int(os.environ["PLONK_FRI_COLD_RUNS"]):
            fail(f"FRI record cold_runs mismatch in {path}")
        if record.get("invalid_runs") != int(os.environ["PLONK_FRI_INVALID_RUNS"]):
            fail(f"FRI record invalid_runs mismatch in {path}")
    return records


def load_rss(path, label):
    try:
        data = json.load(open(path, "r", encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"missing/invalid FRI RSS JSON for {label}: {error}")
    if not isinstance(data, dict):
        fail(f"FRI RSS JSON for {label} is not an object")
    peak = data.get("peak_rss_kib")
    if not isinstance(peak, int) or isinstance(peak, bool) or peak <= 0:
        fail(f"invalid FRI peak_rss_kib for {label}: {peak!r}")
    source = data.get("source")
    if not isinstance(source, str) or "wait4" not in source.lower() or "child" not in source.lower():
        fail(f"invalid FRI RSS source for {label}: {source!r}")
    if data.get("timed_out") is not False:
        fail(f"FRI {label} measurement reported timeout or missing timed_out marker")
    if data.get("exit_code") != 0:
        fail(f"FRI {label} measurement exit_code nonzero: {data.get('exit_code')!r}")
    return peak, source


def check_finite_tree(value, path):
    if isinstance(value, float) and not math.isfinite(value):
        fail(f"non-finite FRI benchmark value at {path}: {value!r}")
    elif isinstance(value, dict):
        for key, item in value.items():
            check_finite_tree(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            check_finite_tree(item, f"{path}[{index}]")


native_records = parse_records(os.environ["PLONK_FRI_NATIVE_STDOUT"], "native")
wasi_records = parse_records(os.environ["PLONK_FRI_WASI_STDOUT"], "wasi")
native_peak, native_source = load_rss(os.environ["PLONK_FRI_NATIVE_RSS"], "native")
wasi_peak, wasi_source = load_rss(os.environ["PLONK_FRI_WASI_RSS"], "wasi")

native_scope = (
    "whole-invocation Native benchmark child process max RSS (wait4 "
    "rusage.ru_maxrss, Linux KiB); shared across the 3 AIRs run sequentially by "
    "that child; includes process startup and all allocations/proofs/invalid "
    "samples, not per-AIR and not allocator usage"
)
wasi_scope = (
    "whole-invocation Wasmer host process max RSS (wait4 rusage.ru_maxrss, "
    "Linux KiB); includes Wasmer runtime host allocations, shared across the 3 "
    "AIRs run sequentially by that guest; does not isolate or represent WASI "
    "guest linear memory (recorded separately as wasi_linear_memory_bytes when "
    "sampled); not per-AIR"
)

ordered = []
for records, peak, source, scope, scope_kind in (
    (native_records, native_peak, native_source, native_scope, "native-child-process"),
    (wasi_records, wasi_peak, wasi_source, wasi_scope, "wasmer-host-process"),
):
    for record in records:
        check_finite_tree(record, f"FRI/{record.get('target')}/{record.get('statement')}")
        reasons = record.get("na_reasons")
        if not isinstance(reasons, dict):
            fail("FRI record na_reasons is not an object")
        if "peak_memory_kib" in record:
            fail("raw FRI bench output unexpectedly already contains peak_memory_kib")
        record["peak_memory_kib"] = peak
        record["peak_memory_units"] = "KiB"
        record["peak_memory_source"] = source
        record["peak_memory_scope"] = scope
        record["peak_memory_scope_kind"] = scope_kind
        record["peak_memory_shared_across_circuits"] = True
        ordered.append(record)

out_path = os.environ["PLONK_FRI_OUT"]
try:
    with open(out_path, "w", encoding="utf-8") as handle:
        for record in ordered:
            handle.write(
                json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
                + "\n"
            )
        handle.flush()
        os.fsync(handle.fileno())
except (OSError, ValueError) as error:
    fail(f"failed to write FRI candidate JSONL {out_path}: {error}")
print(f"FRI candidate JSONL written: {len(ordered)} records ({out_path})", file=sys.stderr)
PY

if ! python3 "$validator" "$fri_candidate" \
    --backend "plonky3-hiding-fri-goldilocks" \
    --expected-records 6 --require-fri \
    --fri-backend "plonky3-hiding-fri-goldilocks"; then
  fail "validator rejected FRI benchmark candidate; existing output not replaced"
fi

# Combine preserved/fresh IPA 6 and validated FRI 6, validate complete 12,
# then atomically replace the final v2 evidence file.
cat -- "$ipa_candidate" "$fri_candidate" > "$out_tmp" || \
  fail "failed to assemble combined 12-record candidate"
if ! python3 "$validator" "$out_tmp" --complete-12 \
    --backend "pasta-ipa-zakura" \
    --fri-backend "plonky3-hiding-fri-goldilocks"; then
  fail "validator rejected combined 12-record candidate; existing output not replaced"
fi

mv -f -- "$out_tmp" "$out" || fail "failed to atomically replace output: $out"

# Re-validate the final path as a final fail-closed check.
if ! python3 "$validator" "$out" --complete-12 \
    --backend "pasta-ipa-zakura" \
    --fri-backend "plonky3-hiding-fri-goldilocks" --quiet; then
  fail "validator rejected final output path: $out"
fi

python3 - "$out" <<'PY'
import json
import sys
print(
    f"{'backend':<30} {'target':<6} {'statement':<18} {'warm_prove_p50':>14} "
    f"{'warm_prove_p95':>14} {'warm_verify_p50':>15} {'warm_verify_p95':>15} "
    f"{'cold_prove_p50':>14} {'cold_prove_p95':>14} {'invalid_p50':>11} "
    f"{'rss_kib':>9} {'proof_B':>7} {'wasm_B':>9}"
)
for line in open(sys.argv[1], "r", encoding="utf-8"):
    r = json.loads(line)
    wasm = "n/a" if r["wasm_bytes"] is None else str(r["wasm_bytes"])
    print(
        f"{r['backend']:<30} {r['target']:<6} {r['statement']:<18} "
        f"{r['warm_prove_ms_p50']:>14.3f} {r['warm_prove_ms_p95']:>14.3f} "
        f"{r['warm_verify_ms_p50']:>15.3f} {r['warm_verify_ms_p95']:>15.3f} "
        f"{r['cold_prove_ms_p50']:>14.3f} {r['cold_prove_ms_p95']:>14.3f} "
        f"{r['invalid_verify_ms_p50']:>11.3f} {r['peak_memory_kib']:>9} "
        f"{r['proof_bytes']:>7} {wasm:>9}"
    )
PY

echo "==> PLONK/BN254 migration Native/WASI benchmark v2 evidence complete: $out" >&2
