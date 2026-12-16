#!/usr/bin/env bash
# T06c standalone gate for the consumer-owned Zakura external circuits.
#
# Builds the Native and wasm32-wasip1 consumer staticlibs
# (`examples/zakura-external-circuit`), checks symbol ownership and core-archive
# isolation, validates the checked-in public fixtures and regenerates them with
# the Rust export example, then compiles and runs the same Nim consumer on:
#   * Native Linux x86_64,
#   * wasm32-wasip1 under the pinned Wasmer 7.6.0 / WASI SDK 35 / Nim 2.2.12.
#
# Profiles covered (compile-time ApprovedCircuit, never built-in ids):
#   * 0x2_0002 two-path-u128
#   * 0x2_0003 two-path-u128-prf
#   * 0x2_0004 prf
#
# The consumer verifies the checked-in public fixtures, runs negative
# tests/profile isolation, constructs deterministic synthetic witnesses in
# memory (never written or logged), proves/verifies on both targets, and
# exchanges Native<->WASI proofs through temporary public-proof files only.
#
# Usage: bash ci/test_zakura_external_nim.sh [--reuse-prepared]
# Standalone mode builds the named Zakura core bundles; the consolidated S2
# runner passes --reuse-prepared after proof interop has prepared Native.
# Neither mode scans an unrelated standard release bundle.
# Environment:
#   WASI_SDK_PATH (default /opt/wasi-sdk; pinned 35)
#   WASMER        (default wasmer; pinned 7.6.0)
#   NIM           (default nim; pinned 2.2.12)
#   ZAKURA_EXTERNAL_NIM_TIMEOUT seconds for each consumer run (default 1800)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
example="$repo_root/examples/zakura-external-circuit"
fixture_dir="$repo_root/tests/fixtures/zakura/external"

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

fail() {
  printf 'test_zakura_external_nim: ERROR: %s\n' "$*" >&2
  exit 1
}

reuse_prepared=0
case $# in
  0) ;;
  1) [[ "$1" == "--reuse-prepared" ]] || fail "unknown argument: $1"
     reuse_prepared=1 ;;
  *) fail "usage: $0 [--reuse-prepared]" ;;
esac

for tool in cargo rustc python3 timeout nm; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found on PATH: $tool"
done

# Fail closed on the pinned Nim, Rust host, WASI SDK and Wasmer toolchains.
wasi_validate_toolchain

# The opt-in core bundle is installed under its profile label, not under
# release. In S2, test_wasi_profiles.sh builds WASI/zakura and interop
# builds Native/zakura; validate those exact installed bundles and their
# prepared identities. A standalone call must not rely on a previous S1.
core_vendor="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi"
prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
prepare_core_bundle() {
  local target="$1" dir="$core_vendor/$1/zakura"
  if [[ "$reuse_prepared" == "0" ]]; then
    bash "$repo_root/ci/build_test_archives.sh" --target "$target" \
      --profile release --profile-label zakura --features full,zakura --policy any ||
      fail "core archive build failed for $target/zakura"
  fi
  [[ -f "$dir/manifest.json" ]] || fail "core Zakura manifest missing: $dir/manifest.json"
  python3 "$prepared_helper" verify --repo-root "$repo_root" --bundle "$dir" \
    --target "$target" --profile release --profile-label zakura \
    --features full,zakura --policy any ||
    fail "core Zakura prepared identity validation failed for $target/zakura"
}
prepare_core_bundle linux-x86_64
prepare_core_bundle wasm32-wasip1

# Consumer staticlibs are built in the example's own target directory.
# Keep the caller's CARGO_TARGET_DIR until core preparation is complete.
unset CARGO_TARGET_DIR

run_timeout="${ZAKURA_EXTERNAL_NIM_TIMEOUT:-1800}"
if ! [[ "$run_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "ZAKURA_EXTERNAL_NIM_TIMEOUT must be a positive integer: $run_timeout"
fi

run_limited() {
  local seconds="$1"
  shift
  timeout --signal=TERM --kill-after=15 "$seconds" "$@"
}

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
tmp="$(mktemp -d "$temp_base/zakura-external-nim.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

expected_roots="$(
  printf '%s\n' \
    zakura_external_two_path_u128_prepare \
    zakura_external_two_path_u128_prove \
    zakura_external_two_path_u128_verify \
    zakura_external_two_path_u128_verify_pinned \
    zakura_external_two_path_u128_instances \
    zakura_external_prf_prepare \
    zakura_external_prf_prove \
    zakura_external_prf_verify \
    zakura_external_prf_verify_pinned \
    zakura_external_prf_instances \
    zakura_external_prf_unit_prepare \
    zakura_external_prf_unit_prove \
    zakura_external_prf_unit_verify \
    zakura_external_prf_unit_verify_pinned \
    zakura_external_prf_unit_instances | sort -u
)"

validate_fixture_manifest() {
  [[ -d "$fixture_dir" ]] || fail "fixture directory missing: $fixture_dir"
  python3 - "$fixture_dir" <<'PY'
import hashlib
import json
import os
import sys

root = os.path.abspath(sys.argv[1])
manifest_path = os.path.join(root, "manifest.json")
try:
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
except OSError as error:
    raise SystemExit(f"fixture manifest missing: {error}")
except json.JSONDecodeError as error:
    raise SystemExit(f"fixture manifest invalid JSON: {error}")

if manifest.get("schemaVersion") != 1:
    raise SystemExit("fixture manifest schemaVersion must be 1")
if manifest.get("revision") != "zakura-external-consumer-fixtures-v1":
    raise SystemExit("fixture manifest revision mismatch")
if "witness_policy" not in manifest or "witness" not in manifest["witness_policy"].lower():
    raise SystemExit("fixture manifest is missing the no-witness policy")

expected = {
    "two-path-u128": {
        "circuit_id": 0x2_0002,
        "circuit_version": 1,
        "k_min": 14,
        "k_max": 15,
        "fixture_k": 14,
        "witness_len": 2256,
        "instance_columns": [4],
        "public_values": 4,
        "circuit_digest": "7c" * 32,
        "proof_bytes": 7232,
        "instances_bytes": 164,
        "vk_digest_hex": "3596320486bdb9082f905a76c882497823de3a11f6d04666de2b80b8de3cce69",
        "params_digest_hex": "252d5beb2333297f0c504c7e695a4f1f65d838515d4a08a5902c7581653952f5",
    },
    "two-path-u128-prf": {
        "circuit_id": 0x2_0003,
        "circuit_version": 1,
        "k_min": 14,
        "k_max": 15,
        "fixture_k": 14,
        "witness_len": 2320,
        "instance_columns": [6],
        "public_values": 6,
        "circuit_digest": "9e" * 32,
        "proof_bytes": 7744,
        "instances_bytes": 228,
        "vk_digest_hex": "d121f1e7825509903a0ec18ee030795e956c7e9d74c80e73fa44290d79dafcb8",
        "params_digest_hex": "252d5beb2333297f0c504c7e695a4f1f65d838515d4a08a5902c7581653952f5",
    },
    "prf": {
        "circuit_id": 0x2_0004,
        "circuit_version": 1,
        "k_min": 8,
        "k_max": 8,
        "fixture_k": 8,
        "witness_len": 96,
        "instance_columns": [1],
        "public_values": 1,
        "circuit_digest": "9f" * 32,
        "proof_bytes": 2848,
        "instances_bytes": 68,
        "vk_digest_hex": "af136621eddf0aa319b612165c5c86454da3246072c4f97a4fedc49faf69585b",
        "params_digest_hex": "d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64",
    },
}
circuits = manifest.get("circuits")
if not isinstance(circuits, dict):
    raise SystemExit("fixture manifest circuits must be an object")
if set(circuits or {}) != set(expected):
    raise SystemExit(f"fixture manifest circuit set mismatch: {sorted(circuits or {})}")

referenced = {"manifest.json"}
for name, want in expected.items():
    entry = circuits[name]
    for key in (
        "circuit_id", "circuit_version", "k_min", "k_max", "fixture_k",
        "witness_len", "instance_columns", "public_values", "circuit_digest",
    ):
        if entry.get(key) != want[key]:
            raise SystemExit(f"{name}: manifest {key}={entry.get(key)!r} != {want[key]!r}")
    for key, expected_bytes, expected_hex, kind in (
        ("proof", want["proof_bytes"], None, "proof"),
        ("instances", want["instances_bytes"], None, "instances"),
        ("vk_digest", 65, want["vk_digest_hex"], "digest"),
        ("params_digest", 65, want["params_digest_hex"], "digest"),
    ):
        meta = entry.get(key)
        if not isinstance(meta, dict):
            raise SystemExit(f"{name}: missing {key} metadata")
        filename = meta.get("file")
        if not isinstance(filename, str) or not filename or "/" in filename or ".." in filename:
            raise SystemExit(f"{name}: invalid {key} file name: {filename!r}")
        if "witness" in filename.lower():
            raise SystemExit(f"{name}: fixture must not reference a witness file: {filename}")
        referenced.add(filename)
        path = os.path.join(root, filename)
        if not os.path.isfile(path):
            raise SystemExit(f"fixture file missing: {path}")
        data = open(path, "rb").read()
        if len(data) != expected_bytes or meta.get("bytes") != expected_bytes:
            raise SystemExit(f"{name}: {key} byte length mismatch: {len(data)}")
        digest = hashlib.sha256(data).hexdigest()
        if meta.get("sha256") != digest:
            raise SystemExit(f"{name}: {key} sha256 mismatch")
        if kind == "digest":
            text = data.decode("ascii")
            if text != expected_hex + "\n" or meta.get("hex") != expected_hex:
                raise SystemExit(f"{name}: {key} digest value mismatch")

actual = set(os.listdir(root))
if actual != referenced:
    raise SystemExit(
        f"fixture directory has unexpected/missing files: actual={sorted(actual)} expected={sorted(referenced)}"
    )
print(f"fixture manifest ok: {len(expected)} circuits, {len(referenced) - 1} public fixture files")
PY
}

echo "==> validating checked-in public fixtures (independent pin)"
validate_fixture_manifest

echo "==> building consumer staticlibs (native + wasm32-wasip1)"
(
  cd "$example"
  run_limited 900 cargo build --locked --release --lib
  run_limited 900 cargo build --locked --release --target wasm32-wasip1 --lib
)

native_archive="$example/target/release/libzakura_external_circuit.a"
wasm_archive="$example/target/wasm32-wasip1/release/libzakura_external_circuit.a"
[[ -s "$native_archive" ]] || fail "native consumer staticlib missing: $native_archive"
[[ -s "$wasm_archive" ]] || fail "wasm32-wasip1 consumer staticlib missing: $wasm_archive"

echo "==> checking consumer C ABI roots and core archive isolation"
native_roots="$(nm -g --defined-only "$native_archive" | awk '$3 ~ /^zakura_external_/ {print $3}' | sort -u)"
wasm_roots="$("$WASI_SDK_PATH/bin/llvm-nm" -g --defined-only "$wasm_archive" 2>/dev/null \
  | awk '$3 ~ /^zakura_external_/ {print $3}' | sort -u)"
[[ "$native_roots" == "$expected_roots" ]] || {
  printf 'native consumer roots mismatch:\n%s\n' "$native_roots" >&2
  fail "native consumer C ABI roots mismatch"
}
[[ "$wasm_roots" == "$expected_roots" ]] || {
  printf 'wasm consumer roots mismatch:\n%s\n' "$wasm_roots" >&2
  fail "wasm32-wasip1 consumer C ABI roots mismatch"
}

for target in linux-x86_64 wasm32-wasip1; do
  resolved="$(
    python3 "$example/nim/resolve_external_manifest.py" \
      "$example/nim/zakura_external_prf_manifest.json" --target "$target"
  )"
  case "$target" in
    linux-x86_64)
      [[ "$resolved" == "$native_archive "* ]] ||
        fail "manifest did not select native consumer archive: $resolved"
      ;;
    wasm32-wasip1)
      [[ "$resolved" == "$wasm_archive" ]] ||
        fail "manifest did not select wasm32-wasip1 consumer archive: $resolved"
      ;;
  esac
done

core_isolation_check() {
  local dir="$1" tool="$2" label="$3"
  compgen -G "$dir/librust_crypto_ffi_*.a" >/dev/null ||
    fail "core archive bundle missing for $label: $dir"
  "$tool" -g --defined-only "$dir"/librust_crypto_ffi_*.a >"$tmp/core-$label.nm" 2>/dev/null ||
    fail "symbol scan failed for core archive bundle: $dir"
  if grep -q 'zakura_external_' "$tmp/core-$label.nm"; then
    fail "core archive bundle contains consumer external-circuit symbols: $dir"
  fi
  echo "core archive isolation PASS ($label)"
}
core_isolation_check "$core_vendor/linux-x86_64/zakura" nm native
core_isolation_check "$core_vendor/wasm32-wasip1/zakura" \
  "$WASI_SDK_PATH/bin/llvm-nm" wasi

echo "==> regenerating public fixtures with export_external_circuit_fixtures"
gen_dir="$tmp/generated-fixtures"
mkdir -p "$gen_dir"
gen_log="$tmp/fixture-export.log"
if ! (
  cd "$example"
  run_limited 900 cargo run --locked --release --example export_external_circuit_fixtures -- "$gen_dir"
) >"$gen_log" 2>&1; then
  cat "$gen_log" >&2
  fail "export_external_circuit_fixtures failed"
fi
grep -q '^external_fixture_export=ok ' "$gen_log" || {
  cat "$gen_log" >&2
  fail "fixture export missing completion marker"
}
for id in 0x20002 0x20003 0x20004; do
  grep -Eq "^exported=${id} .* verified=true$" "$gen_log" ||
    fail "fixture export missing verified profile $id"
done
python3 - "$fixture_dir" "$gen_dir" <<'PY'
import hashlib
import json
import os
import sys

fixture_dir, gen_dir = map(os.path.abspath, sys.argv[1:3])
manifest = json.load(open(os.path.join(fixture_dir, "manifest.json"), encoding="utf-8"))
expected_files = set()
for name, entry in manifest["circuits"].items():
    for key in ("proof", "instances", "vk_digest", "params_digest"):
        expected_files.add(entry[key]["file"])
actual_files = set(os.listdir(gen_dir))
if actual_files != expected_files:
    raise SystemExit(f"generated fixture files mismatch: {sorted(actual_files)}")
for name, entry in manifest["circuits"].items():
    for key in ("instances", "vk_digest", "params_digest"):
        path = os.path.join(gen_dir, entry[key]["file"])
        data = open(path, "rb").read()
        digest = hashlib.sha256(data).hexdigest()
        if digest != entry[key]["sha256"]:
            raise SystemExit(f"regenerated {entry[key]['file']} sha256 differs from checked-in pin")
    proof = open(os.path.join(gen_dir, entry["proof"]["file"]), "rb").read()
    if len(proof) != entry["proof"]["bytes"]:
        raise SystemExit(f"regenerated {entry['proof']['file']} length differs from pin")
print("regenerated fixture shape/digests match checked-in pin (proof bytes not required identical)")
PY
echo "fixture regeneration PASS"

echo "==> compiling and running Native Nim consumer"
native_bin="$tmp/external_consumer_native"
native_emit="$tmp/native-proofs"
wasi_emit="$tmp/wasi-proofs"
mkdir -p "$native_emit" "$wasi_emit"
if ! (
  cd "$repo_root"
  "$NIM_BIN" c --hints:off --warnings:off --path:"$repo_root/src" -d:release \
    -o:"$native_bin" "$example/nim/external_consumer.nim"
) >"$tmp/nim-native-build.log" 2>&1; then
  cat "$tmp/nim-native-build.log" >&2
  fail "Native Nim consumer compile failed"
fi
[[ -x "$native_bin" ]] || fail "Native Nim consumer binary missing"

validate_consumer_log() {
  local log="$1" label="$2" prove_mode="$3"
  [[ -s "$log" ]] || fail "$label: empty consumer log"
  if grep -q 'EXTERNAL_CHECK_FAIL' "$log"; then
    cat "$log" >&2
    fail "$label: check failure marker present"
  fi
  local executed failed_count pass_count profile_lines
  executed="$(awk '$1 == "EXTERNAL_TESTS_EXECUTED" && NF == 2 {count++; value=$2} END {if (count == 1) print value; else print ""}' "$log")"
  failed_count="$(awk '$1 == "EXTERNAL_TESTS_FAILED" && NF == 2 {count++; value=$2} END {if (count == 1) print value; else print ""}' "$log")"
  pass_count="$(grep -c '^NIM_EXTERNAL_CONSUMER=PASS$' "$log" || true)"
  profile_lines="$(grep -c '^EXTERNAL_PROFILE ' "$log" || true)"
  [[ "$executed" =~ ^[0-9]+$ ]] || { cat "$log" >&2; fail "$label: missing/invalid EXTERNAL_TESTS_EXECUTED"; }
  [[ "$executed" -ge 30 ]] || { cat "$log" >&2; fail "$label: too few checks ($executed)"; }
  [[ "$failed_count" == "0" ]] || { cat "$log" >&2; fail "$label: EXTERNAL_TESTS_FAILED must be 0 (got '$failed_count')"; }
  [[ "$pass_count" == "1" ]] || { cat "$log" >&2; fail "$label: missing/duplicate PASS marker"; }
  [[ "$profile_lines" == "3" ]] || { cat "$log" >&2; fail "$label: expected 3 profile summary lines"; }
  for id in 0x20002 0x20003 0x20004; do
    grep -qx "EXTERNAL_PROFILE $id fixture=pass prove=$prove_mode" "$log" ||
      { cat "$log" >&2; fail "$label: missing expected summary for $id ($prove_mode)"; }
  done
  echo "$label PASS: checks=$executed failed=0 profiles=3 prove=$prove_mode"
}

native_log="$tmp/native-consumer.log"
if ! run_limited "$run_timeout" "$native_bin" --emit "$native_emit" 2>&1 | tee "$native_log"; then
  fail "Native Nim consumer failed or timed out"
fi
validate_consumer_log "$native_log" "native consumer" "pass"
for stem in two-path-u128 two-path-u128-prf prf; do
  [[ -s "$native_emit/$stem.proof" ]] || fail "native emitted proof missing: $stem.proof"
done

echo "==> compiling WASI consumer (wasm32-wasip1)"
wrapper_c="$tmp/wasi_main.c"
wrapper_o="$tmp/wasi_main.o"
wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"
wasi_wasm="$tmp/external_consumer.wasm"
if ! (
  cd "$repo_root"
  "$NIM_BIN" c \
    --os:linux --cpu:wasm32 --cc:clang \
    "--clang.exe:$WASI_CLANG" \
    "--clang.linkerexe:$WASI_CLANG" \
    "--passC:--target=wasm32-wasip1" \
    "--passC:--sysroot=$WASI_SYSROOT" \
    "--passL:--target=wasm32-wasip1" \
    "--passL:--sysroot=$WASI_SYSROOT" \
    --mm:arc --threads:off --exceptions:goto \
    -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi -d:release \
    --noMain "--passL:$wrapper_o" \
    "--path:$repo_root/src" \
    "--nimcache:$tmp/nimcache-wasi" \
    "-o:$wasi_wasm" \
    "$example/nim/external_consumer.nim"
) >"$tmp/nim-wasi-build.log" 2>&1; then
  cat "$tmp/nim-wasi-build.log" >&2
  fail "WASI Nim consumer compile/link failed"
fi
[[ -s "$wasi_wasm" ]] || fail "WASI consumer wasm missing or empty"

echo "==> validating WASI imports/exports and consumer symbol closure"
wasi_validate_wasm_imports "$wasi_wasm"
llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
"$llvm_nm" "$wasi_wasm" >"$tmp/wasi.nm"
if grep -Fq 'undefined_weak:' "$tmp/wasi.nm"; then
  fail "WASI consumer wasm contains an unresolved weak symbol stub"
fi
for symbol in $expected_roots; do
  grep -Eq "(^|[[:space:]])[tT] ${symbol}\$" "$tmp/wasi.nm" ||
    fail "WASI consumer wasm does not define ${symbol}"
done
echo "WASI symbol closure PASS (all 15 external roots defined)"

echo "==> running WASI consumer under Wasmer ($($WASMER_BIN --version))"
wasi_log="$tmp/wasi-consumer.log"
if ! run_limited "$run_timeout" "$WASMER_BIN" run \
    --disable-cache \
    --deny-multiple-wasi-versions \
    --stack-size=1048576 \
    "--volume=$native_emit:/native-proofs" \
    "--volume=$wasi_emit:/out" \
    "$wasi_wasm" -- --verify-dir /native-proofs --emit /out \
    >"$wasi_log" 2>&1; then
  cat "$wasi_log" >&2
  fail "WASI Nim consumer failed or timed out under Wasmer"
fi
validate_consumer_log "$wasi_log" "WASI consumer" "pass"
for stem in two-path-u128 two-path-u128-prf prf; do
  [[ -s "$wasi_emit/$stem.proof" ]] || fail "WASI emitted proof missing: $stem.proof"
done

echo "==> verifying WASI-generated proofs on Native (reverse direction)"
native_verify_log="$tmp/native-verify-wasi.log"
if ! run_limited "$run_timeout" "$native_bin" --verify-dir "$wasi_emit" \
    >"$native_verify_log" 2>&1; then
  cat "$native_verify_log" >&2
  fail "Native verification of WASI-generated proofs failed"
fi
validate_consumer_log "$native_verify_log" "native reverse verify" "skipped"

echo "Zakura external Nim consumer gate passed (Native <-> WASI)"
