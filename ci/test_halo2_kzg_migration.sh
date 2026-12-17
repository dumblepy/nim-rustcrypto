#!/usr/bin/env bash
# T1b gate for the experimental Halo2 KZG/BN254 -> Pasta IPA migration example
# (`examples/halo2-kzg-migration`, circuit ids 0x2_1001 single / 0x2_1002 multi).
#
# Fail-closed coverage:
#   * independent Python validation of the checked-in public fixture manifest
#     (schema/revision/exact file set/no witness or PK/bytes+sha256/magics),
#   * core Zakura archive isolation (no `zakura_halo2_kzg_` roots),
#   * Rust integration tests (`cargo test --locked --release`),
#   * Native + wasm32-wasip1 prover staticlibs with the exact 10 C ABI roots,
#   * same-source Nim consumer (Native and wasm32-wasip1/Wasmer): fixture
#     verification/pins, negative mutations, legacy KZG rejection, lifecycle,
#     and Native<->WASI fresh public-proof exchange in both directions,
#   * verify-only staticlibs for Native/wasm32-wasip1/wasm32-unknown-unknown
#     with 10 ABI roots (2 prove stubs) and no forbidden prover internals,
#   * Bare Wasm (wasm32-unknown-unknown) verify-only final link probe validated
#     statically with ci/wasm/validate_wasm.py (link-only; NEVER executed).
#
# Usage: bash ci/test_halo2_kzg_migration.sh [--reuse-prepared]
#
# Environment overrides:
#   WASI_SDK_PATH (default /tmp/opencode/wasi-sdk)
#   WASMER / WASMER_BIN (default /tmp/opencode/wasmer-extract/bin/wasmer)
#   NIM (default nim)
#   HALO2_KZG_MIGRATION_TIMEOUT per consumer run, default 900s
#   HALO2_KZG_MIGRATION_BUILD_TIMEOUT cargo/rustc build timeout, default 1800s
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
example="$repo_root/examples/halo2-kzg-migration"
fixture_dir="$repo_root/tests/fixtures/halo2_kzg_migration"

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

fail() {
  printf 'test_halo2_kzg_migration: ERROR: %s\n' "$*" >&2
  exit 1
}

reuse_prepared=0
case $# in
  0) ;;
  1)
    [[ "$1" == "--reuse-prepared" ]] || fail "unknown argument: $1"
    reuse_prepared=1
    ;;
  *)
    fail "usage: $0 [--reuse-prepared]"
    ;;
esac

for tool in cargo rustc python3 timeout nim nm; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found on PATH: $tool"
done

# Honor the documented local toolchain defaults before pinned validation.
if [[ -z "${WASI_SDK_PATH:-}" ]]; then
  export WASI_SDK_PATH=/tmp/opencode/wasi-sdk
fi
if [[ -z "${WASMER:-}" ]]; then
  if [[ -n "${WASMER_BIN:-}" ]]; then
    export WASMER="$WASMER_BIN"
  else
    export WASMER=/tmp/opencode/wasmer-extract/bin/wasmer
  fi
fi

wasi_validate_toolchain
llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
[[ -x "$llvm_nm" ]] || fail "WASI SDK llvm-nm missing: $llvm_nm"

check_rust_target() {
  local target="$1"
  if command -v rustup >/dev/null 2>&1; then
    rustup target list --installed | grep -qx "$target" ||
      fail "Rust target not installed: $target"
  else
    local sysroot
    sysroot="$(rustc --print sysroot)"
    [[ -d "$sysroot/lib/rustlib/$target" ]] ||
      fail "Rust target std missing: $target"
  fi
}
check_rust_target wasm32-wasip1
check_rust_target wasm32-unknown-unknown

run_timeout="${HALO2_KZG_MIGRATION_TIMEOUT:-900}"
if ! [[ "$run_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "HALO2_KZG_MIGRATION_TIMEOUT must be a positive integer: $run_timeout"
fi
build_timeout="${HALO2_KZG_MIGRATION_BUILD_TIMEOUT:-1800}"
if ! [[ "$build_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "HALO2_KZG_MIGRATION_BUILD_TIMEOUT must be a positive integer: $build_timeout"
fi

run_limited() {
  local seconds="$1"
  shift
  timeout --signal=TERM --kill-after=15 "$seconds" "$@"
}

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base" || fail "failed to create temp base: $tmp_base"
tmp="$(mktemp -d "$tmp_base/halo2-kzg-migration-gate.XXXXXX")" ||
  fail "failed to create temp workspace under $tmp_base"
cleanup() {
  local status=$?
  rm -rf -- "$tmp"
  exit "$status"
}
trap cleanup EXIT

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
    manifest_bytes = open(manifest_path, "rb").read()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
except OSError as error:
    raise SystemExit(f"fixture manifest missing: {error}")
except (UnicodeDecodeError, json.JSONDecodeError) as error:
    raise SystemExit(f"fixture manifest invalid: {error}")

if manifest.get("schemaVersion") != 1:
    raise SystemExit("fixture manifest schemaVersion must be 1")
if manifest.get("revision") != "halo2-kzg-migration-pasta-ipa-fixtures-v1":
    raise SystemExit("fixture manifest revision mismatch")
if not isinstance(manifest.get("description"), str) or not manifest["description"]:
    raise SystemExit("fixture manifest missing description")
if "witness" not in str(manifest.get("witness_policy", "")).lower():
    raise SystemExit("fixture manifest missing no-witness policy")
statements = manifest.get("statement_descriptions")
if not isinstance(statements, dict) or set(statements) != {"single", "multi"}:
    raise SystemExit("fixture manifest statement_descriptions mismatch")

legacy_magics = (b"RCH2P1", b"RCH2V1", b"RCH2I1", b"RCH2")

expected = {
    "single": {
        "name": "halo2-kzg-single-ipa-migration",
        "circuit_id": 0x2_1001,
        "circuit_version": 1,
        "fixture_k": 8,
        "k_min": 8,
        "k_max": 10,
        "witness_len": 32,
        "instance_columns": [1],
        "public_values": 1,
        "circuit_digest": "a1" * 32,
        "public_value_columns": [[42]],
        "proof_bytes": 1280,
        "instances_bytes": 68,
        "vk_digest_hex": "aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d",
        "params_digest_hex": "d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64",
    },
    "multi": {
        "name": "halo2-kzg-multi-ipa-migration",
        "circuit_id": 0x2_1002,
        "circuit_version": 1,
        "fixture_k": 10,
        "k_min": 10,
        "k_max": 12,
        "witness_len": 32,
        "instance_columns": [2, 2],
        "public_values": 4,
        "circuit_digest": "b2" * 32,
        "public_value_columns": [[1, 2], [2, 4]],
        "proof_bytes": 1920,
        "instances_bytes": 168,
        "vk_digest_hex": "73324097f2e73c3b139cdeb22e7aef77800b4bf4cb3f891e30c78c4663dbfb34",
        "params_digest_hex": "a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d",
    },
}

if any(magic in manifest_bytes for magic in legacy_magics):
    raise SystemExit("fixture manifest contains legacy RCH2 magic")
if "witness" in os.path.basename(manifest_path).lower():
    raise SystemExit("manifest unexpectedly has a witness-like name")

circuits = manifest.get("circuits")
if not isinstance(circuits, dict):
    raise SystemExit("fixture manifest circuits must be an object")
if set(circuits) != set(expected):
    raise SystemExit(f"fixture manifest circuit set mismatch: {sorted(circuits)}")

referenced = {"manifest.json"}
for name, want in expected.items():
    entry = circuits[name]
    if not isinstance(entry, dict):
        raise SystemExit(f"{name}: circuit entry must be an object")
    if not isinstance(entry.get("description"), str) or not entry["description"]:
        raise SystemExit(f"{name}: missing description")
    for key in (
        "name", "circuit_id", "circuit_version", "fixture_k", "k_min", "k_max",
        "witness_len", "instance_columns", "public_values", "circuit_digest",
    ):
        if entry.get(key) != want[key]:
            raise SystemExit(f"{name}: manifest {key}={entry.get(key)!r} != {want[key]!r}")

    pv_columns = entry.get("public_value_columns_be_hex")
    expected_pv = want["public_value_columns"]
    if not isinstance(pv_columns, list) or len(pv_columns) != len(expected_pv):
        raise SystemExit(f"{name}: public_value_columns_be_hex column count mismatch")
    flat_values = b""
    for col_index, (column, expected_column) in enumerate(zip(pv_columns, expected_pv)):
        if not isinstance(column, list) or len(column) != len(expected_column):
            raise SystemExit(f"{name}: public value column {col_index} length mismatch")
        for value_hex, expected_value in zip(column, expected_column):
            expected_hex = f"{expected_value:064x}"
            if value_hex != expected_hex:
                raise SystemExit(
                    f"{name}: public value column {col_index} mismatch: {value_hex!r} != {expected_hex!r}"
                )
            flat_values += bytes.fromhex(value_hex)
    if len(flat_values) != want["public_values"] * 32:
        raise SystemExit(f"{name}: flattened public values length mismatch")

    for key, expected_bytes, expected_hex, kind in (
        ("proof", want["proof_bytes"], None, "proof"),
        ("instances", want["instances_bytes"], None, "instances"),
        ("vk_digest", 65, want["vk_digest_hex"], "digest"),
        ("params_digest", 65, want["params_digest_hex"], "digest"),
    ):
        meta = entry.get(key)
        if not isinstance(meta, dict):
            raise SystemExit(f"{name}: missing {key} metadata")
        expected_keys = {"bytes", "file", "sha256"} | ({"hex"} if kind == "digest" else set())
        if set(meta) != expected_keys:
            raise SystemExit(f"{name}: {key} metadata key set mismatch: {sorted(meta)}")
        filename = meta.get("file")
        if not isinstance(filename, str) or not filename or "/" in filename or "\\" in filename or ".." in filename:
            raise SystemExit(f"{name}: invalid {key} file name: {filename!r}")
        lowered = filename.lower()
        if any(token in lowered for token in ("witness", "secret", "proving", ".pk", "pk_")):
            raise SystemExit(f"{name}: forbidden witness/PK/secret fixture file: {filename}")
        referenced.add(filename)
        path = os.path.join(root, filename)
        if not os.path.isfile(path):
            raise SystemExit(f"{name}: fixture file missing: {filename}")
        data = open(path, "rb").read()
        if any(magic in data for magic in legacy_magics):
            raise SystemExit(f"{name}: new fixture {filename} contains legacy RCH2 magic")
        if meta.get("bytes") != expected_bytes or len(data) != expected_bytes:
            raise SystemExit(f"{name}: {key} byte length mismatch: {len(data)} != {expected_bytes}")
        digest = hashlib.sha256(data).hexdigest()
        if meta.get("sha256") != digest:
            raise SystemExit(f"{name}: {key} sha256 mismatch")
        if kind == "proof":
            if data[:8] != b"RCZKURPF":
                raise SystemExit(f"{name}: proof fixture missing RCZKURPF magic")
        elif kind == "instances":
            if data[:8] != b"RCZKURIN":
                raise SystemExit(f"{name}: instances fixture missing RCZKURIN magic")
            columns = want["instance_columns"]
            if len(data) != 32 + 4 * len(columns) + want["public_values"] * 32:
                raise SystemExit(f"{name}: instances canonical length mismatch")
            if int.from_bytes(data[8:12], "big") != 1:
                raise SystemExit(f"{name}: instances codec version mismatch")
            if int.from_bytes(data[12:16], "big") != 1:
                raise SystemExit(f"{name}: instances profile mismatch")
            if int.from_bytes(data[16:20], "big") != want["circuit_id"]:
                raise SystemExit(f"{name}: instances circuit id mismatch")
            if int.from_bytes(data[20:24], "big") != 1:
                raise SystemExit(f"{name}: instances circuit version mismatch")
            if int.from_bytes(data[24:28], "big") != want["fixture_k"]:
                raise SystemExit(f"{name}: instances k mismatch")
            if int.from_bytes(data[28:32], "big") != len(columns):
                raise SystemExit(f"{name}: instances column count mismatch")
            offset = 32
            decoded_values = b""
            for expected_count in columns:
                if int.from_bytes(data[offset:offset + 4], "big") != expected_count:
                    raise SystemExit(f"{name}: instances per-column count mismatch")
                offset += 4
                end = offset + expected_count * 32
                if end > len(data):
                    raise SystemExit(f"{name}: instances value region truncated")
                decoded_values += data[offset:end]
                offset = end
            if offset != len(data) or decoded_values != flat_values:
                raise SystemExit(f"{name}: instances public values differ from manifest")
        else:
            try:
                text = data.decode("ascii")
            except UnicodeDecodeError as error:
                raise SystemExit(f"{name}: {key} not ascii: {error}")
            if text != expected_hex + "\n" or meta.get("hex") != expected_hex:
                raise SystemExit(f"{name}: {key} digest text/hex mismatch")

actual = set(os.listdir(root))
if actual != referenced:
    raise SystemExit(
        f"fixture directory unexpected/missing files: actual={sorted(actual)} expected={sorted(referenced)}"
    )
print(f"fixture manifest ok: 2 circuits, {len(referenced) - 1} public fixture files, sha256/magics/no-witness verified")
PY
}

echo "==> validating checked-in public fixtures (independent pin)"
validate_fixture_manifest

core_vendor="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi"
prepare_core_bundle() {
  local target="$1" dir="$core_vendor/$1/zakura"
  if [[ "$reuse_prepared" == "0" && ! -f "$dir/manifest.json" ]]; then
    bash "$repo_root/ci/build_test_archives.sh" --target "$target" \
      --profile release --profile-label zakura --features full,zakura --policy any ||
      fail "core Zakura archive build failed for $target/zakura"
  fi
  [[ -d "$dir" ]] || fail "core Zakura archive bundle missing: $dir"
  [[ -f "$dir/manifest.json" ]] || fail "core Zakura manifest missing: $dir/manifest.json"
  compgen -G "$dir/librust_crypto_ffi_*.a" >/dev/null ||
    fail "core Zakura archive bundle has no archives: $dir"
}
prepare_core_bundle linux-x86_64
prepare_core_bundle wasm32-wasip1

core_isolation_check() {
  local dir="$1" tool="$2" label="$3"
  "$tool" -g --defined-only "$dir"/librust_crypto_ffi_*.a >"$tmp/core-$label.nm" 2>/dev/null ||
    fail "core archive symbol scan failed for $label: $dir"
  if grep -q 'zakura_halo2_kzg_' "$tmp/core-$label.nm"; then
    fail "core archive bundle contains consumer-owned zakura_halo2_kzg_ roots: $label"
  fi
  echo "core archive isolation PASS ($label): no zakura_halo2_kzg_ roots"
}
core_isolation_check "$core_vendor/linux-x86_64/zakura" nm native
core_isolation_check "$core_vendor/wasm32-wasip1/zakura" "$llvm_nm" wasi

unset CARGO_TARGET_DIR

echo "==> running Rust tests in examples/halo2-kzg-migration"
rust_test_log="$tmp/halo2-kzg-migration-cargo-test.log"
if ! (
  cd "$example"
  run_limited "$build_timeout" cargo test --locked --release -- --test-threads=1
) >"$rust_test_log" 2>&1; then
  cat "$rust_test_log" >&2
  fail "cargo test failed for examples/halo2-kzg-migration"
fi
rust_passed="$(awk '
  /^test result: FAILED/ { bad = 1 }
  /^test result: ok\./ {
    if ($4 !~ /^[0-9]+$/ || $6 !~ /^[0-9]+$/ || $8 !~ /^[0-9]+$/) {
      bad = 1
    } else {
      passed += $4
      failed += $6
      ignored += $8
    }
    lines += 1
  }
  END {
    if (bad || failed > 0 || ignored > 0 || lines == 0 || passed <= 0) {
      print "INVALID"
    } else {
      print passed
    }
  }
' "$rust_test_log")" || fail "failed to parse cargo test output"
if [[ "$rust_passed" == "INVALID" || ! "$rust_passed" =~ ^[0-9]+$ || "$rust_passed" -le 0 ]]; then
  cat "$rust_test_log" >&2
  fail "Rust tests did not report >0 passed, 0 failed/ignored"
fi
echo "Rust tests PASS: $rust_passed passed, 0 failed/ignored"

echo "==> building prover staticlibs (native + wasm32-wasip1)"
if ! (
  cd "$example"
  run_limited "$build_timeout" cargo build --locked --release --lib
) >"$tmp/build-native.log" 2>&1; then
  cat "$tmp/build-native.log" >&2
  fail "native prover staticlib build failed"
fi
if ! (
  cd "$example"
  run_limited "$build_timeout" cargo build --locked --release --target wasm32-wasip1 --lib
) >"$tmp/build-wasi.log" 2>&1; then
  cat "$tmp/build-wasi.log" >&2
  fail "wasm32-wasip1 prover staticlib build failed"
fi

native_archive="$example/target/release/libhalo2_kzg_migration.a"
wasi_archive="$example/target/wasm32-wasip1/release/libhalo2_kzg_migration.a"
[[ -s "$native_archive" ]] || fail "native consumer staticlib missing: $native_archive"
[[ -s "$wasi_archive" ]] || fail "wasm32-wasip1 consumer staticlib missing: $wasi_archive"

expected_roots="$(
  printf '%s\n' \
    zakura_halo2_kzg_single_prepare \
    zakura_halo2_kzg_single_prove \
    zakura_halo2_kzg_single_verify \
    zakura_halo2_kzg_single_verify_pinned \
    zakura_halo2_kzg_single_instances \
    zakura_halo2_kzg_multi_prepare \
    zakura_halo2_kzg_multi_prove \
    zakura_halo2_kzg_multi_verify \
    zakura_halo2_kzg_multi_verify_pinned \
    zakura_halo2_kzg_multi_instances | sort -u
)"

native_roots="$(nm -g --defined-only "$native_archive" |
  awk '$3 ~ /^zakura_halo2_kzg_/ {print $3}' | sort -u)" ||
  fail "native prover archive symbol scan failed"
wasm_roots="$("$llvm_nm" -g --defined-only "$wasi_archive" 2>/dev/null |
  awk '$3 ~ /^zakura_halo2_kzg_/ {print $3}' | sort -u)" ||
  fail "wasm32-wasip1 prover archive symbol scan failed"
[[ "$native_roots" == "$expected_roots" ]] || {
  printf 'native consumer roots mismatch:\n%s\n' "$native_roots" >&2
  fail "native prover archive C ABI roots mismatch"
}
[[ "$wasm_roots" == "$expected_roots" ]] || {
  printf 'wasm32-wasip1 consumer roots mismatch:\n%s\n' "$wasm_roots" >&2
  fail "wasm32-wasip1 prover archive C ABI roots mismatch"
}
echo "prover archive roots PASS: 10 roots on native + wasm32-wasip1"

prover_manifest="$example/nim/halo2_kzg_migration_manifest.json"
verifyonly_manifest="$example/nim/halo2_kzg_migration_verifyonly_manifest.json"
resolver="$example/nim/resolve_halo2_kzg_migration_manifest.py"
[[ -f "$prover_manifest" ]] || fail "prover manifest missing: $prover_manifest"
[[ -f "$verifyonly_manifest" ]] || fail "verify-only manifest missing: $verifyonly_manifest"
[[ -f "$resolver" ]] || fail "manifest resolver missing: $resolver"

resolved="$(python3 "$resolver" "$prover_manifest" --target linux-x86_64)" ||
  fail "resolver failed for prover/linux-x86_64"
[[ "$resolved" == "$native_archive "* ]] ||
  fail "prover manifest did not select native archive: $resolved"
[[ "$resolved" != *"--whole-archive"* ]] || fail "resolver emitted --whole-archive"
resolved="$(python3 "$resolver" "$prover_manifest" --target wasm32-wasip1)" ||
  fail "resolver failed for prover/wasm32-wasip1"
[[ "$resolved" == "$wasi_archive" ]] ||
  fail "prover manifest did not select wasm32-wasip1 archive: $resolved"
if python3 "$resolver" "$prover_manifest" --target wasm32-unknown-unknown >/dev/null 2>&1; then
  fail "prover manifest unexpectedly accepts wasm32-unknown-unknown"
fi
if python3 "$resolver" "$prover_manifest" --target not-a-target >/dev/null 2>&1; then
  fail "resolver accepted an unknown target"
fi
if python3 "$resolver" "$prover_manifest" >/dev/null 2>&1; then
  fail "resolver accepted a missing --target"
fi
printf '{"schemaVersion": 2, "targets": {}}' >"$tmp/bad-manifest.json"
if python3 "$resolver" "$tmp/bad-manifest.json" --target linux-x86_64 >/dev/null 2>&1; then
  fail "resolver accepted an unsupported manifest schema"
fi
echo "consumer manifest resolver PASS (targets + fail-closed negatives)"

native_bin="$tmp/halo2_kzg_consumer_native"
native_emit="$tmp/native-proofs"
wasi_emit="$tmp/wasi-proofs"
mkdir -p "$native_emit" "$wasi_emit"

validated_checks=""
validate_consumer_log() {
  local log="$1" label="$2" prove_mode="$3" expect_cross="$4"
  [[ -s "$log" ]] || { cat "$log" >&2; fail "$label: empty consumer log"; }
  if grep -q '^HALO2_KZG_MIGRATION_CHECK_FAIL ' "$log"; then
    cat "$log" >&2
    fail "$label: check failure marker present"
  fi
  local executed failed_count pass_count profile_count cross_count
  executed="$(awk '$1 == "HALO2_KZG_MIGRATION_TESTS_EXECUTED" && NF == 2 {count++; value=$2} END {if (count == 1) print value; else print ""}' "$log")"
  failed_count="$(awk '$1 == "HALO2_KZG_MIGRATION_TESTS_FAILED" && NF == 2 {count++; value=$2} END {if (count == 1) print value; else print ""}' "$log")"
  pass_count="$(grep -c '^NIM_HALO2_KZG_MIGRATION=PASS$' "$log" || true)"
  profile_count="$(grep -c '^HALO2_KZG_MIGRATION_PROFILE ' "$log" || true)"
  cross_count="$(grep -c '^HALO2_KZG_MIGRATION_CROSS ' "$log" || true)"
  [[ "$executed" =~ ^[0-9]+$ ]] || { cat "$log" >&2; fail "$label: missing/invalid executed count"; }
  [[ "$executed" -gt 0 ]] || { cat "$log" >&2; fail "$label: zero executed checks"; }
  [[ "$failed_count" == "0" ]] || { cat "$log" >&2; fail "$label: failed count must be 0 (got '$failed_count')"; }
  [[ "$pass_count" == "1" ]] || { cat "$log" >&2; fail "$label: missing/duplicate PASS marker"; }
  [[ "$profile_count" == "2" ]] || { cat "$log" >&2; fail "$label: expected 2 profile summary lines"; }
  grep -qx "HALO2_KZG_MIGRATION_PROFILE 0x21001 fixture=pass prove=$prove_mode" "$log" ||
    { cat "$log" >&2; fail "$label: missing single profile summary"; }
  grep -qx "HALO2_KZG_MIGRATION_PROFILE 0x21002 fixture=pass prove=$prove_mode" "$log" ||
    { cat "$log" >&2; fail "$label: missing multi profile summary"; }
  if [[ "$expect_cross" == "1" ]]; then
    [[ "$cross_count" == "2" ]] || { cat "$log" >&2; fail "$label: expected 2 cross-target summary lines"; }
    grep -qx "HALO2_KZG_MIGRATION_CROSS 0x21001 verify=pass" "$log" ||
      { cat "$log" >&2; fail "$label: missing single cross-target summary"; }
    grep -qx "HALO2_KZG_MIGRATION_CROSS 0x21002 verify=pass" "$log" ||
      { cat "$log" >&2; fail "$label: missing multi cross-target summary"; }
  else
    [[ "$cross_count" == "0" ]] || { cat "$log" >&2; fail "$label: unexpected cross-target summary"; }
  fi
  validated_checks="$executed"
  echo "$label PASS: checks=$executed failed=0 profiles=2 prove=$prove_mode cross=$expect_cross"
}

validate_emitted_proofs() {
  local dir="$1" target="$2"
  [[ -d "$dir" ]] || fail "emitted proof directory missing: $dir"
  python3 - "$dir" "$target" <<'PY'
import os
import sys

root, target = sys.argv[1], sys.argv[2]
expected = {
    f"single-{target}.proof": 1280,
    f"multi-{target}.proof": 1920,
}
files = set(os.listdir(root))
if files != set(expected):
    raise SystemExit(
        f"emitted proof file set mismatch: actual={sorted(files)} expected={sorted(expected)}"
    )
for name, expected_size in expected.items():
    if "witness" in name.lower():
        raise SystemExit(f"forbidden witness-like emitted file: {name}")
    data = open(os.path.join(root, name), "rb").read()
    if len(data) != expected_size or data[:8] != b"RCZKURPF":
        raise SystemExit(
            f"emitted {name} invalid: bytes={len(data)} magic={data[:8]!r}"
        )
print(f"emitted public proofs ok: target={target} files=2 magic=RCZKURPF no-witness")
PY
}

echo "==> compiling Native Nim consumer (type-first wrappers)"
if ! (
  cd "$repo_root"
  run_limited "$build_timeout" "$NIM_BIN" c --hints:off --warnings:off \
    --path:"$repo_root/src" --path:"$example/nim" -d:release \
    -o:"$native_bin" "$example/nim/consumer.nim"
) >"$tmp/nim-native-build.log" 2>&1; then
  cat "$tmp/nim-native-build.log" >&2
  fail "Native Nim consumer compile failed"
fi
[[ -x "$native_bin" ]] || fail "Native Nim consumer binary missing"

native_emit_checks=0
native_verify_checks=0
wasi_emit_checks=0
wasi_verify_checks=0

native_log="$tmp/native-emit.log"
if ! run_limited "$run_timeout" "$native_bin" --emit "$native_emit" \
    >"$native_log" 2>&1; then
  cat "$native_log" >&2
  fail "Native Nim consumer --emit failed or timed out"
fi
validate_consumer_log "$native_log" "native consumer --emit" "pass" "0"
native_emit_checks="$validated_checks"
validate_emitted_proofs "$native_emit" "native"

echo "==> compiling WASI Nim consumer (same source, wasm32-wasip1)"
wrapper_c="$tmp/wasi_main.c"
wrapper_o="$tmp/wasi_main.o"
wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"
wasi_wasm="$tmp/halo2_kzg_migration_consumer.wasm"
if ! (
  cd "$repo_root"
  run_limited "$build_timeout" "$NIM_BIN" c \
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
    "--path:$example/nim" \
    "--nimcache:$tmp/nimcache-wasi" \
    "-o:$wasi_wasm" \
    "$example/nim/consumer.nim"
) >"$tmp/nim-wasi-build.log" 2>&1; then
  cat "$tmp/nim-wasi-build.log" >&2
  fail "WASI Nim consumer compile/link failed"
fi
[[ -s "$wasi_wasm" ]] || fail "WASI consumer wasm missing or empty"

echo "==> validating WASI imports/exports and consumer symbol closure"
wasi_validate_wasm_imports "$wasi_wasm"
"$llvm_nm" "$wasi_wasm" >"$tmp/wasi-consumer.nm"
if grep -Fq 'undefined_weak:' "$tmp/wasi-consumer.nm"; then
  fail "WASI consumer wasm contains unresolved weak symbol stub"
fi
for symbol in $expected_roots; do
  grep -Eq "(^|[[:space:]])[tT] ${symbol}\$" "$tmp/wasi-consumer.nm" ||
    fail "WASI consumer wasm does not define ${symbol}"
done
echo "WASI symbol closure PASS (all 10 prover C ABI roots defined)"

wasi_log="$tmp/wasi-emit.log"
if ! run_limited "$run_timeout" "$WASMER_BIN" run \
    --disable-cache \
    --deny-multiple-wasi-versions \
    --stack-size=1048576 \
    "--volume=$wasi_emit:/out" \
    "$wasi_wasm" -- --emit /out \
    >"$wasi_log" 2>&1; then
  cat "$wasi_log" >&2
  fail "WASI Nim consumer --emit failed or timed out under Wasmer"
fi
validate_consumer_log "$wasi_log" "WASI consumer --emit" "pass" "0"
wasi_emit_checks="$validated_checks"
validate_emitted_proofs "$wasi_emit" "wasi"

echo "==> Native verifying WASI-emitted proofs (reverse direction)"
native_verify_log="$tmp/native-verify-wasi.log"
if ! run_limited "$run_timeout" "$native_bin" --verify-dir "$wasi_emit" \
    >"$native_verify_log" 2>&1; then
  cat "$native_verify_log" >&2
  fail "Native verification of WASI-emitted proofs failed or timed out"
fi
validate_consumer_log "$native_verify_log" "native verify WASI proofs" "skipped" "1"
native_verify_checks="$validated_checks"

echo "==> WASI verifying Native-emitted proofs (forward direction)"
wasi_verify_log="$tmp/wasi-verify-native.log"
if ! run_limited "$run_timeout" "$WASMER_BIN" run \
    --disable-cache \
    --deny-multiple-wasi-versions \
    --stack-size=1048576 \
    "--volume=$native_emit:/native-proofs" \
    "$wasi_wasm" -- --verify-dir /native-proofs \
    >"$wasi_verify_log" 2>&1; then
  cat "$wasi_verify_log" >&2
  fail "WASI verification of Native-emitted proofs failed or timed out"
fi
validate_consumer_log "$wasi_verify_log" "WASI verify native proofs" "skipped" "1"
wasi_verify_checks="$validated_checks"

echo "==> building verify-only staticlibs (native, wasm32-wasip1, wasm32-unknown-unknown)"
verifyonly_target_dir="$example/target/verifyonly"
if ! (
  cd "$example"
  run_limited "$build_timeout" cargo build --locked --release --lib \
    --features verify-only --target-dir "$verifyonly_target_dir"
) >"$tmp/build-verifyonly-native.log" 2>&1; then
  cat "$tmp/build-verifyonly-native.log" >&2
  fail "native verify-only staticlib build failed"
fi
if ! (
  cd "$example"
  run_limited "$build_timeout" cargo build --locked --release --lib \
    --features verify-only --target wasm32-wasip1 --target-dir "$verifyonly_target_dir"
) >"$tmp/build-verifyonly-wasi.log" 2>&1; then
  cat "$tmp/build-verifyonly-wasi.log" >&2
  fail "wasm32-wasip1 verify-only staticlib build failed"
fi
if ! (
  cd "$example"
  run_limited "$build_timeout" cargo build --locked --release --lib \
    --features verify-only --target wasm32-unknown-unknown --target-dir "$verifyonly_target_dir"
) >"$tmp/build-verifyonly-bare.log" 2>&1; then
  cat "$tmp/build-verifyonly-bare.log" >&2
  fail "wasm32-unknown-unknown verify-only staticlib build failed"
fi

vo_native="$verifyonly_target_dir/release/libhalo2_kzg_migration.a"
vo_wasi="$verifyonly_target_dir/wasm32-wasip1/release/libhalo2_kzg_migration.a"
vo_bare="$verifyonly_target_dir/wasm32-unknown-unknown/release/libhalo2_kzg_migration.a"
for archive in "$vo_native" "$vo_wasi" "$vo_bare"; do
  [[ -s "$archive" ]] || fail "verify-only staticlib missing: $archive"
done

for target in linux-x86_64 wasm32-wasip1 wasm32-unknown-unknown; do
  case "$target" in
    linux-x86_64) expected="$vo_native"; expected_prover="$native_archive" ;;
    wasm32-wasip1) expected="$vo_wasi"; expected_prover="$wasi_archive" ;;
    wasm32-unknown-unknown) expected="$vo_bare"; expected_prover="" ;;
  esac
  resolved="$(python3 "$resolver" "$verifyonly_manifest" --target "$target")" ||
    fail "verify-only manifest resolver failed for $target"
  case "$target" in
    linux-x86_64)
      [[ "$resolved" == "$expected "* ]] ||
        fail "verify-only manifest selected unexpected archive for $target: $resolved"
      ;;
    wasm32-wasip1|wasm32-unknown-unknown)
      [[ "$resolved" == "$expected" ]] ||
        fail "verify-only manifest selected unexpected archive for $target: $resolved"
      ;;
  esac
  if [[ -n "$expected_prover" ]]; then
    resolved_prover="$(python3 "$resolver" "$prover_manifest" --target "$target")" ||
      fail "prover manifest resolver failed for $target"
    case "$target" in
      linux-x86_64)
        [[ "$resolved_prover" == "$expected_prover "* ]] ||
          fail "prover manifest was changed for $target: $resolved_prover"
        ;;
      *)
        [[ "$resolved_prover" == "$expected_prover" ]] ||
          fail "prover manifest was changed for $target: $resolved_prover"
        ;;
    esac
  fi
done
echo "resolver target selection PASS (prover + verify-only, prover manifest untouched)"

scan_verifyonly_archive() {
  local archive="$1" tool="$2" label="$3"
  "$tool" -g --defined-only "$archive" >"$tmp/vo-$label.nm" 2>/dev/null ||
    fail "verify-only archive symbol scan failed for $label"
  awk '$3 ~ /^zakura_halo2_kzg_/ {print $3}' "$tmp/vo-$label.nm" | sort -u \
    >"$tmp/vo-$label.roots"
  local actual
  actual="$(cat "$tmp/vo-$label.roots")"
  [[ "$actual" == "$expected_roots" ]] || {
    printf 'verify-only roots mismatch for %s:\n%s\n' "$label" "$actual" >&2
    fail "verify-only archive C ABI roots mismatch for $label"
  }
  local prove_count
  prove_count="$(grep -c '_prove$' "$tmp/vo-$label.roots" || true)"
  [[ "$prove_count" == "2" ]] ||
    fail "$label: expected 2 prove ABI stub roots, found $prove_count"

  python3 - "$tmp/vo-$label.nm" "$label" <<'PY'
import re
import sys

path, label = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8", errors="replace").read()
forbidden = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover)"
)
hits = sorted({
    line.split()[-1]
    for line in text.splitlines()
    if line.strip() and forbidden.search(line)
})
if hits:
    raise SystemExit(f"{label}: forbidden prover/PK/secret-RNG symbols: {hits[:8]}")
allowed_helpers = ("keygen_vk", "SynthesisBackend", "WitnessCollection", "AdviceWitness")
helper_hits = sorted({
    line.split()[-1]
    for line in text.splitlines()
    if line.strip() and any(token in line for token in allowed_helpers)
})
if helper_hits:
    preview = ", ".join(hit[:80] for hit in helper_hits[:3])
    print(f"{label}: allowed upstream VK/prepare helpers present "
          f"({len(helper_hits)}; e.g. {preview})")
print(f"{label}: forbidden prover/PK/secret-RNG symbols absent")
PY
  echo "verify-only archive PASS: $label roots=10 prove_stubs=2"
}
scan_verifyonly_archive "$vo_native" nm native
scan_verifyonly_archive "$vo_wasi" "$llvm_nm" wasi
scan_verifyonly_archive "$vo_bare" "$llvm_nm" bare

echo "==> Bare Wasm (wasm32-unknown-unknown) verify-only final link (link-only, never executed)"
rust_sysroot="$(rustc --print sysroot)"
rust_host="$(rustc -vV | sed -n 's/^host: //p')"
rust_bin="$rust_sysroot/lib/rustlib/$rust_host/bin"
rust_lld="$rust_bin/rust-lld"
[[ -x "$rust_lld" ]] || fail "rust-lld missing: $rust_lld"

bare_object="$tmp/verifyonly_halo2_kzg_probe.o"
bare_wasm="$tmp/verifyonly_halo2_kzg_probe.wasm"
if ! run_limited "$build_timeout" rustc --edition=2024 \
    --target wasm32-unknown-unknown --crate-type=lib --emit=obj \
    -C opt-level=3 -C panic=abort \
    -o "$bare_object" "$example/bare/verifyonly_probe.rs" \
    >"$tmp/bare-rustc.log" 2>&1; then
  cat "$tmp/bare-rustc.log" >&2
  fail "Bare verify-only probe compilation failed"
fi
[[ -s "$bare_object" ]] || fail "Bare verify-only probe object missing"
if ! run_limited "$build_timeout" "$rust_lld" -flavor wasm --no-entry --gc-sections \
    --export-memory --stack-first -z stack-size=1048576 --strip-debug -O3 \
    --export=verifyonly_halo2_kzg_probe \
    -o "$bare_wasm" "$bare_object" "$vo_bare" "$vo_bare" \
    >"$tmp/bare-link.log" 2>&1; then
  cat "$tmp/bare-link.log" >&2
  fail "Bare verify-only final link failed"
fi
[[ -s "$bare_wasm" ]] || fail "Bare verify-only final wasm missing"

if ! python3 "$repo_root/ci/wasm/validate_wasm.py" \
    --wasm "$bare_wasm" \
    --import-allowlist "$repo_root/ci/wasm/import_allowlist.txt" \
    --nm "$llvm_nm" \
    --require-export memory \
    --require-func-export verifyonly_halo2_kzg_probe \
    --require-symbol verifyonly_halo2_kzg_probe \
    --require-symbol rustcrypto_zakura_release \
    --require-symbol zakura_halo2_kzg_single_prepare \
    --require-symbol zakura_halo2_kzg_single_verify \
    --require-symbol zakura_halo2_kzg_single_verify_pinned \
    --require-symbol zakura_halo2_kzg_single_instances \
    --require-symbol zakura_halo2_kzg_multi_prepare \
    --require-symbol zakura_halo2_kzg_multi_verify \
    --require-symbol zakura_halo2_kzg_multi_verify_pinned \
    --require-symbol zakura_halo2_kzg_multi_instances \
    --forbid-symbol-regex 'create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover' \
    --json-out "$tmp/bare_validation.json" >"$tmp/bare-validation.log" 2>&1; then
  cat "$tmp/bare-validation.log" >&2
  fail "Bare verify-only final wasm validation failed"
fi
"$llvm_nm" "$bare_wasm" >"$tmp/bare-probe.nm"
if grep -Eq '(^|[[:space:]])[tT] zakura_halo2_kzg_[a-z0-9_]+_prove$' "$tmp/bare-probe.nm"; then
  fail "Bare verify-only probe unexpectedly linked unreferenced prove stub roots"
fi
bare_summary="$(python3 - "$tmp/bare_validation.json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
exports = [item["name"] for item in report["exports"]]
imports = [f"{item['module']}::{item['name']}" for item in report["imports"]]
print(
    f"bytes={report['size']} sha256={report['sha256']} "
    f"imports={len(imports)} exports={len(exports)} "
    f"export_names={','.join(exports)}"
)
PY
)" || fail "failed to summarize Bare validation report"
echo "Bare verify-only final link PASS (link-only, never executed): $bare_summary"
echo "  verify-only probe: 8 non-prove verifier roots + release retained; prove stubs GC'd; forbidden symbols absent"

echo
echo "PASS: Halo2 KZG/BN254 -> Pasta IPA migration gate completed"
echo "  fixture validation: 2 circuits, 8 public fixture files, exact sha256/magics"
echo "  core archive isolation: no zakura_halo2_kzg_ roots (native + wasm32-wasip1)"
echo "  rust tests: $rust_passed passed, 0 failed/ignored"
echo "  prover archives: 10 C ABI roots each (native + wasm32-wasip1)"
echo "  native consumer checks: emit=$native_emit_checks reverse_verify=$native_verify_checks"
echo "  wasi consumer checks: emit=$wasi_emit_checks reverse_verify=$wasi_verify_checks"
echo "  Native<->WASI interop: both directions PASS (single 0x21001 + multi 0x21002)"
echo "  verify-only archives: 10 roots (2 prove stubs), forbidden internals absent (native/wasi/bare)"
echo "  Bare Wasm: $bare_summary (NOT executed)"
echo "  tools: $( "$NIM_BIN" --version 2>&1 | head -n 1 )"
echo "  tools: $(rustc --version)"
echo "  tools: $(cargo --version)"
echo "  tools: $($WASMER_BIN --version)"
echo "  tools: WASI SDK $WASI_SDK_PATH"
