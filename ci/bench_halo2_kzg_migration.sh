#!/usr/bin/env bash
# Reproducible Native + Wasmer/WASI benchmark for the experimental Halo2
# KZG/BN254 -> Pasta IPA / Plonky3 FRI migration profiles (#121), using the
# same Nim measurement design and wait4(2) helper for both implementations.
#
# Measured profiles (common statement for IPA multi v2 and FRI rev2):
#   * IPA 0x2_1001 version 1 single (k=8, 1 logical row, [42], proof 1280 B)
#   * IPA 0x2_1002 version 2 multi common statement (k=10, 256 logical rows,
#     public columns [1,2] [2,4], proof 3008 B, 16-bit range on a, b=2a,
#     progression 0..254 without wrap)
#   * FRI external AIR (10,2) revision 2 same common statement (256 logical
#     rows, committed_degree_bits=9, public flattened [1,2,2,4], 16-byte
#     witness advice0_start=1/advice1_start=2, hiding FRI over Goldilocks)
#
# Historical v1 JSONL records (fixture revision ...-v1, IPA multi version 1,
# proof 1920 B) are preserved byte-for-byte at the top of the output file and
# are never reused as evidence for the new revision. New records use schema
# `halo2-kzg-migration-bench-v2` and explicitly distinguish implementation,
# revision/profile pins, fixture set and common-statement comparison metadata.
#
# Every profile is run in its own fresh process per target: Native
# (RAYON_NUM_THREADS=1) and Wasmer/WASI (wasm32-wasip1, serial) in separate
# wait4(2)-measured helper processes with a hard timeout. runs >= 20 and
# warmup >= 2 are enforced fail-closed (environment overrides still >= 20/>= 2).
#
# Environment:
#   WASI_SDK_PATH              WASI SDK 35 path (default /tmp/opencode/wasi-sdk)
#   WASMER                     Wasmer 7.6.0 executable
#                              (default /tmp/opencode/wasmer-extract/bin/wasmer)
#   NIM                        Nim 2.2.12 executable (default nim on PATH)
#   HALO2_KZG_BENCH_RUNS       measured runs per profile (default 20; >=20)
#   HALO2_KZG_BENCH_WARMUP     warmup iterations (default 2; >=2)
#   HALO2_KZG_BENCH_TIMEOUT    per-process run timeout seconds (default 7200)
#   HALO2_KZG_BENCH_BUILD_TIMEOUT build timeout seconds (default 1800)
#   HALO2_KZG_BENCH_OUT        optional JSONL output path; default is
#                              docs/engineering/halo2-kzg-migration-benchmark.jsonl
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
example_ipa="$repo_root/examples/halo2-kzg-migration"
example_fri="$repo_root/examples/plonky3-external-air"
fixture_dir="$repo_root/tests/fixtures/halo2_kzg_migration"
fri_fixture_dir="$fixture_dir/fri"

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

fail() {
  printf 'bench_halo2_kzg_migration: ERROR: %s\n' "$*" >&2
  exit 1
}

for tool in cargo rustc python3 nim timeout nm; do
  wasi_require_command "$tool"
done

if [[ -z "${WASI_SDK_PATH:-}" ]]; then
  export WASI_SDK_PATH=/tmp/opencode/wasi-sdk
fi
if [[ -z "${WASMER:-}" ]]; then
  export WASMER=/tmp/opencode/wasmer-extract/bin/wasmer
fi

unset CARGO_TARGET_DIR
wasi_validate_toolchain
llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
[[ -x "$llvm_nm" ]] || fail "WASI SDK llvm-nm missing: $llvm_nm"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target="linux-x86_64" ;;
  *)
    fail "unsupported Native benchmark host: $(uname -s)-$(uname -m) (expected container Ubuntu Linux x86_64)"
    ;;
esac

runs="${HALO2_KZG_BENCH_RUNS:-20}"
warmup="${HALO2_KZG_BENCH_WARMUP:-2}"
bench_timeout="${HALO2_KZG_BENCH_TIMEOUT:-7200}"
build_timeout="${HALO2_KZG_BENCH_BUILD_TIMEOUT:-1800}"
if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  fail "HALO2_KZG_BENCH_RUNS must be an integer >= 20 (got '$runs')"
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  fail "HALO2_KZG_BENCH_WARMUP must be an integer >= 2 (got '$warmup')"
fi
if ! [[ "$bench_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "HALO2_KZG_BENCH_TIMEOUT must be a positive integer (got '$bench_timeout')"
fi
if ! [[ "$build_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "HALO2_KZG_BENCH_BUILD_TIMEOUT must be a positive integer (got '$build_timeout')"
fi

default_out="$repo_root/docs/engineering/halo2-kzg-migration-benchmark.jsonl"
out="${HALO2_KZG_BENCH_OUT:-$default_out}"
case "$out" in
  /*) ;;
  *) out="$repo_root/$out" ;;
esac
mkdir -p "$(dirname "$out")"

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base" || fail "failed to create temporary base directory: $temp_base"
work_root="$(mktemp -d "$temp_base/halo2-kzg-migration-bench.XXXXXX")" || \
  fail "failed to create temporary workspace under: $temp_base"
cleanup() {
  rm -rf -- "$work_root"
}
trap cleanup EXIT

[[ -d "$fixture_dir" ]] || fail "fixture directory missing: $fixture_dir"
[[ -f "$fixture_dir/manifest.json" ]] || fail "fixture manifest missing: $fixture_dir/manifest.json"
[[ -f "$fri_fixture_dir/manifest.json" ]] || fail "FRI fixture manifest missing: $fri_fixture_dir/manifest.json"

echo "==> Validating checked-in IPA migration fixtures" >&2
python3 - "$fixture_dir" <<'PY'
import hashlib
import json
import os
import sys

root = sys.argv[1]
manifest_path = os.path.join(root, "manifest.json")
try:
    manifest_bytes = open(manifest_path, "rb").read()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
    raise SystemExit(f"fixture manifest invalid/missing: {error}")

if manifest.get("schemaVersion") != 1:
    raise SystemExit("fixture manifest schemaVersion mismatch")
if manifest.get("revision") != "halo2-kzg-migration-pasta-ipa-fixtures-v2":
    raise SystemExit("fixture manifest revision mismatch")
if "witness" not in str(manifest.get("witness_policy", "")).lower():
    raise SystemExit("fixture manifest witness policy missing")
if set(manifest.get("statement_descriptions", {})) != {"single", "multi"}:
    raise SystemExit("fixture manifest statement_descriptions mismatch")
circuits = manifest.get("circuits")
if not isinstance(circuits, dict) or set(circuits) != {"single", "multi"}:
    raise SystemExit("fixture manifest circuit set mismatch")

expected = {
    "single": {
        "name": "halo2-kzg-single-ipa-migration",
        "circuit_id": 0x2_1001, "circuit_version": 1, "fixture_k": 8,
        "k_min": 8, "k_max": 10, "witness_len": 32,
        "instance_columns": [1], "public_values": 1,
        "circuit_digest": "a1" * 32,
        "proof_bytes": 1280, "instances_bytes": 68,
        "vk_digest_hex": "aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d",
        "params_digest_hex": "d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64",
    },
    "multi": {
        "name": "halo2-kzg-multi-ipa-migration-v2",
        "circuit_id": 0x2_1002, "circuit_version": 2, "fixture_k": 10,
        "k_min": 10, "k_max": 12, "witness_len": 32,
        "instance_columns": [2, 2], "public_values": 4,
        "circuit_digest": "9972b56b2a9939f1b8847483a682450a03b50badd63c8d4f10fe2b01dbca8eb2",
        "proof_bytes": 3008, "instances_bytes": 168,
        "vk_digest_hex": "1f55b797f9fcfcd7ec07c28aae18f1c3801f896ed9f3e7bd3f16171e85c9f3d7",
        "params_digest_hex": "a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d",
    },
}
for name, want in expected.items():
    entry = circuits[name]
    for key in ("name", "circuit_id", "circuit_version", "fixture_k",
                "k_min", "k_max", "witness_len", "instance_columns",
                "public_values", "circuit_digest"):
        if entry.get(key) != want[key]:
            raise SystemExit(f"{name}: manifest {key} mismatch")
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
        path = os.path.join(root, filename)
        try:
            data = open(path, "rb").read()
        except OSError as error:
            raise SystemExit(f"{name}: missing fixture file {filename}: {error}")
        if len(data) != expected_bytes or meta.get("bytes") != expected_bytes:
            raise SystemExit(f"{name}: {key} byte length mismatch")
        if hashlib.sha256(data).hexdigest() != meta.get("sha256"):
            raise SystemExit(f"{name}: {key} sha256 mismatch")
        if kind == "proof" and data[:8] != b"RCZKURPF":
            raise SystemExit(f"{name}: proof magic mismatch")
        if kind == "instances":
            if data[:8] != b"RCZKURIN":
                raise SystemExit(f"{name}: instances magic mismatch")
            if int.from_bytes(data[16:20], "big") != want["circuit_id"]:
                raise SystemExit(f"{name}: instances circuit id mismatch")
            if int.from_bytes(data[20:24], "big") != want["circuit_version"]:
                raise SystemExit(f"{name}: instances circuit version mismatch")
            if int.from_bytes(data[24:28], "big") != want["fixture_k"]:
                raise SystemExit(f"{name}: instances k mismatch")
        if kind == "digest":
            text = data.decode("ascii")
            if text != expected_hex + "\n" or meta.get("hex") != expected_hex:
                raise SystemExit(f"{name}: {key} digest text/hex mismatch")
print("IPA fixture manifest ok: revision, bytes, sha256, digests, magics verified")
PY

echo "==> Validating checked-in FRI rev2 migration fixtures" >&2
python3 - "$fri_fixture_dir" <<'PY'
import hashlib
import json
import os
import sys

root = sys.argv[1]
manifest_path = os.path.join(root, "manifest.json")
try:
    manifest_bytes = open(manifest_path, "rb").read()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
    raise SystemExit(f"FRI fixture manifest invalid/missing: {error}")

if manifest.get("schemaVersion") != 1:
    raise SystemExit("FRI fixture manifest schemaVersion mismatch")
if manifest.get("revision") != "halo2-kzg-migration-fri-fixtures-v1":
    raise SystemExit("FRI fixture manifest revision mismatch")
if manifest.get("current_air_revision") != 2:
    raise SystemExit("FRI fixture manifest current_air_revision mismatch")
if "witness" not in str(manifest.get("witness_policy", "")).lower():
    raise SystemExit("FRI fixture manifest witness policy missing")
entries = manifest.get("entries")
if not isinstance(entries, dict) or entries.get("v2", {}).get("role") != "current":
    raise SystemExit("FRI fixture manifest v2 current entry missing")
v2 = entries["v2"]
if v2.get("air_id") != 10 or v2.get("air_revision") != 2:
    raise SystemExit("FRI fixture manifest v2 AIR identity mismatch")
if v2.get("public_values") != 4 or v2.get("witness_bytes") != 16:
    raise SystemExit("FRI fixture manifest v2 schema sizes mismatch")

expected_digest = "35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d"
for key, expected_bytes in (("descriptor", 334), ("descriptor_digest", 65),
                            ("public", 94), ("proof", None)):
    meta = v2.get(key)
    if not isinstance(meta, dict):
        raise SystemExit(f"FRI v2 missing {key} metadata")
    if expected_bytes is not None and meta.get("bytes") != expected_bytes:
        raise SystemExit(f"FRI v2 {key} manifest byte length mismatch")
    data = open(os.path.join(root, meta["file"]), "rb").read()
    if len(data) != meta.get("bytes"):
        raise SystemExit(f"FRI v2 {key} actual byte length mismatch")
    if hashlib.sha256(data).hexdigest() != meta.get("sha256"):
        raise SystemExit(f"FRI v2 {key} sha256 mismatch")
if v2["descriptor_digest"].get("hex") != expected_digest:
    raise SystemExit("FRI v2 descriptor digest pin mismatch")
if open(os.path.join(root, v2["descriptor_digest"]["file"]), "rb").read().decode("ascii") != expected_digest + "\n":
    raise SystemExit("FRI v2 descriptor digest file text mismatch")
descriptor = open(os.path.join(root, v2["descriptor"]["file"]), "rb").read()
if hashlib.sha256(descriptor).hexdigest() != expected_digest:
    raise SystemExit("FRI v2 descriptor file sha256 differs from descriptor digest pin")
if descriptor[:8] != b"RCP3AIR2":
    raise SystemExit("FRI v2 descriptor magic mismatch")
if int.from_bytes(descriptor[8:12], "little") != 0x50330003 or int.from_bytes(descriptor[12:16], "little") != 1:
    raise SystemExit("FRI v2 descriptor profile identity mismatch")
if int.from_bytes(descriptor[16:20], "little") != 10 or int.from_bytes(descriptor[20:24], "little") != 2:
    raise SystemExit("FRI v2 descriptor AIR identity mismatch")
for offset in (24, 56, 88, 120):
    if descriptor[offset:offset + 32] == b"\x00" * 32:
        raise SystemExit("FRI v2 descriptor digest field is zero")
expected_shape = {
    152: 256, 156: 9, 160: 21, 164: 4, 168: 2, 172: 64, 176: 4,
    180: 0, 184: 0, 188: 3, 204: 16, 208: 94, 212: 262144,
}
for offset, value in expected_shape.items():
    actual = int.from_bytes(descriptor[offset:offset + 4], "little")
    if actual != value:
        raise SystemExit(f"FRI v2 descriptor u32 at {offset} mismatch: {actual} != {value}")
next_cols = [int.from_bytes(descriptor[192 + i * 4:196 + i * 4], "little") for i in range(3)]
if next_cols != [0, 3, 4]:
    raise SystemExit(f"FRI v2 descriptor next_row_columns mismatch: {next_cols}")
if int.from_bytes(descriptor[216:224], "little") != 2097152:
    raise SystemExit("FRI v2 descriptor max_decode_alloc_bytes mismatch")

public = open(os.path.join(root, v2["public"]["file"]), "rb").read()
if public[:8] != b"RCP3PUB2" or public[8:10] != (2).to_bytes(2, "little"):
    raise SystemExit("FRI v2 public magic/version mismatch")
if int.from_bytes(public[18:22], "little") != 10 or int.from_bytes(public[22:26], "little") != 2:
    raise SystemExit("FRI v2 public AIR identity mismatch")
if public[26:58] != bytes.fromhex(expected_digest):
    raise SystemExit("FRI v2 public descriptor digest mismatch")
if public[62:] != b"".join(v.to_bytes(8, "little") for v in (1, 2, 2, 4)):
    raise SystemExit("FRI v2 public values mismatch")
proof = open(os.path.join(root, v2["proof"]["file"]), "rb").read()
if proof[:8] != b"RCP3PRF2" or proof[8:10] != (2).to_bytes(2, "little"):
    raise SystemExit("FRI v2 proof magic/version mismatch")
if int.from_bytes(proof[18:22], "little") != 10 or int.from_bytes(proof[22:26], "little") != 2:
    raise SystemExit("FRI v2 proof AIR identity mismatch")
if proof[26:58] != bytes.fromhex(expected_digest):
    raise SystemExit("FRI v2 proof descriptor digest mismatch")
if int.from_bytes(proof[58:62], "little") != len(proof) - 62:
    raise SystemExit("FRI v2 proof body length mismatch")
if len(proof) == 0 or len(proof) > 262144:
    raise SystemExit("FRI v2 proof length out of range")
print("FRI fixture manifest ok: revision, descriptor pin, field values, proof envelope verified")
PY

echo "==> Building IPA migration consumer staticlibs (Native + wasm32-wasip1)" >&2
if ! (
  cd "$example_ipa"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    cargo build --locked --release --lib
) >"$work_root/build-ipa-native.log" 2>&1; then
  cat "$work_root/build-ipa-native.log" >&2
  fail "Native IPA consumer staticlib build failed or timed out"
fi
if ! (
  cd "$example_ipa"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    cargo build --locked --release --target wasm32-wasip1 --lib
) >"$work_root/build-ipa-wasi.log" 2>&1; then
  cat "$work_root/build-ipa-wasi.log" >&2
  fail "WASI IPA consumer staticlib build failed or timed out"
fi
ipa_native_archive="$example_ipa/target/release/libhalo2_kzg_migration.a"
ipa_wasi_archive="$example_ipa/target/wasm32-wasip1/release/libhalo2_kzg_migration.a"
[[ -s "$ipa_native_archive" ]] || fail "Native IPA consumer staticlib missing: $ipa_native_archive"
[[ -s "$ipa_wasi_archive" ]] || fail "WASI IPA consumer staticlib missing: $ipa_wasi_archive"

echo "==> Building Plonky3 external AIR FRI prover bundles (Native + wasm32-wasip1)" >&2
if ! timeout --signal=TERM --kill-after=15 "$build_timeout" \
    bash "$repo_root/ci/build_plonky3_example_bundle.sh" "$native_target" prover \
    >"$work_root/build-fri-native.log" 2>&1; then
  cat "$work_root/build-fri-native.log" >&2
  fail "Native FRI prover bundle build failed or timed out"
fi
if ! timeout --signal=TERM --kill-after=15 "$build_timeout" \
    bash "$repo_root/ci/build_plonky3_example_bundle.sh" wasm32-wasip1 prover \
    >"$work_root/build-fri-wasi.log" 2>&1; then
  cat "$work_root/build-fri-wasi.log" >&2
  fail "WASI FRI prover bundle build failed or timed out"
fi
fri_native_app_archive="$repo_root/rustcrypto-ffi/dist/$native_target/plonky3-app/librust_crypto_ffi_plonky3_app.a"
fri_native_common_archive="$repo_root/rustcrypto-ffi/dist/$native_target/plonky3-app/librust_crypto_ffi_common.a"
fri_wasi_app_archive="$repo_root/rustcrypto-ffi/dist/wasm32-wasip1/plonky3-app/librust_crypto_ffi_plonky3_app.a"
fri_wasi_common_archive="$repo_root/rustcrypto-ffi/dist/wasm32-wasip1/plonky3-app/librust_crypto_ffi_common.a"
for archive in "$fri_native_app_archive" "$fri_native_common_archive" \
    "$fri_wasi_app_archive" "$fri_wasi_common_archive"; do
  [[ -s "$archive" ]] || fail "FRI staticlib archive missing: $archive"
done

echo "==> Checking IPA consumer manifest target selection" >&2
resolver="$example_ipa/nim/resolve_halo2_kzg_migration_manifest.py"
prover_manifest="$example_ipa/nim/halo2_kzg_migration_manifest.json"
[[ -f "$resolver" ]] || fail "manifest resolver missing: $resolver"
[[ -f "$prover_manifest" ]] || fail "prover manifest missing: $prover_manifest"
for target in linux-x86_64 wasm32-wasip1; do
  resolved="$(python3 "$resolver" "$prover_manifest" --target "$target")" ||
    fail "manifest resolver failed for $target"
  case "$target" in
    linux-x86_64)
      [[ "$resolved" == "$ipa_native_archive "* ]] ||
        fail "manifest did not select Native consumer archive: $resolved"
      ;;
    wasm32-wasip1)
      [[ "$resolved" == "$ipa_wasi_archive" ]] ||
        fail "manifest did not select wasm32-wasip1 consumer archive: $resolved"
      ;;
  esac
  [[ "$resolved" != *"--whole-archive"* ]] ||
    fail "manifest resolver emitted --whole-archive for $target"
done
if python3 "$resolver" "$prover_manifest" --target wasm32-unknown-unknown >/dev/null 2>&1; then
  fail "prover manifest unexpectedly accepts wasm32-unknown-unknown"
fi
if python3 "$resolver" "$prover_manifest" --target not-a-target >/dev/null 2>&1; then
  fail "manifest resolver accepted an unknown target"
fi

ipa_native_bin="$work_root/bench_ipa_native"
fri_native_bin="$work_root/bench_fri_native"
echo "==> Compiling Native migration benchmarks (runs=$runs warmup=$warmup)" >&2
if ! (
  cd "$repo_root"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    "$NIM_BIN" c --hints:off --warnings:off \
    "--path:$repo_root/src" "--path:$example_ipa/nim" -d:release \
    "-o:$ipa_native_bin" "$example_ipa/nim/bench.nim"
) >"$work_root/native-ipa-build.log" 2>&1; then
  cat "$work_root/native-ipa-build.log" >&2
  fail "Native IPA migration benchmark compile failed"
fi
[[ -x "$ipa_native_bin" ]] || fail "Native IPA migration benchmark binary missing"
if ! (
  cd "$repo_root"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    "$NIM_BIN" c --hints:off --warnings:off \
    "--path:$repo_root/src" "--path:$example_fri/nim" \
    -d:rustCryptoProfile=plonky3-app -d:release \
    "-o:$fri_native_bin" "$example_fri/nim/halo2_kzg_migration_fri_bench.nim"
) >"$work_root/native-fri-build.log" 2>&1; then
  cat "$work_root/native-fri-build.log" >&2
  fail "Native FRI migration benchmark compile failed"
fi
[[ -x "$fri_native_bin" ]] || fail "Native FRI migration benchmark binary missing"

wasi_wasm_ipa="$work_root/bench_ipa.wasm"
wasi_wasm_fri="$work_root/bench_fri.wasm"
wrapper_c="$work_root/wasi_main.c"
wrapper_o="$work_root/wasi_main.o"
wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"
echo "==> Compiling WASI migration benchmarks (wasm32-wasip1, runs=$runs warmup=$warmup)" >&2
if ! (
  cd "$repo_root"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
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
    "--path:$repo_root/src" "--path:$example_ipa/nim" \
    "--nimcache:$work_root/nimcache-wasi-ipa" \
    "-o:$wasi_wasm_ipa" \
    "$example_ipa/nim/bench.nim"
) >"$work_root/wasi-ipa-build.log" 2>&1; then
  cat "$work_root/wasi-ipa-build.log" >&2
  fail "WASI IPA migration benchmark compile/link failed"
fi
[[ -s "$wasi_wasm_ipa" ]] || fail "WASI IPA migration benchmark wasm missing"
if ! (
  cd "$repo_root"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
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
    -d:rustCryptoProfile=plonky3-app \
    --noMain "--passL:$wrapper_o" \
    "--path:$repo_root/src" "--path:$example_fri/nim" \
    "--nimcache:$work_root/nimcache-wasi-fri" \
    "-o:$wasi_wasm_fri" \
    "$example_fri/nim/halo2_kzg_migration_fri_bench.nim"
) >"$work_root/wasi-fri-build.log" 2>&1; then
  cat "$work_root/wasi-fri-build.log" >&2
  fail "WASI FRI migration benchmark compile/link failed"
fi
[[ -s "$wasi_wasm_fri" ]] || fail "WASI FRI migration benchmark wasm missing"
for wasm in "$wasi_wasm_ipa" "$wasi_wasm_fri"; do
  wasi_validate_wasm_imports "$wasm"
  "$llvm_nm" "$wasm" >"$work_root/wasi.nm"
  if grep -Fq 'undefined_weak:' "$work_root/wasi.nm"; then
    fail "WASI migration benchmark contains unresolved weak symbol stubs: $wasm"
  fi
done

# Isolated per-command wait4(2) helper with a hard timeout and direct rusage.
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

echo "==> Running Native IPA single benchmark (RAYON_NUM_THREADS=1, timeout=${bench_timeout}s)" >&2
run_measured "native-ipa-single" env "RAYON_NUM_THREADS=1" \
  "HALO2_KZG_BENCH_RUNS=$runs" "HALO2_KZG_BENCH_WARMUP=$warmup" \
  "HALO2_KZG_BENCH_CASE=single" "$ipa_native_bin"
echo "==> Running Native IPA multi v2 benchmark (RAYON_NUM_THREADS=1, timeout=${bench_timeout}s)" >&2
run_measured "native-ipa-multi" env "RAYON_NUM_THREADS=1" \
  "HALO2_KZG_BENCH_RUNS=$runs" "HALO2_KZG_BENCH_WARMUP=$warmup" \
  "HALO2_KZG_BENCH_CASE=multi" "$ipa_native_bin"
echo "==> Running Native FRI rev2 benchmark (RAYON_NUM_THREADS=1, timeout=${bench_timeout}s)" >&2
run_measured "native-fri" env "RAYON_NUM_THREADS=1" \
  "HALO2_KZG_BENCH_RUNS=$runs" "HALO2_KZG_BENCH_WARMUP=$warmup" \
  "$fri_native_bin"

run_wasi_case() {
  local label="$1" wasm="$2" case_name="$3"
  local -a extra_env=()
  if [[ -n "$case_name" ]]; then
    extra_env+=(--env "HALO2_KZG_BENCH_CASE=$case_name")
  fi
  run_measured "$label" "$WASMER_BIN" run --disable-cache --deny-multiple-wasi-versions \
    --stack-size=1048576 --env "HALO2_KZG_BENCH_RUNS=$runs" \
    --env "HALO2_KZG_BENCH_WARMUP=$warmup" "${extra_env[@]}" "$wasm"
}
echo "==> Running WASI IPA single benchmark under Wasmer (timeout=${bench_timeout}s)" >&2
run_wasi_case "wasi-ipa-single" "$wasi_wasm_ipa" "single"
echo "==> Running WASI IPA multi v2 benchmark under Wasmer (timeout=${bench_timeout}s)" >&2
run_wasi_case "wasi-ipa-multi" "$wasi_wasm_ipa" "multi"
echo "==> Running WASI FRI rev2 benchmark under Wasmer (timeout=${bench_timeout}s)" >&2
run_wasi_case "wasi-fri" "$wasi_wasm_fri" ""

size_bytes() {
  local file="$1"
  local value
  value="$(wc -c < "$file" | tr -d '[:space:]')"
  [[ "$value" =~ ^[1-9][0-9]*$ ]] || fail "invalid artifact byte size for $file: $value"
  printf '%s\n' "$value"
}

ipa_wasm_bytes="$(size_bytes "$wasi_wasm_ipa")"
fri_wasm_bytes="$(size_bytes "$wasi_wasm_fri")"
ipa_native_bin_bytes="$(size_bytes "$ipa_native_bin")"
fri_native_bin_bytes="$(size_bytes "$fri_native_bin")"
ipa_native_archive_bytes="$(size_bytes "$ipa_native_archive")"
ipa_wasi_archive_bytes="$(size_bytes "$ipa_wasi_archive")"
fri_native_app_archive_bytes="$(size_bytes "$fri_native_app_archive")"
fri_native_common_archive_bytes="$(size_bytes "$fri_native_common_archive")"
fri_wasi_app_archive_bytes="$(size_bytes "$fri_wasi_app_archive")"
fri_wasi_common_archive_bytes="$(size_bytes "$fri_wasi_common_archive")"

commit="$(git -C "$repo_root" rev-parse HEAD)" || fail "git rev-parse HEAD failed"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "invalid git commit: $commit"
git_status_porcelain="$(git -C "$repo_root" status --porcelain)" || fail "git status --porcelain failed"
dirty_path_count="$(printf '%s\n' "$git_status_porcelain" | awk 'NF > 0 { count += 1 } END { print count + 0 }')"
[[ "$dirty_path_count" =~ ^[0-9]+$ ]] || fail "invalid dirty path count: $dirty_path_count"
if [[ "$dirty_path_count" -gt 0 ]]; then
  git_dirty="true"
else
  git_dirty="false"
fi

host_triple="$(rustc -vV | sed -n 's/^host: //p' | head -n 1)"
[[ -n "$host_triple" ]] || fail "failed to determine rustc host triple"
nim_version="$("$NIM_BIN" --version 2>&1 | head -n 1 | tr -d '\r')"
rust_version="$(rustc --version)"
cargo_version="$(cargo --version)"
wasmer_version="$("$WASMER_BIN" --version 2>&1 | head -n 1 | tr -d '\r')"
wasi_sdk_version="$(head -n 1 "$WASI_SDK_PATH/VERSION" | tr -d '[:space:]')"

export H2K_OUT="$out"
export H2K_DEFAULT_OUT="$default_out"
export H2K_REPO_ROOT="$repo_root"
export H2K_EXAMPLE_IPA_DIR="$example_ipa"
export H2K_EXAMPLE_FRI_DIR="$example_fri"
export H2K_FIXTURE_DIR="$fixture_dir"
export H2K_FRI_FIXTURE_DIR="$fri_fixture_dir"
export H2K_NATIVE_TARGET="$native_target"
export H2K_RUNS="$runs"
export H2K_WARMUP="$warmup"
export H2K_TIMEOUT="$bench_timeout"
export H2K_COMMIT="$commit"
export H2K_GIT_DIRTY="$git_dirty"
export H2K_GIT_DIRTY_PATH_COUNT="$dirty_path_count"
export H2K_HOST_TRIPLE="$host_triple"
export H2K_NIM_VERSION="$nim_version"
export H2K_RUST_VERSION="$rust_version"
export H2K_CARGO_VERSION="$cargo_version"
export H2K_WASMER_VERSION="$wasmer_version"
export H2K_WASI_SDK_VERSION="$wasi_sdk_version"
export H2K_IPA_WASM_BYTES="$ipa_wasm_bytes"
export H2K_FRI_WASM_BYTES="$fri_wasm_bytes"
export H2K_IPA_NATIVE_BIN_BYTES="$ipa_native_bin_bytes"
export H2K_FRI_NATIVE_BIN_BYTES="$fri_native_bin_bytes"
export H2K_IPA_NATIVE_ARCHIVE_BYTES="$ipa_native_archive_bytes"
export H2K_IPA_WASI_ARCHIVE_BYTES="$ipa_wasi_archive_bytes"
export H2K_FRI_NATIVE_APP_ARCHIVE_BYTES="$fri_native_app_archive_bytes"
export H2K_FRI_NATIVE_COMMON_ARCHIVE_BYTES="$fri_native_common_archive_bytes"
export H2K_FRI_WASI_APP_ARCHIVE_BYTES="$fri_wasi_app_archive_bytes"
export H2K_FRI_WASI_COMMON_ARCHIVE_BYTES="$fri_wasi_common_archive_bytes"

for label in native-ipa-single native-ipa-multi native-fri wasi-ipa-single wasi-ipa-multi wasi-fri; do
  key="$(printf '%s' "$label" | tr 'a-z-' 'A-Z_')"
  export "H2K_${key}_STDOUT=$work_root/${label}.stdout"
  export "H2K_${key}_RSS_JSON=$work_root/${label}-rss.json"
done

echo "==> Validating Native/WASI migration records and writing JSONL" >&2
python3 - <<'PY'
import datetime
import hashlib
import json
import math
import os
import platform
import re

SCHEMA_V2 = "halo2-kzg-migration-bench-v2"
SCHEMA_V1 = "halo2-kzg-migration-bench-v1"
T10_REVISION = "t10-single-call-prove-v1"
FRI_PROVIDER_MAX_PROOF_LEN = 1 << 20
IPA_IMPL = "halo2-kzg-migration-pasta-ipa"
FRI_IMPL = "plonky3-external-air-fri"
FRI_DESCRIPTOR_DIGEST = "35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d"


def fail(message):
    print(f"bench_halo2_kzg_migration: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def require_int(record, field, path, minimum=0):
    value = record.get(field)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        fail(f"invalid integer {field} for {record.get('circuit')} in {path}: {value!r}")
    return value


def require_number(record, field, path):
    value = record.get(field)
    if (not isinstance(value, (int, float)) or isinstance(value, bool)
            or not math.isfinite(value) or value < 0):
        fail(f"invalid timing {field} for {record.get('circuit')} in {path}: {value!r}")
    return float(value)


def require_str(record, field, path):
    value = record.get(field)
    if not isinstance(value, str) or not value:
        fail(f"invalid string {field} for {record.get('circuit')} in {path}")
    return value


def require_reason(record, field, reason_field, path):
    if record.get(field) is not None:
        fail(f"{field} must be null when unavailable for {record.get('circuit')} in {path}")
    require_str(record, reason_field, path)


def require_null_reason(record, field, reason_field, path):
    if record.get(field) is not None:
        fail(f"{field} must be null for IPA in {path}")
    require_str(record, reason_field, path)


def require_hex64(record, field, path, expected=None):
    value = record.get(field)
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        fail(f"invalid 64-hex {field} for {record.get('circuit')} in {path}: {value!r}")
    if expected is not None and value != expected:
        fail(f"{field} mismatch for {record.get('circuit')} in {path}: {value} != {expected}")
    return value


def check_ordering(record, prefix, path):
    for name in ("min_ms", "p50_ms", "p95_ms", "max_ms"):
        if name in record or prefix + name in record:
            pass
    low = require_number(record, prefix + "min_ms", path)
    p50 = require_number(record, prefix + "p50_ms", path)
    p95 = require_number(record, prefix + "p95_ms", path)
    high = require_number(record, prefix + "max_ms", path)
    if not (low <= p50 + 1e-9 and p50 <= p95 + 1e-9 and p95 <= high + 1e-9):
        fail(f"timing ordering invalid for {prefix} in {path}: {low}, {p50}, {p95}, {high}")


def expected_params_artifact_bytes(k):
    return 64 + 4 + (((1 << k) * 2) + 2) * 32


# ---- preserved history: 4 old v1 + 6 T07 v2 baseline = 10 lines --------
out_path = os.environ["H2K_OUT"]
default_out = os.environ["H2K_DEFAULT_OUT"]
history_source = out_path if os.path.exists(out_path) else default_out
if not os.path.exists(history_source):
    fail(f"legacy history JSONL missing: {history_source}")
with open(history_source, "rb") as handle:
    source_bytes = handle.read()
source_lines = [
    line for line in source_bytes.splitlines(keepends=True) if line.strip()
]
if len(source_lines) < 10:
    fail(f"expected at least 10 preserved baseline records in {history_source}, got {len(source_lines)}")
source_records = []
for index, line in enumerate(source_lines):
    if not line.endswith(b"\n"):
        fail(f"history line {index + 1} in {history_source} lacks a trailing newline")
    try:
        obj = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"invalid JSON in history source {history_source}: {exc}")
    schema = obj.get("schema")
    if schema == SCHEMA_V1:
        source_records.append((index, line, obj, "v1"))
    elif schema == SCHEMA_V2:
        if obj.get("benchmark_revision") == T10_REVISION:
            source_records.append((index, line, obj, "t10"))
        else:
            source_records.append((index, line, obj, "baseline_v2"))
    else:
        fail(f"unexpected history schema {schema!r} in {history_source} line {index + 1}")
first_ten = source_records[:10]
if [entry[3] for entry in first_ten] != ["v1"] * 4 + ["baseline_v2"] * 6:
    fail(
        "history layout must begin with 4 v1 records followed by 6 T07 v2 baseline "
        f"records in {history_source}"
    )
for _, _, _, kind in source_records[10:]:
    if kind != "t10":
        fail(f"unexpected non-T10 record after the preserved 10 baseline lines in {history_source}")
previous_t10_count = len(source_records) - 10
if previous_t10_count not in (0, 6):
    fail(
        f"expected 0 or 6 previously written T10 records in {history_source}, got {previous_t10_count}"
    )
v1_entries = first_ten[:4]
baseline_v2_entries = first_ten[4:]
v1_lines = [entry[1] for entry in v1_entries]
baseline_v2_lines = [entry[1] for entry in baseline_v2_entries]
v1_records = [entry[2] for entry in v1_entries]
baseline_v2_records = [entry[2] for entry in baseline_v2_entries]
pairs = {(r.get("target"), r.get("circuit")) for r in v1_records}
if pairs != {("native", "single"), ("native", "multi"),
             ("wasi", "single"), ("wasi", "multi")}:
    fail("legacy v1 history target/circuit set mismatch")
for r in v1_records:
    if r.get("record") != "halo2-kzg-migration-profile":
        fail("legacy v1 record type mismatch")
    if r.get("fixture_revision") != "halo2-kzg-migration-pasta-ipa-fixtures-v1":
        fail("legacy v1 fixture revision mismatch")
    if r.get("circuit") == "multi":
        if r.get("circuit_version") != 1 or r.get("proof_bytes") != 1920:
            fail("legacy v1 multi identity/proof size mismatch")
        if r.get("circuit_digest") != "b2" * 32:
            fail("legacy v1 multi circuit digest mismatch")
    elif r.get("circuit") == "single":
        if r.get("circuit_version") != 1 or r.get("proof_bytes") != 1280:
            fail("legacy v1 single identity/proof size mismatch")
    if r.get("runs", 0) < 20 or r.get("warmup", 0) < 2:
        fail("legacy v1 history runs/warmup below minimum")
baseline_v2_pairs = {(r.get("target"), r.get("circuit")) for r in baseline_v2_records}
if baseline_v2_pairs != {
    ("native", "single"), ("native", "multi"), ("native", "fri"),
    ("wasi", "single"), ("wasi", "multi"), ("wasi", "fri"),
}:
    fail("preserved T07 v2 baseline target/circuit set mismatch")
for r in baseline_v2_records:
    if r.get("record") != "halo2-kzg-migration-profile":
        fail("preserved T07 v2 baseline record type mismatch")
    if r.get("benchmark_revision") is not None:
        fail("preserved T07 v2 baseline must not carry a T10 revision marker")
    if r.get("runs", 0) < 20 or r.get("warmup", 0) < 2:
        fail("preserved T07 v2 baseline runs/warmup below minimum")
preserved_lines = v1_lines + baseline_v2_lines
preserved_bytes = b"".join(preserved_lines)


# ---- fixture / lock / host metadata --------------------------------------
def load_fixture(manifest_path):
    try:
        raw = open(manifest_path, "rb").read()
        return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"fixture manifest invalid/missing {manifest_path}: {exc}")


fixture_dir = os.environ["H2K_FIXTURE_DIR"]
fri_fixture_dir = os.environ["H2K_FRI_FIXTURE_DIR"]
ipa_manifest, ipa_manifest_sha = load_fixture(os.path.join(fixture_dir, "manifest.json"))
fri_manifest, fri_manifest_sha = load_fixture(os.path.join(fri_fixture_dir, "manifest.json"))
if ipa_manifest.get("revision") != "halo2-kzg-migration-pasta-ipa-fixtures-v2":
    fail("IPA fixture manifest revision mismatch")
if fri_manifest.get("revision") != "halo2-kzg-migration-fri-fixtures-v1" or fri_manifest.get("current_air_revision") != 2:
    fail("FRI fixture manifest revision mismatch")
fri_descriptor_bytes = open(os.path.join(fri_fixture_dir, "v2", "fixture.descriptor"), "rb").read()
if len(fri_descriptor_bytes) != 334 or hashlib.sha256(fri_descriptor_bytes).hexdigest() != FRI_DESCRIPTOR_DIGEST:
    fail("FRI fixture descriptor pin mismatch")
fri_source_digest = fri_descriptor_bytes[24:56].hex()
fri_layout_digest = fri_descriptor_bytes[56:88].hex()
fri_dependency_digest = fri_descriptor_bytes[88:120].hex()
fri_context_digest = fri_descriptor_bytes[120:152].hex()

repo_root = os.environ["H2K_REPO_ROOT"]
example_ipa = os.environ["H2K_EXAMPLE_IPA_DIR"]
example_fri = os.environ["H2K_EXAMPLE_FRI_DIR"]
lock_paths = {
    "cargo_lock_sha256": os.path.join(repo_root, "rustcrypto-ffi", "Cargo.lock"),
    "example_cargo_lock_sha256": os.path.join(example_ipa, "Cargo.lock"),
    "plonky3_example_cargo_lock_sha256": os.path.join(example_fri, "Cargo.lock"),
}
lock_hashes = {}
for field, path in lock_paths.items():
    try:
        lock_hashes[field] = hashlib.sha256(open(path, "rb").read()).hexdigest()
    except OSError as exc:
        fail(f"missing lockfile {path}: {exc}")

cpu_model = "unknown"
try:
    with open("/proc/cpuinfo", "r", encoding="utf-8") as handle:
        for line in handle:
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
except OSError:
    pass


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return "unavailable"


host_mem_total_kib = None
host_mem_available_kib = None
try:
    with open("/proc/meminfo", "r", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("MemTotal:"):
                host_mem_total_kib = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                host_mem_available_kib = int(line.split()[1])
except (OSError, ValueError, IndexError):
    pass

timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
dirty = os.environ["H2K_GIT_DIRTY"] == "true"
dirty_count = int(os.environ["H2K_GIT_DIRTY_PATH_COUNT"])
common_metadata = {
    "measurement_date_utc": timestamp,
    "commit": os.environ["H2K_COMMIT"],
    "dirty": dirty,
    "dirty_path_count": dirty_count,
    "dirty_state_note": (
        "worktree is intentionally dirty/uncommitted at measurement time (git rev-parse HEAD "
        "above plus git status --porcelain nonempty); new records are not claimed as a clean commit"
        if dirty else "clean worktree at measurement time (git status --porcelain empty)"
    ),
    "cargo_lock_sha256": lock_hashes["cargo_lock_sha256"],
    "example_cargo_lock_sha256": lock_hashes["example_cargo_lock_sha256"],
    "plonky3_example_cargo_lock_sha256": lock_hashes["plonky3_example_cargo_lock_sha256"],
    "lock_files_used": "rustcrypto-ffi/Cargo.lock (shared core); examples/halo2-kzg-migration/Cargo.lock (IPA consumer); examples/plonky3-external-air/Cargo.lock (FRI consumer)",
    "host_os": platform.system(),
    "host_kernel": platform.release(),
    "host_arch": platform.machine(),
    "host_cpu_model": cpu_model,
    "cpu_count": os.cpu_count(),
    "cpu_limit_cgroup": read_text("/sys/fs/cgroup/cpu.max"),
    "memory_limit_cgroup": read_text("/sys/fs/cgroup/memory.max"),
    "host_ram_total_kib": host_mem_total_kib,
    "host_ram_available_kib": host_mem_available_kib,
    "host_ram_source": "/proc/meminfo MemTotal/MemAvailable (plus cgroup memory.max above)",
    "native_target": os.environ["H2K_NATIVE_TARGET"],
    "host_triple": os.environ["H2K_HOST_TRIPLE"],
    "nim_version": os.environ["H2K_NIM_VERSION"],
    "rust_version": os.environ["H2K_RUST_VERSION"],
    "cargo_version": os.environ["H2K_CARGO_VERSION"],
    "wasmer_version": os.environ["H2K_WASMER_VERSION"],
    "wasi_sdk_version": os.environ["H2K_WASI_SDK_VERSION"],
    "runs_requirement": "runs>=20, warmup>=2",
    "benchmark_timeout_seconds": int(os.environ["H2K_TIMEOUT"]),
    "native_rayon_num_threads": 1,
    "native_execution_mode": (
        "single-worker control via RAYON_NUM_THREADS=1; Native archives still compile upstream "
        "multicore features but the global Rayon pool is limited to 1"
    ),
    "wasi_execution_mode": "serial wasm32-wasip1 (--threads:off) under fixed Wasmer 7.6.0",
    "benchmark_process_model": (
        "isolated fresh process per profile and target; each record peak RSS belongs to that "
        "single-profile process (not shared across profiles)"
    ),
}


# ---- parse benchmark stdout ----------------------------------------------
def parse_stdout(path, expected_target, expected_circuit, expected_runs, expected_warmup):
    records = []
    executed_count = 0
    failed_count = 0
    with open(path, "r", encoding="utf-8") as handle:
        for raw_line in handle:
            stripped = raw_line.strip()
            if not stripped:
                continue
            if stripped.startswith("HALO2_KZG_BENCH_JSON "):
                payload = stripped[len("HALO2_KZG_BENCH_JSON "):]
                try:
                    record = json.loads(payload)
                except json.JSONDecodeError as exc:
                    fail(f"invalid JSON in {path}: {exc}")
                if not isinstance(record, dict):
                    fail(f"JSON record is not an object in {path}")
                if record.get("schema") != SCHEMA_V2:
                    fail(f"unexpected schema in {path}: {record.get('schema')}")
                if record.get("record") != "halo2-kzg-migration-profile":
                    fail(f"unexpected record type in {path}: {record.get('record')}")
                if record.get("target") != expected_target:
                    fail(f"target mismatch in {path}: {record.get('target')}")
                if record.get("circuit") != expected_circuit:
                    fail(f"circuit mismatch in {path}: {record.get('circuit')}")
                if record.get("runs") != expected_runs or record.get("warmup") != expected_warmup:
                    fail(f"runs/warmup mismatch in {path}")
                if record.get("runs", 0) < 20 or record.get("warmup", 0) < 2:
                    fail(f"runs/warmup below minimum in {path}")
                records.append(record)
            elif stripped == "HALO2_KZG_BENCH_EXECUTED 1":
                executed_count += 1
            elif stripped == "HALO2_KZG_BENCH_FAILED 0":
                failed_count += 1
            elif stripped.startswith("HALO2_KZG_BENCH_EXECUTED ") or stripped.startswith("HALO2_KZG_BENCH_FAILED "):
                fail(f"unexpected summary line in {path}: {stripped}")
            elif stripped.startswith("HALO2_KZG_BENCH_ERROR "):
                fail(f"benchmark reported error in {path}: {stripped}")
    if len(records) != 1:
        fail(f"expected exactly one v2 record in {path}, got {len(records)}")
    if executed_count != 1 or failed_count != 1:
        fail(f"expected one EXECUTED 1 and FAILED 0 in {path}")
    return records[0]


expected_runs = int(os.environ["H2K_RUNS"])
expected_warmup = int(os.environ["H2K_WARMUP"])
case_specs = [
    ("native-ipa-single", "native", "single", "ipa"),
    ("native-ipa-multi", "native", "multi", "ipa"),
    ("native-fri", "native", "fri", "fri"),
    ("wasi-ipa-single", "wasi", "single", "ipa"),
    ("wasi-ipa-multi", "wasi", "multi", "ipa"),
    ("wasi-fri", "wasi", "fri", "fri"),
]
raw_records = {}
for label, target, circuit, kind in case_specs:
    env_prefix = "H2K_" + label.upper().replace("-", "_")
    stdout_path = os.environ[env_prefix + "_STDOUT"]
    raw_records[label] = parse_stdout(
        stdout_path, target, circuit, expected_runs, expected_warmup
    )


def load_rss(label):
    env_prefix = "H2K_" + label.upper().replace("-", "_")
    path = os.environ[env_prefix + "_RSS_JSON"]
    try:
        data = json.load(open(path, "r", encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"missing/invalid RSS JSON for {label}: {exc}")
    if not isinstance(data, dict):
        fail(f"RSS JSON for {label} is not an object")
    peak = data.get("peak_rss_kib")
    if not isinstance(peak, int) or isinstance(peak, bool) or peak <= 0:
        fail(f"invalid peak_rss_kib for {label}: {peak!r}")
    source = data.get("source")
    if not isinstance(source, str) or "wait4" not in source or "direct child" not in source:
        fail(f"invalid RSS source for {label}: {source!r}")
    if data.get("timed_out") is not False:
        fail(f"{label} measurement reported timeout or missing timed_out marker")
    if data.get("exit_code") != 0:
        fail(f"{label} measurement exit_code nonzero: {data.get('exit_code')!r}")
    return peak, source


# merge per-record metadata before validation/writing
merged_records = []
for label, target, circuit, kind in case_specs:
    item = dict(raw_records[label])
    peak_rss, rss_source = load_rss(label)
    item.update(common_metadata)
    item["benchmark_revision"] = T10_REVISION
    item["measurement_phase"] = "t10-post-single-call-prove"
    item["baseline_reference"] = (
        "t07-v2-baseline preserved byte-for-byte in the first 10 JSONL lines "
        "(4 v1 history + 6 T07 v2 records)"
    )
    item["prove_calls_per_invocation"] = 1
    if kind == "ipa":
        item["features"] = (
            "halo2-kzg-migration example default prover (rustcrypto-ffi feature zakura); "
            "native zakura-halo2-proofs batch+multicore with RAYON_NUM_THREADS=1; "
            "wasm32-wasip1 zakura-halo2-proofs batch serial"
        )
        item["profile"] = "vesta-ipa"
        item["profile_label"] = "halo2-kzg-migration"
        item["policy"] = "example-local method-specific staticlib"
        item["fixture_manifest_sha256"] = ipa_manifest_sha
        item["fixture_note"] = (
            "embedded public instances and vk/params digest pins are staticRead from the checked-in "
            "migration fixture directory and compared with independently encoded public instances; "
            "deterministic synthetic witnesses (x=42, s=1) are built in memory only and never written "
            "to disk, logs, or JSONL"
        )
        item["params_artifact_note"] = (
            "params_artifact_bytes is measured through the existing core rustcrypto_zakura_params_artifact "
            "C ABI root present in the self-contained consumer staticlib; canonical VK/PK wire artifacts "
            "remain unavailable in upstream 4.0.0 and are recorded as null with reasons"
        )
        item["prove_boundary_note"] = (
            "IPA prove is measured through the Halo2KzgSingle/Halo2KzgMulti typed wrapper, which "
            "queries the proof length with a nil output call and then performs one proving call "
            "(boundary unchanged by T10b)"
        )
        item["initial_buffer_capacity_rule"] = (
            "unchanged IPA typed wrapper: nil-output proof length query followed by one exact-size proving call (T07 boundary unchanged)"
        )
        item["initial_buffer_capacity_bytes"] = int(item["proof_bytes"])
        item["initial_buffer_allocation_note"] = (
            "IPA is unaffected by the Plonky3Backend.prove output buffer change; "
            "initial output capacity equals the exact proof length"
        )
        item["invocation_count_evidence"] = (
            "unchanged IPA wrapper contract: nil-output proof length query + one proving call; "
            "T07 baseline boundary preserved"
        )
        item["runner"] = (
            "nim-native-release-consuming-migration-staticlib" if target == "native"
            else "wasmer-wasi-wasm32-wasip1-migration-staticlib"
        )
        item["target_triple"] = (
            os.environ["H2K_HOST_TRIPLE"] if target == "native" else "wasm32-wasip1"
        )
        item["peak_rss_kib"] = peak_rss
        item["peak_rss_source"] = rss_source
        item["peak_rss_scope"] = (
            "process-wide peak RSS for one isolated Native single-profile benchmark process; "
            "Linux KiB from wait4, not per-operation"
            if target == "native" else
            "process-wide peak RSS for one isolated Wasmer/WASI single-profile benchmark process; "
            "Linux KiB from wait4, not per-operation"
        )
        item["memory_scope"] = (
            "Native process RSS only; Native has no Wasm linear memory; allocator usage is not separately measured"
            if target == "native" else
            "Wasmer host process peak RSS (wait4 rusage, Linux KiB) plus sampled WASI guest "
            "linear-memory capacity from memory.size; capacity, not allocator usage"
        )
        item["wasm_bytes"] = int(os.environ["H2K_IPA_WASM_BYTES"]) if target == "wasi" else None
        item["native_binary_bytes"] = int(os.environ["H2K_IPA_NATIVE_BIN_BYTES"]) if target == "native" else None
        item["native_consumer_archive_bytes"] = int(os.environ["H2K_IPA_NATIVE_ARCHIVE_BYTES"]) if target == "native" else None
        item["wasi_consumer_archive_bytes"] = int(os.environ["H2K_IPA_WASI_ARCHIVE_BYTES"]) if target == "wasi" else None
        item["native_common_archive_bytes"] = None
        item["wasi_common_archive_bytes"] = None
        item["artifact_size_note"] = (
            "IPA consumer staticlib libhalo2_kzg_migration.a is self-contained and linked through the "
            "example-local manifest; Native binary and WASI wasm sizes are from this benchmark run"
        )
    else:
        item["features"] = (
            "plonky3-external-air example prover bundle (profile plonky3-app, rustcrypto-ffi feature plonky3); "
            "Native RAYON_NUM_THREADS=1; wasm32-wasip1 serial --threads:off"
        )
        item["profile"] = "plonky3-app"
        item["profile_label"] = "plonky3-external-air-fri"
        item["policy"] = "example-local consumer-owned plonky3_app staticlib bundle"
        item["fixture_manifest_sha256"] = fri_manifest_sha
        item["fixture_note"] = (
            "checked-in public-only FRI fixture manifest/descriptor/public/digest are embedded and "
            "validated; descriptor digest and expected public [1,2,2,4] are independently pinned; "
            "deterministic synthetic 16-byte witness (advice0_start=1, advice1_start=2) is built in memory "
            "only and never written to disk, logs, or JSONL; no witness/PK/SRS is stored in fixtures"
        )
        item["params_artifact_note"] = (
            "FRI is transparent/stateless: no SRS/params/VK/PK artifact exists; unavailable sizes/digests "
            "are JSON null with explicit reasons, not zero"
        )
        item["prove_boundary_note"] = (
            "FRI prove is measured through the typed Halo2KzgMigrationFri.prove -> "
            "Plonky3Backend.prove boundary; T10b allocates the validated provider maxProofLen "
            "(1048576 B) once and invokes providerProve exactly once (synthetic tests assert "
            "call count == 1); OUTPUT_TOO_SHORT at the cap raises without retry/partial return; "
            "no constraints, blinding or security parameters were weakened by this benchmark"
        )
        provider_max_proof_len = require_int(
            item, "provider_max_proof_len_bytes", f"raw {label}"
        )
        if provider_max_proof_len != FRI_PROVIDER_MAX_PROOF_LEN:
            fail(
                f"FRI provider_max_proof_len_bytes mismatch for {label}: "
                f"{provider_max_proof_len} != {FRI_PROVIDER_MAX_PROOF_LEN}"
            )
        item["initial_buffer_capacity_rule"] = (
            "T10b: Plonky3Backend.prove allocates the validated provider maxProofLen once "
            "and invokes providerProve exactly once; no grow retry"
        )
        item["initial_buffer_capacity_bytes"] = provider_max_proof_len
        item["initial_buffer_allocation_note"] = (
            "T10b bounds the output allocation at the validated provider maxProofLen "
            "(1048576 B = 1 MiB, global cap); old T07 grew from 4096 B to fit ~165 KiB "
            "proofs (256 KiB at fit). Disclosed memory increase: up to 1 MiB transient "
            "output buffer per prove call (+<=786432 B vs ~165 KiB fit) instead of repeated "
            "full proving; bounded <= 1 MiB, constraints/blinding/security unchanged"
        )
        item["invocation_count_evidence"] = (
            "synthetic ScriptedProveProvider tests plonky3_app_provider.010-014 assert "
            "providerProve call count == 1 and initial capacity == validated maxProofLen "
            "(Native/WASI); real FRI path adds no product telemetry"
        )
        item["runner"] = (
            "nim-native-release-consuming-plonky3-external-air-staticlib" if target == "native"
            else "wasmer-wasi-wasm32-wasip1-plonky3-external-air-staticlib"
        )
        item["target_triple"] = (
            os.environ["H2K_HOST_TRIPLE"] if target == "native" else "wasm32-wasip1"
        )
        item["peak_rss_kib"] = peak_rss
        item["peak_rss_source"] = rss_source
        item["peak_rss_scope"] = (
            "process-wide peak RSS for one isolated Native single-profile benchmark process; "
            "Linux KiB from wait4, not per-operation"
            if target == "native" else
            "process-wide peak RSS for one isolated Wasmer/WASI single-profile benchmark process; "
            "Linux KiB from wait4, not per-operation"
        )
        item["memory_scope"] = (
            "Native process RSS only; Native has no Wasm linear memory; allocator usage is not separately measured"
            if target == "native" else
            "Wasmer host process peak RSS (wait4 rusage, Linux KiB) plus sampled WASI guest "
            "linear-memory capacity from memory.size; capacity, not allocator usage"
        )
        item["wasm_bytes"] = int(os.environ["H2K_FRI_WASM_BYTES"]) if target == "wasi" else None
        item["native_binary_bytes"] = int(os.environ["H2K_FRI_NATIVE_BIN_BYTES"]) if target == "native" else None
        item["native_consumer_archive_bytes"] = int(os.environ["H2K_FRI_NATIVE_APP_ARCHIVE_BYTES"]) if target == "native" else None
        item["wasi_consumer_archive_bytes"] = int(os.environ["H2K_FRI_WASI_APP_ARCHIVE_BYTES"]) if target == "wasi" else None
        item["native_common_archive_bytes"] = int(os.environ["H2K_FRI_NATIVE_COMMON_ARCHIVE_BYTES"]) if target == "native" else None
        item["wasi_common_archive_bytes"] = int(os.environ["H2K_FRI_WASI_COMMON_ARCHIVE_BYTES"]) if target == "wasi" else None
        item["artifact_size_note"] = (
            "FRI consumer bundle exposes librust_crypto_ffi_plonky3_app.a plus shared "
            "librust_crypto_ffi_common.a; sizes are measured from freshly rebuilt release artifacts "
            "and the benchmark binary/wasm built from this source tree in this run"
        )
    # Warm p95 >= 5 s is a design reference, not an SLO; record cause without weakening.
    over_5s = (
        float(item["prove_p95_ms"]) > 5000.0
        or float(item["verify_p95_ms"]) > 5000.0
        or float(item["verify_pinned_p95_ms"]) > 5000.0
    )
    item["warm_p95_over_5s"] = over_5s
    if over_5s:
        item["warm_p95_over_5s_note"] = (
            "warm p95 exceeded the 5 s design reference in this container; "
            + item["prove_boundary_note"] if kind == "fri" else
            "warm p95 exceeded the 5 s design reference in this container; record cause in ADR/evidence"
        )
    merged_records.append(item)


# ---- validate v2 records fail-closed ------------------------------------
import re as _re  # noqa: F401 (already imported)

IPA_MANIFEST = ipa_manifest


def validate_common(record, path, target, circuit, kind):
    if record.get("schema") != SCHEMA_V2 or record.get("record") != "halo2-kzg-migration-profile":
        fail(f"record schema/type mismatch in {path}")
    if record.get("target") != target:
        fail(f"target mismatch in {path}")
    if record.get("circuit") != circuit:
        fail(f"circuit mismatch in {path}")
    if record.get("profile_id") != 1:
        fail(f"profile_id mismatch in {path}")
    if record.get("security_target_bits") != 128:
        fail(f"security_target_bits mismatch in {path}")
    require_str(record, "security_target_kind", path)
    if "not a verified guarantee" not in record["security_target_kind"]:
        fail(f"security target kind must state not a verified guarantee in {path}")
    model = require_str(record, "security_model", path)
    if "classical-128-bit" not in model or "not post-quantum" not in model:
        fail(f"security_model tokens missing in {path}")
    full = record.get("full_zk")
    if full is not True:
        fail(f"full_zk must be true in {path}")
    sec_params = require_str(record, "security_parameters", path)
    if "not a verified guarantee" not in sec_params:
        fail(f"security_parameters must state target not guarantee in {path}")
    if record.get("circuit_origin") != "external":
        fail(f"circuit_origin mismatch in {path}")
    if record.get("warmup") != expected_warmup or record.get("runs") != expected_runs:
        fail(f"runs/warmup mismatch in {path}")
    if record.get("warmup", 0) < 2 or record.get("runs", 0) < 20:
        fail(f"runs/warmup below minimum in {path}")
    if record.get("verify_pinned_valid") is not True:
        fail(f"verify_pinned_valid missing in {path}")
    if record.get("invalid_proof_rejected") is not True or record.get("invalid_proof_pinned_rejected") is not True:
        fail(f"tampered proof rejection flags missing in {path}")
    if record.get("invalid_proof_runs") != expected_runs:
        fail(f"invalid_proof_runs mismatch in {path}")
    if record.get("invalid_proof_rejected_count") != expected_runs:
        fail(f"invalid_proof_rejected_count mismatch in {path}")
    if require_int(record, "invalid_proof_false_count", path) + require_int(record, "invalid_proof_exception_count", path) != expected_runs:
        fail(f"invalid_proof rejection counts mismatch in {path}")
    if record.get("proof_bytes_variable") is not (kind == "fri"):
        fail(f"proof_bytes_variable mismatch in {path}")
    require_int(record, "proof_bytes", path, 1)
    require_int(record, "proof_bytes_min", path, 1)
    require_int(record, "proof_bytes_max", path, 1)
    if record["proof_bytes_min"] > record["proof_bytes_max"]:
        fail(f"proof min/max ordering invalid in {path}")
    if record["proof_bytes"] != record["proof_bytes_max"]:
        fail(f"proof_bytes must equal proof_bytes_max in {path}")
    if record["proof_bytes_max"] > int(record.get("max_proof_bytes") or 262144):
        fail(f"proof_bytes exceeds descriptor max in {path}")
    require_number(record, "invalid_proof_verify_p50_ms", path)
    require_number(record, "invalid_proof_verify_p95_ms", path)
    require_number(record, "invalid_proof_verify_min_ms", path)
    require_number(record, "invalid_proof_verify_max_ms", path)
    check_ordering(record, "prove_", path)
    check_ordering(record, "verify_", path)
    check_ordering(record, "verify_pinned_", path)
    check_ordering(record, "invalid_proof_verify_", path)
    for field in ("measurement_boundary", "benchmark_process_isolation",
                  "circuit_metadata_note", "key_artifact_note",
                  "linear_memory_sampling_scope", "features", "profile",
                  "profile_label", "policy", "fixture_manifest_sha256",
                  "fixture_note", "params_artifact_note", "prove_boundary_note",
                  "runner", "target_triple", "peak_rss_source", "peak_rss_scope",
                  "memory_scope", "artifact_size_note", "dirty_state_note"):
        require_str(record, field, path)
    if record.get("benchmark_revision") != T10_REVISION:
        fail(f"benchmark_revision mismatch in {path}")
    if record.get("measurement_phase") != "t10-post-single-call-prove":
        fail(f"measurement_phase mismatch in {path}")
    for field in ("baseline_reference", "initial_buffer_capacity_rule",
                  "initial_buffer_allocation_note", "invocation_count_evidence"):
        require_str(record, field, path)
    if require_int(record, "prove_calls_per_invocation", path, 1) != 1:
        fail(f"prove_calls_per_invocation must be 1 in {path}")
    initial_capacity = require_int(record, "initial_buffer_capacity_bytes", path, 1)
    if require_int(record, "peak_rss_kib", path, 1) <= 0:
        fail(f"peak_rss_kib invalid in {path}")
    if record.get("commit") != os.environ["H2K_COMMIT"] or not re.fullmatch(r"[0-9a-f]{40}", record.get("commit", "")):
        fail(f"commit mismatch in {path}")
    if record.get("dirty") is not (os.environ["H2K_GIT_DIRTY"] == "true"):
        fail(f"dirty flag mismatch in {path}")
    if record.get("dirty_path_count") != int(os.environ["H2K_GIT_DIRTY_PATH_COUNT"]):
        fail(f"dirty_path_count mismatch in {path}")
    for field in ("cargo_lock_sha256", "example_cargo_lock_sha256", "plonky3_example_cargo_lock_sha256"):
        require_hex64(record, field, path)
    for field in ("host_os", "host_kernel", "host_arch", "host_cpu_model",
                  "cpu_limit_cgroup", "memory_limit_cgroup", "host_ram_source",
                  "native_target", "host_triple", "nim_version", "rust_version",
                  "cargo_version", "wasmer_version", "wasi_sdk_version",
                  "runs_requirement", "native_execution_mode", "wasi_execution_mode",
                  "benchmark_process_model", "lock_files_used"):
        require_str(record, field, path)
    if record.get("native_rayon_num_threads") != 1:
        fail(f"native_rayon_num_threads mismatch in {path}")
    if record.get("linear_memory_page_size_bytes") != 65536:
        fail(f"linear memory page size mismatch in {path}")
    pages = record.get("linear_memory_pages_max_sampled")
    mem_bytes = record.get("linear_memory_bytes_capacity_max_sampled")
    if target == "wasi":
        require_int(record, "linear_memory_pages_max_sampled", path, 1)
        if mem_bytes != pages * 65536:
            fail(f"WASI linear memory capacity mismatch in {path}")
        if "sampled" not in record["linear_memory_sampling_scope"]:
            fail(f"WASI linear memory scope not sampled in {path}")
    else:
        if pages is not None or mem_bytes is not None:
            fail(f"Native linear memory must be null in {path}")
        if "not-applicable" not in record["linear_memory_sampling_scope"]:
            fail(f"Native linear memory scope not explicit in {path}")
    # artifact sizes shape by target
    if target == "native":
        if record.get("wasm_bytes") is not None:
            fail(f"Native wasm_bytes must be null in {path}")
        require_int(record, "native_binary_bytes", path, 1)
        require_int(record, "native_consumer_archive_bytes", path, 1)
        if record.get("wasi_consumer_archive_bytes") is not None:
            fail(f"Native wasi_consumer_archive_bytes must be null in {path}")
        require_int(record, "native_common_archive_bytes", path, 1) if kind == "fri" else None
        if kind == "ipa" and record.get("native_common_archive_bytes") is not None:
            fail(f"IPA native_common_archive_bytes must be null in {path}")
        if record.get("wasi_common_archive_bytes") is not None:
            fail(f"Native wasi_common_archive_bytes must be null in {path}")
    else:
        if record.get("native_binary_bytes") is not None:
            fail(f"WASI native_binary_bytes must be null in {path}")
        require_int(record, "wasm_bytes", path, 1)
        require_int(record, "wasi_consumer_archive_bytes", path, 1)
        if record.get("native_consumer_archive_bytes") is not None:
            fail(f"WASI native_consumer_archive_bytes must be null in {path}")
        require_int(record, "wasi_common_archive_bytes", path, 1) if kind == "fri" else None
        if kind == "ipa" and record.get("wasi_common_archive_bytes") is not None:
            fail(f"IPA wasi_common_archive_bytes must be null in {path}")
        if record.get("native_common_archive_bytes") is not None:
            fail(f"WASI native_common_archive_bytes must be null in {path}")
    if not isinstance(record.get("warm_p95_over_5s"), bool):
        fail(f"warm_p95_over_5s missing in {path}")
    if record["warm_p95_over_5s"]:
        require_str(record, "warm_p95_over_5s_note", path)
    # prepare/setup/keygen phase-specific checks
    if kind == "ipa":
        require_number(record, "prepare_ms", path)
        for field in ("prepare_warm_mean_ms", "prepare_warm_min_ms", "prepare_warm_max_ms"):
            require_number(record, field, path)
        if not (record["prepare_warm_min_ms"] <= record["prepare_warm_mean_ms"] + 1e-9
                and record["prepare_warm_mean_ms"] <= record["prepare_warm_max_ms"] + 1e-9):
            fail(f"prepare warm ordering invalid in {path}")
        if record.get("prepare_scope") != "process_cold_params_miss_keygen":
            fail(f"prepare_scope mismatch in {path}")
        if record.get("prepare_params_cache_state") != "miss" or record.get("prepare_process_cold") is not True:
            fail(f"prepare cold state mismatch in {path}")
        if record.get("prepare_warm_runs") != 2 or record.get("prepare_warm_scope") != "params_hit_keygen":
            fail(f"prepare warm metadata mismatch in {path}")
        if record.get("prepare_warm_params_cache_state") != "hit":
            fail(f"prepare warm cache state mismatch in {path}")
        require_str(record, "prepare_params_cache_basis", path)
        if record.get("prepare_unavailable_reason") is not None:
            fail(f"IPA prepare_unavailable_reason must be null in {path}")
        for field in ("setup_ms", "setup_scope", "setup_process_cold", "setup_warm_mean_ms",
                      "setup_warm_min_ms", "setup_warm_max_ms", "setup_warm_runs", "setup_warm_scope"):
            if record.get(field) is not None:
                fail(f"IPA {field} must be null in {path}")
        require_str(record, "setup_unavailable_reason", path)
        require_reason(record, "keygen_ms", "keygen_unavailable_reason", path)
        if record.get("double_release_rejected") is not True:
            fail(f"IPA double_release_rejected missing in {path}")
        if initial_capacity != record["proof_bytes"]:
            fail(f"IPA initial_buffer_capacity_bytes mismatch in {path}")
        if record.get("provider_max_proof_len_bytes") is not None:
            fail(f"IPA provider_max_proof_len_bytes must be absent/null in {path}")
        if "unchanged" not in record["initial_buffer_capacity_rule"] or "IPA" not in record["initial_buffer_capacity_rule"]:
            fail(f"IPA initial buffer rule missing unchanged marker in {path}")
        if "unaffected" not in record["initial_buffer_allocation_note"]:
            fail(f"IPA initial buffer disclosure mismatch in {path}")
        if "IPA" not in record["invocation_count_evidence"]:
            fail(f"IPA invocation evidence mismatch in {path}")
    else:
        require_number(record, "setup_ms", path)
        for field in ("setup_warm_mean_ms", "setup_warm_min_ms", "setup_warm_max_ms"):
            require_number(record, field, path)
        if not (record["setup_warm_min_ms"] <= record["setup_warm_mean_ms"] + 1e-9
                and record["setup_warm_mean_ms"] <= record["setup_warm_max_ms"] + 1e-9):
            fail(f"setup warm ordering invalid in {path}")
        if record.get("setup_scope") != "process_cold_descriptor_inspect_pin_validation":
            fail(f"setup_scope mismatch in {path}")
        if record.get("setup_process_cold") is not True or record.get("setup_warm_runs") != 2:
            fail(f"setup cold/warm metadata mismatch in {path}")
        if record.get("setup_warm_scope") != "descriptor_inspect_pin_validation_warm":
            fail(f"setup warm scope mismatch in {path}")
        if record.get("setup_unavailable_reason") is not None:
            fail(f"FRI setup_unavailable_reason must be null in {path}")
        for field in ("prepare_ms", "prepare_scope", "prepare_params_cache_state",
                      "prepare_process_cold", "prepare_warm_mean_ms", "prepare_warm_min_ms",
                      "prepare_warm_max_ms", "prepare_warm_runs", "prepare_warm_scope",
                      "prepare_warm_params_cache_state", "prepare_params_cache_basis"):
            if record.get(field) is not None:
                fail(f"FRI {field} must be null in {path}")
        require_str(record, "prepare_unavailable_reason", path)
        require_reason(record, "keygen_ms", "keygen_unavailable_reason", path)
        require_reason(record, "double_release_rejected", "double_release_unavailable_reason", path)
        provider_max_proof_len = require_int(record, "provider_max_proof_len_bytes", path, 1)
        if provider_max_proof_len != FRI_PROVIDER_MAX_PROOF_LEN:
            fail(f"FRI provider_max_proof_len_bytes mismatch in {path}")
        if initial_capacity != FRI_PROVIDER_MAX_PROOF_LEN:
            fail(f"FRI initial_buffer_capacity_bytes mismatch in {path}")
        if "maxProofLen" not in record["initial_buffer_capacity_rule"]:
            fail(f"FRI initial buffer rule missing maxProofLen in {path}")
        if "1 MiB" not in record["initial_buffer_allocation_note"] or "Disclosed memory increase" not in record["initial_buffer_allocation_note"]:
            fail(f"FRI initial buffer memory disclosure missing in {path}")
        if "plonky3_app_provider" not in record["invocation_count_evidence"]:
            fail(f"FRI invocation evidence missing synthetic test mapping in {path}")
        # FRI descriptor fields
        if record.get("descriptor_digest") != FRI_DESCRIPTOR_DIGEST:
            fail(f"FRI descriptor_digest mismatch in {path}")
        if record.get("descriptor_bytes") != 334:
            fail(f"FRI descriptor_bytes mismatch in {path}")
        if record.get("source_digest") != fri_source_digest:
            fail(f"FRI source_digest mismatch in {path}")
        if record.get("layout_digest") != fri_layout_digest:
            fail(f"FRI layout_digest mismatch in {path}")
        if record.get("dependency_digest") != fri_dependency_digest:
            fail(f"FRI dependency_digest mismatch in {path}")
        if record.get("context_digest") != fri_context_digest:
            fail(f"FRI context_digest mismatch in {path}")
        if record.get("application_profile_id") != 0x50330003 or record.get("application_profile_revision") != 1:
            fail(f"FRI application profile identity mismatch in {path}")
        if record.get("application_profile_unavailable_reason") is not None:
            fail(f"FRI application profile unsubscribe reason must be null in {path}")
        if record.get("air_id") != 10 or record.get("air_revision") != 2:
            fail(f"FRI AIR identity mismatch in {path}")
        if record.get("circuit_id") is not None or record.get("circuit_version") is not None or record.get("circuit_digest") is not None:
            fail(f"FRI IPA circuit identity fields must be null in {path}")
        require_str(record, "circuit_identity_unavailable_reason", path)
        if record.get("k") is not None:
            fail(f"FRI k must be null in {path}")
        if record.get("committed_degree_bits") != 9 or record.get("domain_rows") != 512:
            fail(f"FRI committed_degree_bits/domain_rows mismatch in {path}")
        if record.get("rows") != 256 or record.get("logical_rows") != 256:
            fail(f"FRI rows mismatch in {path}")
        expected_fri_descriptor = {
            "trace_width": 21, "max_constraint_degree": 2,
            "constraint_count_bound": 64, "quotient_chunks": 4,
            "preprocessing_columns": 0, "periodic_columns": 0,
            "next_row_columns": "0,3,4", "max_proof_bytes": 262144,
            "max_decode_alloc_bytes": 2097152, "public_field_count": 4,
            "public_bytes": 94,
            "public_schema": "instance0_value0,instance0_value1,instance1_value0,instance1_value1",
            "witness_schema": "advice0_start,advice1_start",
        }
        for field, value in expected_fri_descriptor.items():
            if record.get(field) != value:
                fail(f"FRI descriptor field {field} mismatch in {path}: {record.get(field)!r} != {value!r}")
        if "HidingFRI" not in sec_params or "log_blowup=5" not in sec_params or "num_queries=48" not in sec_params or "proven security report 127 bits" not in sec_params:
            fail(f"FRI security parameters tokens missing in {path}")
        require_null_reason(record, "params_artifact_bytes", "params_unavailable_reason", path)
        require_null_reason(record, "params_digest", "params_unavailable_reason", path)
        require_null_reason(record, "vk_digest", "vk_unavailable_reason", path)
        require_null_reason(record, "vk_artifact_bytes", "vk_unavailable_reason", path)
        require_null_reason(record, "pk_digest", "pk_unavailable_reason", path)
        require_null_reason(record, "pk_artifact_bytes", "pk_unavailable_reason", path)
        require_null_reason(record, "srs_artifact_bytes", "srs_unavailable_reason", path)
        if "transparent" not in record["srs_unavailable_reason"]:
            fail(f"FRI SRS reason missing transparency note in {path}")
        if record.get("instance_columns") is not None:
            fail(f"FRI instance_columns must be null in {path}")
        require_str(record, "instance_columns_unavailable_reason", path)
        if record.get("instance_shape") != "flattened[4]" or record.get("instance_values") != 4:
            fail(f"FRI instance shape/values mismatch in {path}")
        if record.get("witness_bytes") != 16 or record.get("public_instances_bytes") != 94:
            fail(f"FRI witness/public bytes mismatch in {path}")
        if "s=1" not in record.get("statement", "") or "256 rows" not in record.get("statement", "") or "16-bit" not in record.get("statement", "") or "[1,2,2,4]" not in record.get("statement", ""):
            fail(f"FRI statement mismatch in {path}")


def validate_ipa_common(record, path, spec):
    if record.get("implementation") != IPA_IMPL or record.get("scheme") != "zakura-vesta-ipa" or record.get("curve_field") != "vesta-fp/pasta-fp":
        fail(f"IPA implementation/scheme mismatch in {path}")
    if record.get("application_profile_id") is not None or record.get("application_profile_revision") is not None:
        fail(f"IPA application profile must be null in {path}")
    require_str(record, "application_profile_unavailable_reason", path)
    require_str(record, "descriptor_fields_note", path)
    for field in ("descriptor_digest", "descriptor_bytes", "source_digest", "layout_digest",
                  "dependency_digest", "context_digest", "air_id", "air_revision",
                  "committed_degree_bits", "trace_width", "max_constraint_degree",
                  "constraint_count_bound", "quotient_chunks", "preprocessing_columns",
                  "periodic_columns", "next_row_columns", "max_proof_bytes",
                  "max_decode_alloc_bytes", "public_field_count", "public_bytes",
                  "public_schema", "witness_schema"):
        if record.get(field) is not None:
            fail(f"IPA {field} must be null in {path}")
    if record.get("k") != spec["k"] or record.get("domain_rows") != (1 << spec["k"]):
        fail(f"IPA k/domain_rows mismatch in {path}")
    if record.get("rows") != spec["rows"] or record.get("logical_rows") != spec["rows"]:
        fail(f"IPA rows mismatch in {path}")
    if record.get("circuit") != spec["circuit"] or record.get("circuit_id") != spec["id"] or record.get("circuit_version") != spec["version"]:
        fail(f"IPA circuit identity mismatch in {path}")
    if record.get("circuit_digest") != spec["circuit_digest"]:
        fail(f"IPA circuit digest mismatch in {path}")
    if record.get("fixture_revision") != "halo2-kzg-migration-pasta-ipa-fixtures-v2":
        fail(f"IPA fixture revision mismatch in {path}")
    if record.get("fixture_set") != spec["fixture_set"]:
        fail(f"IPA fixture set mismatch in {path}")
    statement = require_str(record, "statement", path)
    if not all(token in statement for token in spec["statement_fragments"]):
        fail(f"IPA statement mismatch in {path}")
    if record.get("witness_bytes") != 32 or record.get("instance_columns") != spec["instance_columns"] or record.get("instance_shape") != spec["instance_shape"] or record.get("instance_values") != spec["public_values"]:
        fail(f"IPA witness/public shape mismatch in {path}")
    if record.get("proof_bytes") != spec["proof_bytes"] or record.get("proof_bytes_min") != spec["proof_bytes"] or record.get("proof_bytes_max") != spec["proof_bytes"]:
        fail(f"IPA proof_bytes mismatch in {path}")
    if record.get("public_instances_bytes") != spec["instances_bytes"]:
        fail(f"IPA public_instances_bytes mismatch in {path}")
    if record.get("params_artifact_bytes") != expected_params_artifact_bytes(spec["k"]):
        fail(f"IPA params_artifact_bytes mismatch in {path}")
    if record.get("params_digest") != spec["params_digest"] or record.get("vk_digest") != spec["vk_digest"]:
        fail(f"IPA params/vk digest mismatch in {path}")
    if record.get("params_unavailable_reason") is not None:
        fail(f"IPA params_unavailable_reason must be null in {path}")
    require_hex64(record, "pk_digest", path)
    require_null_reason(record, "vk_artifact_bytes", "vk_unavailable_reason", path)
    require_null_reason(record, "pk_artifact_bytes", "pk_unavailable_reason", path)
    require_null_reason(record, "srs_artifact_bytes", "srs_unavailable_reason", path)
    if "no trusted setup" not in record["srs_unavailable_reason"]:
        fail(f"IPA SRS reason missing no-trusted-setup note in {path}")
    if record.get("invalid_proof_rejection_mode") != "false (no exception)":
        fail(f"IPA invalid rejection mode mismatch in {path}")
    if record.get("invalid_proof_false_count") != expected_runs or record.get("invalid_proof_exception_count") != 0:
        fail(f"IPA invalid rejection false/exception counts mismatch in {path}")


IPA_SPECS = {
    "single": {
        "circuit": "single", "id": 0x2_1001, "version": 1, "k": 8, "rows": 1,
        "instance_columns": 1, "instance_shape": "[1]", "public_values": 1,
        "instances_bytes": 68, "proof_bytes": 1280, "fixture_set": "single_v1",
        "circuit_digest": "a1" * 32,
        "vk_digest": ipa_manifest["circuits"]["single"]["vk_digest"]["hex"],
        "params_digest": ipa_manifest["circuits"]["single"]["params_digest"]["hex"],
        "statement_fragments": ("x=42", "[42]"),
    },
    "multi": {
        "circuit": "multi", "id": 0x2_1002, "version": 2, "k": 10, "rows": 256,
        "instance_columns": 2, "instance_shape": "[2,2]", "public_values": 4,
        "instances_bytes": 168, "proof_bytes": 3008, "fixture_set": "multi_v2",
        "circuit_digest": "9972b56b2a9939f1b8847483a682450a03b50badd63c8d4f10fe2b01dbca8eb2",
        "vk_digest": ipa_manifest["circuits"]["multi"]["vk_digest"]["hex"],
        "params_digest": ipa_manifest["circuits"]["multi"]["params_digest"]["hex"],
        "statement_fragments": ("s=1", "256 rows", "16-bit", "[1,2]", "[2,4]"),
    },
}
# merged records metadata validation
for item in merged_records:
    label = f"{item['target']}-{item['implementation']}-{item['circuit']}"
    validate_common(
        item, label, item["target"], item["circuit"],
        "ipa" if item["implementation"] == IPA_IMPL else "fri",
    )
    if item["implementation"] == IPA_IMPL:
        spec = IPA_SPECS[item["circuit"]]
        if item.get("comparison_group") != ("common-multi-v2" if item["circuit"] == "multi" else "single-v1"):
            fail(f"merged IPA comparison_group mismatch for {label}")
        if item.get("comparison_role") != ("ipa_common_multi_v2" if item["circuit"] == "multi" else "ipa_single_v1_unchanged"):
            fail(f"merged IPA comparison_role mismatch for {label}")
        validate_ipa_common(item, label, spec)
        if item["fixture_manifest_sha256"] != ipa_manifest_sha:
            fail(f"IPA fixture manifest sha mismatch for {label}")
    else:
        if item.get("comparison_group") != "common-multi-v2" or item.get("comparison_role") != "fri_same_common_multi_v2":
            fail(f"merged FRI comparison metadata mismatch for {label}")
        if item.get("implementation") != FRI_IMPL or item.get("scheme") != "plonky3-hiding-fri-goldilocks" or item.get("curve_field") != "goldilocks64/320-bit-challenge":
            fail(f"merged FRI implementation/scheme mismatch for {label}")
        if item.get("fixture_revision") != "halo2-kzg-migration-fri-fixtures-v1" or item.get("fixture_set") != "fri/v2":
            fail(f"merged FRI fixture revision/set mismatch for {label}")
        if item["fixture_manifest_sha256"] != fri_manifest_sha:
            fail(f"FRI fixture manifest sha mismatch for {label}")
        if item.get("invalid_proof_rejection_mode") != "false_or_value_error":
            fail(f"merged FRI invalid rejection mode mismatch for {label}")

# Native/WASI parity for every profile/implementation
PARITY_FIELDS = (
    "schema", "record", "implementation", "scheme", "curve_field", "profile_id",
    "application_profile_id", "application_profile_revision",
    "comparison_group", "comparison_role", "measurement_boundary",
    "benchmark_process_isolation", "security_target_bits", "security_target_kind",
    "security_model", "security_parameters", "full_zk", "circuit_origin",
    "circuit", "circuit_id", "circuit_version", "circuit_digest", "air_id",
    "air_revision", "fixture_revision", "fixture_set", "descriptor_digest",
    "descriptor_bytes", "source_digest", "layout_digest", "dependency_digest",
    "context_digest", "k", "committed_degree_bits", "domain_rows", "rows",
    "logical_rows", "trace_width", "max_constraint_degree",
    "constraint_count_bound", "quotient_chunks", "preprocessing_columns",
    "periodic_columns", "next_row_columns", "max_proof_bytes",
    "max_decode_alloc_bytes", "public_field_count", "public_bytes",
    "public_schema", "witness_schema", "statement", "witness_bytes",
    "instance_columns", "instance_shape", "instance_values", "warmup", "runs",
    "prepare_scope", "prepare_params_cache_state", "prepare_process_cold",
    "prepare_warm_runs", "prepare_warm_scope", "prepare_warm_params_cache_state",
    "prepare_params_cache_basis", "setup_scope", "setup_process_cold",
    "setup_warm_runs", "setup_warm_scope", "security_target_bits",
    "verify_pinned_valid", "invalid_proof_runs", "invalid_proof_rejected_count",
    "invalid_proof_rejection_mode", "invalid_proof_rejected",
    "invalid_proof_pinned_rejected", "double_release_rejected",
    "proof_bytes_variable", "public_instances_bytes", "params_artifact_bytes",
    "params_digest", "params_unavailable_reason", "vk_digest",
    "vk_artifact_bytes", "vk_unavailable_reason", "pk_digest",
    "pk_artifact_bytes", "pk_unavailable_reason", "srs_artifact_bytes",
    "srs_unavailable_reason", "key_artifact_note", "circuit_metadata_note",
    "linear_memory_page_size_bytes", "features", "profile", "profile_label",
    "policy", "fixture_manifest_sha256", "fixture_note", "params_artifact_note",
    "prove_boundary_note", "native_target", "host_triple", "nim_version",
    "rust_version", "cargo_version", "wasmer_version", "wasi_sdk_version",
    "commit", "dirty", "dirty_path_count", "cargo_lock_sha256",
    "example_cargo_lock_sha256", "plonky3_example_cargo_lock_sha256",
    "native_rayon_num_threads", "runs_requirement", "benchmark_timeout_seconds",
    "benchmark_revision", "measurement_phase", "baseline_reference",
    "initial_buffer_capacity_rule", "initial_buffer_capacity_bytes",
    "initial_buffer_allocation_note", "prove_calls_per_invocation",
    "invocation_count_evidence", "provider_max_proof_len_bytes",
)
by_key = {}
for item in merged_records:
    key = (item["implementation"], item["circuit"])
    by_key.setdefault(key, []).append(item)
if len(by_key) != 3:
    fail(f"expected 3 implementation/profile groups, got {len(by_key)}")
for key, items in by_key.items():
    if sorted(i["target"] for i in items) != ["native", "wasi"]:
        fail(f"target pair missing for {key}")
    left = next(i for i in items if i["target"] == "native")
    right = next(i for i in items if i["target"] == "wasi")
    for field in PARITY_FIELDS:
        if left.get(field) != right.get(field):
            fail(
                f"Native/WASI mismatch for {key} field {field}: "
                f"{left.get(field)!r} != {right.get(field)!r}"
            )
    if key[0] == IPA_IMPL:
        if left["proof_bytes"] != right["proof_bytes"]:
            fail(f"IPA proof_bytes target mismatch for {key}")

# ensure per-target/impl artifact sizes match expected metadata values
for item in merged_records:
    target = item["target"]
    kind = "ipa" if item["implementation"] == IPA_IMPL else "fri"
    if target == "native":
        expected_bin = int(os.environ["H2K_IPA_NATIVE_BIN_BYTES"] if kind == "ipa" else os.environ["H2K_FRI_NATIVE_BIN_BYTES"])
        expected_archive = int(os.environ["H2K_IPA_NATIVE_ARCHIVE_BYTES"] if kind == "ipa" else os.environ["H2K_FRI_NATIVE_APP_ARCHIVE_BYTES"])
        expected_common = None if kind == "ipa" else int(os.environ["H2K_FRI_NATIVE_COMMON_ARCHIVE_BYTES"])
        if item.get("native_binary_bytes") != expected_bin or item.get("native_consumer_archive_bytes") != expected_archive or item.get("native_common_archive_bytes") != expected_common:
            fail(f"native artifact size metadata mismatch for {item['implementation']}/{item['circuit']}")
    else:
        expected_wasm = int(os.environ["H2K_IPA_WASM_BYTES"] if kind == "ipa" else os.environ["H2K_FRI_WASM_BYTES"])
        expected_archive = int(os.environ["H2K_IPA_WASI_ARCHIVE_BYTES"] if kind == "ipa" else os.environ["H2K_FRI_WASI_APP_ARCHIVE_BYTES"])
        expected_common = None if kind == "ipa" else int(os.environ["H2K_FRI_WASI_COMMON_ARCHIVE_BYTES"])
        if item.get("wasm_bytes") != expected_wasm or item.get("wasi_consumer_archive_bytes") != expected_archive or item.get("wasi_common_archive_bytes") != expected_common:
            fail(f"WASI artifact size metadata mismatch for {item['implementation']}/{item['circuit']}")

# map labels -> merged records in deterministic order
ordered = []
label_to_key = {
    "native-ipa-single": (IPA_IMPL, "single", "native"),
    "native-ipa-multi": (IPA_IMPL, "multi", "native"),
    "native-fri": (FRI_IMPL, "fri", "native"),
    "wasi-ipa-single": (IPA_IMPL, "single", "wasi"),
    "wasi-ipa-multi": (IPA_IMPL, "multi", "wasi"),
    "wasi-fri": (FRI_IMPL, "fri", "wasi"),
}
for label, target, circuit, kind in case_specs:
    impl = IPA_IMPL if kind == "ipa" else FRI_IMPL
    matches = [i for i in merged_records if (i["implementation"], i["circuit"], i["target"]) == (impl, circuit, target)]
    if len(matches) != 1:
        fail(f"duplicate/missing merged record for {label}")
    ordered.append(matches[0])

# ---- write preserving the 10 baseline records byte-for-byte --------------
tmp_path = out_path + ".tmp"
try:
    with open(tmp_path, "wb") as handle:
        handle.write(preserved_bytes)
        for item in ordered:
            handle.write((json.dumps(item, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8"))
    os.replace(tmp_path, out_path)
except OSError as error:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    fail(f"failed to write JSONL output {out_path}: {error}")

with open(out_path, "rb") as handle:
    final_bytes = handle.read()
if not final_bytes.startswith(preserved_bytes):
    fail("preserved 10 baseline records (4 v1 + 6 T07 v2) are not byte-for-byte at the top of output")
final_lines = final_bytes.splitlines()
if len(final_lines) != len(preserved_lines) + len(ordered):
    fail(f"unexpected JSONL line count after write: {len(final_lines)}")
for line in final_lines:
    try:
        json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"written JSONL line is not valid JSON: {exc}")

# ---- console summary ------------------------------------------------------
def fmt(value):
    return "n/a" if value is None else f"{value:.3f}"

header = (
    f"{'target':<7} {'impl/circuit':<28} {'rows':>4} {'setup/prep':>10} "
    f"{'warm_mean':>10} {'prove_p50':>10} {'prove_p95':>10} {'verify_p50':>10} "
    f"{'verify_p95':>10} {'pin_p50':>9} {'invalid_p50':>11} "
    f"{'proof_B':>15} {'public_B':>8} {'params_B':>8}"
)
print(header)
for item in ordered:
    primary = item.get("setup_ms") if item.get("setup_ms") is not None else item.get("prepare_ms")
    warm = item.get("setup_warm_mean_ms") if item.get("setup_warm_mean_ms") is not None else item.get("prepare_warm_mean_ms")
    proof_cell = (
        f"{item['proof_bytes_min']}-{item['proof_bytes_max']}"
        if item["proof_bytes_variable"] else str(item["proof_bytes"])
    )
    params_cell = "n/a" if item["params_artifact_bytes"] is None else str(item["params_artifact_bytes"])
    print(
        f"{item['target']:<7} {item['implementation'] + '/' + item['circuit']:<28} "
        f"{item['rows']:>4} {fmt(primary):>10} {fmt(warm):>10} "
        f"{item['prove_p50_ms']:>10.3f} {item['prove_p95_ms']:>10.3f} "
        f"{item['verify_p50_ms']:>10.3f} {item['verify_p95_ms']:>10.3f} "
        f"{item['verify_pinned_p50_ms']:>9.3f} "
        f"{item['invalid_proof_verify_p50_ms']:>11.3f} "
        f"{proof_cell:>15} {item['public_instances_bytes']:>8} {params_cell:>8}"
    )
for item in ordered:
    print(
        f"rss target={item['target']} impl={item['implementation']} circuit={item['circuit']} "
        f"peak_rss_kib={item['peak_rss_kib']} source=wait4"
    )
    if item["target"] == "wasi":
        print(
            f"linear_memory target=wasi impl={item['implementation']} circuit={item['circuit']} "
            f"pages_max_sampled={item['linear_memory_pages_max_sampled']} "
            f"capacity_bytes={item['linear_memory_bytes_capacity_max_sampled']} (sampled capacity, not allocator usage)"
        )
print(
    f"artifacts ipa_wasm_bytes={os.environ['H2K_IPA_WASM_BYTES']} "
    f"ipa_native_binary_bytes={os.environ['H2K_IPA_NATIVE_BIN_BYTES']} "
    f"ipa_native_archive_bytes={os.environ['H2K_IPA_NATIVE_ARCHIVE_BYTES']} "
    f"ipa_wasi_archive_bytes={os.environ['H2K_IPA_WASI_ARCHIVE_BYTES']}"
)
print(
    f"artifacts fri_wasm_bytes={os.environ['H2K_FRI_WASM_BYTES']} "
    f"fri_native_binary_bytes={os.environ['H2K_FRI_NATIVE_BIN_BYTES']} "
    f"fri_native_app_archive_bytes={os.environ['H2K_FRI_NATIVE_APP_ARCHIVE_BYTES']} "
    f"fri_native_common_archive_bytes={os.environ['H2K_FRI_NATIVE_COMMON_ARCHIVE_BYTES']} "
    f"fri_wasi_app_archive_bytes={os.environ['H2K_FRI_WASI_APP_ARCHIVE_BYTES']} "
    f"fri_wasi_common_archive_bytes={os.environ['H2K_FRI_WASI_COMMON_ARCHIVE_BYTES']}"
)
over_5s = [
    (i["target"], i["implementation"], i["circuit"], i["prove_p95_ms"], i["verify_p95_ms"])
    for i in ordered
    if i["warm_p95_over_5s"]
]
print(f"warm_p95_over_5s_count={len(over_5s)}")
for target, impl, circuit, prove_p95, verify_p95 in over_5s:
    print(
        f"warm_p95_over_5s target={target} impl={impl} circuit={circuit} "
        f"prove_p95_ms={prove_p95:.3f} verify_p95_ms={verify_p95:.3f} "
        f"note={next(i['warm_p95_over_5s_note'] for i in ordered if i['target']==target and i['implementation']==impl and i['circuit']==circuit)}"
    )
print(f"wrote {len(ordered)} new T10 v2 records preserving {len(preserved_lines)} baseline records (4 v1 + 6 T07 v2) to {out_path}")
print(
    f"records: old_v1={len(v1_lines)} old_v2_baseline={len(baseline_v2_lines)} "
    f"new_t10_v2={len(ordered)} total={len(preserved_lines) + len(ordered)} "
    f"fixture_manifest_sha256_ipa={ipa_manifest_sha} "
    f"fixture_manifest_sha256_fri={fri_manifest_sha}"
)
PY

echo "==> Halo2 KZG migration IPA/FRI Native/WASI benchmark evidence complete: $out" >&2
