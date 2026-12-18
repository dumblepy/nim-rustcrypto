#!/usr/bin/env bash
# Native unused-code gate for the per-algorithm RustCrypto FFI distribution.
#
# This gate links three minimal Nim consumers against the split archives and
# inspects the final executable with nm:
#   * sha256 only must contain rustcrypto_sha256 and no unrelated rustcrypto_* C
#     ABI roots;
#   * sha256 + hmac + secp256k1 must link without duplicate/unresolved errors;
#   * the umbrella facade must still not retain unrelated algorithm code when
#     only sha256 is called.
#
# The manifest checksums and symbol ownership are validated independently with
# python3 (see ci/validate_rustcrypto_ffi_bundle.sh).
#
# Usage:
#   bash ci/test_archive_split.sh
#
# Environment:
#   CARGO_TARGET_DIR                  use this Cargo target directory
#   RUSTCRYPTO_ARCHIVE_SPLIT_REBUILD=1
#                                     rebuild the native bundle even if present
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
host_os="$(uname -s)"
host_arch="$(uname -m)"

if [[ "$host_os" != "Linux" || "$host_arch" != "x86_64" ]]; then
  echo "archive split gate: requires Linux x86_64 native linking (found ${host_os}/${host_arch})" >&2
  exit 1
fi

for tool in cargo rustc python3 nim; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "archive split gate: required tool not found on PATH: $tool" >&2
    exit 1
  fi
done

cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

native_bundle="$repo_root/rustcrypto-ffi/dist/linux-x86_64/release"

if [[ ! -f "$native_bundle/manifest.json" || "${RUSTCRYPTO_ARCHIVE_SPLIT_REBUILD:-0}" == "1" ]]; then
  echo "==> Building native per-algorithm archives"
  rm -rf "$native_bundle"
  (
    cd "$repo_root/rustcrypto-ffi"
    cargo build --locked --release --lib
    python3 tools/build_archives.py \
      --target linux-x86_64 \
      --profile release \
      --staging "$cargo_target_dir/release/librust_crypto_ffi.a"
  )
fi

echo "==> Validating native manifest (standard policy: no BN254)"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$native_bundle" linux-x86_64 "" release standard
python3 - "$repo_root/rustcrypto-ffi/tools/archives.json" "$native_bundle/manifest.json" "$native_bundle" <<'PY'
import json
import pathlib
import sys

config = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
manifest_path = pathlib.Path(sys.argv[2])
bundle = pathlib.Path(sys.argv[3])
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
forbidden = {
    "bn254", "bn254_field", "poseidon", "poseidon2", "groth16",
    "groth16_prover", "plonk_bn254", "halo2_kzg", "halo2_ipa",
}
retired = {
    "poseidon", "poseidon2", "groth16", "groth16_prover",
    "plonk_bn254", "halo2_kzg", "halo2_ipa",
}
config_entries = {entry.get("id"): entry for entry in config.get("algorithms", [])}
retired_in_config = sorted(retired & set(config_entries))
if retired_in_config:
    raise SystemExit(f"archives.json still lists retired archive ids: {retired_in_config}")
for required_optional in ("bn254", "bn254_field"):
    entry = config_entries.get(required_optional)
    if entry is None or entry.get("optional") is not True:
        raise SystemExit(f"archives.json must keep {required_optional} optional=true")
field_profile = config_entries.get("field_profile")
if field_profile is None or field_profile.get("optional") is True:
    raise SystemExit("archives.json must keep field_profile non-optional")
expected_algorithms = {
    archive_id
    for archive_id, entry in config_entries.items()
    if entry.get("optional") is not True
}
archives = set(manifest.get("archives", {}))
algorithms = set(manifest.get("algorithms", []))
bad = sorted(forbidden & (archives | algorithms))
if bad:
    raise SystemExit(f"standard manifest contains forbidden BN254 archives: {bad}")
missing = sorted(expected_algorithms - algorithms)
extra = sorted(algorithms - expected_algorithms)
if missing or extra:
    raise SystemExit(
        f"standard algorithms mismatch archives.json non-optional set: "
        f"missing={missing} extra={extra}"
    )
expected_archives = expected_algorithms | {manifest.get("commonArchive", "common")}
if archives != expected_archives:
    raise SystemExit(
        f"standard archives mismatch expected non-optional + common: "
        f"missing={sorted(expected_archives - archives)} "
        f"extra={sorted(archives - expected_archives)}"
    )
for archive_id in forbidden:
    if (bundle / f"librust_crypto_ffi_{archive_id}.a").exists():
        raise SystemExit(f"standard bundle contains forbidden archive file: {archive_id}")
disk_archives = {path.name for path in bundle.glob("*.a")}
expected_files = {
    entry["file"] for entry in manifest.get("archives", {}).values()
}
if disk_archives != expected_files:
    raise SystemExit(
        f"standard bundle files mismatch manifest: missing={sorted(expected_files - disk_archives)} "
        f"extra={sorted(disk_archives - expected_files)}"
    )
print(
    f"standard manifest/archive inventory has no BN254 entries "
    f"({len(algorithms)} algorithms + common)"
)
PY

# The wasm bundles are produced by the release job.  When they are present
# (Linux only), validate their manifests too; this gate never links wasm.
for wasm_target in wasm32-unknown-unknown wasm32-wasip1; do
  wasm_bundle="$repo_root/rustcrypto-ffi/dist/$wasm_target/release"
  if [[ -f "$wasm_bundle/manifest.json" ]]; then
    echo "==> Validating $wasm_target manifest (standard policy)"
    bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
      "$wasm_bundle" "$wasm_target" "" release standard
  fi
done

find_nm() {
  if command -v nm >/dev/null 2>&1; then
    command -v nm
    return
  fi
  for candidate in llvm-nm llvm-nm-21 llvm-nm-20 llvm-nm-19 llvm-nm-18 llvm-nm-17; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return
    fi
  done
  return 1
}

if ! nm_tool="$(find_nm)"; then
  echo "archive split gate: nm or llvm-nm is required" >&2
  exit 1
fi

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-archive-split.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work_root"
  exit "$status"
}
trap cleanup EXIT

consumer_exe=""
build_consumer() {
  local name="$1"
  local source="$2"
  consumer_exe="$work_root/$name"
  echo "==> Compiling $name consumer"
  (
    cd "$repo_root"
    nim c --hints:off --warnings:off \
      --path:"$repo_root/src" \
      -o:"$consumer_exe" "$source"
  )
}

defined_symbols() {
  local executable="$1"
  "$nm_tool" -g --defined-only "$executable" | awk 'NF > 0 {print $NF}'
}

assert_has_symbol() {
  local executable="$1"
  local symbol="$2"
  local symbols
  symbols="$(defined_symbols "$executable")"
  if ! grep -qx "$symbol" <<<"$symbols"; then
    echo "archive split gate: $executable is missing defined symbol $symbol" >&2
    echo "--- rustcrypto symbols in $executable ---" >&2
    printf '%s\n' "$symbols" | awk '/^rustcrypto_/' | sort -u >&2
    exit 1
  fi
}

assert_forbidden_absent() {
  local executable="$1"
  local offenders
  offenders="$(defined_symbols "$executable" \
    | awk '/^rustcrypto_(rsa|bls12|bn254|halo2|groth16|plonk|plonky2_|poseidon|secp256k1)/' \
    | sort -u)"
  if [[ -n "$offenders" ]]; then
    echo "archive split gate: $executable retained unrelated rustcrypto symbols:" >&2
    printf '  %s\n' $offenders >&2
    exit 1
  fi
}

sha256_source="$work_root/sha256_only.nim"
cat > "$sha256_source" <<'NIM'
import rustcrypto/algorithm/sha256

doAssert sha256Hex("abc") ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
NIM

build_consumer sha256-only "$sha256_source"
"$consumer_exe"
assert_has_symbol "$consumer_exe" rustcrypto_sha256
assert_forbidden_absent "$consumer_exe"

multi_source="$work_root/multi_algorithm.nim"
cat > "$multi_source" <<'NIM'
import rustcrypto/algorithm/sha256
import rustcrypto/algorithm/hmac
import rustcrypto/algorithm/secp256k1

doAssert sha256Hex("abc") ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
doAssert hmacSha256Hex("key", "The quick brown fox jumps over the lazy dog") ==
  "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"

var secretKey: Secp256k1SecretKey
secretKey[31] = 1
doAssert $Secp256k1.publicKeyCompressed(secretKey) ==
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
NIM

build_consumer multi-algorithm "$multi_source"
"$consumer_exe"
assert_has_symbol "$consumer_exe" rustcrypto_sha256
assert_has_symbol "$consumer_exe" rustcrypto_hmac_sha256
assert_has_symbol "$consumer_exe" rustcrypto_secp256k1_public_key_from_secret_key

umbrella_source="$work_root/umbrella.nim"
cat > "$umbrella_source" <<'NIM'
import rustcrypto

doAssert sha256Hex("abc") ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
NIM

build_consumer umbrella "$umbrella_source"
"$consumer_exe"
assert_has_symbol "$consumer_exe" rustcrypto_sha256
assert_forbidden_absent "$consumer_exe"

echo "archive split gate passed"
