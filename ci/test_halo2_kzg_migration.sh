#!/usr/bin/env bash
# T1b gate for the experimental Halo2 KZG/BN254 -> Pasta IPA migration example
# (`examples/halo2-kzg-migration`, circuit 0x2_1001 v1 single /
# 0x2_1002 v2 common multi statement; historical multi v1 rejected).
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
#   * verify-only Rust tests (`--features verify-only`) plus verify-only
#     staticlibs for Native/wasm32-wasip1/wasm32-unknown-unknown with the 10
#     ABI roots (2 unconditional prove stubs, status 27) and no forbidden
#     prover/PK/secret-RNG internals,
#   * verify-only Nim consumer execution on Native and wasm32-wasip1/Wasmer:
#     pinned single/multi fixtures, both Native- and WASI-emitted fresh prover
#     proofs, negative/tamper rejection, prepared-key lifecycle, raw prove-stub
#     output/length/entropy contract, and final-artifact symbol closure,
#   * example-local generated schemaVersion 2 verify-only Bare manifest
#     (measured sha256/size/profile/target/ownership) with fail-closed resolver
#     and automated wrong-target/profile/missing/empty/checksum/flag/legacy/
#     prover-archive/missing-root negative tests,
#   * Bare Wasm (wasm32-unknown-unknown) IPA verify-only Nim consumer final
#     link (single/multi prepare/verify/verify_pinned/instances/release) via the
#     common build_wasm local-provider route: zero imports, memory+probe
#     exports, 8 verifier roots + shared release, prove stubs GC'd, forbidden
#     prover/PK/secret-RNG symbols absent, static report re-verified
#     (link-only; NEVER executed; supplemental Rust probe preserved),
#   * no prover-enabled Bare profile is built or claimed as PASS (not required
#     by the public build contract; verify-only is mandatory).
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
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"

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
  if ! rm -rf -- "$tmp"; then
    echo "test_halo2_kzg_migration: ERROR: failed to remove workspace: $tmp" >&2
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT

# Hold/reuse the shared archive workspace lock from core archive preparation
# through all Native/WASI/Bare consumers and audits.
if ! shared_archive_lock_acquire "$repo_root"; then
  fail "failed to acquire shared archive lock"
fi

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
if manifest.get("revision") != "halo2-kzg-migration-pasta-ipa-fixtures-v2":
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
        "file_prefix": "single_v1",
        "vk_digest_hex": "aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d",
        "params_digest_hex": "d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64",
    },
    "multi": {
        "name": "halo2-kzg-multi-ipa-migration-v2",
        "circuit_id": 0x2_1002,
        "circuit_version": 2,
        "fixture_k": 10,
        "k_min": 10,
        "k_max": 12,
        "witness_len": 32,
        "instance_columns": [2, 2],
        "public_values": 4,
        "circuit_digest": "9972b56b2a9939f1b8847483a682450a03b50badd63c8d4f10fe2b01dbca8eb2",
        "public_value_columns": [[1, 2], [2, 4]],
        "proof_bytes": 3008,
        "instances_bytes": 168,
        "file_prefix": "multi_v2",
        "vk_digest_hex": "1f55b797f9fcfcd7ec07c28aae18f1c3801f896ed9f3e7bd3f16171e85c9f3d7",
        "params_digest_hex": "a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d",
    },
}

history_expected = {
    "multi_v1": {
        "name": "halo2-kzg-multi-ipa-migration",
        "circuit_id": 0x2_1002,
        "circuit_version": 1,
        "fixture_k": 10,
        "instance_columns": [2, 2],
        "public_values": 4,
        "circuit_digest": "b2" * 32,
        "public_value_columns": [[1, 2], [2, 4]],
        "proof_bytes": 1920,
        "instances_bytes": 168,
        "file_prefix": "history/multi_v1",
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
history = manifest.get("history")
if not isinstance(history, dict) or set(history) != set(history_expected):
    raise SystemExit(f"fixture manifest history set mismatch: {sorted(history) if isinstance(history, dict) else history!r}")

referenced = {"manifest.json"}
current_entries = [(name, circuits[name], "circuits") for name in expected]
history_entries = [(name, history[name], "history") for name in history_expected]
for name, entry, group in current_entries + history_entries:
    want = expected[name] if group == "circuits" else history_expected[name]
    if not isinstance(entry, dict):
        raise SystemExit(f"{group}.{name}: entry must be an object")
    if group == "circuits":
        if not isinstance(entry.get("description"), str) or not entry["description"]:
            raise SystemExit(f"{name}: missing description")
        keys = (
            "name", "circuit_id", "circuit_version", "fixture_k", "k_min", "k_max",
            "witness_len", "instance_columns", "public_values", "circuit_digest",
        )
    else:
        if not isinstance(entry.get("status"), str) or "historical" not in entry["status"]:
            raise SystemExit(f"history.{name}: entry not marked historical")
        if not isinstance(entry.get("note"), str) or not entry["note"]:
            raise SystemExit(f"history.{name}: missing note")
        keys = (
            "name", "circuit_id", "circuit_version", "instance_columns",
            "public_values", "circuit_digest",
        )
    for key in keys:
        if entry.get(key) != want[key]:
            raise SystemExit(f"{group}.{name}: manifest {key}={entry.get(key)!r} != {want[key]!r}")

    pv_columns = entry.get("public_value_columns_be_hex")
    expected_pv = want["public_value_columns"]
    if not isinstance(pv_columns, list) or len(pv_columns) != len(expected_pv):
        raise SystemExit(f"{group}.{name}: public_value_columns_be_hex column count mismatch")
    flat_values = b""
    for col_index, (column, expected_column) in enumerate(zip(pv_columns, expected_pv)):
        if not isinstance(column, list) or len(column) != len(expected_column):
            raise SystemExit(f"{group}.{name}: public value column {col_index} length mismatch")
        for value_hex, expected_value in zip(column, expected_column):
            expected_hex = f"{expected_value:064x}"
            if value_hex != expected_hex:
                raise SystemExit(
                    f"{group}.{name}: public value column {col_index} mismatch: {value_hex!r} != {expected_hex!r}"
                )
            flat_values += bytes.fromhex(value_hex)
    if len(flat_values) != want["public_values"] * 32:
        raise SystemExit(f"{group}.{name}: flattened public values length mismatch")

    for key, expected_bytes, expected_hex, kind in (
        ("proof", want["proof_bytes"], None, "proof"),
        ("instances", want["instances_bytes"], None, "instances"),
        ("vk_digest", 65, want["vk_digest_hex"], "digest"),
        ("params_digest", 65, want["params_digest_hex"], "digest"),
    ):
        meta = entry.get(key)
        if not isinstance(meta, dict):
            raise SystemExit(f"{group}.{name}: missing {key} metadata")
        expected_keys = {"bytes", "file", "sha256"} | ({"hex"} if kind == "digest" else set())
        if set(meta) != expected_keys:
            raise SystemExit(f"{group}.{name}: {key} metadata key set mismatch: {sorted(meta)}")
        filename = meta.get("file")
        expected_filename = f"{want['file_prefix']}.{key}" if kind != "digest" else (
            f"{want['file_prefix']}.vk_digest" if key == "vk_digest" else f"{want['file_prefix']}.params_digest"
        )
        if filename != expected_filename:
            raise SystemExit(f"{group}.{name}: {key} file name mismatch: {filename!r} != {expected_filename!r}")
        lowered = filename.lower()
        if any(token in lowered for token in ("witness", "secret", "proving", ".pk", "pk_")):
            raise SystemExit(f"{group}.{name}: forbidden witness/PK/secret fixture file: {filename}")
        referenced.add(filename)
        path = os.path.join(root, filename)
        if not os.path.isfile(path):
            raise SystemExit(f"{group}.{name}: fixture file missing: {filename}")
        data = open(path, "rb").read()
        if any(magic in data for magic in legacy_magics):
            raise SystemExit(f"{group}.{name}: fixture {filename} contains legacy RCH2 magic")
        if meta.get("bytes") != expected_bytes or len(data) != expected_bytes:
            raise SystemExit(f"{group}.{name}: {key} byte length mismatch: {len(data)} != {expected_bytes}")
        digest = hashlib.sha256(data).hexdigest()
        if meta.get("sha256") != digest:
            raise SystemExit(f"{group}.{name}: {key} sha256 mismatch")
        if kind == "proof":
            if data[:8] != b"RCZKURPF":
                raise SystemExit(f"{group}.{name}: proof fixture missing RCZKURPF magic")
            if int.from_bytes(data[8:12], "big") != 1:
                raise SystemExit(f"{group}.{name}: proof codec version mismatch")
            if int.from_bytes(data[12:16], "big") != 1:
                raise SystemExit(f"{group}.{name}: proof profile mismatch")
            if int.from_bytes(data[16:20], "big") != want["circuit_id"]:
                raise SystemExit(f"{group}.{name}: proof circuit id mismatch")
            if int.from_bytes(data[20:24], "big") != want["circuit_version"]:
                raise SystemExit(f"{group}.{name}: proof circuit version mismatch")
            if int.from_bytes(data[24:28], "big") != want["fixture_k"]:
                raise SystemExit(f"{group}.{name}: proof k mismatch")
            if int.from_bytes(data[28:32], "big") != len(data) - 32:
                raise SystemExit(f"{group}.{name}: proof length header mismatch")
        elif kind == "instances":
            if data[:8] != b"RCZKURIN":
                raise SystemExit(f"{group}.{name}: instances fixture missing RCZKURIN magic")
            columns = want["instance_columns"]
            if len(data) != 32 + 4 * len(columns) + want["public_values"] * 32:
                raise SystemExit(f"{group}.{name}: instances canonical length mismatch")
            if int.from_bytes(data[8:12], "big") != 1:
                raise SystemExit(f"{group}.{name}: instances codec version mismatch")
            if int.from_bytes(data[12:16], "big") != 1:
                raise SystemExit(f"{group}.{name}: instances profile mismatch")
            if int.from_bytes(data[16:20], "big") != want["circuit_id"]:
                raise SystemExit(f"{group}.{name}: instances circuit id mismatch")
            if int.from_bytes(data[20:24], "big") != want["circuit_version"]:
                raise SystemExit(f"{group}.{name}: instances circuit version mismatch")
            if int.from_bytes(data[24:28], "big") != want["fixture_k"]:
                raise SystemExit(f"{group}.{name}: instances k mismatch")
            if int.from_bytes(data[28:32], "big") != len(columns):
                raise SystemExit(f"{group}.{name}: instances column count mismatch")
            offset = 32
            decoded_values = b""
            for expected_count in columns:
                if int.from_bytes(data[offset:offset + 4], "big") != expected_count:
                    raise SystemExit(f"{group}.{name}: instances per-column count mismatch")
                offset += 4
                end = offset + expected_count * 32
                if end > len(data):
                    raise SystemExit(f"{group}.{name}: instances value region truncated")
                decoded_values += data[offset:end]
                offset = end
            if offset != len(data) or decoded_values != flat_values:
                raise SystemExit(f"{group}.{name}: instances public values differ from manifest")
        else:
            try:
                text = data.decode("ascii")
            except UnicodeDecodeError as error:
                raise SystemExit(f"{group}.{name}: {key} not ascii: {error}")
            if text != expected_hex + "\n" or meta.get("hex") != expected_hex:
                raise SystemExit(f"{group}.{name}: {key} digest text/hex mismatch")

for legacy_name in (
    "single.proof", "single.instances", "single.vk_digest", "single.params_digest",
    "multi.proof", "multi.instances", "multi.vk_digest", "multi.params_digest",
):
    if os.path.exists(os.path.join(root, legacy_name)):
        raise SystemExit(f"unversioned old fixture still present: {legacy_name}")

actual = set()
for dirpath, dirnames, filenames in os.walk(root):
    rel = os.path.relpath(dirpath, root)
    if rel == ".":
        # The FRI migration fixture family is owned separately and not part of
        # this IPA manifest; ignore its directory without touching it.
        dirnames[:] = [name for name in dirnames if name != "fri"]
    for filename in filenames:
        actual.add(os.path.normpath(os.path.join(rel, filename)).replace(os.sep, "/"))
if actual != referenced:
    raise SystemExit(
        f"fixture directory unexpected/missing files: actual={sorted(actual)} expected={sorted(referenced)}"
    )
print(
    f"fixture manifest ok: 2 current circuits (single v1, multi v2), "
    f"{len(referenced) - 1 - 4} current + 4 historical files, sha256/magics/no-witness/version verified"
)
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

parse_cargo_rust_tests() {
  local log="$1"
  awk '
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
  ' "$log"
}

echo "==> running Rust tests in examples/halo2-kzg-migration"
rust_test_log="$tmp/halo2-kzg-migration-cargo-test.log"
if ! (
  cd "$example"
  run_limited "$build_timeout" cargo test --locked --release -- --test-threads=1
) >"$rust_test_log" 2>&1; then
  cat "$rust_test_log" >&2
  fail "cargo test failed for examples/halo2-kzg-migration"
fi
rust_passed="$(parse_cargo_rust_tests "$rust_test_log")" || fail "failed to parse cargo test output"
if [[ "$rust_passed" == "INVALID" || ! "$rust_passed" =~ ^[0-9]+$ || "$rust_passed" -le 0 ]]; then
  cat "$rust_test_log" >&2
  fail "Rust tests did not report >0 passed, 0 failed/ignored"
fi
echo "Rust tests PASS: $rust_passed passed, 0 failed/ignored"

verifyonly_target_dir="$example/target/verifyonly"
echo "==> running verify-only Rust tests in examples/halo2-kzg-migration"
rust_verifyonly_log="$tmp/halo2-kzg-migration-cargo-test-verifyonly.log"
if ! (
  cd "$example"
  run_limited "$build_timeout" cargo test --locked --release     --features verify-only --target-dir "$verifyonly_target_dir"     -- --test-threads=1
) >"$rust_verifyonly_log" 2>&1; then
  cat "$rust_verifyonly_log" >&2
  fail "verify-only cargo test failed for examples/halo2-kzg-migration"
fi
rust_verifyonly_passed="$(parse_cargo_rust_tests "$rust_verifyonly_log")" ||
  fail "failed to parse verify-only cargo test output"
if [[ "$rust_verifyonly_passed" == "INVALID" ||
      ! "$rust_verifyonly_passed" =~ ^[0-9]+$ ||
      "$rust_verifyonly_passed" -le 0 ]]; then
  cat "$rust_verifyonly_log" >&2
  fail "verify-only Rust tests did not report >0 passed, 0 failed/ignored"
fi
echo "Rust verify-only tests PASS: $rust_verifyonly_passed passed, 0 failed/ignored"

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

resolved="$(python3 "$resolver" "$prover_manifest" --target linux-x86_64 --profile prover)" ||
  fail "resolver failed for prover/linux-x86_64"
[[ "$resolved" == "$native_archive "* ]] ||
  fail "prover manifest did not select native archive: $resolved"
[[ "$resolved" != *"--whole-archive"* ]] || fail "resolver emitted --whole-archive"
resolved="$(python3 "$resolver" "$prover_manifest" --target wasm32-wasip1 --profile prover)" ||
  fail "resolver failed for prover/wasm32-wasip1"
[[ "$resolved" == "$wasi_archive" ]] ||
  fail "prover manifest did not select wasm32-wasip1 archive: $resolved"
if python3 "$resolver" "$prover_manifest" --target wasm32-unknown-unknown --profile prover >/dev/null 2>&1; then
  fail "prover manifest unexpectedly accepts wasm32-unknown-unknown"
fi
if python3 "$resolver" "$prover_manifest" --target wasm32-wasip1 --profile verify-only >/dev/null 2>&1; then
  fail "prover manifest unexpectedly accepts verify-only profile selection"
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
  local profile_mode="$5" target_label="$6"
  [[ -s "$log" ]] || { cat "$log" >&2; fail "$label: empty consumer log"; }
  if grep -q '^HALO2_KZG_MIGRATION_CHECK_FAIL ' "$log"; then
    cat "$log" >&2
    fail "$label: check failure marker present"
  fi
  local executed failed_count pass_count profile_count cross_count mode_count
  executed="$(awk '$1 == "HALO2_KZG_MIGRATION_TESTS_EXECUTED" && NF == 2 {count++; value=$2} END {if (count == 1) print value; else print ""}' "$log")"
  failed_count="$(awk '$1 == "HALO2_KZG_MIGRATION_TESTS_FAILED" && NF == 2 {count++; value=$2} END {if (count == 1) print value; else print ""}' "$log")"
  pass_count="$(grep -c '^NIM_HALO2_KZG_MIGRATION=PASS$' "$log" || true)"
  profile_count="$(grep -c '^HALO2_KZG_MIGRATION_PROFILE ' "$log" || true)"
  cross_count="$(grep -c '^HALO2_KZG_MIGRATION_CROSS ' "$log" || true)"
  mode_count="$(grep -c '^HALO2_KZG_MIGRATION_MODE ' "$log" || true)"
  [[ "$executed" =~ ^[0-9]+$ ]] || { cat "$log" >&2; fail "$label: missing/invalid executed count"; }
  [[ "$executed" -gt 0 ]] || { cat "$log" >&2; fail "$label: zero executed checks"; }
  [[ "$failed_count" == "0" ]] || { cat "$log" >&2; fail "$label: failed count must be 0 (got '$failed_count')"; }
  [[ "$pass_count" == "1" ]] || { cat "$log" >&2; fail "$label: missing/duplicate PASS marker"; }
  [[ "$profile_count" == "2" ]] || { cat "$log" >&2; fail "$label: expected 2 profile summary lines"; }
  [[ "$mode_count" == "1" ]] || { cat "$log" >&2; fail "$label: expected 1 mode summary line"; }
  grep -qx "HALO2_KZG_MIGRATION_MODE profile=$profile_mode target=$target_label" "$log" ||
    { cat "$log" >&2; fail "$label: mode summary mismatch"; }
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
  if [[ "$profile_mode" == "verify-only" ]]; then
    local min_checks="${HALO2_KZG_MIGRATION_VERIFYONLY_MIN_CHECKS:-250}"
    [[ "$executed" -ge "$min_checks" ]] ||
      { cat "$log" >&2; fail "$label: verify-only executed checks below minimum ($executed < $min_checks)"; }
  fi
  validated_checks="$executed"
  echo "$label PASS: profile=$profile_mode target=$target_label checks=$executed failed=0 profiles=2 prove=$prove_mode cross=$expect_cross exit=0"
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
    f"multi-{target}.proof": 3008,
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
validate_consumer_log "$native_log" "native consumer --emit" "pass" "0" "prover" "native"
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
validate_consumer_log "$wasi_log" "WASI consumer --emit" "pass" "0" "prover" "wasi"
wasi_emit_checks="$validated_checks"
validate_emitted_proofs "$wasi_emit" "wasi"

fresh_emit="$tmp/fresh-prover-proofs"
mkdir -p "$fresh_emit"
cp "$native_emit/single-native.proof" "$native_emit/multi-native.proof" \
   "$wasi_emit/single-wasi.proof" "$wasi_emit/multi-wasi.proof" "$fresh_emit/"
[[ -s "$fresh_emit/single-native.proof" && -s "$fresh_emit/multi-native.proof" &&
   -s "$fresh_emit/single-wasi.proof" && -s "$fresh_emit/multi-wasi.proof" ]] ||
  fail "combined fresh prover proof directory incomplete"

echo "==> Native verifying WASI-emitted proofs (reverse direction)"
native_verify_log="$tmp/native-verify-wasi.log"
if ! run_limited "$run_timeout" "$native_bin" --verify-dir "$wasi_emit" \
    >"$native_verify_log" 2>&1; then
  cat "$native_verify_log" >&2
  fail "Native verification of WASI-emitted proofs failed or timed out"
fi
validate_consumer_log "$native_verify_log" "native verify WASI proofs" "skipped" "1" "prover" "native"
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
validate_consumer_log "$wasi_verify_log" "WASI verify native proofs" "skipped" "1" "prover" "wasi"
wasi_verify_checks="$validated_checks"

echo "==> building verify-only staticlibs (native, wasm32-wasip1, wasm32-unknown-unknown)"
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

generator="$example/nim/generate_halo2_kzg_migration_manifest.py"
bare_local_dir="$tmp/halo2-kzg-migration-bare-bundle"
bare_local_manifest="$bare_local_dir/manifest.json"
bare_local_archive="$bare_local_dir/libhalo2_kzg_migration.a"
[[ -f "$generator" ]] || fail "example-local manifest generator missing: $generator"
mkdir -p "$bare_local_dir"
if ! python3 "$generator" \
    --archive "$vo_bare" \
    --nm "$llvm_nm" \
    --output "$bare_local_manifest" \
    --target wasm32-unknown-unknown \
    --profile halo2-kzg-migration-verify-only \
    --archive-profile verify-only \
    --archive-id halo2_kzg_migration_verifyonly \
    >"$tmp/bare-local-manifest.log" 2>&1; then
  cat "$tmp/bare-local-manifest.log" >&2
  fail "example-local verify-only Bare manifest generation failed"
fi
cat "$tmp/bare-local-manifest.log"
[[ -s "$bare_local_manifest" && -s "$bare_local_archive" ]] ||
  fail "generated local Bare manifest/archive missing"
if grep -Fq '../target/' "$bare_local_manifest"; then
  fail "generated local manifest references out-of-bundle archive paths"
fi

for target in linux-x86_64 wasm32-wasip1 wasm32-unknown-unknown; do
  case "$target" in
    linux-x86_64) expected="$vo_native"; expected_prover="$native_archive" ;;
    wasm32-wasip1) expected="$vo_wasi"; expected_prover="$wasi_archive" ;;
    wasm32-unknown-unknown) expected="$bare_local_archive"; expected_prover="" ;;
  esac
  if [[ "$target" == "wasm32-unknown-unknown" ]]; then
    if python3 "$resolver" "$verifyonly_manifest" --target "$target" --profile verify-only >/dev/null 2>&1; then
      fail "schemaVersion 1 verify-only manifest unexpectedly accepted for Bare"
    fi
    resolved="$(python3 "$resolver" "$bare_local_manifest" \
      --target "$target" --profile halo2-kzg-migration-verify-only)" ||
      fail "generated local verify-only manifest resolver failed for $target"
  else
    resolved="$(python3 "$resolver" "$verifyonly_manifest" \
      --target "$target" --profile verify-only)" ||
      fail "verify-only manifest resolver failed for $target"
  fi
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
    resolved_prover="$(python3 "$resolver" "$prover_manifest" --target "$target" --profile prover)" ||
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
echo "resolver target selection PASS (prover + verify-only schema1 Native/WASI, generated schema2 Bare checksum/ownership, prover manifest untouched)"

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
  "$tool" -g --undefined-only "$archive" >"$tmp/vo-$label.undef.nm" 2>/dev/null ||
    fail "verify-only archive undefined symbol scan failed for $label"
  if awk '$NF ~ /^zakura_halo2_kzg_/ {print $NF}' "$tmp/vo-$label.undef.nm" | grep -q .; then
    fail "verify-only archive $label has undefined consumer-owned roots"
  fi
  local archive_bytes archive_sha root_names defined_count undefined_count
  archive_bytes="$(wc -c < "$archive" | tr -d '[:space:]')"
  archive_sha="$(sha256sum "$archive" | awk '{print $1}')"
  defined_count="$(grep -cE '^[0-9a-fA-F]+[[:space:]]+[A-Za-z][[:space:]]' "$tmp/vo-$label.nm" || true)"
  undefined_count="$(grep -cE '^[[:space:]]*U[[:space:]]' "$tmp/vo-$label.undef.nm" || true)"
  root_names="$(paste -sd, "$tmp/vo-$label.roots")"
  echo "verify-only archive PASS: $label bytes=$archive_bytes sha256=$archive_sha roots=10 prove_stubs=2 forbidden=absent defined_symbols=$defined_count undefined_symbols=$undefined_count root_names=$root_names"
}
if grep -Fq '../target/release/' "$verifyonly_manifest"; then
  fail "verify-only manifest references prover archive paths"
fi
if cmp -s "$vo_native" "$native_archive"; then
  fail "verify-only native archive is identical to prover archive (fallback/separation failure)"
fi
if cmp -s "$vo_wasi" "$wasi_archive"; then
  fail "verify-only wasi archive is identical to prover archive (fallback/separation failure)"
fi
echo "verify-only/prover archive separation PASS (distinct target-dir paths, manifest selection, and contents)"
scan_verifyonly_archive "$vo_native" nm native
scan_verifyonly_archive "$vo_wasi" "$llvm_nm" wasi
scan_verifyonly_archive "$vo_bare" "$llvm_nm" bare

echo "==> compiling Native verify-only Nim consumer (profile-aware, -d:halo2KzgMigrationVerifyOnly)"
vo_native_bin="$tmp/halo2_kzg_verifyonly_consumer_native"
if ! (
  cd "$repo_root"
  run_limited "$build_timeout" "$NIM_BIN" c --hints:off --warnings:off \
    --path:"$repo_root/src" --path:"$example/nim" -d:release \
    -d:halo2KzgMigrationVerifyOnly \
    -o:"$vo_native_bin" "$example/nim/consumer.nim"
) >"$tmp/nim-verifyonly-native-build.log" 2>&1; then
  cat "$tmp/nim-verifyonly-native-build.log" >&2
  fail "Native verify-only Nim consumer compile failed"
fi
[[ -x "$vo_native_bin" ]] || fail "Native verify-only Nim consumer binary missing"

echo "==> compiling WASI verify-only Nim consumer (same source, wasm32-wasip1)"
vo_wasi_wasm="$tmp/halo2_kzg_migration_verifyonly_consumer.wasm"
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
    -d:halo2KzgMigrationVerifyOnly \
    --noMain "--passL:$wrapper_o" \
    "--path:$repo_root/src" \
    "--path:$example/nim" \
    "--nimcache:$tmp/nimcache-wasi-verifyonly" \
    "-o:$vo_wasi_wasm" \
    "$example/nim/consumer.nim"
) >"$tmp/nim-verifyonly-wasi-build.log" 2>&1; then
  cat "$tmp/nim-verifyonly-wasi-build.log" >&2
  fail "WASI verify-only Nim consumer compile/link failed"
fi
[[ -s "$vo_wasi_wasm" ]] || fail "WASI verify-only consumer wasm missing or empty"
wasi_validate_wasm_imports "$vo_wasi_wasm"

scan_verifyonly_final_artifact() {
  local artifact="$1" tool="$2" label="$3"
  local nm_file="$tmp/vo-final-$label.nm"
  "$tool" "$artifact" >"$nm_file" 2>"$tmp/vo-final-$label.nm.err" ||
    { cat "$tmp/vo-final-$label.nm.err" >&2; fail "verify-only final artifact symbol scan failed for $label"; }
  if [[ "$label" == "wasi" ]] && grep -Fq 'undefined_weak:' "$nm_file"; then
    fail "verify-only WASI final wasm contains unresolved weak symbol stub"
  fi
  awk '$NF ~ /^zakura_halo2_kzg_/ {print $NF}' "$nm_file" | sort -u     >"$tmp/vo-final-$label.roots"
  local actual
  actual="$(cat "$tmp/vo-final-$label.roots")"
  [[ "$actual" == "$expected_roots" ]] || {
    printf 'verify-only final artifact roots mismatch for %s:\n%s\n' "$label" "$actual" >&2
    fail "verify-only final artifact C ABI roots mismatch for $label"
  }
  python3 - "$nm_file" "$label" <<'PY'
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
    raise SystemExit(
        f"{label}: forbidden prover/PK/secret-RNG symbols in final Nim artifact: {hits[:8]}"
    )
print(f"{label}: forbidden prover/PK/secret-RNG symbols absent from final Nim artifact")
PY
  local artifact_bytes artifact_sha root_names
  artifact_bytes="$(wc -c < "$artifact" | tr -d '[:space:]')"
  artifact_sha="$(sha256sum "$artifact" | awk '{print $1}')"
  root_names="$(paste -sd, "$tmp/vo-final-$label.roots")"
  echo "verify-only final Nim artifact PASS: $label bytes=$artifact_bytes sha256=$artifact_sha roots=10 prove_stubs=2 forbidden=absent root_names=$root_names"
}
scan_verifyonly_final_artifact "$vo_native_bin" nm native
scan_verifyonly_final_artifact "$vo_wasi_wasm" "$llvm_nm" wasi

vo_native_pinned_checks=0
vo_native_fresh_checks=0
vo_wasi_pinned_checks=0
vo_wasi_fresh_checks=0

echo "==> running Native verify-only consumer (pinned fixtures, negative cases, prove stubs)"
vo_native_pinned_log="$tmp/verifyonly-native-pinned.log"
if ! run_limited "$run_timeout" "$vo_native_bin" >"$vo_native_pinned_log" 2>&1; then
  cat "$vo_native_pinned_log" >&2
  fail "Native verify-only consumer pinned-fixture run failed or timed out"
fi
validate_consumer_log "$vo_native_pinned_log" "native verify-only pinned fixtures" \
  "stub27" "0" "verify-only" "native"
vo_native_pinned_checks="$validated_checks"

echo "==> running WASI verify-only consumer (pinned fixtures, negative cases, prove stubs)"
vo_wasi_pinned_log="$tmp/verifyonly-wasi-pinned.log"
if ! run_limited "$run_timeout" "$WASMER_BIN" run \
    --disable-cache \
    --deny-multiple-wasi-versions \
    --stack-size=1048576 \
    "$vo_wasi_wasm" >"$vo_wasi_pinned_log" 2>&1; then
  cat "$vo_wasi_pinned_log" >&2
  fail "WASI verify-only consumer pinned-fixture run failed or timed out under Wasmer"
fi
validate_consumer_log "$vo_wasi_pinned_log" "WASI verify-only pinned fixtures" \
  "stub27" "0" "verify-only" "wasi"
vo_wasi_pinned_checks="$validated_checks"

echo "==> Native verify-only verifying both Native- and WASI-emitted fresh prover proofs"
vo_native_fresh_log="$tmp/verifyonly-native-fresh-proofs.log"
if ! run_limited "$run_timeout" "$vo_native_bin" --verify-dir "$fresh_emit" \
    >"$vo_native_fresh_log" 2>&1; then
  cat "$vo_native_fresh_log" >&2
  fail "Native verify-only fresh-prover-proof verification failed or timed out"
fi
validate_consumer_log "$vo_native_fresh_log" "native verify-only fresh prover proofs" \
  "stub27" "1" "verify-only" "native"
vo_native_fresh_checks="$validated_checks"

echo "==> WASI verify-only verifying both Native- and WASI-emitted fresh prover proofs"
vo_wasi_fresh_log="$tmp/verifyonly-wasi-fresh-proofs.log"
if ! run_limited "$run_timeout" "$WASMER_BIN" run \
    --disable-cache \
    --deny-multiple-wasi-versions \
    --stack-size=1048576 \
    "--volume=$fresh_emit:/fresh-proofs" \
    "$vo_wasi_wasm" -- --verify-dir /fresh-proofs \
    >"$vo_wasi_fresh_log" 2>&1; then
  cat "$vo_wasi_fresh_log" >&2
  fail "WASI verify-only fresh-prover-proof verification failed or timed out under Wasmer"
fi
validate_consumer_log "$vo_wasi_fresh_log" "WASI verify-only fresh prover proofs" \
  "stub27" "1" "verify-only" "wasi"
vo_wasi_fresh_checks="$validated_checks"

echo "==> T06a/T06c example-local manifest resolver/generator negative matrix (must exit nonzero)"
if ! python3 "$example/nim/test_manifest_resolver.py" \
    --resolver "$resolver" \
    --generator "$generator" \
    --verifyonly-archive "$vo_bare" \
    --prover-archive "$native_archive" \
    --nm "$llvm_nm" \
    >"$tmp/bare-manifest-negatives.log" 2>&1; then
  cat "$tmp/bare-manifest-negatives.log" >&2
  fail "example-local manifest resolver/generator negative matrix failed"
fi
cat "$tmp/bare-manifest-negatives.log"
bare_negative_cases="$(sed -n 's/^MANIFEST_RESOLVER_TESTS PASS: \([0-9][0-9]*\) cases$/\1/p' "$tmp/bare-manifest-negatives.log" | tail -n 1)"
[[ "$bare_negative_cases" =~ ^[0-9]+$ && "$bare_negative_cases" -ge 20 ]] ||
  fail "manifest negative matrix did not report >=20 passing cases"

echo "==> T06a IPA verify-only Bare Nim consumer final link (wasm32-unknown-unknown, link-only, never executed)"
bare_out="$tmp/halo2-kzg-migration-bare-nim-out"
mkdir -p "$bare_out"
bare_verify_roots=(
  zakura_halo2_kzg_single_prepare
  zakura_halo2_kzg_single_verify
  zakura_halo2_kzg_single_verify_pinned
  zakura_halo2_kzg_single_instances
  zakura_halo2_kzg_multi_prepare
  zakura_halo2_kzg_multi_verify
  zakura_halo2_kzg_multi_verify_pinned
  zakura_halo2_kzg_multi_instances
  rustcrypto_zakura_release
)
bare_build_args=(
  --target wasm32-unknown-unknown
  --profile halo2-kzg-migration-verify-only
  --out-dir "$bare_out"
  --local-manifest "$bare_local_manifest"
  --local-resolver "$resolver"
  --probe "$example/nim/bare_verifyonly_probe.nim"
  --nim-path "$example/nim"
  --nim-define rustcryptoBare
  --nim-define halo2KzgMigrationVerifyOnly
  --nim-strdefine "halo2KzgMigrationManifest=$bare_local_manifest"
  --export nim_probe_halo2_kzg_migration_verifyonly
  --require-archive-id halo2_kzg_migration_verifyonly
)
for symbol in "${bare_verify_roots[@]}"; do
  bare_build_args+=(--require-symbol "$symbol")
done
if ! bash "$repo_root/ci/build_wasm.sh" "${bare_build_args[@]}" \
    >"$tmp/bare-nim-build.log" 2>&1; then
  cat "$tmp/bare-nim-build.log" >&2
  fail "IPA verify-only Bare Nim consumer final link/report failed"
fi
cat "$tmp/bare-nim-build.log"

bare_nim_wasm="$bare_out/probe.wasm"
bare_nim_report="$bare_out/report.json"
[[ -s "$bare_nim_wasm" && -s "$bare_nim_report" ]] ||
  fail "IPA Bare Nim consumer final wasm/report missing"
bare_report_args=(
  "$bare_nim_report"
  --target wasm32-unknown-unknown
  --profile halo2-kzg-migration-verify-only
  --export nim_probe_halo2_kzg_migration_verifyonly
  --manifest "$bare_local_manifest"
  --wasm "$bare_nim_wasm"
  --nm "$llvm_nm"
)
for symbol in "${bare_verify_roots[@]}"; do
  bare_report_args+=(--require-symbol "$symbol")
done
if ! python3 "$repo_root/ci/wasm/verify_report.py" "${bare_report_args[@]}" \
    >"$tmp/bare-nim-report-verify.log" 2>&1; then
  cat "$tmp/bare-nim-report-verify.log" >&2
  fail "IPA verify-only Bare Nim report verification failed"
fi
cat "$tmp/bare-nim-report-verify.log"

"$llvm_nm" "$bare_nim_wasm" >"$tmp/bare-nim-final.nm" 2>"$tmp/bare-nim-final.nm.err" ||
  { cat "$tmp/bare-nim-final.nm.err" >&2; fail "IPA Bare Nim final wasm symbol scan failed"; }
"$llvm_nm" --undefined-only "$bare_nim_wasm" >"$tmp/bare-nim-final.undef.nm" \
  2>"$tmp/bare-nim-final.undef.err" ||
  { cat "$tmp/bare-nim-final.undef.err" >&2; fail "IPA Bare Nim final wasm undefined scan failed"; }
if ! python3 - \
    "$bare_nim_wasm" "$bare_nim_report" "$bare_local_manifest" "$bare_local_archive" \
    "$tmp/bare-nim-final.nm" "$tmp/bare-nim-final.undef.nm" \
    "${bare_verify_roots[@]}" <<'PY'
import hashlib
import json
import pathlib
import re
import sys

(
    wasm_path,
    report_path,
    manifest_path,
    archive_path,
    defined_nm_path,
    undefined_nm_path,
    *required_roots,
) = sys.argv[1:]

wasm = pathlib.Path(wasm_path)
report = json.loads(pathlib.Path(report_path).read_text(encoding="utf-8"))
manifest = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))
archive = pathlib.Path(archive_path)
data = wasm.read_bytes()
sha = hashlib.sha256(data).hexdigest()
if report.get("status") != "ok":
    raise SystemExit("final report status is not ok")
if report.get("wasm_size") != len(data) or report.get("wasm_sha256") != sha:
    raise SystemExit("final report wasm size/sha256 mismatch")
if report.get("target") != "wasm32-unknown-unknown":
    raise SystemExit("final report target mismatch")
if report.get("profile") != "halo2-kzg-migration-verify-only":
    raise SystemExit("final report profile mismatch")
validation = report.get("wasm_validation", {})
if validation.get("ok") is not True or validation.get("manifest_checked") is not True:
    raise SystemExit("final wasm validation not ok/manifest-checked")
if validation.get("verify_only_policy_id") != "halo2-kzg-migration-verify-only":
    raise SystemExit("final wasm verify-only policy id mismatch")
imports = validation.get("imports")
if imports != []:
    raise SystemExit(f"final wasm has unexpected imports: {imports!r}")
exports = validation.get("exports", [])
export_names = [item.get("name") for item in exports]
if sorted(export_names) != [
    "memory",
    "nim_probe_halo2_kzg_migration_verifyonly",
]:
    raise SystemExit(f"final wasm export set mismatch: {export_names!r}")

nm_lines = pathlib.Path(defined_nm_path).read_text(encoding="utf-8", errors="replace").splitlines()
defined = set()
for raw in nm_lines:
    line = raw.strip()
    if not line or line.endswith(":"):
        continue
    parts = line.split()
    if len(parts) < 2:
        continue
    defined.add(parts[-1].removeprefix("_"))
undefined_lines = [
    raw.strip()
    for raw in pathlib.Path(undefined_nm_path).read_text(encoding="utf-8", errors="replace").splitlines()
    if raw.strip()
]
undefined = {line.split()[-1].removeprefix("_") for line in undefined_lines}
missing = sorted(set(required_roots) - defined)
if missing:
    raise SystemExit(f"final wasm missing required roots: {missing}")
undefined_roots = sorted(
    symbol for symbol in undefined if symbol.startswith("zakura_halo2_kzg_")
)
if undefined_roots:
    raise SystemExit(f"final wasm has undefined consumer roots: {undefined_roots}")
consumer_final = sorted(
    symbol for symbol in defined if symbol.startswith("zakura_halo2_kzg_")
)
expected_verification = sorted(
    root for root in required_roots if root.startswith("zakura_halo2_kzg_")
)
if consumer_final != expected_verification:
    raise SystemExit(
        f"final wasm consumer roots mismatch: actual={consumer_final} expected={expected_verification}"
    )
prove_final = sorted(symbol for symbol in defined if symbol.endswith("_prove"))
if prove_final:
    raise SystemExit(f"final wasm retained unused prove stubs/roots: {prove_final}")
forbidden = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover|random_cb|^rustcrypto_zakura_prove$|^zakura_halo2_kzg_(?:single|multi)_prove$)"
)
forbidden_hits = sorted(
    symbol for symbol in (defined | set(export_names))
    if forbidden.search(symbol)
)
if forbidden_hits:
    raise SystemExit(f"final wasm has forbidden prover/secret-RNG symbols: {forbidden_hits[:8]}")
if any("undefined_weak:" in line for line in nm_lines):
    raise SystemExit("final wasm has unresolved weak symbol stub")

archive_data = archive.read_bytes()
archive_sha = hashlib.sha256(archive_data).hexdigest()
declared = manifest["archive"]
if declared["size"] != len(archive_data) or declared["sha256"] != archive_sha:
    raise SystemExit("generated local manifest does not match copied archive bytes")
archive_defined = set()
archive_undefined = set()
import subprocess

nm = None
for candidate in (report.get("tools", {}).get("llvm_nm"),):
    if isinstance(candidate, str) and candidate:
        nm = candidate.split(": ", 1)[0]
if nm is None:
    raise SystemExit("llvm-nm path missing from report tools")
def scan(arg):
    out = subprocess.run([nm, arg, str(archive)], capture_output=True, text=True, check=True).stdout
    symbols = set()
    for raw in out.splitlines():
        line = raw.strip()
        if not line or line.endswith(":"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        if arg == "--undefined-only":
            symbols.add(parts[-1].removeprefix("_"))
        elif parts[-2] not in {"U", "w", "v"}:
            symbols.add(parts[-1].removeprefix("_"))
    return symbols
archive_defined = scan("--defined-only")
archive_undefined = scan("--undefined-only")
archive_consumer = sorted(
    symbol for symbol in archive_defined if symbol.startswith("zakura_halo2_kzg_")
)
if arch_expected := sorted(
    manifest["archive"]["ownership"]["consumerRoots"]
):
    if archive_consumer != arch_expected:
        raise SystemExit(
            f"archive consumer roots closure mismatch: actual={archive_consumer} expected={arch_expected}"
        )
archive_forbidden_pattern = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover|random_cb)"
)
archive_forbidden = sorted(
    symbol for symbol in archive_defined if archive_forbidden_pattern.search(symbol)
)
if archive_forbidden:
    raise SystemExit(f"archive has forbidden prover/secret-RNG symbols: {archive_forbidden[:8]}")

print(
    "IPA_BARE_NIM_FINAL_AUDIT PASS "
    f"wasm_bytes={len(data)} wasm_sha256={sha} "
    f"imports=0 exports=2 sections={len(validation.get('sections', []))} "
    f"defined_symbols={len(defined)} undefined_symbols={len(undefined)} "
    f"required_roots={len(required_roots)} consumer_roots={len(consumer_final)} "
    f"prove_stubs_final=0 forbidden=absent "
    f"archive_bytes={len(archive_data)} archive_sha256={archive_sha} "
    f"archive_defined={len(archive_defined)} archive_undefined={len(archive_undefined)} "
    f"archive_consumer_roots={len(archive_consumer)} archive_prove_stubs=2"
)
PY
then
  fail "IPA verify-only Bare Nim final symbol/archive closure audit failed"
fi
echo "Bare Nim Wasm verify-only final link PASS (link-only, never executed): profile=halo2-kzg-migration-verify-only imports=0 exports=2 roots=9 prove_stubs=0 forbidden=absent"
echo "Bare Wasm capability: IPA verify-only Nim consumer final link PASS; prover-enabled Bare profile unsupported/not built (not required by public build contract; NOT claimed as PASS)"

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
echo "  fixture validation: 2 current circuits (single v1/multi v2), 8 current + 4 historical files, exact sha256/magics/version"
echo "  core archive isolation: no zakura_halo2_kzg_ roots (native + wasm32-wasip1)"
echo "  rust tests: $rust_passed passed, 0 failed/ignored"
echo "  verify-only rust tests: $rust_verifyonly_passed passed, 0 failed/ignored"
echo "  prover archives: 10 C ABI roots each (native + wasm32-wasip1)"
echo "  native consumer checks: emit=$native_emit_checks reverse_verify=$native_verify_checks"
echo "  wasi consumer checks: emit=$wasi_emit_checks reverse_verify=$wasi_verify_checks"
echo "  Native<->WASI interop: both directions PASS (single 0x21001 + multi 0x21002)"
echo "  verify-only archives: 10 roots (2 status-27 prove stubs), forbidden internals absent (native/wasi/bare)"
echo "  verify-only native consumer checks: pinned=$vo_native_pinned_checks fresh_prover_proofs=$vo_native_fresh_checks"
echo "  verify-only wasi consumer checks: pinned=$vo_wasi_pinned_checks fresh_prover_proofs=$vo_wasi_fresh_checks"
echo "  verify-only final Nim artifacts: 10 roots, forbidden prover/PK/secret-RNG symbols absent (native/wasi)"
echo "  Bare Wasm: $bare_summary (NOT executed; supplemental Rust link probe)"
echo "  Bare Nim Wasm verify-only: final link/report/closure PASS; generated manifest negative cases=$bare_negative_cases; prove stubs GC'd; forbidden symbols absent (NOT executed)"
echo "  Bare Wasm prover profile: unsupported/not built (public build contract does not require it; NOT claimed as PASS)"
echo "  tools: $( "$NIM_BIN" --version 2>&1 | head -n 1 )"
echo "  tools: $(rustc --version)"
echo "  tools: $(cargo --version)"
echo "  tools: $($WASMER_BIN --version)"
echo "  tools: WASI SDK $WASI_SDK_PATH"
