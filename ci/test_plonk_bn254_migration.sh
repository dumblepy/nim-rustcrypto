#!/usr/bin/env bash
# Branch #120 gate: PLONK/BN254 (genshi KZG/RCPLK1) migration to Pasta/IPA and
# Plonky3 external AIR.
#
# Covers:
#   * legacy opt-in isolation/regression via ci/test_plonk_bn254_legacy.sh,
#   * Rust tests for the Zakura/Pasta IPA example (prover + verify-only),
#   * Rust tests for the Plonky3 external AIR migration examples,
#   * same-source Nim Native + wasm32-wasip1/Wasmer prover consumer with
#     Native<->WASI fresh proof exchange and legacy RCPLK1 rejection,
#   * common Native + WASI Plonky3 FRI suite through the #128 inventory runner,
#   * verify-only staticlibs (Native/WASI/Bare), archive root/forbidden symbol
#     closure, generated schemaVersion 2 Bare manifest, fail-closed resolver
#     negatives, and Nim Bare Wasm final link/static validation (link-only;
#     never executed).
#
# Environment:
#   WASI_SDK_PATH (default /tmp/opencode/wasi-sdk)
#   WASMER / WASMER_BIN (default /tmp/opencode/wasmer-extract/bin/wasmer)
#   PLONK_BN254_SKIP_LEGACY_GATE=1 (manual fast rerun only; default runs it)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$repo_root"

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

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"

fail() {
  printf 'test_plonk_bn254_migration: ERROR: %s\n' "$*" >&2
  exit 1
}

for tool in cargo rustc python3 timeout nim nm; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found on PATH: $tool"
done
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

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base" || fail "failed to create temp base: $tmp_base"
tmp="$(mktemp -d "$tmp_base/plonk-bn254-migration-gate.XXXXXX")" ||
  fail "failed to create temp workspace"
cleanup() {
  local status=$?
  if ! rm -rf -- "$tmp"; then
    echo "test_plonk_bn254_migration: ERROR: failed to remove workspace: $tmp" >&2
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT

parse_cargo_test_passed() {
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

run_cargo_tests() {
  local label="$1" directory="$2"
  shift 2
  local log="$tmp/${label}.log"
  if ! (cd "$directory" && timeout --signal=TERM --kill-after=15 1800 \
      cargo test "$@") >"$log" 2>&1; then
    cat "$log" >&2
    fail "cargo test failed: $label"
  fi
  local passed
  passed="$(parse_cargo_test_passed "$log")" || fail "parse failed: $label"
  [[ "$passed" =~ ^[0-9]+$ && "$passed" -gt 0 ]] || {
    cat "$log" >&2
    fail "$label: expected >0 passed, 0 failed/ignored"
  }
  echo "PASS rust $label: $passed passed"
}

unset CARGO_TARGET_DIR

# ---------------------------------------------------------------------------
# 1. Legacy opt-in isolation and regression (P0)
# ---------------------------------------------------------------------------
if [[ "${PLONK_BN254_SKIP_LEGACY_GATE:-0}" != "1" ]]; then
  echo "==> P0 legacy opt-in gate"
  bash "$repo_root/ci/test_plonk_bn254_legacy.sh"
else
  echo "==> P0 legacy opt-in gate skipped by PLONK_BN254_SKIP_LEGACY_GATE=1"
fi

# ---------------------------------------------------------------------------
# 2. Rust tests (S1)
# ---------------------------------------------------------------------------
example="$repo_root/examples/plonk-bn254-migration"
plonky3_example="$repo_root/examples/plonky3-external-air"
echo "==> Rust example tests (Zakura/Pasta IPA)"
run_cargo_tests "pbm-prover" "$example" --locked --release -- --test-threads=1
run_cargo_tests "pbm-verify-only" "$example" --locked --release \
  --features verify-only --target-dir target/verifyonly -- --test-threads=1
echo "==> Rust migration AIR tests (Plonky3)"
run_cargo_tests "pbm-fri" "$plonky3_example" --locked --release \
  --test plonk_bn254_migration
run_cargo_tests "pbm-fri-verify-only" "$plonky3_example" --locked --release \
  --features verify-only --test plonk_bn254_migration

# ---------------------------------------------------------------------------
# 3. Hold shared archive workspace lock for all builds/consumers
# ---------------------------------------------------------------------------
if ! shared_archive_lock_acquire "$repo_root"; then
  fail "failed to acquire shared archive lock"
fi

echo "==> building prover staticlibs (native + wasm32-wasip1)"
for spec in "native:" "wasi:--target wasm32-wasip1"; do
  label="${spec%%:*}"
  target_args="${spec#*:}"
  log="$tmp/build-prover-$label.log"
  if ! (cd "$example" && timeout --signal=TERM --kill-after=15 1800 \
      cargo build --locked --release --lib $target_args) >"$log" 2>&1; then
    cat "$log" >&2
    fail "prover staticlib build failed: $label"
  fi
done
native_archive="$example/target/release/libplonk_bn254_migration.a"
wasi_archive="$example/target/wasm32-wasip1/release/libplonk_bn254_migration.a"
[[ -s "$native_archive" && -s "$wasi_archive" ]] ||
  fail "prover staticlib missing"

echo "==> building Plonky3 example bundles (native + wasm32-wasip1 prover)"
for target in linux-x86_64 wasm32-wasip1; do
  log="$tmp/build-plonky3-$target.log"
  if ! bash "$repo_root/ci/build_plonky3_example_bundle.sh" \
      "$target" prover >"$log" 2>&1; then
    cat "$log" >&2
    fail "Plonky3 example bundle build failed: $target"
  fi
done

# ---------------------------------------------------------------------------
# 4. Same-source Nim consumer Native + WASI + fresh proof exchange
# ---------------------------------------------------------------------------
echo "==> Nim Native prover consumer"
native_bin="$tmp/plonk_bn254_migration_consumer_native"
if ! nim c --hints:off --warnings:off --path:"$repo_root/src" \
    --path:"$example/nim" -d:release -o:"$native_bin" \
    "$example/nim/consumer.nim" >"$tmp/nim-native-build.log" 2>&1; then
  cat "$tmp/nim-native-build.log" >&2
  fail "Native Nim consumer compile failed"
fi
native_emit="$tmp/native-emit"
wasi_emit="$tmp/wasi-emit"
mkdir -p "$native_emit" "$wasi_emit"
if ! timeout --signal=TERM --kill-after=15 300 "$native_bin" --emit "$native_emit" \
    >"$tmp/native-emit.log" 2>&1; then
  cat "$tmp/native-emit.log" >&2
  fail "Native Nim consumer --emit failed"
fi
grep -q 'PLONK_BN254_MIGRATION_PASS ' "$tmp/native-emit.log" ||
  fail "Native consumer missing PASS line"
cat "$tmp/native-emit.log"

echo "==> Nim WASI prover consumer (same source, wasm32-wasip1/Wasmer)"
wasi_build_entry_wrapper "$tmp/wasi_main.c" "$tmp/wasi_main.o"
wasi_wasm="$tmp/plonk_bn254_migration_consumer.wasm"
if ! nim c \
    --os:linux --cpu:wasm32 --cc:clang \
    "--clang.exe:$WASI_CLANG" "--clang.linkerexe:$WASI_CLANG" \
    "--passC:--target=wasm32-wasip1" "--passC:--sysroot=$WASI_SYSROOT" \
    "--passL:--target=wasm32-wasip1" "--passL:--sysroot=$WASI_SYSROOT" \
    --mm:arc --threads:off --exceptions:goto \
    -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi -d:release \
    --noMain "--passL:$tmp/wasi_main.o" \
    "--path:$repo_root/src" "--path:$example/nim" \
    "--nimcache:$tmp/nimcache-wasi" -o:"$wasi_wasm" \
    "$example/nim/consumer.nim" >"$tmp/nim-wasi-build.log" 2>&1; then
  cat "$tmp/nim-wasi-build.log" >&2
  fail "WASI Nim consumer compile failed"
fi
[[ -s "$wasi_wasm" ]] || fail "WASI consumer wasm missing"
wasi_validate_wasm_imports "$wasi_wasm"
if ! timeout --signal=TERM --kill-after=15 300 "$WASMER_BIN" run \
    --disable-cache --deny-multiple-wasi-versions --stack-size=1048576 \
    "--volume=$wasi_emit:/out" "--volume=$native_emit:/native-proofs" \
    "$wasi_wasm" -- --emit /out --verify-dir /native-proofs \
    >"$tmp/wasi-emit.log" 2>&1; then
  cat "$tmp/wasi-emit.log" >&2
  fail "WASI Nim consumer failed"
fi
grep -q 'PLONK_BN254_MIGRATION_PASS ' "$tmp/wasi-emit.log" ||
  fail "WASI consumer missing PASS line"
cat "$tmp/wasi-emit.log"

if ! timeout --signal=TERM --kill-after=15 300 "$native_bin" \
    --verify-dir "$wasi_emit" >"$tmp/native-verify-wasi.log" 2>&1; then
  cat "$tmp/native-verify-wasi.log" >&2
  fail "Native verification of WASI-emitted proofs failed"
fi
grep -q 'PLONK_BN254_MIGRATION_PASS ' "$tmp/native-verify-wasi.log" ||
  fail "Native reverse verification missing PASS line"
echo "PASS Native <-> WASI fresh proof exchange"

# ---------------------------------------------------------------------------
# 5. Shared Plonky3 FRI Nim suite (Native + WASI, #128 inventory runner)
# ---------------------------------------------------------------------------
echo "==> Plonky3 FRI migration shared suite (Native)"
native_fri_log="$tmp/plonky3-fri-native.log"
if ! nim c -r --hints:off --warnings:off --path:"$repo_root/src" \
    --path:"$plonky3_example/nim" \
    -d:rustCryptoProfile=plonky3-app \
    -d:rustcryptoTestProfile=plonky3-app \
    -d:rustcryptoTestEntrypoint=plonk_bn254_migration_fri_suite \
    -o:"$tmp/test_plonk_bn254_migration_fri" \
    "$repo_root/tests/algorithm/test_plonk_bn254_migration_fri.nim" \
    >"$native_fri_log" 2>&1; then
  cat "$native_fri_log" >&2
  fail "Native Plonky3 migration Nim suite failed"
fi
python3 "$repo_root/ci/validate_test_cases.py" --target native \
  --profile plonky3-app --entry plonk_bn254_migration_fri_suite \
  --log "$native_fri_log"

echo "==> Plonky3 FRI migration shared suite (WASI/Wasmer)"
WASI_ARTIFACT_DIR="$tmp/plonky3-fri-wasi-artifacts" \
  bash "$repo_root/ci/test_wasi.sh" \
    --source tests/wasi/plonk_bn254_migration_fri_suite.nim \
    --profile-label plonky3-app --policy any --no-prepare-archives \
    --require-symbol rustcrypto_plonky3_app_verify \
    --require-symbol rustcrypto_plonky3_app_prove \
    --timeout 300 >"$tmp/plonky3-fri-wasi.log" 2>&1 ||
  { cat "$tmp/plonky3-fri-wasi.log" >&2; fail "WASI Plonky3 migration suite failed"; }
tail -20 "$tmp/plonky3-fri-wasi.log"

# ---------------------------------------------------------------------------
# 6. Verify-only staticlibs, archive closure, Bare manifest/final link
# ---------------------------------------------------------------------------
echo "==> building verify-only staticlibs (native, wasm32-wasip1, wasm32-unknown-unknown)"
vo_target="$example/target/verifyonly"
for spec in "native:" "wasi:--target wasm32-wasip1" "bare:--target wasm32-unknown-unknown"; do
  label="${spec%%:*}"
  target_args="${spec#*:}"
  log="$tmp/build-vo-$label.log"
  if ! (cd "$example" && timeout --signal=TERM --kill-after=15 1800 \
      cargo build --locked --release --lib --features verify-only \
      $target_args --target-dir "$vo_target") >"$log" 2>&1; then
    cat "$log" >&2
    fail "verify-only staticlib build failed: $label"
  fi
done
vo_native="$vo_target/release/libplonk_bn254_migration.a"
vo_wasi="$vo_target/wasm32-wasip1/release/libplonk_bn254_migration.a"
vo_bare="$vo_target/wasm32-unknown-unknown/release/libplonk_bn254_migration.a"
for archive in "$vo_native" "$vo_wasi" "$vo_bare"; do
  [[ -s "$archive" ]] || fail "verify-only staticlib missing: $archive"
done

scan_verifyonly_archive() {
  local archive="$1" tool="$2" label="$3"
  local log="$tmp/vo-archive-$label.nm"
  "$tool" -g --defined-only "$archive" >"$log" 2>/dev/null ||
    fail "archive symbol scan failed: $label"
  local roots
  roots="$(awk '$NF ~ /^zakura_plonk_bn254_/ {print $NF}' "$log" | sort -u)"
  local expected
  expected="$(printf '%s\n' \
    zakura_plonk_bn254_add_prepare \
    zakura_plonk_bn254_add_prove \
    zakura_plonk_bn254_add_verify \
    zakura_plonk_bn254_add_verify_pinned \
    zakura_plonk_bn254_add_instances \
    zakura_plonk_bn254_mul_add_prepare \
    zakura_plonk_bn254_mul_add_prove \
    zakura_plonk_bn254_mul_add_verify \
    zakura_plonk_bn254_mul_add_verify_pinned \
    zakura_plonk_bn254_mul_add_instances \
    zakura_plonk_bn254_u128_prepare \
    zakura_plonk_bn254_u128_prove \
    zakura_plonk_bn254_u128_verify \
    zakura_plonk_bn254_u128_verify_pinned \
    zakura_plonk_bn254_u128_instances | sort -u)"
  [[ "$roots" == "$expected" ]] ||
    fail "verify-only archive roots mismatch: $label"
  grep -q ' T rustcrypto_zakura_release$' "$log" ||
    fail "verify-only archive missing shared release root: $label"
  if grep -Eq '(create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover)' "$log"; then
    fail "verify-only archive contains forbidden prover symbols: $label"
  fi
  echo "PASS verify-only archive closure ($label): 15 stub/present roots + release"
}
scan_verifyonly_archive "$vo_native" nm native
scan_verifyonly_archive "$vo_wasi" "$llvm_nm" wasi
scan_verifyonly_archive "$vo_bare" "$llvm_nm" bare

echo "==> Native/WASI verify-only consumers (fixtures + cross-target proofs)"
vo_native_bin="$tmp/plonk_bn254_migration_vo_consumer_native"
if ! nim c --hints:off --warnings:off --path:"$repo_root/src" \
    --path:"$example/nim" -d:release -d:plonkBn254MigrationVerifyOnly \
    -o:"$vo_native_bin" "$example/nim/consumer.nim" \
    >"$tmp/nim-vo-native.log" 2>&1; then
  cat "$tmp/nim-vo-native.log" >&2
  fail "Native verify-only consumer compile failed"
fi
if ! timeout --signal=TERM --kill-after=15 300 "$vo_native_bin" \
    --verify-dir "$wasi_emit" >"$tmp/vo-native-run.log" 2>&1; then
  cat "$tmp/vo-native-run.log" >&2
  fail "Native verify-only consumer failed"
fi
grep -q 'PLONK_BN254_MIGRATION_PASS ' "$tmp/vo-native-run.log" ||
  fail "Native verify-only consumer missing PASS line"
cat "$tmp/vo-native-run.log"

vo_wasi_wasm="$tmp/plonk_bn254_migration_vo_consumer.wasm"
if ! nim c \
    --os:linux --cpu:wasm32 --cc:clang \
    "--clang.exe:$WASI_CLANG" "--clang.linkerexe:$WASI_CLANG" \
    "--passC:--target=wasm32-wasip1" "--passC:--sysroot=$WASI_SYSROOT" \
    "--passL:--target=wasm32-wasip1" "--passL:--sysroot=$WASI_SYSROOT" \
    --mm:arc --threads:off --exceptions:goto \
    -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi -d:release \
    -d:plonkBn254MigrationVerifyOnly \
    --noMain "--passL:$tmp/wasi_main.o" \
    "--path:$repo_root/src" "--path:$example/nim" \
    "--nimcache:$tmp/nimcache-vo-wasi" -o:"$vo_wasi_wasm" \
    "$example/nim/consumer.nim" >"$tmp/nim-vo-wasi.log" 2>&1; then
  cat "$tmp/nim-vo-wasi.log" >&2
  fail "WASI verify-only consumer compile failed"
fi
wasi_validate_wasm_imports "$vo_wasi_wasm"
if ! timeout --signal=TERM --kill-after=15 300 "$WASMER_BIN" run \
    --disable-cache --deny-multiple-wasi-versions --stack-size=1048576 \
    "--volume=$native_emit:/native-proofs" \
    "$vo_wasi_wasm" -- --verify-dir /native-proofs \
    >"$tmp/vo-wasi-run.log" 2>&1; then
  cat "$tmp/vo-wasi-run.log" >&2
  fail "WASI verify-only consumer failed"
fi
grep -q 'PLONK_BN254_MIGRATION_PASS ' "$tmp/vo-wasi-run.log" ||
  fail "WASI verify-only consumer missing PASS line"
cat "$tmp/vo-wasi-run.log"

echo "==> example-local Bare manifest generation and fail-closed negatives"
resolver="$example/nim/resolve_plonk_bn254_migration_manifest.py"
generator="$example/nim/generate_plonk_bn254_migration_manifest.py"
prover_manifest="$example/nim/plonk_bn254_migration_manifest.json"
verifyonly_manifest="$example/nim/plonk_bn254_migration_verifyonly_manifest.json"
bare_dir="$tmp/plonk-bn254-migration-bare-bundle"
bare_manifest="$bare_dir/manifest.json"
mkdir -p "$bare_dir"
python3 "$generator" \
  --archive "$vo_bare" --nm "$llvm_nm" --output "$bare_manifest" \
  --target wasm32-unknown-unknown \
  --profile plonk-bn254-migration-verify-only \
  --archive-profile verify-only \
  --archive-id plonk_bn254_migration_verifyonly \
  >"$tmp/bare-manifest-gen.log" 2>&1 ||
  { cat "$tmp/bare-manifest-gen.log" >&2; fail "bare manifest generation failed"; }
cat "$tmp/bare-manifest-gen.log"

require_resolver_reject() {
  local label="$1"
  shift
  if python3 "$resolver" "$@" >"$tmp/resolver-neg.log" 2>&1; then
    cat "$tmp/resolver-neg.log" >&2
    fail "resolver unexpectedly accepted negative case: $label"
  fi
}
require_resolver_reject "wrong target" "$bare_manifest" --target wasm32-wasip1 --profile plonk-bn254-migration-verify-only
require_resolver_reject "wrong profile" "$bare_manifest" --target wasm32-unknown-unknown --profile wrong-profile
require_resolver_reject "schema v1 bare rejected" "$verifyonly_manifest" --target wasm32-unknown-unknown --profile verify-only
python3 "$resolver" "$bare_manifest" --target wasm32-unknown-unknown \
  --profile plonk-bn254-migration-verify-only \
  --require-root zakura_plonk_bn254_add_verify \
  >"$tmp/resolver-ok.log" 2>&1 ||
  { cat "$tmp/resolver-ok.log" >&2; fail "bare resolver positive case failed"; }

tamper_dir="$tmp/plonk-bn254-migration-bare-tamper"
cp -a "$bare_dir" "$tamper_dir"
printf '\0' >> "$tamper_dir/libplonk_bn254_migration.a"
require_resolver_reject "checksum/size mismatch" "$tamper_dir/manifest.json" \
  --target wasm32-unknown-unknown --profile plonk-bn254-migration-verify-only
rm -f "$tamper_dir/libplonk_bn254_migration.a"
require_resolver_reject "missing archive" "$tamper_dir/manifest.json" \
  --target wasm32-unknown-unknown --profile plonk-bn254-migration-verify-only
echo "PASS example-local manifest fail-closed negatives"

echo "==> Bare Wasm verify-only Nim final link (link-only, never executed)"
bare_out="$tmp/plonk-bn254-migration-bare-out"
mkdir -p "$bare_out"
bare_roots=(
  zakura_plonk_bn254_add_prepare
  zakura_plonk_bn254_add_verify
  zakura_plonk_bn254_add_verify_pinned
  zakura_plonk_bn254_add_instances
  zakura_plonk_bn254_mul_add_prepare
  zakura_plonk_bn254_mul_add_verify
  zakura_plonk_bn254_mul_add_verify_pinned
  zakura_plonk_bn254_mul_add_instances
  zakura_plonk_bn254_u128_prepare
  zakura_plonk_bn254_u128_verify
  zakura_plonk_bn254_u128_verify_pinned
  zakura_plonk_bn254_u128_instances
  rustcrypto_zakura_release
)
bare_args=(
  --target wasm32-unknown-unknown
  --profile plonk-bn254-migration-verify-only
  --out-dir "$bare_out"
  --local-manifest "$bare_manifest"
  --local-resolver "$resolver"
  --probe "$example/nim/bare_verifyonly_probe.nim"
  --nim-path "$example/nim"
  --nim-define rustcryptoBare
  --nim-define plonkBn254MigrationVerifyOnly
  --nim-strdefine "plonkBn254MigrationManifest=$bare_manifest"
  --export nim_probe_plonk_bn254_migration_verifyonly
  --require-archive-id plonk_bn254_migration_verifyonly
)
for symbol in "${bare_roots[@]}"; do
  bare_args+=(--require-symbol "$symbol")
done
if ! bash "$repo_root/ci/build_wasm.sh" "${bare_args[@]}" \
    >"$tmp/bare-nim-build.log" 2>&1; then
  cat "$tmp/bare-nim-build.log" >&2
  fail "Bare Wasm verify-only final link failed"
fi
tail -25 "$tmp/bare-nim-build.log"
bare_wasm="$bare_out/probe.wasm"
bare_report="$bare_out/report.json"
[[ -s "$bare_wasm" && -s "$bare_report" ]] ||
  fail "Bare final wasm/report missing"
report_args=(
  "$bare_report"
  --target wasm32-unknown-unknown
  --profile plonk-bn254-migration-verify-only
  --export nim_probe_plonk_bn254_migration_verifyonly
  --manifest "$bare_manifest"
  --wasm "$bare_wasm"
  --nm "$llvm_nm"
)
for symbol in "${bare_roots[@]}"; do
  report_args+=(--require-symbol "$symbol")
done
if ! python3 "$repo_root/ci/wasm/verify_report.py" "${report_args[@]}" \
    >"$tmp/bare-report-verify.log" 2>&1; then
  cat "$tmp/bare-report-verify.log" >&2
  fail "Bare verify_report failed"
fi
cat "$tmp/bare-report-verify.log"

"$llvm_nm" "$bare_wasm" >"$tmp/bare-final.nm"
if grep -Eq '(^|[[:space:]])[tT] zakura_plonk_bn254_(add|mul_add|u128)_prove$' "$tmp/bare-final.nm"; then
  fail "Bare verify-only final wasm retained prove stubs"
fi
if grep -Eq '(create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover)' "$tmp/bare-final.nm"; then
  fail "Bare verify-only final wasm contains forbidden prover symbols"
fi
if grep -Fq 'undefined_weak:' "$tmp/bare-final.nm"; then
  fail "Bare verify-only final wasm has unresolved weak symbols"
fi
bare_size="$(stat -c%s "$bare_wasm" 2>/dev/null || stat -f%z "$bare_wasm")"
bare_sha="$(sha256sum "$bare_wasm" | awk '{print $1}')"
echo "PASS Bare Wasm verify-only final link (link-only): bytes=$bare_size sha256=$bare_sha roots=13 imports=0 prove_stubs=0"

echo "==> Plonky3 verify-only archive/build closure"
for spec in "wasm32-wasip1" "wasm32-unknown-unknown"; do
  log="$tmp/build-plonky3-vo-$spec.log"
  if ! bash "$repo_root/ci/build_plonky3_example_bundle.sh" \
      "$spec" verify-only >"$log" 2>&1; then
    cat "$log" >&2
    fail "Plonky3 verify-only bundle build failed: $spec"
  fi
done
if ! cargo check --locked --release --manifest-path "$plonky3_example/Cargo.toml" \
    --target wasm32-unknown-unknown --features verify-only \
    >"$tmp/plonky3-vo-check.log" 2>&1; then
  cat "$tmp/plonky3-vo-check.log" >&2
  fail "Plonky3 verify-only wasm check failed"
fi
echo "PASS Plonky3 verify-only wasm check/bundles"

echo "PLONK_BN254_MIGRATION_GATE PASS"
