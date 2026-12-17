#!/usr/bin/env bash
# Halo2 KZG migration FRI external AIR (10, 2) S1/S2/S3 gate.
#
# 1. Prover profile S1/S2:
#    builds the consumer-owned Plonky3 application prover archives for Native
#    linux-x86_64 and wasm32-wasip1, runs the same shared Nim suite on both
#    targets (Native executable and fixed Wasmer), validates both structured
#    result logs against the checked-in case inventory, and runs the Native <->
#    WASI fresh proof exchange for the FRI profile.
# 2. Verify-only profile S1/S2:
#    builds the official `plonky3-app-verify-only` example bundle for Native,
#    wasm32-wasip1 and Bare archive audit, runs the shared verification body
#    plus explicit capability case on Native and WASI with checked-in case
#    inventory (9 cases per target), demonstrates the prove API compile
#    negative/positive, checks feature/archive/final symbol closure and
#    verify-only determinism/randomness independence.
# 3. S3 Bare Wasm final link (verify-only mandatory, link-only, never executed):
#    generates an example-local schemaVersion 2 manifest with measured archive
#    sha256/size/target/profile/ownership/linkOrder, executes resolver and
#    report negative matrices, links the new FRI Nim Bare probe through the
#    reusable ci/build_wasm.sh local-provider route, and statically audits the
#    final module (magic, zero imports, exports, required verifier roots,
#    forbidden prover/PK/secret-RNG symbols absent, GC/strip flags, size/sha).
#
# No release archive fallback is used: all archives are built from the
# checked-out source with the existing plonky3-app profile labels.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

source "$repo_root/ci/lib/wasi_toolchain.sh"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"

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

fail() {
  printf 'test_halo2_kzg_migration_fri: ERROR: %s\n' "$*" >&2
  exit 1
}

wasi_validate_toolchain
for tool in cargo rustc python3 timeout sha256sum nm; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail "required tool not found on PATH: $tool"
  fi
done
llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
[[ -x "$llvm_nm" ]] || fail "WASI SDK llvm-nm missing: $llvm_nm"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  *) fail "unsupported native target for this gate: $(uname -s)-$(uname -m)" ;;
esac

# T12a fixture preflight: fail fast before acquiring the shared archive lock
# and before any bundle build or Nim compile.  In a Git checkout the default
# `auto` mode enforces tracked fixture files.  An isolated git-archive or
# candidate snapshot (no `.git`) can supply a reviewed tracked inventory via
# HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY to require tracked-source proof.
preflight_args=(--repo-root "$repo_root" --mode "${HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE:-auto}")
if [[ -n "${HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY:-}" ]]; then
  preflight_args+=(--tracked-inventory "$HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY")
fi
if ! python3 "$repo_root/ci/halo2_kzg_migration_fri_fixture_preflight.py" \
    "${preflight_args[@]}"; then
  fail "FRI fixture preflight failed"
fi

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work="$(mktemp -d "$temp_base/rustcrypto-halo2-kzg-migration-fri.XXXXXX")"
cleanup() {
  local status=$?
  if ! rm -rf -- "$work"; then
    echo "test_halo2_kzg_migration_fri: ERROR: failed to remove workspace: $work" >&2
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT

# Hold the shared archive workspace lock for the complete prepare -> validate
# -> consumer compile/link/closure/audit lifetime of this gate.  Nested bundle
# builders, test_wasi.sh and test_proof_interop.sh reuse this lock reentrantly.
if ! shared_archive_lock_acquire "$repo_root"; then
  fail "failed to acquire shared archive lock"
fi

run_limited() {
  local seconds="$1"
  shift
  timeout --signal=TERM --kill-after=15 "$seconds" "$@"
}

build_bundle() {
  local target="$1" kind="$2" label
  label="$target-$kind"
  echo "==> [halo2-kzg-migration-fri] building $kind bundle ($target)"
  if ! bash "$repo_root/ci/build_plonky3_example_bundle.sh" "$target" "$kind" \
      >"$work/bundle-$label.log" 2>&1; then
    cat "$work/bundle-$label.log" >&2
    fail "$kind bundle build failed for $target"
  fi
}
build_bundle "$native_target" prover
build_bundle wasm32-wasip1 prover
build_bundle wasm32-unknown-unknown prover
build_bundle "$native_target" verify-only
build_bundle wasm32-wasip1 verify-only
build_bundle wasm32-unknown-unknown verify-only

echo "==> [halo2-kzg-migration-fri] native prover shared suite"
native_log="$work/native-suite.log"
if ! (
  cd "$repo_root"
  "$NIM_BIN" c -r --hints:off --warnings:off \
    "--nimcache:$work/nimcache-native" \
    --path:src \
    --path:examples/plonky3-external-air/nim \
    -d:rustCryptoProfile=plonky3-app \
    -d:rustcryptoTestProfile=plonky3-app \
    -d:rustcryptoTestEntrypoint=halo2_kzg_migration_fri_suite \
    "-o:$work/test_halo2_kzg_migration_fri_native" \
    tests/algorithm/test_halo2_kzg_migration_fri.nim
) >"$native_log" 2>&1; then
  cat "$native_log" >&2
  fail "native shared suite failed"
fi
if ! native_prover_inventory="$(python3 "$repo_root/ci/validate_test_cases.py" \
    --target native --profile plonky3-app \
    --entry halo2_kzg_migration_fri_suite --log "$native_log")"; then
  cat "$native_log" >&2
  fail "native case inventory validation failed"
fi
echo "$native_prover_inventory"
native_prover_bin="$work/test_halo2_kzg_migration_fri_native"

echo "==> [halo2-kzg-migration-fri] WASI prover shared suite (Wasmer)"
wasi_prover_artifacts="$work/wasi-prover-artifacts"
if ! WASI_ARTIFACT_DIR="$wasi_prover_artifacts" bash "$repo_root/ci/test_wasi.sh" \
    --source tests/wasi/halo2_kzg_migration_fri_suite.nim \
    --profile-label plonky3-app \
    --policy any \
    --no-prepare-archives \
    --require-symbol rustcrypto_plonky3_app_verify \
    --require-symbol rustcrypto_plonky3_app_prove \
    --timeout 300 >"$work/wasi-prover-suite.log" 2>&1; then
  cat "$work/wasi-prover-suite.log" >&2
  fail "WASI shared suite failed"
fi
cat "$work/wasi-prover-suite.log"
prover_wasi_wasm="$(find "$wasi_prover_artifacts" -type f -name '*.wasm' | head -n 1)"
[[ -s "$prover_wasi_wasm" ]] || fail "WASI prover artifact was not captured"

echo "==> [halo2-kzg-migration-fri] Native <-> WASI fresh proof exchange"
if ! bash "$repo_root/ci/test_proof_interop.sh" \
    --profile halo2-kzg-migration-fri; then
  fail "FRI proof exchange failed"
fi

echo "==> [halo2-kzg-migration-fri] verify-only Native shared suite"
vo_native_bin="$work/test_halo2_kzg_migration_fri_verify_only_native"
vo_native_build_log="$work/vo-native-build.log"
if ! (
  cd "$repo_root"
  "$NIM_BIN" c --hints:off --warnings:off \
    "--nimcache:$work/nimcache-vo-native" \
    --path:src \
    --path:examples/plonky3-external-air/nim \
    -d:rustCryptoProfile=plonky3-app-verify-only \
    -d:rustcryptoTestProfile=plonky3-app-verify-only \
    -d:rustcryptoTestEntrypoint=halo2_kzg_migration_fri_verify_only_suite \
    "-o:$vo_native_bin" \
    tests/algorithm/test_halo2_kzg_migration_fri_verify_only.nim
) >"$vo_native_build_log" 2>&1; then
  cat "$vo_native_build_log" >&2
  fail "native verify-only suite compile failed"
fi
vo_native_log="$work/vo-native-run.log"
if ! run_limited 300 "$vo_native_bin" >"$vo_native_log" 2>&1; then
  cat "$vo_native_log" >&2
  fail "native verify-only suite run failed"
fi
if ! vo_native_inventory="$(python3 "$repo_root/ci/validate_test_cases.py" \
    --target native --profile plonky3-app-verify-only \
    --entry halo2_kzg_migration_fri_verify_only_suite --log "$vo_native_log")"; then
  cat "$vo_native_log" >&2
  fail "native verify-only inventory validation failed"
fi
echo "$vo_native_inventory"
vo_native_log2="$work/vo-native-run-2.log"
if ! run_limited 300 "$vo_native_bin" >"$vo_native_log2" 2>&1; then
  cat "$vo_native_log2" >&2
  fail "native verify-only repeat run failed"
fi
if ! diff -u \
    <(grep -E '^(RUSTCRYPTO_TEST_EVENT |WASI_TESTS_)' "$vo_native_log") \
    <(grep -E '^(RUSTCRYPTO_TEST_EVENT |WASI_TESTS_)' "$vo_native_log2") \
    >"$work/vo-determinism.diff"; then
  cat "$work/vo-determinism.diff" >&2
  fail "verify-only repeated verification output is not deterministic"
fi
echo "FRI_VERIFYONLY_DETERMINISM PASS profile=plonky3-app-verify-only runs=2 structured_events=9 identical=yes"

echo "==> [halo2-kzg-migration-fri] prove API compile-negative (verify-only) and positive (prover)"
probe_src="$repo_root/examples/plonky3-external-air/nim/halo2_kzg_migration_fri_prove_probe.nim"
probe_neg_log="$work/prove-probe-verify-only.log"
rm -rf "$work/nimcache-prove-neg"
if (
  cd "$repo_root"
  "$NIM_BIN" c --compileOnly --hints:off --warnings:off \
    "--nimcache:$work/nimcache-prove-neg" \
    --path:src \
    --path:examples/plonky3-external-air/nim \
    -d:rustCryptoProfile=plonky3-app-verify-only \
    "$probe_src"
) >"$probe_neg_log" 2>&1; then
  fail "prove compile probe unexpectedly succeeded under verify-only"
fi
if ! grep -Eq "attempting to call undeclared routine: 'prove'|undeclared identifier: 'prove'" "$probe_neg_log"; then
  cat "$probe_neg_log" >&2
  fail "prove compile negative failed without the expected undeclared prove diagnostic"
fi
probe_pos_log="$work/prove-probe-prover.log"
rm -rf "$work/nimcache-prove-pos"
if ! (
  cd "$repo_root"
  "$NIM_BIN" c --compileOnly --hints:off --warnings:off \
    "--nimcache:$work/nimcache-prove-pos" \
    --path:src \
    --path:examples/plonky3-external-air/nim \
    -d:rustCryptoProfile=plonky3-app \
    "$probe_src"
) >"$probe_pos_log" 2>&1; then
  cat "$probe_pos_log" >&2
  fail "prove compile probe failed under the prover profile"
fi
echo "FRI_PROVE_API_COMPILE_NEGATIVE PASS verify_only_exit=nonzero diagnostic=undeclared_routine_prove prover_exit=0"

echo "==> [halo2-kzg-migration-fri] verify-only WASI shared suite (Wasmer)"
wrapper_c="$work/wasi_vo_main.c"
wrapper_o="$work/wasi_vo_main.o"
wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"
vo_wasi_wasm="$work/fri_verify_only.wasm"
vo_wasi_build_log="$work/vo-wasi-build.log"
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
    -d:rustCryptoProfile=plonky3-app-verify-only \
    -d:rustcryptoTestProfile=plonky3-app-verify-only \
    -d:rustcryptoTestEntrypoint=halo2_kzg_migration_fri_verify_only_suite \
    --noMain "--passL:$wrapper_o" \
    "--path:$repo_root/src" \
    "--path:$repo_root/examples/plonky3-external-air/nim" \
    "--nimcache:$work/nimcache-vo-wasi" \
    "-o:$vo_wasi_wasm" \
    tests/wasi/halo2_kzg_migration_fri_verify_only_suite.nim
) >"$vo_wasi_build_log" 2>&1; then
  cat "$vo_wasi_build_log" >&2
  fail "verify-only WASI suite compile/link failed"
fi
[[ -s "$vo_wasi_wasm" ]] || fail "verify-only WASI wasm missing or empty"
wasi_validate_wasm_imports "$vo_wasi_wasm"
if "$WASMER_BIN" inspect "$vo_wasi_wasm" | grep -q '"random_get"'; then
  fail "verify-only WASI module unexpectedly imports random_get"
fi
vo_wasi_log="$work/vo-wasi-run.log"
if ! run_limited 300 "$WASMER_BIN" run \
    --disable-cache \
    --deny-multiple-wasi-versions \
    --stack-size=1048576 \
    "$vo_wasi_wasm" >"$vo_wasi_log" 2>&1; then
  cat "$vo_wasi_log" >&2
  fail "verify-only WASI suite failed under Wasmer"
fi
if ! vo_wasi_inventory="$(python3 "$repo_root/ci/validate_test_cases.py" \
    --target wasi --profile plonky3-app-verify-only \
    --entry halo2_kzg_migration_fri_verify_only_suite --log "$vo_wasi_log")"; then
  cat "$vo_wasi_log" >&2
  fail "WASI verify-only inventory validation failed"
fi
echo "$vo_wasi_inventory"
echo "FRI_VERIFYONLY_WASI PASS profile=plonky3-app-verify-only wasmer_exit=0 bytes=$(wc -c <"$vo_wasi_wasm" | tr -d '[:space:]') sha256=$(sha256sum "$vo_wasi_wasm" | awk '{print $1}')"

echo "==> [halo2-kzg-migration-fri] feature tree / manifest / symbol closure audit (verify-only vs prover)"
cargo_tree_prover="$work/cargo-tree-prover.txt"
cargo_tree_verify="$work/cargo-tree-verify-only.txt"
if ! (
  cd "$repo_root"
  cargo tree --locked \
    --manifest-path examples/plonky3-external-air/Cargo.toml \
    --edges normal,build --prefix none --color never --format '{p} [{f}]'
) >"$cargo_tree_prover" 2>"$work/cargo-tree-prover.err"; then
  cat "$work/cargo-tree-prover.err" >&2
  fail "cargo tree prover graph failed"
fi
if ! (
  cd "$repo_root"
  cargo tree --locked \
    --manifest-path examples/plonky3-external-air/Cargo.toml \
    --features verify-only \
    --edges normal,build --prefix none --color never --format '{p} [{f}]'
) >"$cargo_tree_verify" 2>"$work/cargo-tree-verify.err"; then
  cat "$work/cargo-tree-verify.err" >&2
  fail "cargo tree verify-only graph failed"
fi
if ! python3 "$repo_root/examples/plonky3-external-air/nim/audit_halo2_kzg_migration_fri_closure.py" \
    --repo-root "$repo_root" \
    --nm-native nm \
    --nm-wasm "$llvm_nm" \
    --cargo-tree-prover "$cargo_tree_prover" \
    --cargo-tree-verify-only "$cargo_tree_verify" \
    --native-prover-artifact "$native_prover_bin" \
    --wasi-prover-artifact "$prover_wasi_wasm" \
    --native-verify-artifact "$vo_native_bin" \
    --wasi-verify-artifact "$vo_wasi_wasm"; then
  fail "FRI verify-only closure audit failed"
fi

echo "==> [halo2-kzg-migration-fri] T06c FRI Bare local manifest generator/resolver negatives"
fri_dir="$repo_root/examples/plonky3-external-air/nim"
fri_generator="$fri_dir/generate_halo2_kzg_migration_fri_manifest.py"
fri_resolver="$fri_dir/resolve_halo2_kzg_migration_fri_manifest.py"
fri_bundle_dir="$work/fri-bare-bundle"
fri_local_manifest="$fri_bundle_dir/manifest.json"
mkdir -p "$fri_bundle_dir"
vo_bare_dist="$repo_root/rustcrypto-ffi/dist/wasm32-unknown-unknown/plonky3-app-verify-only"
if ! python3 "$fri_generator" \
    --plonky3-app-archive "$vo_bare_dist/librust_crypto_ffi_plonky3_app.a" \
    --common-archive "$vo_bare_dist/librust_crypto_ffi_common.a" \
    --nm "$llvm_nm" \
    --output "$fri_local_manifest" \
    >"$work/fri-local-manifest.log" 2>&1; then
  cat "$work/fri-local-manifest.log" >&2
  fail "FRI Bare local manifest generation failed"
fi
cat "$work/fri-local-manifest.log"
if grep -Fq '../target/' "$fri_local_manifest"; then
  fail "generated FRI local manifest references out-of-bundle archive paths"
fi
fri_resolved="$(python3 "$fri_resolver" "$fri_local_manifest" \
  --target wasm32-unknown-unknown \
  --profile plonky3-app-verify-only)" || fail "FRI local manifest resolver failed"
[[ "$fri_resolved" == "$fri_bundle_dir/librust_crypto_ffi_plonky3_app.a $fri_bundle_dir/librust_crypto_ffi_common.a" ]] ||
  fail "FRI local resolver emitted unexpected archive order: $fri_resolved"
if ! python3 "$fri_dir/test_halo2_kzg_migration_fri_manifest_resolver.py" \
    --resolver "$fri_resolver" \
    --generator "$fri_generator" >"$work/fri-manifest-negatives.log" 2>&1; then
  cat "$work/fri-manifest-negatives.log" >&2
  fail "FRI manifest resolver/generator negative matrix failed"
fi
cat "$work/fri-manifest-negatives.log"
fri_manifest_cases="$(sed -n 's/^FRI_MANIFEST_RESOLVER_TESTS PASS: \([0-9][0-9]*\) cases$/\1/p' "$work/fri-manifest-negatives.log" | tail -n 1)"
[[ "$fri_manifest_cases" =~ ^[0-9]+$ && "$fri_manifest_cases" -ge 30 ]] ||
  fail "FRI manifest negative matrix did not report >=30 passing cases"

echo "==> [halo2-kzg-migration-fri] T06b FRI verify-only Bare Nim final link (wasm32-unknown-unknown, link-only)"
fri_bare_out="$work/fri-bare-out"
mkdir -p "$fri_bare_out"
fri_bare_roots=(
  rustcrypto_plonky3_app_profile_id
  rustcrypto_plonky3_app_profile_revision
  rustcrypto_plonky3_app_header_len
  rustcrypto_plonky3_app_digest_len
  rustcrypto_plonky3_app_max_proof_len
  rustcrypto_plonky3_app_max_public_fields
  rustcrypto_plonky3_app_inspect
  rustcrypto_plonky3_app_public_values_validate
  rustcrypto_plonky3_app_proof_validate
  rustcrypto_plonky3_app_verify
)
fri_bare_build_args=(
  --target wasm32-unknown-unknown
  --profile plonky3-app-verify-only
  --out-dir "$fri_bare_out"
  --local-manifest "$fri_local_manifest"
  --local-resolver "$fri_resolver"
  --probe "$fri_dir/halo2_kzg_migration_fri_bare_probe.nim"
  --nim-path "$fri_dir"
  --nim-define rustcryptoBare
  --nim-strdefine "rustcryptoPlonky3LocalManifest=$fri_local_manifest"
  --export nim_probe_halo2_kzg_migration_fri
  --require-archive-id plonky3_app
  --require-archive-id common
)
for symbol in "${fri_bare_roots[@]}"; do
  fri_bare_build_args+=(--require-symbol "$symbol")
done
if ! bash "$repo_root/ci/build_wasm.sh" "${fri_bare_build_args[@]}" \
    >"$work/fri-bare-build.log" 2>&1; then
  cat "$work/fri-bare-build.log" >&2
  fail "FRI verify-only Bare Nim final link failed"
fi
grep -E 'Bare Wasm gate PASS|target/profile:|manifest:|linked archives:|wasm:|imports:|exports:|required symbols:' \
  "$work/fri-bare-build.log" || true
fri_bare_wasm="$fri_bare_out/probe.wasm"
fri_bare_report="$fri_bare_out/report.json"
[[ -s "$fri_bare_wasm" && -s "$fri_bare_report" ]] ||
  fail "FRI Bare final wasm/report missing"

fri_report_args=(
  "$fri_bare_report"
  --target wasm32-unknown-unknown
  --profile plonky3-app-verify-only
  --export nim_probe_halo2_kzg_migration_fri
  --manifest "$fri_local_manifest"
  --wasm "$fri_bare_wasm"
  --nm "$llvm_nm"
)
for symbol in "${fri_bare_roots[@]}"; do
  fri_report_args+=(--require-symbol "$symbol")
done
if ! python3 "$repo_root/ci/wasm/verify_report.py" "${fri_report_args[@]}" \
    >"$work/fri-bare-report-verify.log" 2>&1; then
  cat "$work/fri-bare-report-verify.log" >&2
  fail "FRI Bare report verification failed"
fi
cat "$work/fri-bare-report-verify.log"
if ! python3 "$fri_dir/audit_halo2_kzg_migration_fri_bare.py" \
    --repo-root "$repo_root" \
    --report "$fri_bare_report" \
    --manifest "$fri_local_manifest" \
    --wasm "$fri_bare_wasm" \
    --nm "$llvm_nm" \
    --profile plonky3-app-verify-only \
    --export nim_probe_halo2_kzg_migration_fri \
    "${fri_bare_roots[@]/#/--require-symbol=}"; then
  fail "FRI Bare final module audit failed"
fi

echo "==> [halo2-kzg-migration-fri] T06c FRI Bare report negatives"
fri_report_neg_args=(
  --verify-report "$repo_root/ci/wasm/verify_report.py"
  --report "$fri_bare_report"
  --manifest "$fri_local_manifest"
  --wasm "$fri_bare_wasm"
  --nm "$llvm_nm"
  --profile plonky3-app-verify-only
  --target wasm32-unknown-unknown
  --export nim_probe_halo2_kzg_migration_fri
)
for symbol in "${fri_bare_roots[@]}"; do
  fri_report_neg_args+=(--require-symbol "$symbol")
done
if ! python3 "$fri_dir/test_halo2_kzg_migration_fri_report.py" \
    "${fri_report_neg_args[@]}" >"$work/fri-report-negatives.log" 2>&1; then
  cat "$work/fri-report-negatives.log" >&2
  fail "FRI Bare report negative matrix failed"
fi
cat "$work/fri-report-negatives.log"
fri_report_cases="$(sed -n 's/^FRI_REPORT_TESTS PASS: \([0-9][0-9]*\) cases$/\1/p' "$work/fri-report-negatives.log" | tail -n 1)"
[[ "$fri_report_cases" =~ ^[0-9]+$ && "$fri_report_cases" -ge 10 ]] ||
  fail "FRI report negative matrix did not report >=10 passing cases"

native_va_bytes="$(wc -c <"$vo_native_bin" | tr -d '[:space:]')"
native_va_sha="$(sha256sum "$vo_native_bin" | awk '{print $1}')"
wasi_va_bytes="$(wc -c <"$vo_wasi_wasm" | tr -d '[:space:]')"
wasi_va_sha="$(sha256sum "$vo_wasi_wasm" | awk '{print $1}')"
bare_bytes="$(wc -c <"$fri_bare_wasm" | tr -d '[:space:]')"
bare_sha="$(sha256sum "$fri_bare_wasm" | awk '{print $1}')"

echo "PASS halo2-kzg-migration-fri S1/S2/S3 gate"
echo "  prover profile: plonky3-app (Native 11 cases + WASI 11 cases validated, interop directions=2)"
echo "  verify-only profile: plonky3-app-verify-only"
echo "  verify-only Native: $(echo "$vo_native_inventory" | sed 's/^test inventory: //') deterministic_runs=2"
echo "  verify-only WASI: $(echo "$vo_wasi_inventory" | sed 's/^test inventory: //') wasmer_exit=0 imports=wasi_snapshot_preview1 random_get=absent"
echo "  verify-only final artifacts: native bytes=$native_va_bytes sha256=$native_va_sha; wasi bytes=$wasi_va_bytes sha256=$wasi_va_sha"
echo "  compile-negative: verify-only prove absent (undeclared), prover compile exit=0"
echo "  closure: feature tree validated; verify-only vs prover manifests/archives separated; forbidden prover/PK/secret-RNG symbols absent"
echo "  FRI Bare local manifest negatives=$fri_manifest_cases; report negatives=$fri_report_cases"
echo "  FRI Bare final wasm: bytes=$bare_bytes sha256=$bare_sha imports=0 exports=2 required_roots=10 forbidden=absent (link-only, never executed)"
echo "  tools: $( "$NIM_BIN" --version 2>&1 | head -n 1 )"
echo "  tools: $(rustc --version)"
echo "  tools: $(cargo --version)"
echo "  tools: $($WASMER_BIN --version)"
echo "  tools: WASI SDK $WASI_SDK_PATH"
