#!/usr/bin/env bash
# Native <-> WASI fresh proof exchange runner for implemented ZKP profiles.
#
# Usage:
#   bash ci/test_proof_interop.sh --profile bls-prover
#   bash ci/test_proof_interop.sh --profile zakura
#   bash ci/test_proof_interop.sh --profile plonky3-app
#   bash ci/test_proof_interop.sh --profile bulletproofs-r1cs
#   bash ci/test_proof_interop.sh --profile groth16-bn254
#   bash ci/test_proof_interop.sh --profile halo2-ipa
#   bash ci/test_proof_interop.sh --profile halo2-kzg-migration-fri
#   bash ci/test_proof_interop.sh --profile plonk-bn254-migration-fri
#   bash ci/test_proof_interop.sh --profile all
#
# Every profile creates a fresh temporary workspace (umask 077), keeps Native
# and WASI producer outputs in separate exchange directories, seals each
# exchange with hashes/profile/codec sidecar files, validates every structured
# test-event log through ci/validate_test_cases.py, and fails closed on missing
# artifacts, missing directions, producer/consumer failures, zero cases and
# timeouts. No release archive fallback is used; every archive bundle is built
# from the checked-out source.
set -euo pipefail
umask 077

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

profile="all"
selftest=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      [[ $# -ge 2 ]] || { echo "test_proof_interop: --profile requires a value" >&2; exit 1; }
      profile="$2"; shift 2 ;;
    --profile=*)
      profile="${1#*=}"; shift ;;
    --contract-selftest)
      selftest=1; shift ;;
    -h|--help)
      sed -n '2,24p' "$0"; exit 0 ;;
    *)
      echo "test_proof_interop: unknown argument: $1" >&2; exit 1 ;;
  esac
done

case "$profile" in
  bls|bls-prover|zakura|plonky3-app|bulletproofs-r1cs|groth16-bn254|halo2-ipa|halo2-kzg-migration-fri|plonk-bn254-migration-fri|all) ;;
  *)
    echo "test_proof_interop: unsupported profile: $profile" >&2
    exit 1 ;;
esac

reuse_prepared="${PROOF_INTEROP_REUSE_PREPARED:-0}"
case "$reuse_prepared" in
  0|1) ;;
  *)
    echo "test_proof_interop: PROOF_INTEROP_REUSE_PREPARED must be 0 or 1" >&2
    exit 1 ;;
esac
if [[ "$reuse_prepared" == "1" ]]; then
  export PROOF_INTEROP_REUSE_PREPARED=1
  export RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1
fi

if [[ "$profile" == "bls" || "$profile" == "bls-prover" ]]; then
  exec bash "$repo_root/ci/test_groth16_bls12381_interop.sh"
fi

source "$repo_root/ci/lib/wasi_toolchain.sh"
source "$repo_root/ci/lib/test_artifacts.sh"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
TEST_ARTIFACT_ROOT="${PROOF_INTEROP_ARTIFACT_DIR:-}"
TEST_ARTIFACT_TARGET="native+wasi"
TEST_ARTIFACT_PROFILE="$profile"
TEST_ARTIFACT_ENTRYPOINT="proof-interop"
TEST_ARTIFACT_SUITE="proof-interop"
TEST_ARTIFACT_SOURCE="tests/interop"
TEST_ARTIFACT_SOURCE_REVISION="${GITHUB_SHA:-}"
TEST_ARTIFACT_WORK_DIR=""
TEST_ARTIFACT_PHASE="toolchain"
TEST_ARTIFACT_FAILURE_REASON="none"
work=""
cleanup_interop() {
  local status=0
  if [[ "${PROOF_INTEROP_KEEP_WORK:-0}" == "1" ]]; then
    echo "test_proof_interop: kept work directory $work" >&2
  elif [[ -n "$work" && -d "$work" ]]; then
    if ! rm -rf -- "$work"; then
      echo "test_proof_interop: ERROR: failed to remove work directory $work" >&2
      status=1
    fi
  fi
  if ! shared_archive_lock_release; then
    status=1
  fi
  return "$status"
}
test_artifact_install_exit_trap cleanup_interop || {
  echo "test_proof_interop: ERROR: failed to install artifact EXIT trap" >&2
  exit 1
}

if [[ "$selftest" -eq 1 ]]; then
  # The contract selftest exercises in-shell exchange/runner helpers only and
  # must run without a real WASI SDK / Wasmer / Cargo / Rust toolchain.
  for tool in timeout python3; do
    wasi_require_command "$tool"
  done
else
  wasi_validate_toolchain
  llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
  [[ -x "$llvm_nm" ]] || wasi_fail "WASI SDK llvm-nm is missing: $llvm_nm"
  for tool in timeout python3 cargo rustc; do
    wasi_require_command "$tool"
  done
  if ! shared_archive_lock_acquire "$repo_root"; then
    fail "failed to acquire shared archive lock"
  fi
fi

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work="$(mktemp -d "$temp_base/rustcrypto-proof-interop.XXXXXX")"
TEST_ARTIFACT_WORK_DIR="$work"
test_artifact_set_phase toolchain || {
  echo "test_proof_interop: ERROR: failed to set artifact phase" >&2
  exit 1
}

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *) wasi_fail "unsupported native target: $(uname -s)-$(uname -m)" ;;
esac

current_profile=""
current_codec=""

prepare_artifact_log() {
  [[ -n "${TEST_ARTIFACT_ROOT:-}" && -n "$work" && -d "$work" ]] || return 0
  local f rel
  local out="$work/interop.log"
  if ! {
    echo "=== proof interop diagnostics ==="
    while IFS= read -r f; do
      [[ -n "$f" ]] || continue
      rel="${f#"$work"/}"
      case "$rel" in
        exchange-*|*/exchange-*|*/exchange-*/*) continue ;;
      esac
      case "$rel" in
        *.log|*.stdout|*.stderr) ;;
        *) continue ;;
      esac
      echo "--- $rel ---"
      if ! cat "$f" 2>/dev/null; then
        echo "test_proof_interop: WARN: failed to read diagnostic log $rel" >&2
      fi
    done < <(find "$work" -maxdepth 3 -type f \( -name '*.log' -o -name '*.stdout' -o -name '*.stderr' \) 2>/dev/null | sort)
  } > "$out" 2>/dev/null; then
    echo "test_proof_interop: WARN: failed to collect diagnostic log" >&2
  fi
  return 0
}

fail() {
  printf 'test_proof_interop: ERROR: %s\n' "$*" >&2
  TEST_ARTIFACT_FAILURE_REASON="$*"
  TEST_ARTIFACT_RUN_EXIT=1
  prepare_artifact_log
  exit 1
}

prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
if [[ "$reuse_prepared" == "1" && ! -f "$prepared_helper" ]]; then
  fail "prepared bundle helper is missing: $prepared_helper"
fi

verify_prepared_bundle() {
  local target="$1" profile_label="$2" features="$3" policy="$4"
  if ! python3 "$prepared_helper" verify \
      --repo-root "$repo_root" --resolve-bundle \
      --target "$target" --profile release --profile-label "$profile_label" \
      --features "$features" --policy "$policy"; then
    fail "prepared bundle identity validation failed for $target/$profile_label"
  fi
}

native_prepared_dir="$work/native-prepared"
mkdir -p "$native_prepared_dir"
prepare_native_bundle() {
  local label="$1" features="$2" policy="$3"
  local marker="$native_prepared_dir/$label.done"
  if [[ ! -f "$marker" ]]; then
    local log="$work/native-archive-$label.log"
    if ! bash ci/build_test_archives.sh --target "$native_target" \
        --features "$features" --profile-label "$label" --policy "$policy" \
        >"$log" 2>&1; then
      cat "$log" >&2
      fail "native archive build failed for $label"
    fi
    touch "$marker"
  fi
  if [[ "$reuse_prepared" == "1" ]]; then
    verify_prepared_bundle "$native_target" "$label" "$features" "$policy"
  fi
}

test_artifact_set_phase interop || fail "failed to set artifact phase"

sha256_list() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

sha256_check() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$file"
  else
    shasum -a 256 -c "$file"
  fi
}

seal_exchange() {
  local origin="$1" dir="$2"
  shift 2
  local files=("$@")
  [[ ${#files[@]} -gt 0 ]] || fail "seal_exchange requires files"
  [[ "$origin" == "native" || "$origin" == "wasi" ]] || fail "bad origin: $origin"
  (
    cd "$dir"
    for file in "${files[@]}"; do
      [[ -s "$file" ]] || fail "missing/empty exchange artifact: $dir/$file"
    done
    local actual_count
    actual_count="$(find . -maxdepth 1 -type f | wc -l | tr -d ' ')"
    if [[ "$actual_count" != "${#files[@]}" ]]; then
      fail "unexpected file set in $dir (got $actual_count expected ${#files[@]})"
    fi
    if find . -maxdepth 1 -type f | grep -Eiq '(witness|secret|proving|\.pk$|\.key$)'; then
      fail "witness/PK/secret-like artifact found in $dir"
    fi
    sha256_list "${files[@]}" > hashes.sha256
    {
      printf 'schema_version=1\n'
      printf 'origin=%s\n' "$origin"
      printf 'profile=%s\n' "$current_profile"
      printf 'codec=%s\n' "$current_codec"
      printf 'files=%s\n' "${#files[@]}"
      cat hashes.sha256
    } > sidecar.txt
    [[ -s sidecar.txt && -s hashes.sha256 ]]
  )
}

check_exchange() {
  local origin="$1" dir="$2"
  (
    cd "$dir"
    [[ -s sidecar.txt && -s hashes.sha256 ]] || fail "missing exchange sidecar in $dir"
    grep -Fxq "origin=$origin" sidecar.txt || fail "exchange origin mismatch in $dir"
    grep -Fxq "profile=$current_profile" sidecar.txt || fail "exchange profile mismatch in $dir"
    grep -Fxq "codec=$current_codec" sidecar.txt || fail "exchange codec mismatch in $dir"
    local file_count actual_count
    file_count="$(awk -F= '$1 == "files" { print $2 }' sidecar.txt)"
    [[ "$file_count" =~ ^[1-9][0-9]*$ ]] || fail "invalid file count in $dir/sidecar.txt"
    actual_count="$(find . -maxdepth 1 -type f | wc -l | tr -d ' ')"
    if [[ "$actual_count" -ne $((file_count + 2)) ]]; then
      fail "unexpected exchange files in $dir (got $actual_count expected $((file_count + 2)))"
    fi
    sha256_check hashes.sha256 >/dev/null || fail "exchange checksum mismatch in $dir"
  )
}

build_native() {
  local out="$1" profile_label="$2" entry="$3" driver="$4"
  shift 4
  local log="$work/native-build-$(basename "$out").log"
  if ! "$NIM_BIN" c -d:release "--nimcache:$work/nimcache-native-$(basename "$out")" \
      --path:src \
      "-d:rustCryptoProfile=$profile_label" \
      "-d:rustcryptoTestProfile=$profile_label" \
      "-d:rustcryptoTestEntrypoint=$entry" "$@" "-o:$out" "$driver" \
      >"$log" 2>&1; then
    cat "$log" >&2
    fail "native compile failed for $driver ($out)"
  fi
  [[ -x "$out" ]] || fail "missing native binary: $out"
}

wasi_build() {
  local out="$1" profile_label="$2" entry="$3" driver="$4"
  shift 4
  local wasm="$out.wasm"
  local log="$work/wasi-build-$(basename "$out").log"
  local args=(c
    --os:linux --cpu:wasm32 --cc:clang
    "--clang.exe:$WASI_CLANG"
    "--clang.linkerexe:$WASI_CLANG"
    "--passC:--target=wasm32-wasip1"
    "--passC:--sysroot=$WASI_SYSROOT"
    "--passL:--target=wasm32-wasip1"
    "--passL:--sysroot=$WASI_SYSROOT"
    --mm:arc --threads:off --exceptions:goto
    -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi -d:release
    "-d:rustCryptoProfile=$profile_label"
    "-d:rustcryptoTestProfile=$profile_label"
    "-d:rustcryptoTestEntrypoint=$entry"
    --noMain "--passL:$wrapper_o"
    "--path:$repo_root/src"
    "--nimcache:$work/nimcache-wasi-$(basename "$out")"
    "-o:$wasm")
  args+=("$@")
  args+=("$driver")
  if ! (cd "$repo_root" && "$NIM_BIN" "${args[@]}" >"$log" 2>&1); then
    cat "$log" >&2
    fail "WASI compile failed for $driver ($out)"
  fi
  [[ -s "$wasm" ]] || fail "missing WASI wasm output: $wasm"
  wasi_validate_wasm_imports "$wasm"
  printf '%s\n' "$wasm"
}

check_wasi_symbols() {
  local wasm="$1"
  shift
  [[ $# -gt 0 ]] || return 0
  local nm_output symbol
  nm_output="$("$llvm_nm" "$wasm")" || fail "llvm-nm failed for $wasm"
  for symbol in "$@"; do
    grep -Eq "(^|[[:space:]])[tT] ${symbol}\$" <<<"$nm_output" || \
      fail "WASI wasm missing required symbol: $symbol"
  done
}

forbid_wasi_symbol() {
  local wasm="$1" symbol="$2"
  local nm_output
  nm_output="$("$llvm_nm" "$wasm")" || fail "llvm-nm failed for $wasm"
  if grep -Eq "(^|[[:space:]])[a-zA-Z] ${symbol}\$" <<<"$nm_output"; then
    fail "WASI wasm unexpectedly defines forbidden symbol: $symbol"
  fi
}

run_native() {
  local bin="$1" log="$2" timeout_seconds="$3"
  shift 3
  local status
  if timeout --kill-after=5 "${timeout_seconds}s" "$bin" "$@" >"$log" 2>&1; then
    status=0
  else
    status=$?
  fi
  if [[ "$status" -eq 124 || "$status" -eq 137 ]]; then
    if [[ -r "$log" ]]; then
      cat "$log" >&2
    fi
    fail "native interop timed out after ${timeout_seconds}s: $bin"
  fi
  if [[ "$status" -ne 0 ]]; then
    if [[ -r "$log" ]]; then
      cat "$log" >&2
    fi
    fail "native interop failed with exit status $status: $bin"
  fi
  [[ -s "$log" ]] || fail "native interop produced an empty test log: $log"
}

run_wasi_process() {
  local wasm="$1" stdout_log="$2" stderr_log="$3" timeout_seconds="$4"
  shift 4
  local run_args=(run --disable-cache --deny-multiple-wasi-versions --stack-size=1048576)
  while [[ $# -gt 0 && "$1" != "--" ]]; do
    case "$1" in
      --volume=*)
        run_args+=("$1"); shift ;;
      *)
        fail "unsupported Wasmer runner option: $1" ;;
    esac
  done
  [[ $# -gt 0 && "$1" == "--" ]] || fail "missing -- before WASI app arguments"
  shift
  run_args+=("$wasm")
  if [[ $# -gt 0 ]]; then
    run_args+=("$@")
  fi
  local status
  if timeout --kill-after=5 "${timeout_seconds}s" \
      "$WASMER_BIN" "${run_args[@]}" >"$stdout_log" 2>"$stderr_log"; then
    status=0
  else
    status=$?
  fi
  if [[ "$status" -eq 124 || "$status" -eq 137 ]]; then
    if [[ -r "$stdout_log" ]]; then
      cat "$stdout_log" >&2
    fi
    if [[ -r "$stderr_log" ]]; then
      cat "$stderr_log" >&2
    fi
    fail "WASI interop timed out after ${timeout_seconds}s: $wasm"
  fi
  if [[ "$status" -ne 0 ]]; then
    if [[ -r "$stdout_log" ]]; then
      cat "$stdout_log" >&2
    fi
    if [[ -r "$stderr_log" ]]; then
      cat "$stderr_log" >&2
    fi
    fail "WASI interop failed with exit status $status: $wasm"
  fi
  [[ -s "$stdout_log" ]] || fail "WASI interop produced an empty stdout test log: $wasm"
}

direction_ledger="$work/directions.tsv"

record_direction() {
  local profile_label="$1" direction="$2" cases="$3"
  [[ "$cases" =~ ^[1-9][0-9]*$ ]] || fail "direction recorded 0/invalid cases: $profile_label $direction"
  printf '%s\t%s\t%s\n' "$profile_label" "$direction" "$cases" >> "$direction_ledger"
}

require_directions() {
  local profile_label="$1" expected_cases="$2"
  shift 2
  [[ $# -gt 0 ]] || fail "no expected directions declared for $profile_label"
  local direction matches recorded
  for direction in "$@"; do
    matches="$(awk -F'\t' -v p="$profile_label" -v d="$direction" \
      '$1 == p && $2 == d { print $3 }' "$direction_ledger")"
    if [[ "$matches" != "$expected_cases" ]]; then
      fail "missing/incorrect direction $profile_label $direction (got '$matches', expected $expected_cases)"
    fi
  done
  recorded="$(awk -F'\t' -v p="$profile_label" '$1 == p { count++ } END { print count + 0 }' \
    "$direction_ledger")"
  [[ "$recorded" -eq "$#" ]] || \
    fail "unexpected direction count for $profile_label: got $recorded expected $#"
}

validate_log() {
  local target="$1" profile_label="$2" entry="$3" log="$4"
  case "$entry" in
    zakura_interop)
      python3 "$repo_root/ci/validate_test_cases.py" \
        --target "$target" --profile "$profile_label" \
        --entry zakura_interop --log "$log" ;;
    plonky3_app_interop)
      python3 "$repo_root/ci/validate_test_cases.py" \
        --target "$target" --profile "$profile_label" \
        --entry plonky3_app_interop --log "$log" ;;
    bulletproofs_r1cs_interop)
      python3 "$repo_root/ci/validate_test_cases.py" \
        --target "$target" --profile "$profile_label" \
        --entry bulletproofs_r1cs_interop --log "$log" ;;
    groth16_bn254_interop)
      python3 "$repo_root/ci/validate_test_cases.py" \
        --target "$target" --profile "$profile_label" \
        --entry groth16_bn254_interop --log "$log" ;;
    halo2_ipa_interop)
      python3 "$repo_root/ci/validate_test_cases.py" \
        --target "$target" --profile "$profile_label" \
        --entry halo2_ipa_interop --log "$log" ;;
    halo2_kzg_migration_fri_interop)
      python3 "$repo_root/ci/validate_test_cases.py" \
        --target "$target" --profile "$profile_label" \
        --entry halo2_kzg_migration_fri_interop --log "$log" ;;
    plonk_bn254_migration_fri_interop)
      python3 "$repo_root/ci/validate_test_cases.py" \
        --target "$target" --profile "$profile_label" \
        --entry plonk_bn254_migration_fri_interop --log "$log" ;;
    *)
      fail "unregistered interop entrypoint: $entry" ;;
  esac
}

if [[ "$selftest" -eq 1 ]]; then
  current_profile="selftest"
  current_codec="selftest-codec"
  local_dir="$work/selftest-exchange"
  mkdir -p "$local_dir"
  printf 'fresh-proof' > "$local_dir/proof.bin"
  seal_exchange native "$local_dir" proof.bin
  check_exchange native "$local_dir"

  # Missing/truncated/extra exchange artifacts must fail check or seal.
  rm "$local_dir/proof.bin"
  if (check_exchange native "$local_dir") >/dev/null 2>&1; then
    fail "selftest: missing exchange artifact was accepted"
  fi
  printf 'mismatched-proof' > "$local_dir/proof.bin"
  if (check_exchange native "$local_dir") >/dev/null 2>&1; then
    fail "selftest: mismatched exchange artifact was accepted"
  fi
  printf 'truncated' > "$local_dir/proof.bin"
  if (check_exchange native "$local_dir") >/dev/null 2>&1; then
    fail "selftest: tampered/truncated exchange artifact was accepted"
  fi
  printf 'fresh-proof' > "$local_dir/proof.bin"
  printf 'extra' > "$local_dir/extra.bin"
  if (seal_exchange native "$local_dir" proof.bin) >/dev/null 2>&1; then
    fail "selftest: unexpected extra exchange file was accepted"
  fi
  rm "$local_dir/extra.bin"

  # Missing direction, duplicate direction and zero-case direction must fail.
  : > "$direction_ledger"
  record_direction selftest "native->wasi" 2
  if (require_directions selftest 2 "native->wasi" "wasi->native") >/dev/null 2>&1; then
    fail "selftest: missing direction was accepted"
  fi
  if (record_direction selftest "wasi->native" 0) >/dev/null 2>&1; then
    fail "selftest: zero-case direction was accepted"
  fi
  : > "$direction_ledger"
  record_direction selftest "native->wasi" 2
  record_direction selftest "wasi->native" 2
  require_directions selftest 2 "native->wasi" "wasi->native"

  # Zero-case structured log must fail the strict validator.
  : > "$work/zero-cases.log"
  if (validate_log native zakura zakura_interop "$work/zero-cases.log") >/dev/null 2>&1; then
    fail "selftest: zero-case log was accepted"
  fi

  # Producer/consumer failure and timeout must be nonzero.
  if (run_native "$(command -v false)" "$work/failing-native.log" 5) >/dev/null 2>&1; then
    fail "selftest: failing producer/consumer process was accepted"
  fi
  if (run_native "$(command -v sleep)" "$work/timeout-native.log" 1 5) >/dev/null 2>&1; then
    fail "selftest: timed-out process was accepted"
  fi
  echo "PASS proof interop contract selftest"
  prepare_artifact_log
  test_artifact_set_phase complete || fail "failed to set artifact phase"
  TEST_ARTIFACT_RUN_EXIT=0
  exit 0
fi

wrapper_c="$work/wasi_main.c"
wrapper_o="$work/wasi_main.o"
wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"

run_zakura() {
  current_profile="zakura"
  current_codec="RCZKUR/v1/profile-1"
  local pdir="$work/zakura"
  mkdir -p "$pdir/exchange-native" "$pdir/exchange-wasi"
  local driver="tests/interop/zakura_interop.nim"
  local entry="zakura_interop"
  local files=(
    cubic.proof cubic.instances cubic.vkdigest cubic.paramsdigest
    cubic.params.artifact
    poseidon_preimage.proof poseidon_preimage.instances
    poseidon_preimage.vkdigest poseidon_preimage.paramsdigest
    poseidon_preimage.params.artifact
    range_u64.proof range_u64.instances range_u64.vkdigest
    range_u64.paramsdigest range_u64.params.artifact
    value_conservation.proof value_conservation.instances
    value_conservation.vkdigest value_conservation.paramsdigest
    value_conservation.params.artifact
    merkle_membership.proof merkle_membership.instances
    merkle_membership.vkdigest merkle_membership.paramsdigest
    merkle_membership.params.artifact
    range_u128.proof range_u128.instances range_u128.vkdigest
    range_u128.paramsdigest range_u128.params.artifact
    conditional_select.proof conditional_select.instances
    conditional_select.vkdigest conditional_select.paramsdigest
    conditional_select.params.artifact
    equality_nonzero.proof equality_nonzero.instances
    equality_nonzero.vkdigest equality_nonzero.paramsdigest
    equality_nonzero.params.artifact
    note_commitment.proof note_commitment.instances
    note_commitment.vkdigest note_commitment.paramsdigest
    note_commitment.params.artifact
    nullifier.proof nullifier.instances nullifier.vkdigest
    nullifier.paramsdigest nullifier.params.artifact
    arbitrary_depth_merkle.proof arbitrary_depth_merkle.instances
    arbitrary_depth_merkle.vkdigest arbitrary_depth_merkle.paramsdigest
    arbitrary_depth_merkle.params.artifact
    u128_conservation.proof u128_conservation.instances
    u128_conservation.vkdigest u128_conservation.paramsdigest
    u128_conservation.params.artifact
  )

  echo "==> [zakura] building source archives"
  prepare_native_bundle zakura full,zakura any
  if [[ "$reuse_prepared" == "1" ]]; then
    verify_prepared_bundle wasm32-wasip1 zakura full,zakura any
  else
    bash ci/build_test_archives.sh --target wasm32-wasip1 \
      --features full,zakura --profile-label zakura --policy any \
      >"$pdir/archive-wasi.log" 2>&1 || { cat "$pdir/archive-wasi.log" >&2; fail "zakura WASI archive build failed"; }
  fi

  build_native "$pdir/native-producer" zakura "$entry" "$driver" \
    -d:rustcryptoZakura -d:rustcryptoInteropProducer
  run_native "$pdir/native-producer" "$pdir/native-producer.log" 600 \
    "$pdir/exchange-native"
  validate_log native zakura zakura_interop "$pdir/native-producer.log"
  seal_exchange native "$pdir/exchange-native" "${files[@]}"

  local wasm
  wasm="$(wasi_build "$pdir/wasi-producer" zakura "$entry" "$driver" \
    -d:rustcryptoZakura -d:rustcryptoInteropProducer)"
  check_wasi_symbols "$wasm" rustcrypto_zakura_prove rustcrypto_zakura_verify
  run_wasi_process "$wasm" "$pdir/wasi-producer.stdout" "$pdir/wasi-producer.stderr" 600 \
    "--volume=$pdir/exchange-wasi:/exchange" -- /exchange
  validate_log wasi zakura zakura_interop "$pdir/wasi-producer.stdout"
  seal_exchange wasi "$pdir/exchange-wasi" "${files[@]}"

  build_native "$pdir/native-verifier" zakura "$entry" "$driver" -d:rustcryptoZakura
  wasm="$(wasi_build "$pdir/wasi-verifier" zakura "$entry" "$driver" -d:rustcryptoZakura)"
  check_wasi_symbols "$wasm" rustcrypto_zakura_verify

  echo "==> [zakura] Native-produced proofs verified by WASI"
  check_exchange native "$pdir/exchange-native"
  run_wasi_process "$wasm" "$pdir/wasi-verifier.stdout" "$pdir/wasi-verifier.stderr" 600 \
    "--volume=$pdir/exchange-native:/exchange" -- /exchange
  validate_log wasi zakura zakura_interop "$pdir/wasi-verifier.stdout"
  check_exchange native "$pdir/exchange-native"
  record_direction zakura "native->wasi" 12

  echo "==> [zakura] WASI-produced proofs verified by Native"
  check_exchange wasi "$pdir/exchange-wasi"
  run_native "$pdir/native-verifier" "$pdir/native-verifier.log" 600 \
    "$pdir/exchange-wasi"
  validate_log native zakura zakura_interop "$pdir/native-verifier.log"
  check_exchange wasi "$pdir/exchange-wasi"
  record_direction zakura "wasi->native" 12
  require_directions zakura 12 "native->wasi" "wasi->native"
  echo "PASS proof interop profile=zakura cases=12 native->wasi=12 wasi->native=12"
}

run_plonky3_app() {
  current_profile="plonky3-app"
  current_codec="RCP3PRF2/RCP3PUB2/profile-0x50330003-rev1"
  local pdir="$work/plonky3-app"
  mkdir -p "$pdir/exchange-native" "$pdir/exchange-wasi" \
    "$pdir/fixtures" "$pdir/witnesses" "$pdir/fixtures-public"
  local driver="tests/interop/plonky3_app_interop.nim"
  local entry="plonky3_app_interop"
  local files=(
    spend_u128.proof spend_u128.public
    spend_u128_prf.proof spend_u128_prf.public
    prf_unit.proof prf_unit.public
  )

  if [[ "$reuse_prepared" == "1" ]]; then
    shared_fixtures="${RUSTCRYPTO_PLONKY3_SHARED_FIXTURES:-}"
    shared_witnesses="${RUSTCRYPTO_PLONKY3_SHARED_WITNESSES:-}"
    [[ -n "$shared_fixtures" && -d "$shared_fixtures" ]] || \
      fail "RUSTCRYPTO_PLONKY3_SHARED_FIXTURES is required for reuse mode"
    [[ -n "$shared_witnesses" && -d "$shared_witnesses" ]] || \
      fail "RUSTCRYPTO_PLONKY3_SHARED_WITNESSES is required for reuse mode"
    echo "==> [plonky3-app] reusing shared fixtures"
    for name in spend_u128 spend_u128_prf prf_unit; do
      [[ -s "$shared_fixtures/$name.public" ]] || fail "missing shared Plonky3 public fixture: $name"
      [[ -s "$shared_witnesses/$name.witness" ]] || fail "missing shared Plonky3 witness fixture: $name"
      cp "$shared_fixtures/$name.public" "$pdir/fixtures/$name.public"
      cp "$shared_witnesses/$name.witness" "$pdir/witnesses/$name.witness"
    done
  else
    echo "==> [plonky3-app] generating shared fixtures"
    (
      cd "$repo_root/rustcrypto-ffi"
      cargo run --locked --release \
        --manifest-path "$repo_root/examples/plonky3-external-air/Cargo.toml" \
        --example fixtures -- "$pdir/fixtures" "$pdir/witnesses"
    ) >"$pdir/fixtures.log" 2>&1 || { cat "$pdir/fixtures.log" >&2; fail "Plonky3 fixture generation failed"; }
  fi
  for name in spend_u128 spend_u128_prf prf_unit; do
    [[ -s "$pdir/fixtures/$name.public" ]] || fail "missing Plonky3 public fixture: $name"
    [[ -s "$pdir/witnesses/$name.witness" ]] || fail "missing Plonky3 witness fixture: $name"
    cp "$pdir/fixtures/$name.public" "$pdir/fixtures-public/$name.public"
  done

  echo "==> [plonky3-app] building native prover and verify-only bundles"
  bash ci/build_plonky3_example_bundle.sh "$native_target" prover \
    >"$pdir/bundle-native-prover.log" 2>&1 || { cat "$pdir/bundle-native-prover.log" >&2; fail "plonky3 native prover bundle build failed"; }
  bash ci/build_plonky3_example_bundle.sh "$native_target" verify-only \
    >"$pdir/bundle-native-verify.log" 2>&1 || { cat "$pdir/bundle-native-verify.log" >&2; fail "plonky3 native verify-only bundle build failed"; }
  if [[ "$reuse_prepared" == "1" ]]; then
    echo "==> [plonky3-app] reusing prepared WASI prover and verify-only bundles"
    verify_prepared_bundle wasm32-wasip1 plonky3-app "" any
    verify_prepared_bundle wasm32-wasip1 plonky3-app-verify-only verify-only any
  else
    echo "==> [plonky3-app] building WASI prover and verify-only bundles"
    bash ci/build_plonky3_example_bundle.sh wasm32-wasip1 prover \
      >"$pdir/bundle-wasi-prover.log" 2>&1 || { cat "$pdir/bundle-wasi-prover.log" >&2; fail "plonky3 WASI prover bundle build failed"; }
    bash ci/build_plonky3_example_bundle.sh wasm32-wasip1 verify-only \
      >"$pdir/bundle-wasi-verify.log" 2>&1 || { cat "$pdir/bundle-wasi-verify.log" >&2; fail "plonky3 WASI verify-only bundle build failed"; }
  fi

  local extra=(--path:examples/plonky3-external-air/nim)
  build_native "$pdir/native-producer" plonky3-app "$entry" "$driver" \
    "${extra[@]}" -d:rustcryptoInteropProducer
  run_native "$pdir/native-producer" "$pdir/native-producer.log" 600 \
    "$pdir/exchange-native" "$pdir/fixtures" "$pdir/witnesses"
  validate_log native plonky3-app plonky3_app_interop "$pdir/native-producer.log"
  seal_exchange native "$pdir/exchange-native" "${files[@]}"

  local wasm
  wasm="$(wasi_build "$pdir/wasi-producer" plonky3-app "$entry" "$driver" \
    "${extra[@]}" -d:rustcryptoInteropProducer)"
  check_wasi_symbols "$wasm" rustcrypto_plonky3_app_prove rustcrypto_plonky3_app_verify
  run_wasi_process "$wasm" "$pdir/wasi-producer.stdout" "$pdir/wasi-producer.stderr" 900 \
    "--volume=$pdir/exchange-wasi:/exchange" \
    "--volume=$pdir/fixtures:/fixtures" \
    "--volume=$pdir/witnesses:/witnesses" \
    -- /exchange /fixtures /witnesses
  validate_log wasi plonky3-app plonky3_app_interop "$pdir/wasi-producer.stdout"
  seal_exchange wasi "$pdir/exchange-wasi" "${files[@]}"

  build_native "$pdir/native-verifier" plonky3-app-verify-only "$entry" "$driver" \
    "${extra[@]}"
  wasm="$(wasi_build "$pdir/wasi-verifier" plonky3-app-verify-only "$entry" "$driver" \
    "${extra[@]}")"
  check_wasi_symbols "$wasm" rustcrypto_plonky3_app_verify
  forbid_wasi_symbol "$wasm" rustcrypto_plonky3_app_prove

  echo "==> [plonky3-app] Native-produced proofs verified by WASI verify-only"
  check_exchange native "$pdir/exchange-native"
  run_wasi_process "$wasm" "$pdir/wasi-verifier.stdout" "$pdir/wasi-verifier.stderr" 600 \
    "--volume=$pdir/exchange-native:/exchange" \
    "--volume=$pdir/fixtures-public:/fixtures" \
    -- /exchange /fixtures
  validate_log wasi plonky3-app-verify-only plonky3_app_interop "$pdir/wasi-verifier.stdout"
  check_exchange native "$pdir/exchange-native"
  record_direction plonky3-app "native->wasi" 3

  echo "==> [plonky3-app] WASI-produced proofs verified by Native verify-only"
  check_exchange wasi "$pdir/exchange-wasi"
  run_native "$pdir/native-verifier" "$pdir/native-verifier.log" 600 \
    "$pdir/exchange-wasi" "$pdir/fixtures-public"
  validate_log native plonky3-app-verify-only plonky3_app_interop "$pdir/native-verifier.log"
  check_exchange wasi "$pdir/exchange-wasi"
  record_direction plonky3-app "wasi->native" 3
  require_directions plonky3-app 3 "native->wasi" "wasi->native"
  echo "PASS proof interop profile=plonky3-app cases=3 native->wasi=3 wasi->native=3"
}

run_halo2_kzg_migration_fri() {
  current_profile="plonky3-app"
  current_codec="RCP3PRF2/RCP3PUB2/profile-0x50330003-rev1/air-10-rev2"
  local pdir="$work/halo2-kzg-migration-fri"
  mkdir -p "$pdir/exchange-native" "$pdir/exchange-wasi"
  local driver="tests/interop/halo2_kzg_migration_fri_interop.nim"
  local entry="halo2_kzg_migration_fri_interop"
  local profile_label="plonky3-app"
  local files=(fri_v2.proof fri_v2.public fri_v2.metadata)
  local extra=(--path:examples/plonky3-external-air/nim)

  echo "==> [halo2-kzg-migration-fri] building native prover bundle"
  bash ci/build_plonky3_example_bundle.sh "$native_target" prover \
    >"$pdir/bundle-native-prover.log" 2>&1 || {
      cat "$pdir/bundle-native-prover.log" >&2
      fail "FRI native prover bundle build failed"
    }
  if [[ "$reuse_prepared" == "1" ]]; then
    echo "==> [halo2-kzg-migration-fri] reusing prepared WASI prover bundle"
    verify_prepared_bundle wasm32-wasip1 "$profile_label" "" any
  else
    echo "==> [halo2-kzg-migration-fri] building WASI prover bundle"
    bash ci/build_plonky3_example_bundle.sh wasm32-wasip1 prover \
      >"$pdir/bundle-wasi-prover.log" 2>&1 || {
        cat "$pdir/bundle-wasi-prover.log" >&2
        fail "FRI WASI prover bundle build failed"
      }
  fi

  build_native "$pdir/native-producer" "$profile_label" "$entry" "$driver" \
    "${extra[@]}" -d:rustcryptoInteropProducer
  run_native "$pdir/native-producer" "$pdir/native-producer.log" 900 \
    "$pdir/exchange-native"
  validate_log native "$profile_label" "$entry" "$pdir/native-producer.log"
  seal_exchange native "$pdir/exchange-native" "${files[@]}"

  local wasm
  wasm="$(wasi_build "$pdir/wasi-producer" "$profile_label" "$entry" "$driver" \
    "${extra[@]}" -d:rustcryptoInteropProducer)"
  check_wasi_symbols "$wasm" rustcrypto_plonky3_app_prove rustcrypto_plonky3_app_verify
  run_wasi_process "$wasm" "$pdir/wasi-producer.stdout" "$pdir/wasi-producer.stderr" 900 \
    "--volume=$pdir/exchange-wasi:/exchange" -- /exchange
  validate_log wasi "$profile_label" "$entry" "$pdir/wasi-producer.stdout"
  seal_exchange wasi "$pdir/exchange-wasi" "${files[@]}"

  build_native "$pdir/native-verifier" "$profile_label" "$entry" "$driver" \
    "${extra[@]}"
  wasm="$(wasi_build "$pdir/wasi-verifier" "$profile_label" "$entry" "$driver" \
    "${extra[@]}")"
  check_wasi_symbols "$wasm" rustcrypto_plonky3_app_verify

  echo "==> [halo2-kzg-migration-fri] Native-produced proofs verified by WASI"
  check_exchange native "$pdir/exchange-native"
  run_wasi_process "$wasm" "$pdir/wasi-verifier.stdout" "$pdir/wasi-verifier.stderr" 600 \
    "--volume=$pdir/exchange-native:/exchange" -- /exchange
  validate_log wasi "$profile_label" "$entry" "$pdir/wasi-verifier.stdout"
  check_exchange native "$pdir/exchange-native"
  record_direction halo2-kzg-migration-fri "native->wasi" 3

  echo "==> [halo2-kzg-migration-fri] WASI-produced proofs verified by Native"
  check_exchange wasi "$pdir/exchange-wasi"
  run_native "$pdir/native-verifier" "$pdir/native-verifier.log" 600 \
    "$pdir/exchange-wasi"
  validate_log native "$profile_label" "$entry" "$pdir/native-verifier.log"
  check_exchange wasi "$pdir/exchange-wasi"
  record_direction halo2-kzg-migration-fri "wasi->native" 3
  require_directions halo2-kzg-migration-fri 3 "native->wasi" "wasi->native"
  echo "PASS proof interop profile=halo2-kzg-migration-fri cases=3 native->wasi=3 wasi->native=3"
}

run_plonk_bn254_migration_fri() {
  current_profile="plonky3-app"
  current_codec="RCP3PRF2/RCP3PUB2/profile-0x50330003-rev1/air11-12-13"
  local pdir="$work/plonk-bn254-migration-fri"
  mkdir -p "$pdir/exchange-native" "$pdir/exchange-wasi"
  local driver="tests/interop/plonk_bn254_migration_fri_interop.nim"
  local entry="plonk_bn254_migration_fri_interop"
  local profile_label="plonky3-app"
  local files=(
    add.proof add.public mul_add.proof mul_add.public
    u128.proof u128.public metadata.txt
  )
  local extra=(--path:examples/plonky3-external-air/nim)

  echo "==> [plonk-bn254-migration-fri] building native prover and verify-only bundles"
  bash ci/build_plonky3_example_bundle.sh "$native_target" prover \
    >"$pdir/bundle-native-prover.log" 2>&1 || {
      cat "$pdir/bundle-native-prover.log" >&2
      fail "FRI native prover bundle build failed"
    }
  bash ci/build_plonky3_example_bundle.sh "$native_target" verify-only \
    >"$pdir/bundle-native-verify.log" 2>&1 || {
      cat "$pdir/bundle-native-verify.log" >&2
      fail "FRI native verify-only bundle build failed"
    }
  if [[ "$reuse_prepared" == "1" ]]; then
    echo "==> [plonk-bn254-migration-fri] reusing prepared WASI prover and verify-only bundles"
    verify_prepared_bundle wasm32-wasip1 "$profile_label" "" any
    verify_prepared_bundle wasm32-wasip1 plonky3-app-verify-only verify-only any
  else
    echo "==> [plonk-bn254-migration-fri] building WASI prover and verify-only bundles"
    bash ci/build_plonky3_example_bundle.sh wasm32-wasip1 prover \
      >"$pdir/bundle-wasi-prover.log" 2>&1 || {
        cat "$pdir/bundle-wasi-prover.log" >&2
        fail "FRI WASI prover bundle build failed"
      }
    bash ci/build_plonky3_example_bundle.sh wasm32-wasip1 verify-only \
      >"$pdir/bundle-wasi-verify.log" 2>&1 || {
        cat "$pdir/bundle-wasi-verify.log" >&2
        fail "FRI WASI verify-only bundle build failed"
      }
  fi

  build_native "$pdir/native-producer" "$profile_label" "$entry" "$driver" \
    "${extra[@]}" -d:rustcryptoInteropProducer
  run_native "$pdir/native-producer" "$pdir/native-producer.log" 900 \
    "$pdir/exchange-native"
  validate_log native "$profile_label" "$entry" "$pdir/native-producer.log"
  seal_exchange native "$pdir/exchange-native" "${files[@]}"

  local wasm
  wasm="$(wasi_build "$pdir/wasi-producer" "$profile_label" "$entry" "$driver" \
    "${extra[@]}" -d:rustcryptoInteropProducer)"
  check_wasi_symbols "$wasm" rustcrypto_plonky3_app_prove rustcrypto_plonky3_app_verify
  run_wasi_process "$wasm" "$pdir/wasi-producer.stdout" "$pdir/wasi-producer.stderr" 900 \
    "--volume=$pdir/exchange-wasi:/exchange" -- /exchange
  validate_log wasi "$profile_label" "$entry" "$pdir/wasi-producer.stdout"
  seal_exchange wasi "$pdir/exchange-wasi" "${files[@]}"

  build_native "$pdir/native-verifier" plonky3-app-verify-only "$entry" "$driver" \
    "${extra[@]}"
  wasm="$(wasi_build "$pdir/wasi-verifier" plonky3-app-verify-only "$entry" "$driver" \
    "${extra[@]}")"
  check_wasi_symbols "$wasm" rustcrypto_plonky3_app_verify
  forbid_wasi_symbol "$wasm" rustcrypto_plonky3_app_prove

  echo "==> [plonk-bn254-migration-fri] Native-produced proofs verified by WASI verify-only"
  check_exchange native "$pdir/exchange-native"
  run_wasi_process "$wasm" "$pdir/wasi-verifier.stdout" "$pdir/wasi-verifier.stderr" 600 \
    "--volume=$pdir/exchange-native:/exchange" -- /exchange
  validate_log wasi plonky3-app-verify-only "$entry" "$pdir/wasi-verifier.stdout"
  check_exchange native "$pdir/exchange-native"
  record_direction plonk-bn254-migration-fri "native->wasi" 9

  echo "==> [plonk-bn254-migration-fri] WASI-produced proofs verified by Native verify-only"
  check_exchange wasi "$pdir/exchange-wasi"
  run_native "$pdir/native-verifier" "$pdir/native-verifier.log" 600 \
    "$pdir/exchange-wasi"
  validate_log native plonky3-app-verify-only "$entry" "$pdir/native-verifier.log"
  check_exchange wasi "$pdir/exchange-wasi"
  record_direction plonk-bn254-migration-fri "wasi->native" 9
  require_directions plonk-bn254-migration-fri 9 "native->wasi" "wasi->native"
  echo "PASS proof interop profile=plonk-bn254-migration-fri cases=9 native->wasi=9 wasi->native=9 fresh_proofs_per_direction=3"
}

run_bulletproofs_r1cs() {
  current_profile="bulletproofs_r1cs"
  current_codec="BPR1C/BPR1P/rev2"
  local pdir="$work/bulletproofs-r1cs"
  mkdir -p "$pdir/exchange-native" "$pdir/exchange-wasi" \
    "$pdir/fixtures-producer" "$pdir/fixtures-public"
  local driver="tests/interop/bulletproofs_r1cs_interop.nim"
  local entry="bulletproofs_r1cs_interop"
  local files=(composite.proof range128.proof)

  local required_fixtures=(
    circuit.bin public.bin witness.bin context.bin native.bin
    range128.bin range128-public.bin range128-witness.bin
    range128-context.bin range128-native.bin
  )
  if [[ "$reuse_prepared" == "1" ]]; then
    local shared_fixtures="${RUSTCRYPTO_BULLETPROOFS_SHARED_FIXTURES:-}"
    [[ -n "$shared_fixtures" && -d "$shared_fixtures" ]] || \
      fail "RUSTCRYPTO_BULLETPROOFS_SHARED_FIXTURES is required for reuse mode"
    echo "==> [bulletproofs-r1cs] reusing shared fixtures"
    local fixture_name
    for fixture_name in "${required_fixtures[@]}"; do
      [[ -f "$shared_fixtures/$fixture_name" ]] || \
        fail "missing shared Bulletproofs fixture: $fixture_name"
      cp "$shared_fixtures/$fixture_name" "$pdir/fixtures-producer/$fixture_name"
    done
  else
    echo "==> [bulletproofs-r1cs] generating shared fixtures"
    local cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
    mkdir -p "$cargo_target_dir"
    (
      cd "$repo_root/rustcrypto-ffi"
      CARGO_TARGET_DIR="$cargo_target_dir" cargo build --locked --release \
        --features bulletproofs-r1cs-poc --lib --example bulletproofs_r1cs_interop
    ) >"$pdir/cargo-build.log" 2>&1 || { cat "$pdir/cargo-build.log" >&2; fail "Bulletproofs fixture build failed"; }
    local interop="$cargo_target_dir/release/examples/bulletproofs_r1cs_interop"
    [[ -x "$interop" ]] || fail "missing Bulletproofs fixture generator: $interop"
    "$interop" fixture "$pdir/fixtures-producer" >"$pdir/fixtures.log" 2>&1 || \
      { cat "$pdir/fixtures.log" >&2; fail "Bulletproofs fixture generation failed"; }
  fi
  local required nonempty
  for required in "${required_fixtures[@]}"; do
    [[ -f "$pdir/fixtures-producer/$required" ]] || \
      fail "missing Bulletproofs fixture: $required"
  done
  for nonempty in circuit.bin public.bin witness.bin context.bin native.bin \
      range128.bin range128-witness.bin range128-context.bin \
      range128-native.bin; do
    [[ -s "$pdir/fixtures-producer/$nonempty" ]] || \
      fail "empty Bulletproofs fixture: $nonempty"
  done
  # range128 has zero public inputs, so its canonical public fixture is empty.
  for public_file in circuit.bin public.bin context.bin range128.bin \
      range128-public.bin range128-context.bin; do
    cp "$pdir/fixtures-producer/$public_file" "$pdir/fixtures-public/$public_file"
  done

  echo "==> [bulletproofs-r1cs] building source archives"
  prepare_native_bundle bulletproofs_r1cs full,bulletproofs-r1cs-poc any
  if [[ "$reuse_prepared" == "1" ]]; then
    verify_prepared_bundle wasm32-wasip1 bulletproofs_r1cs \
      full,bulletproofs-r1cs-poc any
  else
    bash ci/build_test_archives.sh --target wasm32-wasip1 \
      --features full,bulletproofs-r1cs-poc --profile-label bulletproofs_r1cs --policy any \
      >"$pdir/archive-wasi.log" 2>&1 || { cat "$pdir/archive-wasi.log" >&2; fail "bulletproofs WASI archive build failed"; }
  fi

  build_native "$pdir/native-producer" bulletproofs_r1cs "$entry" "$driver" \
    -d:rustcryptoBulletproofsR1csPoc -d:rustcryptoInteropProducer
  run_native "$pdir/native-producer" "$pdir/native-producer.log" 600 \
    "$pdir/exchange-native" "$pdir/fixtures-producer"
  validate_log native bulletproofs_r1cs bulletproofs_r1cs_interop "$pdir/native-producer.log"
  seal_exchange native "$pdir/exchange-native" "${files[@]}"

  local wasm
  wasm="$(wasi_build "$pdir/wasi-producer" bulletproofs_r1cs "$entry" "$driver" \
    -d:rustcryptoBulletproofsR1csPoc -d:rustcryptoInteropProducer)"
  check_wasi_symbols "$wasm" rustcrypto_bulletproofs_r1cs_prove rustcrypto_bulletproofs_r1cs_verify
  run_wasi_process "$wasm" "$pdir/wasi-producer.stdout" "$pdir/wasi-producer.stderr" 600 \
    "--volume=$pdir/exchange-wasi:/exchange" \
    "--volume=$pdir/fixtures-producer:/fixtures" \
    -- /exchange /fixtures
  validate_log wasi bulletproofs_r1cs bulletproofs_r1cs_interop "$pdir/wasi-producer.stdout"
  seal_exchange wasi "$pdir/exchange-wasi" "${files[@]}"

  build_native "$pdir/native-verifier" bulletproofs_r1cs "$entry" "$driver" \
    -d:rustcryptoBulletproofsR1csPoc
  wasm="$(wasi_build "$pdir/wasi-verifier" bulletproofs_r1cs "$entry" "$driver" \
    -d:rustcryptoBulletproofsR1csPoc)"
  check_wasi_symbols "$wasm" rustcrypto_bulletproofs_r1cs_verify

  echo "==> [bulletproofs-r1cs] Native-produced proofs verified by WASI"
  check_exchange native "$pdir/exchange-native"
  run_wasi_process "$wasm" "$pdir/wasi-verifier.stdout" "$pdir/wasi-verifier.stderr" 600 \
    "--volume=$pdir/exchange-native:/exchange" \
    "--volume=$pdir/fixtures-public:/fixtures" \
    -- /exchange /fixtures
  validate_log wasi bulletproofs_r1cs bulletproofs_r1cs_interop "$pdir/wasi-verifier.stdout"
  check_exchange native "$pdir/exchange-native"
  record_direction bulletproofs-r1cs "native->wasi" 2

  echo "==> [bulletproofs-r1cs] WASI-produced proofs verified by Native"
  check_exchange wasi "$pdir/exchange-wasi"
  run_native "$pdir/native-verifier" "$pdir/native-verifier.log" 600 \
    "$pdir/exchange-wasi" "$pdir/fixtures-public"
  validate_log native bulletproofs_r1cs bulletproofs_r1cs_interop "$pdir/native-verifier.log"
  check_exchange wasi "$pdir/exchange-wasi"
  record_direction bulletproofs-r1cs "wasi->native" 2
  require_directions bulletproofs-r1cs 2 "native->wasi" "wasi->native"
  echo "PASS proof interop profile=bulletproofs-r1cs cases=2 native->wasi=2 wasi->native=2"
}

run_groth16_bn254() {
  current_profile="legacy"
  current_codec="RCCG16V1/BN254"
  local pdir="$work/groth16-bn254"
  mkdir -p "$pdir/exchange-native"
  local driver="tests/interop/groth16_bn254_interop.nim"
  local entry="groth16_bn254_interop"
  local files=(
    square.vk square.proof square.public
    poseidon.vk poseidon.proof poseidon.public
  )

  echo "==> [groth16-bn254] building source archives"
  prepare_native_bundle legacy full,bn254-legacy legacy
  if [[ "$reuse_prepared" == "1" ]]; then
    verify_prepared_bundle wasm32-wasip1 legacy full,bn254-legacy legacy
  else
    bash ci/build_test_archives.sh --target wasm32-wasip1 \
      --features full,bn254-legacy --profile-label legacy --policy legacy \
      >"$pdir/archive-wasi.log" 2>&1 || { cat "$pdir/archive-wasi.log" >&2; fail "BN254 legacy WASI archive build failed"; }
  fi

  build_native "$pdir/native-producer" legacy "$entry" "$driver" \
    -d:rustcryptoBn254Legacy -d:rustcryptoInteropProducer
  run_native "$pdir/native-producer" "$pdir/native-producer.log" 600 \
    "$pdir/exchange-native"
  validate_log native legacy groth16_bn254_interop "$pdir/native-producer.log"
  seal_exchange native "$pdir/exchange-native" "${files[@]}"

  local wasm
  wasm="$(wasi_build "$pdir/wasi-verifier" legacy "$entry" "$driver" \
    -d:rustcryptoBn254Legacy)"
  check_wasi_symbols "$wasm" rustcrypto_groth16_bn254_verify
  echo "==> [groth16-bn254] Native-produced proofs verified by WASI (WASI producer unsupported)"
  check_exchange native "$pdir/exchange-native"
  run_wasi_process "$wasm" "$pdir/wasi-verifier.stdout" "$pdir/wasi-verifier.stderr" 600 \
    "--volume=$pdir/exchange-native:/exchange" -- /exchange
  validate_log wasi legacy groth16_bn254_interop "$pdir/wasi-verifier.stdout"
  check_exchange native "$pdir/exchange-native"
  record_direction groth16-bn254 "native->wasi" 2
  require_directions groth16-bn254 2 "native->wasi"
  echo "PASS proof interop profile=groth16-bn254 cases=2 native->wasi=2 wasi->native=unsupported"
}

run_halo2_ipa() {
  current_profile="legacy"
  current_codec="RCH2IPVK/RCH2IPPF/RCH2IPIN/v1"
  local pdir="$work/halo2-ipa"
  mkdir -p "$pdir/exchange-native" "$pdir/exchange-wasi"
  local driver="tests/interop/halo2_ipa_interop.nim"
  local entry="halo2_ipa_interop"
  local files=(
    cubic.vk cubic.proof cubic.instances
    poseidon2.vk poseidon2.proof poseidon2.instances
  )

  echo "==> [halo2-ipa] building source archives"
  prepare_native_bundle legacy full,bn254-legacy legacy
  if [[ "$reuse_prepared" == "1" ]]; then
    verify_prepared_bundle wasm32-wasip1 legacy full,bn254-legacy legacy
  else
    bash ci/build_test_archives.sh --target wasm32-wasip1 \
      --features full,bn254-legacy --profile-label legacy --policy legacy \
      >"$pdir/archive-wasi.log" 2>&1 || { cat "$pdir/archive-wasi.log" >&2; fail "Halo2 IPA WASI archive build failed"; }
  fi

  build_native "$pdir/native-producer" legacy "$entry" "$driver" \
    -d:rustcryptoBn254Legacy -d:rustcryptoInteropProducer
  run_native "$pdir/native-producer" "$pdir/native-producer.log" 600 \
    "$pdir/exchange-native"
  validate_log native legacy halo2_ipa_interop "$pdir/native-producer.log"
  seal_exchange native "$pdir/exchange-native" "${files[@]}"

  local wasm
  wasm="$(wasi_build "$pdir/wasi-producer" legacy "$entry" "$driver" \
    -d:rustcryptoBn254Legacy -d:rustcryptoInteropProducer)"
  check_wasi_symbols "$wasm" rustcrypto_halo2_ipa_bn254_prove rustcrypto_halo2_ipa_bn254_verify
  run_wasi_process "$wasm" "$pdir/wasi-producer.stdout" "$pdir/wasi-producer.stderr" 900 \
    "--volume=$pdir/exchange-wasi:/exchange" -- /exchange
  validate_log wasi legacy halo2_ipa_interop "$pdir/wasi-producer.stdout"
  seal_exchange wasi "$pdir/exchange-wasi" "${files[@]}"

  build_native "$pdir/native-verifier" legacy "$entry" "$driver" \
    -d:rustcryptoBn254Legacy
  wasm="$(wasi_build "$pdir/wasi-verifier" legacy "$entry" "$driver" \
    -d:rustcryptoBn254Legacy)"
  check_wasi_symbols "$wasm" rustcrypto_halo2_ipa_bn254_verify

  echo "==> [halo2-ipa] Native-produced proofs verified by WASI"
  check_exchange native "$pdir/exchange-native"
  run_wasi_process "$wasm" "$pdir/wasi-verifier.stdout" "$pdir/wasi-verifier.stderr" 600 \
    "--volume=$pdir/exchange-native:/exchange" -- /exchange
  validate_log wasi legacy halo2_ipa_interop "$pdir/wasi-verifier.stdout"
  check_exchange native "$pdir/exchange-native"
  record_direction halo2-ipa "native->wasi" 2

  echo "==> [halo2-ipa] WASI-produced proofs verified by Native"
  check_exchange wasi "$pdir/exchange-wasi"
  run_native "$pdir/native-verifier" "$pdir/native-verifier.log" 600 \
    "$pdir/exchange-wasi"
  validate_log native legacy halo2_ipa_interop "$pdir/native-verifier.log"
  check_exchange wasi "$pdir/exchange-wasi"
  record_direction halo2-ipa "wasi->native" 2
  require_directions halo2-ipa 2 "native->wasi" "wasi->native"
  echo "PASS proof interop profile=halo2-ipa cases=2 native->wasi=2 wasi->native=2"
}

if [[ "$profile" == "all" ]]; then
  echo "==> [bls-prover] existing Groth16/BLS12-381 exchange"
  PROOF_INTEROP_EMBEDDED=1 bash "$repo_root/ci/test_groth16_bls12381_interop.sh"
  run_zakura
  run_plonky3_app
  run_bulletproofs_r1cs
  run_groth16_bn254
  run_halo2_ipa
  run_plonk_bn254_migration_fri
  [[ -s "$direction_ledger" ]] || fail "no interop directions were recorded"
  test_artifact_set_phase summary || fail "failed to set artifact phase"
  # Generic direction ledger covers the dispatched profiles; the nested BLS
  # exchange verified above contributes 8 more cases (4 per direction).
  TEST_ARTIFACT_TESTS_EXECUTED="$(( $(awk -F'\t' '{sum += $3} END {print sum + 0}' "$direction_ledger") + 8 ))"
  TEST_ARTIFACT_TESTS_FAILED=0
  TEST_ARTIFACT_EXECUTED="$TEST_ARTIFACT_TESTS_EXECUTED"
  TEST_ARTIFACT_FAILURES=0
  TEST_ARTIFACT_UNEXECUTED=0
  TEST_ARTIFACT_RUN_EXIT=0
  prepare_artifact_log
  test_artifact_set_phase complete || fail "failed to set artifact phase"
  echo "PASS proof interop profile=all implemented=7/7 directions=$(wc -l < "$direction_ledger" | tr -d ' ')"
  exit 0
fi

case "$profile" in
  zakura) run_zakura ;;
  plonky3-app) run_plonky3_app ;;
  bulletproofs-r1cs) run_bulletproofs_r1cs ;;
  groth16-bn254) run_groth16_bn254 ;;
  halo2-ipa) run_halo2_ipa ;;
  halo2-kzg-migration-fri) run_halo2_kzg_migration_fri ;;
  plonk-bn254-migration-fri) run_plonk_bn254_migration_fri ;;
esac

test_artifact_set_phase summary || fail "failed to set artifact phase"
TEST_ARTIFACT_TESTS_EXECUTED="$(awk -F'\t' '{sum += $3} END {print sum + 0}' "$direction_ledger")"
TEST_ARTIFACT_TESTS_FAILED=0
TEST_ARTIFACT_EXECUTED="$TEST_ARTIFACT_TESTS_EXECUTED"
TEST_ARTIFACT_FAILURES=0
TEST_ARTIFACT_UNEXECUTED=0
TEST_ARTIFACT_RUN_EXIT=0
prepare_artifact_log
test_artifact_set_phase complete || fail "failed to set artifact phase"
