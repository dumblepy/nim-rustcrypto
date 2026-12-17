#!/usr/bin/env bash
# Real Native -> WASI and WASI -> Native proof exchange; never run a Bare wasm.
set -euo pipefail
umask 077
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
reuse_prepared="${PROOF_INTEROP_REUSE_PREPARED:-0}"
case "$reuse_prepared" in
  0|1) ;;
  *) echo "test_groth16_bls12381_interop: PROOF_INTEROP_REUSE_PREPARED must be 0 or 1" >&2; exit 1 ;;
esac
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *) echo "unsupported native target" >&2; exit 1 ;;
esac
prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
if [[ "$reuse_prepared" == "1" ]]; then
  export PROOF_INTEROP_REUSE_PREPARED=1
  export RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1
  [[ -f "$prepared_helper" ]] || {
    echo "test_groth16_bls12381_interop: missing prepared bundle helper: $prepared_helper" >&2
    exit 1
  }
fi
source "$repo_root/ci/lib/test_toolchain.sh"
source "$repo_root/ci/lib/test_artifacts.sh"
if [[ "${PROOF_INTEROP_EMBEDDED:-0}" == "1" ]]; then
  TEST_ARTIFACT_ROOT=""
else
  TEST_ARTIFACT_ROOT="${PROOF_INTEROP_ARTIFACT_DIR:-}"
fi
TEST_ARTIFACT_TARGET="native+wasi"
TEST_ARTIFACT_PROFILE="bls-prover"
TEST_ARTIFACT_ENTRYPOINT="groth16_bls12381_interop"
TEST_ARTIFACT_SUITE="groth16_bls12381_interop"
TEST_ARTIFACT_SOURCE="tests/interop/groth16_bls12381_interop.nim"
TEST_ARTIFACT_SOURCE_REVISION="${GITHUB_SHA:-}"
TEST_ARTIFACT_WORK_DIR=""
TEST_ARTIFACT_PHASE="toolchain"
TEST_ARTIFACT_FAILURE_REASON="none"
work=""
cleanup_bls() {
  local status=0
  if [[ -n "$work" && -d "$work" ]]; then
    if ! rm -rf -- "$work"; then
      status=1
    fi
  fi
  if ! shared_archive_lock_release; then
    status=1
  fi
  return "$status"
}
test_artifact_install_exit_trap cleanup_bls || {
  echo "test_groth16_bls12381_interop: ERROR: failed to install artifact EXIT trap" >&2
  exit 1
}
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "test_groth16_bls12381_interop: ERROR: failed to acquire shared archive lock" >&2
  exit 1
fi
test_toolchain_validate nim
work="$(mktemp -d)"
TEST_ARTIFACT_WORK_DIR="$work"
test_artifact_set_phase toolchain || {
  echo "test_groth16_bls12381_interop: ERROR: failed to set artifact phase" >&2
  exit 1
}
test_artifact_add_file "native-producer.log" "$work/native-producer.log" || exit 1
test_artifact_add_file "native-verifier.log" "$work/native-verifier.log" || exit 1
mkdir "$work/native" "$work/wasi"
driver=tests/interop/groth16_bls12381_interop.nim

verify_prepared_bundle() {
  local target="$1" profile_label="$2" features="$3" policy="$4"
  python3 "$prepared_helper" verify \
    --repo-root "$repo_root" --resolve-bundle \
    --target "$target" --profile release --profile-label "$profile_label" \
    --features "$features" --policy "$policy"
}

build_native() {
  local profile="$1" features="$2" output="$3"
  shift 3
  test_artifact_set_phase archive || exit 1
  bash ci/build_test_archives.sh --target "$native_target" \
    --features "$features" --profile-label "$profile" --policy any
  if [[ "$reuse_prepared" == "1" ]]; then
    verify_prepared_bundle "$native_target" "$profile" "$features" any
  fi
  test_artifact_set_phase compile || exit 1
  nim c -d:release "--nimcache:$work/cache-$profile" --path:src \
    "-d:rustCryptoProfile=$profile" "-d:rustcryptoTestProfile=$profile" \
    -d:rustcryptoTestEntrypoint=groth16_bls12381_interop \
    "-o:$work/$output" "$@" "$driver"
}

# Write hashes only for public exchange data; never store or copy witnesses/PK.
seal_exchange() {
  local origin="$1" dir="$2" name extension
  (
    cd "$dir"
    for name in square poseidon merkle32 prf; do
      for extension in vk proof public; do
        [[ -s "$name.$extension" ]] || exit 1
      done
    done
    [[ "$(find . -maxdepth 1 -type f | wc -l | tr -d ' ')" == 12 ]]
    printf '%s\n' "$origin" > origin.txt
    cat > sidecar.txt <<EOF
schema_version=1
origin=$origin
profile=groth16-bls12381
producer_profile=bls-prover
codec=RCCIRB2/RCG16B2/profile-2-rev2
files=12
EOF
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -- *.vk *.proof *.public origin.txt sidecar.txt > sha256.txt
    else
      shasum -a 256 -- *.vk *.proof *.public origin.txt sidecar.txt > sha256.txt
    fi
  )
}

check_exchange() {
  local origin="$1" dir="$2"
  (
    cd "$dir"
    [[ "$(cat origin.txt)" == "$origin" ]]
    grep -Fxq "origin=$origin" sidecar.txt
    grep -Fxq "profile=groth16-bls12381" sidecar.txt
    grep -Fxq "codec=RCCIRB2/RCG16B2/profile-2-rev2" sidecar.txt
    [[ "$(find . -maxdepth 1 -type f | wc -l | tr -d ' ')" == 15 ]]
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c sha256.txt
    else
      shasum -a 256 -c sha256.txt
    fi
  )
}

echo "==> Native producer"
build_native bls-prover full,groth16-bls12381-prover native-producer \
  -d:rustcryptoInteropProducer
test_artifact_set_phase run || exit 1
"$work/native-producer" "$work/native" 2>&1 | tee "$work/native-producer.log"
python3 ci/validate_test_cases.py --target native --profile bls-prover \
  --entry groth16_bls12381_interop --log "$work/native-producer.log"
seal_exchange native "$work/native"

echo "==> WASI producer"
wasi_reuse_args=()
if [[ "$reuse_prepared" == "1" ]]; then
  verify_prepared_bundle wasm32-wasip1 bls-prover \
    full,groth16-bls12381-prover any
  wasi_reuse_args=(--no-prepare-archives --require-prepared-identity)
fi
WASI_PREOPEN="$work/wasi:/exchange" bash ci/test_wasi.sh --source "$driver" \
  --features full,groth16-bls12381-prover --profile-label bls-prover \
  --policy any --nim-define rustcryptoInteropProducer --app-arg /exchange \
  --require-symbol rustcrypto_groth16_bls12381_prove \
  --require-symbol rustcrypto_groth16_bls12381_prepared_prove \
  --require-symbol rustcrypto_groth16_bls12381_verify --timeout 600 \
  ${wasi_reuse_args[@]+"${wasi_reuse_args[@]}"}
seal_exchange wasi "$work/wasi"

echo "==> Native-produced proofs verified by WASI verifier-only"
check_exchange native "$work/native"
wasi_verify_reuse_args=()
if [[ "$reuse_prepared" == "1" ]]; then
  verify_prepared_bundle wasm32-wasip1 bls-verifier \
    full,groth16-bls12381 any
  wasi_verify_reuse_args=(--no-prepare-archives --require-prepared-identity)
fi
WASI_PREOPEN="$work/native:/exchange" bash ci/test_wasi.sh --source "$driver" \
  --features full,groth16-bls12381 --profile-label bls-verifier \
  --policy any --app-arg /exchange \
  --require-symbol rustcrypto_groth16_bls12381_verify --timeout 600 \
  ${wasi_verify_reuse_args[@]+"${wasi_verify_reuse_args[@]}"}
check_exchange native "$work/native"
printf 'direction=native->wasi\ncases=4\n' > "$work/direction-native-to-wasi.txt"
test_artifact_set_phase summary || exit 1

echo "==> WASI-produced proofs verified by Native verifier-only"
check_exchange wasi "$work/wasi"
build_native bls-verifier full,groth16-bls12381 native-verifier
test_artifact_set_phase run || exit 1
"$work/native-verifier" "$work/wasi" 2>&1 | tee "$work/native-verifier.log"
python3 ci/validate_test_cases.py --target native --profile bls-verifier \
  --entry groth16_bls12381_interop --log "$work/native-verifier.log"
check_exchange wasi "$work/wasi"
printf 'direction=wasi->native\ncases=4\n' > "$work/direction-wasi-to-native.txt"
grep -Fqx 'cases=4' "$work/direction-native-to-wasi.txt"
grep -Fqx 'cases=4' "$work/direction-wasi-to-native.txt"
TEST_ARTIFACT_TESTS_EXECUTED=8
TEST_ARTIFACT_TESTS_FAILED=0
TEST_ARTIFACT_EXECUTED=8
TEST_ARTIFACT_FAILURES=0
TEST_ARTIFACT_UNEXECUTED=0
TEST_ARTIFACT_RUN_EXIT=0
test_artifact_set_phase complete || exit 1
echo "PASS Groth16/BLS12-381 Native <-> WASI proof exchange (4 cases each direction)"
