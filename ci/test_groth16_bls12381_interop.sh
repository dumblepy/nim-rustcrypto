#!/usr/bin/env bash
# Real Native -> WASI and WASI -> Native proof exchange; never run a Bare wasm.
set -euo pipefail
umask 077
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *) echo "unsupported native target" >&2; exit 1 ;;
esac
source "$repo_root/ci/lib/test_toolchain.sh"
test_toolchain_validate nim
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/native" "$work/wasi"
driver=tests/interop/groth16_bls12381_interop.nim

build_native() {
  local profile="$1" features="$2" output="$3"
  shift 3
  bash ci/build_test_archives.sh --target "$native_target" \
    --features "$features" --profile-label "$profile" --policy any
  nim c -d:release "--nimcache:$work/cache-$profile" --path:src \
    "-d:rustCryptoProfile=$profile" "-o:$work/$output" "$@" "$driver"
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
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -- *.vk *.proof *.public origin.txt > sha256.txt
    else
      shasum -a 256 -- *.vk *.proof *.public origin.txt > sha256.txt
    fi
  )
}

check_exchange() {
  local origin="$1" dir="$2"
  (
    cd "$dir"
    [[ "$(cat origin.txt)" == "$origin" ]]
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
"$work/native-producer" "$work/native" 2>&1 | tee "$work/native-producer.log"
python3 ci/validate_test_cases.py --target native --profile bls-prover \
  --entry groth16_bls12381_interop --log "$work/native-producer.log"
seal_exchange native "$work/native"

echo "==> WASI producer"
WASI_PREOPEN="$work/wasi:/exchange" bash ci/test_wasi.sh --source "$driver" \
  --features full,groth16-bls12381-prover --profile-label bls-prover \
  --policy any --nim-define rustcryptoInteropProducer --app-arg /exchange \
  --require-symbol rustcrypto_groth16_bls12381_prove \
  --require-symbol rustcrypto_groth16_bls12381_prepared_prove \
  --require-symbol rustcrypto_groth16_bls12381_verify --timeout 600
seal_exchange wasi "$work/wasi"

echo "==> Native-produced proofs verified by WASI verifier-only"
check_exchange native "$work/native"
WASI_PREOPEN="$work/native:/exchange" bash ci/test_wasi.sh --source "$driver" \
  --features full,groth16-bls12381 --profile-label bls-verifier \
  --policy any --app-arg /exchange \
  --require-symbol rustcrypto_groth16_bls12381_verify --timeout 600
check_exchange native "$work/native"

echo "==> WASI-produced proofs verified by Native verifier-only"
check_exchange wasi "$work/wasi"
build_native bls-verifier full,groth16-bls12381 native-verifier
"$work/native-verifier" "$work/wasi" 2>&1 | tee "$work/native-verifier.log"
python3 ci/validate_test_cases.py --target native --profile bls-verifier \
  --entry groth16_bls12381_interop --log "$work/native-verifier.log"
check_exchange wasi "$work/wasi"
echo "PASS Groth16/BLS12-381 Native <-> WASI proof exchange (4 cases each direction)"
