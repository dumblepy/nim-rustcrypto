#!/usr/bin/env bash
# S2 full functional suites and proof interop (all required profiles).
# Shared by pull-request and release CI; no alternative or optional runtime.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

echo '==> Validate and run shared Nim suite on Wasmer (algorithm)'
bash ci/test_wasi.sh --suite algorithm

echo '==> Validate and run root module suite on Wasmer (roots)'
bash ci/test_wasi.sh --suite roots --no-prepare-archives

echo '==> Run opt-in BN254 field-only WASI suite'
bash ci/test_wasi.sh --source tests/wasi/bn254_field_suite.nim \
  --features full,bn254-field-only --profile-label field-only \
  --policy field-only --nim-define rustcryptoBn254FieldOnly

echo '==> Run opt-in Groth16/BLS12-381 verifier WASI suite'
bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_suite.nim \
  --features full,groth16-bls12381 --profile-label bls-verifier \
  --policy any

echo '==> Run opt-in BN254 legacy WASI suite'
bash ci/test_wasi.sh --source tests/wasi/bn254_legacy_suite.nim \
  --features full,bn254-legacy --profile-label legacy \
  --policy legacy --nim-define rustcryptoBn254Legacy

echo '==> Run opt-in Zakura WASI suite'
bash ci/test_wasi.sh --source tests/wasi/zakura_suite.nim \
  --features full,zakura --profile-label zakura \
  --policy any --nim-define rustcryptoZakura

echo '==> Run opt-in Groth16/BLS12-381 prover WASI suite'
bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_prover_suite.nim \
  --features full,groth16-bls12381-prover --profile-label bls-prover \
  --policy any --timeout 600

echo '==> Run Native/WASI proof interop exchange (all implemented profiles)'
bash ci/test_proof_interop.sh --profile all

echo '==> Run opt-in Plonky3 application WASI gate'
bash ci/test_plonky3_app_wasi.sh

echo '==> Run opt-in Bulletproofs R1CS WASI gate'
bash ci/test_bulletproofs_wasi.sh
