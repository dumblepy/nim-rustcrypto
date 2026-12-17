#!/usr/bin/env bash
# S3 full Bare Wasm build/link/report and archive coverage (no execution).
# Shared by pull-request and release CI; no alternative or optional runtime.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
cd "$repo_root"

cleanup_bare_profiles() {
  local status=$?
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup_bare_profiles EXIT
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "build_bare_wasm_profiles: ERROR: failed to acquire shared archive lock" >&2
  exit 1
fi

echo '==> Build wasm32-unknown-unknown per-algorithm archives'
bash ci/build_test_archives.sh --target wasm32-unknown-unknown --profile release --policy standard

echo '==> Run S3 Bare Wasm gate (ci/build_wasm.sh)'
bash ci/build_wasm.sh --out-dir build/wasm/wasm32-unknown-unknown/release

echo '==> Verify Wasm imports, exports and report'
set -euo pipefail
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/release/report.json \
  --target wasm32-unknown-unknown --profile release \
  --export nim_probe_sha256 --export nim_probe_ed25519 --export nim_probe_bls \
  --require-symbol rustcrypto_sha256 \
  --require-symbol rustcrypto_ed25519_public_key_from_secret_key \
  --require-symbol rustcrypto_ed25519_sign \
  --require-symbol rustcrypto_ed25519_verify \
  --require-symbol rustcrypto_bls12_381_g1_generator

echo '==> Build Plonky3 application bundles (prover + verify-only)'
set -euo pipefail
bash ci/build_plonky3_application_bundle.sh wasm32-unknown-unknown prover
bash ci/build_plonky3_application_bundle.sh wasm32-unknown-unknown verify-only

echo '==> Run S3 Plonky3 application prover link gate'
bash ci/build_wasm.sh --profile plonky3-app \
  --out-dir build/wasm/wasm32-unknown-unknown/plonky3-app \
  --probe ci/wasm/plonky3_app_probe.nim --export nim_probe_plonky3_app \
  --require-archive-id plonky3_app --require-archive-id common \
  --require-symbol rustcrypto_plonky3_app_profile_id \
  --require-symbol rustcrypto_plonky3_app_profile_revision \
  --require-symbol rustcrypto_plonky3_app_header_len \
  --require-symbol rustcrypto_plonky3_app_digest_len \
  --require-symbol rustcrypto_plonky3_app_max_proof_len

echo '==> Verify Plonky3 application prover S3 report'
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/plonky3-app/report.json \
  --target wasm32-unknown-unknown --profile plonky3-app \
  --export nim_probe_plonky3_app \
  --require-symbol rustcrypto_plonky3_app_profile_id \
  --require-symbol rustcrypto_plonky3_app_profile_revision \
  --require-symbol rustcrypto_plonky3_app_header_len \
  --require-symbol rustcrypto_plonky3_app_digest_len \
  --require-symbol rustcrypto_plonky3_app_max_proof_len

echo '==> Run S3 Plonky3 application verify-only link gate'
bash ci/build_wasm.sh --profile plonky3-app-verify-only \
  --out-dir build/wasm/wasm32-unknown-unknown/plonky3-app-verify-only \
  --probe ci/wasm/plonky3_app_probe.nim --export nim_probe_plonky3_app \
  --require-archive-id plonky3_app --require-archive-id common \
  --require-symbol rustcrypto_plonky3_app_profile_id \
  --require-symbol rustcrypto_plonky3_app_profile_revision \
  --require-symbol rustcrypto_plonky3_app_header_len \
  --require-symbol rustcrypto_plonky3_app_digest_len \
  --require-symbol rustcrypto_plonky3_app_max_proof_len

echo '==> Verify Plonky3 application verify-only S3 report'
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/plonky3-app-verify-only/report.json \
  --target wasm32-unknown-unknown --profile plonky3-app-verify-only \
  --export nim_probe_plonky3_app \
  --require-symbol rustcrypto_plonky3_app_profile_id \
  --require-symbol rustcrypto_plonky3_app_profile_revision \
  --require-symbol rustcrypto_plonky3_app_header_len \
  --require-symbol rustcrypto_plonky3_app_digest_len \
  --require-symbol rustcrypto_plonky3_app_max_proof_len

echo '==> Build Bulletproofs R1CS wasm32-unknown-unknown bundle'
bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
  --features full,bulletproofs-r1cs-poc --profile-label bulletproofs_r1cs \
  --policy any

echo '==> Run S3 Bulletproofs R1CS link gate'
bash ci/build_wasm.sh --profile bulletproofs_r1cs \
  --out-dir build/wasm/wasm32-unknown-unknown/bulletproofs_r1cs \
  --probe ci/wasm/bulletproofs_probe.nim \
  --nim-define rustcryptoBulletproofsR1csPoc \
  --export nim_probe_bulletproofs \
  --require-archive-id bulletproofs_r1cs --require-archive-id common \
  --require-symbol rustcrypto_bulletproofs_r1cs_validate

echo '==> Verify Bulletproofs R1CS S3 report'
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/bulletproofs_r1cs/report.json \
  --target wasm32-unknown-unknown --profile bulletproofs_r1cs \
  --export nim_probe_bulletproofs \
  --require-symbol rustcrypto_bulletproofs_r1cs_validate

echo '==> Build BN254 legacy wasm32-unknown-unknown bundle'
bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
  --features full,bn254-legacy --profile-label legacy --policy legacy

echo '==> Run S3 BN254 legacy link gate'
bash ci/build_wasm.sh --profile legacy \
  --out-dir build/wasm/wasm32-unknown-unknown/legacy \
  --probe ci/wasm/bn254_legacy_probe.nim \
  --nim-define rustcryptoBn254Legacy \
  --export nim_probe_bn254_legacy \
  --require-archive-id bn254 --require-archive-id bn254_field \
  --require-archive-id halo2_kzg --require-archive-id common \
  --require-symbol rustcrypto_bn254_g1_validate \
  --require-symbol rustcrypto_halo2_kzg_bn254_verify \
  --require-symbol rustcrypto_halo2_kzg_bn254_params_validate \
  --require-symbol rustcrypto_halo2_kzg_bn254_vk_validate \
  --require-symbol rustcrypto_halo2_kzg_bn254_instances_validate

echo '==> Verify BN254 legacy S3 report'
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/legacy/report.json \
  --target wasm32-unknown-unknown --profile legacy \
  --export nim_probe_bn254_legacy \
  --require-symbol rustcrypto_bn254_g1_validate \
  --require-symbol rustcrypto_halo2_kzg_bn254_verify \
  --require-symbol rustcrypto_halo2_kzg_bn254_params_validate \
  --require-symbol rustcrypto_halo2_kzg_bn254_vk_validate \
  --require-symbol rustcrypto_halo2_kzg_bn254_instances_validate

echo '==> Build BN254 field-only wasm32-unknown-unknown bundle'
bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
  --features full,bn254-field-only --profile-label field-only \
  --policy field-only

echo '==> Run S3 BN254 field-only link gate'
bash ci/build_wasm.sh --profile field-only \
  --out-dir build/wasm/wasm32-unknown-unknown/bn254-field-only \
  --probe ci/wasm/bn254_field_probe.nim \
  --nim-define rustcryptoBn254FieldOnly \
  --export nim_probe_bn254_field \
  --require-archive-id bn254_field --require-archive-id common \
  --require-symbol rustcrypto_bn254_field_fr_validate \
  --require-symbol rustcrypto_bn254_field_codec_version

echo '==> Verify BN254 field-only S3 report'
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/bn254-field-only/report.json \
  --target wasm32-unknown-unknown --profile field-only \
  --export nim_probe_bn254_field \
  --require-symbol rustcrypto_bn254_field_fr_validate \
  --require-symbol rustcrypto_bn254_field_codec_version

echo '==> Build Groth16/BLS12-381 verifier wasm32-unknown-unknown bundle'
bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
  --features full,groth16-bls12381 --profile-label bls-verifier \
  --policy any

echo '==> Run S3 Groth16/BLS12-381 verifier link gate'
bash ci/build_wasm.sh --profile bls-verifier \
  --out-dir build/wasm/wasm32-unknown-unknown/bls-verifier \
  --probe ci/wasm/groth16_bls12381_verifier_probe.nim \
  --export nim_probe_groth16_bls12381_verifier \
  --require-archive-id groth16_bls12381 --require-archive-id common \
  --require-symbol rustcrypto_groth16_bls12381_verify \
  --require-symbol rustcrypto_groth16_bls12381_vk_validate \
  --require-symbol rustcrypto_groth16_bls12381_proof_validate \
  --require-symbol rustcrypto_groth16_bls12381_vk_digest \
  --require-symbol rustcrypto_groth16_bls12381_codec_version \
  --forbid-symbol-file ci/wasm/verify_only_forbidden_symbols.txt

echo '==> Verify Groth16/BLS12-381 verifier S3 report'
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/bls-verifier/report.json \
  --target wasm32-unknown-unknown --profile bls-verifier \
  --export nim_probe_groth16_bls12381_verifier \
  --require-symbol rustcrypto_groth16_bls12381_verify \
  --require-symbol rustcrypto_groth16_bls12381_vk_validate \
  --require-symbol rustcrypto_groth16_bls12381_proof_validate \
  --require-symbol rustcrypto_groth16_bls12381_vk_digest \
  --require-symbol rustcrypto_groth16_bls12381_codec_version

echo '==> Build Zakura wasm32-unknown-unknown bundle'
bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
  --features full,zakura --profile-label zakura --policy any

echo '==> Run S3 Zakura link gate'
bash ci/build_wasm.sh --profile zakura \
  --out-dir build/wasm/wasm32-unknown-unknown/zakura \
  --probe ci/wasm/zakura_probe.nim --export nim_probe_zakura \
  --require-archive-id zakura --require-archive-id common \
  --require-symbol rustcrypto_zakura_profile_info \
  --require-symbol rustcrypto_zakura_circuit_info \
  --require-symbol rustcrypto_zakura_digest_len \
  --require-symbol rustcrypto_zakura_cubic_output \
  --require-symbol rustcrypto_zakura_poseidon_preimage_digest \
  --require-symbol rustcrypto_zakura_u64_to_field \
  --require-symbol rustcrypto_zakura_field_to_u64

echo '==> Verify Zakura S3 report'
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/zakura/report.json \
  --target wasm32-unknown-unknown --profile zakura \
  --export nim_probe_zakura \
  --require-symbol rustcrypto_zakura_profile_info \
  --require-symbol rustcrypto_zakura_circuit_info \
  --require-symbol rustcrypto_zakura_digest_len \
  --require-symbol rustcrypto_zakura_cubic_output \
  --require-symbol rustcrypto_zakura_poseidon_preimage_digest \
  --require-symbol rustcrypto_zakura_u64_to_field \
  --require-symbol rustcrypto_zakura_field_to_u64

echo '==> Run S3 Zakura verify-only build/link gate'
bash ci/test_zakura_verifyonly_wasm.sh

echo '==> Run Bare archive coverage for all applicable profiles'
bash ci/test_bare_archive_coverage.sh
