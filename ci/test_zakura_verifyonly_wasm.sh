#!/usr/bin/env bash
# Bare Wasm (wasm32-unknown-unknown) build/link closure gate for the Zakura
# verify-only profile.  S3 is build/link validation only; the module is never
# executed.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

for tool in cargo rustc python3 nim; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail "required tool not found on PATH: $tool"
  fi
done

echo "==> Build full,zakura-verify-only wasm32-unknown-unknown bundle"
bash "$repo_root/ci/build_test_archives.sh" \
  --target wasm32-unknown-unknown \
  --profile release \
  --features full,zakura-verify-only \
  --profile-label zakura-verify-only \
  --policy any

echo "==> Run S3 Zakura verify-only link gate"
bash "$repo_root/ci/build_wasm.sh" \
  --profile zakura-verify-only \
  --out-dir build/wasm/wasm32-unknown-unknown/zakura-verify-only \
  --probe ci/wasm/zakura_verifyonly_probe.nim \
  --nim-define rustcryptoZakura \
  --export nim_probe_zakura_verify_only \
  --require-archive-id zakura \
  --require-archive-id common \
  --require-symbol rustcrypto_zakura_verify \
  --require-symbol rustcrypto_zakura_verify_pinned \
  --require-symbol rustcrypto_zakura_params_artifact \
  --require-symbol rustcrypto_zakura_params_artifact_validate \
  --require-symbol rustcrypto_zakura_params_artifact_load \
  --require-symbol rustcrypto_zakura_params_digest \
  --require-symbol rustcrypto_zakura_prepare \
  --require-symbol rustcrypto_zakura_release \
  --require-symbol rustcrypto_zakura_handle_digest \
  --require-symbol rustcrypto_zakura_vk_validate_pinned \
  --require-symbol rustcrypto_zakura_circuit_info \
  --require-symbol rustcrypto_zakura_profile_info \
  --require-symbol rustcrypto_zakura_encode_instances \
  --require-symbol rustcrypto_zakura_u64_to_field \
  --require-symbol rustcrypto_zakura_u128_to_field \
  --require-symbol rustcrypto_zakura_poseidon_preimage_digest \
  --require-symbol rustcrypto_zakura_proof_validate \
  --require-symbol rustcrypto_zakura_instances_validate \
  --require-symbol rustcrypto_zakura_prove \
  --forbid-symbol-file ci/wasm/verify_only_forbidden_symbols.txt

echo "==> Verify Zakura verify-only S3 report"
python3 "$repo_root/ci/wasm/verify_report.py" \
  build/wasm/wasm32-unknown-unknown/zakura-verify-only/report.json \
  --target wasm32-unknown-unknown \
  --profile zakura-verify-only \
  --export nim_probe_zakura_verify_only \
  --require-symbol rustcrypto_zakura_verify \
  --require-symbol rustcrypto_zakura_verify_pinned \
  --require-symbol rustcrypto_zakura_params_artifact \
  --require-symbol rustcrypto_zakura_params_artifact_validate \
  --require-symbol rustcrypto_zakura_params_artifact_load \
  --require-symbol rustcrypto_zakura_params_digest \
  --require-symbol rustcrypto_zakura_prepare \
  --require-symbol rustcrypto_zakura_release \
  --require-symbol rustcrypto_zakura_handle_digest \
  --require-symbol rustcrypto_zakura_vk_validate_pinned \
  --require-symbol rustcrypto_zakura_circuit_info \
  --require-symbol rustcrypto_zakura_profile_info \
  --require-symbol rustcrypto_zakura_encode_instances \
  --require-symbol rustcrypto_zakura_u64_to_field \
  --require-symbol rustcrypto_zakura_u128_to_field \
  --require-symbol rustcrypto_zakura_poseidon_preimage_digest \
  --require-symbol rustcrypto_zakura_proof_validate \
  --require-symbol rustcrypto_zakura_instances_validate \
  --require-symbol rustcrypto_zakura_prove

echo "==> Zakura verify-only Bare Wasm closure passed"
