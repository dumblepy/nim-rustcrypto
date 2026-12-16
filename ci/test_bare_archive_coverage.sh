#!/usr/bin/env bash
# Run Bare Wasm archive coverage for every applicable profile with prepared bundles.
# This never executes Wasm modules.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

profiles=(
  release
  legacy
  field-only
  bls-verifier
  bulletproofs_r1cs
  plonky3-app
  plonky3-app-verify-only
  zakura
)

for profile in "${profiles[@]}"; do
  echo "==> Bare archive coverage: $profile"
  python3 ci/wasm/run_archive_coverage.py --profile "$profile"
done

echo "PASS Bare archive coverage for all applicable profiles"
