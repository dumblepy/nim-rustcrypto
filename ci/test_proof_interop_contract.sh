#!/usr/bin/env bash
# Fail-closed contract checks for ci/test_proof_interop.sh helpers:
# missing/tampered exchange artifacts, missing/zero-case directions, zero-case
# structured logs, producer/consumer failure and timeout all return nonzero.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
bash ci/test_proof_interop.sh --contract-selftest
echo "PASS proof interop runner contract checks"
