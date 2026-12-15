#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo_root/ci/lib/wasi_artifacts.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
work_root="$tmp/work"
mkdir -p "$work_root"
export WASI_ARTIFACT_DIR="$tmp/artifacts"
profile_label=bls-prover
suite=custom
source_override=tests/wasi/groth16_bls12381_prover_suite.nim
phase=toolchain
wasi_save_artifacts 1
phase=compile
printf 'compiler error\n' > "$work_root/build.log"
wasi_save_artifacts 1
phase=run
run_status=124
printf 'timeout\n' > "$work_root/stderr.log"
printf 'wasm placeholder\n' > "$work_root/test.wasm"
wasm_path="$work_root/test.wasm"
wasi_save_artifacts 1
phase=complete
run_status=0
tests_executed=21
tests_failed=0
wasi_save_artifacts 0
[[ "$(find "$WASI_ARTIFACT_DIR" -name summary.txt | wc -l | tr -d ' ')" == 4 ]]
grep -rl '^phase=toolchain$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^wasmer_exit=124$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^runner_exit=0$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
[[ "$(find "$WASI_ARTIFACT_DIR" -name build.log | wc -l | tr -d ' ')" == 3 ]]
WASI_ARTIFACT_DIR="$tmp/not-a-directory"
touch "$WASI_ARTIFACT_DIR"
if wasi_save_artifacts 1; then
  echo "invalid artifact destination unexpectedly succeeded" >&2
  exit 1
fi
echo "PASS WASI artifact contract"
