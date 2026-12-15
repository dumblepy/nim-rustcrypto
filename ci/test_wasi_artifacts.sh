#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/toolchain.env
source "$repo_root/ci/toolchain.env"
# shellcheck source=ci/lib/wasi_artifacts.sh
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
[[ "$(find "$WASI_ARTIFACT_DIR" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')" == 4 ]]
grep -rl '^phase=toolchain$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^wasmer_exit=124$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^runner_exit=0$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^target=wasm32-wasip1$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^profile=bls-prover$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^entrypoint=groth16_bls12381_prover_suite$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^nim=2.2.12$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^rust=1.99.1$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^wasmer=7.6.0$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^wasi_sdk=35$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^run_id=' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
grep -rl '^wasm_present=1$' "$WASI_ARTIFACT_DIR" | grep -q summary.txt
[[ "$(find "$WASI_ARTIFACT_DIR" -name build.log | wc -l | tr -d ' ')" == 3 ]]
[[ "$(find "$WASI_ARTIFACT_DIR" -name suite.wasm | wc -l | tr -d ' ')" == 2 ]]
# The first two early failures must not fabricate logs or wasm.
toolchain_dir="$(grep -rl '^phase=toolchain$' "$WASI_ARTIFACT_DIR" | xargs dirname)"
[[ ! -e "$toolchain_dir/build.log" && ! -e "$toolchain_dir/stdout.log" && ! -e "$toolchain_dir/stderr.log" && ! -e "$toolchain_dir/suite.wasm" ]]
[[ ! -e "$toolchain_dir/diagnostics.log" ]]
grep -q '^wasm_sha256=unavailable$' "$toolchain_dir/summary.txt"
# Unique directories are created for every save even with the same profile/suite.
unique_names=""
for artifact_dir in "$WASI_ARTIFACT_DIR"/*; do
  [[ -d "$artifact_dir" ]] || continue
  unique_names="${unique_names}$(basename "$artifact_dir")"$'\n'
done
[[ "$(printf '%s' "$unique_names" | sort -u | grep -c .)" == 4 ]]
WASI_ARTIFACT_DIR="$tmp/not-a-directory"
touch "$WASI_ARTIFACT_DIR"
if wasi_save_artifacts 1; then
  echo "invalid artifact destination unexpectedly succeeded" >&2
  exit 1
fi
echo "PASS WASI artifact wrapper compatibility"
# Run the shared helper contract suite as part of the existing fail-closed hook.
bash "$repo_root/ci/test_artifact_lib.sh"
echo "PASS WASI artifact contract"
