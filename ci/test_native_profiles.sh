#!/usr/bin/env bash
# Consolidated S1 native opt-in profile runner.
#
# Usage:
#   bash ci/test_native_profiles.sh <group|profile>
#
# Groups:
#   core    S1 native shared suites: release and standalone bn254
#   zkp-a   lean, Zakura (+ isolation/verify-only/C header/consumer/tarball)
#   zkp-b   Plonky3 application, Bulletproofs R1CS, BLS migration
#           priority/PoCs/Groth16-BLS12-381
#
# Individual profile names:
#   release bn254 lean zakura zakura-isolation zakura-verifyonly
#   zakura-c-header zakura-consumer zakura-release-tarball plonky3 plonky3-app
#   bulletproofs bls
#
# Design (R10.4):
#   * All profiles share the job CARGO_TARGET_DIR so repeated Cargo builds
#     reuse compiled dependencies instead of duplicating compilation.
#   * Opt-in wasm build-only checks are skipped only through explicit
#     --native-only flags on the Zakura helper scripts. Standalone invocation
#     of those scripts keeps its full default behavior. Their wasm
#     build/link and archive coverage is provided by S2/S3.
#   * Reports are written under S1_PROFILE_ARTIFACT_DIR. The default is
#     ${TMPDIR:-/tmp}/opencode/ci-native-profiles, outside the checkout, so
#     the path-based fresh consumer can be created outside the repository.
#     CI overrides S1_PROFILE_ARTIFACT_DIR with a job artifact directory.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

default_artifacts_root="${TMPDIR:-/tmp}/opencode/ci-native-profiles"
artifacts_root="${S1_PROFILE_ARTIFACT_DIR:-$default_artifacts_root}"
mkdir -p "$artifacts_root"
artifacts_root="$(cd "$artifacts_root" && pwd)"
mkdir -p "$artifacts_root/logs"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
echo "S1 profile artifacts: $artifacts_root"
echo "CARGO_TARGET_DIR: $CARGO_TARGET_DIR"

usage() {
  cat >&2 <<'USAGE'
usage: bash ci/test_native_profiles.sh <group|profile>
  groups:   core | zkp-a | zkp-b
  profiles: release | bn254 | lean | zakura |
            zakura-isolation | zakura-verifyonly | zakura-c-header |
            zakura-consumer | zakura-release-tarball | plonky3 | plonky3-app |
            bulletproofs | bls
USAGE
}

run_step() {
  local log_name="$1"
  shift
  local log_file="$artifacts_root/logs/${log_name}.log"
  mkdir -p "$(dirname "$log_file")"
  printf '==> %s\n' "$*"
  "$@" 2>&1 | tee "$log_file"
}

profile_dir() {
  local name="$1"
  local dir="$artifacts_root/$name"
  mkdir -p "$dir"
  printf '%s' "$dir"
}

run_release() {
  local dir
  dir="$(profile_dir release)"
  run_step release env RUSTCRYPTO_TEST_PROFILE=release \
    NATIVE_ARTIFACT_DIR="$dir" bash ci/test_native.sh
}

run_bn254() {
  local dir
  dir="$(profile_dir bn254)"
  run_step bn254 env RUSTCRYPTO_TEST_PROFILE=bn254 \
    NATIVE_ARTIFACT_DIR="$dir" bash ci/test_native.sh
}

run_lean() {
  run_step lean bash ci/test_lean.sh
}

run_zakura() {
  echo "NOTE: Zakura wasm32-unknown-unknown/wasm32-wasip1 archive build/link coverage is delegated to S3 (ci/build_bare_wasm_profiles.sh, R10.4); ci/test_zakura.sh also runs the external-circuit example regression."
  run_step zakura bash ci/test_zakura.sh --native-only
}

run_zakura_isolation() {
  run_step zakura-isolation bash ci/test_zakura_isolation.sh
}

run_zakura_verifyonly() {
  run_step zakura-verifyonly bash ci/test_zakura_verifyonly.sh --native-only
}

run_zakura_c_header() {
  run_step zakura-c-header bash ci/test_zakura_c_header.sh
}

run_zakura_consumer() {
  run_step zakura-consumer bash ci/test_zakura_consumer.sh
}

run_zakura_release_tarball() {
  run_step zakura-release-tarball bash ci/test_zakura_release_tarball.sh
}

run_plonky3() {
  local dir
  dir="$(profile_dir plonky3)"
  run_step plonky3 env PLONKY3_RUN_BENCHMARKS=0 \
    bash ci/test_plonky3.sh "$dir"
  if [[ -n "${PLONKY3_EXTERNAL_GIT_SHA:-}" ]]; then
    local git_dir
    git_dir="$(profile_dir plonky3-git-consumer)"
    run_step plonky3-git-consumer \
      bash ci/test_plonky3_external_git_consumer.sh \
      "$PLONKY3_EXTERNAL_GIT_SHA" "$git_dir"
  else
    echo "SKIP: external Git consumer requires a published full commit SHA; set PLONKY3_EXTERNAL_GIT_SHA (workflow_dispatch input git_consumer_sha). Path-based fresh consumer gates run in plonky3-app." \
      | tee "$artifacts_root/logs/plonky3-git-consumer-skip.log"
  fi
}

run_plonky3_app() {
  local dir
  dir="$(profile_dir plonky3-app)"
  echo "NOTE: external Git consumer is handled once by the plonky3 profile; plonky3-app covers boundary/removed API/fresh consumers/tamper/minimal deps."
  run_step plonky3-app env PLONKY3_EXTERNAL_GIT_SHA= PLONKY3_GIT_CONSUMER_SHA= \
    bash ci/test_plonky3_application.sh "$dir"
}

run_bulletproofs() {
  local dir
  dir="$(profile_dir bulletproofs)"
  run_step bulletproofs bash ci/test_bulletproofs_r1cs.sh "$dir"
}

run_bls() {
  local dir
  dir="$(profile_dir bls)"
  local migration_log="$artifacts_root/logs/bls/migration-priority.log"
  run_step bls/migration-priority env RUN_PROFILE_TESTS=1 \
    MIGRATION_PRIORITY_SUMMARY="$dir/migration-priority-summary.txt" \
    bash ci/test_migration_priority.sh
  if [[ ! -f "$migration_log" ]]; then
    echo "bls: missing migration priority log: $migration_log" >&2
    exit 1
  fi
  local suites
  local grep_status=0
  suites="$(grep -cE '^test result: ok\. [1-9][0-9]* passed' "$migration_log")" || grep_status=$?
  if [[ "$grep_status" -eq 1 ]]; then
    # grep exit 1 means "no matching lines": treat intentionally as 0 suites.
    suites=0
  elif [[ "$grep_status" -ne 0 ]]; then
    echo "bls: failed to scan migration priority log $migration_log (grep exit $grep_status)" >&2
    exit 1
  fi
  echo "bls: profile KAT suites with non-zero passed count: $suites"
  if [[ "$suites" -lt 3 ]]; then
    echo "bls: expected 3 non-zero profile KAT suite results (Goldilocks/Pasta/BLS); see $migration_log" >&2
    exit 1
  fi
  run_step bls/neptune-poc bash -c 'cd examples/bls12381-hash-poc && cargo test --locked'
  run_step bls/hmac-poc bash -c 'cd examples/hmac-sha256-poc && cargo test --locked'
  local report_dir="$dir/groth16-bls12381"
  mkdir -p "$report_dir"
  run_step bls/groth16-bls12381 env GROTH16_BLS12381_REPORT_DIR="$report_dir" \
    bash ci/test_groth16_bls12381.sh
}

run_core() {
  run_release
  run_bn254
}

run_zkp_a() {
  run_lean
  run_zakura
  run_zakura_isolation
  run_zakura_verifyonly
  run_zakura_c_header
  run_zakura_consumer
  run_zakura_release_tarball
}

run_zkp_b() {
  run_plonky3
  run_plonky3_app
  run_bulletproofs
  run_bls
}

if [[ $# -ne 1 ]]; then
  usage
  exit 2
fi

case "$1" in
  core) run_core ;;
  zkp-a) run_zkp_a ;;
  zkp-b) run_zkp_b ;;
  release) run_release ;;
  bn254) run_bn254 ;;
  lean) run_lean ;;
  zakura) run_zakura ;;
  zakura-isolation) run_zakura_isolation ;;
  zakura-verifyonly) run_zakura_verifyonly ;;
  zakura-c-header) run_zakura_c_header ;;
  zakura-consumer) run_zakura_consumer ;;
  zakura-release-tarball) run_zakura_release_tarball ;;
  plonky3) run_plonky3 ;;
  plonky3-app) run_plonky3_app ;;
  bulletproofs) run_bulletproofs ;;
  bls) run_bls ;;
  *)
    echo "test_native_profiles: ERROR: unknown group/profile: $1" >&2
    usage
    exit 2
    ;;
esac
