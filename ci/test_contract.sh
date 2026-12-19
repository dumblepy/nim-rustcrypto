#!/usr/bin/env bash
# Fail-closed contract suite for native Rust/Nim FFI and release packaging.
#
# Usage:
#   bash ci/test_contract.sh
#
# Environment:
#   CONTRACT_ARTIFACT_DIR                 output directory for reports
#                                         (default: <repo>/build/ci-contract)
#   CARGO_TARGET_DIR                      shared Cargo target directory
#                                         (default: <repo>/rustcrypto-ffi/target)
#   RUSTCRYPTO_CONTRACT_REUSE_STANDARD=1  reuse all three same-workspace
#                                         standard dist bundles in the release
#                                         consumer (strict validation, no
#                                         fallback). Default builds from source.
#   RUSTCRYPTO_STAGE_REAL_TARGETS         optional override for real staging
#                                         targets; must include all three Linux
#                                         distribution targets.
#   RUSTCRYPTO_STAGE_POLICY               must remain "standard".
#   RUSTCRYPTO_STAGE_REQUIRE_REAL         must remain "1".
#
# This gate deliberately does not run long-running measurements or a second
# runtime. Every step propagates its non-zero exit status.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo_root/ci/lib/shared_archive_lock.sh"
cd "$repo_root"

fail() {
  printf 'test_contract: ERROR: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  local status=$?
  shared_archive_lock_release || status=1
  exit "$status"
}
trap cleanup EXIT
shared_archive_lock_acquire "$repo_root" || fail "failed to acquire shared archive lock"

artifact_dir="${CONTRACT_ARTIFACT_DIR:-$repo_root/build/ci-contract}"
mkdir -p "$artifact_dir" || fail "cannot create CONTRACT_ARTIFACT_DIR: $artifact_dir"
artifact_dir="$(cd "$artifact_dir" && pwd)" || fail "cannot resolve CONTRACT_ARTIFACT_DIR: $artifact_dir"
export CONTRACT_ARTIFACT_DIR="$artifact_dir"

cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir" || fail "cannot create CARGO_TARGET_DIR: $cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)" || fail "cannot resolve CARGO_TARGET_DIR: $cargo_target_dir"
export CARGO_TARGET_DIR="$cargo_target_dir"

host_os="$(uname -s)"
host_arch="$(uname -m)"
if [[ "$host_os" != "Linux" || "$host_arch" != "x86_64" ]]; then
  fail "contract gate requires Linux x86_64 (found ${host_os}/${host_arch})"
fi

for tool in bash cargo rustc python3 nim nimble nm; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail "required tool not found on PATH: $tool"
  fi
done

for script in \
  ci/test_archive_split.sh \
  ci/test_field_profiles.sh \
  ci/test_field_profiles_c_header.sh \
  ci/test_feature_contract.sh \
  ci/test_bn254_standalone.sh \
  ci/test_retired_bn254_rejection.sh \
  ci/test_plonky3_framework_boundary_compat.sh \
  ci/test_release_consumer.sh \
  ci/test_release_archive_staging.sh \
  ci/test_release_asset_collection.py \
  ci/test_publish_release_assets.py; do
  [[ -f "$repo_root/$script" ]] || fail "required contract script is missing: $script"
done

reuse_standard="${RUSTCRYPTO_CONTRACT_REUSE_STANDARD:-0}"
case "$reuse_standard" in
  0|1) ;;
  *)
    fail "invalid RUSTCRYPTO_CONTRACT_REUSE_STANDARD: $reuse_standard (expected 0 or 1)"
    ;;
esac

required_stage_targets="linux-x86_64 wasm32-unknown-unknown wasm32-wasip1"
stage_targets="${RUSTCRYPTO_STAGE_REAL_TARGETS:-linux-x86_64 wasm32-unknown-unknown wasm32-wasip1}"
[[ -n "$stage_targets" ]] || fail "RUSTCRYPTO_STAGE_REAL_TARGETS must not be empty"
for target in $stage_targets; do
  case "$target" in
    linux-x86_64|wasm32-unknown-unknown|wasm32-wasip1|macos-arm64) ;;
    *) fail "unsupported target in RUSTCRYPTO_STAGE_REAL_TARGETS: $target" ;;
  esac
done
for required_target in $required_stage_targets; do
  case " $stage_targets " in
    *" $required_target "*) ;;
    *) fail "contract staging must include $required_target (got: $stage_targets)" ;;
  esac
done
stage_policy="${RUSTCRYPTO_STAGE_POLICY:-standard}"
[[ "$stage_policy" == "standard" ]] || \
  fail "contract staging requires RUSTCRYPTO_STAGE_POLICY=standard (got: $stage_policy)"
require_real="${RUSTCRYPTO_STAGE_REQUIRE_REAL:-1}"
[[ "$require_real" == "1" ]] || \
  fail "contract staging requires RUSTCRYPTO_STAGE_REQUIRE_REAL=1 (got: $require_real)"

phase() {
  printf '\n==> [contract] PHASE %s\n' "$*"
}

phase "1/10 archive split"
if [[ "$reuse_standard" == "1" ]]; then
  # Release reuse mode validates the same-workspace standard bundles prepared
  # by the S1/S2/S3 jobs; do not rebuild or invalidate their identities.
  bash "$repo_root/ci/test_archive_split.sh"
else
  # Source-build mode runs after opt-in S1 gates that intentionally write
  # full+feature profiles to dist/<target>/release. Rebuild the canonical
  # standard bundle instead of validating an unrelated leftover profile.
  RUSTCRYPTO_ARCHIVE_SPLIT_REBUILD=1 bash "$repo_root/ci/test_archive_split.sh"
fi

phase "2/10 field profiles"
bash "$repo_root/ci/test_field_profiles.sh"

phase "3/10 field profiles C header"
bash "$repo_root/ci/test_field_profiles_c_header.sh"

phase "4/10 feature contract"
bash "$repo_root/ci/test_feature_contract.sh"

phase "5/10 standalone BN254 positive (contract-only)"
bash "$repo_root/ci/test_bn254_standalone.sh" --contract-only

phase "6/10 retired BN254 feature/define/module/archive rejection"
bash "$repo_root/ci/test_retired_bn254_rejection.sh"

phase "7/10 Plonky3 framework boundary compatibility"
bash_path="$(command -v bash)"
echo "bash path: $bash_path"
"$bash_path" --version | head -n 1
echo "BASH_VERSION=${BASH_VERSION:-<unset>}"
uname -s
uname -m
PLONKY3_BOUNDARY_BASH="$bash_path" \
  bash "$repo_root/ci/test_plonky3_framework_boundary_compat.sh" \
    "$artifact_dir/plonky3-boundary-compat"

phase "8/10 release consumer"
if [[ "$reuse_standard" == "1" ]]; then
  echo "release consumer: reuse same-workspace standard bundles (--no-prepare-archives, strict validation, no fallback)"
  bash "$repo_root/ci/test_release_consumer.sh" --no-prepare-archives
else
  echo "release consumer: standalone source build"
  bash "$repo_root/ci/test_release_consumer.sh"
fi

phase "9/10 release archive staging (real targets: $stage_targets)"
RUSTCRYPTO_STAGE_REAL_TARGETS="$stage_targets" \
RUSTCRYPTO_STAGE_REQUIRE_REAL=1 \
RUSTCRYPTO_STAGE_POLICY=standard \
  bash "$repo_root/ci/test_release_archive_staging.sh"

phase "10/10 release asset collection provenance contract"
python3 "$repo_root/ci/test_release_asset_collection.py"
python3 "$repo_root/ci/test_publish_release_assets.py"

echo
echo "test_contract: all contract phases passed"
