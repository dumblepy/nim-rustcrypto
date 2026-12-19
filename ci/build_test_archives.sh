#!/usr/bin/env bash
# Build, split, validate, and sync per-algorithm RustCrypto FFI test archives.
#
# Usage:
#   bash ci/build_test_archives.sh [options]
#
# Options:
#   --target TARGET        linux-x86_64 (default), macos-arm64,
#                          wasm32-unknown-unknown, or wasm32-wasip1
#   --profile PROFILE      release (default) or debug
#   --features LIST        Cargo feature list (opt-in features included)
#   --no-default-features  pass --no-default-features to Cargo
#   --profile-label LABEL  manifest/vendor profile label (default: PROFILE).
#                          Opt-in feature builds must use a distinct label so
#                          they cannot overwrite the standard release bundle.
#   --policy POLICY        any (default), standard, or bn254 validator policy
#                          (default: standard)
#   --allow-missing-roots  pass --allow-missing-roots to build_archives.py
#   --extra-config FILE    pass an extra trusted archives config (repeatable)
#   --no-sync              stop after validation without installing to vendor
#   --product ID           isolate a release product under dist/products/ID
#
# Environment:
#   CARGO_TARGET_DIR       Cargo target directory (relative paths resolve
#                          against rustcrypto-ffi/, matching build_archives.py)
#
# The aggregate Cargo staging archive (librust_crypto_ffi.a) is only an input
# to rustcrypto-ffi/tools/build_archives.py.  It is never passed to Nim, never
# copied into dist/, vendor/, or the cache, and never distributed.
#
# Builds sharing one workspace are serialized with a lock; use a separate
# CARGO_TARGET_DIR / workspace for parallel CI jobs.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"

target="linux-x86_64"
profile="release"
features=""
no_default_features=0
profile_label=""
policy="standard"
allow_missing_roots=0
sync_bundle=1
product=""
extra_configs=()

usage() {
  cat >&2 <<'USAGE'
usage: bash ci/build_test_archives.sh [--target TARGET] [--profile release|debug]
       [--features LIST] [--no-default-features] [--profile-label LABEL]
       [--policy any|standard|lean|zakura|bn254] [--allow-missing-roots]
       [--extra-config FILE]... [--no-sync] [--product ID]
USAGE
}

die() {
  echo "build_test_archives: ERROR: $*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      [[ $# -ge 2 ]] || { usage; die "--target requires a value"; }
      target="$2"; shift 2 ;;
    --profile)
      [[ $# -ge 2 ]] || { usage; die "--profile requires a value"; }
      profile="$2"; shift 2 ;;
    --features)
      [[ $# -ge 2 ]] || { usage; die "--features requires a value"; }
      features="$2"; shift 2 ;;
    --no-default-features)
      no_default_features=1; shift ;;
    --profile-label)
      [[ $# -ge 2 ]] || { usage; die "--profile-label requires a value"; }
      profile_label="$2"; shift 2 ;;
    --policy)
      [[ $# -ge 2 ]] || { usage; die "--policy requires a value"; }
      policy="$2"; shift 2 ;;
    --allow-missing-roots)
      allow_missing_roots=1; shift ;;
    --extra-config)
      [[ $# -ge 2 ]] || { usage; die "--extra-config requires a value"; }
      extra_configs+=("$2"); shift 2 ;;
    --no-sync)
      sync_bundle=0; shift ;;
    --product)
      [[ $# -ge 2 ]] || { usage; die "--product requires a value"; }
      product="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      usage; die "unknown argument: $1" ;;
  esac
done

case "$target" in
  linux-x86_64|macos-arm64|wasm32-unknown-unknown|wasm32-wasip1) ;;
  *) usage; die "unsupported target: $target" ;;
esac
case "$profile" in
  release|debug) ;;
  *) usage; die "unsupported profile: $profile (expected release or debug)" ;;
esac
case "$policy" in
  any|standard|lean|zakura|bn254) ;;
  *) usage; die "invalid policy: $policy" ;;
esac
if [[ -n "$product" ]] && ! [[ "$product" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
  die "invalid --product: $product"
fi
if [[ -n "$product" && "$sync_bundle" -eq 1 ]]; then
  die "--product is release-only and requires --no-sync"
fi

if [[ -z "$profile_label" ]]; then
  profile_label="$profile"
fi
if ! [[ "$profile_label" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  die "invalid --profile-label: $profile_label"
fi
if [[ -n "$features" ]]; then
  if ! [[ "$features" =~ ^[A-Za-z0-9_][A-Za-z0-9_,.+/-]*$ ]]; then
    die "invalid --features value: $features"
  fi
  if [[ "$features" != "full" && "$profile_label" == "$profile" && -z "$product" ]]; then
    die "opt-in --features requires a distinct --profile-label (refusing to overwrite $target/$profile bundle)"
  fi
fi
if [[ "$no_default_features" -eq 1 && "$profile_label" == "$profile" && -z "$product" ]]; then
  die "--no-default-features requires a distinct --profile-label (refusing to overwrite $target/$profile bundle)"
fi
if [[ "$no_default_features" -eq 1 && "$features" == "full" ]]; then
  die "--no-default-features cannot be combined with --features full"
fi

# Toolchain prerequisites: fail before touching outputs.
required_tools=(cargo rustc python3)
if [[ "$sync_bundle" -eq 1 ]]; then required_tools+=(nim); fi
for tool in "${required_tools[@]}"; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    die "required tool not found on PATH: $tool"
  fi
done
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  die "sha256sum or shasum is required for bundle validation"
fi

cargo_triple=""
case "$target" in
  linux-x86_64)
    if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
      die "linux-x86_64 archive builds require a Linux x86_64 host (found $(uname -s)/$(uname -m))"
    fi
    ;;
  macos-arm64)
    cargo_triple="aarch64-apple-darwin"
    ;;
  wasm32-unknown-unknown)
    cargo_triple="wasm32-unknown-unknown"
    ;;
  wasm32-wasip1)
    cargo_triple="wasm32-wasip1"
    ;;
esac

if [[ -n "$cargo_triple" ]]; then
  if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed 2>/dev/null | grep -qx "$cargo_triple"; then
      die "Rust target is not installed: $cargo_triple (run: rustup target add $cargo_triple)"
    fi
  else
    target_libdir=""
    if target_libdir="$(rustc --print target-libdir --target "$cargo_triple" 2>/dev/null)"; then
      :
    fi
    if [[ -z "$target_libdir" || ! -d "$target_libdir" ]]; then
      die "Rust target is not installed: $cargo_triple"
    fi
  fi
fi

cfg_target_dir="${CARGO_TARGET_DIR:-}"
if [[ -z "$cfg_target_dir" ]]; then
  cargo_target_dir="$repo_root/rustcrypto-ffi/target"
elif [[ "$cfg_target_dir" = /* ]]; then
  cargo_target_dir="$cfg_target_dir"
else
  cargo_target_dir="$repo_root/rustcrypto-ffi/$cfg_target_dir"
fi
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd -P)"
export CARGO_TARGET_DIR="$cargo_target_dir"

cargo_toml="$repo_root/rustcrypto-ffi/Cargo.toml"
nimble_file="$repo_root/rustcrypto.nimble"
[[ -f "$cargo_toml" ]] || die "Cargo.toml not found: $cargo_toml"
[[ -f "$nimble_file" ]] || die "rustcrypto.nimble not found: $nimble_file"
cargo_version="$(awk -F'"' '/^[[:space:]]*version[[:space:]]*=/{print $2; exit}' "$cargo_toml")"
nimble_version="$(awk -F'"' '/^[[:space:]]*version[[:space:]]*=/{print $2; exit}' "$nimble_file")"
[[ -n "$cargo_version" ]] || die "failed to read package version from $cargo_toml"
[[ -n "$nimble_version" ]] || die "failed to read package version from $nimble_file"

if [[ -n "$product" ]]; then
  dist_parent="$repo_root/rustcrypto-ffi/dist/products/$product/$target"
else
  dist_parent="$repo_root/rustcrypto-ffi/dist/$target"
fi
final_output="$dist_parent/$profile_label"
vendor_dir="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$target/$profile_label"
cache_base="${XDG_CACHE_HOME:-$HOME/.cache}/rustcrypto/ffi/v$nimble_version"
cache_dir="$cache_base/$target/$profile_label"
prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
[[ -f "$prepared_helper" ]] || die "prepared bundle helper is missing: $prepared_helper"
identity_root=""
if [[ -n "$product" ]]; then
  identity_root="$repo_root/rustcrypto-ffi/dist/.build-identity/products/$product"
fi
identity_args=()
if [[ -n "$identity_root" ]]; then identity_args+=(--identity-root "$identity_root"); fi
identity_file="$(
  python3 "$prepared_helper" identity-path --repo-root "$repo_root" \
    --target "$target" --profile-label "$profile_label" ${identity_args[@]+"${identity_args[@]}"}
)" || die "failed to resolve prepared bundle identity path"

staging_archive=""
if [[ -n "$cargo_triple" ]]; then
  staging_archive="$cargo_target_dir/$cargo_triple/$profile/librust_crypto_ffi.a"
else
  staging_archive="$cargo_target_dir/$profile/librust_crypto_ffi.a"
fi

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-build-archives.XXXXXX")"
tmp_output=""
cleanup() {
  local status=$?
  if [[ -n "$tmp_output" && -d "$tmp_output" ]]; then
    if ! rm -rf -- "$tmp_output"; then
      echo "build_test_archives: ERROR: failed to remove temporary output: $tmp_output" >&2
      if [[ "$status" -eq 0 ]]; then status=1; fi
    fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  if ! rm -rf -- "$work_root"; then
    echo "build_test_archives: ERROR: failed to remove temporary workspace: $work_root" >&2
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT

# Serialize the complete prepare -> validate -> publish -> sync transaction
# against the actual shared dist/vendor/cache output root (not CARGO_TARGET_DIR)
# and reentrantly reuse an ancestor gate's lock.  The previous validated dist
# and identity stay in place until the new generation is fully staged and
# validated.  The identity sidecar lives outside the distributed bundle
# directory so tar/listing/staging never see it.
if ! shared_archive_lock_acquire "$repo_root"; then
  die "failed to acquire shared archive lock"
fi
mkdir -p "$dist_parent"

echo "==> cargo build --locked $profile${cargo_triple:+ --target $cargo_triple} --lib ${features:+--features $features}"
cargo_args=(build --locked)
if [[ "$profile" == "release" ]]; then
  cargo_args+=(--release)
fi
cargo_args+=(--lib)
if [[ -n "$cargo_triple" ]]; then
  cargo_args+=(--target "$cargo_triple")
fi
if [[ "$no_default_features" -eq 1 ]]; then
  cargo_args+=(--no-default-features)
fi
if [[ -n "$features" ]]; then
  cargo_args+=(--features "$features")
fi
if ! (cd "$repo_root/rustcrypto-ffi" && cargo "${cargo_args[@]}"); then
  die "cargo build failed for target=$target profile=$profile"
fi
if [[ ! -s "$staging_archive" ]]; then
  die "staging staticlib missing or empty: $staging_archive"
fi

tmp_output="$(mktemp -d "$dist_parent/.${profile_label}.tmp.XXXXXX")"
build_archives_args=(
  --target "$target"
  --profile "$profile"
  --profile-label "$profile_label"
  --staging "$staging_archive"
  --output "$tmp_output"
)
if [[ "$allow_missing_roots" -eq 1 ]]; then
  build_archives_args+=(--allow-missing-roots)
fi
# Bash 3.2 (macOS) treats an empty array expansion as unbound under -u.
# The + form preserves each argument, including paths containing spaces.
for extra in ${extra_configs[@]+"${extra_configs[@]}"}; do
  build_archives_args+=(--extra-config "$extra")
done

split_tool="$repo_root/rustcrypto-ffi/tools/build_archives.py"
if [[ "$profile_label" == "bn254" ]]; then
  # `--no-default-features --features minimal,bn254` compiles the standalone
  # BN254 modules plus the unconditional shared field_profile codec.  Split
  # against a pruned private config so no unrelated standard archive or root
  # can enter the standalone bundle and the exact {bn254, bn254_field,
  # field_profile, common} contract holds.
  pruned_crate="$work_root/pruned-bn254-crate"
  mkdir -p "$pruned_crate/tools"
  cp "$repo_root/rustcrypto-ffi/tools/build_archives.py" "$pruned_crate/tools/build_archives.py"
  cp "$repo_root/rustcrypto-ffi/Cargo.toml" "$pruned_crate/Cargo.toml"
  ln -s "$repo_root/rustcrypto-ffi/src" "$pruned_crate/src"
  python3 - "$repo_root/rustcrypto-ffi/tools/archives.json" "$pruned_crate/tools/archives.json" <<'PY'
import json
import sys

source, destination = sys.argv[1], sys.argv[2]
with open(source, encoding="utf-8") as handle:
    config = json.load(handle)
keep = {"bn254", "bn254_field", "field_profile"}
config["algorithms"] = [
    entry for entry in config["algorithms"] if entry.get("id") in keep
]
with open(destination, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2)
    handle.write("\n")
PY
  split_tool="$pruned_crate/tools/build_archives.py"
fi

echo "==> splitting staging archive with rustcrypto-ffi/tools/build_archives.py"
if ! python3 "$split_tool" "${build_archives_args[@]}"; then
  die "build_archives.py failed for target=$target profile-label=$profile_label"
fi

echo "==> validating manifest and archive checksums"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$tmp_output" "$target" "$cargo_version" "$profile_label" "$policy"

if ! python3 "$split_tool" \
    --target "$target" \
    --profile "$profile" \
    --profile-label "$profile_label" \
    --output "$tmp_output" \
    --verify; then
  die "build_archives.py --verify failed for target=$target profile-label=$profile_label"
fi

if [[ -e "$tmp_output/librust_crypto_ffi.a" ]]; then
  die "aggregate staging archive leaked into bundle output: $tmp_output/librust_crypto_ffi.a"
fi

if ! shared_archive_publish_dir "$tmp_output" "$final_output"; then
  die "failed to publish validated bundle for target=$target profile-label=$profile_label"
fi
tmp_output=""

if [[ "$sync_bundle" -eq 1 ]]; then
  # Install only the validated target; other target bundles are prepared independently.
    echo "==> syncing $target/$profile_label via shared bundle install helpers"
    sync_helper="$work_root/sync_target.nim"
    if [[ "$repo_root" == *'"'* ]]; then
      die "unsupported quote in repository path: $repo_root"
    fi
    cat > "$sync_helper" <<NIM
import std/[os, strutils]
include "$repo_root/src/rustcrypto/tools/rustcrypto_ffi_paths"
include "$repo_root/src/rustcrypto/tools/rustcrypto_ffi_bundle"

let rootPath = paramStr(1)
let targetId = paramStr(2)
let profileLabel = paramStr(3)
let sourceDir = paramStr(4)
let version = versionFromNimble(rootPath)
let allowed = allowedInstalledVersions(rootPath)
discard installBundle(
  sourceDir,
  moduleVendorBundleDir(rootPath, targetId, profileLabel),
  targetId,
  allowed,
  profileLabel,
)
discard installBundle(
  sourceDir,
  cacheBundleDir(version, targetId, profileLabel),
  targetId,
  allowed,
  profileLabel,
)
echo moduleVendorBundleDir(rootPath, targetId, profileLabel) /
  RustCryptoManifestFile
NIM
    if ! (cd "$repo_root" && nim r --hints:off --warnings:off \
        --path:"$repo_root/src/rustcrypto/tools" \
        "$sync_helper" "$repo_root" "$target" "$profile_label" "$final_output"); then
      die "target-scoped bundle sync failed for $target/$profile_label"
    fi
fi

# Record the prepared-bundle identity only after the bundle has been fully
# validated (and synced when --no-sync was not requested).  --no-sync still
# records identity for the validated dist bundle.
echo "==> recording prepared-bundle identity"
prepare_record_args=(
  "$prepared_helper" record
  --repo-root "$repo_root"
  --bundle "$final_output"
  --target "$target"
  --profile "$profile"
  --profile-label "$profile_label"
  --features "$features"
  --policy "$policy"
  --package-version "$nimble_version"
  --identity "$identity_file"
)
if [[ "$no_default_features" -eq 1 ]]; then
  prepare_record_args+=(--no-default-features)
fi
if ! python3 "${prepare_record_args[@]}"; then
  die "failed to record prepared-bundle identity for $target/$profile_label"
fi

echo "built archives: $final_output"
if [[ "$sync_bundle" -eq 1 ]]; then
  echo "synced manifest: $vendor_dir/manifest.json"
fi
