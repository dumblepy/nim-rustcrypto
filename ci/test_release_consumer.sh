#!/usr/bin/env bash
# Release-consumer install check.
#
# Builds the per-algorithm standard (BN254-free) Rust FFI bundles for native
# Linux x86_64, wasm32-unknown-unknown, and wasm32-wasip1, syncs them into the
# package vendor tree under <target>/release, installs rustcrypto into an
# ISOLATED Nimble directory, and builds/runs a sha256 + field_profile consumer
# against that installation without any manual passL flags.  The installed
# standard bundle must contain none of the 9 BN254 archives, and a direct
# legacy BN254 import must fail compile/link without the explicit opt-in.
#
# The global Nimble directory is never used for the install. NIMBLE_DIR and
# XDG_CACHE_HOME point at temporary directories and are removed on exit.
#
# Usage:
#   bash ci/test_release_consumer.sh [--no-prepare-archives]
#   --no-prepare-archives: reuse all three standard dist bundles produced in
#   the same trusted CI workspace; requires strict prepared-bundle identity
#   validation for every target/profile/features/version against the current
#   checkout (missing/stale/wrong-profile/tampered identity or bundle fails),
#   with no fallback or rebuild.  Standalone callers build from source by
#   default and record the prepared-bundle identities after validation.
#
# Optional:
#   RUSTCRYPTO_RELEASE_CONSUMER_KEEP=1  keep the temporary work directory
#   CARGO_TARGET_DIR                    Cargo target directory to reuse
#
# This performs no release publication and no independent audit.
set -euo pipefail

prepare_archives=1
case "$#" in
  0) ;;
  1)
    if [[ "$1" != "--no-prepare-archives" ]]; then
      echo "usage: bash ci/test_release_consumer.sh [--no-prepare-archives]" >&2
      exit 2
    fi
    prepare_archives=0
    ;;
  *)
    echo "usage: bash ci/test_release_consumer.sh [--no-prepare-archives]" >&2
    exit 2
    ;;
esac

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rustcrypto_ffi_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$rustcrypto_ffi_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$repo_root/rustcrypto.nimble" | head -n 1)"
if [[ -z "$version" ]]; then
  echo "failed to read rustcrypto version from rustcrypto.nimble" >&2
  exit 1
fi

prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
if [[ ! -f "$prepared_helper" ]]; then
  echo "missing prepared bundle helper: $prepared_helper" >&2
  exit 1
fi

target_ids=(linux-x86_64 wasm32-unknown-unknown wasm32-wasip1)

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-release-consumer.XXXXXX")"
isolated_nimble="$work_root/nimble"
isolated_cache="$work_root/cache"
consumer_dir="$work_root/consumer"
mkdir -p "$isolated_nimble" "$isolated_cache" "$consumer_dir"

cleanup() {
  local status=$?
  if [[ "${RUSTCRYPTO_RELEASE_CONSUMER_KEEP:-0}" == "1" ]]; then
    echo "kept release-consumer work directory: $work_root" >&2
  else
    rm -rf "$work_root"
  fi
  exit "$status"
}
trap cleanup EXIT

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

file_size() {
  wc -c < "$1" | tr -d '[:space:]'
}

print_artifact() {
  local label="$1"
  local path="$2"
  local sha size
  sha="$(sha256_file "$path")"
  size="$(file_size "$path")"
  printf '%-34s %12s bytes  %s  %s\n' "$label" "$size" "$sha" "$path"
}

find_llvm_tool() {
  local base="$1"
  for candidate in "$base" "$base"-21 "$base"-20 "$base"-19 "$base"-18 "$base"-17; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return
    fi
  done
  local sysroot="" found="" candidate_found="" distro=""
  if ! sysroot="$(rustc --print sysroot 2>/dev/null)"; then
    sysroot=""
  fi
  if [[ -n "$sysroot" ]]; then
    while IFS= read -r candidate_found; do
      if [[ -n "$candidate_found" ]]; then
        found="$candidate_found"
        break
      fi
    done < <(find "$sysroot" -type f -name "$base" 2>/dev/null | sort)
    if [[ -n "$found" ]]; then
      printf '%s\n' "$found"
      return
    fi
  fi
  while IFS= read -r candidate_found; do
    if [[ -n "$candidate_found" ]]; then
      distro="$candidate_found"
    fi
  done < <(find /usr/lib/llvm-*/bin -type f -name "$base" 2>/dev/null | sort -V)
  if [[ -n "$distro" ]]; then
    printf '%s\n' "$distro"
    return
  fi
  return 1
}

find_llvm_tool_optional() {
  local result=""
  if result="$(find_llvm_tool "$1")"; then
    printf '%s\n' "$result"
  fi
}

echo "==> Release consumer check (rustcrypto $version)"
echo "==> Work directory: $work_root"
echo "==> Isolated NIMBLE_DIR: $isolated_nimble"
echo "==> Isolated XDG_CACHE_HOME: $isolated_cache"

if command -v rustup >/dev/null 2>&1; then
  installed_targets="$(rustup target list --installed)"
  for target in wasm32-unknown-unknown wasm32-wasip1; do
    if ! grep -qx "$target" <<<"$installed_targets"; then
      echo "==> Adding rustup target $target"
      rustup target add "$target"
    fi
  done
fi

llvm_nm="$(find_llvm_tool_optional llvm-nm)"
llvm_ar="$(find_llvm_tool_optional llvm-ar)"
if [[ -z "$llvm_nm" || -z "$llvm_ar" ]] && command -v rustup >/dev/null 2>&1; then
  echo "==> Installing rustup llvm-tools-preview for wasm archive splitting"
  rustup component add llvm-tools-preview
  llvm_nm="$(find_llvm_tool_optional llvm-nm)"
  llvm_ar="$(find_llvm_tool_optional llvm-ar)"
fi
if [[ -z "$llvm_nm" || -z "$llvm_ar" ]]; then
  echo "llvm-nm and llvm-ar are required to split wasm archives;" >&2
  echo "install LLVM tools or set NM/AR to compatible binaries." >&2
  exit 1
fi
export NM="$llvm_nm"
export AR="$llvm_ar"

if [[ "$prepare_archives" == "1" ]]; then
  for target in "${target_ids[@]}"; do
    identity_file="$(
      python3 "$prepared_helper" identity-path --repo-root "$repo_root" \
        --target "$target" --profile-label release
    )"
    rm -f "$identity_file"
  done
  echo "==> Build release staging static libraries"
  (
    cd "$rustcrypto_ffi_dir"
    cargo build --locked --release --lib
    cargo build --locked --release --lib --target wasm32-unknown-unknown
    cargo build --locked --release --lib --target wasm32-wasip1
  )
else
  echo "==> Reuse same-workspace release bundles (strict identity validation, no fallback)"
fi

staging_for() {
  case "$1" in
    linux-x86_64) printf '%s\n' "$cargo_target_dir/release/librust_crypto_ffi.a" ;;
    wasm32-unknown-unknown) printf '%s\n' "$cargo_target_dir/wasm32-unknown-unknown/release/librust_crypto_ffi.a" ;;
    wasm32-wasip1) printf '%s\n' "$cargo_target_dir/wasm32-wasip1/release/librust_crypto_ffi.a" ;;
    *) return 1 ;;
  esac
}

for target in "${target_ids[@]}"; do
  bundle="$rustcrypto_ffi_dir/dist/$target/release"
  if [[ "$prepare_archives" == "1" ]]; then
    staging="$(staging_for "$target")"
    if [[ ! -s "$staging" ]]; then
      echo "missing or empty staging staticlib: $staging" >&2
      exit 1
    fi
    echo "==> Split $target"
    rm -rf "$bundle"
    python3 "$rustcrypto_ffi_dir/tools/build_archives.py" \
      --target "$target" \
      --profile release \
      --staging "$staging"
  else
    echo "==> Validate prepared-bundle identity for $target/release"
    python3 "$prepared_helper" verify \
      --repo-root "$repo_root" \
      --bundle "$bundle" \
      --target "$target" \
      --profile release \
      --profile-label release \
      --features "" \
      --policy standard \
      --package-version "$version"
  fi
  bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$bundle" "$target" "$version" release standard
  if [[ "$prepare_archives" == "1" ]]; then
    echo "==> Record prepared-bundle identity for $target/release"
    python3 "$prepared_helper" record \
      --repo-root "$repo_root" \
      --bundle "$bundle" \
      --target "$target" \
      --profile release \
      --profile-label release \
      --features "" \
      --policy standard \
      --package-version "$version"
  fi
done

echo "==> Sync archive bundles into package vendor path"
module_vendor="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi"
for target in "${target_ids[@]}"; do
  src="$rustcrypto_ffi_dir/dist/$target/release"
  dst="$module_vendor/$target/release"
  rm -rf "$dst"
  mkdir -p "$(dirname "$dst")"
  cp -a "$src" "$dst"
  rm -f "$module_vendor/$target/librust_crypto_ffi.a"
  find "$module_vendor/$target" -maxdepth 1 -type f \
    -name 'librust_crypto_ffi-*.a' -delete
done

bundle_archive_files() {
  python3 - "$1" <<'PY'
import json
import pathlib
import sys

manifest = json.loads((pathlib.Path(sys.argv[1]) / "manifest.json").read_text())
for entry in sorted(manifest["archives"].values(), key=lambda item: item["file"]):
    print(entry["file"])
PY
}

echo "==> Build artifacts"
for target in "${target_ids[@]}"; do
  bundle="$module_vendor/$target/release"
  test -s "$bundle/manifest.json"
  while IFS= read -r archive; do
    print_artifact "$target/$archive" "$bundle/$archive"
  done < <(bundle_archive_files "$bundle")
done

# Seed the package list from the existing Nimble directory when available.
# This keeps the isolated install offline and avoids a package-list download.
source_nimble_dir="${NIMBLE_DIR:-$HOME/.nimble}"
seeded_package_list=0
for package_list in packages.json packages_official.json packages_temp.json; do
  if [[ -f "$source_nimble_dir/$package_list" ]]; then
    cp "$source_nimble_dir/$package_list" "$isolated_nimble/$package_list"
    seeded_package_list=1
  fi
done

nimble_install_args=(-y)
if [[ "$seeded_package_list" == "1" ]]; then
  nimble_install_args+=(--offline)
fi

echo "==> Install rustcrypto into isolated Nimble directory"
# Nimble 0.24.1 rejects `nimble install /path` as an unsatisfiable path
# dependency, so install the local package from its own directory.  Stage only
# the package source tree (nimble manifest + src/, including the validated
# vendor bundles) so local `target/` build outputs are never copied into
# Nimble's buildtemp; the install still executes the package's own
# rustcrypto.nimble `before install` offline bundle validation.
nimble_package="$work_root/package"
mkdir -p "$nimble_package"
cp "$repo_root/rustcrypto.nimble" "$nimble_package/rustcrypto.nimble"
cp -a "$repo_root/src" "$nimble_package/src"
(
  cd "$nimble_package"
  NIMBLE_DIR="$isolated_nimble" \
    XDG_CACHE_HOME="$isolated_cache" \
    nimble install "${nimble_install_args[@]}"
)

installed_packages=()
while IFS= read -r installed; do
  installed_packages+=("$installed")
done < <(find "$isolated_nimble/pkgs2" -mindepth 1 -maxdepth 1 -type d -name "rustcrypto-$version-*" 2>/dev/null | sort)
if [[ "${#installed_packages[@]}" -ne 1 ]]; then
  echo "expected exactly one isolated rustcrypto $version installation, found ${#installed_packages[@]}" >&2
  printf '  %s\n' "${installed_packages[@]:-}" >&2
  exit 1
fi
installed_pkg="${installed_packages[0]}"
echo "==> Installed package: $installed_pkg"

echo "==> Verify installed package bundles (standard: no BN254 archives)"
installed_vendor="$installed_pkg/rustcrypto/vendor/rustcrypto-ffi"
standard_forbidden_archives=(
  bn254 bn254_field poseidon poseidon2 groth16
  groth16_prover plonk_bn254 halo2_kzg halo2_ipa
)
for target in "${target_ids[@]}"; do
  module_bundle="$module_vendor/$target/release"
  installed_bundle="$installed_vendor/$target/release"
  if [[ ! -s "$installed_bundle/manifest.json" ]]; then
    echo "installed package is missing manifest: $installed_bundle/manifest.json" >&2
    exit 1
  fi
  python3 - "$installed_bundle/manifest.json" "${standard_forbidden_archives[@]}" <<'PY'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
archives = set(manifest.get("archives", {}))
algorithms = set(manifest.get("algorithms", []))
bad = sorted(set(sys.argv[2:]) & (archives | algorithms))
if bad:
    raise SystemExit(f"installed standard manifest contains BN254 archives: {bad}")
for archive_id in ("sha256", "field_profile", "common"):
    if archive_id not in archives:
        raise SystemExit(f"installed standard manifest is missing required archive {archive_id}")
PY
  for archive_id in "${standard_forbidden_archives[@]}"; do
    if [[ -e "$installed_bundle/librust_crypto_ffi_${archive_id}.a" ]]; then
      echo "installed standard bundle contains forbidden BN254 archive: $archive_id" >&2
      exit 1
    fi
  done
  while IFS= read -r archive; do
    installed_archive="$installed_bundle/$archive"
    if [[ ! -s "$installed_archive" ]]; then
      echo "installed package is missing archive: $installed_archive" >&2
      exit 1
    fi
    if [[ "$(sha256_file "$installed_archive")" != "$(sha256_file "$module_bundle/$archive")" ]]; then
      echo "installed archive does not match the synced archive: $installed_archive" >&2
      exit 1
    fi
    print_artifact "installed $target/$archive" "$installed_archive"
  done < <(bundle_archive_files "$installed_bundle")
  if [[ -e "$installed_vendor/$target/librust_crypto_ffi.a" || -e "$installed_vendor/$target/librust_crypto_ffi-$target.a" ]]; then
    echo "installed package still contains an old aggregate archive for $target" >&2
    exit 1
  fi
done

echo "==> Verify rustcrypto_ffi_paths resolves every installed target manifest"
for target in "${target_ids[@]}"; do
  expected_manifest="$installed_vendor/$target/release/manifest.json"
  resolved_manifest="$(
    XDG_CACHE_HOME="$isolated_cache" \
      nim r --hints:off --warnings:off \
      "$installed_pkg/rustcrypto/tools/resolve_rustcrypto_ffi.nim" \
      --manifest-path --profile=release -- "$target"
  )"
  resolved_manifest="$(printf '%s' "$resolved_manifest" | tail -n 1 | tr -d '\r' | sed "s/^'//; s/'$//")"
  if [[ "$resolved_manifest" != "$expected_manifest" ]]; then
    echo "resolver returned unexpected manifest for $target" >&2
    echo "  expected: $expected_manifest" >&2
    echo "  actual:   $resolved_manifest" >&2
    exit 1
  fi
  echo "  $target -> $resolved_manifest"
  # The resolver runs on the host, but linker arguments must follow the
  # requested target. Cover both the per-algorithm and aggregate interfaces.
  for mode in --link-table --all-link-args; do
    args="$(
      XDG_CACHE_HOME="$isolated_cache" \
        nim r --hints:off --warnings:off \
        "$installed_pkg/rustcrypto/tools/resolve_rustcrypto_ffi.nim" \
        "$mode" --profile=release --algorithm=sha256 -- "$target"
    )"
    if [[ "$target" == linux-x86_64 ]]; then
      grep -qF -- '-Wl,--start-group' <<<"$args"
      grep -qF -- '-Wl,--end-group' <<<"$args"
    else
      grep -qF -- '-Wl,--gc-sections' <<<"$args"
      if grep -Eq -- '(-Wl,--(start|end)-group|-Wl,-dead_strip)' <<<"$args"; then
        echo "invalid wasm-ld options for $target ($mode): $args" >&2
        exit 1
      fi
    fi
  done
done

echo "==> Create standard BN254-free consumer (sha256 + field_profile, no manual passL)"
cat > "$consumer_dir/consumer.nimble" <<'EOF'
version = "0.1.0"
author = "CI"
description = "rustcrypto release consumer smoke test"
license = "MIT"
srcDir = "."
bin = @["consumer"]
requires "nim >= 2.0.0"
requires "rustcrypto >= 0.1.0"
EOF

cat > "$consumer_dir/main.nim" <<'EOF'
import rustcrypto/algorithm/sha256
import rustcrypto/algorithm/field_profile
import rustcrypto/algorithm/ffi

doAssert sha256Hex("abc") ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

let zero: array[32, byte] = default(array[32, byte])
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
let goldilocks = [1'u8, 0, 0, 0, 0, 0, 0, 0]
doAssert FieldProfile.validate(fpGoldilocks, goldilocks)
doAssert FieldProfile.statusRaw(99'u32, zero) == fpsUnsupportedProfile

echo "verification: true"
EOF

if grep -Eq -- '(--passL|passL|rustCrypto[A-Za-z]*Archive|librust_crypto_ffi)' \
  "$consumer_dir/main.nim" "$consumer_dir/consumer.nimble"; then
  echo "consumer must not use manual passL or a raw archive name" >&2
  exit 1
fi

echo "==> Build consumer with isolated Nimble dependency resolution"
if ! (
  cd "$consumer_dir"
  NIMBLE_DIR="$isolated_nimble" \
    XDG_CACHE_HOME="$isolated_cache" \
    nimble c -y --offline --hints:off --warnings:off -o:consumer main.nim
); then
  echo "nimble c failed to resolve the installed package; failing closed without explicit --path fallback" >&2
  exit 1
fi

if [[ ! -x "$consumer_dir/consumer" ]]; then
  echo "consumer was not built: $consumer_dir/consumer" >&2
  exit 1
fi

echo "==> Run consumer"
consumer_output="$work_root/consumer.out"
(
  cd "$consumer_dir"
  ./consumer
) | tee "$consumer_output"

if ! grep -qx 'verification: true' "$consumer_output"; then
  echo "consumer did not report a successful sha256 + field_profile smoke" >&2
  exit 1
fi

echo "==> Verify direct legacy BN254 import fails against the standard installation"
cat > "$work_root/legacy_import_fail.nim" <<'NIM'
import rustcrypto/algorithm/bn254

var point: Bn254G1
doAssert Bn254.isValidG1(point)
NIM
if nim c --hints:off --warnings:off --path:"$installed_pkg" \
  -o:"$work_root/legacy_import_fail" "$work_root/legacy_import_fail.nim" \
  >"$work_root/legacy_import_fail.log" 2>&1; then
  echo "direct legacy BN254 import unexpectedly compiled without an opt-in define" >&2
  exit 1
fi
if ! grep -Eq 'rustcryptoBn254Legacy|bn254-legacy|opt-in' \
  "$work_root/legacy_import_fail.log"; then
  cat "$work_root/legacy_import_fail.log" >&2
  echo "legacy import failure did not include the explicit opt-in message" >&2
  exit 1
fi
if nim c --hints:off --warnings:off -d:rustcryptoBn254Legacy \
  --path:"$installed_pkg" \
  -o:"$work_root/legacy_import_fail_define" "$work_root/legacy_import_fail.nim" \
  >"$work_root/legacy_import_fail_define.log" 2>&1; then
  echo "legacy BN254 import unexpectedly linked against the standard installation" >&2
  exit 1
fi
if ! grep -q 'bn254' "$work_root/legacy_import_fail_define.log"; then
  cat "$work_root/legacy_import_fail_define.log" >&2
  echo "legacy import against standard bundle failed without a bn254 resolution error" >&2
  exit 1
fi

echo "==> Release consumer check passed"
