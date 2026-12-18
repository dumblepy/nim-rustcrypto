#!/usr/bin/env bash
# Release-consumer install check.
#
# Builds the per-algorithm standard (BN254-free) Rust FFI bundles for native
# Linux x86_64, wasm32-unknown-unknown, and wasm32-wasip1, syncs them into the
# package vendor tree under <target>/release, installs rustcrypto into an
# ISOLATED Nimble directory, and builds/runs a sha256 + field_profile consumer
# against that installation without any manual passL flags.  The installed
# standard bundle must contain none of the 9 forbidden archives (the 7 retired
# BN254 backend archives plus the independent bn254 / bn254_field archives).
#
# The standard-only installation must fail closed for BN254:
#   * a direct import of rustcrypto/algorithm/bn254 without a define fails at
#     compile time and names the -d:rustcryptoBn254 opt-in,
#   * the retired -d:rustcryptoBn254Legacy define fails with its removed-define
#     compile-time diagnostic (not a link-resolution failure), and
#   * -d:rustcryptoBn254 against the standard-only installation fails link
#     resolution because the standard manifest has no bn254 archive.
#
# When the independent BN254 standalone bundle is built/requested (the default
# for source builds, --with-bn254, or auto-detected prepared bundles), a fresh
# second isolated Nimble install contains both the standard <target>/release
# and independent <target>/bn254 bundles.  That standard+BN254 coexistence
# installation compiles/runs both the standard consumer and a BN254 consumer
# with -d:rustcryptoBn254.
#
# Old retired BN254 cache entries are seeded under the isolated cache and must
# remain untouched and unused by the new installation/consumer paths.
#
# The global Nimble directory is never used for the install. NIMBLE_DIR and
# XDG_CACHE_HOME point at temporary directories and are removed on exit.
#
# Usage:
#   bash ci/test_release_consumer.sh [--no-prepare-archives] [--with-bn254]
#   --no-prepare-archives: reuse all three standard dist bundles produced in
#   the same trusted CI workspace; requires strict prepared-bundle identity
#   validation for every target/profile/features/version against the current
#   checkout (missing/stale/wrong-profile/tampered identity or bundle fails),
#   with no fallback or rebuild.  The independent bn254 bundles are reused when
#   all three prepared target/bn254 bundles are present (and strictly verified)
#   or when --with-bn254 is given.  Standalone callers build from source by
#   default (standard + independent BN254) and record the prepared-bundle
#   identities after validation.
#   --with-bn254: require the independent BN254 standalone phase.  With
#   --no-prepare-archives this requires exact prepared identity sidecars for
#   all three target/bn254 bundles; missing/stale bundles fail closed.
#
# Optional:
#   RUSTCRYPTO_RELEASE_CONSUMER_KEEP=1  keep the temporary work directory
#   CARGO_TARGET_DIR                    Cargo target directory to reuse
#
# This performs no release publication and no independent audit.
set -euo pipefail

prepare_archives=1
require_bn254=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --no-prepare-archives)
      prepare_archives=0
      ;;
    --with-bn254|--bn254|--include-bn254)
      require_bn254=1
      ;;
    *)
      echo "usage: bash ci/test_release_consumer.sh [--no-prepare-archives] [--with-bn254]" >&2
      exit 2
      ;;
  esac
  shift
done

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
bn254_profile="bn254"
bn254_features="minimal,bn254"
bn254_archive_ids=(bn254 bn254_field field_profile common)
# 7 retired BN254 backend archive IDs + independent bn254 / bn254_field.
standard_forbidden_archives=(
  bn254 bn254_field poseidon poseidon2 groth16
  groth16_prover plonk_bn254 halo2_kzg halo2_ipa
)

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-release-consumer.XXXXXX")"
isolated_nimble="$work_root/nimble"
isolated_nimble_bn254="$work_root/nimble-bn254"
isolated_cache="$work_root/cache"
consumer_dir="$work_root/consumer"
consumer_bn254_dir="$work_root/consumer-bn254"
module_vendor="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi"
mkdir -p "$isolated_nimble" "$isolated_nimble_bn254" "$isolated_cache" \
  "$consumer_dir" "$consumer_bn254_dir"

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

fail() {
  echo "release-consumer: ERROR: $*" >&2
  exit 1
}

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

verify_standard_manifest() {
  # <manifest.json> <target> <label>
  python3 - "$1" "$2" "$3" "$version" \
    "$rustcrypto_ffi_dir/tools/archives.json" \
    "${standard_forbidden_archives[@]}" <<'PY'
import json
import pathlib
import sys

manifest_path = pathlib.Path(sys.argv[1])
target = sys.argv[2]
label = sys.argv[3]
version = sys.argv[4]
archives_config_path = pathlib.Path(sys.argv[5])
forbidden = set(sys.argv[6:])

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
if manifest.get("schemaVersion") != 1:
    raise SystemExit(f"{label}: schemaVersion must be 1, found {manifest.get('schemaVersion')!r}")
if manifest.get("package") != "rustcrypto-ffi":
    raise SystemExit(f"{label}: package must be rustcrypto-ffi")
if manifest.get("target") != target:
    raise SystemExit(f"{label}: target mismatch: {manifest.get('target')!r} != {target!r}")
if manifest.get("profile") != "release":
    raise SystemExit(f"{label}: profile must be release, found {manifest.get('profile')!r}")
if str(manifest.get("packageVersion")) != version:
    raise SystemExit(
        f"{label}: packageVersion mismatch: {manifest.get('packageVersion')!r} != {version!r}"
    )

config = json.loads(archives_config_path.read_text(encoding="utf-8"))
config_algorithms = config.get("algorithms")
if not isinstance(config_algorithms, list) or not config_algorithms:
    raise SystemExit(f"archives config has no algorithms list: {archives_config_path}")
expected_algorithms = {
    entry["id"]
    for entry in config_algorithms
    if isinstance(entry, dict) and entry.get("id") and not entry.get("optional", False)
}
for required_id in ("sha256", "field_profile"):
    if required_id not in expected_algorithms:
        raise SystemExit(
            f"archives config standard inventory is missing required archive {required_id!r}"
        )
common_id = config.get("commonArchive", "common")
expected_archives = expected_algorithms | {common_id}

archives = manifest.get("archives")
algorithms = manifest.get("algorithms")
if not isinstance(archives, dict) or not isinstance(algorithms, list):
    raise SystemExit(f"{label}: manifest archives/algorithms have invalid types")
if manifest.get("commonArchive") != common_id:
    raise SystemExit(f"{label}: commonArchive must be {common_id!r}")
if set(archives) != expected_archives:
    raise SystemExit(
        f"{label}: archives manifest inventory mismatch: "
        f"missing={sorted(expected_archives - set(archives))} "
        f"extra={sorted(set(archives) - expected_archives)}"
    )
if set(algorithms) != expected_algorithms:
    raise SystemExit(
        f"{label}: algorithms inventory mismatch: "
        f"missing={sorted(expected_algorithms - set(algorithms))} "
        f"extra={sorted(set(algorithms) - expected_algorithms)}"
    )

bad = sorted(forbidden & (set(archives) | set(algorithms)))
if bad:
    raise SystemExit(f"{label}: standard manifest contains forbidden BN254/retired archives: {bad}")

symbol_owners = manifest.get("symbolOwners")
if not isinstance(symbol_owners, dict):
    raise SystemExit(f"{label}: symbolOwners must be an object")

listed_symbols = set()
required_roots = {
    "sha256": {"rustcrypto_sha256"},
    "field_profile": {
        "rustcrypto_field_profile_canonical_len",
        "rustcrypto_field_profile_validate",
    },
}
for archive_id, entry in sorted(archives.items()):
    if not isinstance(entry, dict):
        raise SystemExit(f"{label}: archives[{archive_id!r}] must be an object")
    file_name = entry.get("file")
    expected_file = f"librust_crypto_ffi_{archive_id}.a"
    if file_name != expected_file:
        raise SystemExit(
            f"{label}: archives[{archive_id!r}].file must be {expected_file!r}, found {file_name!r}"
        )
    symbols = entry.get("symbols")
    if not isinstance(symbols, list):
        raise SystemExit(f"{label}: archives[{archive_id!r}].symbols must be a list")
    if archive_id != common_id and not symbols:
        raise SystemExit(f"{label}: archive {archive_id!r} has no owned C ABI roots")
    for symbol in symbols:
        if not isinstance(symbol, str):
            raise SystemExit(f"{label}: non-string symbol in {archive_id!r}")
        if symbol in listed_symbols:
            raise SystemExit(f"{label}: duplicate symbol ownership entry {symbol!r}")
        listed_symbols.add(symbol)
        if symbol_owners.get(symbol) != archive_id:
            raise SystemExit(
                f"{label}: symbolOwners[{symbol!r}] must be {archive_id!r}, "
                f"found {symbol_owners.get(symbol)!r}"
            )
    required = required_roots.get(archive_id, set())
    missing_roots = sorted(required - set(symbols))
    if missing_roots:
        raise SystemExit(
            f"{label}: archive {archive_id!r} is missing expected owned roots: {missing_roots}"
        )
if set(symbol_owners) != listed_symbols:
    raise SystemExit(
        f"{label}: symbolOwners must exactly cover manifest archive symbols "
        f"(extra={sorted(set(symbol_owners) - listed_symbols)[:8]}, "
        f"missing={sorted(listed_symbols - set(symbol_owners))[:8]})"
    )
print(f"standard manifest inventory OK: {label} archives={len(archives)} roots={len(symbol_owners)}")
PY
}

verify_bn254_manifest() {
  # <manifest.json> <target> <label>
  python3 - "$1" "$2" "$3" "$version" \
    "${standard_forbidden_archives[@]}" <<'PY'
import json
import pathlib
import sys

manifest_path = pathlib.Path(sys.argv[1])
target = sys.argv[2]
label = sys.argv[3]
version = sys.argv[4]
forbidden = set(sys.argv[5:])

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
if manifest.get("schemaVersion") != 1:
    raise SystemExit(f"{label}: schemaVersion must be 1, found {manifest.get('schemaVersion')!r}")
if manifest.get("package") != "rustcrypto-ffi":
    raise SystemExit(f"{label}: package must be rustcrypto-ffi")
if manifest.get("target") != target:
    raise SystemExit(f"{label}: target mismatch: {manifest.get('target')!r} != {target!r}")
if manifest.get("profile") != "bn254":
    raise SystemExit(f"{label}: profile must be bn254, found {manifest.get('profile')!r}")
if str(manifest.get("packageVersion")) != version:
    raise SystemExit(
        f"{label}: packageVersion mismatch: {manifest.get('packageVersion')!r} != {version!r}"
    )

expected_algorithms = {"bn254", "bn254_field", "field_profile"}
expected_archives = expected_algorithms | {"common"}
archives = manifest.get("archives")
algorithms = manifest.get("algorithms")
if not isinstance(archives, dict) or not isinstance(algorithms, list):
    raise SystemExit(f"{label}: manifest archives/algorithms have invalid types")
if manifest.get("commonArchive") != "common":
    raise SystemExit(f"{label}: commonArchive must be common")
if set(archives) != expected_archives:
    raise SystemExit(
        f"{label}: bn254 archives must be exactly {sorted(expected_archives)}; "
        f"missing={sorted(expected_archives - set(archives))} "
        f"extra={sorted(set(archives) - expected_archives)}"
    )
if set(algorithms) != expected_algorithms:
    raise SystemExit(
        f"{label}: bn254 algorithms must be exactly {sorted(expected_algorithms)}; "
        f"missing={sorted(expected_algorithms - set(algorithms))} "
        f"extra={sorted(set(algorithms) - expected_algorithms)}"
    )

retired_forbidden = forbidden - {"bn254", "bn254_field"}
bad = sorted(retired_forbidden & (set(archives) | set(algorithms)))
if bad:
    raise SystemExit(f"{label}: bn254 manifest contains retired archives: {bad}")

symbol_owners = manifest.get("symbolOwners")
if not isinstance(symbol_owners, dict):
    raise SystemExit(f"{label}: symbolOwners must be an object")
required_roots = {
    "bn254": {
        "rustcrypto_bn254_fr_validate",
        "rustcrypto_bn254_g1_validate",
        "rustcrypto_bn254_g2_validate",
    },
    "bn254_field": {
        "rustcrypto_bn254_field_fr_validate",
        "rustcrypto_bn254_field_profile_id",
        "rustcrypto_bn254_field_codec_version",
    },
    "field_profile": {
        "rustcrypto_field_profile_canonical_len",
        "rustcrypto_field_profile_validate",
    },
}
listed_symbols = set()
for archive_id, entry in sorted(archives.items()):
    if not isinstance(entry, dict):
        raise SystemExit(f"{label}: archives[{archive_id!r}] must be an object")
    expected_file = f"librust_crypto_ffi_{archive_id}.a"
    if entry.get("file") != expected_file:
        raise SystemExit(
            f"{label}: archives[{archive_id!r}].file must be {expected_file!r}, "
            f"found {entry.get('file')!r}"
        )
    symbols = entry.get("symbols")
    if not isinstance(symbols, list):
        raise SystemExit(f"{label}: archives[{archive_id!r}].symbols must be a list")
    if archive_id != "common" and not symbols:
        raise SystemExit(f"{label}: archive {archive_id!r} has no owned C ABI roots")
    for symbol in symbols:
        if not isinstance(symbol, str):
            raise SystemExit(f"{label}: non-string symbol in {archive_id!r}")
        if symbol in listed_symbols:
            raise SystemExit(f"{label}: duplicate symbol ownership entry {symbol!r}")
        listed_symbols.add(symbol)
        if symbol_owners.get(symbol) != archive_id:
            raise SystemExit(
                f"{label}: symbolOwners[{symbol!r}] must be {archive_id!r}, "
                f"found {symbol_owners.get(symbol)!r}"
            )
    missing_roots = sorted(required_roots.get(archive_id, set()) - set(symbols))
    if missing_roots:
        raise SystemExit(
            f"{label}: archive {archive_id!r} is missing expected owned roots: {missing_roots}"
        )
if set(symbol_owners) != listed_symbols:
    raise SystemExit(
        f"{label}: symbolOwners must exactly cover manifest archive symbols "
        f"(extra={sorted(set(symbol_owners) - listed_symbols)[:8]}, "
        f"missing={sorted(listed_symbols - set(symbol_owners))[:8]})"
    )
print(f"bn254 manifest inventory OK: {label} archives={len(archives)} roots={len(symbol_owners)}")
PY
}

verify_bundle_archive_files() {
  # <bundle-dir> <section-label>
  local bundle="$1"
  local section="$2"
  local archive
  while IFS= read -r archive; do
    if [[ ! -s "$bundle/$archive" ]]; then
      fail "missing or empty archive: $bundle/$archive"
    fi
    print_artifact "$section/$archive" "$bundle/$archive"
  done < <(bundle_archive_files "$bundle")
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

# Seed old retired BN254 cache entries before any install.  New code must not
# select, delete, overwrite, or fall back to these entries.
stale_cache_root="$isolated_cache/rustcrypto/ffi/v$version"
stale_tracked_files=()
for target in "${target_ids[@]}"; do
  for retired_profile in legacy field-only bn254-legacy bn254-field-only; do
    stale_dir="$stale_cache_root/$target/$retired_profile"
    mkdir -p "$stale_dir"
    printf '{"stale":"retired-bn254-cache","profile":"%s"}\n' "$retired_profile" \
      > "$stale_dir/manifest.json"
    printf 'stale legacy archive\n' > "$stale_dir/librust_crypto_ffi_bn254.a"
    stale_tracked_files+=(
      "$stale_dir/manifest.json"
      "$stale_dir/librust_crypto_ffi_bn254.a"
    )
  done
  stale_asset="$stale_cache_root/$target/librust_crypto_ffi_bn254_legacy.a"
  printf 'stale legacy asset\n' > "$stale_asset"
  stale_tracked_files+=("$stale_asset")
done

snapshot_stale_cache() {
  local output="$1"
  local file
  : > "$output"
  for file in "${stale_tracked_files[@]}"; do
    if [[ ! -f "$file" ]]; then
      fail "stale legacy cache fixture disappeared: $file"
    fi
    printf '%s  %s\n' "$(sha256_file "$file")" "$file" >> "$output"
  done
}

assert_stale_cache_unchanged() {
  local phase="$1"
  local after="$work_root/stale-cache-$phase.sha256"
  snapshot_stale_cache "$after"
  if ! cmp -s "$work_root/stale-cache-before.sha256" "$after"; then
    echo "stale legacy BN254 cache changed during $phase" >&2
    cat "$work_root/stale-cache-before.sha256" >&2
    cat "$after" >&2
    exit 1
  fi
}

snapshot_stale_cache "$work_root/stale-cache-before.sha256"

# Decide whether the independent BN254 standalone phase runs.  Source builds
# exercise it by default; prepared reuse auto-detects a complete prepared set
# or requires it explicitly via --with-bn254.
bn254_enabled=0
if [[ "$require_bn254" == "1" ]]; then
  bn254_enabled=1
elif [[ "$prepare_archives" == "1" ]]; then
  bn254_enabled=1
else
  bn254_present=0
  for target in "${target_ids[@]}"; do
    if [[ -f "$rustcrypto_ffi_dir/dist/$target/$bn254_profile/manifest.json" ]]; then
      bn254_present=$((bn254_present + 1))
    fi
  done
  if [[ "$bn254_present" -eq "${#target_ids[@]}" ]]; then
    bn254_enabled=1
  elif [[ "$bn254_present" -ne 0 ]]; then
    fail "inconsistent prepared bn254 bundles: found $bn254_present/${#target_ids[@]} target/$bn254_profile manifests"
  fi
fi
if [[ "$bn254_enabled" == "1" ]]; then
  echo "==> Independent BN254 consumer phase: enabled"
else
  echo "==> Independent BN254 consumer phase: no prepared bn254 bundle present; skipping positive phase"
fi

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
  echo "==> Reuse same-workspace standard release bundles (strict identity validation, no fallback)"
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
    echo "==> Split $target (standard release)"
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

if [[ "$bn254_enabled" == "1" ]]; then
  if [[ "$prepare_archives" == "1" ]]; then
    for target in "${target_ids[@]}"; do
      identity_file="$(
        python3 "$prepared_helper" identity-path --repo-root "$repo_root" \
          --target "$target" --profile-label "$bn254_profile"
      )"
      rm -f "$identity_file"
    done
    echo "==> Build independent bn254 staging bundles (--no-default-features --features minimal,bn254)"
    for target in "${target_ids[@]}"; do
      echo "==> Build/split $target (independent bn254)"
      bash "$repo_root/ci/build_test_archives.sh" \
        --target "$target" \
        --profile release \
        --no-default-features --features "$bn254_features" \
        --profile-label "$bn254_profile" \
        --policy "$bn254_profile" \
        --no-sync
      bundle="$rustcrypto_ffi_dir/dist/$target/$bn254_profile"
      [[ -s "$bundle/manifest.json" ]] || {
        echo "missing bn254 manifest after build: $bundle/manifest.json" >&2
        exit 1
      }
      bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
        "$bundle" "$target" "$version" "$bn254_profile" "$bn254_profile"
    done
  else
    for target in "${target_ids[@]}"; do
      bundle="$rustcrypto_ffi_dir/dist/$target/$bn254_profile"
      if [[ ! -s "$bundle/manifest.json" ]]; then
        fail "required prepared bn254 bundle is missing: $bundle/manifest.json"
      fi
      echo "==> Validate prepared-bundle identity for $target/$bn254_profile"
      python3 "$prepared_helper" verify \
        --repo-root "$repo_root" \
        --bundle "$bundle" \
        --target "$target" \
        --profile release \
        --profile-label "$bn254_profile" \
        --features "$bn254_features" \
        --no-default-features \
        --policy "$bn254_profile" \
        --package-version "$version"
      bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
        "$bundle" "$target" "$version" "$bn254_profile" "$bn254_profile"
    done
  fi
fi

echo "==> Sync standard archive bundles into package vendor path"
for target in "${target_ids[@]}"; do
  src="$rustcrypto_ffi_dir/dist/$target/release"
  dst="$module_vendor/$target/release"
  rm -rf "$dst"
  mkdir -p "$(dirname "$dst")"
  cp -a "$src" "$dst"
  rm -f "$module_vendor/$target/librust_crypto_ffi.a"
  find "$module_vendor/$target" -maxdepth 1 -type f \
    -name 'librust_crypto_ffi-*.a' -delete
  # Standard-only installation must not inherit independent or retired BN254
  # profile bundles from the working tree.
  rm -rf \
    "$module_vendor/$target/$bn254_profile" \
    "$module_vendor/$target/legacy" \
    "$module_vendor/$target/field-only" \
    "$module_vendor/$target/bn254-legacy" \
    "$module_vendor/$target/bn254-field-only"
done

echo "==> Build artifacts (standard)"
for target in "${target_ids[@]}"; do
  bundle="$module_vendor/$target/release"
  test -s "$bundle/manifest.json"
  verify_bundle_archive_files "$bundle" "$target"
done

seed_package_lists() {
  local destination="$1"
  local source_nimble_dir="${NIMBLE_DIR:-$HOME/.nimble}"
  local package_list
  local seeded="0"
  for package_list in packages.json packages_official.json packages_temp.json; do
    if [[ -f "$source_nimble_dir/$package_list" ]]; then
      cp "$source_nimble_dir/$package_list" "$destination/$package_list"
      seeded="1"
    fi
  done
  if [[ "$seeded" == "1" ]]; then
    printf '1\n'
  else
    printf '0\n'
  fi
}

install_package_into() {
  # <nimble-dir> <package-dir> <label>
  local nimble_dir="$1"
  local package_dir="$2"
  local label="$3"
  local seeded
  seeded="$(seed_package_lists "$nimble_dir")"
  local nimble_install_args=(-y)
  if [[ "$seeded" == "1" ]]; then
    nimble_install_args+=(--offline)
  fi
  if ! (
    cd "$package_dir"
    NIMBLE_DIR="$nimble_dir" \
      XDG_CACHE_HOME="$isolated_cache" \
      nimble install "${nimble_install_args[@]}"
  ); then
    fail "nimble install failed for $label"
  fi
}

locate_installed_package() {
  # <nimble-dir> <label>
  local nimble_dir="$1"
  local label="$2"
  local installed_packages=()
  local installed
  while IFS= read -r installed; do
    installed_packages+=("$installed")
  done < <(find "$nimble_dir/pkgs2" -mindepth 1 -maxdepth 1 -type d -name "rustcrypto-$version-*" 2>/dev/null | sort)
  if [[ "${#installed_packages[@]}" -ne 1 ]]; then
    echo "expected exactly one isolated rustcrypto $version installation ($label), found ${#installed_packages[@]}" >&2
    printf '  %s\n' "${installed_packages[@]:-}" >&2
    exit 1
  fi
  printf '%s\n' "${installed_packages[0]}"
}

echo "==> Install rustcrypto (standard-only) into isolated Nimble directory"
nimble_package="$work_root/package"
mkdir -p "$nimble_package"
cp "$repo_root/rustcrypto.nimble" "$nimble_package/rustcrypto.nimble"
cp -a "$repo_root/src" "$nimble_package/src"
install_package_into "$isolated_nimble" "$nimble_package" "standard-only"
installed_pkg="$(locate_installed_package "$isolated_nimble" "standard-only")"
echo "==> Installed package (standard-only): $installed_pkg"

echo "==> Verify installed standard package bundles (no BN254 archives)"
installed_vendor="$installed_pkg/rustcrypto/vendor/rustcrypto-ffi"
for target in "${target_ids[@]}"; do
  module_bundle="$module_vendor/$target/release"
  installed_bundle="$installed_vendor/$target/release"
  if [[ ! -s "$installed_bundle/manifest.json" ]]; then
    echo "installed package is missing manifest: $installed_bundle/manifest.json" >&2
    exit 1
  fi
  verify_standard_manifest "$installed_bundle/manifest.json" "$target" "$target/release"
  for archive_id in "${standard_forbidden_archives[@]}"; do
    if [[ -e "$installed_bundle/librust_crypto_ffi_${archive_id}.a" ]]; then
      echo "installed standard bundle contains forbidden BN254/retired archive: $archive_id" >&2
      exit 1
    fi
  done
  for forbidden_profile in bn254 legacy field-only bn254-legacy bn254-field-only; do
    if [[ -e "$installed_vendor/$target/$forbidden_profile" ]]; then
      echo "standard-only installation unexpectedly contains profile bundle: $target/$forbidden_profile" >&2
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

echo "==> Verify rustcrypto_ffi_paths resolves every installed standard target manifest"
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
    if grep -qF -- 'librust_crypto_ffi_bn254' <<<"$args"; then
      echo "standard sha256 link args unexpectedly include BN254 archive ($target $mode): $args" >&2
      exit 1
    fi
  done
done

echo "==> Verify resolver fails closed for bn254 against standard-only installation"
for target in "${target_ids[@]}"; do
  resolve_log="$work_root/resolve-bn254-standard-$target.log"
  if XDG_CACHE_HOME="$isolated_cache" \
    nim r --hints:off --warnings:off \
    "$installed_pkg/rustcrypto/tools/resolve_rustcrypto_ffi.nim" \
    --manifest-path --profile="$bn254_profile" -- "$target" \
    >"$resolve_log" 2>&1; then
    cat "$resolve_log" >&2
    echo "resolver unexpectedly resolved a bn254 manifest from the standard-only installation for $target" >&2
    exit 1
  fi
  if ! grep -Eq '(bn254|not found|missing|no valid|profile)' "$resolve_log"; then
    cat "$resolve_log" >&2
    echo "standard-only bn254 resolution failure lacked a bn254/profile diagnostic for $target" >&2
    exit 1
  fi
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

echo "==> Build standard consumer with isolated Nimble dependency resolution"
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

echo "==> Run standard consumer"
consumer_output="$work_root/consumer.out"
(
  cd "$consumer_dir"
  ./consumer
) | tee "$consumer_output"

if ! grep -qx 'verification: true' "$consumer_output"; then
  echo "consumer did not report a successful sha256 + field_profile smoke" >&2
  exit 1
fi

echo "==> Verify independent BN254 rejection contracts against the standard-only installation"
cat > "$work_root/bn254_direct.nim" <<'NIM'
import rustcrypto/algorithm/bn254

var point: Bn254G1
var point2: Bn254G2
doAssert Bn254.isValidG1(point)
doAssert Bn254.isValidG2(point2)
doAssert Bn254.isCanonicalFr(default(array[32, byte]))
echo "bn254-ok"
NIM

# Old opt-in consumers also imported standard modules, so the retired define
# diagnostic is reached through the shared manifest/link boundary.
cat > "$work_root/bn254_retired_define.nim" <<'NIM'
import rustcrypto/algorithm/sha256
import rustcrypto/algorithm/bn254

var point: Bn254G1
doAssert Bn254.isValidG1(point)
NIM

no_define_log="$work_root/bn254_no_define.log"
if XDG_CACHE_HOME="$isolated_cache" nim c --hints:off --warnings:off \
  --nimcache:"$work_root/nimcache-bn254-no-define" \
  --path:"$installed_pkg" \
  -o:"$work_root/bn254_no_define" "$work_root/bn254_direct.nim" \
  >"$no_define_log" 2>&1; then
  echo "direct BN254 import unexpectedly compiled without -d:rustcryptoBn254" >&2
  exit 1
fi
if ! grep -Fq 'rustcryptoBn254' "$no_define_log"; then
  cat "$no_define_log" >&2
  echo "direct BN254 import failure did not name the rustcryptoBn254 opt-in" >&2
  exit 1
fi
if grep -Eqi '(cannot open file|undefined reference|ld returned)' "$no_define_log"; then
  cat "$no_define_log" >&2
  echo "direct BN254 import failed for a missing-module/link reason instead of the opt-in define gate" >&2
  exit 1
fi

retired_define_log="$work_root/bn254_retired_define.log"
if XDG_CACHE_HOME="$isolated_cache" nim c --hints:off --warnings:off \
  -d:rustcryptoBn254Legacy \
  --nimcache:"$work_root/nimcache-bn254-retired-define" \
  --path:"$installed_pkg" \
  -o:"$work_root/bn254_retired_define" "$work_root/bn254_retired_define.nim" \
  >"$retired_define_log" 2>&1; then
  echo "retired -d:rustcryptoBn254Legacy unexpectedly compiled" >&2
  exit 1
fi
if ! grep -Fq 'rustcryptoBn254Legacy' "$retired_define_log"; then
  cat "$retired_define_log" >&2
  echo "retired define failure did not name rustcryptoBn254Legacy" >&2
  exit 1
fi
if ! grep -Eqi '(retired|removed|deprecated|no longer)' "$retired_define_log"; then
  cat "$retired_define_log" >&2
  echo "retired define failure lacked a removed/retired diagnostic" >&2
  exit 1
fi
if ! grep -Eq -- '-d:rustcryptoBn254([^A-Za-z]|$)|fetchRustFfiBn254([^A-Za-z]|$)' "$retired_define_log"; then
  cat "$retired_define_log" >&2
  echo "retired define failure did not show the -d:rustcryptoBn254 / fetchRustFfiBn254 replacement" >&2
  exit 1
fi
if grep -Eqi '(undefined reference|ld returned|linker command failed|cannot open file|not present in the .*manifest|manifest .*does not contain)' "$retired_define_log"; then
  cat "$retired_define_log" >&2
  echo "retired define failure reached link/manifest resolution instead of compile-time rejection" >&2
  exit 1
fi

new_define_log="$work_root/bn254_new_define.log"
if XDG_CACHE_HOME="$isolated_cache" nim c --hints:off --warnings:off \
  -d:rustcryptoBn254 \
  --nimcache:"$work_root/nimcache-bn254-new-define" \
  --path:"$installed_pkg" \
  -o:"$work_root/bn254_new_define" "$work_root/bn254_direct.nim" \
  >"$new_define_log" 2>&1; then
  echo "-d:rustcryptoBn254 unexpectedly linked against the standard-only installation" >&2
  exit 1
fi
if ! grep -Fq 'bn254' "$new_define_log"; then
  cat "$new_define_log" >&2
  echo "-d:rustcryptoBn254 failure did not report the missing bn254 profile/archive" >&2
  exit 1
fi
if ! grep -Eqi '(manifest|archive|profile|not found|missing|not present|resolve)' "$new_define_log"; then
  cat "$new_define_log" >&2
  echo "-d:rustcryptoBn254 failure did not report fail-closed missing archive/manifest resolution" >&2
  exit 1
fi
if grep -Eqi '(undefined reference|ld returned|linker command failed)' "$new_define_log"; then
  cat "$new_define_log" >&2
  echo "-d:rustcryptoBn254 against standard-only did not fail at manifest resolution" >&2
  exit 1
fi

assert_stale_cache_unchanged "standard-only-phase"

if [[ "$bn254_enabled" == "1" ]]; then
  echo "==> Sync independent BN254 bundles into package vendor path"
  for target in "${target_ids[@]}"; do
    src="$rustcrypto_ffi_dir/dist/$target/$bn254_profile"
    dst="$module_vendor/$target/$bn254_profile"
    rm -rf "$dst"
    mkdir -p "$(dirname "$dst")"
    cp -a "$src" "$dst"
    rm -f "$module_vendor/$target/librust_crypto_ffi.a"
    find "$module_vendor/$target/$bn254_profile" -maxdepth 1 -type f \
      -name 'librust_crypto_ffi-*.a' -delete
  done

  echo "==> Build artifacts (independent bn254)"
  for target in "${target_ids[@]}"; do
    bundle="$module_vendor/$target/$bn254_profile"
    test -s "$bundle/manifest.json"
    verify_bundle_archive_files "$bundle" "$target/$bn254_profile"
  done

  echo "==> Install rustcrypto (standard + independent bn254 coexist) into fresh isolated Nimble directory"
  nimble_package_bn254="$work_root/package-bn254"
  mkdir -p "$nimble_package_bn254"
  cp "$repo_root/rustcrypto.nimble" "$nimble_package_bn254/rustcrypto.nimble"
  cp -a "$repo_root/src" "$nimble_package_bn254/src"
  install_package_into "$isolated_nimble_bn254" "$nimble_package_bn254" "standard+bn254"
  installed_pkg_bn254="$(locate_installed_package "$isolated_nimble_bn254" "standard+bn254")"
  echo "==> Installed package (standard+bn254): $installed_pkg_bn254"

  echo "==> Verify installed standard + BN254 bundles and ownership"
  installed_vendor_bn254="$installed_pkg_bn254/rustcrypto/vendor/rustcrypto-ffi"
  for target in "${target_ids[@]}"; do
    installed_standard="$installed_vendor_bn254/$target/release"
    module_standard="$module_vendor/$target/release"
    if [[ ! -s "$installed_standard/manifest.json" ]]; then
      echo "coexist installation is missing standard manifest: $installed_standard/manifest.json" >&2
      exit 1
    fi
    verify_standard_manifest "$installed_standard/manifest.json" "$target" "coexist $target/release"
    for archive_id in "${standard_forbidden_archives[@]}"; do
      if [[ -e "$installed_standard/librust_crypto_ffi_${archive_id}.a" ]]; then
        echo "coexist standard bundle contains forbidden archive: $target/release/$archive_id" >&2
        exit 1
      fi
    done
    while IFS= read -r archive; do
      if [[ "$(sha256_file "$installed_standard/$archive")" != "$(sha256_file "$module_standard/$archive")" ]]; then
        echo "coexist installed standard archive does not match synced archive: $target/release/$archive" >&2
        exit 1
      fi
    done < <(bundle_archive_files "$installed_standard")

    installed_bn254="$installed_vendor_bn254/$target/$bn254_profile"
    module_bn254="$module_vendor/$target/$bn254_profile"
    if [[ ! -s "$installed_bn254/manifest.json" ]]; then
      echo "coexist installation is missing bn254 manifest: $installed_bn254/manifest.json" >&2
      exit 1
    fi
    verify_bn254_manifest "$installed_bn254/manifest.json" "$target" "coexist $target/$bn254_profile"
    for archive_id in "${standard_forbidden_archives[@]}"; do
      if [[ "$archive_id" != "bn254" && "$archive_id" != "bn254_field" ]] && \
        [[ -e "$installed_bn254/librust_crypto_ffi_${archive_id}.a" ]]; then
        echo "bn254 bundle contains retired archive: $target/$bn254_profile/$archive_id" >&2
        exit 1
      fi
    done
    while IFS= read -r archive; do
      if [[ "$(sha256_file "$installed_bn254/$archive")" != "$(sha256_file "$module_bn254/$archive")" ]]; then
        echo "coexist installed bn254 archive does not match synced archive: $target/$bn254_profile/$archive" >&2
        exit 1
      fi
      print_artifact "installed $target/$bn254_profile/$archive" "$installed_bn254/$archive"
    done < <(bundle_archive_files "$installed_bn254")
    if [[ -e "$installed_vendor_bn254/$target/librust_crypto_ffi.a" || -e "$installed_vendor_bn254/$target/librust_crypto_ffi-$target.a" ]]; then
      echo "coexist installation still contains an old aggregate archive for $target" >&2
      exit 1
    fi
    for forbidden_profile in legacy field-only bn254-legacy bn254-field-only; do
      if [[ -e "$installed_vendor_bn254/$target/$forbidden_profile" ]]; then
        echo "coexist installation unexpectedly contains retired profile bundle: $target/$forbidden_profile" >&2
        exit 1
      fi
    done
  done

  echo "==> Verify resolver selects release and bn254 manifests independently in coexist installation"
  for target in "${target_ids[@]}"; do
    for profile_spec in release "$bn254_profile"; do
      expected_manifest="$installed_vendor_bn254/$target/$profile_spec/manifest.json"
      resolved_manifest="$(
        XDG_CACHE_HOME="$isolated_cache" \
          nim r --hints:off --warnings:off \
          "$installed_pkg_bn254/rustcrypto/tools/resolve_rustcrypto_ffi.nim" \
          --manifest-path --profile="$profile_spec" -- "$target"
      )"
      resolved_manifest="$(printf '%s' "$resolved_manifest" | tail -n 1 | tr -d '\r' | sed "s/^'//; s/'$//")"
      if [[ "$resolved_manifest" != "$expected_manifest" ]]; then
        echo "coexist resolver returned unexpected manifest for $target profile=$profile_spec" >&2
        echo "  expected: $expected_manifest" >&2
        echo "  actual:   $resolved_manifest" >&2
        exit 1
      fi
      echo "  $target/$profile_spec -> $resolved_manifest"
    done
    for mode in --link-table --all-link-args; do
      args="$(
        XDG_CACHE_HOME="$isolated_cache" \
          nim r --hints:off --warnings:off \
          "$installed_pkg_bn254/rustcrypto/tools/resolve_rustcrypto_ffi.nim" \
          "$mode" --profile="$bn254_profile" --algorithm=bn254 -- "$target"
      )"
      if ! grep -qF -- 'librust_crypto_ffi_bn254.a' <<<"$args"; then
        echo "bn254 link args missing librust_crypto_ffi_bn254.a for $target ($mode): $args" >&2
        exit 1
      fi
      if grep -qF -- "/$target/release/" <<<"$args"; then
        echo "bn254 link args unexpectedly reference standard release profile for $target ($mode): $args" >&2
        exit 1
      fi
      if [[ "$target" == linux-x86_64 ]]; then
        grep -qF -- '-Wl,--start-group' <<<"$args"
        grep -qF -- '-Wl,--end-group' <<<"$args"
      else
        grep -qF -- '-Wl,--gc-sections' <<<"$args"
        if grep -Eq -- '(-Wl,--(start|end)-group|-Wl,-dead_strip)' <<<"$args"; then
          echo "invalid wasm-ld options for bn254 $target ($mode): $args" >&2
          exit 1
        fi
      fi
    done
  done

  echo "==> Build/run standard consumer against coexist installation"
  if ! (
    cd "$consumer_dir"
    NIMBLE_DIR="$isolated_nimble_bn254" \
      XDG_CACHE_HOME="$isolated_cache" \
      nimble c -y --offline --hints:off --warnings:off -o:consumer-coexist main.nim
  ); then
    echo "nimble c failed for standard consumer against coexist installation" >&2
    exit 1
  fi
  if [[ ! -x "$consumer_dir/consumer-coexist" ]]; then
    echo "coexist standard consumer was not built" >&2
    exit 1
  fi
  coexist_output="$work_root/consumer-coexist.out"
  (
    cd "$consumer_dir"
    ./consumer-coexist
  ) | tee "$coexist_output"
  if ! grep -qx 'verification: true' "$coexist_output"; then
    echo "coexist standard consumer did not report verification success" >&2
    exit 1
  fi

  echo "==> Create independent BN254 consumer (direct bn254 module, no manual passL)"
  cat > "$consumer_bn254_dir/consumer.nimble" <<'EOF'
version = "0.1.0"
author = "CI"
description = "rustcrypto independent BN254 release consumer smoke test"
license = "MIT"
srcDir = "."
bin = @["consumer"]
requires "nim >= 2.0.0"
requires "rustcrypto >= 0.1.0"
EOF
  cat > "$consumer_bn254_dir/main.nim" <<'NIM'
import std/strutils
import rustcrypto/algorithm/bn254
import rustcrypto/algorithm/field_profile

let zero: array[32, byte] = default(array[32, byte])
doAssert Bn254.isCanonicalFr(zero)
let one = fromHexFr("00".repeat(31) & "01")
doAssert Bn254.isCanonicalFr(one)
var g1: Bn254G1
var g2: Bn254G2
doAssert Bn254.isValidG1(g1)
doAssert Bn254.isValidG2(g2)
for index in 0 ..< g1.len:
  g1[index] = 0xff
doAssert not Bn254.isValidG1(g1)
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
echo "bn254-verification: true"
NIM
  if grep -Eq -- '(--passL|passL|rustCrypto[A-Za-z]*Archive|librust_crypto_ffi)' \
    "$consumer_bn254_dir/main.nim" "$consumer_bn254_dir/consumer.nimble"; then
    echo "bn254 consumer must not use manual passL or a raw archive name" >&2
    exit 1
  fi

  echo "==> Build/run independent BN254 consumer with -d:rustcryptoBn254"
  if ! (
    cd "$consumer_bn254_dir"
    NIMBLE_DIR="$isolated_nimble_bn254" \
      XDG_CACHE_HOME="$isolated_cache" \
      nimble c -y --offline --hints:off --warnings:off \
        -d:rustcryptoBn254 -o:consumer main.nim
  ); then
    echo "nimble c failed for independent BN254 consumer" >&2
    exit 1
  fi
  if [[ ! -x "$consumer_bn254_dir/consumer" ]]; then
    echo "independent BN254 consumer was not built" >&2
    exit 1
  fi
  bn254_output="$work_root/consumer-bn254.out"
  (
    cd "$consumer_bn254_dir"
    ./consumer
  ) | tee "$bn254_output"
  if ! grep -qx 'bn254-verification: true' "$bn254_output"; then
    echo "independent BN254 consumer did not report verification success" >&2
    exit 1
  fi

  echo "==> Verify direct BN254 import without define still fails against coexist installation"
  coexist_no_define_log="$work_root/bn254_coexist_no_define.log"
  if XDG_CACHE_HOME="$isolated_cache" nim c --hints:off --warnings:off \
    --nimcache:"$work_root/nimcache-bn254-coexist-no-define" \
    --path:"$installed_pkg_bn254" \
    -o:"$work_root/bn254_coexist_no_define" "$work_root/bn254_direct.nim" \
    >"$coexist_no_define_log" 2>&1; then
    echo "direct BN254 import unexpectedly compiled without -d:rustcryptoBn254 despite bundle presence" >&2
    exit 1
  fi
  if ! grep -Fq 'rustcryptoBn254' "$coexist_no_define_log"; then
    cat "$coexist_no_define_log" >&2
    echo "coexist direct BN254 import failure did not name the rustcryptoBn254 opt-in" >&2
    exit 1
  fi

  assert_stale_cache_unchanged "standard+bn254-phase"
fi

echo "==> Release consumer check passed"
