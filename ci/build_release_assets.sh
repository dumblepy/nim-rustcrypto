#!/usr/bin/env bash
# Build, validate, and stage every release product for exactly one target.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="" version="" commit="" output=""
die() { echo "build_release_assets: ERROR: $*" >&2; exit 1; }
usage() { echo "usage: bash ci/build_release_assets.sh --target TARGET --version VERSION --commit SHA --output DIR" >&2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --target|--version|--commit|--output)
      [[ $# -ge 2 ]] || { usage; die "$1 requires a value"; }
      case "$1" in
        --target) target="$2";; --version) version="$2";;
        --commit) commit="$2";; --output) output="$2";;
      esac
      shift 2;;
    -h|--help) usage; exit 0;;
    *) usage; die "unknown argument: $1";;
  esac
done
case "$target" in
  linux-x86_64) products=(standard lean zakura bn254);;
  wasm32-unknown-unknown|wasm32-wasip1) products=(standard zakura bn254);;
  macos-arm64) products=(standard bn254);;
  *) die "unsupported target: $target";;
esac
[[ -n "$version" && -n "$commit" && -n "$output" ]] || { usage; die "all options are required"; }
[[ "$version" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]*$ && "$version" != *..* ]] || die "invalid version: $version"
[[ "$commit" =~ ^[0-9a-fA-F]{40}$ ]] || die "commit must be a full SHA-1"
actual_commit="$(git -C "$repo_root" rev-parse HEAD)"
[[ "$actual_commit" == "$commit" ]] || die "checkout mismatch: expected $commit, found $actual_commit"
[[ "$(awk -F'"' '/^[[:space:]]*version[[:space:]]*=/{print $2; exit}' "$repo_root/rustcrypto-ffi/Cargo.toml")" == "$version" ]] || die "Cargo version mismatch"
[[ "$(awk -F'"' '/^[[:space:]]*version[[:space:]]*=/{print $2; exit}' "$repo_root/rustcrypto.nimble")" == "$version" ]] || die "Nimble version mismatch"

mkdir -p "$output"
output="$(cd "$output" && pwd -P)"
if find "$output" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
  die "output directory must be empty: $output"
fi
stage_root="$output/stage"
mkdir -p "$stage_root"
inventory="$output/assets.txt"
: > "$inventory"
for product in "${products[@]}"; do
  profile=release features="" no_defaults=0 policy=standard kind=""
  case "$product" in
    lean) features=full,lean-sphincs,lean-xmss,lean-vm; policy=lean; kind=lean;;
    zakura) features=full,zakura; policy=zakura; kind=zakura;;
    bn254) profile=bn254; features=minimal,bn254; no_defaults=1; policy=bn254; kind=bn254;;
  esac
  args=(--target "$target" --profile release --profile-label "$profile" --policy "$policy" --no-sync --product "$product")
  [[ -z "$features" ]] || args+=(--features "$features")
  [[ "$no_defaults" -eq 0 ]] || args+=(--no-default-features)
  echo "==> build product=$product target=$target"
  build_started=$SECONDS
  (cd "$repo_root" && bash ci/build_test_archives.sh "${args[@]}")
  printf 'timing phase=build_split_validate target=%s product=%s seconds=%s\n' \
    "$target" "$product" "$((SECONDS - build_started))"
  src="$repo_root/rustcrypto-ffi/dist/products/$product/$target/$profile"
  product_stage="$stage_root/$product"
  dst="$product_stage/$target/$profile"
  mkdir -p "$(dirname "$dst")"
  cp -a "$src" "$dst"
  stage_started=$SECONDS
  env RUSTCRYPTO_RELEASE_PROFILE="$profile" RUSTCRYPTO_RELEASE_ASSET_KIND="$kind" \
    bash "$repo_root/ci/stage_rustcrypto_ffi_release.sh" "$product_stage" "$target" "$version" "$policy"
  name="rustcrypto-ffi-${kind:+$kind-}v${version}-${target}.tar.gz"
  [[ -s "$product_stage/$name" && -s "$product_stage/$name.sha256" ]] || die "stager did not produce $name and checksum"
  cp "$product_stage/$name" "$output/"
  cp "$product_stage/$name.sha256" "$output/"
  printf 'timing phase=stage_validate target=%s product=%s seconds=%s\n' \
    "$target" "$product" "$((SECONDS - stage_started))"
  printf '%s\n' "$name" "$name.sha256" >> "$inventory"
  rm -rf "$product_stage"
done
rm -rf "$stage_root"
python3 - "$output" "$target" "$version" "$commit" "$repo_root" <<'PY'
import hashlib
import json
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
target, version, commit, repo_root = sys.argv[2:]
assets = {}
for name in (out / "assets.txt").read_text(encoding="utf-8").splitlines():
    path = out / name
    if not path.is_file() or path.is_symlink():
        raise SystemExit(f"missing or unsafe asset: {path}")
    assets[name] = hashlib.sha256(path.read_bytes()).hexdigest()
products = []
identity_dir = out / "identities"
identity_dir.mkdir()
for product in sorted({
    "standard" if name.startswith("rustcrypto-ffi-v") else name[len("rustcrypto-ffi-"):].split("-v", 1)[0]
    for name in assets if name.endswith(".tar.gz")
}):
    profile = "bn254" if product == "bn254" else "release"
    identity = pathlib.Path("rustcrypto-ffi/dist/.build-identity/products") / product / target / f"{profile}.json"
    identity_path = pathlib.Path(repo_root) / identity
    if not identity_path.is_file():
        raise SystemExit(f"missing product identity: {identity_path}")
    staged_identity = identity_dir / f"{product}.json"
    staged_identity.write_bytes(identity_path.read_bytes())
    products.append({
        "product": product,
        "profile": profile,
        "identityPath": str(staged_identity.relative_to(out)),
        "identitySha256": hashlib.sha256(staged_identity.read_bytes()).hexdigest(),
    })
document = {"schemaVersion": 1, "commit": commit, "version": version, "target": target, "products": products, "assets": assets}
(out / "provenance.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
echo "release assets staged: $output"
