#!/usr/bin/env bash
# Minimal Zakura-only archive isolation check.
#
# Builds the opt-in namespace with `--no-default-features --features
# minimal,zakura`, splits the staging staticlib into a *temporary* bundle (never
# touching rustcrypto-ffi/dist or src/rustcrypto/vendor), and asserts that the
# minimal build physically contains no other ZK algorithm archives or foreign C
# ABI symbols.
#
# Implementation notes / limitations
# ----------------------------------
# * `tools/build_archives.py` treats every non-optional entry in
#   `tools/archives.json` as a hard requirement.  A `minimal` staging lib only
#   contains sha256/sha3/zakura, so the stock config stops at
#   "algorithm blake2 produced no reachable objects" even with
#   `--allow-missing-roots`.  To exercise the *real* splitter without editing
#   the repository, this script copies the tool + Cargo.toml into a temporary
#   crate skeleton, symlinks `src/`, and marks the algorithms that this feature
#   set does not build as optional.  The root scan, symbol graph, object
#   assignment and archive writer are the unmodified upstream code.
# * The Nim resolver always reads the vendor manifest, and there is no
#   manifest-path override.  The link smoke therefore only runs when the vendor
#   manifest is already a minimal zakura-only bundle; otherwise the physical
#   manifest/archive checks above are authoritative.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
# Honor an explicit target dir so CI can isolate the build cache.  Defaults to
# the normal crate target to reuse cached dependencies.
cargo_target_dir="${ZAKURA_ISOLATION_CARGO_TARGET_DIR:-${CARGO_TARGET_DIR:-$crate_dir/target}}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *)
    echo "unsupported zakura isolation host: $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

profile=release

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

tmp="$(mktemp -d "${TMPDIR:-/tmp}/zakura-isolation.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

staging="$cargo_target_dir/$profile/librust_crypto_ffi.a"

echo "==> Build minimal,zakura staging staticlib ($native_target)"
cd "$crate_dir"
cargo build --locked --release --lib --no-default-features --features minimal,zakura
[[ -s "$staging" ]] || fail "staging staticlib missing: $staging"

echo "==> Split minimal archives into a temporary output directory"
pruned="$tmp/pruned-crate"
mkdir -p "$pruned/tools"
cp "$crate_dir/tools/build_archives.py" "$pruned/tools/build_archives.py"
cp "$crate_dir/Cargo.toml" "$pruned/Cargo.toml"
ln -s "$crate_dir/src" "$pruned/src"
python3 - "$crate_dir/tools/archives.json" "$pruned/tools/archives.json" <<'PY'
import json
import sys

source, destination = sys.argv[1], sys.argv[2]
with open(source, encoding="utf-8") as handle:
    config = json.load(handle)

# `--features minimal,zakura` compiles the unconditional sha256/sha3 modules
# plus the opt-in zakura module. Any other algorithm is absent from staging and
# must be treated as optional for this pruned split.
keep = {"sha256", "sha3", "zakura"}
for entry in config["algorithms"]:
    if entry["id"] not in keep:
        entry["optional"] = True

with open(destination, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2)
    handle.write("\n")
PY

tmpdist="$tmp/dist"
python3 "$pruned/tools/build_archives.py" \
  --target "$native_target" \
  --profile release \
  --staging "$staging" \
  --allow-missing-roots \
  --output "$tmpdist"

echo "==> Assert the minimal archive set"
for required in librust_crypto_ffi_zakura.a librust_crypto_ffi_common.a; do
  [[ -s "$tmpdist/$required" ]] || fail "missing required archive $required"
done

for forbidden in halo2_ipa halo2_kzg bn254 groth16 plonk_bn254 plonky2; do
  [[ ! -e "$tmpdist/librust_crypto_ffi_$forbidden.a" ]] \
    || fail "unexpected ZK archive librust_crypto_ffi_$forbidden.a in minimal bundle"
done

[[ -s "$tmpdist/manifest.json" ]] || fail "manifest.json missing"

echo "==> Assert manifest isolation (archives, dependencies, link order)"
python3 - "$tmpdist/manifest.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)

if manifest.get("schemaVersion") != 1:
    raise SystemExit("unexpected manifest schemaVersion")

forbidden = {
    "halo2_ipa",
    "halo2_kzg",
    "bn254",
    "groth16",
    "plonk_bn254",
    "plonky2",
}
archives = manifest["archives"]
algorithms = set(manifest["algorithms"])
if "zakura" not in algorithms:
    raise SystemExit("manifest algorithms missing zakura")
if "zakura" not in archives:
    raise SystemExit("manifest archives missing zakura")

present_forbidden = set(archives) & forbidden
if present_forbidden:
    raise SystemExit(f"forbidden archives present: {sorted(present_forbidden)}")

zakura = archives["zakura"]
allowed = {"zakura", "common"}
deps = set(zakura.get("dependencies", []))
order = set(zakura.get("linkOrder", []))
if not deps <= allowed:
    raise SystemExit(f"zakura dependencies escape isolation: {sorted(deps - allowed)}")
if not order <= allowed:
    raise SystemExit(f"zakura link order escapes isolation: {sorted(order - allowed)}")
if deps & forbidden or order & forbidden:
    raise SystemExit("zakura references a forbidden ZK archive")

common_deps = set(archives["common"].get("dependencies", []))
bad_common = common_deps & forbidden
if bad_common:
    raise SystemExit(f"common depends on ZK archives: {sorted(bad_common)}")

print(
    "manifest ok: zakura deps=",
    sorted(deps),
    "linkOrder=",
    sorted(order),
    "common deps=",
    sorted(common_deps),
)
PY

echo "==> Assert the zakura archive does not define foreign C ABI symbols"
nm_tool="$(command -v llvm-nm || command -v nm || true)"
[[ -n "$nm_tool" ]] || fail "nm/llvm-nm is required to inspect the archive"
"$nm_tool" -g "$tmpdist/librust_crypto_ffi_zakura.a" > "$tmp/zakura.nm"

if grep -E 'rustcrypto_(halo2|bn254|groth16|plonk|plonky2)' "$tmp/zakura.nm"; then
  fail "zakura archive defines foreign ZK C ABI symbols"
fi

for root in \
  rustcrypto_zakura_verify \
  rustcrypto_zakura_prove \
  rustcrypto_zakura_instances_validate; do
  grep -Eq "(^|[[:space:]])$root$" "$tmp/zakura.nm" \
    || fail "zakura archive missing expected root $root"
done

echo "==> Archive sizes"
ls -lh "$tmpdist/librust_crypto_ffi_zakura.a" "$tmpdist/librust_crypto_ffi_common.a"

# Optional Nim link smoke.  The resolver has no manifest-path override, so this
# runs only when the vendor manifest is already a minimal zakura-only bundle.
vendor_manifest="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/$profile/manifest.json"
vendor_is_minimal=0
if [[ -f "$vendor_manifest" ]]; then
  if python3 - "$vendor_manifest" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)
algorithms = set(manifest.get("algorithms", []))
forbidden = {"halo2_ipa", "halo2_kzg", "bn254", "groth16", "plonk_bn254", "plonky2"}
raise SystemExit(0 if "zakura" in algorithms and not (algorithms & forbidden) else 1)
PY
  then
    vendor_is_minimal=1
  fi
fi

if [[ "$vendor_is_minimal" -eq 1 ]]; then
  echo "==> Nim minimal import smoke (vendor bundle is already minimal)"
  smoke="$tmp/zakura_isolation_smoke.nim"
  cat > "$smoke" <<'NIM'
import rustcrypto/algorithm/zakura

let info = Zakura.profileInfo()
doAssert info.profileId == 1
doAssert info.codecVersion == 1
echo "zakura isolation nim smoke ok"
NIM
  cd "$repo_root"
  nim c -r --hints:off --warnings:off --path:src "$smoke"
else
  echo "==> Skipping Nim link smoke: vendor bundle is not a minimal zakura-only bundle"
  echo "    (the resolver always reads the vendor manifest; physical manifest checks above are authoritative)"
fi

echo "==> Zakura minimal isolation passed ($native_target)"
