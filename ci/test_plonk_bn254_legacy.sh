#!/usr/bin/env bash
# Fail-closed P0 hardening / legacy isolation gate for PlonkBn254 / genshi KZG / RCPLK1.
#
# Scope (ADR-0114 Stage C/D, branch #120):
#   1. Pin tests/fixtures/plonk_bn254_v1.hex (hash + VK/PROOF/INPUTS byte lengths).
#   2. Check plonk_bn254 archives.json metadata (optional, rootSymbols,
#      forbiddenSymbolPrefixes) and Cargo/Nim feature/API opt-in guards.
#   3. Verify default/full cargo tree excludes genshi/ark-bn254 while
#      full,bn254-legacy explicitly enables them.
#   4. Run the legacy Rust unit/integration tests and assert non-zero test
#      counts with no ignored/skipped tests.
#   5. Verify the deterministic plonk_fixture example still reproduces the
#      committed fixture bytes exactly.
#   6. Run tests/algorithm/test_plonk.nim against a validated legacy bundle,
#      and verify direct Nim import without -d:rustcryptoBn254Legacy fails with
#      an explicit opt-in error.
#   7. Build a fresh standard (--no-default-features --features full) release
#      staticlib, split/validate it in a temporary directory, and check with nm
#      that no PlonkBn254/genshi/KZG symbols or archive are present.
#   8. Check existing standard dist/vendor bundles (if present) are complete
#      and contain no PlonkBn254 archive/symbols.
#
# Never modifies src/rustcrypto/vendor or rustcrypto-ffi/dist standard bundles.
# Temporary files live under /tmp/opencode (or TMPDIR) and are cleaned on exit.
#
# Usage:
#   bash ci/test_plonk_bn254_legacy.sh
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
fixture="$repo_root/tests/fixtures/plonk_bn254_v1.hex"
archives_config="$crate_dir/tools/archives.json"
legacy_roots=(
  rustcrypto_plonk_bn254_verify
  rustcrypto_plonk_bn254_vk_validate
  rustcrypto_plonk_bn254_proof_validate
)
required_forbidden_prefixes=(
  rustcrypto_groth16_bn254_prove
  rustcrypto_halo2_ipa_
  rustcrypto_zakura_
  rustcrypto_plonky3_
)

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'PASS: %s\n' "$*"
}

for tool in cargo rustc python3 nim; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done

find_nm() {
  if command -v nm >/dev/null 2>&1; then
    command -v nm
    return 0
  fi
  local candidate
  for candidate in llvm-nm llvm-nm-21 llvm-nm-20 llvm-nm-19 llvm-nm-18 llvm-nm-17; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return 0
    fi
  done
  return 1
}
nm_tool="$(find_nm)" || fail "nm (or llvm-nm) is required for symbol closure checks"

if [[ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]]; then
  fail "this native isolation gate requires Linux x86_64 (found $(uname -s)-$(uname -m))"
fi

cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/plonk-bn254-legacy.XXXXXX")"
cleanup() {
  local status=$?
  trap - EXIT
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT

defined_symbols() {
  "$nm_tool" -g --defined-only "$1" | awk 'NF > 0 {print $NF}'
}

assert_archive_has_roots() {
  local archive="$1"
  local symbols
  symbols="$(defined_symbols "$archive")"
  local root
  for root in "${legacy_roots[@]}"; do
    grep -qx "$root" <<<"$symbols" \
      || fail "$archive is missing required legacy root $root"
  done
}

scan_no_legacy_markers() {
  local file="$1"
  local out="$tmp/nm-scan.txt"
  if ! "$nm_tool" --defined-only "$file" >"$out" 2>/dev/null; then
    fail "nm --defined-only failed for $file"
  fi
  if grep -Eiq 'rustcrypto_plonk_bn254_|genshi|ark_bn254|kzg' "$out"; then
    local snippet
    snippet="$(grep -Ei 'rustcrypto_plonk_bn254_|genshi|ark_bn254|kzg' "$out" | head -n 5 | tr '\n' ' ')"
    fail "$file contains forbidden PlonkBn254/genshi/KZG markers: $snippet"
  fi
}

assert_no_plonk_in_manifest() {
  local manifest="$1"
  python3 - "$manifest" <<'PY'
import json
import pathlib
import sys

manifest_path = pathlib.Path(sys.argv[1])
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
forbidden_ids = {
    "bn254", "bn254_field", "poseidon", "poseidon2", "groth16",
    "groth16_prover", "plonk_bn254", "halo2_kzg", "halo2_ipa",
}
archives = set(manifest.get("archives", {}))
algorithms = set(manifest.get("algorithms", []))
bad_ids = sorted(forbidden_ids & (archives | algorithms))
if bad_ids:
    raise SystemExit(f"{manifest_path}: contains forbidden legacy archives: {bad_ids}")
owners = manifest.get("symbolOwners", {})
bad_roots = sorted(
    symbol for symbol in owners
    if symbol.startswith(("rustcrypto_plonk_", "rustcrypto_bn254_", "rustcrypto_groth16_", "rustcrypto_halo2_"))
)
if bad_roots:
    raise SystemExit(f"{manifest_path}: contains forbidden legacy roots: {bad_roots[:8]}")
print(f"manifest standard inventory OK: {manifest_path}")
PY
}

assert_test_result() {
  local log="$1"
  local label="$2"
  python3 - "$log" "$label" <<'PY'
import pathlib
import re
import sys

log_path = pathlib.Path(sys.argv[1])
label = sys.argv[2]
text = log_path.read_text(encoding="utf-8", errors="replace")
pattern = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;",
    re.MULTILINE,
)
matches = pattern.findall(text)
if not matches:
    tail = "\n".join(text.splitlines()[-40:])
    raise SystemExit(f"{label}: no libtest summary found\n{tail}")
total_passed = sum(int(m[1]) for m in matches)
total_failed = sum(int(m[2]) for m in matches)
total_ignored = sum(int(m[3]) for m in matches)
bad_status = [m[0] for m in matches if m[0] != "ok"]
if bad_status:
    raise SystemExit(f"{label}: libtest reported failure status {bad_status}")
if total_passed <= 0 or total_failed != 0 or total_ignored != 0:
    raise SystemExit(
        f"{label}: fail-closed test count check failed "
        f"(passed={total_passed}, failed={total_failed}, ignored={total_ignored})"
    )
print(f"{label}: passed={total_passed} failed={total_failed} ignored={total_ignored}")
PY
}

# ---------------------------------------------------------------------------
echo "==> 1. Fixture hash and v1 byte-length pin"
[[ -f "$fixture" ]] || fail "fixture is missing: $fixture"
python3 - "$fixture" <<'PY'
import hashlib
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
data = path.read_bytes()
expected_sha256 = "568868deda064833a28bcb6c1178bbad14cd6ffa381ed5c647aabe237cb62392"
actual = hashlib.sha256(data).hexdigest()
if actual != expected_sha256:
    raise SystemExit(
        f"fixture sha256 drift: expected {expected_sha256}, got {actual} ({path})"
    )
lines = data.decode("utf-8").splitlines()
if [line.split("=", 1)[0] for line in lines] != ["VK", "PROOF", "INPUTS"]:
    raise SystemExit(f"fixture must contain exactly VK/PROOF/INPUTS in order: {path}")
values = {}
for line in lines:
    key, sep, value = line.partition("=")
    if not sep or key in values:
        raise SystemExit(f"malformed fixture line: {line[:40]!r}")
    values[key] = value
expected_bytes = {"VK": 1148, "PROOF": 1220, "INPUTS": 32}
for key, byte_len in expected_bytes.items():
    value = values[key]
    if len(value) != byte_len * 2:
        raise SystemExit(
            f"fixture {key} hex length {len(value)} != {byte_len * 2} ({byte_len} bytes)"
        )
    try:
        decoded = bytes.fromhex(value)
    except ValueError as error:
        raise SystemExit(f"fixture {key} is not valid hex: {error}")
    if len(decoded) != byte_len:
        raise SystemExit(f"fixture {key} byte length {len(decoded)} != {byte_len}")
print(
    f"fixture sha256={actual} VK={expected_bytes['VK']}B "
    f"PROOF={expected_bytes['PROOF']}B INPUTS={expected_bytes['INPUTS']}B"
)
PY
pass "fixture exists with pinned sha256 and exact VK/PROOF/INPUTS lengths"

# ---------------------------------------------------------------------------
echo "==> 2. Hardened archives.json metadata and Cargo/Nim opt-in guards"
python3 - "$archives_config" "$crate_dir/src/plonk_bn254.rs" "$crate_dir/Cargo.toml" "$crate_dir/src/lib.rs" <<'PY'
import json
import pathlib
import re
import sys
import tomllib

archives_path = pathlib.Path(sys.argv[1])
plonk_source = pathlib.Path(sys.argv[2])
cargo_path = pathlib.Path(sys.argv[3])
lib_path = pathlib.Path(sys.argv[4])

config = json.loads(archives_path.read_text(encoding="utf-8"))
entries = {entry.get("id"): entry for entry in config.get("algorithms", [])}
entry = entries.get("plonk_bn254")
if entry is None:
    raise SystemExit("archives.json is missing plonk_bn254")
if entry.get("optional") is not True:
    raise SystemExit("archives.json plonk_bn254 must remain optional=true")
expected_roots = {
    "rustcrypto_plonk_bn254_verify",
    "rustcrypto_plonk_bn254_vk_validate",
    "rustcrypto_plonk_bn254_proof_validate",
}
documented_roots = set(entry.get("rootSymbols", []))
if documented_roots != expected_roots:
    raise SystemExit(
        f"archives.json plonk_bn254 rootSymbols mismatch: "
        f"missing={sorted(expected_roots - documented_roots)} "
        f"extra={sorted(documented_roots - expected_roots)}"
    )
source_roots = set(
    re.findall(
        r'#\[(?:unsafe\()?no_mangle\)?\]\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+'
        r'(rustcrypto_[A-Za-z0-9_]+)',
        plonk_source.read_text(encoding="utf-8"),
    )
)
if source_roots != expected_roots:
    raise SystemExit(
        f"plonk_bn254.rs roots mismatch: missing={sorted(expected_roots - source_roots)} "
        f"extra={sorted(source_roots - expected_roots)}"
    )
forbidden = set(entry.get("forbiddenSymbolPrefixes", []))
required_forbidden = {
    "rustcrypto_groth16_bn254_prove",
    "rustcrypto_halo2_ipa_",
    "rustcrypto_zakura_",
    "rustcrypto_plonky3_",
}
missing_forbidden = sorted(required_forbidden - forbidden)
if missing_forbidden:
    raise SystemExit(
        f"archives.json plonk_bn254 forbiddenSymbolPrefixes missing: {missing_forbidden}"
    )

cargo = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
features = cargo.get("features", {})
if features.get("default") != ["full"]:
    raise SystemExit(f"Cargo default feature changed: {features.get('default')!r}")
full = set(features.get("full", []))
if "bn254-legacy" in full or "bn254-field-only" in full:
    raise SystemExit("Cargo full feature must not include BN254 opt-in features")
legacy_feature = set(features.get("bn254-legacy", []))
for required in ("dep:genshi-core", "dep:genshi-math", "dep:ark-bn254"):
    if required not in legacy_feature:
        raise SystemExit(f"Cargo bn254-legacy missing {required}")
examples = {item.get("name"): item for item in cargo.get("example", [])}
plonk_example = examples.get("plonk_fixture")
if not plonk_example or "bn254-legacy" not in plonk_example.get("required-features", []):
    raise SystemExit("Cargo example plonk_fixture must require bn254-legacy")

lib_text = lib_path.read_text(encoding="utf-8")
if not re.search(
    r'#\[cfg\(feature\s*=\s*"bn254-legacy"\)\]\s*(?:#\[doc\(hidden\)\]\s*)?mod plonk_bn254;',
    lib_text,
):
    raise SystemExit("lib.rs must gate mod plonk_bn254 behind feature = \"bn254-legacy\"")
if not re.search(
    r'#\[cfg\(feature\s*=\s*"bn254-legacy"\)\]\s*(?:#\[doc\(hidden\)\]\s*)?pub mod fixture;',
    lib_text,
):
    raise SystemExit("lib.rs must gate pub mod fixture behind feature = \"bn254-legacy\"")
print("archives.json plonk_bn254 rootSymbols/forbidden prefixes and Cargo/lib opt-in guards OK")
PY
pass "archives.json plonk_bn254 metadata and Cargo/Rust feature gates are hardened"

# ---------------------------------------------------------------------------
echo "==> 3. Cargo metadata and feature graph closure"
if ! (cd "$crate_dir" && cargo metadata --locked --format-version 1) >"$tmp/metadata.json" 2>"$tmp/metadata.err"; then
  cat "$tmp/metadata.err" >&2 || true
  fail "cargo metadata --locked --format-version 1 failed"
fi
python3 - "$tmp/metadata.json" <<'PY'
import json
import pathlib
import sys

metadata = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
packages = [pkg for pkg in metadata.get("packages", []) if pkg.get("name") == "rustcrypto-ffi"]
if len(packages) != 1:
    raise SystemExit(f"expected one rustcrypto-ffi package in metadata, found {len(packages)}")
pkg = packages[0]
features = pkg.get("features", {})
if features.get("default") != ["full"]:
    raise SystemExit("metadata default feature is not ['full']")
if "bn254-legacy" not in features:
    raise SystemExit("metadata is missing bn254-legacy feature")
if "bn254-legacy" in features.get("full", []):
    raise SystemExit("metadata full feature unexpectedly enables bn254-legacy")
print("cargo metadata OK: default=['full'], bn254-legacy is explicit opt-in")
PY
pass "cargo metadata --locked validates the opt-in feature manifest"

tree_contains_pkg() {
  local file="$1"
  local pkg="$2"
  grep -Eq "(^|[^A-Za-z0-9_-])${pkg} v[0-9]" "$file"
}

for mode in default full; do
  tree_file="$tmp/tree-${mode}.txt"
  if [[ "$mode" == "default" ]]; then
    if ! (cd "$crate_dir" && cargo tree --locked -e normal) >"$tree_file" 2>"$tmp/tree.err"; then
      cat "$tmp/tree.err" >&2 || true
      fail "cargo tree failed for default profile"
    fi
  else
    if ! (cd "$crate_dir" && cargo tree --locked --no-default-features --features full -e normal) \
      >"$tree_file" 2>"$tmp/tree.err"; then
      cat "$tmp/tree.err" >&2 || true
      fail "cargo tree failed for full profile"
    fi
  fi
  for pkg in genshi-core genshi-math ark-bn254; do
    if tree_contains_pkg "$tree_file" "$pkg"; then
      fail "default/full cargo tree ($mode) unexpectedly contains $pkg"
    fi
  done
done
pass "default and full normal dependency graphs exclude genshi-core/genshi-math/ark-bn254"

legacy_tree="$tmp/tree-full-bn254-legacy.txt"
if ! (cd "$crate_dir" && cargo tree --locked --no-default-features --features full,bn254-legacy -e normal) \
  >"$legacy_tree" 2>"$tmp/tree.err"; then
  cat "$tmp/tree.err" >&2 || true
  fail "cargo tree failed for full,bn254-legacy profile"
fi
for pkg in genshi-core genshi-math ark-bn254; do
  if ! tree_contains_pkg "$legacy_tree" "$pkg"; then
    fail "full,bn254-legacy cargo tree is missing required legacy package $pkg"
  fi
done
pass "full,bn254-legacy normal dependency graph explicitly includes genshi/ark-bn254"

# ---------------------------------------------------------------------------
echo "==> 4. Legacy Rust unit/integration tests and deterministic fixture generation"
unit_log="$tmp/cargo-test-lib-plonk.log"
if ! (cd "$crate_dir" && cargo test --locked --color never \
  --no-default-features --features full,bn254-legacy --lib plonk) \
  >"$unit_log" 2>&1; then
  tail -n 60 "$unit_log" >&2
  fail "cargo test --lib plonk failed"
fi
assert_test_result "$unit_log" "cargo test --lib plonk" || fail "cargo test --lib plonk reported no passing tests"
pass "legacy Rust plonk unit tests passed with a non-zero, non-ignored count"

integration_log="$tmp/cargo-test-integration.log"
if ! (cd "$crate_dir" && cargo test --locked --color never \
  --no-default-features --features full,bn254-legacy --test plonk_bn254_legacy) \
  >"$integration_log" 2>&1; then
  tail -n 80 "$integration_log" >&2
  fail "cargo test --test plonk_bn254_legacy failed"
fi
assert_test_result "$integration_log" "cargo test --test plonk_bn254_legacy" \
  || fail "cargo test --test plonk_bn254_legacy reported no passing tests"
pass "legacy Rust integration hardening tests passed"

generated="$tmp/plonk_fixture_generated.hex"
fixture_run_log="$tmp/plonk_fixture_run.log"
if ! (cd "$crate_dir" && cargo run --locked --color never \
  --no-default-features --features full,bn254-legacy --example plonk_fixture) \
  >"$generated" 2>"$fixture_run_log"; then
  cat "$fixture_run_log" >&2 || true
  fail "cargo run --example plonk_fixture failed"
fi
python3 - "$fixture" "$generated" <<'PY'
import pathlib
import sys

expected_path = pathlib.Path(sys.argv[1])
generated_path = pathlib.Path(sys.argv[2])
expected = expected_path.read_text(encoding="utf-8").strip().splitlines()
generated = generated_path.read_text(encoding="utf-8").strip().splitlines()
expected_map = dict(line.split("=", 1) for line in expected)
generated_map = dict(line.split("=", 1) for line in generated)
if list(generated_map) != ["VK", "PROOF", "INPUTS"]:
    raise SystemExit(f"plonk_fixture output keys/order changed: {list(generated_map)}")
for key in ("VK", "PROOF", "INPUTS"):
    if expected_map[key] != generated_map[key]:
        raise SystemExit(
            f"plonk_fixture deterministic output differs for {key} "
            f"(expected {len(expected_map[key]) // 2} bytes, "
            f"got {len(generated_map[key]) // 2} bytes)"
        )
print("plonk_fixture output exactly matches committed VK/PROOF/INPUTS")
PY
pass "plonk_fixture deterministically reproduces the pinned v1 fixture"

# ---------------------------------------------------------------------------
echo "==> 5. Nim legacy regression and opt-in compile failure"
version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$crate_dir/Cargo.toml" | head -n 1)"
[[ -n "$version" ]] || fail "failed to read rustcrypto-ffi version from Cargo.toml"

legacy_profile="legacy"
legacy_bundle="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/legacy"
if [[ -e "$legacy_bundle" ]]; then
  [[ -d "$legacy_bundle" ]] || fail "legacy vendor bundle path is not a directory: $legacy_bundle"
  [[ -f "$legacy_bundle/manifest.json" ]] \
    || fail "existing legacy vendor bundle is missing manifest.json: $legacy_bundle"
  bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$legacy_bundle" linux-x86_64 "$version" legacy legacy \
    || fail "existing legacy vendor bundle failed validation"
else
  legacy_profile="plonk-bn254-legacy-gate"
  echo "NOTE: no legacy vendor bundle at $legacy_bundle; building a temporary legacy bundle in $tmp"
  legacy_build_log="$tmp/legacy-build.log"
  if ! (cd "$crate_dir" && cargo build --locked --release --lib \
    --no-default-features --features full,bn254-legacy) >"$legacy_build_log" 2>&1; then
    tail -n 60 "$legacy_build_log" >&2
    fail "temporary legacy release build failed"
  fi
  legacy_staging="$cargo_target_dir/release/librust_crypto_ffi.a"
  [[ -s "$legacy_staging" ]] || fail "missing legacy staging staticlib: $legacy_staging"
  legacy_bundle="$tmp/xdg-cache/rustcrypto/ffi/v${version}/linux-x86_64/${legacy_profile}"
  if ! (cd "$crate_dir" && python3 tools/build_archives.py \
    --target linux-x86_64 \
    --profile release \
    --profile-label "$legacy_profile" \
    --staging "$legacy_staging" \
    --output "$legacy_bundle") >"$tmp/legacy-split.log" 2>&1; then
    cat "$tmp/legacy-split.log" >&2 || true
    fail "temporary legacy archive split failed"
  fi
  bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$legacy_bundle" linux-x86_64 "$version" "$legacy_profile" legacy \
    || fail "temporary legacy bundle failed validation"
  export XDG_CACHE_HOME="$tmp/xdg-cache"
fi
legacy_plonk_archive="$legacy_bundle/librust_crypto_ffi_plonk_bn254.a"
[[ -s "$legacy_plonk_archive" ]] || fail "legacy bundle is missing $legacy_plonk_archive"
assert_archive_has_roots "$legacy_plonk_archive" \
  || fail "legacy plonk archive root closure check failed"

legacy_nim_bin="$tmp/test_plonk_nim"
legacy_nim_log="$tmp/test_plonk_nim.log"
if ! (cd "$repo_root" && nim c -r --hints:off --warnings:off \
  -d:rustcryptoBn254Legacy \
  -d:rustCryptoProfile="$legacy_profile" \
  --path:"$repo_root/src" \
  -o:"$legacy_nim_bin" \
  "$repo_root/tests/algorithm/test_plonk.nim") >"$legacy_nim_log" 2>&1; then
  cat "$legacy_nim_log" >&2 || true
  fail "tests/algorithm/test_plonk.nim failed under the legacy profile"
fi
python3 - "$legacy_nim_log" <<'PY'
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
if "[Suite] plonk bn254 (genshi-core profile)" not in text:
    raise SystemExit("Nim plonk suite header missing from output")
ok_count = text.count("[OK]")
if ok_count <= 0:
    raise SystemExit("Nim plonk suite executed zero passing tests")
if "[FAILED]" in text:
    raise SystemExit("Nim plonk suite reported [FAILED] cases")
print(f"Nim plonk suite OK cases={ok_count}")
PY
nim_symbols="$(defined_symbols "$legacy_nim_bin")"
for root in "${legacy_roots[@]}"; do
  grep -qx "$root" <<<"$nim_symbols" \
    || fail "Nim legacy test binary is missing linked C ABI root $root"
done
pass "tests/algorithm/test_plonk.nim passed with all 3 PlonkBn254 C ABI roots linked"

cat >"$tmp/direct_import_no_define.nim" <<'NIM'
import rustcrypto/algorithm/plonk
NIM
no_define_log="$tmp/nim-no-define.log"
if (cd "$repo_root" && nim check --hints:off --warnings:off \
  --path:"$repo_root/src" "$tmp/direct_import_no_define.nim") >"$no_define_log" 2>&1; then
  fail "direct Nim import of algorithm/plonk without -d:rustcryptoBn254Legacy unexpectedly compiled"
fi
if ! grep -Eq 'rustcryptoBn254Legacy|opt-in' "$no_define_log"; then
  cat "$no_define_log" >&2 || true
  fail "direct Nim import failure lacks the explicit opt-in error message"
fi
pass "direct Nim import of PlonkBn254 without -d:rustcryptoBn254Legacy fails with opt-in error"

# ---------------------------------------------------------------------------
echo "==> 6. Fresh standard build has no PlonkBn254/genshi/KZG symbols"
standard_build_log="$tmp/standard-build.log"
if ! (cd "$crate_dir" && cargo build --locked --release --lib \
  --no-default-features --features full) >"$standard_build_log" 2>&1; then
  tail -n 80 "$standard_build_log" >&2
  fail "fresh standard release build failed"
fi
standard_staging="$cargo_target_dir/release/librust_crypto_ffi.a"
[[ -s "$standard_staging" ]] || fail "missing fresh standard staging staticlib: $standard_staging"
scan_no_legacy_markers "$standard_staging" \
  || fail "fresh standard staging staticlib contains legacy symbols"

standard_bundle="$tmp/standard-bundle"
rm -rf "$standard_bundle"
if ! (cd "$crate_dir" && python3 tools/build_archives.py \
  --target linux-x86_64 \
  --profile release \
  --staging "$standard_staging" \
  --output "$standard_bundle") >"$tmp/standard-split.log" 2>&1; then
  cat "$tmp/standard-split.log" >&2 || true
  fail "fresh standard archive split failed"
fi
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$standard_bundle" linux-x86_64 "$version" release standard \
  || fail "fresh standard bundle failed validation"
[[ ! -e "$standard_bundle/librust_crypto_ffi_plonk_bn254.a" ]] \
  || fail "fresh standard bundle unexpectedly contains librust_crypto_ffi_plonk_bn254.a"
assert_no_plonk_in_manifest "$standard_bundle/manifest.json" \
  || fail "fresh standard manifest contains PlonkBn254/legacy entries"
shopt -s nullglob
for archive in "$standard_bundle"/*.a; do
  scan_no_legacy_markers "$archive" \
    || fail "fresh standard archive $archive contains legacy symbols"
done
shopt -u nullglob
pass "fresh standard staticlib/archives/manifest contain no PlonkBn254/genshi/KZG symbols"

# ---------------------------------------------------------------------------
echo "==> 7. Existing standard dist/vendor bundles (if present)"
checked_existing=0
for standard_dir in \
  "$crate_dir/dist/linux-x86_64/release" \
  "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/release"; do
  if [[ ! -e "$standard_dir" ]]; then
    echo "NOTE: standard bundle directory not present (skipped): $standard_dir"
    continue
  fi
  [[ -d "$standard_dir" ]] || fail "standard bundle path is not a directory: $standard_dir"
  [[ -f "$standard_dir/manifest.json" ]] \
    || fail "existing standard bundle is missing manifest.json: $standard_dir"
  bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$standard_dir" linux-x86_64 "$version" release standard \
    || fail "existing standard bundle failed validation: $standard_dir"
  [[ ! -e "$standard_dir/librust_crypto_ffi_plonk_bn254.a" ]] \
    || fail "existing standard bundle contains librust_crypto_ffi_plonk_bn254.a: $standard_dir"
  assert_no_plonk_in_manifest "$standard_dir/manifest.json" \
    || fail "existing standard manifest contains PlonkBn254/legacy entries: $standard_dir"
  shopt -s nullglob
  existing_archives=("$standard_dir"/*.a)
  shopt -u nullglob
  [[ ${#existing_archives[@]} -gt 0 ]] \
    || fail "existing standard bundle has no archives: $standard_dir"
  for archive in "${existing_archives[@]}"; do
    scan_no_legacy_markers "$archive" \
      || fail "existing standard archive $archive contains legacy symbols"
  done
  checked_existing=$((checked_existing + 1))
  pass "existing standard bundle has no PlonkBn254 archive/symbols: $standard_dir"
done
if [[ "$checked_existing" -eq 0 ]]; then
  echo "NOTE: no existing dist/vendor standard bundles present; fresh standard bundle already verified"
fi

echo "PASS SUMMARY: fixture pin; hardened archives.json metadata; default/full vs legacy cargo tree; legacy Rust lib/integration tests; deterministic plonk_fixture; Nim legacy regression + opt-in compile failure; fresh and existing standard bundle symbol closure (no PlonkBn254/genshi/KZG)"
echo "PlonkBn254 legacy isolation gate passed"
