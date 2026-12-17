#!/usr/bin/env bash
# Independent-consumer acceptance test for the Plonky3 AIR framework boundary.
#
# Usage: ci/test_plonky3_fresh_air_consumer.sh [output-dir]
#
# The crate under examples/plonky3-fresh-consumer owns a completely new
# test-only AIR (0x70000001 / revision 7) with its own public/witness schema.
# This script verifies that:
#   * the consumer proves/verifies natively through the public library API;
#   * a verify-only build compiles without a ProverAir implementation and can
#     still validate a public envelope and descriptor manifest;
#   * the crate type-checks for wasm32-unknown-unknown;
#   * every p3 dependency is 0.8.0 and rustcrypto-ffi resolves to the local
#     path with a `>=0.3.0` requirement;
#   * the consumer contains no copied library source and only imports public
#     rust_crypto_ffi::plonky3 paths;
#   * the library's own src tree is byte-identical before and after the build;
#   * a consumer-owned C ABI/archive (`rustcrypto_fresh_air_*`) is built for
#     both prover and verify-only, and the verify-only bundle omits the prover;
#   * a runnable Nim verifier links that archive through the manifest resolver
#     with no `--passL`, verifies fresh.proof/public, checks introspection, and
#     rejects tampered proofs, wrong public values and an unknown AIR id;
#   * a compile-only Nim snippet accepts the new AIR identity structurally and
#     rejects the retired application profile identities.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
crate_dir="$repo_root/examples/plonky3-fresh-consumer"
manifest="$crate_dir/Cargo.toml"
library_src="$repo_root/rustcrypto-ffi/src"
library_manifest="$repo_root/rustcrypto-ffi/Cargo.toml"

usage() {
  echo "usage: $0 [output-dir]" >&2
}

if [[ $# -gt 1 ]]; then
  usage
  exit 2
fi

if [[ $# -eq 1 ]]; then
  out_dir="$1"
else
  out_dir="$(mktemp -d "${TMPDIR:-/tmp}/plonky3-fresh-air-consumer.XXXXXX")"
fi
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd -P)"

cleanup_fresh_air_consumer() {
  local status=$?
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup_fresh_air_consumer EXIT
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "fresh AIR consumer check FAILED: cannot acquire shared archive lock" >&2
  exit 1
fi

report="$out_dir/fresh-air-consumer-report.txt"
prover_log="$out_dir/cargo-test-prover.log"
verify_only_log="$out_dir/cargo-test-verify-only.log"
wasm_log="$out_dir/cargo-check-wasm.log"
tree_log="$out_dir/cargo-tree.log"
metadata_json="$out_dir/cargo-metadata.json"
metadata_check="$out_dir/cargo-metadata-check.txt"
static_scan="$out_dir/static-consumer-scan.txt"
nim_log="$out_dir/nim-compile-only.log"
fresh_profile="plonky3-fresh-consumer"
fresh_verify_profile="plonky3-fresh-consumer-verify-only"
fresh_bundle_prover=""
fresh_bundle_verify_only=""
fresh_bundle_prover_log="$out_dir/bundle-fresh-prover.log"
fresh_bundle_verify_only_log="$out_dir/bundle-fresh-verify-only.log"
fresh_fixtures="$out_dir/fixtures"
fresh_fixture_log="$out_dir/fixtures.log"
fresh_nim_log="$out_dir/nim-fresh-verification.log"
fresh_nim_output="$out_dir/nim-fresh-verification-output.txt"
fresh_nim_bin="$out_dir/fresh_air_verification_bin"
fresh_link_cmd_log="$out_dir/nim-fresh-link-command.log"
fresh_link_cmd_file="$out_dir/nim-fresh-link-command.txt"
fresh_nim_status="skipped"
fresh_fixture_sha="$out_dir/fixtures-sha256.txt"

fail() {
  echo "fresh AIR consumer check FAILED: $*" >&2
  exit 1
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool not found: $1"
}

hash_tree() {
  find "$1" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum |
    awk '{print $1}'
}

for tool in cargo rustc python3 nim; do
  require_tool "$tool"
done

[[ -f "$manifest" ]] || fail "missing consumer manifest: $manifest"
[[ -f "$crate_dir/Cargo.lock" ]] || fail "missing committed consumer Cargo.lock"

echo "==> Fresh AIR consumer check"
echo "==> repo:  $repo_root"
echo "==> crate: $crate_dir"
echo "==> out:   $out_dir"

# Snapshot before any cargo invocation. `git diff --quiet` is not usable here
# because the branch refactor is intentionally uncommitted; hashing the actual
# source tree is the reliable check.
library_hash_before="$(hash_tree "$library_src")"

# ---------------------------------------------------------------------------
# 1. Native prover build
# ---------------------------------------------------------------------------
echo "==> cargo test (default/prover, locked release)"
if ! CARGO_TARGET_DIR="$out_dir/target-prover" \
  cargo test --locked --release --manifest-path "$manifest" \
  >"$prover_log" 2>&1; then
  cat "$prover_log" >&2
  fail "native prover tests failed"
fi
prover_summary="$(grep -E '^test result:' "$prover_log" | tr '\n' ' ' || true)"
echo "    $prover_summary"

# ---------------------------------------------------------------------------
# 2. Verify-only build in an independent target directory
# ---------------------------------------------------------------------------
echo "==> cargo test (verify-only, locked release)"
if ! CARGO_TARGET_DIR="$out_dir/target-verify-only" \
  cargo test --locked --release --manifest-path "$manifest" --features verify-only \
  >"$verify_only_log" 2>&1; then
  cat "$verify_only_log" >&2
  fail "verify-only tests failed"
fi
verify_only_summary="$(grep -E '^test result:' "$verify_only_log" | tr '\n' ' ' || true)"
echo "    $verify_only_summary"
grep -q '^test prover_implementation_is_not_compiled ... ok$' "$verify_only_log" \
  || fail "verify-only build did not run the prover-absence check"

# ---------------------------------------------------------------------------
# 3. wasm32-unknown-unknown type check
# ---------------------------------------------------------------------------
wasm_std_dir="$(rustc --print sysroot)/lib/rustlib/wasm32-unknown-unknown"
if [[ -d "$wasm_std_dir" ]]; then
  echo "==> cargo check (wasm32-unknown-unknown)"
  if ! CARGO_TARGET_DIR="$out_dir/target-wasm" \
    cargo check --locked --release --manifest-path "$manifest" \
      --target wasm32-unknown-unknown --no-default-features --features plonky3 \
    >"$wasm_log" 2>&1; then
    cat "$wasm_log" >&2
    fail "wasm32-unknown-unknown check failed"
  fi
  wasm_status="ok (--no-default-features --features plonky3)"
else
  wasm_status="skipped: wasm32-unknown-unknown standard library is not installed"
  echo "==> $wasm_status"
fi

# ---------------------------------------------------------------------------
# 4. Dependency graph: p3 0.8.0 and path-resolved rustcrypto-ffi >=0.3.0
# ---------------------------------------------------------------------------
echo "==> cargo tree (p3 version guard)"
if ! CARGO_TARGET_DIR="$out_dir/target-tree" \
  cargo tree --locked --manifest-path "$manifest" >"$tree_log" 2>&1; then
  cat "$tree_log" >&2
  fail "cargo tree failed"
fi
p3_lines="$(grep -oE 'p3-[a-z0-9_-]+ v[0-9]+\.[0-9]+\.[0-9]+' "$tree_log" || true)"
[[ -n "$p3_lines" ]] || fail "cargo tree contains no p3 packages"
p3_versions="$(printf '%s\n' "$p3_lines" | awk '{print $2}' | sort -u)"
unexpected_versions="$(printf '%s\n' "$p3_versions" | grep -vx 'v0.8.0' || true)"
[[ -z "$unexpected_versions" ]] \
  || fail "unexpected p3 versions (expected 0.8.0): $unexpected_versions"
echo "    p3 packages: $(printf '%s\n' "$p3_lines" | awk '{print $1}' | sort -u | tr '\n' ' ')"

echo "==> cargo metadata (path/version guard)"
if ! cargo metadata --locked --format-version 1 --manifest-path "$manifest" \
  >"$metadata_json" 2>"$out_dir/cargo-metadata.err"; then
  cat "$out_dir/cargo-metadata.err" >&2
  fail "cargo metadata failed"
fi
if ! python3 - "$metadata_json" "$library_manifest" >"$metadata_check" <<'PY'
import json
import os
import sys
import tomllib

metadata = json.load(open(sys.argv[1], encoding="utf-8"))
expected_manifest = os.path.realpath(sys.argv[2])
with open(expected_manifest, "rb") as manifest_file:
    expected_version = tomllib.load(manifest_file)["package"]["version"]
packages = [p for p in metadata["packages"] if p["name"] == "rustcrypto-ffi"]
if len(packages) != 1:
    print(f"rustcrypto-ffi package count = {len(packages)}", file=sys.stderr)
    sys.exit(1)
package = packages[0]
actual_manifest = os.path.realpath(package["manifest_path"])
if package["version"] != expected_version:
    print(
        f"rustcrypto-ffi version = {package['version']} (expected {expected_version})",
        file=sys.stderr,
    )
    sys.exit(1)
if package["source"] is not None:
    print(f"rustcrypto-ffi source = {package['source']!r} (expected path source)", file=sys.stderr)
    sys.exit(1)
if actual_manifest != expected_manifest:
    print(f"rustcrypto-ffi manifest = {actual_manifest}", file=sys.stderr)
    print(f"expected = {expected_manifest}", file=sys.stderr)
    sys.exit(1)
consumer = [p for p in metadata["packages"] if p["name"] == "plonky3-fresh-consumer"]
if len(consumer) != 1:
    print("plonky3-fresh-consumer package is missing", file=sys.stderr)
    sys.exit(1)
print(f"package=rustcrypto-ffi version={package['version']} source=path")
print(f"manifest_path={actual_manifest}")
print(f"consumer=plonky3-fresh-consumer version={consumer[0]['version']}")
PY
then
  cat "$metadata_check" >&2
  fail "rustcrypto-ffi did not resolve to the expected path/version"
fi
cat "$metadata_check"

# ---------------------------------------------------------------------------
# 5. Static consumer boundary check
# ---------------------------------------------------------------------------
echo "==> static consumer boundary scan"
if ! python3 - "$crate_dir" "$library_src" "$library_manifest" >"$static_scan" <<'PY'
import hashlib
import pathlib
import re
import sys

crate_dir = pathlib.Path(sys.argv[1])
library_src = pathlib.Path(sys.argv[2])
library_manifest = pathlib.Path(sys.argv[3])

consumer_rust = sorted(crate_dir.rglob("*.rs"))
if not consumer_rust:
    print("no Rust sources found in the consumer crate", file=sys.stderr)
    sys.exit(1)

# 5a. No file is an exact copy of a library source file.
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

library_hashes = {digest(path): path for path in library_src.rglob("*.rs")}
copied = [path for path in consumer_rust if digest(path) in library_hashes]
if copied:
    for path in copied:
        print(f"copied library source: {path} == {library_hashes[digest(path)]}", file=sys.stderr)
    sys.exit(1)

# 5b. The consumer must not include a library file by path or include!.
for path in consumer_rust:
    text = path.read_text(encoding="utf-8")
    if re.search(r"\binclude!\s*\(", text) or re.search(r"#\[path\s*=", text):
        print(f"consumer includes source by path: {path}", file=sys.stderr)
        sys.exit(1)

# 5c. Every rust_crypto_ffi import must start at the public plonky3 module, and
# no sample/legacy module may be referenced.
banned = [
    "plonky3::registry",
    "plonky3::fixtures",
    "plonky3::legacy",
    "plonky3::ffi",
    "plonky3::air",
    "plonky3::chain",
    "plonky3::composite",
    "plonky3::gadget",
    "plonky3::merkle",
    "plonky3::merkle1",
    "plonky3::uint",
]
import_count = 0
for path in consumer_rust:
    text = path.read_text(encoding="utf-8")
    for match in re.finditer(r"rust_crypto_ffi::", text):
        rest = text[match.end():]
        if not (
            rest.startswith("plonky3")
            or rest.startswith("application_air_dispatch")
            or rest.startswith("RUSTCRYPTO_")
            or rest.startswith("{RUSTCRYPTO_")
        ):
            print(f"non-public rust_crypto_ffi import in {path}: {rest[:40]!r}", file=sys.stderr)
            sys.exit(1)
        import_count += 1
    for name in banned:
        if name in text:
            print(f"consumer references {name} in {path}", file=sys.stderr)
            sys.exit(1)

# 5d. The library manifest is untouched and the only path dependency is the
# library itself.
manifest_text = (crate_dir / "Cargo.toml").read_text(encoding="utf-8")
path_dependencies = re.findall(r'path\s*=\s*"([^"]+)"', manifest_text)
if path_dependencies != ["../../rustcrypto-ffi"]:
    print(f"unexpected path dependencies: {path_dependencies}", file=sys.stderr)
    sys.exit(1)

# 5e. The test-only AIR identity must not leak into the library source.
identity_markers = ["0x7000_0001", "0x70000001", "70000001", "fresh-consumer"]
for marker in identity_markers:
    for path in library_src.rglob("*"):
        if path.is_file() and marker in path.read_text(encoding="utf-8", errors="ignore"):
            print(f"library source unexpectedly contains test identity {marker!r}: {path}", file=sys.stderr)
            sys.exit(1)

print(f"consumer_rust_files={len(consumer_rust)}")
print(f"rust_crypto_ffi_import_references={import_count}")
print("copied_library_files=0")
print("path_dependency=../../rustcrypto-ffi")
print("test_air_identity_absent_from_library=yes")
print("boundary_scan=ok")
PY
then
  cat "$static_scan" >&2
  fail "consumer boundary scan failed"
fi
cat "$static_scan"

# ---------------------------------------------------------------------------
# 6. Consumer-owned C ABI/archive bundles
# ---------------------------------------------------------------------------
echo "==> Build fresh consumer prover bundle (linux-x86_64)"
if ! CARGO_TARGET_DIR="$out_dir/target-bundle-prover" \
  bash "$repo_root/ci/build_plonky3_fresh_consumer_bundle.sh" \
    linux-x86_64 prover >"$fresh_bundle_prover_log" 2>&1; then
  cat "$fresh_bundle_prover_log" >&2
  fail "fresh consumer prover bundle build failed"
fi
fresh_bundle_prover="$(tail -n 1 "$fresh_bundle_prover_log" | tr -d '\r')"
[[ -d "$fresh_bundle_prover" ]] \
  || fail "prover bundle script did not print a directory: $fresh_bundle_prover"

echo "==> Build fresh consumer verify-only bundle (linux-x86_64)"
if ! CARGO_TARGET_DIR="$out_dir/target-bundle-verify-only" \
  bash "$repo_root/ci/build_plonky3_fresh_consumer_bundle.sh" \
    linux-x86_64 verify-only >"$fresh_bundle_verify_only_log" 2>&1; then
  cat "$fresh_bundle_verify_only_log" >&2
  fail "fresh consumer verify-only bundle build failed"
fi
fresh_bundle_verify_only="$(tail -n 1 "$fresh_bundle_verify_only_log" | tr -d '\r')"
[[ -d "$fresh_bundle_verify_only" ]] \
  || fail "verify-only bundle script did not print a directory: $fresh_bundle_verify_only"

for bundle in "$fresh_bundle_prover" "$fresh_bundle_verify_only"; do
  for required in manifest.json \
    librust_crypto_ffi_plonky3_fresh_consumer.a \
    librust_crypto_ffi_common.a \
    symbols-plonky3_fresh_consumer.txt; do
    [[ -s "$bundle/$required" ]] || fail "bundle is missing $required: $bundle"
  done
  [[ ! -e "$bundle/librust_crypto_ffi.a" ]] \
    || fail "aggregate archive must not be present in $bundle"
  shopt -s nullglob
  legacy_archives=("$bundle"/librust_crypto_ffi-*.a)
  shopt -u nullglob
  [[ ${#legacy_archives[@]} -eq 0 ]] \
    || fail "legacy target-named aggregates present: ${legacy_archives[*]}"
  for symbol in rustcrypto_fresh_air_verify rustcrypto_fresh_air_inspect \
    rustcrypto_fresh_air_proof_validate \
    rustcrypto_fresh_air_public_values_validate; do
    grep -q " T $symbol\$" "$bundle/symbols-plonky3_fresh_consumer.txt" \
      || fail "$bundle does not export $symbol"
  done
done
grep -q ' T rustcrypto_fresh_air_prove$' \
  "$fresh_bundle_prover/symbols-plonky3_fresh_consumer.txt" \
  || fail "prover bundle does not export rustcrypto_fresh_air_prove"
if grep -q ' T rustcrypto_fresh_air_prove$' \
  "$fresh_bundle_verify_only/symbols-plonky3_fresh_consumer.txt"; then
  fail "verify-only bundle unexpectedly exports rustcrypto_fresh_air_prove"
fi
echo "    prover=$fresh_bundle_prover"
echo "    verify_only=$fresh_bundle_verify_only"

# ---------------------------------------------------------------------------
# 7. Deterministic fresh fixtures (proof randomness is OS entropy)
# ---------------------------------------------------------------------------
echo "==> Generate fresh.proof / fresh.public"
mkdir -p "$fresh_fixtures"
if ! CARGO_TARGET_DIR="$out_dir/target-bundle-prover" \
  cargo run --locked --release --manifest-path "$manifest" \
    --example fixtures -- "$fresh_fixtures" >"$fresh_fixture_log" 2>&1; then
  cat "$fresh_fixture_log" >&2
  fail "fresh fixture generation failed"
fi
cat "$fresh_fixture_log"
for fixture in fresh.proof fresh.public; do
  [[ -s "$fresh_fixtures/$fixture" ]] \
    || fail "missing or empty fixture: $fresh_fixtures/$fixture"
done
(
  cd "$fresh_fixtures"
  sha256sum fresh.proof fresh.public
) >"$fresh_fixture_sha"

# ---------------------------------------------------------------------------
# 8. Runnable Nim verification against the manifest-resolved archive
# ---------------------------------------------------------------------------
echo "==> Compile and run Nim fresh AIR verification (verify-only profile)"
nim_args=(
  c -r
  --hints:off
  --warnings:off
  --path:"$repo_root/src"
  --path:"$crate_dir/nim"
  -d:rustCryptoProfile="$fresh_verify_profile"
  --nimcache:"$out_dir/nimcache-fresh"
  -o:"$fresh_nim_bin"
  "$crate_dir/nim/fresh_air_verification.nim"
  "$fresh_fixtures"
)
printf '%q ' nim "${nim_args[@]}" >"$out_dir/nim-fresh-command.txt"
printf '\n' >>"$out_dir/nim-fresh-command.txt"
if grep -Eq -- '(--passL|librust_crypto_ffi)' "$out_dir/nim-fresh-command.txt"; then
  fail "Nim verify command must not pass archives or --passL directly"
fi
if ! (
  cd "$repo_root"
  nim "${nim_args[@]}" >"$fresh_nim_output" 2>"$fresh_nim_log"
); then
  cat "$fresh_nim_log" >&2
  cat "$fresh_nim_output" >&2
  fail "Nim fresh AIR verification failed"
fi
cat "$fresh_nim_output"
[[ -x "$fresh_nim_bin" ]] || fail "fresh Nim verification binary was not produced"
for marker in fresh-header fresh-profile-introspection fresh-inspect \
  fresh-verify fresh-tamper fresh-wrong-public fresh-unknown-air \
  fresh-consumer; do
  grep -qx "PASS $marker" "$fresh_nim_output" \
    || fail "Nim verification did not print PASS $marker"
done
fresh_nim_status="ok (runnable verify-only; manifest-resolved archive, no --passL)"

# Record the exact link command and prove it used only the split bundle.
echo "==> Record fresh Nim link command"
if ! (
  cd "$repo_root"
  nim c -f --listCmd --hint:exec:on \
    --path:"$repo_root/src" \
    --path:"$crate_dir/nim" \
    -d:rustCryptoProfile="$fresh_verify_profile" \
    --nimcache:"$out_dir/nimcache-fresh" \
    -o:"$fresh_nim_bin" \
    "$crate_dir/nim/fresh_air_verification.nim"
) >"$fresh_link_cmd_log" 2>&1; then
  cat "$fresh_link_cmd_log" >&2
  fail "failed to record the fresh Nim link command"
fi
fresh_link_cmd="$(
  grep ' \[Link\]$' "$fresh_link_cmd_log" | tail -n 1 |
    sed -e 's/^Hint: //' -e 's/ \[Link\]$//'
)"
[[ -n "$fresh_link_cmd" ]] || fail "could not extract the fresh Nim linker command"
printf '%s\n' "$fresh_link_cmd" >"$fresh_link_cmd_file"
if grep -Eq -- '(--passL|--whole-archive)' "$fresh_link_cmd_file"; then
  fail "fresh link command contains a forbidden link flag"
fi
if grep -Eq '(^|[^A-Za-z0-9_])librust_crypto_ffi\.a([^A-Za-z0-9_]|$)' \
  "$fresh_link_cmd_file"; then
  fail "fresh link command contains the aggregate archive librust_crypto_ffi.a"
fi
if grep -Eq 'librust_crypto_ffi-[^[:space:]]*\.a' "$fresh_link_cmd_file"; then
  fail "fresh link command contains a legacy target-named aggregate archive"
fi
if grep -Fq 'librust_crypto_ffi_plonky3_app.a' "$fresh_link_cmd_file"; then
  fail "fresh link command contains the example plonky3_app archive"
fi
for archive in librust_crypto_ffi_plonky3_fresh_consumer.a \
  librust_crypto_ffi_common.a; do
  grep -Fq -- "$fresh_bundle_verify_only/$archive" "$fresh_link_cmd_file" \
    || fail "fresh link command does not reference $fresh_bundle_verify_only/$archive"
done

# ---------------------------------------------------------------------------
# 9. Nim compile-only structural check
# ---------------------------------------------------------------------------
echo "==> Nim compile-only structural check (no archive linked)"
if ! (
  cd "$repo_root"
  nim c --compileOnly --hints:off --warnings:off \
    --path:"$repo_root/src" \
    -d:rustCryptoProfile="$fresh_verify_profile" \
    --nimcache:"$out_dir/nimcache" \
    "$crate_dir/nim/fresh_air_structural.nim"
) >"$nim_log" 2>&1; then
  cat "$nim_log" >&2
  fail "Nim compile-only structural check failed"
fi
nim_status="ok (compileOnly; structural profile/wire only, not cryptographic verification)"
echo "    $nim_status"

# ---------------------------------------------------------------------------
# 10. Library source must be byte-identical after the consumer build
# ---------------------------------------------------------------------------
library_hash_after="$(hash_tree "$library_src")"
[[ "$library_hash_before" == "$library_hash_after" ]] \
  || fail "rustcrypto-ffi/src changed during the consumer build"
echo "==> library source unchanged: $library_hash_after"

# ---------------------------------------------------------------------------
# 11. Report
# ---------------------------------------------------------------------------
echo "==> Write report: $report"
{
  echo "plonky3 fresh AIR consumer report"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "repo=$repo_root"
  echo "crate=$crate_dir"
  echo "out=$out_dir"
  echo "air_id=0x70000001"
  echo "air_revision=7"
  echo "profile_id=0x50330003"
  echo "profile_revision=1"
  echo "rustc=$(rustc --version 2>/dev/null)"
  echo "cargo=$(cargo --version 2>/dev/null)"
  echo "nim=$(nim --version 2>/dev/null | head -n 1 || echo unavailable)"
  echo
  echo "prover_test_summary=$prover_summary"
  echo "verify_only_test_summary=$verify_only_summary"
  echo "wasm_status=$wasm_status"
  echo "nim_status=$nim_status"
  echo "nim_verification_status=$fresh_nim_status"
  echo "fresh_prover_bundle=$fresh_bundle_prover"
  echo "fresh_verify_only_bundle=$fresh_bundle_verify_only"
  echo "library_src_sha256_before=$library_hash_before"
  echo "library_src_sha256_after=$library_hash_after"
  echo
  echo "p3_versions:"
  printf '%s\n' "$p3_versions"
  echo
  echo "cargo metadata:"
  cat "$metadata_check"
  echo
  echo "static consumer boundary scan:"
  cat "$static_scan"
  echo
  echo "fresh fixture sha256:"
  cat "$fresh_fixture_sha"
  echo
  echo "nim fresh command:"
  cat "$out_dir/nim-fresh-command.txt"
  echo
  echo "fresh exact link command:"
  cat "$fresh_link_cmd_file"
  echo
  echo "fresh Nim output:"
  cat "$fresh_nim_output"
  echo
  echo "limitation=the Nim verifier runs on linux-x86_64 against the verify-only consumer bundle. The wasm target is type-checked only; no browser or ICP runtime is exercised here."
  echo
  echo "logs:"
  echo "  prover=$prover_log"
  echo "  verify_only=$verify_only_log"
  echo "  wasm=$wasm_log"
  echo "  cargo_tree=$tree_log"
  echo "  cargo_metadata=$metadata_json"
  echo "  static_scan=$static_scan"
  echo "  nim=$nim_log"
  echo "  fresh_bundle_prover=$fresh_bundle_prover_log"
  echo "  fresh_bundle_verify_only=$fresh_bundle_verify_only_log"
  echo "  fresh_fixtures=$fresh_fixture_log"
  echo "  fresh_nim=$fresh_nim_log"
  echo "  fresh_link_command=$fresh_link_cmd_log"
} >"$report"

echo "==> Fresh AIR consumer check PASS"
echo "==> report: $report"
