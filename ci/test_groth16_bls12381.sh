#!/usr/bin/env bash
# Experimental Groth16/BLS12-381 profile isolation + test gate.
#
# Scope
# -----
# * Linux x86_64 only. Other hosts print a clear SKIP and exit 0.
# * The verifier-only profile is `--no-default-features --features
#   groth16-bls12381` (sha256/sha3, field_profile and the status helper are unconditional).
#   It must not pull ark-bn254, the ark-r1cs-std prover frontend, or the legacy
#   `groth16` / `groth16_prover` modules. `ark-relations` is expected because
#   ark-groth16 itself depends on it; only the R1CS prover frontend is a
#   violation.
# * The prover profile is `full,groth16-bls12381-prover`. It is split into the
#   normal `dist/<host>/release` bundle, synced to the Nim vendor tree through
#   the existing sync tool, and exercised through the Nim tests.
# * The default `full` build (without the new features) is split into a
#   temporary output: since Stage C it must contain neither the experimental
#   BLS archives nor any of the 9 BN254 legacy/field-only archives/roots.
# * The BN254/BLS12-381 cross-reject unit test runs with the explicit opt-in
#   `full,bn254-legacy,groth16-bls12381-prover` feature set; the published
#   prover bundle stays `full,groth16-bls12381-prover` (no BN254).
#
# Notes
# -----
# * `cargo tree -e features` also prints dev-dependencies. The dev graph pulls
#   genshi-core -> ark-bn254, which is never linked into the staticlib. The
#   isolation gate therefore uses `-e features,no-dev`; the literal requested
#   command is still recorded in the report for the inventory.
# * The `full,groth16-bls12381-prover` bundle is opt-in. It overwrites the
#   default native/wasm vendor bundle under src/rustcrypto/vendor; restore it
#   with `nimble fetchRustFfi` or `nimble buildRustFfiLocal` when needed.
# * No `git add` / `git commit` is performed.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  *)
    echo "SKIP: Groth16/BLS12-381 gate requires Linux x86_64 (got $(uname -s) $(uname -m))."
    exit 0
    ;;
esac

tmp_root="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_root"
tmp="$(mktemp -d "$tmp_root/groth16-bls12381.XXXXXX")"
tmp="$(cd "$tmp" && pwd)"

# Honor an explicit target dir so CI can isolate the build cache. Defaults to
# the normal crate target to reuse cached dependencies.
cargo_target_dir="${GROTH16_BLS12381_CARGO_TARGET_DIR:-${CARGO_TARGET_DIR:-$crate_dir/target}}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

report_dir="${GROTH16_BLS12381_REPORT_DIR:-}"

passed=()
skipped=()
failure_reason=""
current_step="initialization"

pass() {
  passed+=("$1")
  echo "PASS: $1"
}

skip() {
  skipped+=("$1")
  echo "SKIP: $1"
}

fail() {
  failure_reason="$*"
  echo "FAIL: $*" >&2
  exit 1
}

print_summary() {
  {
    echo
    echo "==> Groth16/BLS12-381 gate summary"
    if [[ ${#passed[@]} -gt 0 ]]; then
      printf '  PASS  %s\n' "${passed[@]}"
    fi
    if [[ ${#skipped[@]} -gt 0 ]]; then
      printf '  SKIP  %s\n' "${skipped[@]}"
    fi
    if [[ -n "$failure_reason" ]]; then
      printf '  FAIL  %s\n' "$failure_reason"
    fi
  } | tee "$tmp/summary.txt"
}

copy_reports() {
  [[ -n "$report_dir" ]] || return 0
  mkdir -p "$report_dir"
  find "$tmp" -maxdepth 1 -type f \
    \( -name '*.log' -o -name '*.json' -o -name '*.txt' -o -name '*.nm' \) \
    -exec cp -f {} "$report_dir"/ \; 2>/dev/null || true
}

cleanup() {
  local status=$?
  trap - EXIT
  if [[ "$status" -ne 0 && -z "$failure_reason" ]]; then
    failure_reason="step '$current_step' failed with exit status $status"
  fi
  print_summary
  copy_reports
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT

run_in_crate() {
  local name="$1"
  current_step="$name"
  shift
  ( cd "$crate_dir" && "$@" ) 2>&1 | tee "$tmp/$name"
}

# Each targeted Cargo invocation must execute at least one real test.
# Explicit color control keeps the libtest summary machine-readable in CI.
run_test_in_crate() {
  local name="$1"
  shift
  run_in_crate "$name" cargo test --locked --color never "$@"
  grep -Eq '^test result: ok\. [1-9][0-9]* passed; 0 failed;' "$tmp/$name" \
    || fail "no successful non-zero Rust test result in $name"
}

run_in_repo() {
  local name="$1"
  current_step="$name"
  shift
  ( cd "$repo_root" && "$@" ) 2>&1 | tee "$tmp/$name"
}

target_installed() {
  local target="$1"
  command -v rustup >/dev/null 2>&1 || return 1
  rustup target list --installed 2>/dev/null | grep -Fxq "$target"
}

find_nm() {
  if command -v llvm-nm >/dev/null 2>&1; then
    command -v llvm-nm
    return 0
  fi
  local sysroot candidate
  sysroot="$(rustc --print sysroot 2>/dev/null || true)"
  if [[ -n "$sysroot" ]]; then
    for candidate in "$sysroot"/lib/rustlib/*/bin/llvm-nm; do
      if [[ -x "$candidate" ]]; then
        printf '%s\n' "$candidate"
        return 0
      fi
    done
  fi
  command -v nm 2>/dev/null || true
}

defined_symbols() {
  "$nm_tool" -g "$1" | awk '$1 != "U" && NF >= 2 { print $NF }' | sort -u
}

# ---------------------------------------------------------------------------
echo "==> Repository inventory"
git -C "$repo_root" rev-parse HEAD | tee "$tmp/head.txt"
git -C "$repo_root" status --short | tee "$tmp/git-status.txt" || true

count_refs() {
  local pattern="$1" count
  count="$(git -C "$repo_root" grep -lEi "$pattern" -- . \
    ':!rustcrypto-ffi/target' ':!rustcrypto-ffi/dist' 2>/dev/null | wc -l)" || true
  count="${count//[!0-9]/}"
  printf '%s' "${count:-0}"
}

inventory_line="grep inventory: bn254_refs=$(count_refs 'bn254|bn256|alt_bn128|ark_bn254|grumpkin') bls12381_refs=$(count_refs 'bls12381|bls12_381|ark_bls12_381')"
printf '%s\n' "$inventory_line" | tee "$tmp/inventory.txt"

# ---------------------------------------------------------------------------
echo "==> Verifier-only dependency isolation"
# Record the literal feature graph first. It includes dev-dependencies; the
# gated graph below removes them because they are not part of the staticlib.
run_in_crate cargo-tree-features.log \
  cargo tree --locked --no-default-features --features groth16-bls12381 -e features
run_in_crate cargo-tree-isolation.log \
  cargo tree --locked --no-default-features --features groth16-bls12381 -e features,no-dev

isolation_tree="$tmp/cargo-tree-isolation.log"
if grep -Eq '(^|[[:space:]])ark-bn254 v' "$isolation_tree"; then
  fail "verifier-only graph contains ark-bn254 (legacy BN254 backend)"
fi
if grep -Eq '(^|[[:space:]])ark-r1cs-std v' "$isolation_tree"; then
  fail "verifier-only graph contains ark-r1cs-std (prover frontend)"
fi
if grep -Eq 'rustcrypto-ffi feature "full"' "$isolation_tree"; then
  fail "verifier-only graph unexpectedly enables the legacy full feature"
fi
if grep -Eq 'rustcrypto-ffi feature "groth16-bls12381-prover"' "$isolation_tree"; then
  fail "verifier-only graph unexpectedly enables groth16-bls12381-prover"
fi
# `ark-relations` is allowed: ark-groth16 itself depends on it. Make sure the
# only prover-ish path is absent by checking the inverse graph as well.
run_in_crate cargo-tree-ark-relations.log \
  cargo tree --locked --no-default-features --features groth16-bls12381 \
  -e features,no-dev -i ark-relations
if grep -Eq '(^|[[:space:]])ark-r1cs-std v' "$tmp/cargo-tree-ark-relations.log"; then
  fail "ark-relations is reachable through the ark-r1cs-std prover graph"
fi
pass "verifier-only graph excludes ark-bn254, ark-r1cs-std, and legacy full/groth16 modules"

# ---------------------------------------------------------------------------
echo "==> Build verifier-only staticlib ($native_target)"
run_in_crate build-verifier.log \
  cargo build --locked --release --lib --no-default-features --features groth16-bls12381

verifier_staging="$cargo_target_dir/release/librust_crypto_ffi.a"
[[ -s "$verifier_staging" ]] || fail "verifier-only staging staticlib missing: $verifier_staging"
verifier_staging_copy="$tmp/librust_crypto_ffi.verifier.a"
cp "$verifier_staging" "$verifier_staging_copy"

echo "==> Split verifier-only archive into a temporary bundle"
pruned="$tmp/pruned-verifier-crate"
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

# `--no-default-features --features groth16-bls12381` compiles the
# unconditional sha256/sha3 and field_profile modules plus the verifier. Every
# other algorithm must be treated as optional for this pruned split.
keep = {"sha256", "sha3", "field_profile", "groth16_bls12381"}
for entry in config["algorithms"]:
    entry["optional"] = entry["id"] not in keep

with open(destination, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2)
    handle.write("\n")
PY

verifier_dist="$tmp/verifier-dist"
mkdir -p "$verifier_dist"
run_in_crate split-verifier.log \
  python3 "$pruned/tools/build_archives.py" \
  --target "$native_target" \
  --profile release \
  --staging "$verifier_staging_copy" \
  --output "$verifier_dist"

echo "==> Assert verifier-only archive set"
for required in groth16_bls12381 common; do
  [[ -s "$verifier_dist/librust_crypto_ffi_$required.a" ]] \
    || fail "verifier-only bundle missing librust_crypto_ffi_$required.a"
done
for forbidden in \
  groth16 groth16_prover groth16_bls12381_prover bls \
  bn254 bn254_field poseidon poseidon2 plonk_bn254 halo2_kzg halo2_ipa; do
  [[ ! -e "$verifier_dist/librust_crypto_ffi_$forbidden.a" ]] \
    || fail "verifier-only bundle unexpectedly contains librust_crypto_ffi_$forbidden.a"
done
for prefix in halo2 plonk plonky2; do
  if compgen -G "$verifier_dist/librust_crypto_ffi_${prefix}*.a" >/dev/null; then
    fail "verifier-only bundle unexpectedly contains a ${prefix}* archive"
  fi
done

cp "$verifier_dist/manifest.json" "$tmp/manifest-verifier.json"
python3 - "$tmp/manifest-verifier.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)

allowed = {"sha256", "sha3", "field_profile", "groth16_bls12381"}
archives = set(manifest["archives"])
algorithms = set(manifest["algorithms"])
missing = {"common", "groth16_bls12381"} - archives
if missing:
    raise SystemExit(f"verifier manifest missing archives: {sorted(missing)}")
extra = archives - allowed - {"common"}
if extra:
    raise SystemExit(f"verifier manifest contains unexpected archives: {sorted(extra)}")
if algorithms != allowed:
    raise SystemExit(f"verifier manifest algorithms mismatch: {sorted(algorithms)}")

symbols = set(manifest["archives"]["groth16_bls12381"].get("symbols", []))
required = {
    "rustcrypto_groth16_bls12381_verify",
    "rustcrypto_groth16_bls12381_vk_validate",
    "rustcrypto_groth16_bls12381_proof_validate",
}
if not required <= symbols:
    raise SystemExit(f"verifier manifest missing roots: {sorted(required - symbols)}")
for symbol in sorted(symbols):
    if symbol.startswith("rustcrypto_groth16_bls12381_") and (
        "_prove" in symbol
        or "_setup" in symbol
        or "_keygen" in symbol
        or "_key_prepare" in symbol
        or "_key_release" in symbol
        or "_prepare" in symbol
        or "_prepared_" in symbol
    ):
        raise SystemExit(f"verifier manifest exports prover root: {symbol}")
print("manifest ok: verifier archives=", sorted(archives), "roots=", sorted(required))
PY

nm_tool="$(find_nm)"
[[ -n "$nm_tool" ]] || fail "nm/llvm-nm is required to inspect the archive"
python3 "$repo_root/ci/wasm/verify_only_policy.py" --profile bls-verifier \
  --native-minimal --manifest "$verifier_dist/manifest.json" --nm "$nm_tool"

defined_symbols "$verifier_dist/librust_crypto_ffi_groth16_bls12381.a" \
  > "$tmp/nm-verifier-groth16-bls12381.txt"
grep -Fxq 'rustcrypto_groth16_bls12381_verify' \
  "$tmp/nm-verifier-groth16-bls12381.txt" \
  || fail "verifier archive does not define rustcrypto_groth16_bls12381_verify"
if grep -Eq 'rustcrypto_groth16_bls12381_(prove|setup|keygen|prepare)' \
  "$tmp/nm-verifier-groth16-bls12381.txt"; then
  fail "verifier archive defines a prover/setup/prepared root"
fi
if grep -Eq 'rustcrypto_groth16_bls12381_prepared_' \
  "$tmp/nm-verifier-groth16-bls12381.txt"; then
  fail "verifier archive defines a prepared-key root"
fi
if grep -Eq 'rustcrypto_groth16_bn254_' "$tmp/nm-verifier-groth16-bls12381.txt"; then
  fail "verifier archive defines legacy BN254 Groth16 roots"
fi

defined_symbols "$verifier_dist/librust_crypto_ffi_common.a" \
  > "$tmp/nm-verifier-common.txt"
if grep -Eq 'rustcrypto_(groth16|bn254|halo2|plonk|plonky2|bls12_)' \
  "$tmp/nm-verifier-common.txt"; then
  fail "verifier-only common archive defines foreign ZK/curve roots"
fi
pass "verifier-only archive defines verify and no prove/setup or legacy BN254 roots"

# ---------------------------------------------------------------------------
echo "==> Default full build isolation (temporary output)"
run_in_crate build-default-full.log \
  cargo build --locked --release --lib
full_staging="$cargo_target_dir/release/librust_crypto_ffi.a"
[[ -s "$full_staging" ]] || fail "default full staging staticlib missing: $full_staging"
full_staging_copy="$tmp/librust_crypto_ffi.full.a"
cp "$full_staging" "$full_staging_copy"

full_dist="$tmp/full-dist"
mkdir -p "$full_dist"
run_in_crate split-default-full.log \
  python3 tools/build_archives.py \
  --target "$native_target" \
  --profile release \
  --staging "$full_staging_copy" \
  --output "$full_dist"

cp "$full_dist/manifest.json" "$tmp/manifest-default-full.json"
[[ ! -e "$full_dist/librust_crypto_ffi_groth16_bls12381.a" ]] \
  || fail "default full bundle unexpectedly contains groth16_bls12381"
[[ ! -e "$full_dist/librust_crypto_ffi_groth16_bls12381_prover.a" ]] \
  || fail "default full bundle unexpectedly contains groth16_bls12381_prover"

python3 - "$tmp/manifest-default-full.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)

for algorithm in (
    "groth16_bls12381", "groth16_bls12381_prover",
    "bn254", "bn254_field", "poseidon", "poseidon2", "groth16",
    "groth16_prover", "plonk_bn254", "halo2_kzg", "halo2_ipa",
):
    if algorithm in manifest["archives"]:
        raise SystemExit(f"default full manifest contains {algorithm}")
    if algorithm in manifest["algorithms"]:
        raise SystemExit(f"default full algorithm list contains {algorithm}")
print("manifest ok: default full excludes BLS12-381 and all BN254 archives")
PY

for archive_id in bn254 bn254_field poseidon poseidon2 groth16 groth16_prover plonk_bn254 halo2_kzg halo2_ipa; do
  if [[ -e "$full_dist/librust_crypto_ffi_${archive_id}.a" ]]; then
    fail "default full bundle unexpectedly contains librust_crypto_ffi_${archive_id}.a"
  fi
done
for archive in "$full_dist"/*.a; do
  defined_symbols "$archive" > "$tmp/nm-default-$(basename "$archive").txt"
  if grep -Eq '^rustcrypto_(bn254_|bn254$|groth16_|groth16$|halo2_|halo2$|plonk_|plonk$|poseidon)' \
    "$tmp/nm-default-$(basename "$archive").txt"; then
    fail "default full archive $(basename "$archive") defines BN254/legacy roots"
  fi
done
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$full_dist" "$native_target" "" release standard
pass "default full produces no BLS12-381 or BN254 legacy/field-only archives or roots"

# ---------------------------------------------------------------------------
echo "==> wasm32 checks"
if target_installed wasm32-unknown-unknown; then
  run_in_crate wasm-unknown-verifier.log \
    cargo check --locked --target wasm32-unknown-unknown \
    --no-default-features --features groth16-bls12381
  # The supported bundled prover profile (full + prover).
  run_in_crate wasm-unknown-prover.log \
    cargo check --locked --target wasm32-unknown-unknown \
    --features full,groth16-bls12381-prover
  # The standalone prover feature now pulls getrandom's wasm "js" feature
  # itself, so a verify-only-free prover wasm build must also work.
  run_in_crate wasm-unknown-prover-only.log \
    cargo check --locked --target wasm32-unknown-unknown \
    --no-default-features --features groth16-bls12381-prover
  pass "wasm32-unknown-unknown verifier, full+prover and prover-only checks"
else
  skip "wasm32-unknown-unknown checks (target not installed)"
fi

if target_installed wasm32-wasip1; then
  run_in_crate wasm-wasip1-verifier.log \
    cargo check --locked --target wasm32-wasip1 \
    --no-default-features --features groth16-bls12381
  run_in_crate wasm-wasip1-prover.log \
    cargo check --locked --target wasm32-wasip1 \
    --features full,groth16-bls12381-prover
  run_in_crate wasm-wasip1-prover-only.log \
    cargo check --locked --target wasm32-wasip1 \
    --no-default-features --features groth16-bls12381-prover
  pass "wasm32-wasip1 verifier, full+prover and prover-only checks"
else
  skip "wasm32-wasip1 verifier check (target not installed)"
fi

# ---------------------------------------------------------------------------
echo "==> Targeted Rust tests"
run_test_in_crate cargo-test-verifier-prover.log --no-default-features \
  --features groth16-bls12381-prover --lib groth16_bls12381
pass "Rust verifier/prover tests (no-default-features + groth16-bls12381-prover)"

run_test_in_crate cargo-test-full-cross-reject.log \
  --no-default-features --features full,bn254-legacy,groth16-bls12381-prover \
  --lib groth16_bls12381
pass "Rust full+bn254-legacy+prover tests (includes BN254/BLS12-381 cross-reject)"

run_test_in_crate cargo-test-hash.log --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_hash
pass "Rust Poseidon/Merkle32 hash gadget tests"

# Use release for real setup/prove/verify: unoptimized curve/FFT/MSM arithmetic
# dominates CI runtime. All ordinary assert! checks remain enabled.
run_test_in_crate cargo-test-prover.log --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prover
pass "Rust canonical RCCIRB2 setup/prove tests"

run_test_in_crate cargo-test-prover-ffi.log --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_ffi
pass "Rust canonical Groth16/BLS12-381 C ABI tests (including v2 prepared keys)"

# The default FFI suite keeps the full 7,584-constraint Merkle32 roundtrip
# behind `#[ignore]` for runtime reasons. The Rust prover API covers the
# Merkle32 gadget, but no other test drives a Merkle32 circuit through the
# C ABI setup/prove/verify path, so the required gate executes it explicitly in
# release mode (`--ignored --exact` runs only that one test).
run_test_in_crate cargo-test-ffi-merkle32-ignored.log --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_ffi \
  canonical_merkle32_roundtrip_through_c_abi -- --ignored --exact
grep -Fxq 'test canonical_merkle32_roundtrip_through_c_abi ... ok' \
  "$tmp/cargo-test-ffi-merkle32-ignored.log" \
  || fail "required ignored Merkle32 C ABI test did not execute successfully"
pass "Rust Merkle32 C ABI roundtrip (default \`#[ignore]\`d test, run explicitly)"

# The unfiltered C ABI suite above already runs all non-ignored
# prepared_* lifecycle/cap/concurrency tests; do not repeat the subset.

run_test_in_crate cargo-test-prepared-memory.log --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prepared_memory
pass "Rust prepared-key memory estimate/boundary/rollback/concurrency tests (R05)"

# S07: longer lifecycle/concurrency/cap stress. Release keeps the T10 composite
# setup, 1-2 T10 decodes and the synthetic envelope decodes bounded; the debug
# build of the same cases is much slower.
run_test_in_crate cargo-test-prepared-stress.log --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prepared_stress
pass "Rust prepared-key stress: 120 cycles, 6 threads, T10 caps, rollback/concurrency (S07)"

run_test_in_crate cargo-test-pk-decode-negative.log --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_pk_decode_negative
pass "Rust PK decode canonical/subgroup/infinity negative tests (R09)"

run_test_in_crate cargo-test-reject.log --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_reject
pass "Rust v1 circuit/key/proof/VK rejection tests"

run_test_in_crate cargo-test-fuzz.log --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_fuzz
pass "Rust RCCIRB2/PRF deterministic fuzz and robustness tests"

# ---------------------------------------------------------------------------
echo "==> Build prover profile ($native_target)"
run_in_crate build-prover.log \
  cargo build --locked --release --lib --features full,groth16-bls12381-prover

dist_dir="$crate_dir/dist/$native_target/release"
rm -rf "$dist_dir"
run_in_crate split-prover.log \
  python3 tools/build_archives.py \
  --target "$native_target" \
  --profile release
run_in_crate verify-prover-bundle.log \
  python3 tools/build_archives.py --target "$native_target" --profile release --verify

for required in groth16_bls12381 groth16_bls12381_prover common; do
  [[ -s "$dist_dir/librust_crypto_ffi_$required.a" ]] \
    || fail "prover bundle missing librust_crypto_ffi_$required.a"
done

cp "$dist_dir/manifest.json" "$tmp/manifest-prover.json"
python3 - "$tmp/manifest-prover.json" "$crate_dir/tools/archives.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)
with open(sys.argv[2], encoding="utf-8") as handle:
    archives_config = json.load(handle)

archives = manifest["archives"]
if "groth16_bls12381" not in archives or "groth16_bls12381_prover" not in archives:
    raise SystemExit("prover manifest missing the BLS12-381 verifier/prover archives")
for legacy_id in (
    "bn254", "bn254_field", "poseidon", "poseidon2", "groth16",
    "groth16_prover", "plonk_bn254", "halo2_kzg", "halo2_ipa",
):
    if legacy_id in archives or legacy_id in manifest.get("algorithms", []):
        raise SystemExit(f"prover manifest unexpectedly contains BN254 archive {legacy_id}")

prover = archives["groth16_bls12381_prover"]
if "groth16_bls12381" not in prover.get("dependencies", []):
    raise SystemExit("prover archive does not declare groth16_bls12381 as a dependency")
if "groth16_bls12381" not in prover.get("linkOrder", []):
    raise SystemExit("prover archive linkOrder does not contain groth16_bls12381")
if "common" not in prover.get("linkOrder", []):
    raise SystemExit("prover archive linkOrder does not contain common")

prover_symbols = set(prover.get("symbols", []))
retired = {
    "rustcrypto_groth16_bls12381_v2_setup",
    "rustcrypto_groth16_bls12381_v2_prove",
    "rustcrypto_groth16_bls12381_key_prepare",
    "rustcrypto_groth16_bls12381_key_release",
    "rustcrypto_groth16_bls12381_prove_prepared",
}
for root in (
    "rustcrypto_groth16_bls12381_prove",
    "rustcrypto_groth16_bls12381_setup",
    "rustcrypto_groth16_bls12381_prepare",
    "rustcrypto_groth16_bls12381_prepared_prove",
    "rustcrypto_groth16_bls12381_prepared_release",
    "rustcrypto_groth16_bls12381_prepared_count",
    "rustcrypto_groth16_bls12381_prepared_bytes",
    "rustcrypto_groth16_bls12381_prepared_clear",
):
    if root not in prover_symbols:
        raise SystemExit(f"prover manifest missing canonical root {root}")
for root in sorted(retired & prover_symbols):
    raise SystemExit(f"prover manifest exports retired root {root}")

# `archives.json` documents the prover roots explicitly; every documented root
# must be owned by the prover archive (the scanner still derives the real set
# from `#[no_mangle]` declarations, so this is a drift check, not the source).
prover_config = next(
    entry for entry in archives_config["algorithms"]
    if entry["id"] == "groth16_bls12381_prover"
)
documented_roots = set(prover_config.get("rootSymbols", []))
if documented_roots != prover_symbols:
    raise SystemExit(
        "archives.json prover rootSymbols drift: "
        f"missing={sorted(prover_symbols - documented_roots)} "
        f"extra={sorted(documented_roots - prover_symbols)}"
    )

verifier_symbols = set(archives["groth16_bls12381"].get("symbols", []))
if "rustcrypto_groth16_bls12381_verify" not in verifier_symbols:
    raise SystemExit("verifier manifest missing rustcrypto_groth16_bls12381_verify")
for root in verifier_symbols:
    if (
        "_prove" in root
        or "_setup" in root
        or "_key_prepare" in root
        or "_key_release" in root
        or "_v2_" in root
    ):
        raise SystemExit(f"verifier archive manifest exports prover root {root}")
print("manifest ok: prover linkOrder contains groth16_bls12381 and ends with common")
PY

defined_symbols "$dist_dir/librust_crypto_ffi_groth16_bls12381_prover.a" \
  > "$tmp/nm-prover-groth16-bls12381.txt"
for root in \
  rustcrypto_groth16_bls12381_prove \
  rustcrypto_groth16_bls12381_setup \
  rustcrypto_groth16_bls12381_prepare \
  rustcrypto_groth16_bls12381_prepared_prove \
  rustcrypto_groth16_bls12381_prepared_release \
  rustcrypto_groth16_bls12381_prepared_count \
  rustcrypto_groth16_bls12381_prepared_bytes \
  rustcrypto_groth16_bls12381_prepared_clear; do
  grep -Fxq "$root" "$tmp/nm-prover-groth16-bls12381.txt" \
    || fail "prover archive does not define canonical root $root"
done
for retired in \
  rustcrypto_groth16_bls12381_v2_setup \
  rustcrypto_groth16_bls12381_v2_prove \
  rustcrypto_groth16_bls12381_key_prepare \
  rustcrypto_groth16_bls12381_key_release \
  rustcrypto_groth16_bls12381_prove_prepared; do
  if grep -Fxq "$retired" "$tmp/nm-prover-groth16-bls12381.txt"; then
    fail "prover archive still defines retired root $retired"
  fi
done

echo "==> Sync prover bundle to the Nim vendor tree"
run_in_repo sync-vendor.log \
  nim r --hints:off --warnings:off src/rustcrypto/tools/sync_local_rustcrypto_ffi.nim

echo "==> Nim verifier/prover tests"
run_in_repo nim-verifier.log \
  nim c -r --hints:off --warnings:off --path:src \
  -d:rustcryptoTestProfile=bls-verifier \
  -d:rustcryptoTestEntrypoint=groth16_bls12381_suite \
  tests/algorithm/test_groth16_bls12381.nim
run_in_repo nim-prover.log \
  nim c -r --hints:off --warnings:off --path:src \
  -d:rustcryptoTestProfile=bls-prover \
  -d:rustcryptoTestEntrypoint=groth16_bls12381_prover_suite \
  tests/algorithm/test_groth16_bls12381_prover.nim
python3 "$repo_root/ci/validate_test_cases.py" --target native --profile bls-verifier \
  --entry groth16_bls12381_suite --log "$tmp/nim-verifier.log"
python3 "$repo_root/ci/validate_test_cases.py" --target native --profile bls-prover \
  --entry groth16_bls12381_prover_suite --log "$tmp/nim-prover.log"
pass "Nim verifier/prover tests against the synced vendor bundle"

echo "==> Groth16/BLS12-381 gate passed ($native_target)"
