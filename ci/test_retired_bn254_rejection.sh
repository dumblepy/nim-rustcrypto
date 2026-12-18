#!/usr/bin/env bash
# Retired BN254 backend/ABI/feature/define/asset rejection gate (0.4.0).
#
# Verifies that the retired 0.4.0 BN254 surfaces fail closed:
#   * retired Cargo features fail as unknown features (not unrelated errors);
#   * retired Nim defines emit a removed/deprecated warning naming the
#     replacement and fail compilation, alone and together with
#     -d:rustcryptoBn254;
#   * retired Nim module direct imports fail with a removed diagnostic;
#   * standard and standalone bn254 bundles contain none of the retired ABI
#     roots/archive IDs;
#   * the manifest validator rejects synthetic retired archive IDs/roots,
#     retired profile labels/policies, and wrong bn254 archive sets;
#   * release workflows/scripts do not publish retired BN254 assets
#     (rustcrypto-ffi-bn254-legacy-* / -field-only-*) or reference retired
#     features/defines outside the explicit gate/negative allowlist;
#   * no old aggregate librust_crypto_ffi.a exists in dist/vendor.
#
# Usage:
#   bash ci/test_retired_bn254_rejection.sh
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo_root/ci/lib/shared_archive_lock.sh"
crate_dir="$repo_root/rustcrypto-ffi"
validator="$repo_root/ci/validate_rustcrypto_ffi_bundle.sh"
allowlist="$repo_root/ci/bn254_legacy_files.txt"

fail() {
  echo "test_retired_bn254_rejection: ERROR: $*" >&2
  exit 1
}

pass() {
  echo "PASS: retired BN254 rejection: $*"
}

for tool in cargo rustc python3 nim nm; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done
[[ -f "$validator" ]] || fail "bundle validator missing: $validator"
[[ -f "$allowlist" ]] || fail "boundary allowlist missing: $allowlist"

cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$crate_dir/Cargo.toml" | head -n 1)"
[[ -n "$version" ]] || fail "failed to read rustcrypto-ffi version from Cargo.toml"

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
work_root="$(mktemp -d "$tmp_base/retired-bn254-rejection.XXXXXX")"

bn254_dir="$crate_dir/dist/linux-x86_64/bn254"
cleanup() {
  local status=$?
  rm -rf -- "$work_root" || status=1
  shared_archive_lock_release || status=1
  exit "$status"
}
trap cleanup EXIT
shared_archive_lock_acquire "$repo_root" || fail "failed to acquire shared archive lock"

RETIRED_ARCHIVE_IDS=(
  poseidon poseidon2 groth16 groth16_prover plonk_bn254 halo2_kzg halo2_ipa
)
RETIRED_ROOT_PREFIXES=(
  rustcrypto_poseidon_
  rustcrypto_poseidon2_
  rustcrypto_groth16_bn254_
  rustcrypto_plonk_bn254_
  rustcrypto_halo2_kzg_
  rustcrypto_halo2_ipa_
  rustcrypto_halo2_
)
RETIRED_FEATURES=(
  bn254-legacy
  bn254-field-only
  halo2-ipa-verify-only
  halo2-ipa-params-cache
  halo2-ipa-params-artifact
  halo2-ipa-params-artifact-multi
  halo2-ipa-params-artifact-required
  halo2-ipa-params-artifact-multi-verifier-only
)

echo "==> 1. Retired Cargo features fail as unknown features"
for feature in "${RETIRED_FEATURES[@]}"; do
  log="$work_root/feature-$feature.log"
  if (cd "$crate_dir" && cargo check --locked --no-default-features \
      --features "$feature" --lib) >"$log" 2>&1; then
    fail "retired Cargo feature unexpectedly succeeded: $feature"
  fi
  if ! grep -Eqi '(does not have (the |this )?feature|does not have these features|does not contain (the |this )?feature|unknown feature)' "$log" \
      || ! grep -Fq "$feature" "$log"; then
    cat "$log" >&2
    fail "retired Cargo feature did not fail as unknown feature: $feature"
  fi
done
pass "all retired Cargo features fail as unknown features"

echo "==> 2. Retired Nim defines warn with replacement and fail compilation"
cat > "$work_root/retired_define.nim" <<'NIM'
import rustcrypto
NIM
for define in rustcryptoBn254Legacy rustcryptoBn254FieldOnly; do
  for extra in "" "-d:rustcryptoBn254"; do
    log="$work_root/define-${define}-${extra//[^A-Za-z0-9]/_}.log"
    if [[ -n "$extra" ]]; then
      if nim c --compileOnly --hints:off --warnings:on \
          --path:"$repo_root/src" "-d:$define" "$extra" \
          "$work_root/retired_define.nim" >"$log" 2>&1; then
        status=0
      else
        status=$?
      fi
    else
      if nim c --compileOnly --hints:off --warnings:on \
          --path:"$repo_root/src" "-d:$define" \
          "$work_root/retired_define.nim" >"$log" 2>&1; then
        status=0
      else
        status=$?
      fi
    fi
    if [[ "$status" -eq 0 ]]; then
      fail "retired define unexpectedly compiled: $define $extra"
    fi
    if [[ ! -f "$log" ]]; then
      fail "retired define compile produced no log: $define $extra"
    fi
    if ! grep -Eqi 'warning:' "$log"; then
      cat "$log" >&2
      fail "retired define did not emit warning: $define $extra"
    fi
    if ! grep -Fq 'rustcryptoBn254' "$log" \
        || ! grep -Eq 'fetchRustFfiBn254|removed' "$log"; then
      cat "$log" >&2
      fail "retired define warning lacks replacement recommendation: $define $extra"
    fi
  done
done
pass "retired Nim defines produce warning+compile error alone and with -d:rustcryptoBn254"

echo "==> 3. Retired Nim module direct imports fail with removed diagnostic"
for module in \
  rustcrypto/algorithm/groth16 \
  rustcrypto/algorithm/groth16_prover \
  rustcrypto/algorithm/plonk \
  rustcrypto/algorithm/halo2 \
  rustcrypto/algorithm/halo2_ipa \
  rustcrypto/algorithm/poseidon \
  rustcrypto/algorithm/poseidon2; do
  source="$work_root/retired_module.nim"
  cat > "$source" <<NIM
import $module
NIM
  log="$work_root/module-${module//\//_}.log"
  if nim c --compileOnly --hints:off --warnings:off \
      --path:"$repo_root/src" "$source" >"$log" 2>&1; then
    fail "retired module unexpectedly imported: $module"
  fi
  if ! grep -Eqi 'removed|retired|deprecated|no longer' "$log"; then
    cat "$log" >&2
    fail "retired module import lacks removed diagnostic: $module"
  fi
done
for ffi_relative in \
  ffi/groth16.nim ffi/groth16_prover.nim ffi/plonk_bn254.nim \
  ffi/halo2_kzg.nim ffi/halo2_ipa.nim ffi/poseidon.nim ffi/poseidon2.nim; do
  ffi_path="$repo_root/src/rustcrypto/algorithm/$ffi_relative"
  if [[ -e "$ffi_path" ]]; then
    source="$work_root/retired_ffi.nim"
    module="rustcrypto/algorithm/${ffi_relative%.nim}"
    cat > "$source" <<NIM
import $module
NIM
    log="$work_root/ffi-${ffi_relative//\//_}.log"
    if nim c --compileOnly --hints:off --warnings:off \
        --path:"$repo_root/src" "$source" >"$log" 2>&1; then
      fail "retired FFI binding unexpectedly imported: $module"
    fi
    if ! grep -Eqi 'removed|retired|deprecated|no longer' "$log"; then
      cat "$log" >&2
      fail "retired FFI binding import lacks removed diagnostic: $module"
    fi
  fi
done
pass "retired Nim modules fail direct import with removed diagnostics"

echo "==> 4. Standard and standalone bn254 bundles have no retired ABI roots/archives"
standard_dir="$crate_dir/dist/linux-x86_64/release"
if [[ ! -f "$standard_dir/manifest.json" ]] \
    || ! bash "$validator" "$standard_dir" linux-x86_64 "$version" release standard >/dev/null 2>&1; then
  bash "$repo_root/ci/build_test_archives.sh" \
    --target linux-x86_64 --profile release --profile-label release --policy standard
fi
bash "$validator" "$standard_dir" linux-x86_64 "$version" release standard

if [[ ! -f "$bn254_dir/manifest.json" ]] \
    || ! bash "$validator" "$bn254_dir" linux-x86_64 "$version" bn254 bn254 >/dev/null 2>&1; then
  bash "$repo_root/ci/build_test_archives.sh" \
    --target linux-x86_64 --no-default-features --features minimal,bn254 \
    --profile-label bn254 --policy bn254 --no-sync
fi
bash "$validator" "$bn254_dir" linux-x86_64 "$version" bn254 bn254

nm_tool="$(command -v llvm-nm || command -v nm)" || fail "llvm-nm/nm is required"

inspect_bundle_no_retired() {
  local bundle="$1" label="$2"
  python3 - "$bundle/manifest.json" "${RETIRED_ARCHIVE_IDS[@]}" <<'PY'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
retired_ids = set(sys.argv[2:])
ids = set(manifest.get("archives", {})) | set(manifest.get("algorithms", []))
bad_ids = sorted(retired_ids & ids)
if bad_ids:
    raise SystemExit(f"retired archive ids present in manifest: {bad_ids}")
roots = set(manifest.get("symbolOwners", {}))
prefixes = (
    "rustcrypto_poseidon_", "rustcrypto_poseidon2_", "rustcrypto_groth16_bn254_",
    "rustcrypto_plonk_bn254_", "rustcrypto_halo2_kzg_", "rustcrypto_halo2_ipa_",
    "rustcrypto_halo2_",
)
bad_roots = sorted(r for r in roots if any(r.startswith(p) for p in prefixes))
if bad_roots:
    raise SystemExit(f"retired roots present in manifest: {bad_roots[:8]}")
PY
  local archive symbols prefix
  for archive in "$bundle"/*.a; do
    symbols="$work_root/$(basename "$archive").nm"
    "$nm_tool" -g --defined-only "$archive" | awk 'NF > 0 {print $NF}' > "$symbols"
    for prefix in "${RETIRED_ROOT_PREFIXES[@]}"; do
      if grep -Eq "^${prefix}" "$symbols"; then
        fail "$label archive $(basename "$archive") contains retired root prefix ${prefix}"
      fi
    done
    for retired_id in "${RETIRED_ARCHIVE_IDS[@]}"; do
      if [[ "$(basename "$archive")" == "librust_crypto_ffi_${retired_id}.a" ]]; then
        fail "$label bundle contains retired archive $retired_id"
      fi
    done
  done
  [[ ! -e "$bundle/librust_crypto_ffi.a" ]] || fail "$label bundle contains old aggregate archive"
  if compgen -G "$bundle/librust_crypto_ffi-*.a" >/dev/null; then
    fail "$label bundle contains old target-named aggregate archive"
  fi
}
inspect_bundle_no_retired "$standard_dir" standard
inspect_bundle_no_retired "$bn254_dir" bn254
pass "standard and standalone bn254 bundles contain no retired archive IDs or ABI roots"

echo "==> 5. Manifest validator rejects synthetic retired/invalid bundles"
python3 - "$validator" "$work_root/validator-tests" <<'PY'
from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

validator = pathlib.Path(sys.argv[1])
root = pathlib.Path(sys.argv[2])
if root.exists():
    shutil.rmtree(root)
root.mkdir(parents=True)

RETIRED_IDS = {
    "poseidon", "poseidon2", "groth16", "groth16_prover",
    "plonk_bn254", "halo2_kzg", "halo2_ipa",
}
RETIRED_PREFIXES = (
    "rustcrypto_poseidon_", "rustcrypto_poseidon2_", "rustcrypto_groth16_bn254_",
    "rustcrypto_plonk_bn254_", "rustcrypto_halo2_kzg_", "rustcrypto_halo2_ipa_",
    "rustcrypto_halo2_",
)
STANDARD_SYMS = {
    "sha256": ["rustcrypto_sha256"],
    "field_profile": [
        "rustcrypto_field_profile_canonical_len",
        "rustcrypto_field_profile_validate",
    ],
}
BN254_SYMS = {
    "bn254": [
        "rustcrypto_bn254_fr_validate",
        "rustcrypto_bn254_g1_validate",
        "rustcrypto_bn254_g2_validate",
    ],
    "bn254_field": [
        "rustcrypto_bn254_field_fr_validate",
        "rustcrypto_bn254_field_profile_id",
        "rustcrypto_bn254_field_codec_version",
    ],
    "field_profile": list(STANDARD_SYMS["field_profile"]),
}
failures = 0


def check(label, condition, detail=""):
    global failures
    if condition:
        print(f"PASS: validator synthetic: {label}", flush=True)
    else:
        failures += 1
        print(f"FAIL: validator synthetic: {label}: {detail}", file=sys.stderr, flush=True)


def write_bundle(name, profile, algorithms, symbols_by_archive):
    out = root / name
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    archives = {}
    owners = {}
    for archive_id in list(algorithms) + ["common"]:
        symbols = list(symbols_by_archive.get(archive_id, [])) if archive_id != "common" else []
        file_name = f"librust_crypto_ffi_{archive_id}.a"
        data = f"synthetic:{archive_id}\n".encode()
        (out / file_name).write_bytes(data)
        archives[archive_id] = {
            "file": file_name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "objectCount": 1,
            "symbols": symbols,
        }
        for symbol in symbols:
            if symbol in owners:
                raise AssertionError(f"duplicate synthetic symbol {symbol}")
            owners[symbol] = archive_id
    manifest = {
        "schemaVersion": 1,
        "package": "rustcrypto-ffi",
        "packageVersion": "0.4.0",
        "target": "linux-x86_64",
        "cargoTarget": "linux-x86_64",
        "profile": profile,
        "commonArchive": "common",
        "algorithms": list(algorithms),
        "archives": archives,
        "symbolOwners": owners,
    }
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return out


def invoke(bundle, policy):
    return subprocess.run(
        [
            "bash",
            str(validator),
            str(bundle),
            "linux-x86_64",
            "0.4.0",
            "",
            policy,
        ],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def expect_accept(label, bundle, policy):
    proc = invoke(bundle, policy)
    check(label, proc.returncode == 0, f"exit={proc.returncode} {(proc.stdout + proc.stderr).strip()[:300]}")


def expect_reject(label, bundle, policy, needle=""):
    proc = invoke(bundle, policy)
    output = proc.stdout + proc.stderr
    ok = proc.returncode != 0 and (not needle or needle.lower() in output.lower())
    check(label, ok, f"exit={proc.returncode} output={output.strip()[:300]}")


standard = write_bundle("standard", "release", ["sha256", "field_profile"], STANDARD_SYMS)
bn254 = write_bundle(
    "bn254", "bn254", ["bn254", "bn254_field", "field_profile"], BN254_SYMS
)
expect_accept("valid standard accepted", standard, "standard")
expect_accept("valid bn254 accepted", bn254, "bn254")
expect_accept("valid standard accepted under any", standard, "any")
expect_accept("valid bn254 accepted under any", bn254, "any")
expect_reject("standard rejects bn254 archive", write_bundle(
    "standard-bn254-archive", "release", ["sha256", "field_profile", "bn254"],
    {**STANDARD_SYMS, "bn254": ["rustcrypto_bn254_g1_validate"]},
), "standard", "bn254")
expect_reject("standard rejects bn254 root", write_bundle(
    "standard-bn254-root", "release", ["sha256", "field_profile"],
    {**STANDARD_SYMS, "sha256": ["rustcrypto_sha256", "rustcrypto_bn254_g1_validate"]},
), "standard", "bn254")

for retired_id in sorted(RETIRED_IDS):
    bundle = write_bundle(
        f"retired-id-{retired_id}",
        "release",
        ["sha256", "field_profile", retired_id],
        {**STANDARD_SYMS, retired_id: []},
    )
    expect_reject(f"retired archive id {retired_id} rejected (any)", bundle, "any", "retired")
    expect_reject(f"retired archive id {retired_id} rejected (standard)", bundle, "standard", "retired")

for index, prefix in enumerate(RETIRED_PREFIXES):
    symbol = prefix + "synthetic"
    bundle = write_bundle(
        f"retired-root-{index}",
        "release",
        ["sha256", "field_profile"],
        {**STANDARD_SYMS, "sha256": ["rustcrypto_sha256", symbol]},
    )
    expect_reject(f"retired root prefix {prefix} rejected (any)", bundle, "any", "retired")
    expect_reject(f"retired root prefix {prefix} rejected (standard)", bundle, "standard", "retired")

for retired_profile in ("legacy", "field-only"):
    bundle = write_bundle(
        f"retired-profile-{retired_profile}",
        retired_profile,
        ["sha256", "field_profile"],
        STANDARD_SYMS,
    )
    expect_reject(
        f"retired manifest profile {retired_profile} rejected",
        bundle,
        "any",
        "retired",
    )
    proc = invoke(standard, retired_profile)
    check(
        f"retired validator policy {retired_profile} rejected",
        proc.returncode != 0 and "invalid policy" in proc.stderr.lower(),
        f"exit={proc.returncode} {proc.stderr.strip()[:200]}",
    )

for label, bundle in (
    ("missing field_profile", write_bundle(
        "bn254-missing-field-profile", "bn254", ["bn254", "bn254_field"],
        {"bn254": BN254_SYMS["bn254"], "bn254_field": BN254_SYMS["bn254_field"]},
    )),
    ("extra blake2 archive", write_bundle(
        "bn254-extra-archive", "bn254",
        ["bn254", "bn254_field", "field_profile", "blake2"],
        {**BN254_SYMS, "blake2": ["rustcrypto_blake2b_512"]},
    )),
    ("missing required root", write_bundle(
        "bn254-missing-root", "bn254",
        ["bn254", "bn254_field", "field_profile"],
        {
            "bn254": ["rustcrypto_bn254_fr_validate", "rustcrypto_bn254_g1_validate"],
            "bn254_field": BN254_SYMS["bn254_field"],
            "field_profile": BN254_SYMS["field_profile"],
        },
    )),
    ("retired backend archive", write_bundle(
        "bn254-retired-backend", "bn254",
        ["bn254", "bn254_field", "field_profile", "poseidon"],
        {**BN254_SYMS, "poseidon": []},
    )),
):
    expect_reject(f"bn254 policy rejects {label}", bundle, "bn254", "bn254")

if failures:
    raise SystemExit(f"{failures} synthetic validator rejection test(s) failed")
print("all synthetic validator rejection tests passed")
PY
pass "manifest validator rejects retired archive IDs/roots/profiles and invalid bn254 sets"

echo "==> 6. Release assets/scripts/workflows and retired token scan"
python3 - "$repo_root" "$allowlist" <<'PY'
from __future__ import annotations

import os
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1]).resolve()
allowlist_path = pathlib.Path(sys.argv[2]).resolve()
allow: set[str] = set()
for raw in allowlist_path.read_text(encoding="utf-8").splitlines():
    line = raw.split("#", 1)[0].strip()
    if line:
        allow.add(line[2:] if line.startswith("./") else line)

patterns = [
    re.compile(r"bn254-legacy", re.IGNORECASE),
    re.compile(r"bn254-field-only", re.IGNORECASE),
    re.compile(r"halo2-ipa-[a-z0-9-]+", re.IGNORECASE),
    re.compile(r"rustcryptoBn254Legacy"),
    re.compile(r"rustcryptoBn254FieldOnly"),
    re.compile(r"rustcrypto-ffi-bn254-legacy(?:-|$)"),
    re.compile(r"rustcrypto-ffi-bn254-field-only(?:-|$)"),
    re.compile(r"(?:fetch|build|test)RustFfiBn254(?:Legacy|FieldOnly)"),
    re.compile(r"librust_crypto_ffi_(?:poseidon|poseidon2|groth16|groth16_prover|plonk_bn254|halo2_kzg|halo2_ipa)\.a"),
    re.compile(r"(?:--profile(?:-label)?[=\s]+|\bprofile(?:[=:]\s*|[\s]+)[\"']?)(?:legacy|field-only)\b", re.I),
]
asset_pattern = re.compile(r"rustcrypto-ffi-bn254-(?:legacy|field-only)(?:-|$)")
skip_dirs = {
    ".git", ".agent", "target", "dist", "build", "vendor", "node_modules",
    "__pycache__", ".nimcache", "docs", "tests", "third_party",
}
errors: list[str] = []
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = sorted(name for name in dirnames if name not in skip_dirs)
    for filename in sorted(filenames):
        path = pathlib.Path(dirpath) / filename
        if path.is_symlink() or path.suffix in {".a", ".o", ".wasm", ".png", ".gz", ".md", ".sha256"}:
            continue
        rel = path.relative_to(root).as_posix()
        try:
            raw = path.read_bytes()
        except OSError as error:
            errors.append(f"cannot read {rel}: {error}")
            continue
        if b"\x00" in raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        # Strip line comments for shell/Python/Nim/TOML/YAML; keep JSON as-is.
        if path.suffix != ".json":
            stripped_lines = []
            for line in text.splitlines():
                if path.suffix == ".rs":
                    idx = line.find("//")
                    if idx >= 0:
                        line = line[:idx]
                else:
                    idx = line.find("#")
                    if idx >= 0 and '"' not in line[:idx] and "'" not in line[:idx]:
                        line = line[:idx]
                stripped_lines.append(line)
            scanned = "\n".join(stripped_lines)
        else:
            scanned = text
        # Asset publication names are always rejected in workflows/scripts,
        # even if a file is allowlisted for negative wording.
        if rel.startswith(".github/workflows/") and asset_pattern.search(scanned):
            errors.append(f"workflow references retired BN254 asset name: {rel}")
        if rel in allow:
            continue
        for pattern in patterns:
            match = pattern.search(scanned)
            if match:
                errors.append(f"retired BN254 reference in {rel}: {match.group(0)!r}")
                break

if errors:
    for error in errors:
        print(f"FAIL: {error}", file=sys.stderr)
    raise SystemExit(1)
print("PASS: no retired BN254 assets/features/defines outside allowlisted gates/negatives")
PY

echo "==> 7. No old aggregate librust_crypto_ffi.a"
python3 - "$repo_root" <<'PY'
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
aggregates = []
for base in (root / "rustcrypto-ffi/dist", root / "src/rustcrypto/vendor"):
    if not base.is_dir():
        continue
    for name in ("librust_crypto_ffi.a",):
        for path in base.rglob(name):
            aggregates.append(path.relative_to(root).as_posix())
    for path in base.rglob("librust_crypto_ffi-*.a"):
        aggregates.append(path.relative_to(root).as_posix())
if aggregates:
    raise SystemExit(f"old aggregate archives present: {sorted(aggregates)[:8]}")
print("PASS: no old aggregate archives in dist/vendor")
PY

echo "PASS: retired BN254 rejection gate passed"
