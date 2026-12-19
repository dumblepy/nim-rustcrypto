#!/usr/bin/env bash
# Synthetic contract tests for the prepared-bundle build reuse contract.
#
# No Rust/Nim/Wasmer toolchain is required: fixtures are generated with Python
# and shell tools only.  Covers:
#   * prepared_bundle.py record/verify positives and fail-closed negatives
#     (missing identity, stale source/lock/toolchain, wrong target/profile/
#     policy/features/version, tampered archive/manifest, extra files,
#     identity sidecar placed inside the bundle)
#   * static wiring of the S2 orchestrator, test_wasi, interop, Plonky3,
#     Bulletproofs, and release-consumer reuse paths
#   * verify_release_dist_identity.sh positive and tarball/checksum negatives
#   * CLI usage errors and bash -n syntax checks
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

helper="$repo_root/ci/lib/prepared_bundle.py"
release_verifier="$repo_root/ci/verify_release_dist_identity.sh"
validator="$repo_root/ci/validate_rustcrypto_ffi_bundle.sh"
for path in "$helper" "$release_verifier" "$validator"; do
  [[ -f "$path" ]] || { echo "missing required file: $path" >&2; exit 1; }
done

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-prepared-contract.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work_root"
  exit "$status"
}
trap cleanup EXIT

passed=0
pass_case() {
  passed=$((passed + 1))
  echo "PASS: $1"
}
fail_case() {
  echo "FAIL: $1: $2" >&2
  exit 1
}

fixture_tool="$work_root/fixture_tool.py"
cat > "$fixture_tool" <<'PY'
#!/usr/bin/env python3
import hashlib
import io
import json
import os
import pathlib
import shutil
import sys
import tarfile


def make_bundle(out, target, version):
    out_path = pathlib.Path(out)
    if out_path.exists():
        shutil.rmtree(out_path)
    out_path.mkdir(parents=True)
    archive_ids = ["sha256", "field_profile"]
    all_ids = ["common"] + archive_ids
    archives = {}
    owners = {}
    for index, archive_id in enumerate(all_ids):
        file_name = f"librust_crypto_ffi_{archive_id}.a"
        data = f"rustcrypto-fixture-archive:{archive_id}:{index}\n".encode()
        (out_path / file_name).write_bytes(data)
        symbol = f"rustcrypto_{archive_id}_root"
        archives[archive_id] = {
            "file": file_name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "objectCount": 1,
            "symbols": [symbol],
        }
        owners[symbol] = archive_id
    manifest = {
        "schemaVersion": 1,
        "package": "rustcrypto-ffi",
        "packageVersion": version,
        "target": target,
        "profile": "release",
        "commonArchive": "common",
        "algorithms": archive_ids,
        "archives": archives,
        "symbolOwners": owners,
    }
    (out_path / "manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )


def mutate_identity(path, key, value):
    doc_path = pathlib.Path(path)
    doc = json.loads(doc_path.read_text(encoding="utf-8"))
    if key == "sourceRevision":
        doc["sourceRevision"] = "0" * 40
    elif key == "cargoLockSha256":
        doc["cargoLockSha256"] = "0" * 64
    elif key == "toolchainEnv":
        doc["toolchain"]["envSha256"] = "0" * 64
    elif key == "packageVersion":
        doc["packageVersion"] = value
    elif key == "target":
        doc["target"] = value
    elif key == "profileLabel":
        doc["profileLabel"] = value
    elif key == "policy":
        doc["policy"] = value
    elif key == "manifestSha256":
        doc["manifestSha256"] = "0" * 64
    elif key == "featureIdentity":
        features = [item for item in value.split(",") if item]
        doc["features"] = features
        doc["featureIdentity"] = f"default=on;features={','.join(features)}"
    else:
        raise SystemExit(f"unknown mutate key: {key}")
    doc_path.write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def pack(dist, target, version, mode):
    dist_path = pathlib.Path(dist)
    release = dist_path / target / "release"
    manifest = json.loads((release / "manifest.json").read_text(encoding="utf-8"))
    files = ["manifest.json"] + [
        entry["file"]
        for _, entry in sorted(manifest["archives"].items())
    ]
    tarball_name = f"rustcrypto-ffi-v{version}-{target}.tar.gz"
    tarball = dist_path / tarball_name
    prefix = f"{target}/release/"
    entries = []
    for name in files:
        data = (release / name).read_bytes()
        if mode == "missing-archive" and name != "manifest.json":
            continue
        if mode == "tampered-archive" and name != "manifest.json":
            data = data[:-1] + bytes([data[-1] ^ 0xFF])
        entries.append((prefix + name, data))
    if mode == "extra-file":
        entries.append((prefix + "extra.txt", b"unexpected extra file\n"))
    with tarfile.open(tarball, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for dir_name in (target, f"{target}/release"):
            info = tarfile.TarInfo(dir_name)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.mtime = 0
            archive.addfile(info)
        for member_name, data in entries:
            info = tarfile.TarInfo(member_name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    digest = sha256_bytes(tarball.read_bytes())
    (dist_path / f"{tarball_name}.sha256").write_text(
        f"{digest}  {tarball_name}\n", encoding="utf-8"
    )


def tamper_file(path):
    target = pathlib.Path(path)
    data = target.read_bytes()
    target.write_bytes(data[:-1] + bytes([data[-1] ^ 0xFF]))


def main():
    command = sys.argv[1]
    if command == "make-bundle":
        make_bundle(sys.argv[2], sys.argv[3], sys.argv[4])
    elif command == "mutate-identity":
        mutate_identity(sys.argv[2], sys.argv[3], sys.argv[4])
    elif command == "pack":
        pack(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    elif command == "tamper-file":
        tamper_file(sys.argv[2])
    else:
        raise SystemExit(f"unknown command: {command}")


if __name__ == "__main__":
    main()
PY

fixture_target="linux-x86_64"
fixture_version="9.9.9"

new_case() {
  # <case-name>
  local case_name="$1"
  case_root="$work_root/$case_name"
  case_dist="$case_root/dist"
  case_target="$fixture_target"
  case_bundle="$case_dist/$case_target/release"
  case_identity="$case_dist/.build-identity/$case_target/release.json"
  mkdir -p "$case_dist/$case_target"
  python3 "$fixture_tool" make-bundle "$case_bundle" "$case_target" "$fixture_version"
}

record_case_identity() {
  local target="${1:-$case_target}"
  local bundle="${2:-$case_bundle}"
  local identity="${3:-$case_identity}"
  python3 "$helper" record \
    --repo-root "$repo_root" \
    --bundle "$bundle" \
    --identity "$identity" \
    --target "$target" \
    --profile release \
    --profile-label release \
    --features "" \
    --policy standard \
    --package-version "$fixture_version" \
    >/dev/null
}

verify_case() {
  local target="$1" label="$2" features="$3" policy="$4" version="$5" bundle="$6" identity="$7"
  python3 "$helper" verify \
    --repo-root "$repo_root" \
    --bundle "$bundle" \
    --identity "$identity" \
    --target "$target" \
    --profile release \
    --profile-label "$label" \
    --features "$features" \
    --policy "$policy" \
    --package-version "$version"
}

assert_verify_fails() {
  # <case-name> <pattern> <stderr-file> <args...>
  local case_name="$1" pattern="$2" stderr_file="$3"
  shift 3
  if "$@" >/dev/null 2>"$stderr_file"; then
    fail_case "$case_name" "verification unexpectedly succeeded"
  fi
  if [[ -n "$pattern" ]] && ! grep -Eq -- "$pattern" "$stderr_file"; then
    echo "FAIL: $case_name: stderr did not match: $pattern" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
}

assert_cmd_fails() {
  local case_name="$1"
  shift
  if "$@" >/dev/null 2>"$work_root/$case_name.stderr"; then
    fail_case "$case_name" "command unexpectedly succeeded: $*"
  fi
}

# ---------------------------------------------------------------------------
# 1. Helper record/verify positive and identity-path contract.
# ---------------------------------------------------------------------------
new_case helper-positive
record_case_identity
if ! verify_case "$case_target" release "" standard "$fixture_version" \
    "$case_bundle" "$case_identity" >/dev/null 2>"$work_root/positive.stderr"; then
  cat "$work_root/positive.stderr" >&2
  fail_case "helper-positive" "valid synthetic identity was rejected"
fi
default_identity_path="$(python3 "$helper" identity-path --repo-root "$repo_root" \
  --target wasm32-wasip1 --profile-label bls-prover)"
case "$default_identity_path" in
  "$repo_root/rustcrypto-ffi/dist/.build-identity/wasm32-wasip1/bls-prover.json") ;;
  *) fail_case "helper-positive" "unexpected default identity path: $default_identity_path" ;;
esac
case "$default_identity_path" in
  "$case_bundle"*) fail_case "helper-positive" "identity sidecar path resolved inside bundle" ;;
esac
pass_case "helper record/verify positive + identity sidecar outside bundle"

# Identity sidecar must be rejected if explicitly placed inside the bundle.
if python3 "$helper" record \
    --repo-root "$repo_root" \
    --bundle "$case_bundle" \
    --identity "$case_bundle/identity.json" \
    --target "$case_target" --profile release --profile-label release \
    --features "" --policy standard --package-version "$fixture_version" \
    >/dev/null 2>"$work_root/identity-inside.stderr"; then
  fail_case "identity-inside-bundle" "record accepted sidecar path inside bundle"
fi
if ! grep -Fq "outside the distributed bundle" "$work_root/identity-inside.stderr"; then
  cat "$work_root/identity-inside.stderr" >&2
  fail_case "identity-inside-bundle" "missing diagnostic for sidecar inside bundle"
fi
pass_case "identity sidecar inside bundle rejected"

# ---------------------------------------------------------------------------
# 2. Helper fail-closed negatives: missing/stale/wrong/mismatched identity.
# ---------------------------------------------------------------------------
new_case missing-identity
if [[ -e "$case_identity" ]]; then fail_case "missing-identity" "identity unexpectedly exists"; fi
assert_verify_fails "missing-identity" "identity is missing" "$work_root/missing-identity.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "missing identity rejected"

new_case stale-source
record_case_identity
python3 "$fixture_tool" mutate-identity "$case_identity" sourceRevision ignored
assert_verify_fails "stale-source" "source revision mismatch|stale" \
  "$work_root/stale-source.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "stale source revision rejected"

new_case stale-lock
record_case_identity
python3 "$fixture_tool" mutate-identity "$case_identity" cargoLockSha256 ignored
assert_verify_fails "stale-lock" "Cargo.lock hash mismatch|stale" \
  "$work_root/stale-lock.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "stale Cargo.lock hash rejected"

new_case stale-toolchain
record_case_identity
python3 "$fixture_tool" mutate-identity "$case_identity" toolchainEnv ignored
assert_verify_fails "stale-toolchain" "toolchain.env hash mismatch|stale" \
  "$work_root/stale-toolchain.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "stale toolchain env hash rejected"

new_case wrong-target
record_case_identity
assert_verify_fails "wrong-target" "target mismatch" "$work_root/wrong-target.stderr" \
  verify_case wasm32-wasip1 release "" standard "$fixture_version" "$case_bundle" "$case_identity"
python3 "$fixture_tool" mutate-identity "$case_identity" target wasm32-wasip1
assert_verify_fails "wrong-target-sidecar" "target mismatch" "$work_root/wrong-target-sidecar.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "wrong target rejected (expected and sidecar)"

new_case wrong-profile
record_case_identity
assert_verify_fails "wrong-profile" "profileLabel mismatch|requires profile/features/defaults" "$work_root/wrong-profile.stderr" \
  verify_case "$case_target" other-profile "" standard "$fixture_version" \
    "$case_bundle" "$case_identity"
python3 "$fixture_tool" mutate-identity "$case_identity" profileLabel other-profile
assert_verify_fails "wrong-profile-sidecar" "profileLabel mismatch|requires profile/features/defaults" \
  "$work_root/wrong-profile-sidecar.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "wrong profile label rejected (expected and sidecar)"

new_case wrong-policy
record_case_identity
assert_verify_fails "wrong-policy" "policy mismatch" "$work_root/wrong-policy.stderr" \
  verify_case "$case_target" release "" any "$fixture_version" "$case_bundle" "$case_identity"
pass_case "wrong policy rejected"

new_case wrong-features
record_case_identity
assert_verify_fails "wrong-features-expected" "featureIdentity mismatch|requires profile/features/defaults" \
  "$work_root/wrong-features-expected.stderr" \
  verify_case "$case_target" release "full" standard "$fixture_version" \
    "$case_bundle" "$case_identity"
python3 "$fixture_tool" mutate-identity "$case_identity" featureIdentity "full"
assert_verify_fails "wrong-features-sidecar" "featureIdentity mismatch|requires profile/features/defaults" \
  "$work_root/wrong-features-sidecar.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "wrong feature set rejected (expected and sidecar)"

new_case wrong-version
record_case_identity
assert_verify_fails "wrong-version" "packageVersion mismatch" "$work_root/wrong-version.stderr" \
  verify_case "$case_target" release "" standard "1.2.3" "$case_bundle" "$case_identity"
python3 "$fixture_tool" mutate-identity "$case_identity" packageVersion "1.2.3"
assert_verify_fails "wrong-version-sidecar" "packageVersion mismatch" \
  "$work_root/wrong-version-sidecar.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "wrong package version rejected (expected and sidecar)"

new_case tampered-archive
record_case_identity
python3 "$fixture_tool" tamper-file "$case_bundle/librust_crypto_ffi_sha256.a"
assert_verify_fails "tampered-archive" "checksum mismatch|size mismatch" \
  "$work_root/tampered-archive.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "tampered archive rejected"

new_case tampered-manifest
record_case_identity
printf ' ' >> "$case_bundle/manifest.json"
assert_verify_fails "tampered-manifest" "manifestSha256 mismatch|checksum mismatch|manifest" \
  "$work_root/tampered-manifest.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "tampered manifest rejected"

new_case extra-bundle-file
record_case_identity
printf 'extra\n' > "$case_bundle/extra.txt"
assert_verify_fails "extra-bundle-file" "extra files" "$work_root/extra-bundle-file.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "extra bundle file rejected"

new_case missing-bundle-archive
record_case_identity
rm "$case_bundle/librust_crypto_ffi_sha256.a"
assert_verify_fails "missing-bundle-archive" "missing files|archive" \
  "$work_root/missing-bundle-archive.stderr" \
  verify_case "$case_target" release "" standard "$fixture_version" "$case_bundle" "$case_identity"
pass_case "missing bundle archive rejected"

# CLI usage errors for the helper.
assert_cmd_fails "helper-usage-noargs" python3 "$helper"
assert_cmd_fails "helper-usage-verify-noargs" python3 "$helper" verify
assert_cmd_fails "helper-usage-verify-no-bundle" python3 "$helper" verify \
  --target linux-x86_64 --profile-label release
assert_cmd_fails "helper-usage-verify-both" python3 "$helper" verify \
  --bundle "$case_bundle" --resolve-bundle --target linux-x86_64 --profile-label release
assert_cmd_fails "helper-usage-bad-feature" python3 "$helper" record \
  --repo-root "$repo_root" --bundle "$case_bundle" \
  --target linux-x86_64 --profile-label release --features "bad feature" \
  --identity "$work_root/bad-identity.json"
pass_case "helper CLI usage errors rejected"

# ---------------------------------------------------------------------------
# 3. Static wiring / no duplicate build markers in reuse scripts.
# ---------------------------------------------------------------------------
wasi_profiles_source="$(cat "$repo_root/ci/test_wasi_profiles.sh")"
for marker in \
  "--suite algorithm" \
  "--suite roots --no-prepare-archives" \
  "bn254_suite.nim" \
  "groth16_bls12381_suite.nim" \
  "groth16_bls12381_prover_suite.nim" \
  "zakura_suite.nim" \
  "ci/test_plonky3_app_wasi.sh" \
  "ci/test_bulletproofs_wasi.sh" \
  "ci/test_proof_interop.sh --profile all" \
  "RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1" \
  "RUSTCRYPTO_REUSE_PREPARED_BUNDLES=1" \
  "PROOF_INTEROP_REUSE_PREPARED=1" \
  "RUSTCRYPTO_PLONKY3_SHARED_FIXTURES" \
  "RUSTCRYPTO_PLONKY3_SHARED_WITNESSES" \
  "RUSTCRYPTO_BULLETPROOFS_SHARED_FIXTURES"; do
  if ! grep -Fq -- "$marker" <<<"$wasi_profiles_source"; then
    fail_case "orchestrator-static" "missing marker: $marker"
  fi
done
if grep -Fq -- "--contract-only" <<<"$wasi_profiles_source"; then
  fail_case "orchestrator-static" "unexpected --contract-only"
fi
if [[ "$(grep -Fc 'bash ci/build_test_archives.sh' <<<"$wasi_profiles_source")" -ne 1 ]]; then
  fail_case "orchestrator-static" "expected a single build_test_archives call site"
fi
for profile_call in \
  'build_wasm_bundle release "" standard' \
  'build_wasm_bundle bn254 "minimal,bn254" bn254 --no-default-features' \
  'build_wasm_bundle bls-verifier "full,groth16-bls12381" any' \
  'build_wasm_bundle zakura "full,zakura" any' \
  'build_wasm_bundle bls-prover "full,groth16-bls12381-prover" any' \
  'build_wasm_bundle bulletproofs_r1cs "full,bulletproofs-r1cs-poc" any'; do
  if ! grep -Fq -- "$profile_call" <<<"$wasi_profiles_source"; then
    fail_case "orchestrator-static" "missing profile preparation: $profile_call"
  fi
done
for plonky3_marker in \
  'build_plonky3_application_bundle.sh wasm32-wasip1 prover' \
  'build_plonky3_application_bundle.sh wasm32-wasip1 verify-only'; do
  if [[ "$(grep -Fc -- "$plonky3_marker" <<<"$wasi_profiles_source")" -ne 1 ]]; then
    fail_case "orchestrator-static" "expected exactly one: $plonky3_marker"
  fi
done
pass_case "orchestrator prepares each bundle/fixture once and exports strict reuse env"

wasi_source="$(cat "$repo_root/ci/test_wasi.sh")"
for marker in \
  "RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY" \
  "--require-prepared-identity" \
  "prepared_bundle.py" \
  'prepare_archives="${WASI_PREPARE_ARCHIVES:-1}"'; do
  if ! grep -Fq -- "$marker" <<<"$wasi_source"; then
    fail_case "test_wasi-static" "missing marker: $marker"
  fi
done
pass_case "test_wasi keeps default prepare and supports opt-in strict identity"

interop_source="$(cat "$repo_root/ci/test_proof_interop.sh")"
for marker in \
  "PROOF_INTEROP_REUSE_PREPARED" \
  "verify_prepared_bundle" \
  "prepare_native_bundle" \
  "RUSTCRYPTO_PLONKY3_SHARED_FIXTURES" \
  "RUSTCRYPTO_PLONKY3_SHARED_WITNESSES" \
  "RUSTCRYPTO_BULLETPROOFS_SHARED_FIXTURES"; do
  if ! grep -Fq -- "$marker" <<<"$interop_source"; then
    fail_case "interop-static" "missing marker: $marker"
  fi
done
if grep -Fq 'bash ci/build_test_archives.sh --target wasm32-wasip1' <<<"$interop_source" \
    && ! grep -Fq 'else' <<<"$interop_source"; then
  fail_case "interop-static" "standalone wasm build fallback missing"
fi
bls_source="$(cat "$repo_root/ci/test_groth16_bls12381_interop.sh")"
for marker in \
  "PROOF_INTEROP_REUSE_PREPARED" \
  "--no-prepare-archives --require-prepared-identity" \
  "verify_prepared_bundle"; do
  if ! grep -Fq -- "$marker" <<<"$bls_source"; then
    fail_case "bls-interop-static" "missing marker: $marker"
  fi
done
pass_case "interop drivers reuse prepared wasm bundles and keep standalone build"

plonky3_source="$(cat "$repo_root/ci/test_plonky3_app_wasi.sh")"
for marker in \
  "RUSTCRYPTO_REUSE_PREPARED_BUNDLES" \
  "RUSTCRYPTO_PLONKY3_SHARED_FIXTURES" \
  "RUSTCRYPTO_PLONKY3_SHARED_WITNESSES" \
  "cp -R" \
  "PASS Plonky3 application WASI gate"; do
  if ! grep -Fq -- "$marker" <<<"$plonky3_source"; then
    fail_case "plonky3-static" "missing marker: $marker"
  fi
done
bullet_source="$(cat "$repo_root/ci/test_bulletproofs_wasi.sh")"
for marker in \
  "RUSTCRYPTO_REUSE_PREPARED_BUNDLES" \
  "RUSTCRYPTO_BULLETPROOFS_SHARED_FIXTURES" \
  "cp -R" \
  "--no-prepare-archives" \
  "PASS Bulletproofs R1CS WASI gate"; do
  if ! grep -Fq -- "$marker" <<<"$bullet_source"; then
    fail_case "bulletproofs-static" "missing marker: $marker"
  fi
done
consumer_source="$(cat "$repo_root/ci/test_release_consumer.sh")"
for marker in \
  "prepared_helper" \
  "Validate prepared-bundle identity" \
  '--features ""' \
  "--policy standard"; do
  if ! grep -Fq -- "$marker" <<<"$consumer_source"; then
    fail_case "release-consumer-static" "missing marker: $marker"
  fi
done
pass_case "Plonky3/Bulletproofs/release-consumer reuse wiring present"

# ---------------------------------------------------------------------------
# 4. verify_release_dist_identity.sh synthetic positive/negative cases.
# ---------------------------------------------------------------------------
release_version="9.9.9"
release_targets="linux-x86_64 wasm32-unknown-unknown wasm32-wasip1"

make_release_dist() {
  # <dist-dir> [identity-mode: good|missing]
  local dist="$1"
  local identity_mode="${2:-good}"
  local target
  for target in $release_targets; do
    mkdir -p "$dist/$target"
    python3 "$fixture_tool" make-bundle "$dist/$target/release" "$target" "$release_version"
    if [[ "$identity_mode" == "good" ]]; then
      mkdir -p "$dist/.build-identity/$target"
      python3 "$helper" record \
        --repo-root "$repo_root" \
        --bundle "$dist/$target/release" \
        --identity "$dist/.build-identity/$target/release.json" \
        --target "$target" --profile release --profile-label release \
        --features "" --policy standard --package-version "$release_version" \
        >/dev/null
    fi
    python3 "$fixture_tool" pack "$dist" "$target" "$release_version" full
  done
}

release_positive="$work_root/release-positive/dist"
make_release_dist "$release_positive"
if ! bash "$release_verifier" --dist "$release_positive" --version "$release_version" \
    --targets "$release_targets" --policy standard \
    >/dev/null 2>"$work_root/release-positive.stderr"; then
  cat "$work_root/release-positive.stderr" >&2
  fail_case "release-identity-positive" "valid synthetic release dist rejected"
fi
pass_case "release dist identity verifier positive (3 targets)"

# Missing identity sidecar.
release_missing_identity="$work_root/release-missing-identity/dist"
make_release_dist "$release_missing_identity" good
rm -f "$release_missing_identity/.build-identity/wasm32-unknown-unknown/release.json"
assert_cmd_fails "release-missing-identity" bash "$release_verifier" \
  --dist "$release_missing_identity" --version "$release_version" \
  --targets "$release_targets" --policy standard
pass_case "release dist identity verifier rejects missing identity"

# Stale source identity.
release_stale="$work_root/release-stale/dist"
make_release_dist "$release_stale" good
python3 "$fixture_tool" mutate-identity \
  "$release_stale/.build-identity/linux-x86_64/release.json" sourceRevision ignored
assert_cmd_fails "release-stale-source" bash "$release_verifier" \
  --dist "$release_stale" --version "$release_version" \
  --targets "$release_targets" --policy standard
pass_case "release dist identity verifier rejects stale identity"

# Checksum mismatch.
release_checksum="$work_root/release-checksum/dist"
make_release_dist "$release_checksum" good
printf '%064d  rustcrypto-ffi-v%s-wasm32-wasip1.tar.gz\n' 0 "$release_version" \
  > "$release_checksum/rustcrypto-ffi-v${release_version}-wasm32-wasip1.tar.gz.sha256"
assert_cmd_fails "release-checksum" bash "$release_verifier" \
  --dist "$release_checksum" --version "$release_version" \
  --targets "$release_targets" --policy standard
pass_case "release dist identity verifier rejects checksum mismatch"

# Missing tarball.
release_missing_tar="$work_root/release-missing-tar/dist"
make_release_dist "$release_missing_tar" good
rm -f "$release_missing_tar/rustcrypto-ffi-v${release_version}-linux-x86_64.tar.gz"
assert_cmd_fails "release-missing-tarball" bash "$release_verifier" \
  --dist "$release_missing_tar" --version "$release_version" \
  --targets "$release_targets" --policy standard
pass_case "release dist identity verifier rejects missing tarball"

# Tarball content mismatch (bundle/identity/checksum remain internally valid).
release_tar_mismatch="$work_root/release-tar-mismatch/dist"
make_release_dist "$release_tar_mismatch" good
python3 "$fixture_tool" pack "$release_tar_mismatch" wasm32-wasip1 \
  "$release_version" tampered-archive
assert_cmd_fails "release-tar-mismatch" bash "$release_verifier" \
  --dist "$release_tar_mismatch" --version "$release_version" \
  --targets "$release_targets" --policy standard
if ! grep -Fq "tarball file checksum mismatch" \
    "$work_root/release-tar-mismatch.stderr"; then
  cat "$work_root/release-tar-mismatch.stderr" >&2
  fail_case "release-tar-mismatch" "missing tarball file checksum diagnostic"
fi
pass_case "release dist identity verifier rejects tampered tarball file"

# Missing member in tarball.
release_tar_missing="$work_root/release-tar-missing/dist"
make_release_dist "$release_tar_missing" good
python3 "$fixture_tool" pack "$release_tar_missing" wasm32-unknown-unknown \
  "$release_version" missing-archive
assert_cmd_fails "release-tar-missing" bash "$release_verifier" \
  --dist "$release_tar_missing" --version "$release_version" \
  --targets "$release_targets" --policy standard
if ! grep -Fq "tarball is missing expected files" \
    "$work_root/release-tar-missing.stderr"; then
  cat "$work_root/release-tar-missing.stderr" >&2
  fail_case "release-tar-missing" "missing missing-member diagnostic"
fi
pass_case "release dist identity verifier rejects tarball missing archive"

# Extra member in tarball.
release_tar_extra="$work_root/release-tar-extra/dist"
make_release_dist "$release_tar_extra" good
python3 "$fixture_tool" pack "$release_tar_extra" linux-x86_64 \
  "$release_version" extra-file
assert_cmd_fails "release-tar-extra" bash "$release_verifier" \
  --dist "$release_tar_extra" --version "$release_version" \
  --targets "$release_targets" --policy standard
if ! grep -Fq "unexpected file" "$work_root/release-tar-extra.stderr"; then
  cat "$work_root/release-tar-extra.stderr" >&2
  fail_case "release-tar-extra" "missing unexpected-member diagnostic"
fi
pass_case "release dist identity verifier rejects tarball extra file"

# CLI usage errors.
assert_cmd_fails "release-verifier-noargs" bash "$release_verifier"
assert_cmd_fails "release-verifier-bad-policy" bash "$release_verifier" \
  --dist "$release_positive" --version "$release_version" \
  --targets "$release_targets" --policy bogus
assert_cmd_fails "release-verifier-bad-target" bash "$release_verifier" \
  --dist "$release_positive" --version "$release_version" \
  --targets "not-a-target" --policy standard
assert_cmd_fails "release-verifier-bad-version" bash "$release_verifier" \
  --dist "$release_positive" --version "../bad" \
  --targets "$release_targets" --policy standard
pass_case "release dist identity CLI usage errors rejected"

# ---------------------------------------------------------------------------
# 5. Syntax checks for all changed/new shell scripts.
# ---------------------------------------------------------------------------
for script in \
  ci/build_test_archives.sh \
  ci/test_prepared_bundle_contract.sh \
  ci/test_wasi.sh \
  ci/test_wasi_profiles.sh \
  ci/test_proof_interop.sh \
  ci/test_groth16_bls12381_interop.sh \
  ci/test_plonky3_app_wasi.sh \
  ci/test_bulletproofs_wasi.sh \
  ci/test_release_consumer.sh \
  ci/verify_release_dist_identity.sh; do
  if ! bash -n "$repo_root/$script"; then
    fail_case "bash-syntax" "bash -n failed: $script"
  fi
done
pass_case "bash -n passed for all changed/new scripts"

echo "PASS prepared bundle contract checks ($passed cases)"
