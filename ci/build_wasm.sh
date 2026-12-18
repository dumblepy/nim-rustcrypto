#!/usr/bin/env bash
# S3 Bare Wasm build/link gate (wasm32-unknown-unknown).
#
# Usage: bash ci/build_wasm.sh [target] [profile]
#   target   must be wasm32-unknown-unknown (default)
#   profile  manifest/build profile label (default: release)
#
# This gate validates the per-algorithm archive bundle and manifest, compiles
# the Nim consumer/link probe to C/objects, performs the real final wasm link
# with rust-lld/wasm-ld (--no-entry, explicit exports, section GC), and
# statically validates the final .wasm.  The module is never executed in
# Browser/Node/Wasmer/PocketIC: S3 is build/link compatibility only.
#
# Environment:
#   BUILD_WASM_TARGET   default target when no positional/--target is given
#   BUILD_WASM_PROFILE  default profile when no positional/--profile is given
#   BUILD_WASM_OUT_DIR  output directory (default: build/wasm/<target>/<profile>)
#   BUILD_WASM_POLICY   bundle policy override (any|standard|bn254); default:
#                       standard for release/debug, bn254 for bn254, any for
#                       other opt-in profiles
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
# shellcheck source=ci/lib/test_artifacts.sh
source "$repo_root/ci/lib/test_artifacts.sh"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"

work_dir=""
TEST_ARTIFACT_FAILURE_REASON="none"

usage() {
  cat >&2 <<'EOF'
usage: bash ci/build_wasm.sh [--target wasm32-unknown-unknown] [--profile PROFILE]
                             [--policy any|standard|bn254]
                             [--out-dir DIR] [--probe FILE] [--nim-define NAME]
                             [--nim-strdefine NAME=VALUE]
                             [--nim-path DIR] [--export NAME]
                             [--require-archive-id ID] [--require-symbol NAME]
                             [--forbid-symbol-file FILE]
                             [--local-manifest FILE --local-resolver FILE]
                             [target] [profile]
EOF
}

fail() {
  TEST_ARTIFACT_FAILURE_REASON="$*"
  echo "build_wasm: FAIL: $*" >&2
  exit 1
}

target="${BUILD_WASM_TARGET:-wasm32-unknown-unknown}"
profile="${BUILD_WASM_PROFILE:-release}"
policy="${BUILD_WASM_POLICY:-}"
out_dir="${BUILD_WASM_OUT_DIR:-}"
target_from_option=0
profile_from_option=0
out_from_option=0
positionals=()
probe_override=""
nim_defines=()
nim_strdefines=()
nim_paths=()
exports=()
required_archives=()
required_symbols=()
forbid_symbol_files=()
local_manifest=""
local_resolver=""
local_manifests=0
local_resolvers=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --target)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      target="$2"
      target_from_option=1
      shift 2
      ;;
    --target=*)
      target="${1#*=}"
      target_from_option=1
      shift
      ;;
    --profile)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      profile="$2"
      profile_from_option=1
      shift 2
      ;;
    --profile=*)
      profile="${1#*=}"
      profile_from_option=1
      shift
      ;;
    --policy)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      policy="$2"
      shift 2
      ;;
    --policy=*)
      policy="${1#*=}"
      shift
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      out_dir="$2"
      out_from_option=1
      shift 2
      ;;
    --out-dir=*)
      out_dir="${1#*=}"
      out_from_option=1
      shift
      ;;
    --probe)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      probe_override="$2"
      shift 2
      ;;
    --probe=*)
      probe_override="${1#*=}"
      shift
      ;;
    --nim-define)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      nim_defines+=("$2")
      shift 2
      ;;
    --nim-define=*)
      nim_defines+=("${1#*=}")
      shift
      ;;
    --nim-strdefine)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      nim_strdefines+=("$2")
      shift 2
      ;;
    --nim-strdefine=*)
      nim_strdefines+=("${1#*=}")
      shift
      ;;
    --local-manifest)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      [[ "$local_manifests" == "0" ]] || fail "--local-manifest specified more than once"
      local_manifest="$2"
      local_manifests=1
      shift 2
      ;;
    --local-manifest=*)
      [[ "$local_manifests" == "0" ]] || fail "--local-manifest specified more than once"
      local_manifest="${1#*=}"
      local_manifests=1
      shift
      ;;
    --local-resolver)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      [[ "$local_resolvers" == "0" ]] || fail "--local-resolver specified more than once"
      local_resolver="$2"
      local_resolvers=1
      shift 2
      ;;
    --local-resolver=*)
      [[ "$local_resolvers" == "0" ]] || fail "--local-resolver specified more than once"
      local_resolver="${1#*=}"
      local_resolvers=1
      shift
      ;;
    --nim-path)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      nim_paths+=("$2")
      shift 2
      ;;
    --nim-path=*)
      nim_paths+=("${1#*=}")
      shift
      ;;
    --export)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      exports+=("$2")
      shift 2
      ;;
    --export=*)
      exports+=("${1#*=}")
      shift
      ;;
    --require-archive-id)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      required_archives+=("$2")
      shift 2
      ;;
    --require-archive-id=*)
      required_archives+=("${1#*=}")
      shift
      ;;
    --require-symbol)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      required_symbols+=("$2")
      shift 2
      ;;
    --require-symbol=*)
      required_symbols+=("${1#*=}")
      shift
      ;;
    --forbid-symbol-file)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      forbid_symbol_files+=("$2")
      shift 2
      ;;
    --forbid-symbol-file=*)
      forbid_symbol_files+=("${1#*=}")
      shift
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        positionals+=("$1")
        shift
      done
      ;;
    -*)
      echo "build_wasm: unknown option: $1" >&2
      usage
      exit 2
      ;;
    *)
      positionals+=("$1")
      shift
      ;;
  esac
done

if [[ ${#positionals[@]} -gt 2 ]]; then
  usage
  fail "too many positional arguments"
fi
if [[ ${#positionals[@]} -ge 1 ]]; then
  if [[ "$target_from_option" == "1" ]]; then
    fail "target specified both as option and positional argument"
  fi
  target="${positionals[0]}"
fi
if [[ ${#positionals[@]} -ge 2 ]]; then
  if [[ "$profile_from_option" == "1" ]]; then
    fail "profile specified both as option and positional argument"
  fi
  profile="${positionals[1]}"
fi

TEST_ARTIFACT_ROOT="${BARE_ARTIFACT_DIR:-}"
TEST_ARTIFACT_TARGET="$target"
TEST_ARTIFACT_PROFILE="$profile"
TEST_ARTIFACT_ENTRYPOINT="bare-probe"
TEST_ARTIFACT_SUITE="bare-probe"
TEST_ARTIFACT_SOURCE="${probe_override:-ci/wasm/probe.nim}"
TEST_ARTIFACT_SOURCE_REVISION="${GITHUB_SHA:-}"
TEST_ARTIFACT_WORK_DIR=""
TEST_ARTIFACT_MANIFEST=""
TEST_ARTIFACT_WASM=""
TEST_ARTIFACT_WASM_NAME="probe.wasm"
TEST_ARTIFACT_PHASE="toolchain"
TEST_ARTIFACT_FAILURE_REASON="none"

cleanup_bare() {
  local status=0
  if [[ -n "${work_dir:-}" && -e "$work_dir" ]]; then
    if ! rm -rf -- "$work_dir"; then
      status=1
    fi
  fi
  if ! shared_archive_lock_release; then
    status=1
  fi
  return "$status"
}
# Install the shared EXIT trap before the workspace is created so early
# validation failures save metadata only (no fabricated logs/wasm).
test_artifact_install_exit_trap cleanup_bare || fail "failed to install artifact EXIT trap"

if [[ "$target" != "wasm32-unknown-unknown" ]]; then
  fail "unsupported target '$target': S3 Bare Wasm gate supports only wasm32-unknown-unknown"
fi
if [[ ! "$profile" =~ ^[A-Za-z0-9._-]+$ ]]; then
  fail "invalid profile '$profile'"
fi
if [[ -z "$policy" ]]; then
  case "$profile" in
    release|debug) policy="standard" ;;
    bn254) policy="bn254" ;;
    *) policy="any" ;;
  esac
fi
case "$policy" in
  any|standard|bn254) ;;
  *) fail "invalid policy '$policy' (expected any, standard, or bn254)" ;;
esac
if [[ -n "$local_manifest" || -n "$local_resolver" ]]; then
  [[ -n "$local_manifest" ]] || fail "--local-resolver requires --local-manifest"
  [[ -n "$local_resolver" ]] || fail "--local-manifest requires --local-resolver"
  [[ -f "$local_manifest" ]] || fail "local manifest is missing: $local_manifest"
  [[ -f "$local_resolver" ]] || fail "local manifest resolver is missing: $local_resolver"
fi
if [[ -z "$out_dir" ]]; then
  out_dir="$repo_root/build/wasm/$target/$profile"
fi

for tool in nim rustc cargo clang python3; do
  command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
done

source "$repo_root/ci/lib/test_toolchain.sh"
test_toolchain_validate nim || fail "test toolchain version mismatch"

rust_sysroot="$(rustc --print sysroot)" || fail "failed to query rustc sysroot"
rust_host="$(rustc -vV | sed -n 's/^host: //p')" || fail "failed to query rustc host"
[[ -n "$rust_host" ]] || fail "rustc did not report a host triple"
[[ -d "$rust_sysroot/lib/rustlib/$target" ]] || {
  fail "Rust target '$target' is not installed in $rust_sysroot/lib/rustlib"
}
rust_bin="$rust_sysroot/lib/rustlib/$rust_host/bin"

if [[ -x "$rust_bin/rust-lld" ]]; then
  linker="$rust_bin/rust-lld"
elif command -v wasm-ld >/dev/null 2>&1; then
  linker="$(command -v wasm-ld)"
else
  fail "missing linker: neither rust-lld in the Rust sysroot nor wasm-ld on PATH"
fi

if [[ -x "$rust_bin/llvm-nm" ]]; then
  nm_tool="$rust_bin/llvm-nm"
elif command -v llvm-nm >/dev/null 2>&1; then
  nm_tool="$(command -v llvm-nm)"
elif command -v llvm-nm-21 >/dev/null 2>&1; then
  nm_tool="$(command -v llvm-nm-21)"
else
  fail "missing tool: llvm-nm (LLVM tools are required for symbol validation)"
fi

clang_tool="$(command -v clang)"
[[ -n "$clang_tool" ]] || fail "missing clang"

if [[ -x "$linker" ]] && [[ "$linker" == *rust-lld* ]]; then
  linker_version="$("$linker" -flavor wasm --version | sed -n '1p')"
elif [[ "$linker" == *wasm-ld* ]]; then
  linker_version="$("$linker" --version | sed -n '1p')"
else
  fail "unable to determine linker flavor for $linker"
fi
nim_version="$(nim --version | sed -n '1p')"
rustc_version="$(rustc --version | sed -n '1p')"
clang_version="$("$clang_tool" --version | sed -n '1p')"
nm_version="$("$nm_tool" --version | sed -n '1p')"
python_version="$(python3 --version | sed -n '1p')"

mkdir -p "$out_dir" || fail "failed to create output directory: $out_dir"
out_dir="$(cd "$out_dir" && pwd)"
rm -f "$out_dir/probe.wasm" "$out_dir/report.json"
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/rustcrypto-build-wasm.XXXXXX")" || \
  fail "failed to create temporary build workspace"
TEST_ARTIFACT_WORK_DIR="$work_dir"
TEST_ARTIFACT_WASM="$work_dir/probe.wasm"
test_artifact_add_file "link.log" "$work_dir/link.log" || \
  fail "failed to register link log artifact"
test_artifact_add_file "link.json" "$work_dir/link.json" || \
  fail "failed to register link report artifact"
test_artifact_add_file "validation.json" "$work_dir/validation.json" || \
  fail "failed to register validation report artifact"
test_artifact_add_file "manifest-check.json" "$work_dir/manifest-check.json" || \
  fail "failed to register manifest check report artifact"
test_artifact_add_file "report.json" "$work_dir/report.json" || \
  fail "failed to register final report artifact"

# Hold/reuse the shared archive workspace lock across manifest resolution,
# compile, final link and static validation.
if ! shared_archive_lock_acquire "$repo_root"; then
  fail "failed to acquire shared archive lock"
fi

test_artifact_set_phase archive
bundle_validated_by=""
if [[ -n "$local_manifest" ]]; then
  manifest_abs="$(cd "$(dirname "$local_manifest")" && pwd)/$(basename "$local_manifest")"
  [[ "$(basename "$manifest_abs")" == "manifest.json" ]] || {
    fail "local manifest must be named manifest.json: $manifest_abs"
  }
  bundle_dir="$(dirname "$manifest_abs")"
  manifest_path="$manifest_abs"
  TEST_ARTIFACT_MANIFEST="$manifest_path"
  if ! resolver_output="$(python3 "$local_resolver" "$manifest_path" \
      --target "$target" --profile "$profile")"; then
    fail "local manifest resolution failed for target=$target profile=$profile"
  fi
  if ! resolved_local="$(python3 - "$resolver_output" "$manifest_path" <<'PY'
import json
import os
import shlex
import sys

output, manifest_path = sys.argv[1], sys.argv[2]
parts = shlex.split(output)
if not parts:
    print("local resolver produced empty output", file=sys.stderr)
    raise SystemExit(1)
manifest = json.loads(open(manifest_path, encoding="utf-8").read())
if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2:
    print("local manifest schemaVersion must be 2", file=sys.stderr)
    raise SystemExit(1)
kind = manifest.get("manifestKind")
if kind == "example-local-consumer-staticlib":
    archive = manifest.get("archive")
    if not isinstance(archive, dict) or not isinstance(archive.get("file"), str):
        print("local manifest archive is missing", file=sys.stderr)
        raise SystemExit(1)
    expected_paths = [
        os.path.realpath(os.path.join(os.path.dirname(manifest_path), archive["file"]))
    ]
elif kind == "example-local-plonky3-bundle":
    archives = manifest.get("archives")
    link_order = manifest.get("linkOrder")
    if (
        not isinstance(archives, dict)
        or not isinstance(link_order, list)
        or not link_order
        or any(not isinstance(aid, str) or not isinstance(archives.get(aid), dict) for aid in link_order)
    ):
        print("local bundle manifest archives/linkOrder is invalid", file=sys.stderr)
        raise SystemExit(1)
    expected_paths = []
    for aid in link_order:
        file_name = archives[aid].get("file")
        if not isinstance(file_name, str) or not file_name:
            print(f"local bundle archive {aid!r} file is missing", file=sys.stderr)
            raise SystemExit(1)
        expected_paths.append(
            os.path.realpath(os.path.join(os.path.dirname(manifest_path), file_name))
        )
else:
    print(f"unsupported local manifestKind: {kind!r}", file=sys.stderr)
    raise SystemExit(1)
selected = [os.path.realpath(part) for part in parts]
if selected != expected_paths:
    print(
        f"local resolver selected {selected!r}, expected manifest archives {expected_paths!r}",
        file=sys.stderr,
    )
    raise SystemExit(1)
print(" ".join(expected_paths))
PY
)"; then
    fail "failed to validate local manifest resolver output"
  fi
  echo "local manifest resolver selected archive: $resolved_local"
  bundle_validated_by="example-local schemaVersion 2 manifest resolver ($local_resolver)"
else
  bundle_validated_by="ci/validate_rustcrypto_ffi_bundle.sh"
  resolver="$repo_root/src/rustcrypto/tools/resolve_rustcrypto_ffi.nim"
  [[ -f "$resolver" ]] || fail "manifest resolver is missing: $resolver"
  if ! resolver_output="$(nim r --hints:off --warnings:off "$resolver" --manifest-path --profile="$profile" "$target")"; then
    fail "manifest resolution failed for target=$target profile=$profile"
  fi
  if ! manifest_path="$(python3 - "$resolver_output" <<'PY'
import shlex
import sys

parts = shlex.split(sys.argv[1])
if len(parts) != 1 or not parts[0]:
    print(f"unexpected resolver output: {sys.argv[1]!r}", file=sys.stderr)
    raise SystemExit(1)
print(parts[0])
PY
)"; then
    fail "failed to parse manifest resolver output"
  fi
  [[ -f "$manifest_path" ]] || fail "resolved manifest is missing: $manifest_path"
  [[ "$(basename "$manifest_path")" == "manifest.json" ]] || {
    fail "resolved manifest has unexpected filename: $manifest_path"
  }
  bundle_dir="$(cd "$(dirname "$manifest_path")" && pwd)" || fail "failed to resolve bundle directory"
  manifest_path="$bundle_dir/manifest.json"
  TEST_ARTIFACT_MANIFEST="$manifest_path"
fi

# Refuse the legacy aggregate archive anywhere the resolver could have fallen
# back to, even when a valid per-algorithm manifest is also present.
shopt -s nullglob
legacy_candidates=(
  "$bundle_dir/librust_crypto_ffi.a"
  "$bundle_dir"/librust_crypto_ffi-*.a
  "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$target/librust_crypto_ffi.a"
  "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$target"/librust_crypto_ffi-*.a
  "$repo_root/rustcrypto-ffi/dist/$target/$profile/librust_crypto_ffi.a"
  "$repo_root/rustcrypto-ffi/dist/$target/$profile"/librust_crypto_ffi-*.a
)
shopt -u nullglob
version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$repo_root/rustcrypto.nimble" | sed -n '1p')"
if [[ -n "$version" ]]; then
  cache_root="${XDG_CACHE_HOME:-${HOME:-}/.cache}/rustcrypto/ffi/v$version/$target"
  shopt -s nullglob
  legacy_candidates+=(
    "$cache_root/librust_crypto_ffi.a"
    "$cache_root"/librust_crypto_ffi-*.a
  )
  shopt -u nullglob
fi
for candidate in "${legacy_candidates[@]}"; do
  if [[ -e "$candidate" ]]; then
    fail "legacy aggregate archive is forbidden: $candidate"
  fi
done

manifest_check_json="$work_dir/manifest-check.json"
if [[ -n "$local_manifest" ]]; then
  if ! python3 - "$manifest_path" "$target" "$profile" "$manifest_check_json" <<'PY'
import json
import pathlib
import sys

manifest_path = pathlib.Path(sys.argv[1]).resolve()
target = sys.argv[2]
profile = sys.argv[3]
out_path = pathlib.Path(sys.argv[4])
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except Exception as error:
    print(f"failed to parse local manifest {manifest_path}: {error}", file=sys.stderr)
    raise SystemExit(1)
errors = []
kind = manifest.get("manifestKind")
if manifest.get("schemaVersion") != 2:
    errors.append(f"local schemaVersion must be 2, found {manifest.get('schemaVersion')!r}")
if manifest.get("target") != target:
    errors.append(f"local target mismatch: {manifest.get('target')!r}")
if manifest.get("profile") != profile:
    errors.append(f"local profile mismatch: {manifest.get('profile')!r}")
if kind == "example-local-consumer-staticlib":
    if manifest.get("package") not in ("halo2-kzg-migration", "plonk-bn254-migration"):
        errors.append(f"local package mismatch: {manifest.get('package')!r}")
    archive = manifest.get("archive")
    ownership = archive.get("ownership") if isinstance(archive, dict) else None
    if not isinstance(archive, dict):
        errors.append("local archive must be an object")
    if not isinstance(ownership, dict):
        errors.append("local archive ownership must be an object")
    if errors:
        print(f"local manifest validation FAILED: {manifest_path}", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        raise SystemExit(1)
    root_owners = ownership.get("rootOwners", {})
    verification_roots = ownership.get("verificationRoots", [])
    prove_stub_roots = ownership.get("proveStubRoots", [])
    shared_roots = ownership.get("sharedRoots", [])
    summary = {
        "path": str(manifest_path),
        "manifestKind": manifest.get("manifestKind"),
        "package": manifest.get("package"),
        "packageVersion": manifest.get("packageVersion"),
        "schemaVersion": manifest.get("schemaVersion"),
        "target": manifest.get("target"),
        "profile": manifest.get("profile"),
        "consumerFeatures": manifest.get("consumerFeatures"),
        "archiveId": archive.get("id"),
        "archiveFile": archive.get("file"),
        "archiveSize": archive.get("size"),
        "archiveSha256": archive.get("sha256"),
        "roots": len(root_owners) if isinstance(root_owners, dict) else None,
        "verificationRoots": len(verification_roots) if isinstance(verification_roots, list) else None,
        "proveStubRoots": len(prove_stub_roots) if isinstance(prove_stub_roots, list) else None,
        "sharedRoots": len(shared_roots) if isinstance(shared_roots, list) else None,
    }
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(
        f"local manifest ok: target={summary['target']} profile={summary['profile']} "
        f"archive={summary['archiveFile']} size={summary['archiveSize']} "
        f"sha256={summary['archiveSha256']} roots={summary['roots']}"
    )
elif kind == "example-local-plonky3-bundle":
    if manifest.get("package") != "plonky3-external-air":
        errors.append(f"local package mismatch: {manifest.get('package')!r}")
    if manifest.get("packageVersion") != "0.1.0":
        errors.append(f"local packageVersion mismatch: {manifest.get('packageVersion')!r}")
    if manifest.get("consumerFeatures") != ["verify-only"]:
        errors.append(f"local consumerFeatures mismatch: {manifest.get('consumerFeatures')!r}")
    link_order = manifest.get("linkOrder")
    archives = manifest.get("archives")
    symbol_owners = manifest.get("symbolOwners")
    ownership = manifest.get("ownership")
    if link_order != ["plonky3_app", "common"]:
        errors.append(f"local linkOrder mismatch: {link_order!r}")
    expected_files = {
        "plonky3_app": "librust_crypto_ffi_plonky3_app.a",
        "common": "librust_crypto_ffi_common.a",
    }
    if not isinstance(archives, dict) or sorted(archives) != sorted(expected_files):
        errors.append("local archives table mismatch")
    else:
        for aid, expected_file in expected_files.items():
            entry = archives.get(aid)
            if not isinstance(entry, dict):
                errors.append(f"local archive {aid!r} must be an object")
                continue
            if entry.get("id") != aid:
                errors.append(f"local archive id mismatch for {aid!r}")
            if entry.get("file") != expected_file:
                errors.append(f"local archive file mismatch for {aid!r}")
            if entry.get("profile") != "plonky3-app-verify-only":
                errors.append(f"local archive profile mismatch for {aid!r}")
            if entry.get("features") != ["verify-only"]:
                errors.append(f"local archive features mismatch for {aid!r}")
            if not isinstance(entry.get("size"), int) or isinstance(entry.get("size"), bool) or entry.get("size", 0) <= 0:
                errors.append(f"local archive size invalid for {aid!r}")
            sha = entry.get("sha256")
            if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
                errors.append(f"local archive sha256 invalid for {aid!r}")
            if not isinstance(entry.get("symbols"), list):
                errors.append(f"local archive symbols invalid for {aid!r}")
    if not isinstance(symbol_owners, dict) or not symbol_owners:
        errors.append("local symbolOwners must be a non-empty object")
    if not isinstance(ownership, dict):
        errors.append("local ownership must be an object")
    elif not isinstance(ownership.get("rootOwners"), dict) or not ownership.get("rootOwners"):
        errors.append("local ownership.rootOwners must be a non-empty object")
    if errors:
        print(f"local manifest validation FAILED: {manifest_path}", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        raise SystemExit(1)
    summary = {
        "path": str(manifest_path),
        "manifestKind": manifest.get("manifestKind"),
        "package": manifest.get("package"),
        "packageVersion": manifest.get("packageVersion"),
        "schemaVersion": manifest.get("schemaVersion"),
        "target": manifest.get("target"),
        "profile": manifest.get("profile"),
        "consumerFeatures": manifest.get("consumerFeatures"),
        "linkOrder": link_order,
        "archives": list(link_order),
        "archiveFiles": {aid: archives[aid].get("file") for aid in link_order},
        "archiveSizes": {aid: archives[aid].get("size") for aid in link_order},
        "archiveSha256": {aid: archives[aid].get("sha256") for aid in link_order},
        "symbolOwners": len(symbol_owners),
        "rootOwners": len(ownership.get("rootOwners", {})),
        "roots": len(symbol_owners),
    }
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(
        f"local bundle manifest ok: target={summary['target']} profile={summary['profile']} "
        f"archives={','.join(link_order)} roots={summary['roots']}"
    )
else:
    errors.append(f"local manifestKind mismatch: {kind!r}")
    if errors:
        print(f"local manifest validation FAILED: {manifest_path}", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        raise SystemExit(1)
PY
  then
    fail "local manifest validation failed"
  fi
elif ! python3 - "$manifest_path" "$target" "$profile" "$manifest_check_json" <<'PY'
import json
import pathlib
import sys

manifest_path = pathlib.Path(sys.argv[1])
target = sys.argv[2]
profile = sys.argv[3]
out_path = pathlib.Path(sys.argv[4])
errors = []
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except Exception as error:
    print(f"failed to parse manifest {manifest_path}: {error}", file=sys.stderr)
    raise SystemExit(1)
if manifest.get("schemaVersion") != 1:
    errors.append(f"schemaVersion must be 1, found {manifest.get('schemaVersion')!r}")
if manifest.get("package") != "rustcrypto-ffi":
    errors.append(f"package must be 'rustcrypto-ffi', found {manifest.get('package')!r}")
if manifest.get("target") != target:
    errors.append(f"target must be {target!r}, found {manifest.get('target')!r}")
if manifest.get("profile") != profile:
    errors.append(f"profile must be {profile!r}, found {manifest.get('profile')!r}")
if manifest.get("cargoTarget") not in (None, target):
    errors.append(f"cargoTarget must be {target!r}, found {manifest.get('cargoTarget')!r}")
archives = manifest.get("archives")
if not isinstance(archives, dict) or not archives:
    errors.append("archives must be a non-empty object")
    archives = {}
algorithms = manifest.get("algorithms")
if not isinstance(algorithms, list) or not algorithms:
    errors.append("algorithms must be a non-empty array")
symbol_owners = manifest.get("symbolOwners")
if not isinstance(symbol_owners, dict) or not symbol_owners:
    errors.append("symbolOwners must be a non-empty object")
    symbol_owners = {}
for archive_id, entry in archives.items():
    if not isinstance(entry, dict):
        errors.append(f"archives[{archive_id!r}] must be an object")
        continue
    file_name = entry.get("file")
    if not isinstance(file_name, str) or not file_name:
        errors.append(f"archives[{archive_id!r}].file must be a non-empty string")
        continue
    if file_name in {"librust_crypto_ffi.a"} or (
        file_name.startswith("librust_crypto_ffi-") and file_name.endswith(".a")
    ):
        errors.append(f"legacy aggregate archive referenced by manifest: {file_name}")
    if file_name != f"librust_crypto_ffi_{archive_id}.a":
        errors.append(
            f"archives[{archive_id!r}].file must be librust_crypto_ffi_{archive_id}.a, "
            f"found {file_name!r}"
        )
if errors:
    print(f"manifest validation FAILED: {manifest_path}", file=sys.stderr)
    for error in errors:
        print(f"  - {error}", file=sys.stderr)
    raise SystemExit(1)
summary = {
    "path": str(manifest_path),
    "target": manifest.get("target"),
    "profile": manifest.get("profile"),
    "cargoTarget": manifest.get("cargoTarget"),
    "package": manifest.get("package"),
    "packageVersion": manifest.get("packageVersion"),
    "schemaVersion": manifest.get("schemaVersion"),
    "archives": len(archives),
    "roots": len(symbol_owners),
    "algorithms": len(algorithms),
}
out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(
    f"manifest ok: target={summary['target']} profile={summary['profile']} "
    f"version={summary['packageVersion']} archives={summary['archives']} "
    f"roots={summary['roots']}"
)
PY
then
  fail "manifest validation failed"
fi

if [[ -z "$local_manifest" ]]; then
  if ! bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$bundle_dir" "$target" "" "$profile" "$policy"; then
    fail "per-algorithm bundle validation failed ($policy): $bundle_dir"
  fi
fi

if [[ ${#exports[@]} -eq 0 ]]; then
  exports=(nim_probe_sha256 nim_probe_ed25519 nim_probe_bls)
fi
if [[ ${#required_archives[@]} -eq 0 ]]; then
  required_archives=(sha256 ed25519 bls common)
fi
if [[ ${#required_symbols[@]} -eq 0 ]]; then
  required_symbols=(
    rustcrypto_sha256
    rustcrypto_ed25519_public_key_from_secret_key
    rustcrypto_ed25519_sign
    rustcrypto_ed25519_verify
    rustcrypto_bls12_381_g1_generator
  )
fi
for name in "${exports[@]}" "${required_archives[@]}" "${required_symbols[@]}"; do
  if ! [[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_.-]*$ ]]; then
    fail "invalid symbol/archive identifier: $name"
  fi
done

test_artifact_set_phase compile
nimcache="$work_dir/nimcache"
mkdir -p "$nimcache"
include_dir="$repo_root/ci/wasm/freestanding_include"
probe_source="${probe_override:-$repo_root/ci/wasm/probe.nim}"
TEST_ARTIFACT_SOURCE="$probe_source"
[[ -f "$probe_source" ]] || fail "Nim probe source is missing: $probe_source"
[[ -d "$include_dir" ]] || fail "freestanding include directory is missing: $include_dir"

nim_compile_args=(
  c --compileOnly --os:linux --cpu:wasm32 --cc:clang
  --mm:none --threads:off --noMain:on --panics:on -d:danger
  "-d:rustCryptoProfile=$profile"
  "--path:$repo_root/src"
  "--nimcache:$nimcache"
  "--passC:--target=$target" --passC:"-ffreestanding"
  --passC:"-fno-builtin" "--passC:-I$include_dir"
)
for path_entry in "${nim_paths[@]}"; do
  nim_compile_args+=("--path:$path_entry")
done
for define_name in "${nim_defines[@]}"; do
  if ! [[ "$define_name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    fail "invalid --nim-define name: $define_name"
  fi
  nim_compile_args+=("-d:$define_name")
done
for strdefine in "${nim_strdefines[@]}"; do
  if ! [[ "$strdefine" =~ ^[A-Za-z_][A-Za-z0-9_]*=.*$ ]]; then
    fail "invalid --nim-strdefine (expected NAME=VALUE): $strdefine"
  fi
  if [[ "$strdefine" == *$'\n'* || "$strdefine" == *$'\r'* ]]; then
    fail "invalid --nim-strdefine value: $strdefine"
  fi
  nim_compile_args+=("-d:$strdefine")
done
nim_compile_args+=("$probe_source")
if ! nim "${nim_compile_args[@]}" >"$work_dir/build.log" 2>&1; then
  cat "$work_dir/build.log" >&2
  fail "Nim compileOnly failed for probe (profile=$profile)"
fi
cat "$work_dir/build.log"
probe_basename="$(basename "$probe_source" .nim)"
nim_json="$nimcache/$probe_basename.json"
[[ -s "$nim_json" ]] || fail "Nim compile record is missing: $nim_json"

probe_wasm="$work_dir/probe.wasm"
link_json="$work_dir/link.json"
link_args=(
  --nimcache-json "$nim_json"
  --bundle-dir "$bundle_dir"
  --target "$target"
  --clang "$clang_tool"
  --linker "$linker"
  --include-dir "$include_dir"
  --support-source "$repo_root/ci/wasm/freestanding_support.c"
  --out-wasm "$probe_wasm"
  --link-json "$link_json"
)
for export_name in "${exports[@]}"; do
  link_args+=(--export "$export_name")
done
for archive_id in "${required_archives[@]}"; do
  link_args+=(--require-archive-id "$archive_id")
done
if ! python3 "$repo_root/ci/wasm/link_probe.py" "${link_args[@]}" \
    >"$work_dir/link.log" 2>&1; then
  cat "$work_dir/link.log" >&2
  fail "final wasm link failed"
fi
cat "$work_dir/link.log"
[[ -s "$probe_wasm" ]] || fail "final wasm was not produced: $probe_wasm"
[[ -s "$link_json" ]] || fail "link metadata report was not produced"

test_artifact_set_phase validate
validation_json="$work_dir/validation.json"
validate_args=(
  --wasm "$probe_wasm"
  --import-allowlist "$repo_root/ci/wasm/import_allowlist.txt"
  --nm "$nm_tool"
  --manifest "$manifest_path"
  --require-export memory
  --json-out "$validation_json"
)
for export_name in "${exports[@]}"; do
  validate_args+=(--require-func-export "$export_name")
done
for symbol_name in "${required_symbols[@]}"; do
  validate_args+=(--require-symbol "$symbol_name")
done
profile_lc="$(printf '%s' "$profile" | tr '[:upper:]' '[:lower:]')"
if [[ "$profile_lc" == *verify-only* || "$profile_lc" == *verifyonly* ]]; then
  validate_args+=(--forbid-symbol-file "$repo_root/ci/wasm/verify_only_forbidden_symbols.txt")
fi
for forbid_file in "${forbid_symbol_files[@]}"; do
  [[ -f "$forbid_file" ]] || fail "forbid-symbol file is missing: $forbid_file"
  validate_args+=(--forbid-symbol-file "$forbid_file")
done
if [[ "$policy" == "standard" && -z "$local_manifest" ]]; then
  standard_forbid="$repo_root/ci/wasm/standard_forbidden_symbols.txt"
  [[ -f "$standard_forbid" ]] || fail "standard forbidden-symbol file is missing: $standard_forbid"
  validate_args+=(--forbid-symbol-file "$standard_forbid")
fi
if ! python3 "$repo_root/ci/wasm/validate_wasm.py" "${validate_args[@]}" \
    >"$work_dir/validate.log" 2>&1; then
  cat "$work_dir/validate.log" >&2
  fail "final wasm validation failed"
fi
cat "$work_dir/validate.log"
[[ -s "$validation_json" ]] || fail "wasm validation report was not written: $validation_json"

cp "$probe_wasm" "$out_dir/probe.wasm" || fail "failed to copy final wasm to $out_dir"
final_wasm="$out_dir/probe.wasm"
final_report="$out_dir/report.json"
report_tmp="$work_dir/report.json"

if ! python3 - "$final_report" "$report_tmp" "$manifest_path" "$manifest_check_json" "$final_wasm" "$validation_json" "$link_json" "$target" "$profile" "$nim_version" "$rustc_version" "$clang_version" "$linker_version" "$nm_version" "$python_version" "$linker" "$nm_tool" "$bundle_validated_by" <<'PY'
import hashlib
import json
import pathlib
import sys

(
    final_report,
    report_tmp,
    manifest_path,
    manifest_check_path,
    final_wasm,
    validation_path,
    link_path,
    target,
    profile,
    nim_version,
    rustc_version,
    clang_version,
    linker_version,
    nm_version,
    python_version,
    linker,
    nm_tool,
    bundle_validated_by,
) = sys.argv[1:]


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


manifest = pathlib.Path(manifest_path).resolve()
manifest_check = json.loads(pathlib.Path(manifest_check_path).read_text(encoding="utf-8"))
wasm = pathlib.Path(final_wasm).resolve()
validation = json.loads(pathlib.Path(validation_path).read_text(encoding="utf-8"))
link = json.loads(pathlib.Path(link_path).read_text(encoding="utf-8"))
if not validation.get("ok"):
    raise SystemExit("validation report is not ok")
if not wasm.is_file() or wasm.stat().st_size <= 0:
    raise SystemExit("final wasm missing when writing report")
size = wasm.stat().st_size
wasm_sha256 = sha256(wasm)
if validation.get("size") != size or validation.get("sha256") != wasm_sha256:
    raise SystemExit("validation report does not match final wasm bytes")
validation["wasm"] = str(wasm)
report = {
    "status": "ok",
    "s3_scope": "bare wasm build/link validation only; not executed in Browser/Node/Wasmer/PocketIC",
    "target": target,
    "profile": profile,
    "manifest": str(manifest),
    "manifest_sha256": sha256(manifest),
    "manifest_summary": manifest_check,
    "bundle_validated_by": bundle_validated_by,
    "link": {
        "linker": link.get("linker"),
        "required_archive_ids": link.get("required_archive_ids"),
        "linked_archives": link.get("linked_archives"),
        "exports": link.get("exports"),
        "object_count": link.get("object_count"),
        "linker_flags": link.get("linker_flags"),
    },
    "wasm": str(wasm),
    "wasm_size": size,
    "wasm_sha256": wasm_sha256,
    "wasm_validation": validation,
    "tools": {
        "nim": nim_version,
        "rustc": rustc_version,
        "clang": clang_version,
        "linker": f"{linker}: {linker_version}",
        "llvm_nm": f"{nm_tool}: {nm_version}",
        "python": python_version,
    },
    "report_path": str(pathlib.Path(final_report).resolve()),
}
tmp = pathlib.Path(report_tmp)
tmp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
PY
then
  fail "failed to write validation report"
fi
[[ -s "$report_tmp" ]] || fail "validation report was not written"
cp "$report_tmp" "$final_report" || fail "failed to copy report to $final_report"
[[ -s "$out_dir/probe.wasm" ]] || fail "final wasm is missing: $out_dir/probe.wasm"
[[ -s "$final_report" ]] || fail "final report is missing: $final_report"

python3 - "$final_report" <<'PY'
import json
import sys

report = json.loads(open(sys.argv[1], encoding="utf-8").read())
validation = report["wasm_validation"]
print("==> Bare Wasm gate PASS (build/link validation only; not executed)")
print(f"    target/profile: {report['target']} / {report['profile']}")
manifest_summary = report["manifest_summary"]
archive_summary = manifest_summary.get(
    "archives", manifest_summary.get("archiveId")
)
print(
    f"    manifest: {report['manifest']} "
    f"(archives={archive_summary}, roots={manifest_summary.get('roots')})"
)
print(f"    linked archives: {', '.join(report['link']['linked_archives'])}")
print(
    f"    wasm: {report['wasm']} ({report['wasm_size']} bytes, "
    f"sha256={report['wasm_sha256']})"
)
print(
    f"    imports: {len(validation['imports'])} "
    f"(allowlist entries={len(validation['import_allowlist'])})"
)
print(f"    exports: {', '.join(item['name'] for item in validation['exports'])}")
print(f"    required symbols: {', '.join(validation['required_symbols'].keys())}")
print(f"    report: {report['report_path']}")
PY
test_artifact_set_phase complete
