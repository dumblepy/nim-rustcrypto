#!/usr/bin/env bash
# Regression tests for the shared rustcrypto FFI release archive staging path.
#
# The v0.2.0 Linux release failed because a `tar -tzf | grep -q` pipeline under
# `set -o pipefail` reported "manifest missing" whenever grep exited early and
# tar hit SIGPIPE.  The same shape could also hide a forbidden aggregate
# archive (fail-open).  These tests pin down the replacement contract:
#
#   ci/check_release_archive_listing.sh <tarball> <target> <bundle-dir>
#       [expected-version] [expected-profile] [policy]
#   ci/stage_rustcrypto_ffi_release.sh <dist-dir> <target> <version> [policy]
#
# They use synthetic bundles only: python3 writes the manifest/archives and
# builds the tarballs, so no Rust toolchain is required.  The deliberately
# large fixtures below exist only to exercise listing handling; they do NOT
# mean that real distribution bundles may contain extra entries.
#
# Usage:
#   bash ci/test_release_archive_staging.sh
#
# Environment:
#   RUSTCRYPTO_STAGE_REAL_TARGETS  space-separated targets to stage for real
#   RUSTCRYPTO_STAGE_REQUIRE_REAL  set to 1 to fail when a requested bundle is
#                                  absent
#   RUSTCRYPTO_STAGE_POLICY        policy for real-bundle smoke (default any;
#                                  CI standard bundle uses standard; the
#                                  independent BN254 bundle uses bn254)
#   RUSTCRYPTO_STAGE_SKIP_SYNTHETIC
#                                  set to 1 to skip the synthetic regression
#                                  cases and run only real-bundle staging.
#                                  Valid only with RUSTCRYPTO_STAGE_REQUIRE_REAL=1
#                                  and a non-empty RUSTCRYPTO_STAGE_REAL_TARGETS.
#   RUSTCRYPTO_STAGE_SYNTHETIC_TARGET
#                                  override the synthetic fixture target
#                                  (default: host-specific linux-x86_64 or
#                                  macos-arm64).
#   RUSTCRYPTO_STAGE_REAL_DIST_ROOT
#                                  optional dist root for real-bundle smoke
#                                  (default: <repo>/rustcrypto-ffi/dist).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
stage_policy="${RUSTCRYPTO_STAGE_POLICY:-any}"
case "$stage_policy" in
  any|standard|lean|zakura|bn254) ;;
  legacy|field-only)
    echo "release archive staging tests: retired RUSTCRYPTO_STAGE_POLICY is not supported: $stage_policy (use bn254)" >&2
    exit 1
    ;;
  *)
    echo "release archive staging tests: invalid RUSTCRYPTO_STAGE_POLICY: $stage_policy" >&2
    exit 1
    ;;
esac

real_profile="${RUSTCRYPTO_STAGE_REAL_PROFILE:-}"
if [[ -z "$real_profile" ]]; then
  if [[ "$stage_policy" == "bn254" ]]; then
    real_profile="bn254"
  else
    real_profile="release"
  fi
fi
case "$real_profile" in
  legacy|field-only|bn254-legacy|bn254-field-only)
    echo "release archive staging tests: retired RUSTCRYPTO_STAGE_REAL_PROFILE is not supported: $real_profile" >&2
    exit 1
    ;;
esac
if ! [[ "$real_profile" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  echo "release archive staging tests: invalid RUSTCRYPTO_STAGE_REAL_PROFILE: $real_profile" >&2
  exit 1
fi
if [[ "$stage_policy" == "bn254" && "$real_profile" != "bn254" ]]; then
  echo "release archive staging tests: bn254 policy requires profile bn254 (got: $real_profile)" >&2
  exit 1
fi
if [[ "$stage_policy" == "standard" && "$real_profile" != "release" ]]; then
  echo "release archive staging tests: standard policy requires profile release (got: $real_profile)" >&2
  exit 1
fi

skip_synthetic="${RUSTCRYPTO_STAGE_SKIP_SYNTHETIC:-0}"
case "$skip_synthetic" in
  0|1) ;;
  *)
    echo "release archive staging tests: invalid RUSTCRYPTO_STAGE_SKIP_SYNTHETIC: $skip_synthetic (expected 0 or 1)" >&2
    exit 1
    ;;
esac
if [[ "$skip_synthetic" == "1" ]]; then
  if [[ "${RUSTCRYPTO_STAGE_REQUIRE_REAL:-0}" != "1" || -z "${RUSTCRYPTO_STAGE_REAL_TARGETS:-}" ]]; then
    echo "release archive staging tests: RUSTCRYPTO_STAGE_SKIP_SYNTHETIC=1 requires RUSTCRYPTO_STAGE_REQUIRE_REAL=1 and non-empty RUSTCRYPTO_STAGE_REAL_TARGETS" >&2
    exit 1
  fi
fi

if [[ -n "${RUSTCRYPTO_STAGE_REAL_TARGETS:-}" ]]; then
  for requested_target in $RUSTCRYPTO_STAGE_REAL_TARGETS; do
    case "$requested_target" in
      linux-x86_64|wasm32-unknown-unknown|wasm32-wasip1|macos-arm64) ;;
      *)
        echo "release archive staging tests: unsupported target in RUSTCRYPTO_STAGE_REAL_TARGETS: $requested_target" >&2
        exit 1
        ;;
    esac
  done
fi

host_os="$(uname -s)"
host_arch="$(uname -m)"
if [[ -n "${RUSTCRYPTO_STAGE_SYNTHETIC_TARGET:-}" ]]; then
  fixture_target="$RUSTCRYPTO_STAGE_SYNTHETIC_TARGET"
else
  case "${host_os}/${host_arch}" in
    Darwin/arm64) fixture_target="macos-arm64" ;;
    *) fixture_target="linux-x86_64" ;;
  esac
fi
case "$fixture_target" in
  linux-x86_64|wasm32-unknown-unknown|wasm32-wasip1|macos-arm64) ;;
  *)
    echo "release archive staging tests: invalid RUSTCRYPTO_STAGE_SYNTHETIC_TARGET: $fixture_target" >&2
    exit 1
    ;;
esac

helper="$repo_root/ci/check_release_archive_listing.sh"
stager="$repo_root/ci/stage_rustcrypto_ffi_release.sh"
validator="$repo_root/ci/validate_rustcrypto_ffi_bundle.sh"

for tool in python3 tar; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "release archive staging tests: $tool is required" >&2
    exit 1
  fi
done

for script in "$helper" "$stager" "$validator"; do
  if [[ ! -f "$script" ]]; then
    echo "release archive staging tests: required script is missing: $script" >&2
    exit 1
  fi
done

# Prefer GNU coreutils where available, fall back to macOS shasum.  The test
# must never depend on a specific one of the two.
if command -v sha256sum >/dev/null 2>&1; then
  sha_impl="sha256sum"
else
  sha_impl="shasum"
fi

verify_sha256() {
  # <directory> <checksum-basename>
  if [[ "$sha_impl" == "sha256sum" ]]; then
    ( cd "$1" && sha256sum -c "$2" >/dev/null )
  else
    ( cd "$1" && shasum -a 256 -c "$2" >/dev/null )
  fi
}

temp_base="${TMPDIR:-/tmp}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-release-staging.XXXXXX")"

cleanup() {
  local status=$?
  rm -rf "$work_root"
  exit "$status"
}
trap cleanup EXIT

fixture_tool="$work_root/fixture_tool.py"
cat > "$fixture_tool" <<'PY'
#!/usr/bin/env python3
"""Fixture generator for ci/test_release_archive_staging.sh.

make-bundle writes a validator-clean bundle (manifest.json + .a files).
pack writes a tar.gz whose entry order/contents are controlled by mode.
tamper flips one byte so the manifest checksum no longer matches.
"""
import hashlib
import io
import json
import os
import sys
import tarfile


def make_bundle(out, target, version, count, id_len, explicit_ids=None, profile="release"):
    os.makedirs(out, exist_ok=True)
    if explicit_ids is not None:
        algorithm_ids = list(explicit_ids)
    else:
        algorithm_ids = ["alg_%04d_%s" % (index, "x" * id_len) for index in range(count)]
    all_ids = ["common"] + algorithm_ids
    bn254_required_roots = {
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
        "field_profile": [
            "rustcrypto_field_profile_canonical_len",
            "rustcrypto_field_profile_validate",
        ],
    }
    archives = {}
    owners = {}
    for index, archive_id in enumerate(all_ids):
        file_name = "librust_crypto_ffi_%s.a" % archive_id
        data = ("rustcrypto-fixture-archive:%s:%d\n" % (archive_id, index)).encode("utf-8")
        with open(os.path.join(out, file_name), "wb") as handle:
            handle.write(data)
        if profile == "bn254" and archive_id in bn254_required_roots:
            symbols = list(bn254_required_roots[archive_id])
        else:
            symbols = ["rustcrypto_%s_root" % archive_id]
        archives[archive_id] = {
            "file": file_name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "objectCount": 1,
            "symbols": symbols,
        }
        for symbol in symbols:
            owners[symbol] = archive_id
    manifest = {
        "schemaVersion": 1,
        "package": "rustcrypto-ffi",
        "packageVersion": version,
        "target": target,
        "profile": profile,
        "commonArchive": "common",
        "algorithms": algorithm_ids,
        "archives": archives,
        "symbolOwners": owners,
    }
    with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, sort_keys=True, indent=2)
        handle.write("\n")


def add_bytes(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    info.mtime = 0
    info.type = tarfile.REGTYPE
    tar.addfile(info, io.BytesIO(data))


def pack(mode, dist, out, target, argument, profile="release"):
    bundle = os.path.join(dist, target, profile)
    entries = sorted(os.listdir(bundle))
    archives = [entry for entry in entries if entry.endswith(".a")]
    manifest_name = "manifest.json" if "manifest.json" in entries else None
    prefix = target + "/" + profile + "/"

    def add_file(relative_name):
        with open(os.path.join(bundle, relative_name), "rb") as handle:
            add_bytes(tar, prefix + relative_name, handle.read())

    with tarfile.open(out, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
        if mode == "manifest-first":
            add_file(manifest_name)
            for archive in archives:
                add_file(archive)
        elif mode == "manifest-last":
            for archive in archives:
                add_file(archive)
            add_file(manifest_name)
        elif mode == "no-manifest":
            for archive in archives:
                add_file(archive)
        elif mode == "manifestx-only":
            with open(os.path.join(bundle, "manifest.json"), "rb") as handle:
                add_bytes(tar, prefix + "manifestXjson", handle.read())
        elif mode == "old-first":
            add_bytes(tar, prefix + "librust_crypto_ffi.a", b"legacy aggregate archive\n")
            add_file(manifest_name)
            for archive in archives:
                add_file(archive)
        elif mode == "target-named-legacy":
            add_file(manifest_name)
            for archive in archives:
                add_file(archive)
            add_bytes(
                tar,
                prefix + "librust_crypto_ffi-" + target + ".a",
                b"legacy target-named archive\n",
            )
        elif mode == "symlink-dir":
            info = tarfile.TarInfo(prefix.rstrip("/"))
            info.type = tarfile.SYMTYPE
            info.linkname = "/tmp/rustcrypto-escape"
            info.mtime = 0
            tar.addfile(info)
            add_file(manifest_name)
            for archive in archives:
                add_file(archive)
        elif mode == "missing-archive":
            for archive in archives:
                if archive != argument:
                    add_file(archive)
            add_file(manifest_name)
        elif mode == "extra":
            add_file(manifest_name)
            for archive in archives:
                add_file(archive)
            add_bytes(tar, prefix + "extra.txt", b"unexpected entry\n")
        elif mode == "duplicate":
            add_file(manifest_name)
            for archive in archives:
                add_file(archive)
            # Same member twice: the listing checker must reject duplicates.
            add_file(archives[0])
        else:
            raise SystemExit("unknown pack mode: %s" % mode)


def tamper(path):
    with open(path, "r+b") as handle:
        handle.seek(-1, os.SEEK_END)
        original = handle.read(1)
        handle.seek(-1, os.SEEK_END)
        handle.write(bytes([original[0] ^ 0xFF]))


def main():
    command = sys.argv[1]
    if command == "make-bundle":
        id_len = int(sys.argv[6]) if len(sys.argv) > 6 else 24
        make_bundle(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), id_len)
    elif command == "make-policy-bundle":
        explicit_ids = [item for item in sys.argv[5].split(",") if item]
        profile = sys.argv[6] if len(sys.argv) > 6 else "release"
        make_bundle(
            sys.argv[2], sys.argv[3], sys.argv[4], len(explicit_ids), 0,
            explicit_ids=explicit_ids, profile=profile,
        )
    elif command == "pack":
        argument = sys.argv[6] if len(sys.argv) > 6 else ""
        profile = sys.argv[7] if len(sys.argv) > 7 else "release"
        pack(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], argument, profile)
    elif command == "tamper":
        tamper(sys.argv[2])
    else:
        raise SystemExit("unknown command: %s" % command)


if __name__ == "__main__":
    main()
PY

fixture_version="9.9.9"

new_small_bundle() {
  # <dist-dir>
  python3 "$fixture_tool" make-bundle "$1/$fixture_target/release" \
    "$fixture_target" "$fixture_version" 3
}

pack_tar() {
  # <dist-dir> <tarball> <target> [profile]: plain GNU/BSD tar.
  local profile="${4:-release}"
  tar -C "$1" -czf "$2" "$3/$profile"
}

pass_case() {
  echo "PASS: $1"
}

fail_case() {
  echo "FAIL: $1: $2" >&2
  exit 1
}

assert_helper_succeeds() {
  local case_name="$1"
  shift
  local stderr_file="$work_root/$case_name.stderr"
  if ! bash "$helper" "$@" >/dev/null 2>"$stderr_file"; then
    echo "FAIL: $case_name: helper unexpectedly failed" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
}

assert_helper_fails() {
  local case_name="$1"
  local pattern="$2"
  shift 2
  local stderr_file="$work_root/$case_name.stderr"
  if bash "$helper" "$@" >/dev/null 2>"$stderr_file"; then
    fail_case "$case_name" "helper unexpectedly succeeded"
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
  local stderr_file="$work_root/$case_name.stderr"
  if "$@" >/dev/null 2>"$stderr_file"; then
    echo "FAIL: $case_name: command unexpectedly succeeded: $*" >&2
    exit 1
  fi
}

verify_staged_artifact() {
  # <case-name> <dist-dir> <target> <version> [profile] [asset-kind] [policy]
  local case_name="$1"
  local dist="$2"
  local target="$3"
  local version="$4"
  local profile="${5:-release}"
  local asset_kind="${6:-}"
  local policy="${7:-any}"
  local basename
  if [[ -n "$asset_kind" ]]; then
    basename="rustcrypto-ffi-${asset_kind}-v$version-$target.tar.gz"
  else
    basename="rustcrypto-ffi-v$version-$target.tar.gz"
  fi
  local tarball="$dist/$basename"

  if [[ ! -f "$tarball" ]]; then
    fail_case "$case_name" "missing staged tarball $basename"
  fi
  if [[ ! -f "$tarball.sha256" ]]; then
    fail_case "$case_name" "missing staged checksum $basename.sha256"
  fi
  if ! verify_sha256 "$dist" "$basename.sha256"; then
    fail_case "$case_name" "checksum verification failed for $basename"
  fi

  local extract="$work_root/$case_name-extract"
  rm -rf "$extract"
  mkdir -p "$extract"
  if ! tar -xzf "$tarball" -C "$extract"; then
    fail_case "$case_name" "failed to extract $basename"
  fi
  local stderr_file="$work_root/$case_name-validator.stderr"
  if ! bash "$validator" "$extract/$target/$profile" "$target" "$version" "$profile" \
    "$policy" >/dev/null 2>"$stderr_file"; then
    echo "FAIL: $case_name: validator rejected the extracted bundle" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
}

# ---------------------------------------------------------------------------
# Case 1: manifest near the head, followed by a listing well beyond 64 KiB.
#
# This recreates the old `tar | grep -q` failure shape: grep -q can stop after
# the first (early) match, leaving tar with a broken stdout pipe.  The new
# helper must list the tarball once and still accept it, and the staging script
# must publish both artifacts.
# ---------------------------------------------------------------------------
prepare_big_fixture() {
  big_dist="$work_root/big/dist"
  # 1100 algorithm archives with ~75-byte paths => ~82 KiB of listing.
  # This size is only for listing-handling regression coverage, not permission
  # for extra entries in real release bundles.
  python3 "$fixture_tool" make-bundle "$big_dist/$fixture_target/release" \
    "$fixture_target" "$fixture_version" 1100
}

case_manifest_first_many_entries() {
  local case_name="manifest-first-many-entries"
  local tarball="$work_root/$case_name.tar.gz"
  local bundle="$big_dist/$fixture_target/release"

  python3 "$fixture_tool" pack manifest-first "$big_dist" "$tarball" "$fixture_target"

  local listing_bytes
  listing_bytes="$(tar -tzf "$tarball" | wc -c | tr -d ' ')"
  if [[ "$listing_bytes" -le 65536 ]]; then
    fail_case "$case_name" "listing is only ${listing_bytes} bytes; need > 64 KiB"
  fi

  assert_helper_succeeds "$case_name" \
    "$tarball" "$fixture_target" "$bundle" "$fixture_version" release

  local stderr_file="$work_root/$case_name-stage.stderr"
  if ! bash "$stager" "$big_dist" "$fixture_target" "$fixture_version" \
    >/dev/null 2>"$stderr_file"; then
    echo "FAIL: $case_name: staging unexpectedly failed" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
  verify_staged_artifact "$case_name" "$big_dist" "$fixture_target" "$fixture_version"
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 2: manifest is the last tarball entry.
# ---------------------------------------------------------------------------
case_manifest_last() {
  local case_name="manifest-last"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local tarball="$work_root/$case_name.tar.gz"

  python3 "$fixture_tool" pack manifest-last "$dist" "$tarball" "$fixture_target"
  assert_helper_succeeds "$case_name" \
    "$tarball" "$fixture_target" "$dist/$fixture_target/release" "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 3: no manifest.json in the tarball (a valid bundle-dir is supplied as
# the expected reference).
# ---------------------------------------------------------------------------
case_missing_manifest() {
  local case_name="missing-manifest"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local tarball="$work_root/$case_name.tar.gz"

  python3 "$fixture_tool" pack no-manifest "$dist" "$tarball" "$fixture_target"
  assert_helper_fails "$case_name" "missing" \
    "$tarball" "$fixture_target" "$dist/$fixture_target/release" "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 4: the old aggregate archive sits near the head with a large tail.
# The old `if tar | grep -q` form could make this fail-open; the helper must
# report the forbidden archive explicitly.
# ---------------------------------------------------------------------------
case_old_aggregate_archive() {
  local case_name="old-aggregate-archive"
  local tarball="$work_root/$case_name.tar.gz"
  local bundle="$big_dist/$fixture_target/release"

  python3 "$fixture_tool" pack old-first "$big_dist" "$tarball" "$fixture_target"
  assert_helper_fails "$case_name" "old aggregate archive" \
    "$tarball" "$fixture_target" "$bundle" "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 5: only a lookalike name (manifestXjson) is present.  Exact matching is
# required, so the "." in manifest.json must not act as a wildcard.
# ---------------------------------------------------------------------------
case_lookalike_manifest_name() {
  local case_name="lookalike-manifest-name"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local tarball="$work_root/$case_name.tar.gz"

  python3 "$fixture_tool" pack manifestx-only "$dist" "$tarball" "$fixture_target"
  assert_helper_fails "$case_name" "missing|listing error" \
    "$tarball" "$fixture_target" "$dist/$fixture_target/release" "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 6: truncated / corrupt gzip.  Even if some names are printable before
# the error, the listing must be treated as a hard inspection failure.
# ---------------------------------------------------------------------------
case_truncated_tarball() {
  local case_name="truncated-tarball"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local good_tarball="$work_root/$case_name-good.tar.gz"
  local corrupt_tarball="$work_root/$case_name-corrupt.tar.gz"

  pack_tar "$dist" "$good_tarball" "$fixture_target"
  head -c 400 "$good_tarball" > "$corrupt_tarball"
  assert_helper_fails "$case_name" "tarball listing failed" \
    "$corrupt_tarball" "$fixture_target" "$dist/$fixture_target/release" \
    "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 7: grep itself fails while checking the legacy archive.  A grep error
# must be fail-closed, never "archive absent".
# ---------------------------------------------------------------------------
case_grep_inspection_failure() {
  local case_name="grep-inspection-failure"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local tarball="$work_root/$case_name.tar.gz"
  pack_tar "$dist" "$tarball" "$fixture_target"

  local real_grep mock_dir stderr_file
  real_grep="$(command -v grep)"
  mock_dir="$work_root/$case_name-mock"
  mkdir -p "$mock_dir"
  cat > "$mock_dir/grep" <<EOF
#!/usr/bin/env bash
for argument in "\$@"; do
  case "\$argument" in
    *librust_crypto_ffi.a*) exit 2 ;;
  esac
done
exec "$real_grep" "\$@"
EOF
  chmod +x "$mock_dir/grep"

  stderr_file="$work_root/$case_name.stderr"
  if (
    PATH="$mock_dir:$PATH"
    bash "$helper" "$tarball" "$fixture_target" \
      "$dist/$fixture_target/release" "$fixture_version" release
  ) >/dev/null 2>"$stderr_file"; then
    fail_case "$case_name" "helper unexpectedly succeeded with a failing grep"
  fi
  if ! grep -Fq "legacy archive listing check failed" "$stderr_file"; then
    echo "FAIL: $case_name: stderr lacked the legacy grep failure" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 7b: grep fails while inspecting the manifest entry itself.  A grep error
# must be reported as an inspection failure, not as "manifest is missing".
# ---------------------------------------------------------------------------
case_manifest_grep_failure() {
  local case_name="manifest-grep-failure"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local tarball="$work_root/$case_name.tar.gz"
  pack_tar "$dist" "$tarball" "$fixture_target"

  local real_grep mock_dir stderr_file
  real_grep="$(command -v grep)"
  mock_dir="$work_root/$case_name-mock"
  mkdir -p "$mock_dir"
  cat > "$mock_dir/grep" <<EOF
#!/usr/bin/env bash
for argument in "\$@"; do
  case "\$argument" in
    *manifest.json*) exit 2 ;;
  esac
done
exec "$real_grep" "\$@"
EOF
  chmod +x "$mock_dir/grep"

  stderr_file="$work_root/$case_name.stderr"
  if (
    PATH="$mock_dir:$PATH"
    bash "$helper" "$tarball" "$fixture_target" \
      "$dist/$fixture_target/release" "$fixture_version" release
  ) >/dev/null 2>"$stderr_file"; then
    fail_case "$case_name" "helper unexpectedly succeeded with a failing grep"
  fi
  if ! grep -Fq "manifest listing check failed" "$stderr_file"; then
    echo "FAIL: $case_name: stderr lacked the manifest grep failure" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 7c: an old target-named aggregate archive is also forbidden, not just
# the plain librust_crypto_ffi.a name.
# ---------------------------------------------------------------------------
case_target_named_legacy_archive() {
  local case_name="target-named-legacy-archive"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local tarball="$work_root/$case_name.tar.gz"

  python3 "$fixture_tool" pack target-named-legacy \
    "$dist" "$tarball" "$fixture_target"
  assert_helper_fails "$case_name" "legacy target-named archive" \
    "$tarball" "$fixture_target" "$dist/$fixture_target/release" \
    "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 7d: a symlink directory must be rejected from tar metadata before any
# extraction, so later members cannot be written outside the private directory.
# ---------------------------------------------------------------------------
case_symlink_member_rejected() {
  local case_name="symlink-member-rejected"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local tarball="$work_root/$case_name.tar.gz"

  python3 "$fixture_tool" pack symlink-dir \
    "$dist" "$tarball" "$fixture_target"
  assert_helper_fails "$case_name" "non-regular tar member" \
    "$tarball" "$fixture_target" "$dist/$fixture_target/release" \
    "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 8: the tarball omits an archive the manifest declares.
# ---------------------------------------------------------------------------
case_missing_declared_archive() {
  local case_name="missing-declared-archive"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local bundle="$dist/$fixture_target/release"
  local archive_name
  archive_name="$(cd "$bundle" && ls *.a | head -n 1)"
  if [[ -z "$archive_name" ]]; then
    fail_case "$case_name" "fixture has no .a archive"
  fi
  local tarball="$work_root/$case_name.tar.gz"
  python3 "$fixture_tool" pack missing-archive "$dist" "$tarball" "$fixture_target" "$archive_name"
  assert_helper_fails "$case_name" "" \
    "$tarball" "$fixture_target" "$bundle" "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 9: one archive byte changes, so the extracted validator sees a checksum
# mismatch against the untouched bundle-dir.
# ---------------------------------------------------------------------------
case_checksum_mismatch() {
  local case_name="checksum-mismatch"
  local source_dist="$work_root/$case_name-source/dist"
  new_small_bundle "$source_dist"
  local bundle="$source_dist/$fixture_target/release"
  local archive_name
  archive_name="$(cd "$bundle" && ls *.a | head -n 1)"

  local tampered_dist="$work_root/$case_name/dist"
  mkdir -p "$tampered_dist"
  cp -R "$source_dist/$fixture_target" "$tampered_dist/$fixture_target"
  python3 "$fixture_tool" tamper "$tampered_dist/$fixture_target/release/$archive_name"

  local tarball="$work_root/$case_name.tar.gz"
  pack_tar "$tampered_dist" "$tarball" "$fixture_target"
  assert_helper_fails "$case_name" "" \
    "$tarball" "$fixture_target" "$bundle" "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 10: an extra file that the manifest does not declare.
# ---------------------------------------------------------------------------
case_extra_entry() {
  local case_name="extra-entry"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local tarball="$work_root/$case_name.tar.gz"

  python3 "$fixture_tool" pack extra "$dist" "$tarball" "$fixture_target"
  assert_helper_fails "$case_name" "unexpected entry" \
    "$tarball" "$fixture_target" "$dist/$fixture_target/release" "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 11: the same member appears twice in the tar.
# ---------------------------------------------------------------------------
case_duplicate_entry() {
  local case_name="duplicate-entry"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  local tarball="$work_root/$case_name.tar.gz"

  python3 "$fixture_tool" pack duplicate "$dist" "$tarball" "$fixture_target"
  assert_helper_fails "$case_name" "duplicate" \
    "$tarball" "$fixture_target" "$dist/$fixture_target/release" "$fixture_version" release
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 12: checksum generation fails.  No final tarball or .sha256 may remain.
# ---------------------------------------------------------------------------
case_checksum_generation_failure() {
  local case_name="checksum-generation-failure"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"

  local mock_dir="$work_root/$case_name-mock"
  mkdir -p "$mock_dir"
  cat > "$mock_dir/sha256sum" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
  cat > "$mock_dir/shasum" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
  chmod +x "$mock_dir/sha256sum" "$mock_dir/shasum"

  local stderr_file="$work_root/$case_name.stderr"
  if (
    PATH="$mock_dir:$PATH"
    bash "$stager" "$dist" "$fixture_target" "$fixture_version"
  ) >/dev/null 2>"$stderr_file"; then
    fail_case "$case_name" "staging unexpectedly succeeded without a checksum tool"
  fi

  local basename="rustcrypto-ffi-v$fixture_version-$fixture_target.tar.gz"
  if [[ -e "$dist/$basename" || -e "$dist/$basename.sha256" ]]; then
    fail_case "$case_name" "incomplete final output was left behind"
  fi
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 13: stale outputs from an earlier run must be invalidated even when the
# input bundle is invalid (manifest missing).
# ---------------------------------------------------------------------------
case_stale_outputs_removed() {
  local case_name="stale-outputs-removed"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"
  rm -f "$dist/$fixture_target/release/manifest.json"

  local basename="rustcrypto-ffi-v$fixture_version-$fixture_target.tar.gz"
  printf 'stale tarball\n' > "$dist/$basename"
  printf 'stale checksum\n' > "$dist/$basename.sha256"

  assert_cmd_fails "$case_name" bash "$stager" "$dist" "$fixture_target" "$fixture_version"

  if [[ -e "$dist/$basename" || -e "$dist/$basename.sha256" ]]; then
    fail_case "$case_name" "stale final output survived a failed staging run"
  fi
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 14: normal staging, checksum verification, extraction and validator.
# ---------------------------------------------------------------------------
case_successful_staging() {
  local case_name="successful-staging"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"

  local stderr_file="$work_root/$case_name.stderr"
  if ! bash "$stager" "$dist" "$fixture_target" "$fixture_version" \
    >/dev/null 2>"$stderr_file"; then
    echo "FAIL: $case_name: staging failed" >&2
    cat "$stderr_file" >&2
    exit 1
  fi
  verify_staged_artifact "$case_name" "$dist" "$fixture_target" "$fixture_version"
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 15: smoke-test real bundles when they are available.
# ---------------------------------------------------------------------------
case_real_bundle_smoke() {
  local case_name="real-bundle-smoke"
  local dist_root="${RUSTCRYPTO_STAGE_REAL_DIST_ROOT:-$repo_root/rustcrypto-ffi/dist}"
  local require_real="${RUSTCRYPTO_STAGE_REQUIRE_REAL:-0}"
  local requested_targets="${RUSTCRYPTO_STAGE_REAL_TARGETS:-}"
  local targets=""
  local target

  if [[ -n "$requested_targets" ]]; then
    targets="$requested_targets"
    for target in $targets; do
      if [[ ! -f "$dist_root/$target/$real_profile/manifest.json" ]]; then
        if [[ "$require_real" == "1" ]]; then
          fail_case "$case_name" "required real bundle is missing: $target/$real_profile"
        fi
        echo "real bundle smoke: skipping $target (no $real_profile manifest)" >&2
      fi
    done
  else
    for target in linux-x86_64 wasm32-unknown-unknown wasm32-wasip1 macos-arm64; do
      if [[ -f "$dist_root/$target/$real_profile/manifest.json" ]]; then
        targets="$targets $target"
      fi
    done
  fi

  local release_version
  release_version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
    "$repo_root/rustcrypto.nimble" | head -n 1)"
  if [[ -z "$release_version" ]]; then
    fail_case "$case_name" "could not read version from rustcrypto.nimble"
  fi

  local ran=0
  local staged_targets=""
  local real_asset_kind=""
  if [[ "$stage_policy" == "bn254" || "$real_profile" == "bn254" ]]; then
    real_asset_kind="bn254"
  elif [[ "$stage_policy" == "lean" || "$stage_policy" == "zakura" ]]; then
    real_asset_kind="$stage_policy"
  fi
  for target in $targets; do
    if [[ ! -f "$dist_root/$target/$real_profile/manifest.json" ]]; then
      continue
    fi
    local tdist="$work_root/$case_name-$target/dist"
    mkdir -p "$tdist/$target"
    if ! cp -R "$dist_root/$target/$real_profile" "$tdist/$target/$real_profile"; then
      fail_case "$case_name" "could not copy real bundle for $target/$real_profile"
    fi

    local stderr_file="$work_root/$case_name-$target.stderr"
    if ! bash "$stager" "$tdist" "$target" "$release_version" "$stage_policy" \
      >/dev/null 2>"$stderr_file"; then
      echo "FAIL: $case_name: staging failed for $target" >&2
      cat "$stderr_file" >&2
      exit 1
    fi
    verify_staged_artifact "$case_name-$target" "$tdist" "$target" \
      "$release_version" "$real_profile" "$real_asset_kind" "$stage_policy"
    ran=$((ran + 1))
    staged_targets="$staged_targets $target"
    echo "staging real: target=$target profile=$real_profile version=$release_version policy=$stage_policy result=staged"
  done

  if [[ "$require_real" == "1" && "$ran" -eq 0 ]]; then
    fail_case "$case_name" "no real release bundles were staged"
  fi
  if [[ "$ran" -eq 0 ]]; then
    echo "real bundle smoke: no real release bundles under $dist_root; skipping" >&2
    pass_case "$case_name (skipped: no real bundles)"
  else
    echo "staging summary: synthetic=$synthetic_state real_staged=$ran real_targets=$staged_targets"
    pass_case "$case_name"
  fi
}

# ---------------------------------------------------------------------------
# Case 15b: distribution policy checks (standard + independent bn254).
# ---------------------------------------------------------------------------
case_policy_staging() {
  local case_name="policy-staging"

  local standard_dist="$work_root/$case_name-standard/dist"
  python3 "$fixture_tool" make-policy-bundle \
    "$standard_dist/$fixture_target/release" "$fixture_target" "$fixture_version" \
    "sha256,field_profile"
  local standard_tar="$work_root/$case_name-standard.tar.gz"
  pack_tar "$standard_dist" "$standard_tar" "$fixture_target"
  assert_helper_succeeds "$case_name-standard" \
    "$standard_tar" "$fixture_target" "$standard_dist/$fixture_target/release" \
    "$fixture_version" release standard
  local standard_stderr="$work_root/$case_name-standard-stage.stderr"
  if ! bash "$stager" "$standard_dist" "$fixture_target" "$fixture_version" standard \
    >/dev/null 2>"$standard_stderr"; then
    echo "FAIL: $case_name: standard staging unexpectedly failed" >&2
    cat "$standard_stderr" >&2
    exit 1
  fi
  verify_staged_artifact "$case_name-standard" "$standard_dist" \
    "$fixture_target" "$fixture_version" release "" standard

  local bn254_dist="$work_root/$case_name-bn254/dist"
  python3 "$fixture_tool" make-policy-bundle \
    "$bn254_dist/$fixture_target/bn254" "$fixture_target" "$fixture_version" \
    "bn254,bn254_field,field_profile" bn254
  local bn254_tar="$work_root/$case_name-bn254.tar.gz"
  pack_tar "$bn254_dist" "$bn254_tar" "$fixture_target" bn254
  assert_helper_succeeds "$case_name-bn254" \
    "$bn254_tar" "$fixture_target" "$bn254_dist/$fixture_target/bn254" \
    "$fixture_version" bn254 bn254
  local bn254_stderr="$work_root/$case_name-bn254-stage.stderr"
  if ! bash "$stager" "$bn254_dist" "$fixture_target" "$fixture_version" bn254 \
    >/dev/null 2>"$bn254_stderr"; then
    echo "FAIL: $case_name: bn254 staging unexpectedly failed" >&2
    cat "$bn254_stderr" >&2
    exit 1
  fi
  verify_staged_artifact "$case_name-bn254" "$bn254_dist" \
    "$fixture_target" "$fixture_version" bn254 bn254 bn254

  local base_ids
  base_ids="$(python3 - "$repo_root/rustcrypto-ffi/tools/archives.json" <<'PY'
import json
import sys
config = json.load(open(sys.argv[1], encoding="utf-8"))
ids = [item["id"] for item in config["algorithms"] if not item.get("optional", False)]
print(",".join(ids))
PY
)"
  local zakura_ids="$base_ids,zakura"
  local zakura_dist="$work_root/$case_name-zakura/dist"
  python3 "$fixture_tool" make-policy-bundle \
    "$zakura_dist/$fixture_target/release" "$fixture_target" "$fixture_version" \
    "$zakura_ids"
  local zakura_tar="$work_root/$case_name-zakura.tar.gz"
  pack_tar "$zakura_dist" "$zakura_tar" "$fixture_target"
  assert_helper_succeeds "$case_name-zakura-exact-inventory" \
    "$zakura_tar" "$fixture_target" "$zakura_dist/$fixture_target/release" \
    "$fixture_version" release zakura

  if [[ "$fixture_target" == linux-x86_64 ]]; then
    local lean_ids="$base_ids,lean_sphincs,lean_xmss,lean_vm"
    local lean_dist="$work_root/$case_name-lean/dist"
    python3 "$fixture_tool" make-policy-bundle \
      "$lean_dist/$fixture_target/release" "$fixture_target" "$fixture_version" \
      "$lean_ids"
    local lean_tar="$work_root/$case_name-lean.tar.gz"
    pack_tar "$lean_dist" "$lean_tar" "$fixture_target"
    assert_helper_succeeds "$case_name-lean-exact-inventory" \
      "$lean_tar" "$fixture_target" "$lean_dist/$fixture_target/release" \
      "$fixture_version" release lean
    local lean_missing="$work_root/$case_name-lean-missing/dist"
    python3 "$fixture_tool" make-policy-bundle \
      "$lean_missing/$fixture_target/release" "$fixture_target" "$fixture_version" \
      "$base_ids,lean_sphincs,lean_xmss"
    local lean_missing_tar="$work_root/$case_name-lean-missing.tar.gz"
    pack_tar "$lean_missing" "$lean_missing_tar" "$fixture_target"
    assert_helper_fails "$case_name-lean-missing-product-archive" "missing product archives|exact archive inventory" \
      "$lean_missing_tar" "$fixture_target" "$lean_missing/$fixture_target/release" \
      "$fixture_version" release lean
  fi

  local zakura_extra="$work_root/$case_name-zakura-extra/dist"
  python3 "$fixture_tool" make-policy-bundle \
    "$zakura_extra/$fixture_target/release" "$fixture_target" "$fixture_version" \
    "$base_ids,zakura,lean_sphincs"
  local zakura_extra_tar="$work_root/$case_name-zakura-extra.tar.gz"
  pack_tar "$zakura_extra" "$zakura_extra_tar" "$fixture_target"
  assert_helper_fails "$case_name-zakura-rejects-lean-archive" "forbids lean PQ archives|exact archive inventory" \
    "$zakura_extra_tar" "$fixture_target" "$zakura_extra/$fixture_target/release" \
    "$fixture_version" release zakura

  # A standard-layout bundle carrying BN254/retired archives must be rejected.
  local polluted_dist="$work_root/$case_name-polluted/dist"
  python3 "$fixture_tool" make-policy-bundle \
    "$polluted_dist/$fixture_target/release" "$fixture_target" "$fixture_version" \
    "bn254,bn254_field,poseidon,poseidon2,groth16,groth16_prover,plonk_bn254,halo2_kzg,halo2_ipa"
  local polluted_tar="$work_root/$case_name-polluted.tar.gz"
  pack_tar "$polluted_dist" "$polluted_tar" "$fixture_target"
  assert_helper_fails "$case_name-standard-rejects-bn254" "standard policy" \
    "$polluted_tar" "$fixture_target" "$polluted_dist/$fixture_target/release" \
    "$fixture_version" release standard

  # bn254 policy requires exactly the four archive IDs.
  local missing_dist="$work_root/$case_name-bn254-missing/dist"
  python3 "$fixture_tool" make-policy-bundle \
    "$missing_dist/$fixture_target/bn254" "$fixture_target" "$fixture_version" \
    "bn254,bn254_field" bn254
  local missing_tar="$work_root/$case_name-bn254-missing.tar.gz"
  pack_tar "$missing_dist" "$missing_tar" "$fixture_target" bn254
  assert_helper_fails "$case_name-bn254-missing-field-profile" \
    "bn254 policy requires" \
    "$missing_tar" "$fixture_target" "$missing_dist/$fixture_target/bn254" \
    "$fixture_version" bn254 bn254

  local extra_dist="$work_root/$case_name-bn254-extra/dist"
  python3 "$fixture_tool" make-policy-bundle \
    "$extra_dist/$fixture_target/bn254" "$fixture_target" "$fixture_version" \
    "bn254,bn254_field,field_profile,poseidon" bn254
  local extra_tar="$work_root/$case_name-bn254-extra.tar.gz"
  pack_tar "$extra_dist" "$extra_tar" "$fixture_target" bn254
  assert_helper_fails "$case_name-bn254-extra-retired" "bn254 policy forbids" \
    "$extra_tar" "$fixture_target" "$extra_dist/$fixture_target/bn254" \
    "$fixture_version" bn254 bn254
  assert_helper_fails "$case_name-bn254-rejects-standard-layout" \
    "missing|bn254 policy" \
    "$standard_tar" "$fixture_target" "$standard_dist/$fixture_target/release" \
    "$fixture_version" release bn254
  assert_helper_fails "$case_name-standard-rejects-bn254-layout" \
    "missing|bn254 policy|standard policy" \
    "$bn254_tar" "$fixture_target" "$bn254_dist/$fixture_target/bn254" \
    "$fixture_version" bn254 standard

  # Retired policy names and asset/profile labels are rejected.
  assert_cmd_fails "$case_name-retired-policy-legacy" \
    bash "$stager" "$bn254_dist" "$fixture_target" "$fixture_version" legacy
  assert_cmd_fails "$case_name-retired-policy-field-only" \
    bash "$stager" "$bn254_dist" "$fixture_target" "$fixture_version" field-only
  assert_cmd_fails "$case_name-retired-policy-helper-legacy" \
    bash "$helper" "$bn254_tar" "$fixture_target" \
    "$bn254_dist/$fixture_target/bn254" "$fixture_version" bn254 legacy
  assert_cmd_fails "$case_name-retired-profile-legacy" \
    env RUSTCRYPTO_RELEASE_PROFILE=legacy \
    bash "$stager" "$standard_dist" "$fixture_target" "$fixture_version" standard
  assert_cmd_fails "$case_name-retired-asset-kind" \
    env RUSTCRYPTO_RELEASE_ASSET_KIND=bn254-legacy \
    bash "$stager" "$bn254_dist" "$fixture_target" "$fixture_version" bn254
  assert_cmd_fails "$case_name-retired-bn254-asset-kind" \
    env RUSTCRYPTO_RELEASE_ASSET_KIND=bn254-field-only \
    bash "$stager" "$bn254_dist" "$fixture_target" "$fixture_version" bn254
  pass_case "$case_name"
}

# ---------------------------------------------------------------------------
# Case 16: invalid arguments must be rejected before any staging work.
# ---------------------------------------------------------------------------
case_invalid_arguments() {
  local case_name="invalid-arguments"
  local dist="$work_root/$case_name/dist"
  new_small_bundle "$dist"

  assert_cmd_fails "invalid-stage-noargs" bash "$stager"
  assert_cmd_fails "invalid-stage-twoargs" bash "$stager" "$dist" "$fixture_target"
  assert_cmd_fails "invalid-stage-target" \
    bash "$stager" "$dist" "not-a-target" "$fixture_version"
  assert_cmd_fails "invalid-stage-version-dotdot" \
    bash "$stager" "$dist" "$fixture_target" "../x"
  assert_cmd_fails "invalid-stage-version-dash" \
    bash "$stager" "$dist" "$fixture_target" "-x"
  assert_cmd_fails "invalid-stage-version-space" \
    bash "$stager" "$dist" "$fixture_target" "bad version"
  assert_cmd_fails "invalid-helper-noargs" bash "$helper"
  pass_case "$case_name"
}

if [[ "$skip_synthetic" == "1" ]]; then
  synthetic_state="skipped"
  echo "staging regression: synthetic=skipped reason=RUSTCRYPTO_STAGE_SKIP_SYNTHETIC=1 real_targets=${RUSTCRYPTO_STAGE_REAL_TARGETS} real_profile=$real_profile"
else
  synthetic_state="executed"
  echo "staging regression: synthetic=executed target=$fixture_target real_targets=${RUSTCRYPTO_STAGE_REAL_TARGETS:-auto} real_profile=$real_profile"
  prepare_big_fixture
  case_manifest_first_many_entries
  case_manifest_last
  case_missing_manifest
  case_old_aggregate_archive
  case_lookalike_manifest_name
  case_truncated_tarball
  case_grep_inspection_failure
  case_manifest_grep_failure
  case_target_named_legacy_archive
  case_symlink_member_rejected
  case_missing_declared_archive
  case_checksum_mismatch
  case_extra_entry
  case_duplicate_entry
  case_checksum_generation_failure
  case_stale_outputs_removed
  case_successful_staging
  case_policy_staging
fi
case_real_bundle_smoke
if [[ "$skip_synthetic" != "1" ]]; then
  case_invalid_arguments
fi

echo "release archive staging tests passed (synthetic=$synthetic_state)"
