#!/usr/bin/env bash
# Out-of-tree consumer test using an immutable Git dependency (Branch 107 / F4).
#
# Usage: ci/test_plonky3_external_git_consumer.sh <full-commit-sha> [output-dir]
#
# Environment:
#   PLONKY3_GIT_URL   default https://github.com/dumblepy/nim-rustcrypto.git
#
# The script copies only the consumer-owned fresh AIR sources/tests/Nim adapter
# from examples/plonky3-fresh-consumer. It never copies, patches, vendors, or
# includes rustcrypto-ffi/src. The consumer manifest points at the public Git
# repository and the exact commit SHA, generates a lockfile once, then runs all
# builds with --locked. A second, separate target directory runs --offline.
#
# A local uncommitted branch is NOT a valid input for this gate. Use
# ci/test_plonky3_fresh_air_consumer.sh / ci/test_plonky3_fresh_consumer_web.sh
# for the path-based development loop. This script fails closed when the SHA is
# not publicly reachable.
#
# The generated consumer requires rustcrypto-ffi >= 0.3.0 (override with
# PLONKY3_RUSTCRYPTO_MIN_VERSION) and reads the exact p3-* version from the
# manifest at the target SHA (falling back to the working tree), so releasing a
# newer 0.3.x does not require editing this gate.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
git_url="${PLONKY3_GIT_URL:-https://github.com/dumblepy/nim-rustcrypto.git}"
source_crate="$repo_root/examples/plonky3-fresh-consumer"
library_src="$repo_root/rustcrypto-ffi/src"
crate_manifest="$repo_root/rustcrypto-ffi/Cargo.toml"
nimble_manifest="$repo_root/rustcrypto.nimble"
# Minimum rustcrypto-ffi release accepted by the generated consumer manifest.
rustcrypto_min_version="${PLONKY3_RUSTCRYPTO_MIN_VERSION:-0.3.0}"

usage() {
  echo "usage: $0 <full-commit-sha> [output-dir]" >&2
  echo "env: PLONKY3_GIT_URL=<git-url> (default $git_url)" >&2
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
  usage
  exit 2
fi

sha="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
if [[ ! "$sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo "full 40-hex commit SHA required, got: $1" >&2
  exit 2
fi

if [[ $# -eq 2 ]]; then
  out_dir="$2"
else
  out_dir="$(mktemp -d "${TMPDIR:-/tmp}/plonky3-git-consumer.XXXXXX")"
fi
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd -P)"
consumer_dir="$out_dir/consumer"
report="$out_dir/git-consumer-report.txt"
log_file="$out_dir/git-consumer.log"
: > "$report"

fail() {
  echo "external Git consumer FAILED: $*" | tee -a "$report" >&2
  exit 1
}
note() {
  echo "$*" | tee -a "$report"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool not found: $1"
}

hash_tree() {
  find "$1" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum |
    awk '{print $1}'
}

for tool in bash cargo python3 sha256sum; do
  require_tool "$tool"
done
[[ -f "$source_crate/Cargo.toml" ]] || fail "missing fresh consumer crate: $source_crate"
[[ -f "$source_crate/src/lib.rs" ]] || fail "missing fresh consumer source"
[[ -f "$source_crate/src/ffi.rs" ]] || fail "missing fresh consumer C ABI"
[[ -f "$crate_manifest" ]] || fail "missing crate manifest: $crate_manifest"
[[ -f "$nimble_manifest" ]] || fail "missing Nimble package manifest: $nimble_manifest"

case "$out_dir" in
  "$repo_root" | "$repo_root"/*)
    fail "output-dir must be outside the repository ($repo_root): $out_dir"
    ;;
esac

# The Git dependency resolves the manifest at the target SHA. Prefer that tree
# so a published older SHA is audited against its own versions; fall back to the
# working tree when the commit is not available locally.
version_source="working tree ($crate_manifest)"
crate_manifest_for_audit="$crate_manifest"
if git -C "$repo_root" cat-file -e "$sha:rustcrypto-ffi/Cargo.toml" 2>/dev/null; then
  git -C "$repo_root" show "$sha:rustcrypto-ffi/Cargo.toml" \
    >"$out_dir/cargo-manifest-at-sha.toml" \
    || fail "cannot read rustcrypto-ffi/Cargo.toml at $sha"
  crate_manifest_for_audit="$out_dir/cargo-manifest-at-sha.toml"
  version_source="commit $sha"
fi

expected_p3_version="$(python3 - "$crate_manifest_for_audit" <<'PY'
import sys
import tomllib

manifest = tomllib.load(open(sys.argv[1], "rb"))
dep = manifest.get("dependencies", {}).get("p3-air", {})
p3_version = dep.get("version", "") if isinstance(dep, dict) else dep
p3_version = str(p3_version).strip().lstrip("=^~ ")
if not p3_version:
    raise SystemExit("missing p3-air dependency version")
print(p3_version)
PY
)" || fail "cannot read p3-air version from $crate_manifest_for_audit"
[[ -n "$expected_p3_version" ]] \
  || fail "empty p3-air version in $crate_manifest_for_audit"

# Nim resolves its bundle cache from the local package version, not from the
# Cargo manifest of the Git dependency.
nim_version="$(python3 - "$nimble_manifest" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
if match is None:
    raise SystemExit("missing version")
print(match.group(1))
PY
)" || fail "cannot read version from $nimble_manifest"
[[ -n "$nim_version" ]] || fail "empty version in $nimble_manifest"

library_hash_before="$(hash_tree "$library_src")"
note "plonky3 external Git consumer"
note "repo=$repo_root"
note "out=$out_dir"
note "git_url=$git_url"
note "sha=$sha"
note "rustcrypto_min_version=$rustcrypto_min_version"
note "p3_version=$expected_p3_version (from $version_source)"
note "nim_cache_version=$nim_version"
note "library_src_sha256_before=$library_hash_before"

mkdir -p "$consumer_dir"
cp -a "$source_crate/src" "$consumer_dir/src"
cp -a "$source_crate/tests" "$consumer_dir/tests"
if [[ -d "$source_crate/nim" ]]; then
  cp -a "$source_crate/nim" "$consumer_dir/nim"
fi
if [[ -f "$source_crate/examples/fixtures.rs" ]]; then
  mkdir -p "$consumer_dir/examples"
  cp -a "$source_crate/examples/fixtures.rs" "$consumer_dir/examples/fixtures.rs"
fi

cat >"$consumer_dir/Cargo.toml" <<EOF
[package]
name = "plonky3-fresh-consumer"
version = "0.1.0"
edition = "2024"
publish = false

# Out-of-tree consumer contract: the library is consumed only through the
# public Git repository at a full commit SHA. No path, patch, vendor, or
# submodule source may be used by this gate.
[dependencies]
p3-air = "=$expected_p3_version"
p3-field = "=$expected_p3_version"
p3-matrix = "=$expected_p3_version"
p3-uni-stark = "=$expected_p3_version"
rustcrypto-ffi = { version = ">=$rustcrypto_min_version", git = "$git_url", rev = "$sha", default-features = false, features = ["plonky3"] }

[features]
default = ["plonky3"]
plonky3 = ["rustcrypto-ffi/plonky3"]
verify-only = ["rustcrypto-ffi/plonky3-verify-only"]
web = ["rustcrypto-ffi/plonky3-web"]

[lib]
crate-type = ["rlib", "staticlib"]

[profile.release.package.rustcrypto-ffi]
codegen-units = 1024

[profile.release.package.plonky3-fresh-consumer]
codegen-units = 64
EOF

# The manifest must not gain a local source escape hatch.
if grep -Eq '^\[(patch|replace)|(^|[[:space:]])(path|vendor)[[:space:]]*=' \
  "$consumer_dir/Cargo.toml"; then
  fail "consumer manifest contains a path/patch/replace/vendor source"
fi
if [[ -e "$consumer_dir/vendor" || -e "$consumer_dir/.cargo" || -e "$consumer_dir/.gitmodules" ]]; then
  fail "consumer directory contains vendor/.cargo/submodule metadata"
fi

# Reject copied library source or include-by-path before any build.
if python3 - "$consumer_dir" "$library_src" >"$out_dir/consumer-source-audit.txt" 2>&1 <<'PY'
import hashlib
import pathlib
import re
import sys

consumer = pathlib.Path(sys.argv[1])
library = pathlib.Path(sys.argv[2])

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

library_hashes = {digest(path): path for path in library.rglob("*.rs")}
problems = []
for path in sorted(consumer.rglob("*.rs")):
    if digest(path) in library_hashes:
        problems.append(f"copied library source: {path} == {library_hashes[digest(path)]}")
    text = path.read_text(encoding="utf-8")
    if re.search(r"\binclude!\s*\(", text) or re.search(r"#\[path\s*=", text):
        problems.append(f"source include/path override: {path}")
if problems:
    print("\n".join(problems))
    sys.exit(1)
print("consumer contains no copied library source and no include!/path override")
PY
then
  cat "$out_dir/consumer-source-audit.txt" | tee -a "$report"
else
  cat "$out_dir/consumer-source-audit.txt" | tee -a "$report"
  fail "consumer source boundary audit failed"
fi

cargo_target_root="$out_dir/target"
mkdir -p "$cargo_target_root"

# First resolve/fetch the exact Git revision. This is the only network step.
note "==> cargo generate-lockfile (fetch exact Git revision)"
if ! (
  cd "$consumer_dir"
  CARGO_TARGET_DIR="$cargo_target_root/fetch" cargo generate-lockfile
) >"$out_dir/generate-lockfile.log" 2>&1; then
  cat "$out_dir/generate-lockfile.log" | tee -a "$report"
  fail "cannot reach Git revision $sha at $git_url; this gate requires a published commit (local uncommitted work must use the path-based fresh consumer tests)"
fi
[[ -s "$consumer_dir/Cargo.lock" ]] || fail "cargo generate-lockfile did not create Cargo.lock"

# Inspect the lockfile before trusting it.
if python3 - "$consumer_dir/Cargo.lock" "$git_url" "$sha" \
  "$rustcrypto_min_version" "$expected_p3_version" \
  >"$out_dir/lock-audit.txt" 2>&1 <<'PY'
import sys
import tomllib

lock_path, git_url, sha, min_ffi_version, expected_p3_version = sys.argv[1:6]
lock = tomllib.load(open(lock_path, "rb"))
packages = lock.get("package", [])
normalized = git_url.rstrip("/")
if normalized.endswith(".git"):
    normalized = normalized[:-4]
git_prefix = "git+" + normalized

def parse_version(text):
    core = str(text).split("+", 1)[0].split("-", 1)[0]
    parts = core.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)

problems = []
ffi_version = None
roots = [pkg for pkg in packages if pkg.get("name") == "rustcrypto-ffi"]
if len(roots) != 1:
    problems.append(f"rustcrypto-ffi package count in Cargo.lock = {len(roots)} (expected 1)")
else:
    root = roots[0]
    ffi_version = root.get("version")
    source = str(root.get("source", ""))
    if not source.startswith(git_prefix):
        problems.append(f"rustcrypto-ffi lock source is not {git_prefix}: {source!r}")
    if f"rev={sha}" not in source and f"#{sha}" not in source:
        problems.append(f"rustcrypto-ffi lock source is not pinned to {sha}: {source!r}")
    minimum = parse_version(min_ffi_version)
    actual = parse_version(ffi_version)
    if minimum is None:
        problems.append(f"invalid minimum rustcrypto-ffi version: {min_ffi_version!r}")
    elif actual is None or actual < minimum:
        problems.append(f"rustcrypto-ffi version = {ffi_version!r} (requires >= {min_ffi_version})")

p3 = [pkg for pkg in packages if str(pkg.get("name", "")).startswith("p3-")]
if not p3:
    problems.append("Cargo.lock contains no p3 packages")
else:
    versions = sorted({str(pkg.get("version")) for pkg in p3})
    sources = sorted({str(pkg.get("source")) for pkg in p3})
    if versions != [expected_p3_version]:
        problems.append(f"p3 versions are not uniformly {expected_p3_version}: {versions}")
    if len(sources) != 1 or sources == ["None"]:
        problems.append(f"p3 packages do not share one source: {sources}")

for pkg in packages:
    source = str(pkg.get("source", ""))
    if pkg.get("name") == "rustcrypto-ffi" and source.startswith("path+"):
        problems.append(f"rustcrypto-ffi resolved to a path source: {source}")

if problems:
    print("\n".join(problems))
    sys.exit(1)
print(f"cargo-lock: rustcrypto-ffi {ffi_version} (>= {min_ffi_version}) git={normalized} rev={sha}")
print(f"cargo-lock: p3 packages={len(p3)} version={expected_p3_version} source=unique")
PY
then
  cat "$out_dir/lock-audit.txt" | tee -a "$report"
else
  cat "$out_dir/lock-audit.txt" | tee -a "$report"
  fail "Cargo.lock is not pinned to the expected Git URL/SHA, rustcrypto-ffi >= $rustcrypto_min_version, or p3 $expected_p3_version"
fi

if ! (
  cd "$consumer_dir"
  cargo metadata --locked --format-version 1
) >"$out_dir/metadata.json" 2>"$out_dir/metadata.log"; then
  cat "$out_dir/metadata.log" | tee -a "$report"
  fail "cargo metadata --locked failed"
fi
if python3 - "$out_dir/metadata.json" "$git_url" "$sha" \
  "$rustcrypto_min_version" "$expected_p3_version" \
  >"$out_dir/metadata-audit.txt" 2>&1 <<'PY'
import json
import sys

metadata = json.load(open(sys.argv[1], encoding="utf-8"))
git_url, sha, min_ffi_version, expected_p3_version = sys.argv[2:6]
normalized = git_url.rstrip("/")
if normalized.endswith(".git"):
    normalized = normalized[:-4]
git_prefix = "git+" + normalized

def parse_version(text):
    core = str(text).split("+", 1)[0].split("-", 1)[0]
    parts = core.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)

problems = []
ffi_version = None
roots = [pkg for pkg in metadata["packages"] if pkg["name"] == "rustcrypto-ffi"]
if len(roots) != 1:
    problems.append(f"rustcrypto-ffi metadata package count = {len(roots)}")
else:
    root = roots[0]
    ffi_version = root.get("version")
    source = str(root.get("source") or "")
    if not source.startswith(git_prefix):
        problems.append(f"metadata source is not {git_prefix}: {source!r}")
    if f"rev={sha}" not in source and f"#{sha}" not in source:
        problems.append(f"metadata source is not pinned to {sha}: {source!r}")
    minimum = parse_version(min_ffi_version)
    actual = parse_version(ffi_version)
    if minimum is None:
        problems.append(f"invalid minimum rustcrypto-ffi version: {min_ffi_version!r}")
    elif actual is None or actual < minimum:
        problems.append(f"metadata version = {ffi_version!r} (requires >= {min_ffi_version})")
    if source.startswith("path+"):
        problems.append(f"metadata resolved to path source: {source}")
p3 = [pkg for pkg in metadata["packages"] if pkg["name"].startswith("p3-")]
versions = sorted({pkg["version"] for pkg in p3})
sources = sorted({str(pkg.get("source")) for pkg in p3})
if not p3 or versions != [expected_p3_version] or len(sources) != 1 or sources == ["None"]:
    problems.append(f"p3 metadata is not unique {expected_p3_version} registry: versions={versions} sources={sources}")
if problems:
    print("\n".join(problems))
    sys.exit(1)
print(f"metadata: rustcrypto-ffi {ffi_version} (>= {min_ffi_version}) git={normalized} rev={sha}")
print(f"metadata: p3 packages={len(p3)} version={expected_p3_version} source=unique")
PY
then
  cat "$out_dir/metadata-audit.txt" | tee -a "$report"
else
  cat "$out_dir/metadata-audit.txt" | tee -a "$report"
  fail "cargo metadata did not resolve the expected Git URL/SHA"
fi

# ---------------------------------------------------------------------------
# Online --locked native prover / verifier
# ---------------------------------------------------------------------------
note "==> native prover/verifier (--locked, fetched Git source)"
if ! (
  cd "$consumer_dir"
  CARGO_TARGET_DIR="$cargo_target_root/online-prover" \
    cargo test --locked --release --manifest-path Cargo.toml
) >"$out_dir/online-prover.log" 2>&1; then
  cat "$out_dir/online-prover.log" | tee -a "$report"
  fail "native prover/verifier tests failed"
fi
grep -E '^test result:' "$out_dir/online-prover.log" | tee -a "$report"

note "==> native verify-only (--locked, fetched Git source)"
if ! (
  cd "$consumer_dir"
  CARGO_TARGET_DIR="$cargo_target_root/online-verify-only" \
    cargo test --locked --release --manifest-path Cargo.toml --features verify-only
) >"$out_dir/online-verify-only.log" 2>&1; then
  cat "$out_dir/online-verify-only.log" | tee -a "$report"
  fail "native verify-only tests failed"
fi
grep -q '^test prover_implementation_is_not_compiled ... ok$' \
  "$out_dir/online-verify-only.log" || fail "verify-only build did not prove prover absence"
grep -E '^test result:' "$out_dir/online-verify-only.log" | tee -a "$report"

# ---------------------------------------------------------------------------
# Offline --locked native prover / verifier with separate target dirs
# ---------------------------------------------------------------------------
note "==> native prover/verifier (--locked --offline, separate target dir)"
if ! (
  cd "$consumer_dir"
  CARGO_TARGET_DIR="$cargo_target_root/offline-prover" \
    cargo test --locked --offline --release --manifest-path Cargo.toml
) >"$out_dir/offline-prover.log" 2>&1; then
  cat "$out_dir/offline-prover.log" | tee -a "$report"
  fail "offline native prover/verifier tests failed"
fi
grep -E '^test result:' "$out_dir/offline-prover.log" | tee -a "$report"

note "==> native verify-only (--locked --offline, separate target dir)"
if ! (
  cd "$consumer_dir"
  CARGO_TARGET_DIR="$cargo_target_root/offline-verify-only" \
    cargo test --locked --offline --release --manifest-path Cargo.toml --features verify-only
) >"$out_dir/offline-verify-only.log" 2>&1; then
  cat "$out_dir/offline-verify-only.log" | tee -a "$report"
  fail "offline native verify-only tests failed"
fi
grep -E '^test result:' "$out_dir/offline-verify-only.log" | tee -a "$report"

# ---------------------------------------------------------------------------
# Optional Nim verify-only against the Git-built consumer archive
# ---------------------------------------------------------------------------
if ! command -v nim >/dev/null 2>&1; then
  note "SKIP nim-verify-only (nim not installed)"
  nim_status="skipped: nim not installed"
else
  note "==> Nim verify-only against Git-built consumer archive"
  nim_profile="plonky3-fresh-consumer-verify-only"
  nim_build_target="$cargo_target_root/nim-verify-only"
  if ! (
    cd "$consumer_dir"
    CARGO_TARGET_DIR="$nim_build_target" \
      cargo build --locked --offline --release --manifest-path Cargo.toml --features verify-only
  ) >"$out_dir/nim-build.log" 2>&1; then
    cat "$out_dir/nim-build.log" | tee -a "$report"
    fail "Nim verify-only staticlib build failed"
  fi
  staging="$nim_build_target/release/libplonky3_fresh_consumer.a"
  [[ -s "$staging" ]] || fail "missing Nim verify-only staging staticlib: $staging"

  mkdir -p "$out_dir/fixtures"
  if ! (
    cd "$consumer_dir"
    CARGO_TARGET_DIR="$cargo_target_root/fixtures" \
      cargo run --locked --offline --release --manifest-path Cargo.toml \
        --example fixtures -- "$out_dir/fixtures"
  ) >"$out_dir/fixtures.log" 2>&1; then
    cat "$out_dir/fixtures.log" | tee -a "$report"
    fail "fresh fixture generation for Nim failed"
  fi

  cache_root="$out_dir/cache"
  bundle="$cache_root/rustcrypto/ffi/v$nim_version/linux-x86_64/$nim_profile"
  mkdir -p "$bundle"
  cat >"$out_dir/archives-git-consumer.json" <<'JSON'
{
  "schemaVersion": 1,
  "baseDir": ".",
  "description": "Out-of-tree Git consumer Plonky3 fresh AIR C ABI roots.",
  "algorithms": [
    {
      "id": "plonky3_fresh_consumer",
      "title": "Out-of-tree Git Plonky3 consumer AIR",
      "files": ["src/ffi.rs"],
      "optional": false,
      "forbiddenSymbolPrefixes": [
        "rustcrypto_plonky3_app_",
        "rustcrypto_plonky3_prove"
      ],
      "systemLinkFlags": ["-lm"]
    }
  ]
}
JSON
  # Point the consumer-owned extra config at the out-of-tree crate. The base
  # directory in build_archives.py is relative to the extra config file, so use
  # a config next to the consumer rather than the repository example.
  cp "$out_dir/archives-git-consumer.json" "$consumer_dir/archives-git-consumer.json"
  if ! (
    cd "$repo_root"
    python3 "$source_crate/tools/build_fresh_archives.py" \
      --target linux-x86_64 \
      --profile release \
      --profile-label "$nim_profile" \
      --staging "$staging" \
      --output "$bundle" \
      --extra-config "$consumer_dir/archives-git-consumer.json" \
      --allow-missing-roots
  ) >"$out_dir/nim-bundle.log" 2>&1; then
    cat "$out_dir/nim-bundle.log" | tee -a "$report"
    fail "Git consumer archive split failed"
  fi
  for required in manifest.json librust_crypto_ffi_plonky3_fresh_consumer.a librust_crypto_ffi_common.a; do
    [[ -s "$bundle/$required" ]] || fail "Git consumer bundle missing $required"
  done
  if command -v nm >/dev/null 2>&1; then
    nm -g --defined-only "$bundle/librust_crypto_ffi_plonky3_fresh_consumer.a" \
      | sort -u >"$out_dir/nim-verify-only-symbols.txt"
    if grep -q ' T rustcrypto_fresh_air_prove$' "$out_dir/nim-verify-only-symbols.txt"; then
      fail "Git consumer verify-only archive exports rustcrypto_fresh_air_prove"
    fi
    grep -q ' T rustcrypto_fresh_air_verify$' "$out_dir/nim-verify-only-symbols.txt" \
      || fail "Git consumer verify-only archive is missing rustcrypto_fresh_air_verify"
  fi

  nim_bin="$out_dir/nim-verify-only-bin"
  if ! (
    cd "$repo_root"
    XDG_CACHE_HOME="$cache_root" \
      nim c -r --hints:off --warnings:off \
        --path:"$repo_root/src" \
        --path:"$consumer_dir/nim" \
        -d:rustCryptoProfile="$nim_profile" \
        -o:"$nim_bin" \
        "$consumer_dir/nim/fresh_air_verification.nim" "$out_dir/fixtures"
  ) >"$out_dir/nim-verify-only.log" 2>&1; then
    cat "$out_dir/nim-verify-only.log" | tee -a "$report"
    fail "Nim verify-only against the Git consumer archive failed"
  fi
  for marker in fresh-header fresh-profile-introspection fresh-inspect \
    fresh-verify fresh-tamper fresh-wrong-public fresh-unknown-air fresh-consumer; do
    grep -qx "PASS $marker" "$out_dir/nim-verify-only.log" \
      || fail "Nim verify-only did not print PASS $marker"
  done
  nim_status="ok (Git consumer archive; manifest resolver; no --passL)"
fi

library_hash_after="$(hash_tree "$library_src")"
[[ "$library_hash_before" == "$library_hash_after" ]] \
  || fail "rustcrypto-ffi/src changed during the external Git consumer build"
note "library_src_sha256_after=$library_hash_after"
note "nim_verify_only_status=$nim_status"
note "external Git consumer PASS (sha=$sha, url=$git_url)"
