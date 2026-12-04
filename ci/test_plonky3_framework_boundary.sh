#!/usr/bin/env bash
# Fail-closed Plonky3 framework-boundary audit (Branch 107 / F4).
#
# Usage: ci/test_plonky3_framework_boundary.sh [output-dir]
#
# Environment:
#   PLONKY3_RELEASE_MANIFEST   built standard-release manifest.json to audit.
#   PLONKY3_RELEASE_DIST       dist root; audits every <target>/release/manifest.json.
#   PLONKY3_BOUNDARY_CONSUMER_CHECK=1
#                              also run ci/test_plonky3_fresh_air_consumer.sh and
#                              compare the library source hash before/after.
#
# The gate is intentionally independent of Cargo feature unification. It checks
# both the published package list and the resolved dependency graph so a feature
# added through another workspace member cannot silently reintroduce the fixed
# v1 AIR registry, legacy envelopes, or an example/consumer dependency.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
library_dir="$repo_root/rustcrypto-ffi"
library_src="$library_dir/src"
allowlist="$repo_root/ci/plonky3_framework_boundary_allowlist.txt"

if [[ $# -gt 1 ]]; then
  echo "usage: $0 [output-dir]" >&2
  exit 2
fi
if [[ $# -eq 1 ]]; then
  out_dir="$1"
else
  out_dir="$(mktemp -d "${TMPDIR:-/tmp}/plonky3-boundary.XXXXXX")"
fi
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd -P)"
report="$out_dir/framework-boundary-report.txt"
: > "$report"

pass_count=0
fail_count=0
skip_count=0

log() {
  echo "$*" | tee -a "$report"
}
pass() {
  pass_count=$((pass_count + 1))
  log "PASS $*"
}
fail() {
  fail_count=$((fail_count + 1))
  log "FAIL $*"
}
skip() {
  skip_count=$((skip_count + 1))
  log "SKIP $*"
}

for tool in cargo python3 sha256sum; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "required tool not found: $tool" >&2
    exit 1
  fi
done

hash_tree() {
  find "$1" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum |
    awk '{print $1}'
}

library_hash_before="$(hash_tree "$library_src")"
log "plonky3 framework boundary audit"
log "repo=$repo_root"
log "out=$out_dir"
log "library_src_sha256_before=$library_hash_before"
log

# ---------------------------------------------------------------------------
# 1. Published crate package list
# ---------------------------------------------------------------------------
log "==> cargo package --list (published source inventory)"
package_list="$out_dir/package-list.txt"
package_log="$out_dir/package-list.log"
if (
  cd "$library_dir"
  cargo package --list --allow-dirty
) >"$package_list" 2>"$package_log"; then
  if python3 - "$package_list" >"$out_dir/package-audit.txt" 2>&1 <<'PY'
import pathlib
import sys

fixed = {
    "air.rs",
    "chain.rs",
    "composite.rs",
    "gadget.rs",
    "merkle.rs",
    "merkle1.rs",
    "uint.rs",
    "registry.rs",
    "legacy_codec.rs",
    "ffi.rs",
    "fixtures.rs",
}
violations = []
for raw in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    path = raw.strip()
    if not path:
        continue
    normalized = path.replace("\\", "/")
    name = normalized.rsplit("/", 1)[-1]
    if normalized.startswith("src/plonky3/") and name in fixed:
        violations.append(f"fixed AIR/registry/legacy source in package: {normalized}")
    if normalized.startswith("examples/plonky3_"):
        violations.append(f"Plonky3 example source in published library package: {normalized}")
    if "/legacy" in normalized or "plonky3-legacy" in normalized or "plonky3_legacy" in normalized:
        violations.append(f"legacy path in published library package: {normalized}")
if violations:
    print("\n".join(violations))
    sys.exit(1)
print("fixed AIR/registry/legacy source names absent from rustcrypto-ffi package list")
PY
  then
    cat "$out_dir/package-audit.txt" | tee -a "$report"
    pass "package-inventory"
  else
    cat "$out_dir/package-audit.txt" | tee -a "$report"
    fail "package-inventory (fixed AIR/registry/legacy or example source is published)"
  fi
else
  cat "$package_log" | tee -a "$report"
  fail "package-inventory (cargo package --list failed)"
fi

# ---------------------------------------------------------------------------
# 2. Resolved feature graph and dependency provenance
# ---------------------------------------------------------------------------
log "==> cargo metadata / cargo tree (plonky3 only, locked)"
metadata_json="$out_dir/cargo-metadata.json"
metadata_log="$out_dir/cargo-metadata.log"
tree_txt="$out_dir/cargo-tree-features.txt"
tree_log="$out_dir/cargo-tree-features.log"
if (
  cd "$library_dir"
  cargo metadata --locked --no-default-features --features plonky3 \
    --format-version 1
) >"$metadata_json" 2>"$metadata_log"; then
  pass "cargo-metadata"
else
  cat "$metadata_log" | tee -a "$report"
  fail "cargo-metadata (command failed)"
fi
if (
  cd "$library_dir"
  cargo tree --locked --no-default-features --features plonky3 -e features
) >"$tree_txt" 2>"$tree_log"; then
  pass "cargo-tree-features"
else
  cat "$tree_log" | tee -a "$report"
  fail "cargo-tree-features (command failed)"
fi

if [[ -s "$metadata_json" && -s "$tree_txt" ]]; then
  if python3 - "$metadata_json" "$tree_txt" >"$out_dir/dependency-audit.txt" 2>&1 <<'PY'
import json
import sys

metadata = json.load(open(sys.argv[1], encoding="utf-8"))
tree = open(sys.argv[2], encoding="utf-8").read()
packages = metadata["packages"]
by_id = {package["id"]: package for package in packages}
roots = [package for package in packages if package["name"] == "rustcrypto-ffi"]
if len(roots) != 1:
    print(f"rustcrypto-ffi package count = {len(roots)} (expected 1)")
    sys.exit(1)
root = roots[0]

problems = []
features = set(root.get("features", {}))
legacy_features = sorted(name for name in features if name.startswith("plonky3-legacy"))
if legacy_features:
    problems.append(f"library still declares legacy features: {legacy_features}")

nodes = {node["id"]: node for node in metadata.get("resolve", {}).get("nodes", [])}
node = nodes.get(root["id"])
if node is None:
    problems.append("rustcrypto-ffi resolve node is missing from cargo metadata")
else:
    for dependency in node.get("deps", []):
        package = by_id.get(dependency["pkg"])
        if package is None:
            continue
        manifest = package["manifest_path"].replace("\\", "/")
        name = package["name"]
        if "/examples/" in manifest or name.endswith("legacy-air") or "legacy" in name:
            problems.append(
                f"library depends on example/legacy package {name} at {manifest}"
            )

p3_packages = [package for package in packages if package["name"].startswith("p3-")]
if not p3_packages:
    problems.append("cargo metadata contains no p3 packages")
else:
    versions = sorted({package["version"] for package in p3_packages})
    sources = sorted({str(package.get("source")) for package in p3_packages})
    if versions != ["0.8.0"]:
        problems.append(f"p3 versions are not uniformly 0.8.0: {versions}")
    if len(sources) != 1 or sources == ["None"]:
        problems.append(f"p3 packages do not share one registry source: {sources}")

for line in tree.splitlines():
    lowered = line.lower()
    if "plonky3-legacy" in lowered or "plonky3_legacy" in lowered:
        problems.append(f"feature tree contains legacy feature: {line.strip()}")
    if "examples/plonky3-legacy" in lowered or "examples\\plonky3-legacy" in lowered:
        problems.append(f"feature tree contains legacy example path: {line.strip()}")

if problems:
    print("\n".join(problems))
    sys.exit(1)
print(f"p3_packages={len(p3_packages)} version=0.8.0 source=unique")
print("library_features=no plonky3-legacy")
print("library_dependencies=no example/legacy package")
PY
  then
    cat "$out_dir/dependency-audit.txt" | tee -a "$report"
    pass "dependency-graph"
  else
    cat "$out_dir/dependency-audit.txt" | tee -a "$report"
    fail "dependency-graph (legacy feature, example dependency, or p3 version/source drift)"
  fi
fi

# ---------------------------------------------------------------------------
# 3. Fixed v1 identity/domain/magic scan in non-test library source
# ---------------------------------------------------------------------------
log "==> fixed v1 identity/domain/magic scan (non-test Rust source)"
if [[ ! -f "$allowlist" ]]; then
  fail "static-fixed-identity (allowlist missing: $allowlist)"
else
  if python3 - "$library_dir" "$allowlist" >"$out_dir/fixed-identity-scan.txt" 2>&1 <<'PY'
import pathlib
import re
import sys

library_dir = pathlib.Path(sys.argv[1])
allowlist_path = pathlib.Path(sys.argv[2])

cfg_test_attr = re.compile(
    r"#\s*\[\s*cfg\s*\((?:[^()]|\([^()]*\))*\btest\b(?:[^()]|\([^()]*\))*\)\s*\]"
)

def _skip_string(text, index):
    quote = text[index]
    index += 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == quote:
            return index + 1
        index += 1
    return len(text)

def _skip_line_comment(text, index):
    end = text.find("\n", index)
    return len(text) if end < 0 else end + 1

def _skip_block_comment(text, index):
    end = text.find("*/", index + 2)
    return len(text) if end < 0 else end + 2

def _matching_brace(text, open_index):
    depth = 0
    index = open_index
    while index < len(text):
        char = text[index]
        if char in {'"', "'"}:
            index = _skip_string(text, index)
            continue
        if text.startswith("//", index):
            index = _skip_line_comment(text, index)
            continue
        if text.startswith("/*", index):
            index = _skip_block_comment(text, index)
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return len(text)

def strip_cfg_test(text):
    pieces = []
    cursor = 0
    while True:
        match = cfg_test_attr.search(text, cursor)
        if match is None:
            pieces.append(text[cursor:])
            break
        pieces.append(text[cursor:match.start()])
        index = match.end()
        while index < len(text) and text[index].isspace():
            index += 1
        if index < len(text) and text[index] == "{":
            index = _matching_brace(text, index)
        else:
            semi = text.find(";", index)
            index = len(text) if semi < 0 else semi + 1
        cursor = index
    return "".join(pieces)

patterns = [
    ("v1_magic", re.compile(r"\bRCP3(?:PRF|PUB|AIR)1\b")),
    ("v1_profile_hex", re.compile(r"\b0x5033_?0001\b", re.IGNORECASE)),
    ("v1_air_constant", re.compile(r"\bAIR_[A-Z0-9_]+\b")),
    ("v1_profile_constant", re.compile(r"(?<!APPLICATION_)\bPROFILE_(?:ID|REVISION)\b")),
    ("v1_domain", re.compile(
        r"\bDOMAIN_(?:PREIMAGE|MERKLE_LEAF|MERKLE_INTERNAL|GADGET|PADDING)\b"
    )),
]

allow = []
if allowlist_path.exists():
    for raw in allowlist_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = raw.split("\t")
        if len(fields) < 2:
            print(f"invalid allowlist entry: {raw!r}")
            sys.exit(2)
        allow.append((fields[0].strip(), re.compile(fields[1].strip()), fields[2].strip()))

findings = []
for path in sorted((library_dir / "src").rglob("*.rs")):
    relative = path.relative_to(library_dir).as_posix()
    if path.name.endswith("_tests.rs"):
        continue
    text = strip_cfg_test(path.read_text(encoding="utf-8"))
    for pattern_name, pattern in patterns:
        for match in pattern.finditer(text):
            snippet = text[match.start():match.end()]
            if any(
                relative == allowed_path and allowed_pattern.search(snippet)
                for allowed_path, allowed_pattern, _ in allow
            ):
                continue
            line = text.count("\n", 0, match.start()) + 1
            findings.append(
                f"{relative}:{line}: {pattern_name}: {snippet}"
            )

if findings:
    print("\n".join(findings))
    sys.exit(1)
print("no fixed v1 AIR/profile/magic/domain constants in non-test library source")
PY
  then
    cat "$out_dir/fixed-identity-scan.txt" | tee -a "$report"
    pass "static-fixed-identity"
  else
    cat "$out_dir/fixed-identity-scan.txt" | tee -a "$report"
    fail "static-fixed-identity (fixed v1 ID/domain/magic remains in library source)"
  fi
fi

# ---------------------------------------------------------------------------
# 4. Standard archive configuration and optional release manifest(s)
# ---------------------------------------------------------------------------
log "==> standard archives.json / release manifest inventory"
archives_config="$library_dir/tools/archives.json"
if [[ ! -f "$archives_config" ]]; then
  fail "standard-archives (missing $archives_config)"
else
  manifest_args=()
  if [[ -n "${PLONKY3_RELEASE_MANIFEST:-}" ]]; then
    manifest_args+=("$PLONKY3_RELEASE_MANIFEST")
  fi
  if python3 - "$archives_config" "${manifest_args[@]}" >"$out_dir/archive-audit.txt" 2>&1 <<'PY'
import json
import sys

config_path = sys.argv[1]
release_manifests = sys.argv[2:]

fixed_sources = {
    "src/plonky3/air.rs",
    "src/plonky3/chain.rs",
    "src/plonky3/composite.rs",
    "src/plonky3/gadget.rs",
    "src/plonky3/merkle.rs",
    "src/plonky3/merkle1.rs",
    "src/plonky3/uint.rs",
    "src/plonky3/registry.rs",
    "src/plonky3/legacy_codec.rs",
    "src/plonky3/ffi.rs",
    "src/plonky3/fixtures.rs",
}
forbidden_ids = {"plonky3", "plonky3_app", "plonky3_fresh_consumer"}
forbidden_id_fragments = ("legacy", "example", "fresh_consumer", "consumer")

problems = []
config = json.load(open(config_path, encoding="utf-8"))
for algorithm in config.get("algorithms", []):
    algorithm_id = algorithm.get("id", "")
    files = {str(item).replace("\\", "/") for item in algorithm.get("files", [])}
    if algorithm_id in forbidden_ids or any(
        fragment in algorithm_id for fragment in forbidden_id_fragments
    ):
        problems.append(f"standard archives.json contains non-standard archive id {algorithm_id!r}")
    for path in files & fixed_sources:
        problems.append(f"standard archives.json owns fixed AIR/legacy source {path}")

for manifest_path in release_manifests:
    manifest = json.load(open(manifest_path, encoding="utf-8"))
    algorithms = manifest.get("algorithms") or []
    archives = manifest.get("archives") or {}
    symbols = set()
    for archive_id, archive in archives.items():
        if not isinstance(archive, dict):
            continue
        if archive_id in forbidden_ids or any(
            fragment in archive_id for fragment in forbidden_id_fragments
        ):
            problems.append(f"{manifest_path}: non-standard archive id {archive_id!r}")
        file_name = str(archive.get("file", ""))
        if "plonky3" in file_name or "fresh_consumer" in file_name:
            problems.append(f"{manifest_path}: non-standard archive file {file_name!r}")
        for symbol in archive.get("symbols") or []:
            symbols.add(str(symbol))
    symbols.update(str(key) for key in (manifest.get("symbolOwners") or {}))
    for algorithm_id in algorithms:
        if algorithm_id in forbidden_ids or any(
            fragment in str(algorithm_id) for fragment in forbidden_id_fragments
        ):
            problems.append(f"{manifest_path}: non-standard algorithm {algorithm_id!r}")
    for symbol in sorted(symbols):
        if symbol.startswith("rustcrypto_plonky3_") or symbol.startswith("rustcrypto_fresh_air_"):
            problems.append(f"{manifest_path}: non-standard/example symbol {symbol}")

if problems:
    print("\n".join(problems))
    sys.exit(1)
checked = "config"
if release_manifests:
    checked += " + " + ", ".join(release_manifests)
print(f"standard archive inventory is free of legacy/example archives ({checked})")
PY
  then
    cat "$out_dir/archive-audit.txt" | tee -a "$report"
    pass "standard-archives"
  else
    cat "$out_dir/archive-audit.txt" | tee -a "$report"
    fail "standard-archives (legacy/example archive or symbol is standard)"
  fi
fi

if [[ -n "${PLONKY3_RELEASE_DIST:-}" ]]; then
  log "==> release dist manifests (PLONKY3_RELEASE_DIST=$PLONKY3_RELEASE_DIST)"
  shopt -s nullglob
  dist_manifests=("$PLONKY3_RELEASE_DIST"/*/release/manifest.json)
  shopt -u nullglob
  if [[ ${#dist_manifests[@]} -eq 0 ]]; then
    fail "release-dist (no <target>/release/manifest.json under $PLONKY3_RELEASE_DIST)"
  else
    if python3 - "$archives_config" "${dist_manifests[@]}" >"$out_dir/release-dist-audit.txt" 2>&1 <<'PY'
import json
import sys

config_path = sys.argv[1]
manifest_paths = sys.argv[2:]
fixed_sources = {
    "src/plonky3/air.rs",
    "src/plonky3/chain.rs",
    "src/plonky3/composite.rs",
    "src/plonky3/gadget.rs",
    "src/plonky3/merkle.rs",
    "src/plonky3/merkle1.rs",
    "src/plonky3/uint.rs",
    "src/plonky3/registry.rs",
    "src/plonky3/legacy_codec.rs",
    "src/plonky3/ffi.rs",
    "src/plonky3/fixtures.rs",
}
forbidden_ids = {"plonky3", "plonky3_app", "plonky3_fresh_consumer"}
forbidden_fragments = ("legacy", "example", "fresh_consumer", "consumer")
problems = []
config = json.load(open(config_path, encoding="utf-8"))
for algorithm in config.get("algorithms", []):
    if algorithm.get("id") in forbidden_ids or any(
        fragment in str(algorithm.get("id", "")) for fragment in forbidden_fragments
    ):
        problems.append(f"standard archives.json contains {algorithm.get('id')!r}")
    for path in {str(item).replace("\\", "/") for item in algorithm.get("files", [])} & fixed_sources:
        problems.append(f"standard archives.json owns {path}")
for manifest_path in manifest_paths:
    manifest = json.load(open(manifest_path, encoding="utf-8"))
    archives = manifest.get("archives") or {}
    if any(
        archive_id in forbidden_ids
        or any(fragment in str(archive_id) for fragment in forbidden_fragments)
        for archive_id in archives
    ):
        problems.append(f"{manifest_path}: legacy/example archive id present")
    for archive_id, archive in archives.items():
        file_name = str((archive or {}).get("file", ""))
        if "plonky3" in file_name or "fresh_consumer" in file_name:
            problems.append(f"{manifest_path}: non-standard archive file {file_name!r}")
    symbols = set()
    for archive in archives.values():
        if isinstance(archive, dict):
            symbols.update(str(symbol) for symbol in (archive.get("symbols") or []))
    symbols.update(str(key) for key in (manifest.get("symbolOwners") or {}))
    for symbol in sorted(symbols):
        if symbol.startswith("rustcrypto_plonky3_") or symbol.startswith("rustcrypto_fresh_air_"):
            problems.append(f"{manifest_path}: non-standard symbol {symbol}")
if problems:
    print("\n".join(problems))
    sys.exit(1)
print("release dist manifests contain no legacy/example Plonky3 archive or symbol")
PY
    then
      cat "$out_dir/release-dist-audit.txt" | tee -a "$report"
      pass "release-dist"
    else
      cat "$out_dir/release-dist-audit.txt" | tee -a "$report"
      fail "release-dist (legacy/example archive or symbol in a release manifest)"
    fi
  fi
else
  skip "release-dist (set PLONKY3_RELEASE_DIST to audit built release manifests)"
fi

# ---------------------------------------------------------------------------
# 5. Nim package inventory
# ---------------------------------------------------------------------------
log "==> Nim package inventory"
nimble_file="$repo_root/rustcrypto.nimble"
if [[ ! -f "$nimble_file" ]]; then
  fail "nim-package-inventory (missing rustcrypto.nimble)"
elif python3 - "$nimble_file" >"$out_dir/nimble-audit.txt" 2>&1 <<'PY'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
problems = []
install_keys = ("installFiles", "installDirs", "installExt")
for key in install_keys:
    match = re.search(rf"(?m)^\s*{key}\s*=\s*(.+)$", text)
    if not match:
        continue
    value = match.group(1)
    for forbidden in ("examples", "plonky3", "librust_crypto_ffi"):
        if forbidden in value:
            problems.append(f"rustcrypto.nimble {key} includes {forbidden!r}: {value}")
if problems:
    print("\n".join(problems))
    sys.exit(1)
print("Nim install file inventory does not include example/legacy artifacts")
PY
then
  cat "$out_dir/nimble-audit.txt" | tee -a "$report"
  pass "nim-package-inventory"
else
  cat "$out_dir/nimble-audit.txt" | tee -a "$report"
  fail "nim-package-inventory (example/legacy artifact in install inventory)"
fi

# ---------------------------------------------------------------------------
# 6. Library source hash before/after consumer build
# ---------------------------------------------------------------------------
if [[ "${PLONKY3_BOUNDARY_CONSUMER_CHECK:-0}" == "1" ]]; then
  log "==> fresh consumer build (explicit source-hash check)"
  if bash "$repo_root/ci/test_plonky3_fresh_air_consumer.sh" \
    "$out_dir/fresh-air-consumer" >"$out_dir/fresh-air-consumer.log" 2>&1; then
    pass "consumer-build"
  else
    cat "$out_dir/fresh-air-consumer.log" | tee -a "$report"
    fail "consumer-build"
  fi
else
  if grep -q 'library_hash_before' "$repo_root/ci/test_plonky3_fresh_air_consumer.sh" &&
    grep -q 'library_hash_after' "$repo_root/ci/test_plonky3_fresh_air_consumer.sh" &&
    grep -q 'rustcrypto-ffi/src changed during the consumer build' \
      "$repo_root/ci/test_plonky3_fresh_air_consumer.sh"; then
    skip "consumer-build (covered by ci/test_plonky3_fresh_air_consumer.sh source hash; set PLONKY3_BOUNDARY_CONSUMER_CHECK=1 to run it here)"
  else
    fail "consumer-build (fresh consumer source-hash check is missing)"
  fi
fi

library_hash_after="$(hash_tree "$library_src")"
log "library_src_sha256_after=$library_hash_after"
if [[ "$library_hash_before" == "$library_hash_after" ]]; then
  pass "library-source-unchanged"
else
  fail "library-source-unchanged (rustcrypto-ffi/src changed during the audit)"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
log
log "summary: pass=$pass_count fail=$fail_count skip=$skip_count"
log "report=$report"
if [[ "$fail_count" -ne 0 ]]; then
  log "plonky3 framework boundary audit FAILED"
  exit 1
fi
log "plonky3 framework boundary audit PASSED"
