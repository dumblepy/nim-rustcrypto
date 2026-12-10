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

# Record the shell identity up front: the audit must also run under the Bash
# 3.2 shipped with macOS, so the release logs need to show which bash ran.
bash_path="${BASH:-}"
if [[ -z "$bash_path" ]]; then
  bash_path="$(command -v bash 2>/dev/null)"
fi
log "==> shell identity"
log "shell_bash_path=${bash_path:-unknown}"
log "shell_bash_version=${BASH_VERSION:-unknown}"
if [[ -x /bin/bash ]]; then
  bin_bash_version="$(/bin/bash --version 2>/dev/null | head -n 1)"
  if [[ -n "$bin_bash_version" ]]; then
    log "shell_bin_bash_version=$bin_bash_version"
  fi
fi
log "shell_uname_s=$(uname -s)"
log "shell_uname_m=$(uname -m)"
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
            # PROFILE_ID is also a public Groth16 BLS12-381 constant.
            # Preserve its Rust API without exempting these files from the
            # other Plonky3 v1 checks or ignoring PROFILE_ID in other modules.
            if pattern_name == "v1_profile_constant" and snippet == "PROFILE_ID":
                prefix = text[:match.start()]
                if (
                    relative in {
                        "src/groth16_bls12381.rs",
                        "src/groth16_bls12381_prover.rs",
                    }
                    and not prefix.rstrip().endswith("::")
                ) or (
                    relative == "src/lib.rs"
                    and re.search(r"\bgroth16_bls12381::$", prefix)
                ):
                    continue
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
  set -- "$archives_config"
  if [[ -n "${PLONKY3_RELEASE_MANIFEST:-}" ]]; then
    set -- "$@" "$PLONKY3_RELEASE_MANIFEST"
  fi
  if python3 - "$@" >"$out_dir/archive-audit.txt" 2>&1 <<'PY'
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
  nullglob_was_set=0
  if shopt -q nullglob; then
    nullglob_was_set=1
  fi
  shopt -s nullglob
  set -- "$PLONKY3_RELEASE_DIST"/*/release/manifest.json
  if [[ "$nullglob_was_set" -eq 0 ]]; then
    shopt -u nullglob
  fi
  if [[ $# -eq 0 ]]; then
    fail "release-dist (no <target>/release/manifest.json under $PLONKY3_RELEASE_DIST)"
  else
    if python3 - "$archives_config" "$@" >"$out_dir/release-dist-audit.txt" 2>&1 <<'PY'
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
# 5. Nim package inventory and obsolete application API ownership
# ---------------------------------------------------------------------------
log "==> Nim package inventory / removed application API"
nimble_file="$repo_root/rustcrypto.nimble"
if [[ ! -f "$nimble_file" ]]; then
  fail "nim-package-inventory (missing rustcrypto.nimble)"
elif python3 - "$repo_root" >"$out_dir/nimble-audit.txt" 2>&1 <<'PY'
import pathlib
import re
import sys

repo = pathlib.Path(sys.argv[1])
problems = []

def rel(path):
    return path.relative_to(repo).as_posix()

def read(path):
    return path.read_text(encoding="utf-8")

def skip_string(text, index):
    triple = text.startswith('"""', index)
    if triple:
        end = text.find('"""', index + 3)
        return len(text) if end < 0 else end + 3
    index += 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index + 1
        index += 1
    return len(text)

def skip_char(text, index):
    index += 1
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == "'":
            return index + 1
        index += 1
    return len(text)

def strip_comments(text):
    """Remove Nim line/block comments while preserving code and strings."""
    pieces = []
    index = 0
    length = len(text)
    while index < length:
        if text.startswith('"""', index) or text[index] == '"':
            end = skip_string(text, index)
            pieces.append(text[index:end])
            index = end
            continue
        if text[index] == "'":
            end = skip_char(text, index)
            pieces.append(text[index:end])
            index = end
            continue
        if text.startswith('#[', index):
            depth = 1
            end = index + 2
            while end < length and depth:
                if text.startswith('#[', end):
                    depth += 1
                    end += 2
                elif text.startswith(']#', end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            pieces.append("\n" * text.count("\n", index, end))
            index = end
            continue
        if text[index] == '#':
            end = text.find("\n", index)
            end = length if end < 0 else end
            pieces.append("\n" * text.count("\n", index, end))
            index = end
            continue
        pieces.append(text[index])
        index += 1
    return "".join(pieces)

def strip_strings(code):
    """Replace string literals with an empty placeholder."""
    pieces = []
    index = 0
    while index < len(code):
        if code.startswith('"""', index) or code[index] == '"':
            end = skip_string(code, index)
            pieces.append('""')
            index = end
            continue
        pieces.append(code[index])
        index += 1
    return "".join(pieces)

def nim_files(root):
    for path in sorted(root.rglob("*.nim")):
        parts = set(path.relative_to(root).parts)
        if parts & {"target", "node_modules", ".git", "vendor"}:
            continue
        yield path

removed_modules = [
    "src/rustcrypto/algorithm/plonky3_app_compat.nim",
    "src/rustcrypto/algorithm/ffi/plonky3_app.nim",
]
for relative in removed_modules:
    if (repo / relative).exists():
        problems.append(f"obsolete library module still exists: {relative}")

required_modules = [
    "src/rustcrypto/algorithm/plonky3_app.nim",
    "src/rustcrypto/algorithm/plonky3_app_provider.nim",
]
for relative in required_modules:
    if not (repo / relative).is_file():
        problems.append(f"generic Plonky3 module is missing: {relative}")

umbrella = read(repo / "src/rustcrypto.nim")
if not re.search(r"(?m)^\s*import\s+\./rustcrypto/algorithm/plonky3_app\s*$", umbrella):
    problems.append("src/rustcrypto.nim no longer imports the generic plonky3_app module")
if not re.search(r"(?m)^\s*export\s+plonky3_app\s*$", umbrella):
    problems.append("src/rustcrypto.nim does not export plonky3_app")

generic_app = read(repo / "src/rustcrypto/algorithm/plonky3_app.nim")
if not re.search(r"(?m)^\s*import\s+\./plonky3_app_provider\s*$", generic_app):
    problems.append("plonky3_app.nim does not import plonky3_app_provider")
if not re.search(r"(?m)^\s*export\s+plonky3_app_provider\s*$", generic_app):
    problems.append("plonky3_app.nim does not export plonky3_app_provider")

code_patterns = [
    (re.compile(r'importc\s*:\s*"rustcrypto_plonky3_app_'), "fixed application C ABI importc"),
    (re.compile(r'linkRustCryptoArchive\s*\(\s*"plonky3_app"\s*\)'), "example archive link"),
]
removed_api_patterns = [
    (re.compile(r"\bAppPlonky3Stark\b"), "obsolete AppPlonky3Stark type"),
    (re.compile(r"\bPlonky3AppCompatProvider\b"), "obsolete Plonky3AppCompatProvider type"),
    (re.compile(r"\bAppCompatBackend\b"), "obsolete AppCompatBackend alias"),
    (re.compile(r"\bplonky3_app_compat\b"), "obsolete plonky3_app_compat module"),
    (re.compile(r"rustcrypto/algorithm/ffi/plonky3_app\b"), "obsolete library raw module import"),
    (re.compile(r"(?m)^\s*import\s+\./ffi/plonky3_app\s*$"), "obsolete relative raw module import"),
    (re.compile(r"\bdefined\s*\(\s*rustcryptoPlonky3App\s*\)"), "obsolete rustcryptoPlonky3App define"),
]
library_only_patterns = [
    (re.compile(r"\bplonky3_app_example(?:_provider|_raw)?\b"), "example-owned Nim module"),
    (re.compile(r"\bplonky3_app_raw\b"), "example-owned raw module"),
]

install_files = list(nim_files(repo / "src/rustcrypto"))
umbrella_path = repo / "src/rustcrypto.nim"
if umbrella_path.is_file():
    install_files.append(umbrella_path)
for path in install_files:
    code = strip_comments(read(path))
    identifiers = strip_strings(code)
    relative = rel(path)
    for pattern, description in code_patterns:
        for match in pattern.finditer(code):
            line = code.count("\n", 0, match.start()) + 1
            problems.append(f"{relative}:{line}: {description}")
    for pattern, description in removed_api_patterns + library_only_patterns:
        for match in pattern.finditer(identifiers):
            line = identifiers.count("\n", 0, match.start()) + 1
            problems.append(f"{relative}:{line}: {description}")

implementation_roots = [repo / "src", repo / "examples"]
for root in implementation_roots:
    if not root.is_dir():
        continue
    for path in nim_files(root):
        identifiers = strip_strings(strip_comments(read(path)))
        relative = rel(path)
        for pattern, description in removed_api_patterns:
            for match in pattern.finditer(identifiers):
                line = identifiers.count("\n", 0, match.start()) + 1
                problems.append(f"{relative}:{line}: {description}")

example_nim = repo / "examples/plonky3-external-air/nim"
if not example_nim.is_dir():
    problems.append("examples/plonky3-external-air/nim is missing")
else:
    link_files = []
    raw_files = []
    provider_files = []
    for path in sorted(example_nim.glob("*.nim")):
        code = strip_comments(read(path))
        if re.search(r'linkRustCryptoArchive\s*\(\s*"plonky3_app"\s*\)', code):
            link_files.append(path.name)
        if re.search(r'importc\s*:\s*"rustcrypto_plonky3_app_', code):
            raw_files.append(path.name)
        if re.search(r"\bPlonky3ExampleProvider\b", strip_strings(code)):
            provider_files.append(path.name)
    if len(link_files) != 1:
        problems.append(
            "example archive link must occur exactly once under examples/plonky3-external-air/nim; "
            f"found {link_files}"
        )
    if len(raw_files) != 1:
        problems.append(
            "example raw C ABI declarations must live in exactly one module; "
            f"found {raw_files}"
        )
    if not provider_files:
        problems.append("example Plonky3ExampleProvider / backend is missing")
    example_adapter = example_nim / "plonky3_app_example.nim"
    if example_adapter.is_file():
        code = strip_comments(read(example_adapter))
        if not re.search(r"(?m)^\s*import\s+\./plonky3_app_example_provider\s*$", code):
            problems.append("plonky3_app_example.nim does not import plonky3_app_example_provider")
        if not re.search(r"(?m)^\s*export\s+plonky3_app_example_provider\s*$", code):
            problems.append("plonky3_app_example.nim does not export plonky3_app_example_provider")

nimble = read(repo / "rustcrypto.nimble")
problems.extend(
    f"rustcrypto.nimble still defines duplicate task {name}"
    for name in ("buildPlonky3AppBundle",)
    if re.search(rf"(?m)^\s*task\s+{re.escape(name)}\b", nimble)
)
install_keys = ("installFiles", "installDirs", "installExt")
for key in install_keys:
    match = re.search(rf"(?m)^\s*{key}\s*=\s*(.+)$", nimble)
    if not match:
        continue
    value = match.group(1)
    for forbidden in ("examples", "plonky3", "librust_crypto_ffi"):
        if forbidden in value:
            problems.append(f"rustcrypto.nimble {key} includes {forbidden!r}: {value}")

command_files = [
    path
    for path in sorted((repo / "ci").glob("*.sh"))
    if path.name != "test_plonky3_framework_boundary.sh"
]
command_files += sorted((repo / ".github/workflows").glob("*.yml"))
command_files += sorted((repo / ".github/workflows").glob("*.yaml"))
command_files.append(repo / "rustcrypto.nimble")
for path in command_files:
    if not path.is_file():
        continue
    for line_number, line in enumerate(read(path).splitlines(), 1):
        code = line.split("#", 1)[0]
        if "rustcryptoPlonky3App" in code:
            problems.append(
                f"{rel(path)}:{line_number}: obsolete -d:rustcryptoPlonky3App remains in a build/test command"
            )

if problems:
    print("\n".join(problems))
    sys.exit(1)
print("Nim install tree owns only the generic Plonky3 API; obsolete files/types/defines are absent")
print("example raw declarations and the single archive link live under examples/plonky3-external-air/nim")
PY
then
  cat "$out_dir/nimble-audit.txt" | tee -a "$report"
  pass "nim-package-inventory"
else
  cat "$out_dir/nimble-audit.txt" | tee -a "$report"
  fail "nim-package-inventory (obsolete Nim application API, example import, or old define remains)"
fi

# ---------------------------------------------------------------------------
# 5b. Clean Nimble install inventory (optional environment, mandatory result)
# ---------------------------------------------------------------------------
log "==> clean Nimble install inventory"
install_mode="${PLONKY3_NIM_INSTALL_AUDIT:-auto}"
host_id="$(uname -s)-$(uname -m)"
if [[ "$install_mode" == "0" ]]; then
  skip "nim-install-inventory (PLONKY3_NIM_INSTALL_AUDIT=0)"
elif [[ "$install_mode" != "1" && "$host_id" != "Linux-x86_64" ]]; then
  skip "nim-install-inventory (temporary offline install inventory is exercised on Linux x86_64; set PLONKY3_NIM_INSTALL_AUDIT=1 to force)"
elif ! command -v nim >/dev/null 2>&1 || ! command -v nimble >/dev/null 2>&1; then
  skip "nim-install-inventory (nim/nimble not installed; static install-tree audit still ran)"
elif [[ ! -s "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/release/manifest.json" ]]; then
  skip "nim-install-inventory (no linux-x86_64 vendor bundle to install offline; static install-tree audit still ran)"
else
  package_root="$out_dir/nimble-package"
  nimble_home="$out_dir/nimble-home"
  cache_home="$out_dir/nimble-cache"
  install_log="$out_dir/nimble-install.log"
  install_report="$out_dir/nimble-install-audit.txt"
  rm -rf "$package_root" "$nimble_home" "$cache_home"
  mkdir -p "$package_root" "$nimble_home" "$cache_home"
  # Install from a copy so the checkout, its vendor tree and the caller's
  # NIMBLE_DIR/cache are not modified. The copied vendor bundle lets the
  # package's before-install hook resolve offline.
  cp -a "$repo_root/src" "$package_root/src"
  cp "$repo_root/rustcrypto.nimble" "$package_root/rustcrypto.nimble"
  # The checked-in vendor manifests may predate the next package version.
  # Align only the temporary copy so the offline install exercises the
  # inventory instead of rebuilding/downloading a matching bundle.
  python3 - "$package_root/rustcrypto.nimble" \
    "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi" >"$out_dir/nimble-version.log" 2>&1 <<'PY'
import json
import pathlib
import re
import sys

nimble = pathlib.Path(sys.argv[1])
vendor = pathlib.Path(sys.argv[2])
versions = set()
for manifest in vendor.glob("*/release/manifest.json"):
    try:
        versions.add(json.loads(manifest.read_text(encoding="utf-8")).get("packageVersion"))
    except (OSError, ValueError):
        pass
if len(versions) == 1 and None not in versions:
    version = versions.pop()
    text = nimble.read_text(encoding="utf-8")
    text = re.sub(
        r'(?m)^version\s*=\s*"[^"]*"',
        f'version       = "{version}"',
        text,
        count=1,
    )
    nimble.write_text(text, encoding="utf-8")
    print(f"temporary package version aligned to vendor manifest: {version}")
else:
    print(f"vendor manifest versions: {sorted(str(item) for item in versions)}")
PY
  if (
    cd "$package_root"
    XDG_CACHE_HOME="$cache_home" NIMBLE_DIR="$nimble_home" \
      timeout 600 nimble install -y --offline --nimbleDir:"$nimble_home"
  ) >"$install_log" 2>&1; then
    installed_dir="$(find "$nimble_home/pkgs" "$nimble_home/pkgs2" \
      -maxdepth 1 -type d -name 'rustcrypto-*' 2>/dev/null | head -n 1)"
    if [[ -z "$installed_dir" || ! -d "$installed_dir/rustcrypto" ]]; then
      cat "$install_log" | tee -a "$report"
      fail "nim-install-inventory (nimble install succeeded but installed package was not found)"
    elif python3 - "$installed_dir" >"$install_report" 2>&1 <<'PY'
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
package = root / "rustcrypto"
problems = []
for relative in (
    "algorithm/plonky3_app_compat.nim",
    "algorithm/ffi/plonky3_app.nim",
):
    if (package / relative).exists():
        problems.append(f"removed module is installed: rustcrypto/{relative}")
for path in package.rglob("*.nim"):
    relative = path.relative_to(package).as_posix()
    if "plonky3_app_compat" in relative or "plonky3_app_raw" in relative:
        problems.append(f"example/compat module is installed: rustcrypto/{relative}")
    if "plonky3_app_example" in relative:
        problems.append(f"example adapter is installed: rustcrypto/{relative}")
for required in ("algorithm/plonky3_app.nim", "algorithm/plonky3_app_provider.nim"):
    if not (package / required).is_file():
        problems.append(f"generic module is missing from the installed package: rustcrypto/{required}")
if problems:
    print("\n".join(problems))
    sys.exit(1)
print("installed Nim package contains the generic backend and no obsolete/example application modules")
PY
    then
      cat "$install_report" | tee -a "$report"
      pass "nim-install-inventory"
    else
      cat "$install_report" | tee -a "$report"
      fail "nim-install-inventory (installed package leaks the obsolete/example application API)"
    fi
  else
    cat "$install_log" | tee -a "$report"
    skip "nim-install-inventory (nimble install could not run offline in this environment; static audit above is mandatory)"
  fi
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
