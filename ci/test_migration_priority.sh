#!/usr/bin/env bash
# Branch 115/124/129 / ADR-0114 Stage D: migration priority & BN254 boundary gate.
#
# Policy (0.4.0 breaking cutover):
#   (a) standalone BN254 positive:
#       Cargo feature bn254 exists with only ark-bn254/ark-ff/ark-ec,
#       minimal,bn254 closure contains those deps and excludes retired
#       backends, a real native standalone bn254 bundle validates, and a Nim
#       consumer with -d:rustcryptoBn254 links/runs.
#   (b) non-BN254 dependency-zero positive:
#       default/full/minimal/minimal+plonky3/minimal+zakura/minimal+BLS
#       closures contain no ark-bn254 and no retired backend packages;
#       source/path/Cargo/manifest/Nim alias audit is bounded by the small
#       explicit allowlist in ci/bn254_legacy_files.txt (standalone BN254
#       implementation, pure field_profile, diagnostics, negative tests/gate);
#       archives.json has no retired 7 IDs and only bn254/bn254_field optional.
#   (c) retired backend rejection:
#       retired Cargo features fail as unknown features, retired Nim defines
#       warn with the replacement and fail compile, retired Nim modules fail
#       import with a removed diagnostic, standard/bn254 bundles have no
#       retired ABI roots, the manifest validator rejects synthetic retired
#       archive IDs/roots/retired profiles/wrong bn254 archive sets, and
#       release assets/workflows/scripts do not publish retired BN254 assets
#       or reference retired features/defines outside documented gate/negative
#       allowlist entries.
#   Plus a synthetic negative self-test of this gate itself (default and
#   --self-test). RUN_PROFILE_TESTS=1 runs the three preferred-profile KAT
#   suites (Goldilocks/Zakura/BLS) and records the scope summary.
#
# Usage:
#   bash ci/test_migration_priority.sh
#   bash ci/test_migration_priority.sh --self-test
#   bash ci/test_migration_priority.sh --static-only
#   RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh
#
# Optional:
#   MIGRATION_PRIORITY_SUMMARY=/path/to/summary.txt  append the scope summary
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
allowlist="$repo_root/ci/bn254_legacy_files.txt"
validator="$repo_root/ci/validate_rustcrypto_ffi_bundle.sh"

mode="full"
case "${1:-}" in
  "")
    ;;
  --self-test)
    mode="self-test"
    ;;
  --static-only)
    mode="static"
    ;;
  -h|--help)
    sed -n '1,50p' "$0"
    exit 0
    ;;
  *)
    echo "test_migration_priority: unknown argument: $1" >&2
    exit 2
    ;;
esac
if [[ $# -gt 1 ]]; then
  echo "test_migration_priority: unexpected extra arguments" >&2
  exit 2
fi

run_checker() {
  python3 - "$1" "$repo_root" "$allowlist" "$validator" <<'PY'
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

mode, repo_root_arg, allowlist_arg, validator_arg = sys.argv[1:5]
repo_root = pathlib.Path(repo_root_arg).resolve()
allowlist_path = pathlib.Path(allowlist_arg).resolve()
validator_path = pathlib.Path(validator_arg).resolve()

RETIRED_ARCHIVE_IDS = {
    "poseidon",
    "poseidon2",
    "groth16",
    "groth16_prover",
    "plonk_bn254",
    "halo2_kzg",
    "halo2_ipa",
}
RETIRED_ROOT_PREFIXES = (
    "rustcrypto_poseidon_",
    "rustcrypto_poseidon2_",
    "rustcrypto_groth16_bn254_",
    "rustcrypto_plonk_bn254_",
    "rustcrypto_halo2_kzg_",
    "rustcrypto_halo2_ipa_",
    "rustcrypto_halo2_",
)
RETIRED_FEATURES = {
    "bn254-legacy",
    "bn254-field-only",
    "halo2-ipa-verify-only",
    "halo2-ipa-params-cache",
    "halo2-ipa-params-artifact",
    "halo2-ipa-params-artifact-multi",
    "halo2-ipa-params-artifact-required",
    "halo2-ipa-params-artifact-multi-verifier-only",
}
RETIRED_DEFINES = ("rustcryptoBn254Legacy", "rustcryptoBn254FieldOnly")
RETIRED_BACKEND_PACKAGES = {
    "genshi-core",
    "genshi-math",
    "snark-verifier",
    "halo2-axiom",
    "light-poseidon",
}
BN254_FEATURE_DEPS = {"dep:ark-bn254", "dep:ark-ff", "dep:ark-ec"}

ALIAS_RE = re.compile(
    r"(?:"
    r"bn254|bn256|alt_bn128|altbn128|ark[_-]?bn254|"
    r"halo2curves::bn(?:254|256)|bn254_x5|poseidon_bn254|poseidon2_bn254|"
    r"groth16_bn254|plonk_bn254|halo2_kzg|halo2_ipa|halo2[_-]axiom|"
    r"genshi[_-]?core|genshi[_-]?math|snark[_-]verifier|light[_-]?poseidon"
    r")",
    re.IGNORECASE,
)
RETIRED_TOKEN_PATTERNS = [
    re.compile(r"bn254-legacy", re.IGNORECASE),
    re.compile(r"bn254-field-only", re.IGNORECASE),
    re.compile(r"halo2-ipa-[a-z0-9-]+", re.IGNORECASE),
    re.compile(r"rustcryptoBn254Legacy"),
    re.compile(r"rustcryptoBn254FieldOnly"),
    re.compile(r"rustcrypto-ffi-bn254-legacy(?:-|$)"),
    re.compile(r"rustcrypto-ffi-bn254-field-only(?:-|$)"),
    re.compile(r"(?:fetch|build|test)RustFfiBn254(?:Legacy|FieldOnly)"),
    re.compile(
        r"librust_crypto_ffi_(?:poseidon|poseidon2|groth16|groth16_prover|"
        r"plonk_bn254|halo2_kzg|halo2_ipa)\.a"
    ),
    re.compile(
        r"rustcrypto-ffi-(?:poseidon|poseidon2|groth16|groth16_prover|"
        r"plonk_bn254|halo2_kzg|halo2_ipa)(?:-|$)"
    ),
    re.compile(
        r"(?:--profile(?:-label)?[=\s]+|\bprofile(?:[=:]\s*|[\s]+)[\"']?)"
        r"(?:legacy|field-only)\b",
        re.IGNORECASE,
    ),
]

checks = 0
failures = 0


def ok(label: str) -> None:
    global checks
    checks += 1
    print(f"PASS: {label}", flush=True)


def bad(label: str, detail: str) -> None:
    global checks, failures
    checks += 1
    failures += 1
    print(f"FAIL: {label}: {detail}", file=sys.stderr, flush=True)


def check(label: str, passed: bool, detail: str = "") -> None:
    if passed:
        ok(label)
    else:
        bad(label, detail)


def parse_allowlist(path: pathlib.Path, *, check_exists: bool) -> tuple[set[str], list[str]]:
    errors: list[str] = []
    entries: set[str] = set()
    if not path.is_file():
        return entries, [f"allowlist is missing: {path}"]
    root = repo_root if check_exists else path.parent
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("./"):
            line = line[2:]
        if any(ch in line for ch in ("*", "?", "[", "]", "\\")):
            errors.append(f"{path}:{lineno}: blanket/glob allowlist entries are forbidden: {raw!r}")
            continue
        if line.endswith("/"):
            errors.append(f"{path}:{lineno}: directory allowlist entries are forbidden: {line!r}")
            continue
        if line in entries:
            errors.append(f"{path}:{lineno}: duplicate allowlist entry: {line}")
            continue
        entries.add(line)
        if check_exists and not (root / line).is_file():
            errors.append(f"{path}:{lineno}: allowlist entry is not a tracked file: {line}")
    if not entries:
        errors.append(f"allowlist is empty: {path}")
    return entries, errors


def strip_comments(text: str, suffix: str) -> str:
    if suffix == ".json":
        return text
    if suffix == ".rs":
        out: list[str] = []
        i = 0
        n = len(text)
        state = "code"
        while i < n:
            ch = text[i]
            nxt = text[i + 1] if i + 1 < n else ""
            if state == "code":
                if ch == '"':
                    state = "string"
                    out.append(ch)
                    i += 1
                elif ch == "/" and nxt == "/":
                    state = "line"
                    i += 2
                elif ch == "/" and nxt == "*":
                    state = "block"
                    i += 2
                else:
                    out.append(ch)
                    i += 1
            elif state == "string":
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                elif ch == '"':
                    state = "code"
                    i += 1
                else:
                    i += 1
            elif state == "line":
                if ch == "\n":
                    out.append("\n")
                    state = "code"
                i += 1
            else:  # block
                if ch == "*" and nxt == "/":
                    state = "code"
                    i += 2
                elif ch == "\n":
                    out.append("\n")
                    i += 1
                else:
                    i += 1
        return "".join(out)
    # Nim/Python/Shell/YAML/TOML: strip # comments outside simple strings.
    out_lines: list[str] = []
    for line in text.splitlines(keepends=True):
        in_single = False
        in_double = False
        escaped = False
        cut = None
        for index, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and (in_single or in_double):
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                cut = index
                break
        out_lines.append(line if cut is None else line[:cut] + "\n")
    return "".join(out_lines)


def collect_production_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for relative_dir in ("rustcrypto-ffi/src", "src"):
        directory = root / relative_dir
        if directory.is_dir():
            for path in sorted(directory.rglob("*")):
                if path.is_file() and path.suffix in {".rs", ".nim"}:
                    files.append(path)
    for relative in (
        "rustcrypto-ffi/Cargo.toml",
        "rustcrypto-ffi/Cargo.lock",
        "rustcrypto-ffi/tools/archives.json",
        "rustcrypto.nimble",
    ):
        path = root / relative
        if path.is_file():
            files.append(path)
    return files


def scan_production_aliases(
    root: pathlib.Path, allow: set[str]
) -> list[str]:
    errors: list[str] = []
    for path in collect_production_files(root):
        rel = path.relative_to(root).as_posix()
        if ALIAS_RE.search(rel) and rel not in allow:
            errors.append(f"non-allowlisted BN254/retired alias in path: {rel}")
        if rel in allow:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"production source is not UTF-8: {rel}")
            continue
        stripped = strip_comments(text, path.suffix)
        for lineno, line in enumerate(stripped.splitlines(), 1):
            match = ALIAS_RE.search(line)
            if match:
                errors.append(
                    f"non-allowlisted BN254/retired alias in {rel}:{lineno}: {match.group(0)!r}"
                )
    return errors


def iter_scan_files(root: pathlib.Path):
    skip_dirs = {
        ".git",
        ".agent",
        "target",
        "dist",
        "build",
        "vendor",
        "node_modules",
        "__pycache__",
        ".nimcache",
        "docs",
        "tests",
        "third_party",
    }
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            name for name in dirnames if name not in skip_dirs
        )
        for filename in sorted(filenames):
            path = pathlib.Path(dirpath) / filename
            if path.is_symlink():
                continue
            yield path


def scan_retired_tokens(root: pathlib.Path, allow: set[str]) -> list[str]:
    errors: list[str] = []
    for path in iter_scan_files(root):
        rel = path.relative_to(root).as_posix()
        if rel in allow:
            continue
        if path.suffix in {".a", ".o", ".so", ".dylib", ".wasm", ".png", ".gz", ".tar", ".sha256", ".md"}:
            continue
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
        stripped = strip_comments(text, path.suffix)
        for pattern in RETIRED_TOKEN_PATTERNS:
            match = pattern.search(stripped)
            if match:
                errors.append(
                    f"retired BN254 reference in {rel}: {match.group(0)!r}"
                )
                break
    return errors


def validate_archives_json(path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except Exception as error:  # noqa: BLE001
        return [f"failed to parse archives.json: {error}"]
    algorithms = config.get("algorithms")
    if not isinstance(algorithms, list) or not algorithms:
        return ["archives.json algorithms must be a non-empty array"]
    entries: dict[str, dict] = {}
    for entry in algorithms:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            errors.append(f"archives.json has malformed algorithm entry: {entry!r}")
            continue
        archive_id = entry["id"]
        if archive_id in entries:
            errors.append(f"archives.json has duplicate archive id: {archive_id}")
        entries[archive_id] = entry
    retired_present = sorted(RETIRED_ARCHIVE_IDS & set(entries))
    if retired_present:
        errors.append(f"archives.json still lists retired archive ids: {retired_present}")
    for archive_id in ("bn254", "bn254_field"):
        entry = entries.get(archive_id)
        if entry is None:
            errors.append(f"archives.json missing standalone archive {archive_id}")
        elif entry.get("optional") is not True:
            errors.append(f"archives.json must mark {archive_id} optional=true")
    field_profile = entries.get("field_profile")
    if field_profile is None:
        errors.append("archives.json missing field_profile archive")
    elif field_profile.get("optional") is True:
        errors.append("archives.json must keep field_profile non-optional")
    return errors


def dependency_tables(doc: dict):
    for name in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = doc.get(name)
        if isinstance(table, dict):
            yield name, table
    for target_name, target in (doc.get("target") or {}).items():
        if not isinstance(target, dict):
            continue
        for name in ("dependencies", "dev-dependencies", "build-dependencies"):
            table = target.get(name)
            if isinstance(table, dict):
                yield f"target.{target_name}.{name}", table


def validate_manifest_features(path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception as error:  # noqa: BLE001
        return [f"failed to parse Cargo.toml: {error}"]
    features = doc.get("features")
    if not isinstance(features, dict):
        return ["Cargo.toml has no [features] table"]
    for name in sorted(features):
        if name in RETIRED_FEATURES or name.startswith("halo2-ipa-"):
            errors.append(f"retired Cargo feature remains: {name}")
    if "bn254" not in features:
        errors.append("Cargo feature bn254 is missing")
    else:
        entries = set(features.get("bn254", []))
        missing = sorted(BN254_FEATURE_DEPS - entries)
        extra = sorted(entries - BN254_FEATURE_DEPS)
        if missing:
            errors.append(f"bn254 feature missing deps: {missing}")
        if extra:
            errors.append(f"bn254 feature must contain only ark-bn254/ark-ff/ark-ec: {extra}")
    for feature_name, entries in features.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, str):
                continue
            if feature_name != "bn254":
                if entry == "bn254" or entry == "dep:ark-bn254" or "bn254" in entry.lower():
                    errors.append(f"non-BN254 feature {feature_name} references BN254: {entry}")
            if entry in RETIRED_FEATURES or entry.startswith("halo2-ipa-"):
                errors.append(f"feature {feature_name} references retired feature: {entry}")
            normalized = entry.removeprefix("dep:")
            if normalized in RETIRED_BACKEND_PACKAGES:
                errors.append(f"feature {feature_name} references retired dependency: {entry}")
    default = list(features.get("default", []))
    full = set(features.get("full", []))
    if default != ["full"]:
        errors.append(f"default feature must be ['full'], found {default}")
    for forbidden in ("bn254", "bn254-legacy", "bn254-field-only", "dep:ark-bn254"):
        if forbidden in default or forbidden in full:
            errors.append(f"default/full includes forbidden BN254 entry: {forbidden}")
    if full & RETIRED_FEATURES:
        errors.append(f"full includes retired features: {sorted(full & RETIRED_FEATURES)}")
    for section, table in dependency_tables(doc):
        for dep_name, spec in table.items():
            candidates = {dep_name}
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                candidates.add(spec["package"])
            hits = sorted(candidates & RETIRED_BACKEND_PACKAGES)
            if hits:
                errors.append(f"{section} contains retired backend deps: {hits}")
    patch = doc.get("patch")
    if isinstance(patch, dict):
        for registry, table in patch.items():
            if isinstance(table, dict):
                hits = sorted(set(table) & RETIRED_BACKEND_PACKAGES)
                if hits:
                    errors.append(f"patch.{registry} contains retired entries: {hits}")
    for example in doc.get("example", []) or []:
        if not isinstance(example, dict):
            continue
        name = str(example.get("name", ""))
        if re.search(r"(?:^poseidon|^groth16_fixture$|^groth16_prover$|^plonk_fixture$|^plonk_bn254$|^halo2_)", name, re.I):
            errors.append(f"retired BN254 example remains: {name}")
        required = list(example.get("required-features", []))
        for feature in required:
            if feature in RETIRED_FEATURES or feature.startswith("halo2-ipa-"):
                errors.append(f"example {name} requires retired feature: {feature}")
            elif feature not in features:
                errors.append(f"example {name} requires unknown feature: {feature}")
    return errors


def write_bundle(
    out_dir: pathlib.Path,
    *,
    profile: str,
    algorithms: list[str],
    symbols_by_archive: dict[str, list[str]],
    common_symbols: list[str] | None = None,
    target: str = "linux-x86_64",
    version: str = "0.4.0",
) -> pathlib.Path:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    common_symbols = list(common_symbols or [])
    archives: dict[str, dict] = {}
    owners: dict[str, str] = {}
    archive_ids = list(algorithms) + ["common"]
    for archive_id in archive_ids:
        symbols = list(symbols_by_archive.get(archive_id, [])) if archive_id != "common" else common_symbols
        file_name = f"librust_crypto_ffi_{archive_id}.a"
        data = f"fixture-archive:{archive_id}\n".encode()
        (out_dir / file_name).write_bytes(data)
        archives[archive_id] = {
            "file": file_name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "objectCount": 1,
            "symbols": symbols,
        }
        for symbol in symbols:
            if symbol in owners:
                raise AssertionError(f"duplicate fixture symbol {symbol}")
            owners[symbol] = archive_id
    manifest = {
        "schemaVersion": 1,
        "package": "rustcrypto-ffi",
        "packageVersion": version,
        "target": target,
        "cargoTarget": target,
        "profile": profile,
        "commonArchive": "common",
        "algorithms": list(algorithms),
        "archives": archives,
        "symbolOwners": owners,
    }
    path = out_dir / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


VALID_STANDARD_SYMBOLS = {
    "sha256": ["rustcrypto_sha256"],
    "field_profile": [
        "rustcrypto_field_profile_canonical_len",
        "rustcrypto_field_profile_validate",
    ],
}
VALID_BN254_SYMBOLS = {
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
    "field_profile": list(VALID_STANDARD_SYMBOLS["field_profile"]),
}


def make_valid_standard(out_dir: pathlib.Path, profile: str = "release") -> pathlib.Path:
    return write_bundle(
        out_dir,
        profile=profile,
        algorithms=["sha256", "field_profile"],
        symbols_by_archive=VALID_STANDARD_SYMBOLS,
    )


def make_valid_bn254(out_dir: pathlib.Path, profile: str = "bn254") -> pathlib.Path:
    return write_bundle(
        out_dir,
        profile=profile,
        algorithms=["bn254", "bn254_field", "field_profile"],
        symbols_by_archive=VALID_BN254_SYMBOLS,
    )


def invoke_validator(bundle_dir: pathlib.Path, policy: str, expected_profile: str = ""):
    return subprocess.run(
        [
            "bash",
            str(validator_path),
            str(bundle_dir),
            "linux-x86_64",
            "0.4.0",
            expected_profile,
            policy,
        ],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def expect_validator(bundle_dir: pathlib.Path, policy: str, *, should_pass: bool, label: str, needle: str = ""):
    proc = invoke_validator(bundle_dir, policy)
    if should_pass:
        check(
            f"self-test validator accept: {label}",
            proc.returncode == 0,
            f"exit={proc.returncode}: {proc.stderr.strip()}",
        )
    else:
        detail = f"exit={proc.returncode} output={(proc.stdout + proc.stderr).strip()[:300]}"
        passed = proc.returncode != 0 and (not needle or needle.lower() in (proc.stdout + proc.stderr).lower())
        check(f"self-test validator reject: {label}", passed, detail)


def run_self_test() -> None:
    if not validator_path.is_file():
        bad("self-test validator exists", f"missing {validator_path}")
        return

    with tempfile.TemporaryDirectory(prefix="migration-priority-self-test-") as raw:
        root = pathlib.Path(raw)

        # --- validator positive fixtures ---
        std_dir = root / "standard-ok"
        make_valid_standard(std_dir)
        expect_validator(std_dir, "standard", should_pass=True, label="valid standard bundle")
        expect_validator(std_dir, "any", should_pass=True, label="valid standard bundle under any")

        bn_dir = root / "bn254-ok"
        make_valid_bn254(bn_dir)
        expect_validator(bn_dir, "bn254", should_pass=True, label="valid standalone bn254 bundle")
        expect_validator(bn_dir, "any", should_pass=True, label="valid standalone bn254 bundle under any")
        expect_validator(
            bn_dir, "standard", should_pass=False, label="standard policy rejects bn254 bundle", needle="standard"
        )
        expect_validator(
            std_dir, "bn254", should_pass=False, label="bn254 policy rejects standard bundle", needle="bn254"
        )

        # --- BN254 archive/root injection into standard bundle ---
        std_bn_archive = root / "standard-bn254-archive"
        write_bundle(
            std_bn_archive,
            profile="release",
            algorithms=["sha256", "field_profile", "bn254"],
            symbols_by_archive={**VALID_STANDARD_SYMBOLS, "bn254": ["rustcrypto_bn254_g1_validate"]},
        )
        expect_validator(
            std_bn_archive,
            "standard",
            should_pass=False,
            label="BN254 archive injected into standard bundle",
            needle="bn254",
        )
        std_bn_root = root / "standard-bn254-root"
        write_bundle(
            std_bn_root,
            profile="release",
            algorithms=["sha256", "field_profile"],
            symbols_by_archive={
                **VALID_STANDARD_SYMBOLS,
                "sha256": ["rustcrypto_sha256", "rustcrypto_bn254_g1_validate"],
            },
        )
        expect_validator(
            std_bn_root,
            "standard",
            should_pass=False,
            label="BN254 root injected into standard bundle",
            needle="bn254",
        )

        # --- retired archive IDs rejected under every policy ---
        for retired_id in sorted(RETIRED_ARCHIVE_IDS):
            retired_dir = root / f"retired-id-{retired_id}"
            write_bundle(
                retired_dir,
                profile="release",
                algorithms=["sha256", "field_profile", retired_id],
                symbols_by_archive={**VALID_STANDARD_SYMBOLS, retired_id: []},
            )
            expect_validator(
                retired_dir,
                "any",
                should_pass=False,
                label=f"retired archive id {retired_id} (any)",
                needle="retired",
            )
            expect_validator(
                retired_dir,
                "standard",
                should_pass=False,
                label=f"retired archive id {retired_id} (standard)",
                needle="retired",
            )

        # --- retired ABI root prefixes rejected under every policy ---
        for prefix in RETIRED_ROOT_PREFIXES:
            retired_root_dir = root / f"retired-root-{prefix.rstrip('_')}"
            bad_symbol = prefix + "fixture"
            write_bundle(
                retired_root_dir,
                profile="release",
                algorithms=["sha256", "field_profile"],
                symbols_by_archive={
                    **VALID_STANDARD_SYMBOLS,
                    "sha256": ["rustcrypto_sha256", bad_symbol],
                },
            )
            expect_validator(
                retired_root_dir,
                "any",
                should_pass=False,
                label=f"retired root prefix {prefix}",
                needle="retired",
            )

        # --- retired profile labels/policies rejected ---
        retired_profile_dir = root / "retired-profile"
        make_valid_standard(retired_profile_dir, profile="legacy")
        expect_validator(
            retired_profile_dir,
            "any",
            should_pass=False,
            label="retired manifest profile legacy",
            needle="retired",
        )
        for retired_policy in ("legacy", "field-only"):
            proc = invoke_validator(std_dir, retired_policy)
            check(
                f"self-test validator rejects retired policy {retired_policy}",
                proc.returncode != 0 and "invalid policy" in proc.stderr.lower(),
                f"exit={proc.returncode} stderr={proc.stderr.strip()[:200]}",
            )

        # --- wrong standalone bn254 archive sets ---
        missing_dir = root / "bn254-missing-field-profile"
        write_bundle(
            missing_dir,
            profile="bn254",
            algorithms=["bn254", "bn254_field"],
            symbols_by_archive={
                "bn254": VALID_BN254_SYMBOLS["bn254"],
                "bn254_field": VALID_BN254_SYMBOLS["bn254_field"],
            },
        )
        expect_validator(
            missing_dir,
            "bn254",
            should_pass=False,
            label="bn254 bundle missing field_profile",
            needle="missing",
        )

        extra_dir = root / "bn254-extra-algorithm"
        write_bundle(
            extra_dir,
            profile="bn254",
            algorithms=["bn254", "bn254_field", "field_profile", "blake2"],
            symbols_by_archive={**VALID_BN254_SYMBOLS, "blake2": ["rustcrypto_blake2b_512"]},
        )
        expect_validator(
            extra_dir,
            "bn254",
            should_pass=False,
            label="bn254 bundle with non-BN254 blake2 archive",
            needle="bn254",
        )

        missing_root_dir = root / "bn254-missing-root"
        write_bundle(
            missing_root_dir,
            profile="bn254",
            algorithms=["bn254", "bn254_field", "field_profile"],
            symbols_by_archive={
                "bn254": ["rustcrypto_bn254_fr_validate", "rustcrypto_bn254_g1_validate"],
                "bn254_field": VALID_BN254_SYMBOLS["bn254_field"],
                "field_profile": VALID_BN254_SYMBOLS["field_profile"],
            },
        )
        expect_validator(
            missing_root_dir,
            "bn254",
            should_pass=False,
            label="bn254 bundle missing required g2 root",
            needle="bn254",
        )

        retired_in_bn = root / "bn254-retired-backend"
        write_bundle(
            retired_in_bn,
            profile="bn254",
            algorithms=["bn254", "bn254_field", "field_profile", "poseidon"],
            symbols_by_archive={**VALID_BN254_SYMBOLS, "poseidon": []},
        )
        expect_validator(
            retired_in_bn,
            "bn254",
            should_pass=False,
            label="standalone bn254 bundle with retired backend",
            needle="retired",
        )

        # --- production alias audit positives/negatives ---
        source_root = root / "source-tree"
        files = {
            "rustcrypto-ffi/src/bn254.rs": "pub const G1_LEN: usize = 64;\n",
            "rustcrypto-ffi/src/bn254_field.rs": "pub const FR_LEN: usize = 32;\n",
            "rustcrypto-ffi/src/field_profile.rs": "// bn254 profile id 1 pure codec\npub const P: u32 = 1;\n",
            "rustcrypto-ffi/src/bls.rs": "use ark_bls12_381::Fr;\n",
            "rustcrypto-ffi/src/pasta.rs": "pub const PALLAS: u32 = 1;\n",
            "rustcrypto-ffi/src/goldilocks.rs": "pub const GOLD: u32 = 1;\n",
            "src/rustcrypto/algorithm/bn254.nim": "proc validate() = discard\n",
            "src/rustcrypto/algorithm/bn254_field.nim": "proc field() = discard\n",
            "src/rustcrypto/algorithm/field_profile.nim": "# bn254 fr profile 1 pure codec\nconst P = 1\n",
            "src/rustcrypto/algorithm/zakura.nim": "## Pasta IPA\n",
            "src/rustcrypto/algorithm/plonky3_app.nim": "## Goldilocks FRI\n",
        }
        for relative, content in files.items():
            path = source_root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        allow = {
            "rustcrypto-ffi/src/bn254.rs",
            "rustcrypto-ffi/src/bn254_field.rs",
            "rustcrypto-ffi/src/field_profile.rs",
            "src/rustcrypto/algorithm/bn254.nim",
            "src/rustcrypto/algorithm/bn254_field.nim",
            "src/rustcrypto/algorithm/field_profile.nim",
        }
        check(
            "self-test alias audit accepts valid standalone/pure/BLS/Pasta/Goldilocks",
            not scan_production_aliases(source_root, allow),
            str(scan_production_aliases(source_root, allow)),
        )

        bls_path = source_root / "rustcrypto-ffi/src/bls.rs"
        bls_path.write_text("use ark_bn254::Fr;\n", encoding="utf-8")
        check(
            "self-test alias audit rejects BN254 import in non-BN254 Rust source",
            bool(scan_production_aliases(source_root, allow)),
        )
        bls_path.write_text("use ark_bls12_381::Fr;\n", encoding="utf-8")

        shim = source_root / "src/rustcrypto/algorithm/bls.nim"
        shim.write_text("import rustcrypto/algorithm/bn254\n", encoding="utf-8")
        check(
            "self-test alias audit rejects BN254 import in non-BN254 Nim source",
            bool(scan_production_aliases(source_root, allow)),
        )
        shim.write_text("## comment mentions bn254\nproc ok() = discard\n", encoding="utf-8")
        check(
            "self-test alias audit ignores comment-only metadata",
            not scan_production_aliases(source_root, allow),
            str(scan_production_aliases(source_root, allow)),
        )
        shim.write_text("proc ok() = discard\n", encoding="utf-8")

        path_only = source_root / "src/rustcrypto/algorithm/bn254_shim.nim"
        path_only.write_text("proc ok() = discard\n", encoding="utf-8")
        check(
            "self-test alias audit rejects non-allowlisted BN254 path",
            bool(scan_production_aliases(source_root, allow)),
        )
        path_only.unlink()

        # --- manifest feature audit ---
        manifest_root = root / "manifest-tree"
        manifest_root.mkdir()
        valid_manifest = """\
[package]
name = "fixture"
version = "0.4.0"
edition = "2024"

[dependencies]
ark-bn254 = { version = "0.5.0", optional = true }
ark-ff = { version = "0.5.0", optional = true }
ark-ec = { version = "0.5.0", optional = true }
ark-bls12-381 = { version = "0.5.0", optional = true }
ark-groth16 = { version = "0.5.0", optional = true }
ark-serialize = { version = "0.5.0", optional = true }
ark-r1cs-std = { version = "0.5", optional = true }

[features]
default = ["full"]
full = []
minimal = []
bn254 = ["dep:ark-bn254", "dep:ark-ff", "dep:ark-ec"]
plonky3 = []
zakura = []
groth16-bls12381 = ["dep:ark-bls12-381", "dep:ark-ec", "dep:ark-ff", "dep:ark-groth16", "dep:ark-serialize"]
groth16-bls12381-prover = ["groth16-bls12381", "dep:ark-r1cs-std"]

[[example]]
name = "groth16_bls12381_external_vector"
required-features = ["groth16-bls12381"]

[[example]]
name = "groth16_bls12381_hash_bench"
required-features = ["groth16-bls12381-prover"]
"""
        manifest_file = manifest_root / "Cargo.toml"
        manifest_file.write_text(valid_manifest, encoding="utf-8")
        check(
            "self-test manifest audit accepts valid non-BN254/BLS config",
            not validate_manifest_features(manifest_file),
            str(validate_manifest_features(manifest_file)),
        )
        for label, mutated in (
            ("plonky3 feature pulling ark-bn254", valid_manifest.replace('plonky3 = []', 'plonky3 = ["dep:ark-bn254"]')),
            ("full including bn254", valid_manifest.replace('full = []', 'full = ["bn254"]')),
            ("retired bn254-legacy feature", valid_manifest.replace('minimal = []', 'minimal = []\nbn254-legacy = ["dep:ark-bn254"]')),
            ("retired backend dependency", valid_manifest.replace("[dependencies]\n", '[dependencies]\ngenshi-core = { version = "0.3.0", optional = true }\n')),
            ("retired BN254 example", valid_manifest + '\n[[example]]\nname = "poseidon1_smoke"\nrequired-features = ["minimal"]\n'),
        ):
            manifest_file.write_text(mutated, encoding="utf-8")
            check(
                f"self-test manifest audit rejects {label}",
                bool(validate_manifest_features(manifest_file)),
            )
        manifest_file.write_text(valid_manifest, encoding="utf-8")

        # --- archives.json audit ---
        archives_file = manifest_root / "archives.json"
        valid_archives = {
            "schemaVersion": 1,
            "commonArchive": "common",
            "algorithms": [
                {"id": "sha256", "optional": False},
                {"id": "bn254", "optional": True},
                {"id": "bn254_field", "optional": True},
                {"id": "field_profile", "optional": False},
            ],
        }
        archives_file.write_text(json.dumps(valid_archives), encoding="utf-8")
        check(
            "self-test archives.json audit accepts standalone/field_profile contract",
            not validate_archives_json(archives_file),
            str(validate_archives_json(archives_file)),
        )
        bad_archives = {
            **valid_archives,
            "algorithms": valid_archives["algorithms"] + [{"id": "poseidon", "optional": True}],
        }
        archives_file.write_text(json.dumps(bad_archives), encoding="utf-8")
        check(
            "self-test archives.json audit rejects retired archive id",
            bool(validate_archives_json(archives_file)),
        )
        bad_archives = {
            **valid_archives,
            "algorithms": [
                {"id": "sha256", "optional": False},
                {"id": "bn254", "optional": False},
                {"id": "bn254_field", "optional": True},
                {"id": "field_profile", "optional": False},
            ],
        }
        archives_file.write_text(json.dumps(bad_archives), encoding="utf-8")
        check(
            "self-test archives.json audit rejects non-optional bn254",
            bool(validate_archives_json(archives_file)),
        )

        # --- retired token/asset scan ---
        token_root = root / "token-tree"
        token_root.mkdir()
        (token_root / ".github/workflows").mkdir(parents=True)
        valid_release = token_root / ".github/workflows/release.yml"
        valid_release.write_text(
            "assets: rustcrypto-ffi-bn254-v1-linux-x86_64.tar.gz\n"
            "run: bash ci/build_test_archives.sh --no-default-features --features minimal,bn254 --profile-label bn254 --policy bn254\n",
            encoding="utf-8",
        )
        check(
            "self-test retired token scan accepts valid standalone bn254 asset",
            not scan_retired_tokens(token_root, set()),
            str(scan_retired_tokens(token_root, set())),
        )
        retired_release = token_root / ".github/workflows/test.yml"
        retired_release.write_text(
            "asset: rustcrypto-ffi-bn254-legacy-v1-linux-x86_64.tar.gz\n"
            "run: cargo check --features bn254-legacy\n",
            encoding="utf-8",
        )
        check(
            "self-test retired token scan rejects retired asset/feature",
            bool(scan_retired_tokens(token_root, set())),
        )
        retired_release.unlink()

        gate_script = token_root / "ci/test_retired_bn254_rejection.sh"
        gate_script.parent.mkdir(parents=True)
        gate_script.write_text("grep -q 'bn254-legacy' script\n", encoding="utf-8")
        check(
            "self-test retired token scan allows explicitly allowlisted gate",
            not scan_retired_tokens(token_root, {"ci/test_retired_bn254_rejection.sh"}),
        )


def run_real_static() -> None:
    crate_dir = repo_root / "rustcrypto-ffi"
    allow, allow_errors = parse_allowlist(allowlist_path, check_exists=True)
    for error in allow_errors:
        bad("allowlist contract", error)
    if not allow_errors:
        ok(f"allowlist is explicit and all {len(allow)} entries exist")

    if (crate_dir / "tools/archives.json").is_file():
        errors = validate_archives_json(crate_dir / "tools/archives.json")
        if errors:
            for error in errors:
                bad("archives.json opt-in flags", error)
        else:
            ok("archives.json has no retired 7 IDs and keeps bn254 optional / field_profile standard")

    if (crate_dir / "Cargo.toml").is_file():
        errors = validate_manifest_features(crate_dir / "Cargo.toml")
        if errors:
            for error in errors:
                bad("Cargo manifest feature contract", error)
        else:
            ok("Cargo manifest: bn254 standalone; full/default and retired features bounded")

    alias_errors = scan_production_aliases(repo_root, allow)
    if alias_errors:
        for error in alias_errors[:30]:
            bad("production BN254 alias audit", error)
        if len(alias_errors) > 30:
            bad("production BN254 alias audit", f"... {len(alias_errors) - 30} more")
    else:
        ok("production source/path/Cargo/manifest alias audit clean or explicitly allowlisted")

    retired_errors = scan_retired_tokens(repo_root, allow)
    if retired_errors:
        for error in retired_errors[:30]:
            bad("retired BN254 token/asset audit", error)
        if len(retired_errors) > 30:
            bad("retired BN254 token/asset audit", f"... {len(retired_errors) - 30} more")
    else:
        ok("no retired BN254 features/defines/assets outside gate/negative allowlist")


if mode == "self-test":
    run_self_test()
elif mode == "static":
    run_real_static()
else:
    bad("checker mode", f"unsupported internal mode: {mode}")

print(f"migration priority python: {checks} checks, {failures} failure(s)", flush=True)
raise SystemExit(1 if failures else 0)
PY
}

if [[ "$mode" == "self-test" ]]; then
  run_checker self-test
  python3 "$repo_root/ci/test_cargo_closure.py"
  echo "PASS: migration priority synthetic self-test"
  exit 0
fi

if [[ "$mode" == "static" ]]; then
  run_checker static
  echo "PASS: migration priority static audit"
  exit 0
fi

# Full gate.
for tool in cargo python3 nm nim; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "FAIL: $tool is required" >&2
    exit 1
  }
done

echo "==> 1. Static audit (manifest, archives.json, aliases, retired tokens)"
run_checker static

echo "==> 2. Synthetic negative self-test of this gate"
run_checker self-test
python3 "$repo_root/ci/test_cargo_closure.py"

crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/migration-priority.XXXXXX")"

std_profile="stage-d-standard-$$"
std_dir="$crate_dir/dist/linux-x86_64/$std_profile"
bn254_dir="$crate_dir/dist/linux-x86_64/bn254"
bn254_vendor="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/bn254"
cleanup() {
  local status=$?
  rm -rf -- "$tmp"
  rm -rf -- "$std_dir"
  rm -rf -- "$bn254_dir"
  rm -rf -- "$bn254_vendor"
  rm -f -- "$crate_dir/dist/.build-identity/linux-x86_64/bn254.json"
  exit "$status"
}
trap cleanup EXIT

# Shared archive lock helpers (reentrant with build_test_archives.sh).
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "FAIL: failed to acquire shared archive lock" >&2
  exit 1
fi
trap 'status=$?; shared_archive_lock_release; rm -rf -- "$tmp" "$std_dir" "$bn254_dir" "$bn254_vendor"; rm -f -- "$crate_dir/dist/.build-identity/linux-x86_64/bn254.json"; exit "$status"' EXIT

tree_contains_pkg() {
  local file="$1" pkg="$2"
  grep -Eq "(^|[^A-Za-z0-9_-])${pkg} v[0-9]" "$file"
}

assert_tree_absent() {
  local file="$1" label="$2" packages="$3" pkg
  for pkg in $packages; do
    if tree_contains_pkg "$file" "$pkg"; then
      echo "FAIL: feature closure '$label' enables forbidden package '$pkg'" >&2
      exit 1
    fi
  done
}

assert_tree_present() {
  local file="$1" label="$2" packages="$3" pkg
  for pkg in $packages; do
    if ! tree_contains_pkg "$file" "$pkg"; then
      echo "FAIL: feature closure '$label' is missing required package '$pkg'" >&2
      exit 1
    fi
  done
}

run_tree_closure() {
  # <label> <default|no-default> <features-or-empty> <forbidden-packages>
  local label="$1" mode_arg="$2" features="$3" forbidden="$4"
  local safe_label="${label//[^A-Za-z0-9_.-]/_}"
  local tree_file="$tmp/tree-$safe_label.txt"
  local args=(tree --locked)
  if [[ "$mode_arg" == "no-default" ]]; then
    args+=(--no-default-features --features "$features")
  fi
  local host target edges validation=non-bn254
  local graph_log_dir="${CARGO_CLOSURE_LOG_DIR:-$repo_root/build/ci-cargo-closure}"
  mkdir -p "$graph_log_dir"
  host="$(rustc -vV | sed -n 's/^host: //p')"
  [[ -n "$host" ]] || { echo 'FAIL: missing Rust host triple' >&2; exit 1; }
  [[ "$features" == *bn254* ]] && validation=standalone
  for target in "$host" wasm32-wasip1 wasm32-unknown-unknown; do
    for edges in normal,build,features normal,build,dev,features; do
  if ! (cd "$crate_dir" && python3 "$repo_root/ci/cargo_graph.py" "$tree_file" cargo "${args[@]}" --target "$target" -e "$edges") 2>"$tmp/tree.err"; then
    cat "$tmp/tree.err" >&2
    echo "FAIL: cargo tree failed for closure: $label" >&2
    exit 1
  fi
  if ! python3 "$repo_root/ci/cargo_closure.py" "$validation" "$tree_file"; then
    echo "FAIL: graph validation: $label $target $edges" >&2
    exit 1
  fi
  cp "$tree_file" "$graph_log_dir/$safe_label-$target-${edges//,/_}.txt"
  echo "PASS: graph $label $target $edges"
  if [[ "$validation" == standalone ]]; then
    if ! (cd "$crate_dir" && cargo "${args[@]}" --target "$target" -e normal,build,dev -i ark-bn254) >"$tmp/inverse.txt" 2>"$tmp/tree.err"; then
      cat "$tmp/tree.err" >&2
      exit 1
    fi
    python3 "$repo_root/ci/cargo_closure.py" inverse "$tmp/inverse.txt" || exit 1
  fi
    done
  done
  assert_tree_absent "$tree_file" "$label" "$forbidden"
  echo "PASS: feature closure '$label' excludes forbidden BN254/retired packages"
  TREE_LAST_FILE="$tree_file"
}

NON_BN254_FORBIDDEN="ark-bn254 genshi-core genshi-math snark-verifier halo2-axiom light-poseidon"
BN254_FORBIDDEN="genshi-core genshi-math snark-verifier halo2-axiom light-poseidon"

echo "==> 3. cargo metadata and non-BN254 dependency-zero closures"
if ! (cd "$crate_dir" && cargo metadata --locked --no-deps --format-version 1 >/dev/null); then
  echo "FAIL: cargo metadata --locked --no-deps failed" >&2
  exit 1
fi
echo "PASS: cargo metadata --locked --no-deps"

run_tree_closure "default" default "" "$NON_BN254_FORBIDDEN"
run_tree_closure "full" no-default "full" "$NON_BN254_FORBIDDEN"
run_tree_closure "minimal" no-default "minimal" "$NON_BN254_FORBIDDEN"
run_tree_closure "minimal,plonky3" no-default "minimal,plonky3" "$NON_BN254_FORBIDDEN"
run_tree_closure "minimal,zakura" no-default "minimal,zakura" "$NON_BN254_FORBIDDEN"
run_tree_closure "minimal,groth16-bls12381" no-default "minimal,groth16-bls12381" "$NON_BN254_FORBIDDEN"
run_tree_closure "minimal,groth16-bls12381-prover" no-default "minimal,groth16-bls12381-prover" "$NON_BN254_FORBIDDEN"
assert_tree_present "$TREE_LAST_FILE" "minimal,groth16-bls12381-prover" "ark-bls12-381"
for profile in full,plonky3 full,plonky3-verify-only full,zakura full,zakura-verify-only full,groth16-bls12381 full,groth16-bls12381-prover full,bulletproofs-r1cs-poc full,lean-vm full,lean-vm-verify-only; do
  run_tree_closure "$profile" no-default "$profile" "$NON_BN254_FORBIDDEN"
done
echo "PASS: BLS prover closure retains ark-bls12-381"

echo "==> 4. Standalone bn254 cargo closure and check"
run_tree_closure "minimal,bn254" no-default "minimal,bn254" "$BN254_FORBIDDEN"
assert_tree_present "$TREE_LAST_FILE" "minimal,bn254" "ark-bn254 ark-ff ark-ec"
run_tree_closure "full,bn254" no-default "full,bn254" "$BN254_FORBIDDEN"
if ! (cd "$crate_dir" && cargo check --locked --no-default-features \
    --features minimal,bn254 --lib) >"$tmp/check-bn254.log" 2>&1; then
  tail -n 60 "$tmp/check-bn254.log" >&2
  echo "FAIL: cargo check minimal,bn254 failed" >&2
  exit 1
fi
echo "PASS: cargo check minimal,bn254"

echo "==> 5. Standalone native bn254 bundle build/validate and Nim consumer"
bash "$repo_root/ci/build_test_archives.sh" \
  --target linux-x86_64 --no-default-features --features minimal,bn254 \
  --profile-label bn254 --policy bn254 --no-sync
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$bn254_dir" linux-x86_64 "$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$crate_dir/Cargo.toml" | head -n 1)" \
  bn254 bn254

python3 - "$bn254_dir/manifest.json" <<'PY'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if set(manifest.get("archives", {})) != {"bn254", "bn254_field", "field_profile", "common"}:
    raise SystemExit(f"unexpected bn254 archive set: {sorted(manifest.get('archives', {}))}")
if set(manifest.get("algorithms", [])) != {"bn254", "bn254_field", "field_profile"}:
    raise SystemExit(f"unexpected bn254 algorithms: {sorted(manifest.get('algorithms', []))}")
print("standalone bn254 manifest archive set OK")
PY

cat > "$tmp/bn254_consumer.nim" <<'NIM'
import std/strutils
import rustcrypto/algorithm/bn254
import rustcrypto/algorithm/bn254_field
import rustcrypto/algorithm/field_profile
import rustcrypto/algorithm/ffi/bn254 as bn254_ffi

var g1: Bn254G1
var g2: Bn254G2
let zero = fromHexFr("00".repeat(32))
doAssert Bn254.isValidG1(g1)
doAssert Bn254.isValidG2(g2)
doAssert bn254_ffi.bn254FrValidateRaw(
  cast[ptr uint8](unsafeAddr zero[0]), csize_t(zero.len)
) == 0
doAssert Bn254Field.isCanonicalFr(zero)
doAssert Bn254Field.isCanonicalFr(fromHexFr("00".repeat(31) & "01"))
doAssert not Bn254Field.isCanonicalFr(
  fromHexFr("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001")
)
doAssert fieldProfileId() == 1'u32
doAssert codecVersion() == 1'u32
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
echo "bn254-standalone-ok"
NIM

(
  cd "$repo_root"
  nim c --hints:off --warnings:off \
    -d:rustcryptoBn254 -d:rustCryptoProfile=bn254 \
    --path:"$repo_root/src" \
    -o:"$tmp/bn254_consumer" "$tmp/bn254_consumer.nim"
)
output="$("$tmp/bn254_consumer")"
[[ "$output" == "bn254-standalone-ok" ]] || {
  echo "FAIL: unexpected bn254 consumer output: $output" >&2
  exit 1
}
nm -g --defined-only "$tmp/bn254_consumer" | awk 'NF > 0 {print $NF}' > "$tmp/bn254-consumer.nm"
for symbol in \
  rustcrypto_bn254_g1_validate \
  rustcrypto_bn254_g2_validate \
  rustcrypto_bn254_fr_validate \
  rustcrypto_bn254_field_fr_validate \
  rustcrypto_bn254_field_profile_id \
  rustcrypto_bn254_field_codec_version \
  rustcrypto_field_profile_validate; do
  if ! grep -qx "$symbol" "$tmp/bn254-consumer.nm"; then
    echo "FAIL: bn254 consumer missing defined root $symbol" >&2
    exit 1
  fi
done
if grep -Eq '^rustcrypto_(poseidon|poseidon2|groth16_bn254_|plonk_bn254_|halo2_)' "$tmp/bn254-consumer.nm"; then
  echo "FAIL: bn254 consumer contains retired backend roots" >&2
  exit 1
fi
echo "PASS: standalone bn254 Nim consumer links/runs with required roots and no retired roots"

echo "==> 6. Retired Cargo features fail as unknown features"
for feature in \
  bn254-legacy bn254-field-only \
  halo2-ipa-verify-only halo2-ipa-params-cache halo2-ipa-params-artifact \
  halo2-ipa-params-artifact-multi halo2-ipa-params-artifact-required \
  halo2-ipa-params-artifact-multi-verifier-only; do
  log="$tmp/retired-feature-${feature}.log"
  if (cd "$crate_dir" && cargo check --locked --no-default-features \
      --features "$feature" --lib) >"$log" 2>&1; then
    echo "FAIL: retired Cargo feature unexpectedly succeeded: $feature" >&2
    exit 1
  fi
  if ! grep -Eqi "(does not have (the |this )?feature|does not have these features|does not contain (the |this )?feature|unknown feature)" "$log" \
      || ! grep -Fq "$feature" "$log"; then
    cat "$log" >&2
    echo "FAIL: retired Cargo feature did not fail as unknown feature: $feature" >&2
    exit 1
  fi
done
echo "PASS: retired Cargo features fail as unknown features"

echo "==> 7. Retired Nim defines/modules diagnostics"
cat > "$tmp/retired_define_consumer.nim" <<'NIM'
import rustcrypto
NIM
for define in rustcryptoBn254Legacy rustcryptoBn254FieldOnly; do
  for extra in "" "-d:rustcryptoBn254"; do
    log="$tmp/retired-define-${define}-${extra//[^A-Za-z0-9]/_}.log"
    if nim c --compileOnly --hints:off --warnings:on \
      --path:"$repo_root/src" "-d:$define" ${extra:+"$extra"} \
      "$tmp/retired_define_consumer.nim" >"$log" 2>&1; then
      echo "FAIL: retired Nim define unexpectedly compiled: $define $extra" >&2
      exit 1
    fi
    if ! grep -Eqi 'warning:' "$log" || ! grep -Fq 'rustcryptoBn254' "$log" \
        || ! grep -Eq 'fetchRustFfiBn254|removed' "$log"; then
      cat "$log" >&2
      echo "FAIL: retired Nim define lacks replacement warning/error: $define $extra" >&2
      exit 1
    fi
  done
done
echo "PASS: retired Nim defines produce warning+compile error alone and combined with rustcryptoBn254"

for module in \
  rustcrypto/algorithm/groth16 rustcrypto/algorithm/groth16_prover \
  rustcrypto/algorithm/plonk rustcrypto/algorithm/halo2 \
  rustcrypto/algorithm/halo2_ipa rustcrypto/algorithm/poseidon \
  rustcrypto/algorithm/poseidon2; do
  log="$tmp/retired-module-${module//\//_}.log"
  cat > "$tmp/retired_module_consumer.nim" <<NIM
import $module
NIM
  if nim c --compileOnly --hints:off --warnings:off \
      --path:"$repo_root/src" "$tmp/retired_module_consumer.nim" >"$log" 2>&1; then
    echo "FAIL: retired module unexpectedly imported: $module" >&2
    exit 1
  fi
  if ! grep -Eqi 'removed|retired|deprecated|no longer' "$log"; then
    cat "$log" >&2
    echo "FAIL: retired module import lacks removed diagnostic: $module" >&2
    exit 1
  fi
done
echo "PASS: retired Nim module direct imports fail with removed diagnostic"

echo "==> 8. Standard native bundle/consumer symbol conflict check"
(
  cd "$crate_dir"
  cargo build --locked --release --lib
  staging="$cargo_target_dir/release/librust_crypto_ffi.a"
  [[ -s "$staging" ]] || { echo "FAIL: missing standard staging staticlib: $staging" >&2; exit 1; }
  rm -rf "$std_dir"
  mkdir -p "$(dirname "$std_dir")"
  python3 tools/build_archives.py \
    --target linux-x86_64 \
    --profile release \
    --profile-label "$std_profile" \
    --staging "$staging" \
    --output "$std_dir"
)
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$std_dir" linux-x86_64 "" "$std_profile" standard

assert_no_prefix_nm() {
  local binary="$1" prefix="$2"
  if nm -g --defined-only "$binary" 2>/dev/null | awk 'NF > 0 {print $NF}' | grep -Eq "^${prefix}"; then
    echo "FAIL: $binary contains forbidden ${prefix}* symbols" >&2
    exit 1
  fi
}
for archive in "$std_dir"/*.a "$bn254_dir"/*.a; do
  for prefix in \
    rustcrypto_poseidon_ rustcrypto_poseidon2_ rustcrypto_groth16_bn254_ \
    rustcrypto_plonk_bn254_ rustcrypto_halo2_kzg_ rustcrypto_halo2_ipa_; do
    assert_no_prefix_nm "$archive" "$prefix"
  done
done
for archive in "$std_dir"/*.a; do
  assert_no_prefix_nm "$archive" rustcrypto_bn254_
done
echo "PASS: standard and standalone bn254 archives have no retired/forbidden roots"

cat > "$tmp/standard_consumer.nim" <<'NIM'
import rustcrypto
doAssert sha256Hex("abc") ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
let zero: array[32, byte] = default(array[32, byte])
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
let goldilocks = [1'u8, 0, 0, 0, 0, 0, 0, 0]
doAssert FieldProfile.validate(fpGoldilocks, goldilocks)
echo "standard-ok"
NIM
(
  cd "$repo_root"
  nim c --hints:off --warnings:off \
    -d:rustCryptoProfile="$std_profile" \
    --path:"$repo_root/src" \
    -o:"$tmp/standard_consumer" "$tmp/standard_consumer.nim"
)
output="$("$tmp/standard_consumer")"
[[ "$output" == "standard-ok" ]] || {
  echo "FAIL: unexpected standard consumer output: $output" >&2
  exit 1
}
for prefix in \
  rustcrypto_bn254_ rustcrypto_poseidon_ rustcrypto_poseidon2_ \
  rustcrypto_groth16_bn254_ rustcrypto_plonk_bn254_ rustcrypto_halo2_; do
  assert_no_prefix_nm "$tmp/standard_consumer" "$prefix"
done
echo "PASS: standard Nim umbrella consumer links/runs without BN254/retired roots"

if nim r --hints:off --warnings:off \
  "$repo_root/src/rustcrypto/tools/resolve_rustcrypto_ffi.nim" \
  --link-table --profile="$std_profile" --algorithm=bn254 linux-x86_64 \
  >"$tmp/resolver-standard-bn254.log" 2>&1; then
  echo "FAIL: resolver resolved bn254 against the standard manifest" >&2
  exit 1
fi
grep -q 'bn254' "$tmp/resolver-standard-bn254.log" || {
  cat "$tmp/resolver-standard-bn254.log" >&2
  echo "FAIL: standard manifest resolver rejection did not mention bn254" >&2
  exit 1
}
echo "PASS: standard manifest resolves no bn254 archive"

echo "==> 9. Retired feature/module/bundle synthetic rejection self-test already passed above"

echo "==> 10. Optional preferred-profile KAT suites"
if [[ "${RUN_PROFILE_TESTS:-0}" == "1" ]]; then
  (
    cd "$crate_dir"
    cargo test --locked --no-default-features --features plonky3 --lib plonky3
    cargo test --locked --no-default-features --features zakura --lib zakura
    cargo test --locked --no-default-features \
      --features groth16-bls12381-prover --lib groth16
  )
  echo "PASS: preferred-profile KAT suites (Goldilocks / Pasta / BLS)"
else
  echo "SKIP: profile KAT suites (set RUN_PROFILE_TESTS=1)"
fi

scope_summary="$(cat <<EOF
BN254 migration priority / Stage D verification scope
- linux-x86_64 native: EXECUTED (feature closure, compile check, standard + standalone bn254 bundles/consumers, retired feature/define/module/validator negatives, gate self-test)
- macos-arm64: NOT EXECUTED ON THIS HOST (release workflow validates standard/standalone bn254/macOS assets with the same policy checks)
- wasm32-unknown-unknown / wasm32-wasip1: covered by S2/S3 profile gates (ci/test_wasi_profiles.sh / ci/build_bare_wasm_profiles.sh)
- retired backend: rejected by features/defines/modules/validator/assets scan
EOF
)"
printf '%s\n' "$scope_summary"
if [[ -n "${MIGRATION_PRIORITY_SUMMARY:-}" ]]; then
  mkdir -p "$(dirname "$MIGRATION_PRIORITY_SUMMARY")"
  printf '%s\n' "$scope_summary" >>"$MIGRATION_PRIORITY_SUMMARY"
fi

echo "PASS: migration priority gate passed"
