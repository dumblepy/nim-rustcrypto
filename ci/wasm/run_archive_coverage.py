#!/usr/bin/env python3
"""Link every distributed archive's representative root, never execute wasm."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
TARGET = "wasm32-unknown-unknown"
DEFINES = {
    "legacy": ["rustcryptoBn254Legacy"],
    "field-only": ["rustcryptoBn254FieldOnly"],
    "zakura": ["rustcryptoZakura"],
    "bulletproofs_r1cs": ["rustcryptoBulletproofsR1csPoc"],
}


def plan(manifest, inventory):
    archives = manifest["archives"]
    owners = manifest["symbolOwners"]
    missing = set(archives) - {"common"} - set(inventory)
    if missing:
        raise ValueError(f"archive probes missing: {sorted(missing)}")
    if "common" not in archives or len(archives) < 2:
        raise ValueError("no complete algorithm/common archive bundle")
    rows = []
    for name in sorted(set(archives) - {"common"}):
        entry = inventory[name]
        root = entry["root"]
        if root not in archives[name]["symbols"] or owners.get(root) != name:
            raise ValueError(f"{name}: representative root not owned: {root}")
        rows.append((name, entry))
    return rows


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default="release")
    parser.add_argument("--out-dir", type=Path)
    args = parser.parse_args()
    profile = args.profile
    if not profile or not all(ch.isalnum() or ch in "._-" for ch in profile) or profile in (".", ".."):
        parser.error("invalid profile")
    out = (args.out_dir or ROOT / "build/wasm/archive-coverage" / profile).resolve()
    out.mkdir(parents=True, exist_ok=True)
    summary = out / "coverage.json"
    summary.unlink(missing_ok=True)
    resolver = ROOT / "src/rustcrypto/tools/resolve_rustcrypto_ffi.nim"
    result = subprocess.check_output(
        ["nim", "r", "--hints:off", "--warnings:off", str(resolver),
         "--manifest-path", "--profile=" + profile, TARGET], cwd=ROOT, text=True)
    paths = shlex.split(result)
    if len(paths) != 1:
        raise ValueError("invalid resolver result")
    manifest_path = (ROOT / paths[0]).resolve()
    manifest_bytes = manifest_path.read_bytes()
    digest = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = json.loads(manifest_bytes)
    if manifest["target"] != TARGET or manifest["profile"] != profile:
        raise ValueError("manifest target/profile mismatch")
    inventory = json.loads((ROOT / "ci/wasm/archive_probe_inventory.json").read_text())
    rows = plan(manifest, inventory)
    coverage = {}
    for archive, entry in rows:
        probe_out = out / archive
        command = ["bash", "ci/build_wasm.sh", "--target", TARGET, "--profile", profile,
                   "--probe", "ci/wasm/archive_probes.nim", "--out-dir", str(probe_out),
                   "--nim-define", entry["define"], "--export", entry["export"],
                   "--require-archive-id", archive, "--require-archive-id", "common",
                   "--require-symbol", entry["root"]]
        for flag in DEFINES.get(profile, []):
            command += ["--nim-define", flag]
        subprocess.run(command, cwd=ROOT, check=True)
        report_path = probe_out / "report.json"
        subprocess.run(["python3", "ci/wasm/verify_report.py", str(report_path),
                        "--target", TARGET, "--profile", profile, "--export", entry["export"],
                        "--require-symbol", entry["root"]], cwd=ROOT, check=True)
        report = json.loads(report_path.read_text())
        if report["manifest_sha256"] != digest:
            raise ValueError("manifest changed during archive coverage")
        linked = set(report["link"]["linked_archives"])
        for required in (archive, "common"):
            if manifest["archives"][required]["file"] not in linked:
                raise ValueError(f"{archive}: required archive not linked: {required}")
        coverage[archive] = {"root": entry["root"], "wasm_sha256": report["wasm_sha256"],
                             "report": str(report_path)}
    coverage["common"] = {"kind": "required dependency in every probe"}
    if set(coverage) != set(manifest["archives"]):
        raise ValueError("coverage incomplete")
    if hashlib.sha256(manifest_path.read_bytes()).hexdigest() != digest:
        raise ValueError("manifest changed after coverage")
    summary.write_text(json.dumps({"target": TARGET, "profile": profile, "status": "ok",
                                   "manifest_sha256": digest, "archives": coverage},
                                  indent=2) + "\n")
    print(f"archive coverage PASS {profile}: {len(coverage)}/{len(manifest['archives'])}")


if __name__ == "__main__":
    try:
        run()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"archive coverage FAIL: {exc}")
