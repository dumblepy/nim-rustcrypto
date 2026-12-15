#!/usr/bin/env python3
"""Scheme-specific verify-only contract, independent of dead-code elimination."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def policy(profile):
    if profile == "bls-verifier":
        config = json.loads((ROOT / "rustcrypto-ffi/tools/archives.json").read_text())
        prover = next(a for a in config["algorithms"] if a["id"] == "groth16_bls12381_prover")
        return {
            "id": profile,
            "required_archive": "groth16_bls12381",
            "forbidden_archives": ["groth16_bls12381_prover"],
            "required_roots": ["rustcrypto_groth16_bls12381_verify"],
            "patterns": sorted(set(
                ["^" + re.escape(s) + "$" for s in prover["rootSymbols"]]
                + [r"^rustcrypto_groth16_bls12381_(?:setup|prove|prepare|key_|keygen|v2_)"]
            )),
        }
    if profile == "plonky3-app-verify-only":
        return {
            "id": profile,
            "required_archive": "plonky3_app",
            "forbidden_archives": [],
            "required_roots": ["rustcrypto_plonky3_app_verify"],
            "patterns": [
                r"^rustcrypto_plonky3_app_(?:prove|setup|prepare|keygen)",
                r"^rustcrypto_plonky3_prove",
                r"^rustcrypto_fresh_air_prove",
            ],
        }
    return None


def fingerprint(spec):
    return hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()


def hits(spec, symbols):
    return sorted({symbol for symbol in symbols
                   if any(re.search(pattern, symbol.removeprefix("_"))
                          for pattern in spec["patterns"])})


def validate_manifest(spec, manifest):
    archives = manifest["archives"]
    required = spec["required_archive"]
    if required not in archives:
        raise ValueError(f"verify-only archive absent: {required}")
    forbidden = set(spec["forbidden_archives"]) & set(archives)
    if forbidden:
        raise ValueError(f"prover archives present: {sorted(forbidden)}")
    for root in spec["required_roots"]:
        if root not in archives[required]["symbols"] or manifest["symbolOwners"].get(root) != required:
            raise ValueError(f"verifier root missing or owned by wrong archive: {root}")
    symbols = list(manifest["symbolOwners"])
    for archive in archives.values():
        symbols.extend(archive["symbols"])
    found = hits(spec, symbols)
    if found:
        raise ValueError(f"forbidden manifest symbols: {found}")


def defined_roots(nm, path, global_only=True):
    command = [str(nm), "--defined-only"]
    if global_only:
        command.append("-g")
    command.append(str(path))
    result = subprocess.run(command, check=True, capture_output=True, text=True)
    return {line.split()[-1].removeprefix("_")
            for line in result.stdout.splitlines()
            if line.split() and line.split()[-1].removeprefix("_").startswith("rustcrypto_")}


def check_bundle(spec, manifest_path, nm):
    manifest = json.loads(manifest_path.read_text())
    validate_manifest(spec, manifest)
    for archive_id, entry in manifest["archives"].items():
        name = entry["file"]
        if Path(name).name != name:
            raise ValueError(f"invalid archive filename: {name}")
        archive = manifest_path.parent / name
        if not archive.is_file():
            raise ValueError(f"archive missing: {archive}")
        symbols = defined_roots(nm, archive)
        found = hits(spec, symbols)
        if found:
            raise ValueError(f"forbidden symbols in actual archive {archive_id}: {found}")
        if archive_id == spec["required_archive"]:
            missing = set(spec["required_roots"]) - symbols
            if missing:
                raise ValueError(f"actual verifier roots missing: {sorted(missing)}")
    return fingerprint(spec)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--nm", type=Path, required=True)
    parser.add_argument("--wasm", type=Path)
    parser.add_argument("--native-minimal", action="store_true")
    args = parser.parse_args()
    spec = policy(args.profile)
    if spec is None:
        if "verify-only" in args.profile or "verifyonly" in args.profile:
            parser.error(f"unregistered verify-only policy: {args.profile}")
        return
    try:
        manifest = json.loads(args.manifest.read_text())
        if not args.native_minimal and manifest.get("profile") != args.profile:
            raise ValueError("manifest/profile mismatch")
        digest = check_bundle(spec, args.manifest, args.nm)
        if args.wasm:
            found = hits(spec, defined_roots(args.nm, args.wasm, global_only=False))
            if found:
                raise ValueError(f"forbidden final wasm symbols: {found}")
        print(f"verify-only policy PASS: {args.profile} sha256={digest}")
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"verify-only policy FAIL: {exc}\n")


if __name__ == "__main__":
    main()
