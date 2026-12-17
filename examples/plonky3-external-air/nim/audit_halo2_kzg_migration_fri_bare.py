#!/usr/bin/env python3
"""Static final-module audit for the FRI migration Bare Wasm link.

Revalidates the generated report binding, Wasm magic/imports/exports/sections,
linker GC flags, required and forbidden symbols against the actual bytes.
The module is never executed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

FORBIDDEN = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|"
    r"random_cb|prove_entry|rustcrypto_plonky3_app_prove|"
    r"rustcrypto_plonky3_prove|rustcrypto_fresh_air_prove|getrandom)"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True, type=pathlib.Path)
    parser.add_argument("--report", required=True, type=pathlib.Path)
    parser.add_argument("--manifest", required=True, type=pathlib.Path)
    parser.add_argument("--wasm", required=True, type=pathlib.Path)
    parser.add_argument("--nm", required=True, type=pathlib.Path)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--export", required=True)
    parser.add_argument("--require-symbol", action="append", default=[])
    args = parser.parse_args()

    repo = args.repo_root.resolve()
    sys.path.insert(0, str(repo / "ci/wasm"))
    import verify_only_policy as vpol  # type: ignore
    import validate_wasm  # type: ignore

    report = json.loads(args.report.read_text(encoding="utf-8"))
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    wasm_bytes = args.wasm.read_bytes()
    sha = sha256_bytes(wasm_bytes)
    size = len(wasm_bytes)
    spec = vpol.policy(args.profile)
    assert spec is not None
    assert report.get("status") == "ok"
    assert report.get("target") == "wasm32-unknown-unknown"
    assert report.get("profile") == args.profile
    assert report.get("wasm_size") == size
    assert report.get("wasm_sha256") == sha
    assert report.get("manifest") == str(args.manifest.resolve())
    assert report.get("manifest_sha256") == sha256_bytes(args.manifest.read_bytes())
    assert report.get("s3_scope", "").startswith("bare wasm build/link validation only")
    for key in ("link", "wasm_validation", "tools", "manifest_summary", "bundle_validated_by"):
        assert key in report
    link = report["link"]
    flags = link.get("linker_flags", [])
    assert "--gc-sections" in flags
    assert "--no-gc-sections" not in flags
    assert "--whole-archive" not in flags
    assert "--allow-undefined" not in flags
    assert "--strip-debug" in flags
    assert link.get("linked_archives") == [
        manifest["archives"][aid]["file"] for aid in manifest["linkOrder"]
    ]
    assert link.get("required_archive_ids") == manifest["linkOrder"]
    validation = report["wasm_validation"]
    assert validation.get("ok") is True
    assert validation.get("manifest_checked") is True
    assert validation.get("verify_only_policy_id") == spec["id"]
    assert validation.get("verify_only_policy_sha256") == vpol.fingerprint(spec)
    assert validation.get("imports") == []
    parsed = validate_wasm.parse_wasm(wasm_bytes)
    assert parsed["magic"] == "00 61 73 6d"
    assert parsed["imports"] == []
    export_names = sorted(item["name"] for item in parsed["exports"])
    assert export_names == sorted(["memory", args.export])
    section_names = {item["name"] for item in parsed["sections"]}
    for required_section in ("type", "function", "memory", "export", "element", "code", "data"):
        assert required_section in section_names, required_section
    nm_symbols = vpol.defined_symbols(args.nm.resolve(), args.wasm, global_only=False)
    missing = sorted(set(args.require_symbol) - nm_symbols)
    assert not missing, missing
    undefined = sorted(vpol.undefined_symbols(args.nm.resolve(), args.wasm))
    assert not undefined, undefined[:8]
    forbidden = sorted(symbol for symbol in nm_symbols if FORBIDDEN.search(symbol))
    assert not forbidden, forbidden[:8]
    stdrng_type_mentions = sum(1 for symbol in nm_symbols if "StdRng" in symbol)
    assert validation.get("forbidden_symbol_hits") == []
    print(
        "FRI_BARE_FINAL_AUDIT PASS "
        f"target=wasm32-unknown-unknown profile={args.profile} "
        f"wasm_bytes={size} wasm_sha256={sha} "
        f"imports=0 exports=2 export_names={','.join(export_names)} "
        f"required_roots={len(args.require_symbol)} "
        f"defined_symbols={len(nm_symbols)} undefined_symbols=0 "
        f"forbidden=absent getrandom=absent random_cb=absent "
        f"stdrng_type_mentions={stdrng_type_mentions} "
        f"sections={len(parsed['sections'])} "
        f"gc_sections=present strip_debug=present "
        f"manifest_sha256={report['manifest_sha256']} "
        f"archive_sha256=" +
        ",".join(
            f"{aid}:{manifest['archives'][aid]['sha256']}"
            for aid in manifest["linkOrder"]
        ) +
        f" policy_sha256={vpol.fingerprint(spec)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
