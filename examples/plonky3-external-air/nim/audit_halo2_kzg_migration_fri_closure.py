#!/usr/bin/env python3
"""Static closure audit for the FRI migration verify-only vs prover profiles.

Audits the Cargo feature tree, per-profile manifest/archive separation,
defined/undefined symbols and final Native/WASI artifact reachable roots. It
never trusts archive/crate names alone: it reuses the registered scheme policy
and scans actual archive and final artifact symbols with llvm-nm/nm.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import sys

REQUIRED_FINAL_ROOTS = [
    "rustcrypto_plonky3_app_profile_id",
    "rustcrypto_plonky3_app_profile_revision",
    "rustcrypto_plonky3_app_header_len",
    "rustcrypto_plonky3_app_digest_len",
    "rustcrypto_plonky3_app_max_proof_len",
    "rustcrypto_plonky3_app_inspect",
    "rustcrypto_plonky3_app_public_values_validate",
    "rustcrypto_plonky3_app_proof_validate",
    "rustcrypto_plonky3_app_verify",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    return sha256_bytes(path.read_bytes())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True, type=pathlib.Path)
    parser.add_argument("--nm-native", required=True, type=pathlib.Path)
    parser.add_argument("--nm-wasm", required=True, type=pathlib.Path)
    parser.add_argument("--cargo-tree-prover", required=True, type=pathlib.Path)
    parser.add_argument("--cargo-tree-verify-only", required=True, type=pathlib.Path)
    parser.add_argument("--native-prover-artifact", required=True, type=pathlib.Path)
    parser.add_argument("--wasi-prover-artifact", required=True, type=pathlib.Path)
    parser.add_argument("--native-verify-artifact", required=True, type=pathlib.Path)
    parser.add_argument("--wasi-verify-artifact", required=True, type=pathlib.Path)
    args = parser.parse_args()

    repo = args.repo_root.resolve()

    def resolve_tool(value: pathlib.Path) -> pathlib.Path:
        if value.is_file():
            return value.resolve()
        found = shutil.which(str(value))
        if found:
            return pathlib.Path(found).resolve()
        raise SystemExit(f"required nm tool not found: {value}")

    sys.path.insert(0, str(repo / "ci/wasm"))
    import verify_only_policy as vpol  # type: ignore

    spec = vpol.policy("plonky3-app-verify-only")
    assert spec is not None
    fp = vpol.fingerprint(spec)

    prover_text = args.cargo_tree_prover.read_text(encoding="utf-8")
    verify_text = args.cargo_tree_verify_only.read_text(encoding="utf-8")
    vpol.validate_cargo_graph(spec, verify_text)
    try:
        vpol.validate_cargo_graph(spec, prover_text)
    except ValueError as error:
        prover_graph_rejected = str(error)
    else:
        raise SystemExit("prover cargo graph unexpectedly passed verify-only policy")
    _, prover_features = vpol.parse_cargo_tree(prover_text)
    _, verify_features = vpol.parse_cargo_tree(verify_text)
    assert "verify-only" in verify_features.get("plonky3-external-air", set())
    assert "verify-only" not in prover_features.get("plonky3-external-air", set())
    assert "plonky3-verify-only" in verify_features.get("rustcrypto-ffi", set())
    assert "plonky3-verify-only" not in prover_features.get("rustcrypto-ffi", set())
    print(
        "FRI_VERIFYONLY_FEATURE_CLOSURE PASS "
        f"policy={spec['id']} sha256={fp} "
        f"prover_rejected_with={prover_graph_rejected!r} "
        f"verify_app_features={sorted(verify_features.get('plonky3-external-air', set()))} "
        f"verify_rustcrypto_features={sorted(verify_features.get('rustcrypto-ffi', set()))} "
        f"prover_app_features={sorted(prover_features.get('plonky3-external-air', set()))} "
        f"prover_rustcrypto_features={sorted(prover_features.get('rustcrypto-ffi', set()))} "
        f"cargo_tree_sha256={'prover:' + sha256_file(args.cargo_tree_prover) + ',verify:' + sha256_file(args.cargo_tree_verify_only)}"
    )

    artifacts = {
        "linux-x86_64": {
            "nm": resolve_tool(args.nm_native),
            "verify": args.native_verify_artifact.resolve(),
            "prover": args.native_prover_artifact.resolve(),
            "prover_proves": True,
        },
        "wasm32-wasip1": {
            "nm": resolve_tool(args.nm_wasm),
            "verify": args.wasi_verify_artifact.resolve(),
            "prover": args.wasi_prover_artifact.resolve(),
            "prover_proves": True,
        },
        "wasm32-unknown-unknown": {
            "nm": resolve_tool(args.nm_wasm),
            "verify": None,
            "prover": None,
            "prover_proves": None,
        },
    }
    forbidden_final = vpol.PLONKY3_FORBIDDEN_ARCHIVE_PATTERN
    extra_final_patterns = [
        "getrandom",
        "random_cb",
    ]
    for target in ("linux-x86_64", "wasm32-wasip1", "wasm32-unknown-unknown"):
        cfg = artifacts[target]
        nm = cfg["nm"]
        dist = repo / "rustcrypto-ffi/dist" / target
        verify_manifest_path = dist / "plonky3-app-verify-only/manifest.json"
        prover_manifest_path = dist / "plonky3-app/manifest.json"
        verify_manifest = json.loads(verify_manifest_path.read_text(encoding="utf-8"))
        prover_manifest = json.loads(prover_manifest_path.read_text(encoding="utf-8"))
        assert verify_manifest.get("profile") == "plonky3-app-verify-only"
        assert prover_manifest.get("profile") == "plonky3-app"
        if target == "wasm32-unknown-unknown":
            assert verify_manifest.get("target") == target
            assert prover_manifest.get("target") == target
        assert vpol.check_bundle(spec, verify_manifest_path, nm) == fp
        try:
            vpol.check_bundle(spec, prover_manifest_path, nm)
        except ValueError as error:
            prover_bundle_rejected = str(error)
        else:
            raise SystemExit(f"{target}: prover bundle unexpectedly passed verify-only policy")

        rows = {}
        for profile, manifest, manifest_path in (
            ("verify-only", verify_manifest, verify_manifest_path),
            ("prover", prover_manifest, prover_manifest_path),
        ):
            app = manifest["archives"]["plonky3_app"]
            common = manifest["archives"]["common"]
            app_path = manifest_path.parent / app["file"]
            common_path = manifest_path.parent / common["file"]
            assert sha256_file(app_path) == app["sha256"]
            assert app_path.stat().st_size == app["size"]
            assert sha256_file(common_path) == common["sha256"]
            assert common_path.stat().st_size == common["size"]
            app_defined = vpol.defined_symbols(nm, app_path, global_only=True)
            app_undefined = vpol.undefined_symbols(nm, app_path)
            common_defined = vpol.defined_symbols(nm, common_path, global_only=True)
            app_roots = sorted(s for s in app_defined if s.startswith("rustcrypto_"))
            rows[profile] = {
                "app": app,
                "common": common,
                "app_roots": app_roots,
                "app_defined": len(app_defined),
                "app_undefined": len(app_undefined),
                "common_defined": len(common_defined),
            }
            if profile == "verify-only":
                assert "rustcrypto_plonky3_app_prove" not in app_roots
                assert app_roots == sorted(spec["local_required_roots"])
                forbidden_archive = sorted(
                    s for s in (app_defined | common_defined)
                    if forbidden_final.search(s)
                )
                assert not forbidden_archive, forbidden_archive
            else:
                assert "rustcrypto_plonky3_app_prove" in app_roots
                assert len(app_roots) == 13
        assert rows["verify-only"]["app"]["sha256"] != rows["prover"]["app"]["sha256"]
        assert rows["verify-only"]["common"]["sha256"] != rows["prover"]["common"]["sha256"]

        final_note = ""
        if cfg["verify"] is not None:
            verify_final = cfg["verify"]
            prover_final = cfg["prover"]
            assert verify_final.is_file() and prover_final.is_file()
            verify_final_bytes = verify_final.stat().st_size
            prover_final_bytes = prover_final.stat().st_size
            verify_final_sha = sha256_file(verify_final)
            prover_final_sha = sha256_file(prover_final)
            assert vpol.check_wasm(spec, verify_final, nm) == fp
            verify_symbols = vpol.defined_symbols(nm, verify_final, global_only=False)
            prover_symbols = vpol.defined_symbols(nm, prover_final, global_only=False)
            missing = sorted(set(REQUIRED_FINAL_ROOTS) - verify_symbols)
            assert not missing, missing
            assert "rustcrypto_plonky3_app_prove" not in verify_symbols
            assert "rustcrypto_plonky3_app_prove" in prover_symbols
            forbidden_verify = sorted(
                symbol
                for symbol in verify_symbols
                if forbidden_final.search(symbol)
                or any(pattern in symbol for pattern in extra_final_patterns)
            )
            assert not forbidden_verify, forbidden_verify
            undefined = sorted(vpol.undefined_symbols(nm, verify_final))
            unresolved_rust = [s for s in undefined if s.startswith("rustcrypto_")]
            assert not unresolved_rust, unresolved_rust[:8]
            if target == "wasm32-wasip1":
                unexpected_imports = [
                    s for s in undefined
                    if not s.startswith("_imported_wasi_snapshot_preview1_")
                ]
                assert not unexpected_imports, unexpected_imports[:8]
            stdrng_type_mentions = sum(1 for s in verify_symbols if "StdRng" in s)
            final_note = (
                f" verify_final_bytes={verify_final_bytes} "
                f"verify_final_sha256={verify_final_sha} "
                f"verify_required_roots={len(REQUIRED_FINAL_ROOTS)} "
                f"verify_prove_root=absent verify_forbidden=absent "
                f"verify_getrandom=absent verify_random_cb=absent "
                f"verify_stdrng_type_mentions={stdrng_type_mentions} "
                f"verify_non_wasi_imports=absent "
                f"prover_final_bytes={prover_final_bytes} "
                f"prover_final_sha256={prover_final_sha} "
                f"prover_prove_root=present"
            )
        print(
            f"FRI_VERIFYONLY_ARCHIVE_CLOSURE PASS target={target} "
            f"verify_profile={verify_manifest['profile']} "
            f"verify_app_bytes={rows['verify-only']['app']['size']} "
            f"verify_app_sha256={rows['verify-only']['app']['sha256']} "
            f"verify_common_bytes={rows['verify-only']['common']['size']} "
            f"verify_common_sha256={rows['verify-only']['common']['sha256']} "
            f"verify_roots={len(rows['verify-only']['app_roots'])} "
            f"verify_forbidden=absent "
            f"prover_app_bytes={rows['prover']['app']['size']} "
            f"prover_app_sha256={rows['prover']['app']['sha256']} "
            f"prover_common_sha256={rows['prover']['common']['sha256']} "
            f"prover_roots={len(rows['prover']['app_roots'])} "
            f"prover_bundle_rejected_with={prover_bundle_rejected!r} "
            f"verify_app_defined={rows['verify-only']['app_defined']} "
            f"verify_app_undefined={rows['verify-only']['app_undefined']} "
            f"verify_common_defined={rows['verify-only']['common_defined']}"
            f"{final_note}"
        )
    print("FRI_VERIFYONLY_CLOSURE_AUDIT PASS targets=3 profiles=verify-only+prover")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
