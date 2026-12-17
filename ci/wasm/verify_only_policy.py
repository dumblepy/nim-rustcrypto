#!/usr/bin/env python3
"""Scheme-specific verify-only contract, independent of dead-code elimination.

The policy has three layers:

1. Cargo dependency/feature graph validation (``cargo tree --locked
   -e normal,build --prefix none -f "{p} [{f}]"``) so prover features/crates are rejected even when the
   linker or ``--gc-sections`` would remove their symbols.
2. Manifest root ownership, archive IDs, dependency closure and the actual
   archive symbols reported by ``llvm-nm``/``nm``.
3. Final WASI/Bare module symbols and required verifier roots via ``nm``.

Only explicitly registered profile names receive a policy.  A profile label
that merely looks verify-only (contains ``verify``) but is not registered
fails closed.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tomllib
from functools import lru_cache

ROOT = pathlib.Path(__file__).resolve().parents[2]
CRATE_DIR = ROOT / "rustcrypto-ffi"
ARCHIVES_JSON = CRATE_DIR / "tools/archives.json"
CARGO_TOML = CRATE_DIR / "Cargo.toml"

_NO_MANGLE_ROOT = re.compile(
    r'#\[(?:unsafe\()?no_mangle\)?\]\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+'
    r'(rustcrypto_[A-Za-z0-9_]+)'
)
_PROVER_ROOT_TOKEN = re.compile(
    r"(?:^|_)(?:setup|prove|prepare|prepared|keygen|key|pk_validate|v2|random_cb)(?:_|$)"
)

PLONKY3_LOCAL_MANIFEST_KIND = "example-local-plonky3-bundle"
PLONKY3_LOCAL_PACKAGE = "plonky3-external-air"
PLONKY3_LOCAL_PACKAGE_VERSION = "0.1.0"
PLONKY3_LOCAL_TARGET = "wasm32-unknown-unknown"
PLONKY3_LOCAL_PROFILE = "plonky3-app-verify-only"
PLONKY3_LOCAL_USER_FEATURE = "verify-only"
PLONKY3_LOCAL_LINK_ORDER = ["plonky3_app", "common"]
PLONKY3_LOCAL_ARCHIVE_FILES = {
    "plonky3_app": "librust_crypto_ffi_plonky3_app.a",
    "common": "librust_crypto_ffi_common.a",
}
PLONKY3_APP_VERIFY_ROOTS = sorted(
    [
        "rustcrypto_plonky3_app_digest_len",
        "rustcrypto_plonky3_app_header_len",
        "rustcrypto_plonky3_app_inspect",
        "rustcrypto_plonky3_app_max_proof_len",
        "rustcrypto_plonky3_app_max_public_fields",
        "rustcrypto_plonky3_app_merkle",
        "rustcrypto_plonky3_app_profile_id",
        "rustcrypto_plonky3_app_profile_revision",
        "rustcrypto_plonky3_app_proof_validate",
        "rustcrypto_plonky3_app_public_values_validate",
        "rustcrypto_plonky3_app_sponge",
        "rustcrypto_plonky3_app_verify",
    ]
)
PLONKY3_FORBIDDEN_ARCHIVE_PATTERN = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|"
    r"random_cb|prove_entry|rustcrypto_plonky3_app_prove|"
    r"rustcrypto_plonky3_prove|rustcrypto_fresh_air_prove)"
)


class PolicyError(ValueError):
    """Invalid or unregistered verify-only policy selection."""


def looks_verify_only_profile(profile: object) -> bool:
    return isinstance(profile, str) and "verif" in profile.lower()


@lru_cache(maxsize=1)
def _archives_config() -> dict:
    return json.loads(ARCHIVES_JSON.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _cargo_features() -> dict[str, list[str]]:
    with CARGO_TOML.open("rb") as handle:
        doc = tomllib.load(handle)
    features = doc.get("features", {})
    if not isinstance(features, dict):
        return {}
    return features


def _main_entry(archive_id: str) -> tuple[dict, pathlib.Path]:
    for entry in _archives_config().get("algorithms", []):
        if entry.get("id") == archive_id:
            return entry, CRATE_DIR
    raise PolicyError(f"archives.json has no archive id {archive_id!r}")


def _extra_entry(config_relative: str, archive_id: str) -> tuple[dict, pathlib.Path]:
    config_path = (ROOT / config_relative).resolve()
    payload = json.loads(config_path.read_text(encoding="utf-8"))
    base = (config_path.parent / payload.get("baseDir", ".")).resolve()
    for entry in payload.get("algorithms", []):
        if entry.get("id") == archive_id:
            files = entry.get("files", [])
            if (
                "baseDir" not in payload
                and not any((base / relative).is_file() for relative in files)
                and any((base.parent / relative).is_file() for relative in files)
            ):
                # Legacy tools/archives.json sits in a tools/ subdirectory and
                # declares source paths relative to the package root.
                base = base.parent.resolve()
            return entry, base
    raise PolicyError(f"{config_relative} has no archive id {archive_id!r}")


def _source_roots(entry: dict, base_dir: pathlib.Path) -> list[str]:
    roots: set[str] = set()
    for relative in entry.get("files", []):
        path = (base_dir / relative).resolve()
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            roots.update(_NO_MANGLE_ROOT.findall(text))
    return sorted(roots)


def _prover_roots(roots: list[str]) -> list[str]:
    return sorted(root for root in roots if _PROVER_ROOT_TOKEN.search(root[len("rustcrypto_"):]))


def _prover_patterns(roots: list[str]) -> list[str]:
    return [f"^{re.escape(root)}$" for root in sorted(set(roots))]


def _namespace_allow_pattern(prefix: str, allowed: list[str]) -> str:
    normalized = {
        root[len(prefix):] if root.startswith(prefix) else root
        for root in allowed
    }
    allowed_alts = "|".join(re.escape(root) for root in sorted(normalized))
    return rf"^{re.escape(prefix)}(?!(?:{allowed_alts})$).*$"


def _feature_closure(features: dict[str, list[str]], name: str) -> set[str]:
    result: set[str] = set()
    stack = [name]
    while stack:
        current = stack.pop()
        if current in result:
            continue
        result.add(current)
        for item in features.get(current, []):
            if item.startswith("dep:") or "/" in item:
                continue
            if item in features:
                stack.append(item)
    return result


def _cargo_variant(
    *,
    manifest: str,
    root_package: str,
    required_features: dict[str, list[str]],
    forbidden_features: dict[str, list[str]],
    forbidden_packages: list[str],
    features: list[str],
    no_default_features: bool = False,
) -> dict:
    return {
        "no_default_features": no_default_features,
        "features": list(features),
        "root_package": root_package,
        "required_features": {k: sorted(v) for k, v in sorted(required_features.items())},
        "forbidden_features": {k: sorted(v) for k, v in sorted(forbidden_features.items())},
        "forbidden_packages": sorted(set(forbidden_packages)),
        "manifest": manifest,
    }


def _bls_policy() -> dict:
    verifier_entry, verifier_base = _main_entry("groth16_bls12381")
    prover_entry, prover_base = _main_entry("groth16_bls12381_prover")
    verifier_roots = _source_roots(verifier_entry, verifier_base)
    prover_roots = sorted(
        set(prover_entry.get("rootSymbols", []))
        | set(_source_roots(prover_entry, prover_base))
    )
    if not prover_roots:
        raise PolicyError("BLS prover archive has no roots in archives.json")
    allowed_roots = verifier_roots or ["rustcrypto_groth16_bls12381_verify"]
    patterns = sorted(
        set(
            _prover_patterns(prover_roots)
            + [
                r"^rustcrypto_groth16_bls12381_"
                r"(?:setup|prove|prepare|prepared|key|keygen|v2|random_cb)"
                r"(?:_[A-Za-z0-9_]+)?$",
                _namespace_allow_pattern("rustcrypto_groth16_bls12381_", allowed_roots),
            ]
        )
    )
    features = _cargo_features()
    prover_feature = "groth16-bls12381-prover"
    verifier_feature = "groth16-bls12381"
    forbidden_features = sorted(
        name
        for name in features
        if prover_feature in _feature_closure(features, name)
    )
    if "groth16-bls12381-test-hooks" in features:
        forbidden_features.append("groth16-bls12381-test-hooks")
    forbidden_features = sorted(set(forbidden_features))
    prover_entries = set(features.get(prover_feature, []))
    verifier_entries = set(features.get(verifier_feature, []))
    prover_extra_packages = {
        item[4:] for item in prover_entries - verifier_entries if item.startswith("dep:")
    }
    # These are legitimately reachable from the verifier/full graph through
    # other crates (ark-groth16, chacha20poly1305, digest, getrandom).  Only the
    # prover-specific frontends remain forbidden in the dependency graph.
    allowed_shared_packages = {
        "ark-relations",
        "chacha20",
        "rand_core",
        "getrandom",
        "generic-array",
    }
    forbidden_packages = sorted(
        (prover_extra_packages - allowed_shared_packages) | {"ark-bn254"}
    )
    base_cargo = dict(
        manifest="rustcrypto-ffi/Cargo.toml",
        root_package="rustcrypto-ffi",
        required_features={"rustcrypto-ffi": [verifier_feature]},
        forbidden_features={"rustcrypto-ffi": forbidden_features},
        forbidden_packages=forbidden_packages,
    )
    return {
        "id": "bls-verifier",
        "scheme": "groth16_bls12381",
        "required_archive": "groth16_bls12381",
        "required_archives": ["groth16_bls12381"],
        "forbidden_archives": ["groth16_bls12381_prover"],
        "required_roots": ["rustcrypto_groth16_bls12381_verify"],
        "required_final_roots": ["rustcrypto_groth16_bls12381_verify"],
        "patterns": patterns,
        "cargo": {
            "manifest": "rustcrypto-ffi/Cargo.toml",
            "default_variant": "default",
            "variants": {
                "default": _cargo_variant(
                    **base_cargo,
                    features=["full", verifier_feature],
                ),
                "native-minimal": _cargo_variant(
                    **base_cargo,
                    features=[verifier_feature],
                    no_default_features=True,
                ),
            },
        },
    }


def _external_verify_only_policy(
    *,
    profile: str,
    scheme: str,
    config_relative: str,
    archive_id: str,
    manifest: str,
    root_package: str,
    required_features: dict[str, list[str]],
    cargo_features: list[str],
    no_default_features: bool = False,
    related_prover_roots: list[str] | None = None,
    required_final_roots: list[str] | None = None,
) -> dict:
    entry, base = _extra_entry(config_relative, archive_id)
    roots = _source_roots(entry, base)
    if not roots:
        raise PolicyError(f"{config_relative}: archive {archive_id} has no source roots")
    prover_roots = _prover_roots(roots)
    if not prover_roots:
        raise PolicyError(f"{config_relative}: archive {archive_id} has no prover roots")
    verifier_roots = [root for root in roots if root not in prover_roots]
    common = roots[0]
    for root in roots[1:]:
        while common and not root.startswith(common):
            common = common[:-1]
    prefix = common[: common.rfind("_") + 1]
    if not prefix:
        raise PolicyError(f"{config_relative}: archive {archive_id} has no common root prefix")
    patterns = sorted(
        set(
            _prover_patterns(prover_roots)
            + _prover_patterns(related_prover_roots or [])
            + [
                r"^" + re.escape(prefix) + r"(?:setup|prove|prepare|prepared|key|keygen|v2)"
                r"(?:_[A-Za-z0-9_]+)?$",
                _namespace_allow_pattern(prefix, verifier_roots),
            ]
        )
    )
    verify_roots = [root for root in verifier_roots if root.endswith("_verify")]
    required_root = verify_roots[0] if verify_roots else (verifier_roots[0] if verifier_roots else roots[0])
    return {
        "id": profile,
        "scheme": scheme,
        "required_archive": archive_id,
        "required_archives": [archive_id],
        "forbidden_archives": [],
        "required_roots": [required_root],
        "required_final_roots": list(required_final_roots or [required_root]),
        "patterns": patterns,
        "cargo": {
            "manifest": manifest,
            "default_variant": "default",
            "variants": {
                "default": _cargo_variant(
                    manifest=manifest,
                    root_package=root_package,
                    required_features=required_features,
                    forbidden_features={},
                    forbidden_packages=[],
                    features=cargo_features,
                    no_default_features=no_default_features,
                )
            },
        },
    }


def _plonky3_app_policy() -> dict:
    spec = _external_verify_only_policy(
        profile="plonky3-app-verify-only",
        scheme="plonky3_application",
        config_relative="examples/plonky3-external-air/tools/archives-app.json",
        archive_id="plonky3_app",
        manifest="examples/plonky3-external-air/Cargo.toml",
        root_package="plonky3-external-air",
        required_features={
            "plonky3-external-air": ["verify-only"],
            "rustcrypto-ffi": ["plonky3-verify-only"],
        },
        cargo_features=["verify-only"],
        related_prover_roots=["rustcrypto_plonky3_prove", "rustcrypto_fresh_air_prove"],
        required_final_roots=[
            "rustcrypto_plonky3_app_profile_id",
            "rustcrypto_plonky3_app_profile_revision",
            "rustcrypto_plonky3_app_header_len",
            "rustcrypto_plonky3_app_digest_len",
            "rustcrypto_plonky3_app_max_proof_len",
        ],
    )
    spec["patterns"] = sorted(
        set(spec["patterns"])
        | {
            r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|"
            r"random_cb|prove_entry)",
        }
    )
    spec.update(
        {
            "local_manifest_kinds": [PLONKY3_LOCAL_MANIFEST_KIND],
            "local_package": PLONKY3_LOCAL_PACKAGE,
            "local_package_version": PLONKY3_LOCAL_PACKAGE_VERSION,
            "local_target": PLONKY3_LOCAL_TARGET,
            "local_profile": PLONKY3_LOCAL_USER_FEATURE,
            "local_archive_profile": PLONKY3_LOCAL_PROFILE,
            "local_archive_features": [PLONKY3_LOCAL_USER_FEATURE],
            "local_link_order": list(PLONKY3_LOCAL_LINK_ORDER),
            "local_archive_files": dict(PLONKY3_LOCAL_ARCHIVE_FILES),
            "local_required_roots": list(PLONKY3_APP_VERIFY_ROOTS),
        }
    )
    return spec


def _plonky3_fresh_consumer_policy() -> dict:
    return _external_verify_only_policy(
        profile="plonky3-fresh-consumer-verify-only",
        scheme="plonky3_fresh_consumer",
        config_relative="examples/plonky3-fresh-consumer/tools/archives-fresh.json",
        archive_id="plonky3_fresh_consumer",
        manifest="examples/plonky3-fresh-consumer/Cargo.toml",
        root_package="plonky3-fresh-consumer",
        required_features={
            "plonky3-fresh-consumer": ["verify-only"],
            "rustcrypto-ffi": ["plonky3-verify-only"],
        },
        cargo_features=["verify-only"],
        related_prover_roots=["rustcrypto_plonky3_app_prove", "rustcrypto_plonky3_prove"],
    )


def _plonky3_legacy_policy() -> dict:
    return _external_verify_only_policy(
        profile="plonky3-legacy-verify-only",
        scheme="plonky3_legacy",
        config_relative="examples/plonky3-legacy-air/tools/archives.json",
        archive_id="plonky3_legacy",
        manifest="examples/plonky3-legacy-air/Cargo.toml",
        root_package="plonky3-legacy-air",
        required_features={
            "plonky3-legacy-air": ["verify-only"],
            "rustcrypto-ffi": ["plonky3-verify-only"],
        },
        cargo_features=["verify-only"],
        no_default_features=True,
        related_prover_roots=["rustcrypto_plonky3_app_prove", "rustcrypto_fresh_air_prove"],
    )


def _zakura_policy() -> dict:
    entry, base = _main_entry("zakura")
    roots = _source_roots(entry, base)
    if not roots:
        raise PolicyError("zakura archive has no source roots")
    allowed = sorted(roots)
    patterns = sorted(
        {
            # Public C ABI roots such as rustcrypto_zakura_prove remain allowed;
            # the verify-only feature removes the internal prover/keygen path.
            r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|random_cb)",
            # Uppercase Prover roots/helpers are never part of verifier-only
            # code; the lowercase `prover` module token is archive-scoped
            # below because keygen_vk's shared SynthesisBackend helpers may
            # legitimately reach the final module.
            r"Prover",
            r"(?:Prover|prover)",
            _namespace_allow_pattern("rustcrypto_zakura_", allowed),
        }
    )
    return {
        "id": "zakura-verify-only",
        "scheme": "zakura",
        "required_archive": "zakura",
        "required_archives": ["zakura"],
        "forbidden_archives": [],
        "required_roots": ["rustcrypto_zakura_verify"],
        "required_final_roots": ["rustcrypto_zakura_verify"],
        "patterns": patterns,
        # Generic dependency paths can contain "prover" module names even in
        # verifier-only builds; only the scheme archive checks that broad token.
        # High-confidence create_proof/keygen_pk symbols are checked everywhere.
        "archive_scoped_patterns": [r"(?:Prover|prover)"],
        "cargo": {
            "manifest": "rustcrypto-ffi/Cargo.toml",
            "default_variant": "default",
            "variants": {
                "default": _cargo_variant(
                    manifest="rustcrypto-ffi/Cargo.toml",
                    root_package="rustcrypto-ffi",
                    required_features={"rustcrypto-ffi": ["zakura-verify-only"]},
                    forbidden_features={},
                    forbidden_packages=[],
                    features=["full", "zakura-verify-only"],
                )
            },
        },
    }


def _halo2_kzg_migration_policy() -> dict:
    """Example-local Halo2 KZG migration IPA verify-only Bare policy.

    Consumer-owned roots stay example-local (`halo2_kzg_migration`); they are
    never added to the standard rustcrypto-ffi bundle.  The manifest is the
    generated schemaVersion 2 local manifest, not a core bundle manifest.
    """
    verification_roots = sorted(
        [
            "zakura_halo2_kzg_single_prepare",
            "zakura_halo2_kzg_single_verify",
            "zakura_halo2_kzg_single_verify_pinned",
            "zakura_halo2_kzg_single_instances",
            "zakura_halo2_kzg_multi_prepare",
            "zakura_halo2_kzg_multi_verify",
            "zakura_halo2_kzg_multi_verify_pinned",
            "zakura_halo2_kzg_multi_instances",
        ]
    )
    prove_stub_roots = sorted(
        [
            "zakura_halo2_kzg_single_prove",
            "zakura_halo2_kzg_multi_prove",
        ]
    )
    consumer_roots = sorted(verification_roots + prove_stub_roots)
    shared_roots = ["rustcrypto_zakura_release"]
    archive_id = "halo2_kzg_migration_verifyonly"
    patterns = [
        r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover|random_cb)",
    ]
    final_patterns = [
        r"^zakura_halo2_kzg_(?:single|multi)_prove$",
        r"^rustcrypto_zakura_prove$",
    ]
    return {
        "id": "halo2-kzg-migration-verify-only",
        "scheme": "halo2_kzg_migration",
        "required_archive": archive_id,
        "required_archives": [archive_id],
        "forbidden_archives": ["halo2_kzg_migration_prover"],
        "required_roots": sorted(verification_roots + prove_stub_roots + shared_roots),
        "required_final_roots": sorted(verification_roots + shared_roots),
        "patterns": patterns,
        "final_patterns": final_patterns,
        "local_manifest_kind": "example-local-consumer-staticlib",
        "local_package": "halo2-kzg-migration",
        "local_package_version": "0.1.0",
        "local_target": "wasm32-unknown-unknown",
        "local_profile": "verify-only",
        "local_archive_id": archive_id,
        "local_archive_file": "libhalo2_kzg_migration.a",
        "local_consumer_roots": consumer_roots,
        "local_consumer_prefix": "zakura_halo2_kzg_",
        "local_verification_roots": verification_roots,
        "local_prove_stub_roots": prove_stub_roots,
        "local_shared_roots": shared_roots,
        "cargo": {
            "manifest": "examples/halo2-kzg-migration/Cargo.toml",
            "default_variant": "default",
            "variants": {
                "default": _cargo_variant(
                    manifest="examples/halo2-kzg-migration/Cargo.toml",
                    root_package="halo2-kzg-migration",
                    required_features={
                        "halo2-kzg-migration": ["verify-only"],
                        "rustcrypto-ffi": ["zakura-verify-only"],
                    },
                    forbidden_features={},
                    forbidden_packages=[],
                    features=["verify-only"],
                )
            },
        },
    }


def _plonk_bn254_migration_policy() -> dict:
    """Example-local PLONK/BN254 -> Pasta IPA migration verify-only policy."""
    verification_roots = sorted(
        [
            "zakura_plonk_bn254_add_prepare",
            "zakura_plonk_bn254_add_verify",
            "zakura_plonk_bn254_add_verify_pinned",
            "zakura_plonk_bn254_add_instances",
            "zakura_plonk_bn254_mul_add_prepare",
            "zakura_plonk_bn254_mul_add_verify",
            "zakura_plonk_bn254_mul_add_verify_pinned",
            "zakura_plonk_bn254_mul_add_instances",
            "zakura_plonk_bn254_u128_prepare",
            "zakura_plonk_bn254_u128_verify",
            "zakura_plonk_bn254_u128_verify_pinned",
            "zakura_plonk_bn254_u128_instances",
        ]
    )
    prove_stub_roots = sorted(
        [
            "zakura_plonk_bn254_add_prove",
            "zakura_plonk_bn254_mul_add_prove",
            "zakura_plonk_bn254_u128_prove",
        ]
    )
    consumer_roots = sorted(verification_roots + prove_stub_roots)
    shared_roots = ["rustcrypto_zakura_release"]
    archive_id = "plonk_bn254_migration_verifyonly"
    patterns = [
        r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover|random_cb)",
    ]
    final_patterns = [
        r"^zakura_plonk_bn254_(?:add|mul_add|u128)_prove$",
        r"^rustcrypto_zakura_prove$",
    ]
    return {
        "id": "plonk-bn254-migration-verify-only",
        "scheme": "plonk_bn254_migration",
        "required_archive": archive_id,
        "required_archives": [archive_id],
        "forbidden_archives": ["plonk_bn254_migration_prover"],
        "required_roots": sorted(verification_roots + prove_stub_roots + shared_roots),
        "required_final_roots": sorted(verification_roots + shared_roots),
        "patterns": patterns,
        "final_patterns": final_patterns,
        "local_manifest_kind": "example-local-consumer-staticlib",
        "local_package": "plonk-bn254-migration",
        "local_package_version": "0.1.0",
        "local_target": "wasm32-unknown-unknown",
        "local_profile": "verify-only",
        "local_archive_id": archive_id,
        "local_archive_file": "libplonk_bn254_migration.a",
        "local_consumer_roots": consumer_roots,
        "local_consumer_prefix": "zakura_plonk_bn254_",
        "local_verification_roots": verification_roots,
        "local_prove_stub_roots": prove_stub_roots,
        "local_shared_roots": shared_roots,
        "cargo": {
            "manifest": "examples/plonk-bn254-migration/Cargo.toml",
            "default_variant": "default",
            "variants": {
                "default": _cargo_variant(
                    manifest="examples/plonk-bn254-migration/Cargo.toml",
                    root_package="plonk-bn254-migration",
                    required_features={
                        "plonk-bn254-migration": ["verify-only"],
                        "rustcrypto-ffi": ["zakura-verify-only"],
                    },
                    forbidden_features={},
                    forbidden_packages=[],
                    features=["verify-only"],
                )
            },
        },
    }


def _halo2_ipa_policy() -> dict:
    entry, base = _main_entry("halo2_ipa")
    roots = _source_roots(entry, base)
    if not roots:
        raise PolicyError("halo2_ipa archive has no source roots")
    prover_roots = _prover_roots(roots)
    verifier_roots = [root for root in roots if root not in prover_roots]
    prefix = "rustcrypto_halo2_ipa_"
    patterns = sorted(
        set(
            _prover_patterns(prover_roots)
            + [
                r"^rustcrypto_halo2_ipa_(?:bn254_)?"
                r"(?:prepare|prove|pk_validate|keygen|key|v2)(?:_[A-Za-z0-9_]+)?$",
                _namespace_allow_pattern(prefix, verifier_roots),
            ]
        )
    )
    return {
        "id": "halo2-ipa-verify-only",
        "scheme": "halo2_ipa",
        "required_archive": "halo2_ipa",
        "required_archives": ["halo2_ipa"],
        "forbidden_archives": [],
        "required_roots": ["rustcrypto_halo2_ipa_bn254_verify"],
        "required_final_roots": ["rustcrypto_halo2_ipa_bn254_verify"],
        "patterns": patterns,
        "cargo": {
            "manifest": "rustcrypto-ffi/Cargo.toml",
            "default_variant": "default",
            "variants": {
                "default": _cargo_variant(
                    manifest="rustcrypto-ffi/Cargo.toml",
                    root_package="rustcrypto-ffi",
                    required_features={"rustcrypto-ffi": ["halo2-ipa-verify-only"]},
                    forbidden_features={},
                    forbidden_packages=[],
                    features=["full", "bn254-legacy", "halo2-ipa-verify-only"],
                )
            },
        },
    }


@lru_cache(maxsize=1)
def _build_policies() -> dict[str, dict]:
    return {
        "bls-verifier": _bls_policy(),
        "plonky3-app-verify-only": _plonky3_app_policy(),
        "plonky3-fresh-consumer-verify-only": _plonky3_fresh_consumer_policy(),
        "plonky3-legacy-verify-only": _plonky3_legacy_policy(),
        "zakura-verify-only": _zakura_policy(),
        "halo2-ipa-verify-only": _halo2_ipa_policy(),
        "halo2-kzg-migration-verify-only": _halo2_kzg_migration_policy(),
        "plonk-bn254-migration-verify-only": _plonk_bn254_migration_policy(),
    }


def registered_profiles() -> list[str]:
    return sorted(_build_policies())


def policy(profile: str | None) -> dict | None:
    if not isinstance(profile, str) or not profile:
        if looks_verify_only_profile(profile):
            raise PolicyError(f"unregistered verify-only profile policy: {profile!r}")
        return None
    specs = _build_policies()
    if profile in specs:
        return copy.deepcopy(specs[profile])
    if looks_verify_only_profile(profile):
        raise PolicyError(f"unregistered verify-only profile policy: {profile!r}")
    return None


def fingerprint(spec: dict) -> str:
    return hashlib.sha256(json.dumps(spec, sort_keys=True).encode("utf-8")).hexdigest()


def _format_hits(found: list[str]) -> str:
    if len(found) <= 8:
        return str(found)
    return f"{found[:8]} (+{len(found) - 8} more)"


def _hits_patterns(patterns, symbols) -> list[str]:
    compiled = [re.compile(pattern) for pattern in patterns]
    found = set()
    for raw in symbols:
        symbol = str(raw).removeprefix("_")
        if any(pattern.search(symbol) for pattern in compiled):
            found.add(symbol)
    return sorted(found)


def hits(spec: dict, symbols) -> list[str]:
    return _hits_patterns(spec.get("patterns", []), symbols)


def _archive_hits(spec: dict, archive_id: str, symbols) -> list[str]:
    patterns = list(spec.get("patterns", []))
    required = set(spec.get("required_archives") or [spec.get("required_archive")])
    if archive_id not in required:
        scoped = set(spec.get("archive_scoped_patterns", []))
        patterns = [pattern for pattern in patterns if pattern not in scoped]
    return _hits_patterns(patterns, symbols)


def _is_local_manifest(spec: dict) -> bool:
    return isinstance(spec.get("local_manifest_kind"), str)


def _exact_sorted_roots(actual, expected: list[str], what: str) -> None:
    if not isinstance(actual, list) or not all(isinstance(item, str) for item in actual):
        raise ValueError(f"{what} must be a string list")
    if actual != expected:
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        raise ValueError(f"{what} mismatch: missing={missing} extra={extra}")


def _allowed_local_kinds(spec: dict) -> list[str]:
    kinds: list[str] = []
    if isinstance(spec.get("local_manifest_kind"), str):
        kinds.append(spec["local_manifest_kind"])
    kinds.extend(spec.get("local_manifest_kinds", []))
    return sorted(set(kinds))


def _validate_local_plonky3_bundle(spec: dict, manifest: dict) -> None:
    if manifest.get("schemaVersion") != 2:
        raise ValueError(
            "local manifest schemaVersion must be 2, found "
            f"{manifest.get('schemaVersion')!r}"
        )
    if manifest.get("manifestKind") != PLONKY3_LOCAL_MANIFEST_KIND:
        raise ValueError(f"local manifestKind mismatch: {manifest.get('manifestKind')!r}")
    if manifest.get("package") != spec["local_package"]:
        raise ValueError(f"local manifest package mismatch: {manifest.get('package')!r}")
    if manifest.get("packageVersion") != spec["local_package_version"]:
        raise ValueError(
            f"local manifest packageVersion mismatch: {manifest.get('packageVersion')!r}"
        )
    if manifest.get("target") != spec["local_target"]:
        raise ValueError(f"local manifest target mismatch: {manifest.get('target')!r}")
    if manifest.get("profile") != spec["id"]:
        raise ValueError(f"local manifest profile mismatch: {manifest.get('profile')!r}")
    if manifest.get("consumerFeatures") != [spec["local_profile"]]:
        raise ValueError(
            f"local manifest consumerFeatures mismatch: {manifest.get('consumerFeatures')!r}"
        )
    if manifest.get("linkOrder") != spec["local_link_order"]:
        raise ValueError(f"local manifest linkOrder mismatch: {manifest.get('linkOrder')!r}")
    flags = manifest.get("systemLinkFlags", [])
    if not isinstance(flags, list) or flags:
        raise ValueError(f"local manifest systemLinkFlags must be empty: {flags!r}")

    archives = manifest.get("archives")
    expected_ids = spec["local_link_order"]
    if not isinstance(archives, dict) or sorted(archives) != sorted(expected_ids):
        raise ValueError(
            "local manifest archives mismatch: expected "
            f"{sorted(expected_ids)}, found "
            f"{sorted(archives) if isinstance(archives, dict) else archives!r}"
        )
    required_roots = list(spec["local_required_roots"])
    expected_owner_map = {root: "plonky3_app" for root in required_roots}
    for archive_id in expected_ids:
        entry = archives.get(archive_id)
        if not isinstance(entry, dict):
            raise ValueError(f"local archive {archive_id!r} must be an object")
        if entry.get("id") != archive_id:
            raise ValueError(
                f"local archive id mismatch: {entry.get('id')!r} != {archive_id!r}"
            )
        expected_file = spec["local_archive_files"][archive_id]
        if entry.get("file") != expected_file:
            raise ValueError(
                f"local archive file mismatch for {archive_id!r}: "
                f"{entry.get('file')!r} != {expected_file!r}"
            )
        if entry.get("profile") != spec["local_archive_profile"]:
            raise ValueError(
                f"local archive profile mismatch for {archive_id!r}: "
                f"{entry.get('profile')!r}"
            )
        if entry.get("features") != spec["local_archive_features"]:
            raise ValueError(
                f"local archive features mismatch for {archive_id!r}: "
                f"{entry.get('features')!r}"
            )
        expected_deps = ["common"] if archive_id == "plonky3_app" else []
        if entry.get("dependencies") != expected_deps:
            raise ValueError(
                f"local archive dependencies mismatch for {archive_id!r}: "
                f"{entry.get('dependencies')!r}"
            )
        expected_symbols = required_roots if archive_id == "plonky3_app" else []
        if entry.get("symbols") != expected_symbols:
            raise ValueError(
                f"local archive symbols mismatch for {archive_id!r}"
            )
        size = entry.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise ValueError(
                f"local archive {archive_id!r} size must be a positive integer: {size!r}"
            )
        sha256 = entry.get("sha256")
        if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ValueError(
                f"local archive {archive_id!r} sha256 must be 64 lowercase hex characters"
            )

    symbol_owners = manifest.get("symbolOwners")
    if symbol_owners != expected_owner_map:
        raise ValueError("local manifest symbolOwners mismatch with required verifier roots")
    ownership = manifest.get("ownership")
    if not isinstance(ownership, dict):
        raise ValueError("local manifest ownership must be an object")
    if ownership.get("archiveIds") != expected_ids:
        raise ValueError(f"local ownership archiveIds mismatch: {ownership.get('archiveIds')!r}")
    if ownership.get("consumerRoots") != required_roots:
        raise ValueError("local ownership consumerRoots mismatch")
    if ownership.get("sharedRoots") != []:
        raise ValueError("local ownership sharedRoots must be empty")
    if ownership.get("rootOwners") != expected_owner_map:
        raise ValueError("local ownership rootOwners mismatch")
    for root in required_roots:
        if PLONKY3_FORBIDDEN_ARCHIVE_PATTERN.search(root):
            raise ValueError(f"forbidden local ownership root: {root!r}")
    found = hits(spec, required_roots)
    if found:
        raise ValueError(f"forbidden local ownership roots: {_format_hits(found)}")


def _check_local_plonky3_bundle(
    spec: dict,
    manifest_path: pathlib.Path,
    manifest: dict,
    nm: pathlib.Path | str,
) -> str:
    _validate_local_plonky3_bundle(spec, manifest)
    archives = manifest["archives"]
    defined_by_id: dict[str, set[str]] = {}
    undefined_roots_by_id: dict[str, set[str]] = {}
    for archive_id in spec["local_link_order"]:
        entry = archives[archive_id]
        archive = manifest_path.parent / entry["file"]
        if not archive.is_file():
            raise ValueError(f"local archive missing: {archive}")
        if archive.stat().st_size != entry["size"]:
            raise ValueError(f"local archive size mismatch: {archive.name}")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != entry["sha256"]:
            raise ValueError(f"local archive sha256 mismatch: {archive.name}")
        symbols = defined_symbols(nm, archive, global_only=True)
        defined_by_id[archive_id] = symbols
        found = hits(spec, symbols)
        if found:
            raise ValueError(
                f"forbidden prover symbols in actual local archive {archive_id}: "
                f"{_format_hits(found)}"
            )
        forbidden = sorted(
            symbol
            for symbol in symbols
            if PLONKY3_FORBIDDEN_ARCHIVE_PATTERN.search(symbol)
        )
        if forbidden:
            raise ValueError(
                f"forbidden prover/PK/secret-RNG symbols in local archive "
                f"{archive_id}: {forbidden[:8]}"
            )
        roots = {symbol for symbol in symbols if symbol.startswith("rustcrypto_")}
        if sorted(roots) != entry["symbols"]:
            raise ValueError(
                f"local archive {archive_id} rustcrypto roots mismatch actual="
                f"{sorted(roots)} expected={entry['symbols']}"
            )
        undefined_roots_by_id[archive_id] = {
            symbol
            for symbol in undefined_symbols(nm, archive)
            if symbol.startswith("rustcrypto_")
        }
    closure_by_id = {
        "plonky3_app": ["plonky3_app", "common"],
        "common": ["common"],
    }
    for archive_id, undefined_roots in undefined_roots_by_id.items():
        available = {
            symbol
            for candidate in closure_by_id.get(archive_id, [archive_id])
            for symbol in defined_by_id.get(candidate, set())
            if symbol.startswith("rustcrypto_")
        }
        missing = sorted(undefined_roots - available)
        if missing:
            raise ValueError(
                f"local archive {archive_id} has unresolved rustcrypto symbols "
                f"outside link closure: {missing[:8]}"
            )
    for required in spec["local_required_roots"]:
        if required not in defined_by_id.get("plonky3_app", set()):
            raise ValueError(f"local verifier root missing: {required}")
    return fingerprint(spec)


def _validate_local_manifest(spec: dict, manifest: dict) -> None:
    if manifest.get("schemaVersion") != 2:
        raise ValueError(
            f"local manifest schemaVersion must be 2, found {manifest.get('schemaVersion')!r}"
        )
    if manifest.get("manifestKind") != spec["local_manifest_kind"]:
        raise ValueError(
            f"local manifestKind mismatch: {manifest.get('manifestKind')!r}"
        )
    if manifest.get("package") != spec["local_package"]:
        raise ValueError(f"local manifest package mismatch: {manifest.get('package')!r}")
    if manifest.get("target") != spec["local_target"]:
        raise ValueError(f"local manifest target mismatch: {manifest.get('target')!r}")
    if manifest.get("profile") != spec["id"]:
        raise ValueError(f"local manifest profile mismatch: {manifest.get('profile')!r}")
    if manifest.get("consumerFeatures") != [spec["local_profile"]]:
        raise ValueError(
            f"local manifest consumerFeatures mismatch: {manifest.get('consumerFeatures')!r}"
        )
    archive = manifest.get("archive")
    if not isinstance(archive, dict):
        raise ValueError("local manifest archive must be an object")
    archive_id = archive.get("id")
    if archive_id != spec["local_archive_id"]:
        raise ValueError(
            f"local archive id mismatch: {archive_id!r} (expected {spec['local_archive_id']!r})"
        )
    archive_file = archive.get("file")
    if archive_file != spec["local_archive_file"]:
        raise ValueError(
            f"local archive file mismatch: {archive_file!r} "
            f"(expected {spec['local_archive_file']!r})"
        )
    if archive.get("profile") != spec["local_profile"]:
        raise ValueError(f"local archive profile mismatch: {archive.get('profile')!r}")
    if archive.get("features") != [spec["local_profile"]]:
        raise ValueError(f"local archive features mismatch: {archive.get('features')!r}")
    size = archive.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise ValueError(f"local archive size must be a positive integer: {size!r}")
    sha256 = archive.get("sha256")
    if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("local archive sha256 must be 64 lowercase hex characters")
    ownership = archive.get("ownership")
    if not isinstance(ownership, dict):
        raise ValueError("local archive ownership must be an object")
    if ownership.get("archiveId") != spec["local_archive_id"]:
        raise ValueError("local ownership archiveId mismatch")
    if ownership.get("profile") != spec["local_profile"]:
        raise ValueError("local ownership profile mismatch")
    _exact_sorted_roots(
        ownership.get("verificationRoots"),
        spec["local_verification_roots"],
        "local ownership.verificationRoots",
    )
    _exact_sorted_roots(
        ownership.get("proveStubRoots"),
        spec["local_prove_stub_roots"],
        "local ownership.proveStubRoots",
    )
    _exact_sorted_roots(
        ownership.get("consumerRoots"),
        spec["local_consumer_roots"],
        "local ownership.consumerRoots",
    )
    _exact_sorted_roots(
        ownership.get("sharedRoots"),
        spec["local_shared_roots"],
        "local ownership.sharedRoots",
    )
    expected_owners = sorted(
        set(spec["local_consumer_roots"]) | set(spec["local_shared_roots"])
    )
    root_owners = ownership.get("rootOwners")
    if not isinstance(root_owners, dict) or sorted(root_owners) != expected_owners:
        raise ValueError(
            f"local ownership.rootOwners mismatch: {sorted(root_owners) if isinstance(root_owners, dict) else root_owners!r}"
        )
    for symbol, owner in root_owners.items():
        if owner != spec["local_archive_id"]:
            raise ValueError(
                f"local ownership root {symbol} has wrong archive {owner!r}"
            )
        if symbol.endswith("_prove") and symbol not in spec["local_prove_stub_roots"]:
            raise ValueError(f"unexpected prove root in local ownership: {symbol}")
    found = hits(spec, root_owners)
    if found:
        raise ValueError(f"forbidden local ownership roots: {_format_hits(found)}")


def _check_local_bundle(
    spec: dict,
    manifest_path: pathlib.Path,
    manifest: dict,
    nm: pathlib.Path | str,
) -> str:
    _validate_local_manifest(spec, manifest)
    archive_entry = manifest["archive"]
    archive = manifest_path.parent / archive_entry["file"]
    if not archive.is_file():
        raise ValueError(f"local archive missing: {archive}")
    if archive.stat().st_size != archive_entry["size"]:
        raise ValueError(f"local archive size mismatch: {archive.name}")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != archive_entry["sha256"]:
        raise ValueError(f"local archive sha256 mismatch: {archive.name}")
    symbols = defined_symbols(nm, archive, global_only=True)
    found = hits(spec, symbols)
    if found:
        raise ValueError(
            f"forbidden prover symbols in actual local archive: {_format_hits(found)}"
        )
    consumer_actual = {
        symbol for symbol in symbols
        if symbol.startswith(spec["local_consumer_prefix"])
    }
    if consumer_actual != set(spec["local_consumer_roots"]):
        missing = sorted(set(spec["local_consumer_roots"]) - consumer_actual)
        extra = sorted(consumer_actual - set(spec["local_consumer_roots"]))
        raise ValueError(
            f"local archive consumer roots mismatch: missing={missing} extra={extra}"
        )
    for root in (
        spec["local_verification_roots"]
        + spec["local_prove_stub_roots"]
        + spec["local_shared_roots"]
    ):
        if root not in symbols:
            raise ValueError(f"local verifier/shared root missing: {root}")
    return fingerprint(spec)


def validate_manifest(spec: dict, manifest: dict) -> None:
    if not isinstance(manifest, dict):
        raise ValueError("manifest is not an object")
    manifest_kind = manifest.get("manifestKind")
    allowed_local = _allowed_local_kinds(spec)
    if manifest_kind is not None and manifest_kind in allowed_local:
        if manifest_kind == PLONKY3_LOCAL_MANIFEST_KIND:
            _validate_local_plonky3_bundle(spec, manifest)
        else:
            _validate_local_manifest(spec, manifest)
        return
    if manifest_kind is not None:
        raise ValueError(
            f"unexpected local manifestKind for core profile: {manifest.get('manifestKind')!r}"
        )
    archives = manifest.get("archives")
    if not isinstance(archives, dict) or not archives:
        raise ValueError("manifest archives table is empty or invalid")
    symbol_owners = manifest.get("symbolOwners")
    if not isinstance(symbol_owners, dict) or not symbol_owners:
        raise ValueError("manifest symbolOwners table is empty or invalid")
    required_archives = list(spec.get("required_archives") or [spec["required_archive"]])
    for required in required_archives:
        entry = archives.get(required)
        if not isinstance(entry, dict):
            raise ValueError(f"verify-only archive absent: {required}")
        if not isinstance(entry.get("symbols"), list):
            raise ValueError(f"archive {required!r} has invalid symbols list")
    forbidden = set(spec.get("forbidden_archives", [])) & set(archives)
    if forbidden:
        raise ValueError(f"prover archives present: {sorted(forbidden)}")
    required_archive = spec["required_archive"]
    for root in spec.get("required_roots", []):
        entry = archives.get(required_archive, {})
        if root not in entry.get("symbols", []) or symbol_owners.get(root) != required_archive:
            raise ValueError(f"verifier root missing or owned by wrong archive: {root}")
    # Every declared root must have exactly the declared owner, and every
    # symbol owner must be reflected in that archive's root list.
    for archive_id, entry in archives.items():
        symbols = entry.get("symbols")
        if not isinstance(symbols, list):
            raise ValueError(f"archive {archive_id!r} has invalid symbols list")
        for symbol in symbols:
            if not isinstance(symbol, str):
                raise ValueError(f"archive {archive_id!r} has non-string symbol")
            if symbol_owners.get(symbol) != archive_id:
                raise ValueError(
                    f"manifest root ownership mismatch: {symbol} archived by {archive_id}, "
                    f"owned by {symbol_owners.get(symbol)!r}"
                )
    for symbol, owner in symbol_owners.items():
        if not isinstance(symbol, str) or not isinstance(owner, str):
            raise ValueError("manifest symbolOwners contains non-string entry")
        if owner not in archives:
            raise ValueError(f"symbol owner archive absent: {symbol} -> {owner}")
        if symbol not in archives[owner].get("symbols", []):
            raise ValueError(f"declared root missing from owner archive symbols: {symbol} -> {owner}")
    all_symbols = list(symbol_owners) + [
        symbol
        for entry in archives.values()
        for symbol in entry.get("symbols", [])
    ]
    found = hits(spec, all_symbols)
    if found:
        raise ValueError(f"forbidden manifest symbols: {_format_hits(found)}")
    # Manifest dependency closure must only reference present archives.
    for archive_id, entry in archives.items():
        dependencies = entry.get("dependencies", [])
        if not isinstance(dependencies, list):
            raise ValueError(f"archive {archive_id!r} has invalid dependencies list")
        for dep in dependencies:
            if not isinstance(dep, str) or dep not in archives:
                raise ValueError(f"archive {archive_id!r} has missing dependency {dep!r}")
        link_order = entry.get("linkOrder", [])
        if not isinstance(link_order, list):
            raise ValueError(f"archive {archive_id!r} has invalid linkOrder list")
        for dep in link_order:
            if not isinstance(dep, str) or dep not in archives:
                raise ValueError(f"archive {archive_id!r} linkOrder references missing {dep!r}")


def defined_symbols(nm: pathlib.Path | str, path: pathlib.Path | str, global_only: bool = True) -> set[str]:
    command = [str(nm), "--defined-only"]
    if global_only:
        command.append("-g")
    command.append(str(path))
    result = subprocess.run(command, check=True, capture_output=True, text=True)
    symbols: set[str] = set()
    for raw in result.stdout.splitlines():
        line = raw.strip()
        if not line or line.endswith(":"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        if len(parts) == 2:
            symbol_type, symbol_name = parts
        else:
            symbol_type, symbol_name = parts[-2], parts[-1]
        if symbol_type in {"U", "w", "v"}:
            continue
        symbols.add(symbol_name.removeprefix("_"))
    return symbols


def defined_roots(nm: pathlib.Path | str, path: pathlib.Path | str, global_only: bool = True) -> set[str]:
    return {symbol for symbol in defined_symbols(nm, path, global_only=global_only)
            if symbol.startswith("rustcrypto_")}


def undefined_symbols(nm: pathlib.Path | str, path: pathlib.Path | str) -> set[str]:
    command = [str(nm), "--undefined-only", str(path)]
    result = subprocess.run(command, check=True, capture_output=True, text=True)
    symbols: set[str] = set()
    for raw in result.stdout.splitlines():
        line = raw.strip()
        if not line or line.endswith(":"):
            continue
        symbols.add(line.split()[-1].removeprefix("_"))
    return symbols


def _manifest_archive_closure(manifest: dict, archive_id: str) -> set[str]:
    archives = manifest["archives"]
    seen: set[str] = set()
    stack = [archive_id]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        entry = archives.get(current, {})
        stack.extend(entry.get("dependencies", []))
    return seen


def check_bundle(spec: dict, manifest_path: pathlib.Path | str, nm: pathlib.Path | str) -> str:
    manifest_path = pathlib.Path(manifest_path).resolve()
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as error:
        raise ValueError(f"failed to parse manifest {manifest_path}: {error}") from error
    manifest_kind = manifest.get("manifestKind") if isinstance(manifest, dict) else None
    allowed_local = _allowed_local_kinds(spec)
    if manifest_kind is not None and manifest_kind in allowed_local:
        if manifest_kind == PLONKY3_LOCAL_MANIFEST_KIND:
            return _check_local_plonky3_bundle(spec, manifest_path, manifest, nm)
        return _check_local_bundle(spec, manifest_path, manifest, nm)
    if _is_local_manifest(spec):
        return _check_local_bundle(spec, manifest_path, manifest, nm)
    validate_manifest(spec, manifest)
    archives = manifest["archives"]
    actual_roots: dict[str, str] = {}
    all_defined: dict[str, set[str]] = {}
    undefined_by_archive: dict[str, set[str]] = {}
    for archive_id, entry in sorted(archives.items()):
        name = entry.get("file")
        if not isinstance(name, str) or not name or pathlib.Path(name).name != name:
            raise ValueError(f"invalid archive filename for {archive_id}: {name!r}")
        archive = manifest_path.parent / name
        if not archive.is_file():
            raise ValueError(f"archive missing: {archive}")
        if "size" in entry and archive.stat().st_size != entry["size"]:
            raise ValueError(f"archive size mismatch for {archive_id}: {archive.name}")
        if "sha256" in entry:
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            if digest != entry["sha256"]:
                raise ValueError(f"archive sha256 mismatch for {archive_id}: {archive.name}")
        symbols = defined_symbols(nm, archive, global_only=True)
        all_defined[archive_id] = symbols
        found = _archive_hits(spec, archive_id, symbols)
        if found:
            raise ValueError(f"forbidden symbols in actual archive {archive_id}: {_format_hits(found)}")
        roots = {symbol for symbol in symbols if symbol.startswith("rustcrypto_")}
        for root in roots:
            if root in actual_roots:
                raise ValueError(
                    f"root defined in two archives: {root} ({actual_roots[root]}, {archive_id})"
                )
            actual_roots[root] = archive_id
        undefined_by_archive[archive_id] = {
            symbol for symbol in undefined_symbols(nm, archive)
            if symbol.startswith("rustcrypto_")
        }
    expected_owners = manifest["symbolOwners"]
    if actual_roots != expected_owners:
        missing = sorted(set(expected_owners) - set(actual_roots))[:8]
        extra = sorted(set(actual_roots) - set(expected_owners))[:8]
        wrong = sorted(
            symbol
            for symbol in set(actual_roots) & set(expected_owners)
            if actual_roots[symbol] != expected_owners[symbol]
        )[:8]
        raise ValueError(
            "actual archive root ownership mismatch: "
            f"missing={missing} extra={extra} wrong_owner={wrong}"
        )
    required_archive = spec["required_archive"]
    for root in spec.get("required_roots", []):
        if root not in all_defined[required_archive]:
            raise ValueError(f"actual verifier roots missing: {root}")
    # Dependency closure must satisfy every undefined rustcrypto_ reference.
    for archive_id, undefined in sorted(undefined_by_archive.items()):
        if not undefined:
            continue
        closure = _manifest_archive_closure(manifest, archive_id)
        available: set[str] = set()
        for dep in closure:
            available.update(
                symbol for symbol in all_defined.get(dep, set())
                if symbol.startswith("rustcrypto_")
            )
        missing = sorted(undefined - available)
        if missing:
            raise ValueError(
                f"archive {archive_id} has unresolved rustcrypto symbols outside dependency "
                f"closure: {missing[:8]}"
            )
    return fingerprint(spec)


def check_wasm(spec: dict, wasm_path: pathlib.Path | str, nm: pathlib.Path | str) -> str:
    wasm_path = pathlib.Path(wasm_path)
    if not wasm_path.is_file() or wasm_path.stat().st_size == 0:
        raise ValueError(f"final wasm missing or empty: {wasm_path}")
    symbols = defined_symbols(nm, wasm_path, global_only=False)
    # Broad `archive_scoped_patterns` (for example the `prover` module token)
    # are enforced only on the scheme archive.  Generic dependency code such as
    # upstream keygen_vk's shared SynthesisBackend can legitimately contain
    # helper symbols whose module path includes `prover`; high-confidence roots
    # such as create_proof/keygen_pk remain forbidden in final modules.
    scoped = set(spec.get("archive_scoped_patterns", []))
    final_patterns = [
        p for p in spec.get("patterns", []) if p not in scoped
    ] + list(spec.get("final_patterns", []))
    found = _hits_patterns(final_patterns, symbols)
    if found:
        raise ValueError(f"forbidden symbols in final wasm: {_format_hits(found)}")
    required = spec.get("required_final_roots") or spec.get("required_roots", [])
    if _is_local_manifest(spec):
        missing = sorted(set(required) - symbols)
        if missing:
            raise ValueError(f"required verifier roots missing from final wasm: {missing}")
        consumer_actual = {
            symbol for symbol in symbols
            if symbol.startswith(spec["local_consumer_prefix"])
        }
        expected_verification = set(spec["local_verification_roots"])
        if consumer_actual != expected_verification:
            unexpected = sorted(consumer_actual - expected_verification)
            missing = sorted(expected_verification - consumer_actual)
            if unexpected:
                raise ValueError(
                    f"forbidden/unexpected consumer roots in final wasm: {unexpected}"
                )
            raise ValueError(
                f"required verifier roots missing from final wasm: {missing}"
            )
    else:
        roots = {symbol for symbol in symbols if symbol.startswith("rustcrypto_")}
        missing = sorted(set(required) - roots)
        if missing:
            raise ValueError(f"required verifier roots missing from final wasm: {missing}")
    return fingerprint(spec)


def parse_cargo_tree(text: str) -> tuple[set[str], dict[str, set[str]]]:
    packages: set[str] = set()
    features: dict[str, set[str]] = {}
    in_dev = False
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        if "[dev-dependencies]" in line:
            in_dev = True
            continue
        if in_dev:
            # cargo tree prints dev-dependencies last; they are not part of the
            # staticlib/package dependency graph.
            continue
        # Accept both Cargo tree character sets for historical graph fixtures.
        stripped = re.sub(r"^[│├└─|+`\\\-\s]+", "", line)
        if not stripped or stripped.startswith("["):
            continue
        feature_match = re.match(r'^([A-Za-z0-9_.-]+) feature "([^"]+)"', stripped)
        if feature_match:
            features.setdefault(feature_match.group(1), set()).add(feature_match.group(2))
            continue
        package_match = re.match(r"^([A-Za-z0-9_.-]+) v([0-9][^\s]*)", stripped)
        if not package_match:
            continue
        package = package_match.group(1)
        packages.add(package)
        # The feature field is at the end; a checkout path may contain [].
        bracket = re.search(r"\[([^\[\]]*)\](?:\s+\(\*\))?\s*$", stripped)
        if bracket:
            active = [item.strip() for item in bracket.group(1).split(",") if item.strip()]
            features.setdefault(package, set()).update(active)
    return packages, features


def validate_cargo_graph(spec: dict, graph_text: str, variant: str = "default") -> None:
    cargo = spec.get("cargo", {})
    variants = cargo.get("variants", {})
    if variant not in variants:
        raise ValueError(f"cargo graph variant {variant!r} is not registered for {spec['id']}")
    cfg = variants[variant]
    packages, active_features = parse_cargo_tree(graph_text)
    for package in cfg.get("forbidden_packages", []):
        if package in packages:
            raise ValueError(f"forbidden prover crate in cargo feature graph: {package}")
    for package, required in cfg.get("required_features", {}).items():
        active = active_features.get(package, set())
        missing = sorted(set(required) - active)
        if missing:
            raise ValueError(
                f"required verify-only feature missing from cargo graph: {package} {missing}"
            )
    for package, forbidden in cfg.get("forbidden_features", {}).items():
        active = active_features.get(package, set())
        found = sorted(set(forbidden) & active)
        if found:
            raise ValueError(
                f"forbidden prover feature active in cargo graph: {package} {found}"
            )


def cargo_tree_command(spec: dict, variant: str = "default") -> list[str]:
    cargo = spec.get("cargo", {})
    variants = cargo.get("variants", {})
    if variant not in variants:
        raise ValueError(f"cargo graph variant {variant!r} is not registered for {spec['id']}")
    cfg = variants[variant]
    manifest = (ROOT / cfg["manifest"]).resolve()
    command = [
        "cargo",
        "tree",
        "--locked",
        "--manifest-path",
        str(manifest),
        # Query resolved package features directly, not feature-edge nodes:
        # a deduplicated feature tree can omit dependency feature edges.
        "--edges",
        "normal,build",
        "--prefix",
        "none",
        "--color",
        "never",
        "--format",
        "{p} [{f}]",
    ]
    if cfg.get("no_default_features"):
        command.append("--no-default-features")
    if cfg.get("features"):
        command.extend(["--features", ",".join(cfg["features"])])
    return command


def run_cargo_tree(spec: dict, variant: str = "default") -> str:
    command = cargo_tree_command(spec, variant)
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        raise ValueError(
            f"cargo tree failed for {spec['id']} ({variant}): {result.stderr.strip()}"
        )
    return result.stdout


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--manifest", type=pathlib.Path, required=True)
    parser.add_argument("--nm", type=pathlib.Path, required=True)
    parser.add_argument("--wasm", type=pathlib.Path)
    parser.add_argument("--native-minimal", action="store_true")
    parser.add_argument(
        "--cargo-graph",
        type=pathlib.Path,
        help="use a captured/fixture cargo tree text instead of invoking cargo",
    )
    args = parser.parse_args()
    try:
        spec = policy(args.profile)
        if spec is None:
            if looks_verify_only_profile(args.profile):
                raise PolicyError(f"unregistered verify-only profile policy: {args.profile}")
            print(f"verify-only policy: no policy required for profile={args.profile}")
            return
        variant = spec.get("cargo", {}).get("default_variant", "default")
        if args.native_minimal and "native-minimal" in spec.get("cargo", {}).get("variants", {}):
            variant = "native-minimal"
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        if not args.native_minimal and manifest.get("profile") != args.profile:
            raise ValueError("manifest/profile mismatch")
        graph_text = (
            args.cargo_graph.read_text(encoding="utf-8")
            if args.cargo_graph is not None
            else run_cargo_tree(spec, variant)
        )
        validate_cargo_graph(spec, graph_text, variant)
        digest = check_bundle(spec, args.manifest, args.nm)
        if args.wasm:
            check_wasm(spec, args.wasm, args.nm)
        print(
            f"verify-only policy PASS: {args.profile} id={spec['id']} "
            f"sha256={digest} cargo_graph={variant}"
        )
    except (PolicyError, ValueError, KeyError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"verify-only policy FAIL: {exc}\n")


if __name__ == "__main__":
    main()
