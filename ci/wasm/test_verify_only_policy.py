#!/usr/bin/env python3
import copy
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

from verify_only_policy import (
    PolicyError,
    cargo_tree_command,
    check_bundle,
    check_wasm,
    defined_roots,
    fingerprint,
    hits,
    looks_verify_only_profile,
    parse_cargo_tree,
    policy,
    registered_profiles,
    validate_cargo_graph,
    validate_manifest,
)

SCRIPT = pathlib.Path(__file__).resolve().parent / "verify_only_policy.py"

FAKE_NM = """#!/usr/bin/env python3
import json
import pathlib
import sys

args = sys.argv[1:]
mode = "undefined" if ("--undefined-only" in args or "-u" in args) else "defined"
global_only = "-g" in args
target = pathlib.Path(args[-1]).name
data = json.loads((pathlib.Path(__file__).resolve().parent / "nm_map.json").read_text())
entry = data.get(target, {})
if mode == "undefined":
    for symbol in entry.get("undefined", []):
        print(f"{'':16} U {symbol}")
else:
    for symbol in entry.get("defined", []):
        print(f"00000000 T {symbol}")
    if not global_only:
        for symbol in entry.get("local", []):
            print(f"00000000 t {symbol}")
"""


class FakeBundle:
    def __init__(self, root: pathlib.Path, profile: str, archives: dict[str, list[str]],
                 dependencies: dict[str, list[str]] | None = None,
                 extra_nm: dict[str, dict[str, list[str]]] | None = None):
        self.root = root
        self.tool = root / "fake-nm"
        self.tool.write_text(FAKE_NM, encoding="utf-8")
        self.tool.chmod(self.tool.stat().st_mode | stat.S_IEXEC)
        archives = copy.deepcopy(archives)
        deps = copy.deepcopy(dependencies or {})
        manifest = {
            "schemaVersion": 1,
            "package": "rustcrypto-ffi",
            "packageVersion": "0.4.0",
            "target": "wasm32-unknown-unknown",
            "cargoTarget": "wasm32-unknown-unknown",
            "profile": profile,
            "algorithms": [name for name in archives if name != "common"],
            "commonArchive": "common",
            "archives": {},
            "symbolOwners": {},
        }
        nm_map: dict[str, dict[str, list[str]]] = {}
        for aid, symbols in archives.items():
            data = f"fake archive {aid}\n".encode()
            file_name = f"librust_crypto_ffi_{aid}.a"
            (root / file_name).write_bytes(data)
            if aid == "common":
                archive_deps: list[str] = []
                link_order: list[str] = []
            else:
                archive_deps = list(deps.get(aid, ["common"] if "common" in archives else []))
                link_order = [aid] + ([ "common" ] if "common" in archives else [])
            manifest["archives"][aid] = {
                "file": file_name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
                "symbols": list(symbols),
                "dependencies": archive_deps,
                "linkOrder": link_order,
            }
            for symbol in symbols:
                manifest["symbolOwners"][symbol] = aid
            nm_map[file_name] = {"defined": list(symbols), "local": [], "undefined": []}
        if extra_nm:
            for key, value in extra_nm.items():
                if key in nm_map or key.endswith(".wasm"):
                    nm_map[key] = copy.deepcopy(value)
                else:
                    file_name = manifest["archives"][key]["file"]
                    nm_map[file_name] = copy.deepcopy(value)
        self.manifest = manifest
        self.manifest_path = root / "manifest.json"
        self.write_manifest(manifest)
        (root / "nm_map.json").write_text(json.dumps(nm_map), encoding="utf-8")
        self.nm_map_path = root / "nm_map.json"

    def write_manifest(self, manifest: dict | None = None) -> None:
        if manifest is not None:
            self.manifest = manifest
        self.manifest_path.write_text(json.dumps(self.manifest, indent=2) + "\n", encoding="utf-8")

    def set_nm(self, mapping: dict[str, dict[str, list[str]]]) -> None:
        self.nm_map_path.write_text(json.dumps(mapping), encoding="utf-8")

    def nm_map(self) -> dict:
        return json.loads(self.nm_map_path.read_text(encoding="utf-8"))


BLS_ROOTS = [
    "rustcrypto_groth16_bls12381_verify",
    "rustcrypto_groth16_bls12381_vk_validate",
    "rustcrypto_groth16_bls12381_proof_validate",
    "rustcrypto_groth16_bls12381_vk_digest",
    "rustcrypto_groth16_bls12381_profile_id",
    "rustcrypto_groth16_bls12381_codec_version",
]

CARGO_BLS_VALID = """\
rustcrypto-ffi v0.4.0 (/application/rustcrypto-ffi) [groth16-bls12381]
├── ark-groth16 v0.5.0 []
├── ark-bls12-381 v0.5.0 [default]
├── ark-relations v0.5.1 [default]
├── chacha20 v0.9.1 [default]
├── rand_core v0.6.4 [default]
├── getrandom v0.2.16 [default]
└── generic-array v0.14.9 [more_lengths]
"""

CARGO_BLS_PROVER_BAD = """\
rustcrypto-ffi v0.4.0 (/application/rustcrypto-ffi) [groth16-bls12381,groth16-bls12381-prover]
├── ark-r1cs-std v0.5.0 []
├── neptune v13.0.0 [arity2]
└── blstrs v0.7.1 []
"""


class PolicySelectionContract(unittest.TestCase):
    def test_registered_profiles_are_explicit(self):
        profiles = set(registered_profiles())
        for name in (
            "bls-verifier",
            "plonky3-app-verify-only",
            "plonky3-fresh-consumer-verify-only",
            "zakura-verify-only",
            "halo2-ipa-verify-only",
        ):
            with self.subTest(profile=name):
                self.assertIn(name, profiles)
                spec = policy(name)
                self.assertEqual(spec["id"], name)
                self.assertEqual(len(fingerprint(spec)), 64)

    def test_unregistered_verify_like_fails_closed(self):
        for name in ("mystery-verify-only", "foo-verifyonly", "new-verifier", "verify_only_x"):
            with self.subTest(profile=name):
                with self.assertRaises(PolicyError):
                    policy(name)
                self.assertTrue(looks_verify_only_profile(name))

    def test_non_verify_profile_has_no_policy(self):
        self.assertIsNone(policy("release"))
        self.assertIsNone(policy("zakura"))
        self.assertIsNone(policy("bls-prover"))
        self.assertFalse(looks_verify_only_profile("bls-prover"))

    def test_bls_patterns_are_derived_and_scheme_scoped(self):
        spec = policy("bls-verifier")
        self.assertIn("groth16_bls12381_prover", spec["forbidden_archives"])
        self.assertEqual(spec["required_archive"], "groth16_bls12381")
        for allowed in BLS_ROOTS:
            self.assertEqual(hits(spec, [allowed]), [], allowed)
        for forbidden in (
            "rustcrypto_groth16_bls12381_setup",
            "rustcrypto_groth16_bls12381_prove",
            "rustcrypto_groth16_bls12381_prepare",
            "rustcrypto_groth16_bls12381_prove_prepared",
            "rustcrypto_groth16_bls12381_prepared_prove",
            "rustcrypto_groth16_bls12381_prepared_release",
            "rustcrypto_groth16_bls12381_prepared_count",
            "rustcrypto_groth16_bls12381_prepared_bytes",
            "rustcrypto_groth16_bls12381_prepared_clear",
            "rustcrypto_groth16_bls12381_key_prepare",
            "rustcrypto_groth16_bls12381_key_release",
            "rustcrypto_groth16_bls12381_keygen",
            "rustcrypto_groth16_bls12381_keygen_pk",
            "rustcrypto_groth16_bls12381_v2_setup",
            "rustcrypto_groth16_bls12381_v2_prove",
            "rustcrypto_groth16_bls12381_random_cb",
            "rustcrypto_groth16_bls12381_setup_v2",
            "rustcrypto_groth16_bls12381_unreviewed_alias",
        ):
            with self.subTest(symbol=forbidden):
                self.assertEqual(hits(spec, [forbidden]), [forbidden])
        # Other schemes' prover roots must not be caught by the BLS policy.
        self.assertEqual(hits(spec, ["rustcrypto_groth16_bn254_prove"]), [])
        self.assertEqual(hits(spec, ["rustcrypto_halo2_ipa_bn254_prove"]), [])
        self.assertEqual(hits(spec, ["rustcrypto_plonky3_app_prove"]), [])

    def test_other_scheme_policies_are_scoped(self):
        app = policy("plonky3-app-verify-only")
        self.assertEqual(hits(app, ["rustcrypto_plonky3_app_prove"]),
                         ["rustcrypto_plonky3_app_prove"])
        self.assertEqual(hits(app, ["rustcrypto_plonky3_app_verify"]), [])
        self.assertEqual(hits(app, ["rustcrypto_halo2_ipa_bn254_prove"]), [])
        fresh = policy("plonky3-fresh-consumer-verify-only")
        self.assertEqual(hits(fresh, ["rustcrypto_fresh_air_prove"]),
                         ["rustcrypto_fresh_air_prove"])
        self.assertEqual(hits(fresh, ["rustcrypto_fresh_air_verify"]), [])
        self.assertEqual(hits(fresh, ["rustcrypto_groth16_bls12381_prove"]), [])

    def test_zakura_allows_public_prove_but_rejects_internal_prover_symbols(self):
        spec = policy("zakura-verify-only")
        self.assertEqual(hits(spec, ["rustcrypto_zakura_prove"]), [])
        self.assertEqual(hits(spec, ["rustcrypto_zakura_prepare"]), [])
        self.assertEqual(hits(spec, ["rustcrypto_zakura_verify"]), [])
        for internal in (
            "_ZN12halo2_proofs6create_proofE",
            "_ZN6prover9keygen_pkE",
            "_RNvNtCs_15rust_crypto_ffi...create_proof",
            "_RNvNtCs_15rust_crypto_ffi...Prover",
            "_RNvNtCs_15rust_crypto_ffi...SecretWitness",
            "_RNvNtCs_15rust_crypto_ffi...new_prover_rng",
            "_RNvNtCs_15rust_crypto_ffi...prover_rng",
            "something_prover_symbol",
        ):
            with self.subTest(symbol=internal):
                self.assertTrue(hits(spec, [internal]), internal)

    def test_halo2_policy(self):
        spec = policy("halo2-ipa-verify-only")
        for allowed in (
            "rustcrypto_halo2_ipa_bn254_verify",
            "rustcrypto_halo2_ipa_bn254_verify_pinned",
            "rustcrypto_halo2_ipa_bn254_proof_validate",
            "rustcrypto_halo2_ipa_bn254_instances_validate",
            "rustcrypto_halo2_ipa_bn254_vk_validate",
            "rustcrypto_halo2_ipa_bn254_vk_validate_pinned",
        ):
            self.assertEqual(hits(spec, [allowed]), [], allowed)
        for forbidden in (
            "rustcrypto_halo2_ipa_bn254_prepare",
            "rustcrypto_halo2_ipa_bn254_prove",
            "rustcrypto_halo2_ipa_bn254_pk_validate",
            "rustcrypto_halo2_ipa_bn254_prove_v2",
            "rustcrypto_halo2_ipa_bn254_keygen",
        ):
            with self.subTest(symbol=forbidden):
                self.assertEqual(hits(spec, [forbidden]), [forbidden])
        self.assertEqual(hits(spec, ["rustcrypto_groth16_bn254_prove"]), [])


class ManifestContract(unittest.TestCase):
    def setUp(self):
        self.spec = policy("bls-verifier")
        self.manifest = {
            "archives": {
                "groth16_bls12381": {
                    "symbols": list(BLS_ROOTS),
                    "dependencies": ["common"],
                    "linkOrder": ["groth16_bls12381", "common"],
                },
                "common": {"symbols": [], "dependencies": [], "linkOrder": []},
            },
            "symbolOwners": {root: "groth16_bls12381" for root in BLS_ROOTS},
        }

    def test_valid(self):
        validate_manifest(self.spec, self.manifest)
        self.assertEqual(len(fingerprint(self.spec)), 64)

    def test_each_prover_family(self):
        for symbol in (
            "rustcrypto_groth16_bls12381_setup",
            "rustcrypto_groth16_bls12381_prove",
            "rustcrypto_groth16_bls12381_prepare",
            "rustcrypto_groth16_bls12381_prepared_release",
            "rustcrypto_groth16_bls12381_prepared_count",
            "rustcrypto_groth16_bls12381_prepared_bytes",
            "rustcrypto_groth16_bls12381_prepared_clear",
            "rustcrypto_groth16_bls12381_prove_prepared",
            "rustcrypto_groth16_bls12381_key_prepare",
            "rustcrypto_groth16_bls12381_key_release",
            "rustcrypto_groth16_bls12381_keygen",
            "rustcrypto_groth16_bls12381_v2_setup",
            "rustcrypto_groth16_bls12381_v2_prove",
            "rustcrypto_groth16_bls12381_setup_only_alias",
        ):
            with self.subTest(symbol=symbol):
                manifest = copy.deepcopy(self.manifest)
                manifest["archives"]["common"]["symbols"].append(symbol)
                manifest["symbolOwners"][symbol] = "common"
                with self.assertRaises(ValueError):
                    validate_manifest(self.spec, manifest)
                self.assertEqual(hits(self.spec, [symbol]), [symbol])

    def test_setup_only_and_prepare_only_independent(self):
        for symbol in (
            "rustcrypto_groth16_bls12381_setup",
            "rustcrypto_groth16_bls12381_prepare",
        ):
            with self.subTest(symbol=symbol):
                manifest = copy.deepcopy(self.manifest)
                manifest["archives"]["groth16_bls12381"]["symbols"].append(symbol)
                manifest["symbolOwners"][symbol] = "groth16_bls12381"
                with self.assertRaises(ValueError):
                    validate_manifest(self.spec, manifest)

    def test_manifest_symbol_without_owner_is_rejected(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["archives"]["common"]["symbols"].append("rustcrypto_extra_root")
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, manifest)

    def test_owner_symbol_missing_from_archive_is_rejected(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["symbolOwners"]["rustcrypto_extra_root"] = "common"
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, manifest)

    def test_prover_archive_without_roots(self):
        self.manifest["archives"]["groth16_bls12381_prover"] = {
            "symbols": [],
            "dependencies": ["common"],
            "linkOrder": ["groth16_bls12381_prover", "common"],
        }
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, self.manifest)

    def test_required_archive_missing(self):
        del self.manifest["archives"]["groth16_bls12381"]
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, self.manifest)

    def test_verifier_owner_mismatch(self):
        self.manifest["symbolOwners"]["rustcrypto_groth16_bls12381_verify"] = "common"
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, self.manifest)

    def test_required_root_missing(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["archives"]["groth16_bls12381"]["symbols"].remove(
            "rustcrypto_groth16_bls12381_verify"
        )
        del manifest["symbolOwners"]["rustcrypto_groth16_bls12381_verify"]
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, manifest)

    def test_dependency_closure_missing_archive(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["archives"]["groth16_bls12381"]["dependencies"].append("missing_archive")
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, manifest)

    def test_link_order_missing_archive(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["archives"]["groth16_bls12381"]["linkOrder"].append("missing_archive")
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, manifest)

    def test_scheme_scope_unrelated_legal_prover_is_not_flagged(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["archives"]["halo2_ipa"] = {
            "symbols": [
                "rustcrypto_halo2_ipa_bn254_verify",
                "rustcrypto_halo2_ipa_bn254_prepare",
                "rustcrypto_halo2_ipa_bn254_prove",
            ],
            "dependencies": ["common"],
            "linkOrder": ["halo2_ipa", "common"],
        }
        for symbol in manifest["archives"]["halo2_ipa"]["symbols"]:
            manifest["symbolOwners"][symbol] = "halo2_ipa"
        manifest["archives"]["groth16_prover"] = {
            "symbols": ["rustcrypto_groth16_bn254_setup"],
            "dependencies": ["common"],
            "linkOrder": ["groth16_prover", "common"],
        }
        manifest["symbolOwners"]["rustcrypto_groth16_bn254_setup"] = "groth16_prover"
        validate_manifest(self.spec, manifest)

    def test_plonky3_app_verify_only_manifest(self):
        spec = policy("plonky3-app-verify-only")
        manifest = {
            "archives": {
                "plonky3_app": {
                    "symbols": ["rustcrypto_plonky3_app_verify", "rustcrypto_plonky3_app_inspect"],
                    "dependencies": ["common"],
                    "linkOrder": ["plonky3_app", "common"],
                },
                "common": {"symbols": [], "dependencies": [], "linkOrder": []},
            },
            "symbolOwners": {
                "rustcrypto_plonky3_app_verify": "plonky3_app",
                "rustcrypto_plonky3_app_inspect": "plonky3_app",
            },
        }
        validate_manifest(spec, manifest)
        bad = copy.deepcopy(manifest)
        bad["archives"]["plonky3_app"]["symbols"].append("rustcrypto_plonky3_app_prove")
        bad["symbolOwners"]["rustcrypto_plonky3_app_prove"] = "plonky3_app"
        with self.assertRaises(ValueError):
            validate_manifest(spec, bad)
        # A legal unrelated BN254 prover archive in the same full bundle is ok.
        legal = copy.deepcopy(manifest)
        legal["archives"]["groth16_prover"] = {
            "symbols": ["rustcrypto_groth16_bn254_setup", "rustcrypto_groth16_bn254_prove"],
            "dependencies": ["common"],
            "linkOrder": ["groth16_prover", "common"],
        }
        for symbol in legal["archives"]["groth16_prover"]["symbols"]:
            legal["symbolOwners"][symbol] = "groth16_prover"
        validate_manifest(spec, legal)

    def test_fresh_consumer_and_zakura_and_halo2_manifest(self):
        fresh = policy("plonky3-fresh-consumer-verify-only")
        manifest = {
            "archives": {
                "plonky3_fresh_consumer": {
                    "symbols": ["rustcrypto_fresh_air_verify"],
                    "dependencies": ["common"],
                    "linkOrder": ["plonky3_fresh_consumer", "common"],
                },
                "common": {"symbols": [], "dependencies": [], "linkOrder": []},
            },
            "symbolOwners": {"rustcrypto_fresh_air_verify": "plonky3_fresh_consumer"},
        }
        validate_manifest(fresh, manifest)
        bad = copy.deepcopy(manifest)
        bad["archives"]["plonky3_fresh_consumer"]["symbols"].append("rustcrypto_fresh_air_prove")
        bad["symbolOwners"]["rustcrypto_fresh_air_prove"] = "plonky3_fresh_consumer"
        with self.assertRaises(ValueError):
            validate_manifest(fresh, bad)

        zakura = policy("zakura-verify-only")
        zmanifest = {
            "archives": {
                "zakura": {
                    "symbols": [
                        "rustcrypto_zakura_verify",
                        "rustcrypto_zakura_prove",
                        "rustcrypto_zakura_prepare",
                    ],
                    "dependencies": ["common"],
                    "linkOrder": ["zakura", "common"],
                },
                "common": {"symbols": [], "dependencies": [], "linkOrder": []},
            },
            "symbolOwners": {
                "rustcrypto_zakura_verify": "zakura",
                "rustcrypto_zakura_prove": "zakura",
                "rustcrypto_zakura_prepare": "zakura",
            },
        }
        validate_manifest(zakura, zmanifest)
        zbad = copy.deepcopy(zmanifest)
        zbad["archives"]["zakura"]["symbols"].append("rustcrypto_zakura_unexpected_alias")
        zbad["symbolOwners"]["rustcrypto_zakura_unexpected_alias"] = "zakura"
        with self.assertRaises(ValueError):
            validate_manifest(zakura, zbad)

        halo2 = policy("halo2-ipa-verify-only")
        hmanifest = {
            "archives": {
                "halo2_ipa": {
                    "symbols": ["rustcrypto_halo2_ipa_bn254_verify"],
                    "dependencies": ["common"],
                    "linkOrder": ["halo2_ipa", "common"],
                },
                "common": {"symbols": [], "dependencies": [], "linkOrder": []},
            },
            "symbolOwners": {"rustcrypto_halo2_ipa_bn254_verify": "halo2_ipa"},
        }
        validate_manifest(halo2, hmanifest)
        hbad = copy.deepcopy(hmanifest)
        hbad["archives"]["halo2_ipa"]["symbols"].append("rustcrypto_halo2_ipa_bn254_prove")
        hbad["symbolOwners"]["rustcrypto_halo2_ipa_bn254_prove"] = "halo2_ipa"
        with self.assertRaises(ValueError):
            validate_manifest(halo2, hbad)


class CargoGraphContract(unittest.TestCase):
    def test_resolved_package_graph_command(self):
        cmd = cargo_tree_command(policy("plonky3-app-verify-only"))
        for option, value in (("--edges", "normal,build"),
                              ("--prefix", "none"),
                              ("--color", "never"),
                              ("--format", "{p} [{f}]"),
                              ("--features", "verify-only")):
            self.assertEqual(cmd[cmd.index(option) + 1], value)
        self.assertIn("--locked", cmd)

    def test_flat_external_graph_and_ascii_fixture(self):
        spec = policy("plonky3-app-verify-only")
        root = "plonky3-external-air v0.1.0 (/checkout/app) [default,full,verify-only]\n"
        dependency = "rustcrypto-ffi v0.4.0 (/checkout/[repo]/rustcrypto-ffi) [full,plonky3,plonky3-verify-only] (*)\n"
        for prefix in ("", "|   `-- ", "│   └── "):
            with self.subTest(prefix=prefix):
                graph = root + prefix + dependency
                validate_cargo_graph(spec, graph)
                with self.assertRaisesRegex(ValueError, "required verify-only feature missing"):
                    validate_cargo_graph(spec, graph.replace(",plonky3-verify-only", ""))
        # Flat output must still reject forbidden dependencies/features.
        with self.assertRaises(ValueError):
            validate_cargo_graph(policy("bls-verifier"), CARGO_BLS_VALID + "ark-bn254 v0.5.0 []\n")
        with self.assertRaises(ValueError):
            validate_cargo_graph(policy("bls-verifier"), CARGO_BLS_VALID + "rustcrypto-ffi v0.4.0 [groth16-bls12381-prover] (*)\n")

    def test_bls_valid_graph(self):
        validate_cargo_graph(policy("bls-verifier"), CARGO_BLS_VALID, "default")
        validate_cargo_graph(policy("bls-verifier"), CARGO_BLS_VALID, "native-minimal")

    def test_bls_forbidden_packages_independent(self):
        spec = policy("bls-verifier")
        for package in ("ark-r1cs-std", "neptune", "blstrs", "ark-bn254"):
            with self.subTest(package=package):
                text = CARGO_BLS_VALID + f"├── {package} v0.5.0 []\n"
                with self.assertRaises(ValueError):
                    validate_cargo_graph(spec, text, "default")

    def test_bls_forbidden_features_independent(self):
        spec = policy("bls-verifier")
        for feature in (
            "groth16-bls12381-prover",
            "groth16-bls12381-parallel",
            "groth16-bls12381-test-hooks",
        ):
            with self.subTest(feature=feature):
                text = CARGO_BLS_VALID.replace(
                    "[groth16-bls12381]",
                    f"[groth16-bls12381,{feature}]",
                )
                with self.assertRaises(ValueError):
                    validate_cargo_graph(spec, text, "default")
                node_text = CARGO_BLS_VALID + f'├── rustcrypto-ffi feature "{feature}"\n'
                with self.assertRaises(ValueError):
                    validate_cargo_graph(spec, node_text, "default")

    def test_bls_missing_required_feature(self):
        with self.assertRaises(ValueError):
            validate_cargo_graph(
                policy("bls-verifier"),
                CARGO_BLS_VALID.replace("[groth16-bls12381]", "[full]"),
                "default",
            )

    def test_dev_dependencies_are_distinguished_and_ignored(self):
        text = CARGO_BLS_VALID + """\
[dev-dependencies]
├── ark-r1cs-std v0.5.0 []
├── neptune v13.0.0 [arity2]
├── blstrs v0.7.1 []
└── rustcrypto-ffi feature "groth16-bls12381-prover"
"""
        validate_cargo_graph(policy("bls-verifier"), text, "default")

    def test_build_dependencies_are_not_dev(self):
        text = CARGO_BLS_VALID + """\
│   [build-dependencies]
│   └── neptune v13.0.0 [arity2]
"""
        with self.assertRaises(ValueError):
            validate_cargo_graph(policy("bls-verifier"), text, "default")

    def test_parse_cargo_tree_features(self):
        packages, features = parse_cargo_tree(CARGO_BLS_PROVER_BAD)
        self.assertIn("ark-r1cs-std", packages)
        self.assertIn("groth16-bls12381-prover", features["rustcrypto-ffi"])

    def test_external_app_features(self):
        app = policy("plonky3-app-verify-only")
        valid = """\
plonky3-external-air v0.1.0 (/application/examples/plonky3-external-air) [default,full,verify-only]
├── rustcrypto-ffi v0.4.0 (/application/rustcrypto-ffi) [default,full,plonky3,plonky3-verify-only]
└── p3-air v0.8.0 []
"""
        validate_cargo_graph(app, valid, "default")
        with self.assertRaises(ValueError):
            validate_cargo_graph(app, valid.replace(",verify-only", ""), "default")
        with self.assertRaises(ValueError):
            validate_cargo_graph(app, valid.replace(",plonky3-verify-only", ""), "default")
        fresh = policy("plonky3-fresh-consumer-verify-only")
        fresh_valid = """\
plonky3-fresh-consumer v0.1.0 (/application/examples/plonky3-fresh-consumer) [default,plonky3,verify-only]
└── rustcrypto-ffi v0.4.0 (/application/rustcrypto-ffi) [plonky3,plonky3-verify-only]
"""
        validate_cargo_graph(fresh, fresh_valid, "default")
        with self.assertRaises(ValueError):
            validate_cargo_graph(fresh, fresh_valid.replace(",verify-only", ""), "default")

    def test_zakura_and_halo2_required_features(self):
        zakura = policy("zakura-verify-only")
        valid = "rustcrypto-ffi v0.4.0 [default,full,zakura,zakura-verify-only]\n"
        validate_cargo_graph(zakura, valid, "default")
        with self.assertRaises(ValueError):
            validate_cargo_graph(zakura, "rustcrypto-ffi v0.4.0 [default,full,zakura]\n", "default")
        halo2 = policy("halo2-ipa-verify-only")
        valid_h = "rustcrypto-ffi v0.4.0 [default,full,bn254-legacy,halo2-ipa-verify-only]\n"
        validate_cargo_graph(halo2, valid_h, "default")
        with self.assertRaises(ValueError):
            validate_cargo_graph(halo2, "rustcrypto-ffi v0.4.0 [default,full,bn254-legacy]\n", "default")


class ArchiveAndWasmContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)

    def _bls_bundle(self, extra_archives=None, extra_nm=None):
        archives = {
            "groth16_bls12381": list(BLS_ROOTS),
            "common": [],
        }
        if extra_archives:
            archives.update(extra_archives)
        deps = {name: ["common"] for name in archives if name != "common"}
        bundle = FakeBundle(
            self.root,
            "bls-verifier",
            archives,
            dependencies=deps,
            extra_nm=extra_nm,
        )
        return bundle, policy("bls-verifier")

    def test_valid_bundle_passes(self):
        bundle, spec = self._bls_bundle()
        self.assertEqual(check_bundle(spec, bundle.manifest_path, bundle.tool), fingerprint(spec))

    def test_manifest_contamination_fails(self):
        bundle, spec = self._bls_bundle()
        bundle.manifest["archives"]["common"]["symbols"].append("rustcrypto_groth16_bls12381_setup")
        bundle.manifest["symbolOwners"]["rustcrypto_groth16_bls12381_setup"] = "common"
        bundle.write_manifest()
        with self.assertRaises(ValueError):
            check_bundle(spec, bundle.manifest_path, bundle.tool)

    def test_actual_archive_contamination_fails(self):
        bundle, spec = self._bls_bundle()
        nm_map = bundle.nm_map()
        nm_map[bundle.manifest["archives"]["groth16_bls12381"]["file"]]["defined"].append(
            "rustcrypto_groth16_bls12381_prepared_prove"
        )
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError) as caught:
            check_bundle(spec, bundle.manifest_path, bundle.tool)
        self.assertIn("forbidden symbols in actual archive", str(caught.exception))

    def test_actual_archive_contamination_in_common_fails(self):
        bundle, spec = self._bls_bundle()
        nm_map = bundle.nm_map()
        nm_map[bundle.manifest["archives"]["common"]["file"]]["defined"].append(
            "rustcrypto_groth16_bls12381_v2_prove"
        )
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_bundle(spec, bundle.manifest_path, bundle.tool)

    def test_actual_archive_missing_required_root_fails(self):
        bundle, spec = self._bls_bundle()
        nm_map = bundle.nm_map()
        symbols = nm_map[bundle.manifest["archives"]["groth16_bls12381"]["file"]]["defined"]
        symbols.remove("rustcrypto_groth16_bls12381_verify")
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_bundle(spec, bundle.manifest_path, bundle.tool)

    def test_actual_archive_extra_root_not_in_manifest_fails(self):
        bundle, spec = self._bls_bundle()
        nm_map = bundle.nm_map()
        nm_map[bundle.manifest["archives"]["common"]["file"]]["defined"].append(
            "rustcrypto_extra_root"
        )
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_bundle(spec, bundle.manifest_path, bundle.tool)

    def test_archive_hash_mismatch_fails(self):
        bundle, spec = self._bls_bundle()
        archive = self.root / bundle.manifest["archives"]["groth16_bls12381"]["file"]
        archive.write_bytes(archive.read_bytes() + b"tampered")
        with self.assertRaises(ValueError) as caught:
            check_bundle(spec, bundle.manifest_path, bundle.tool)
        self.assertIn("size mismatch", str(caught.exception))

    def test_dependency_closure_resolution_fails(self):
        bundle, spec = self._bls_bundle(extra_nm={
            "groth16_bls12381": {
                "defined": list(BLS_ROOTS),
                "undefined": ["rustcrypto_missing_dependency"],
                "local": [],
            }
        })
        with self.assertRaises(ValueError) as caught:
            check_bundle(spec, bundle.manifest_path, bundle.tool)
        self.assertIn("unresolved", str(caught.exception))

    def test_dependency_closure_missing_archive_fails(self):
        bundle, spec = self._bls_bundle()
        bundle.manifest["archives"]["groth16_bls12381"]["dependencies"].append("absent")
        bundle.write_manifest()
        with self.assertRaises(ValueError):
            check_bundle(spec, bundle.manifest_path, bundle.tool)

    def test_unrelated_legal_prover_archive_in_full_bundle_passes(self):
        bundle, spec = self._bls_bundle(extra_archives={
            "halo2_ipa": [
                "rustcrypto_halo2_ipa_bn254_verify",
                "rustcrypto_halo2_ipa_bn254_prepare",
                "rustcrypto_halo2_ipa_bn254_prove",
            ],
            "groth16_prover": ["rustcrypto_groth16_bn254_setup"],
        })
        self.assertEqual(check_bundle(spec, bundle.manifest_path, bundle.tool), fingerprint(spec))

    def test_wasm_required_and_forbidden_symbols(self):
        bundle, spec = self._bls_bundle()
        wasm = self.root / "probe.wasm"
        wasm.write_bytes(b"\0asm\1\0\0\0")
        nm_map = bundle.nm_map()
        nm_map["probe.wasm"] = {
            "defined": ["rustcrypto_groth16_bls12381_verify", "rustcrypto_sha256"],
            "local": ["nim_probe"],
            "undefined": [],
        }
        bundle.set_nm(nm_map)
        self.assertEqual(check_wasm(spec, wasm, bundle.tool), fingerprint(spec))
        # final wasm contamination
        nm_map["probe.wasm"]["defined"].append("rustcrypto_groth16_bls12381_prepared_prove")
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_wasm(spec, wasm, bundle.tool)
        # missing required verifier root
        nm_map["probe.wasm"]["defined"] = ["rustcrypto_sha256"]
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_wasm(spec, wasm, bundle.tool)

    def test_zakura_archive_and_wasm_scope(self):
        spec = policy("zakura-verify-only")
        bundle = FakeBundle(
            self.root,
            "zakura-verify-only",
            {
                "zakura": [
                    "rustcrypto_zakura_verify",
                    "rustcrypto_zakura_prove",
                    "rustcrypto_zakura_prepare",
                ],
                "common": [],
            },
            dependencies={"zakura": ["common"]},
        )
        self.assertEqual(check_bundle(spec, bundle.manifest_path, bundle.tool), fingerprint(spec))
        wasm = self.root / "probe.wasm"
        wasm.write_bytes(b"\0asm\1\0\0\0")
        nm_map = bundle.nm_map()
        nm_map["probe.wasm"] = {
            "defined": ["rustcrypto_zakura_verify", "rustcrypto_zakura_prove"],
            "local": [],
            "undefined": [],
        }
        bundle.set_nm(nm_map)
        self.assertEqual(check_wasm(spec, wasm, bundle.tool), fingerprint(spec))
        # Full/prover contamination in common caught via high-confidence token.
        nm_map[bundle.manifest["archives"]["common"]["file"]]["defined"].extend([
            "_ZN12halo2_proofs6create_proofE",
            "_ZN6prover9keygen_pkE",
        ])
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_bundle(spec, bundle.manifest_path, bundle.tool)
        # Generic prover module names in dependency common are allowed (not in
        # the scheme archive); the scheme archive carrying them is rejected.
        nm_map[bundle.manifest["archives"]["common"]["file"]]["defined"] = [
            "_RNv...halo2_proofs...prover...PastaSortKey"
        ]
        bundle.set_nm(nm_map)
        self.assertEqual(check_bundle(spec, bundle.manifest_path, bundle.tool), fingerprint(spec))
        nm_map[bundle.manifest["archives"]["zakura"]["file"]]["defined"].append(
            "_ZN12halo2_proofs6proverE"
        )
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_bundle(spec, bundle.manifest_path, bundle.tool)
        nm_map[bundle.manifest["archives"]["zakura"]["file"]]["defined"].pop()
        # Generic upstream prover-module helper names in final wasm are allowed
        # when reached via shared dependency code (for example keygen_vk's
        # SynthesisBackend); high-confidence create_proof remains forbidden.
        nm_map["probe.wasm"]["defined"].append(
            "_RNv...halo2_proofs...plonk...prover...AdviceWitness"
        )
        bundle.set_nm(nm_map)
        self.assertEqual(check_wasm(spec, wasm, bundle.tool), fingerprint(spec))
        nm_map["probe.wasm"]["defined"].pop()
        nm_map["probe.wasm"]["defined"].append("_ZN12halo2_proofs6create_proofE")
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_wasm(spec, wasm, bundle.tool)
        nm_map["probe.wasm"]["defined"][-1] = (
            "_RNvNtCs_15rust_crypto_ffi...plonk...Prover"
        )
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_wasm(spec, wasm, bundle.tool)
        nm_map["probe.wasm"]["defined"][-1] = (
            "_RNvNtCs_15rust_crypto_ffi...new_prover_rng"
        )
        bundle.set_nm(nm_map)
        with self.assertRaises(ValueError):
            check_wasm(spec, wasm, bundle.tool)


class CliContract(unittest.TestCase):
    def test_cli_positive_negative_and_unregistered(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            bundle = FakeBundle(
                root,
                "bls-verifier",
                {"groth16_bls12381": list(BLS_ROOTS), "common": []},
                dependencies={"groth16_bls12381": ["common"]},
            )
            graph = root / "cargo-tree.txt"
            graph.write_text(CARGO_BLS_VALID, encoding="utf-8")
            base = [
                sys.executable,
                str(SCRIPT),
                "--manifest",
                str(bundle.manifest_path),
                "--nm",
                str(bundle.tool),
                "--cargo-graph",
                str(graph),
            ]
            ok = subprocess.run(
                base + ["--profile", "bls-verifier"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("verify-only policy PASS: bls-verifier", ok.stdout)
            self.assertIn(f"sha256={fingerprint(policy('bls-verifier'))}", ok.stdout)

            unregistered = subprocess.run(
                base + ["--profile", "unknown-verify-only"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(unregistered.returncode, 0)
            self.assertIn("unregistered verify-only", unregistered.stderr)

            bad_graph = root / "bad-cargo-tree.txt"
            bad_graph.write_text(CARGO_BLS_PROVER_BAD, encoding="utf-8")
            prover = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--profile",
                    "bls-verifier",
                    "--manifest",
                    str(bundle.manifest_path),
                    "--nm",
                    str(bundle.tool),
                    "--cargo-graph",
                    str(bad_graph),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(prover.returncode, 0)
            self.assertIn("forbidden prover", prover.stderr)

            # Relabeling a manifest profile to another scheme's label fails.
            spoof = json.loads(bundle.manifest_path.read_text(encoding="utf-8"))
            spoof["profile"] = "plonky3-app-verify-only"
            bundle.write_manifest(spoof)
            mismatch = subprocess.run(
                base + ["--profile", "bls-verifier"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(mismatch.returncode, 0)
            self.assertIn("manifest/profile mismatch", mismatch.stderr)


if __name__ == "__main__":
    unittest.main()
