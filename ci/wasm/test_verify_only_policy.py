#!/usr/bin/env python3
import copy
import unittest

from verify_only_policy import fingerprint, hits, policy, validate_manifest


class VerifyOnlyContract(unittest.TestCase):
    def setUp(self):
        self.spec = policy("bls-verifier")
        root = "rustcrypto_groth16_bls12381_verify"
        self.manifest = {
            "archives": {"groth16_bls12381": {"symbols": [root]}, "common": {"symbols": []}},
            "symbolOwners": {root: "groth16_bls12381"},
        }

    def test_valid(self):
        validate_manifest(self.spec, self.manifest)
        self.assertEqual(len(fingerprint(self.spec)), 64)

    def test_each_prover_family(self):
        for suffix in ("setup", "prove", "prepare", "prepared_prove", "prepared_release",
                       "prepared_count", "prepared_bytes", "prepared_clear", "key_free", "v2_prove"):
            symbol = "rustcrypto_groth16_bls12381_" + suffix
            with self.subTest(symbol=symbol):
                manifest = copy.deepcopy(self.manifest)
                manifest["archives"]["common"]["symbols"].append(symbol)
                with self.assertRaises(ValueError):
                    validate_manifest(self.spec, manifest)
                self.assertEqual(hits(self.spec, [symbol]), [symbol])

    def test_prover_archive_without_roots(self):
        self.manifest["archives"]["groth16_bls12381_prover"] = {"symbols": []}
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, self.manifest)

    def test_verifier_owner_mismatch(self):
        self.manifest["symbolOwners"]["rustcrypto_groth16_bls12381_verify"] = "common"
        with self.assertRaises(ValueError):
            validate_manifest(self.spec, self.manifest)

    def test_scheme_scope(self):
        self.assertEqual(hits(self.spec, ["rustcrypto_groth16_bn254_prove"]), [])
        self.assertEqual(hits(policy("plonky3-app-verify-only"),
                              ["rustcrypto_plonky3_app_prove"]),
                         ["rustcrypto_plonky3_app_prove"])


if __name__ == "__main__":
    unittest.main()
