#!/usr/bin/env python3
import unittest

from run_archive_coverage import plan


class ArchiveCoverageContract(unittest.TestCase):
    def setUp(self):
        self.manifest = {"archives": {"common": {"symbols": []}, "a": {"symbols": ["root"]}},
                         "symbolOwners": {"root": "a"}}
        self.inventory = {"a": {"root": "root", "define": "coverage_a", "export": "probe"}}

    def test_complete(self):
        self.assertEqual(plan(self.manifest, self.inventory), [("a", self.inventory["a"])])

    def test_new_archive_without_probe(self):
        self.manifest["archives"]["new"] = {"symbols": []}
        with self.assertRaises(ValueError):
            plan(self.manifest, self.inventory)

    def test_wrong_owner(self):
        self.manifest["symbolOwners"]["root"] = "common"
        with self.assertRaises(ValueError):
            plan(self.manifest, self.inventory)

    def test_missing_common(self):
        del self.manifest["archives"]["common"]
        with self.assertRaises(ValueError):
            plan(self.manifest, self.inventory)


if __name__ == "__main__":
    unittest.main()
