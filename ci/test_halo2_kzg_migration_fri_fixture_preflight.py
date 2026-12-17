#!/usr/bin/env python3
"""Positive/negative contract tests for FRI fixture preflight."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import halo2_kzg_migration_fri_fixture_preflight as preflight  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
REAL_FIXTURE = ROOT / "tests/fixtures/halo2_kzg_migration/fri"
SCRIPT = Path(__file__).resolve().parent / "halo2_kzg_migration_fri_fixture_preflight.py"
FIXTURE_REL = Path("tests/fixtures/halo2_kzg_migration/fri")
ALL_FILES = (
    "manifest.json",
    "v1/fixture.proof",
    "v1/fixture.public",
    "v1/fixture.descriptor",
    "v1/fixture.descriptor.sha256",
    "v2/fixture.proof",
    "v2/fixture.public",
    "v2/fixture.descriptor",
    "v2/fixture.descriptor.sha256",
)


class FriFixturePreflightTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(
            prefix="fri-fixture-preflight-test-"
        )
        self.addCleanup(self._tmp.cleanup)
        self.temp = Path(self._tmp.name)
        self.repo = self.temp / "repo"
        self.fixture = self.repo / FIXTURE_REL
        self.fresh_fixture()

    def fresh_fixture(self) -> None:
        if self.fixture.exists() or self.fixture.is_symlink():
            shutil.rmtree(self.fixture)
        self.fixture.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(REAL_FIXTURE, self.fixture)

    def manifest_path(self) -> Path:
        return self.fixture / "manifest.json"

    def load_manifest(self) -> dict:
        return json.loads(self.manifest_path().read_text(encoding="utf-8"))

    def write_manifest(self, data: dict) -> None:
        self.manifest_path().write_text(
            json.dumps(data, indent=2) + "\n", encoding="utf-8"
        )

    def mutate_manifest(self, callback) -> None:
        data = self.load_manifest()
        callback(data)
        self.write_manifest(data)

    def write_inventory(
        self,
        lines: list[str] | None = None,
        *,
        extra_unrelated: bool = False,
    ) -> Path:
        if lines is None:
            lines = [f"{FIXTURE_REL.as_posix()}/{rel}" for rel in ALL_FILES]
        if extra_unrelated:
            lines = [
                "README.md",
                "tests/algorithm/test_halo2_kzg_migration_fri.nim",
                *lines,
                "",
            ]
        path = self.temp / "tracked-inventory.txt"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def write_fake_git(self) -> Path:
        path = self.temp / "fake-git"
        path.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "args = sys.argv[1:]\n"
            "if 'rev-parse' in args:\n"
            "    if os.environ.get('FAKE_GIT_MODE') == 'no-worktree':\n"
            "        sys.exit(128)\n"
            "    print('true')\n"
            "    sys.exit(0)\n"
            "if 'ls-files' in args:\n"
            "    target = args[-1]\n"
            "    untracked = os.environ.get('FAKE_GIT_UNTRACKED', '')\n"
            "    if untracked and target == untracked:\n"
            "        sys.exit(1)\n"
            "    sys.exit(0)\n"
            "sys.exit(2)\n",
            encoding="utf-8",
        )
        path.chmod(0o755)
        return path

    def check(
        self,
        *,
        mode: str = "auto",
        inventory: Path | str | None = None,
        git_executable: str = "git",
    ) -> list[str]:
        return preflight.check(
            self.repo,
            self.fixture,
            mode=mode,
            tracked_inventory=inventory,
            git_executable=git_executable,
        )

    def assert_has(self, errors: list[str], needle: str) -> None:
        self.assertTrue(errors, "expected preflight failure but it passed")
        self.assertTrue(
            any(needle in error for error in errors),
            f"expected error containing {needle!r}, got {errors}",
        )

    # --- positive / mode selection -------------------------------------

    def test_positive_content_only_non_git_auto(self) -> None:
        self.assertEqual(self.check(), [])

    def test_real_repo_auto_positive(self) -> None:
        errors = preflight.check(ROOT, REAL_FIXTURE, mode="auto")
        self.assertEqual(errors, [])

    def test_positive_snapshot_with_valid_inventory(self) -> None:
        inventory = self.write_inventory(extra_unrelated=True)
        self.assertEqual(self.check(mode="snapshot", inventory=inventory), [])

    def test_auto_with_inventory_positive(self) -> None:
        inventory = self.write_inventory()
        self.assertEqual(self.check(mode="auto", inventory=inventory), [])

    def test_snapshot_requires_inventory(self) -> None:
        self.assert_has(self.check(mode="snapshot"), "requires --tracked-inventory")

    # --- inventory negatives -------------------------------------------

    def test_inventory_missing_expected_entry(self) -> None:
        lines = [
            f"{FIXTURE_REL.as_posix()}/{rel}"
            for rel in ALL_FILES
            if rel != "v2/fixture.proof"
        ]
        inventory = self.write_inventory(lines)
        self.assert_has(
            self.check(mode="snapshot", inventory=inventory),
            "v2/fixture.proof: missing from tracked inventory",
        )

    def test_inventory_extra_entry(self) -> None:
        lines = [
            f"{FIXTURE_REL.as_posix()}/{rel}" for rel in ALL_FILES
        ] + [f"{FIXTURE_REL.as_posix()}/v1/witness.bin"]
        inventory = self.write_inventory(lines)
        self.assert_has(
            self.check(mode="snapshot", inventory=inventory),
            "unexpected entry in tracked inventory",
        )

    def test_inventory_duplicate_entry(self) -> None:
        entry = f"{FIXTURE_REL.as_posix()}/v1/fixture.proof"
        lines = [f"{FIXTURE_REL.as_posix()}/{rel}" for rel in ALL_FILES]
        lines.append(entry)
        inventory = self.write_inventory(lines)
        self.assert_has(
            self.check(mode="snapshot", inventory=inventory),
            "duplicate entry in tracked inventory",
        )

    def test_inventory_missing_file(self) -> None:
        self.assert_has(
            self.check(
                mode="snapshot", inventory=self.temp / "does-not-exist.txt"
            ),
            "tracked inventory: missing fixture file",
        )

    def test_inventory_absolute_or_escape_malformed(self) -> None:
        inventory = self.write_inventory(
            [
                f"{FIXTURE_REL.as_posix()}/{rel}" for rel in ALL_FILES
            ]
            + ["/absolute/path", f"{FIXTURE_REL.as_posix()}/../escape"]
        )
        errors = self.check(mode="snapshot", inventory=inventory)
        self.assert_has(errors, "malformed absolute/path entry")
        self.assert_has(errors, "parent escape entry rejected")

    def test_fixture_outside_repo_rejected_for_inventory(self) -> None:
        other_fixture = self.temp / "other-fixture"
        shutil.copytree(REAL_FIXTURE, other_fixture)
        inventory = self.write_inventory()
        errors = preflight.check(
            self.repo,
            other_fixture,
            mode="snapshot",
            tracked_inventory=inventory,
        )
        self.assert_has(
            errors, "fixture root must be inside the repository root"
        )

    # --- missing / modified / renamed / extra files --------------------

    def test_missing_fixture_file(self) -> None:
        (self.fixture / "v2/fixture.proof").unlink()
        self.assert_has(
            self.check(), "v2/fixture.proof: missing fixture file"
        )

    def test_missing_manifest(self) -> None:
        self.manifest_path().unlink()
        self.assert_has(self.check(), "manifest.json: missing fixture file")

    def test_modified_size_and_hash_mismatch(self) -> None:
        path = self.fixture / "v2/fixture.proof"
        path.write_bytes(path.read_bytes() + b"\x00")
        errors = self.check()
        self.assert_has(errors, "v2/fixture.proof: size mismatch")
        self.assert_has(errors, "sha256 does not match manifest")

    def test_modified_same_size_hash_mismatch(self) -> None:
        path = self.fixture / "v2/fixture.proof"
        data = bytearray(path.read_bytes())
        data[len(data) // 2] ^= 0x01
        path.write_bytes(bytes(data))
        self.assert_has(
            self.check(), "v2/fixture.proof: sha256 does not match manifest"
        )

    def test_renamed_fixture_file(self) -> None:
        (self.fixture / "v1/fixture.public").rename(
            self.fixture / "v1/renamed.public"
        )
        errors = self.check()
        self.assert_has(errors, "unexpected extra file")
        self.assert_has(errors, "v1/fixture.public: missing fixture file")

    def test_manifest_renamed_path_rejected(self) -> None:
        self.mutate_manifest(
            lambda data: data["entries"]["v1"]["public"].__setitem__(
                "file", "v1/renamed.public"
            )
        )
        self.assert_has(
            self.check(), "path not in fixture allowlist"
        )

    def test_legacy_extensionless_actual_path_rejected(self) -> None:
        (self.fixture / "v1/fixture.proof").rename(self.fixture / "v1/proof")
        errors = self.check()
        self.assert_has(errors, "legacy extensionless fixture path")
        self.assert_has(errors, "v1/fixture.proof: missing fixture file")

    def test_legacy_extensionless_manifest_path_rejected(self) -> None:
        self.mutate_manifest(
            lambda data: (
                data["entries"]["v2"]["proof"].__setitem__("file", "v2/proof"),
                data["entries"]["v2"]["public"].__setitem__(
                    "file", "v2/public"
                ),
                data["entries"]["v2"]["descriptor"].__setitem__(
                    "file", "v2/descriptor"
                ),
                data["entries"]["v2"]["descriptor_digest"].__setitem__(
                    "file", "v2/descriptor_digest"
                ),
            )
        )
        self.assert_has(
            self.check(), "legacy extensionless path rejected"
        )

    def test_manifest_path_escape_rejected(self) -> None:
        self.mutate_manifest(
            lambda data: data["entries"]["v1"]["proof"].__setitem__(
                "file", "../fixture.proof"
            )
        )
        self.assert_has(self.check(), "parent directory escape rejected")

    def test_manifest_absolute_path_rejected(self) -> None:
        self.mutate_manifest(
            lambda data: data["entries"]["v2"]["public"].__setitem__(
                "file", "/tmp/fixture.public"
            )
        )
        self.assert_has(self.check(), "absolute path rejected")

    def test_duplicate_manifest_path_rejected(self) -> None:
        self.mutate_manifest(
            lambda data: data["entries"]["v1"]["public"].__setitem__(
                "file", "v1/fixture.proof"
            )
        )
        self.assert_has(
            self.check(), "duplicate fixture path in manifest"
        )

    def test_duplicate_json_key_rejected(self) -> None:
        text = self.manifest_path().read_text(encoding="utf-8")
        needle = '"schemaVersion": 1,'
        self.assertIn(needle, text)
        text = text.replace(
            needle, '"schemaVersion": 1,\n  "schemaVersion": 1,', 1
        )
        self.manifest_path().write_text(text, encoding="utf-8")
        self.assert_has(self.check(), "duplicate JSON key")

    def test_extra_unexpected_artifacts_rejected(self) -> None:
        for rel in ("v1/notes.txt", "README.txt"):
            with self.subTest(rel=rel):
                self.fresh_fixture()
                (self.fixture / rel).write_text("extra", encoding="utf-8")
                self.assert_has(self.check(), "unexpected extra file")

    def test_secret_pk_witness_like_artifacts_rejected(self) -> None:
        for rel in (
            "v1/witness.bin",
            "v2/pk.bin",
            "v2/proving_key.bin",
            "secret.key",
        ):
            with self.subTest(rel=rel):
                self.fresh_fixture()
                (self.fixture / rel).write_text("must-not-exist", encoding="utf-8")
                self.assert_has(
                    self.check(), "unexpected secret/PK/witness-like artifact"
                )

    def test_manifest_witness_bytes_metadata_is_allowed(self) -> None:
        manifest = self.load_manifest()
        self.assertEqual(manifest["entries"]["v1"]["witness_bytes"], 16)
        self.assertEqual(manifest["entries"]["v2"]["witness_bytes"], 16)
        self.assertEqual(self.check(), [])

    def test_symlink_fixture_file_rejected(self) -> None:
        target = self.temp / "outside-fixture.public"
        path = self.fixture / "v1/fixture.public"
        shutil.copy2(path, target)
        path.unlink()
        path.symlink_to(target)
        self.assert_has(self.check(), "symlink fixture rejected")

    def test_symlink_fixture_directory_rejected(self) -> None:
        real_v1 = self.temp / "real-v1"
        shutil.move(str(self.fixture / "v1"), str(real_v1))
        (self.fixture / "v1").symlink_to(real_v1, target_is_directory=True)
        self.assert_has(self.check(), "symlink fixture directory rejected")

    def test_directory_in_place_of_fixture_rejected(self) -> None:
        path = self.fixture / "v1/fixture.descriptor"
        path.unlink()
        path.mkdir()
        self.assert_has(self.check(), "not a regular file")

    # --- manifest schema / identities ----------------------------------

    def test_wrong_schema_and_revision_fields(self) -> None:
        mutations = (
            ("schemaVersion", 2, "schemaVersion must be 1"),
            ("revision", "halo2-kzg-migration-fri-fixtures-v2", "revision must be"),
            ("current_air_revision", 3, "current_air_revision must be 2"),
        )
        for field, value, expected in mutations:
            with self.subTest(field=field):
                self.fresh_fixture()
                self.mutate_manifest(
                    lambda data, field=field, value=value: data.__setitem__(
                        field, value
                    )
                )
                self.assert_has(self.check(), expected)

    def test_wrong_role_and_air_identity_rejected(self) -> None:
        mutations = (
            (
                lambda d: d["entries"]["v1"].__setitem__("role", "current"),
                "entries.v1.role",
            ),
            (
                lambda d: d["entries"]["v1"].__setitem__("air_id", 11),
                "entries.v1.air_id",
            ),
            (
                lambda d: d["entries"]["v2"].__setitem__("air_revision", 1),
                "entries.v2.air_revision",
            ),
            (
                lambda d: d["entries"]["v2"].__setitem__("role", "historical"),
                "entries.v2.role",
            ),
        )
        for mutate, expected in mutations:
            with self.subTest(expected=expected):
                self.fresh_fixture()
                self.mutate_manifest(mutate)
                self.assert_has(self.check(), expected)

    def test_unexpected_and_secret_manifest_metadata_keys_rejected(self) -> None:
        cases = (
            (
                lambda d: d["entries"]["v1"].__setitem__("witness_file", "x"),
                "secret/PK/witness-like metadata key",
            ),
            (
                lambda d: d.__setitem__("secret", "x"),
                "secret/PK/witness-like metadata key",
            ),
            (
                lambda d: d["entries"]["v1"].__setitem__("extra_meta", 1),
                "unexpected metadata key",
            ),
        )
        for mutate, expected in cases:
            with self.subTest(expected=expected):
                self.fresh_fixture()
                self.mutate_manifest(mutate)
                self.assert_has(self.check(), expected)

    # --- digest / pin negatives ----------------------------------------

    def test_descriptor_digest_text_format_and_mismatch(self) -> None:
        path = self.fixture / "v1/fixture.descriptor.sha256"
        original = path.read_bytes()
        with self.subTest(case="bad-newline"):
            path.write_bytes(original[:-1] + b" ")
            self.assert_has(
                self.check(), "descriptor digest must be 64 lowercase hex + newline"
            )
        with self.subTest(case="mismatch-hex"):
            path.write_bytes(b"0" * 64 + b"\n")
            self.assert_has(
                self.check(), "descriptor digest text does not match descriptor sha256"
            )

    def test_manifest_descriptor_hex_mismatch(self) -> None:
        self.mutate_manifest(
            lambda data: data["entries"]["v1"]["descriptor_digest"].__setitem__(
                "hex", "0" * 64
            )
        )
        errors = self.check()
        self.assert_has(errors, "does not match descriptor sha256")
        self.assert_has(errors, "does not match pinned v1 descriptor digest")

    def test_v1_historical_file_hash_altered_rejected(self) -> None:
        path = self.fixture / "v1/fixture.proof"
        data = bytearray(path.read_bytes())
        data[0] ^= 0x01
        path.write_bytes(bytes(data))
        errors = self.check()
        self.assert_has(
            errors, "v1 historical fixture hash is immutable"
        )
        self.assert_has(errors, "sha256 does not match manifest")

    def test_v1_manifest_metadata_hash_altered_rejected(self) -> None:
        self.mutate_manifest(
            lambda data: data["entries"]["v1"]["proof"].__setitem__(
                "sha256", "0" * 64
            )
        )
        errors = self.check()
        self.assert_has(errors, "v1/fixture.proof: sha256 does not match manifest")
        self.assert_has(errors, "manifest.json: sha256 mismatch")

    def test_manifest_hash_whitespace_change_rejected(self) -> None:
        text = self.manifest_path().read_text(encoding="utf-8")
        self.manifest_path().write_text(text + " \n", encoding="utf-8")
        self.assert_has(
            self.check(), "manifest.json: sha256 mismatch (expected fixed manifest pin)"
        )

    def test_v2_descriptor_pin_and_header_mutation_rejected(self) -> None:
        path = self.fixture / "v2/fixture.descriptor"
        data = bytearray(path.read_bytes())
        data[0] ^= 0x01
        path.write_bytes(bytes(data))
        errors = self.check()
        self.assert_has(errors, "descriptor magic mismatch")
        self.assert_has(errors, "v2 descriptor digest pin mismatch")
        self.assert_has(errors, "sha256 does not match manifest")

    def test_v2_manifest_descriptor_size_mismatch_rejected(self) -> None:
        self.mutate_manifest(
            lambda data: data["entries"]["v2"]["descriptor"].__setitem__(
                "bytes", 335
            )
        )
        errors = self.check()
        self.assert_has(errors, "entries.v2.descriptor.bytes: expected 334")
        self.assert_has(errors, "v2/fixture.descriptor: size does not match manifest")

    # --- git / snapshot tracking modes ---------------------------------

    def test_missing_git_auto_content_only_but_git_mode_fails(self) -> None:
        missing_git = str(self.temp / "missing-git")
        self.assertEqual(
            self.check(mode="auto", git_executable=missing_git), []
        )
        self.assert_has(
            self.check(mode="git", git_executable=missing_git),
            "mode=git requires a Git work tree",
        )

    def test_fake_git_tracked_positive(self) -> None:
        fake_git = self.write_fake_git()
        self.assertEqual(
            self.check(mode="git", git_executable=str(fake_git)), []
        )

    def test_fake_git_untracked_fixture_fails_auto(self) -> None:
        fake_git = self.write_fake_git()
        fixture_repo_rel = f"{FIXTURE_REL.as_posix()}/v1/fixture.proof"
        old = os.environ.get("FAKE_GIT_UNTRACKED")
        os.environ["FAKE_GIT_UNTRACKED"] = fixture_repo_rel
        try:
            errors = self.check(mode="auto", git_executable=str(fake_git))
        finally:
            if old is None:
                os.environ.pop("FAKE_GIT_UNTRACKED", None)
            else:
                os.environ["FAKE_GIT_UNTRACKED"] = old
        self.assert_has(
            errors, "v1/fixture.proof: fixture file is not tracked by git"
        )

    def test_fake_git_not_worktree_auto_content_only(self) -> None:
        fake_git = self.write_fake_git()
        old = os.environ.get("FAKE_GIT_MODE")
        os.environ["FAKE_GIT_MODE"] = "no-worktree"
        try:
            self.assertEqual(
                self.check(mode="auto", git_executable=str(fake_git)), []
            )
            self.assert_has(
                self.check(mode="git", git_executable=str(fake_git)),
                "mode=git requires a Git work tree",
            )
        finally:
            if old is None:
                os.environ.pop("FAKE_GIT_MODE", None)
            else:
                os.environ["FAKE_GIT_MODE"] = old

    # --- CLI contract --------------------------------------------------

    def test_cli_positive_and_negative(self) -> None:
        inventory = self.write_inventory()
        positive = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--repo-root",
                str(self.repo),
                "--mode",
                "snapshot",
                "--tracked-inventory",
                str(inventory),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(positive.returncode, 0, positive.stderr)
        self.assertIn("FRI_FIXTURE_PREFLIGHT PASS", positive.stdout)
        self.assertNotIn("FRI_FIXTURE_PREFLIGHT_ERROR", positive.stderr)

        (self.fixture / "v2/fixture.public").unlink()
        negative = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--repo-root",
                str(self.repo),
                "--mode",
                "auto",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertNotEqual(negative.returncode, 0)
        self.assertIn("FRI_FIXTURE_PREFLIGHT FAIL", negative.stderr)
        self.assertIn("v2/fixture.public: missing fixture file", negative.stderr)


if __name__ == "__main__":
    unittest.main()
