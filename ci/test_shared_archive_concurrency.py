#!/usr/bin/env python3
"""T11 regression tests for shared archive concurrency safety (#121).

Covers the scoped sequential contract implemented by
``ci/lib/shared_archive_lock.sh``:

* deterministic reproduction of the old destructive-directory generation
  mismatch (manifest/archive from different generations) and proof that the
  new shared lock + staging/publish contract prevents it for concurrent
  same-target/profile prepare+read;
* separate target/profile concurrent writers do not cross-contaminate, and
  wrong target/profile/checksum/missing archive fail closed through the real
  bundle validator;
* writer failure/interruption, interrupted directory-swap recovery, lock
  timeout, lock cleanup and nested re-entrant helper completion;
* prover/verify-only capability and target/profile selection fail closed in
  the real example-local FRI manifest resolver;
* static wiring of the shared lock into the #121 gates and bundle builders.

All synthetic bundles live in temporary directories under /tmp/opencode (or
the platform temp directory); no fixture, source, inventory or docs are
modified.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
LOCK_HELPER = ROOT / "ci" / "lib" / "shared_archive_lock.sh"
BUNDLE_VALIDATOR = ROOT / "ci" / "validate_rustcrypto_ffi_bundle.sh"
FRI_RESOLVER = (
    ROOT
    / "examples"
    / "plonky3-external-air"
    / "nim"
    / "resolve_halo2_kzg_migration_fri_manifest.py"
)

FRI_VERIFICATION_ROOTS = sorted(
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


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK")
    }
    if extra:
        env.update(extra)
    return env


def temp_base() -> str:
    base = Path("/tmp/opencode")
    if base.is_dir():
        return str(base)
    return tempfile.gettempdir()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_synthetic_schema1_bundle(
    bundle: Path,
    *,
    target: str,
    profile: str,
    generation: int,
) -> None:
    if bundle.exists():
        shutil.rmtree(bundle)
    bundle.mkdir(parents=True)
    sha_bytes = f"schema1:{target}:{profile}:sha256:gen={generation}\n".encode()
    common_bytes = f"schema1:{target}:{profile}:common:gen={generation}\n".encode()
    (bundle / "librust_crypto_ffi_sha256.a").write_bytes(sha_bytes)
    (bundle / "librust_crypto_ffi_common.a").write_bytes(common_bytes)
    manifest = {
        "schemaVersion": 1,
        "package": "rustcrypto-ffi",
        "packageVersion": "0.4.0",
        "target": target,
        "profile": profile,
        "generation": generation,
        "commonArchive": "common",
        "algorithms": ["sha256"],
        "archives": {
            "sha256": {
                "file": "librust_crypto_ffi_sha256.a",
                "size": len(sha_bytes),
                "objectCount": 1,
                "symbols": ["rustcrypto_sha256"],
                "sha256": sha256_bytes(sha_bytes),
            },
            "common": {
                "file": "librust_crypto_ffi_common.a",
                "size": len(common_bytes),
                "objectCount": 1,
                "symbols": [],
                "sha256": sha256_bytes(common_bytes),
            },
        },
        "symbolOwners": {"rustcrypto_sha256": "sha256"},
    }
    (bundle / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def bundle_generation(bundle: Path) -> tuple[int, str]:
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    generation = manifest.get("generation")
    if not isinstance(generation, int):
        raise AssertionError(f"manifest has no integer generation: {bundle}")
    for archive_id, entry in manifest.get("archives", {}).items():
        archive = bundle / entry["file"]
        data = archive.read_bytes()
        expected = (
            f"schema1:{manifest['target']}:{manifest['profile']}:"
            f"{'sha256' if archive_id == 'sha256' else 'common'}:gen={generation}\n"
        ).encode()
        if data != expected:
            raise AssertionError(
                f"generation mismatch in {bundle}: manifest gen={generation} "
                f"archive {archive_id} bytes={data!r} expected={expected!r}"
            )
        if entry["size"] != len(data) or entry["sha256"] != sha256_bytes(data):
            raise AssertionError(f"checksum/size mismatch in {bundle} archive {archive_id}")
        if archive_id == "sha256":
            expected_archive = "schema1:" + manifest["target"] + ":" + manifest["profile"]
            if not header_matches(manifest, bundle):
                raise AssertionError(f"archive content target/profile mismatch in {bundle}")
    return generation, manifest["target"] + "/" + manifest["profile"]


def header_matches(manifest: dict, bundle: Path) -> bool:
    data = (bundle / manifest["archives"]["sha256"]["file"]).read_bytes()
    return data.startswith(
        (
            f"schema1:{manifest['target']}:{manifest['profile']}:"
            f"sha256:gen={manifest['generation']}\n"
        ).encode()
    )


class SharedArchiveConcurrencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="t11-shared-archive-", dir=temp_base()))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def run_bash(
        self,
        script: str,
        *,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 30,
    ) -> subprocess.CompletedProcess[str]:
        command = [
            "bash",
            "-c",
            f'set -euo pipefail\nsource "{LOCK_HELPER}"\n{script}',
            "bash",
            *(args or []),
        ]
        return subprocess.run(
            command,
            text=True,
            capture_output=True,
            env=clean_env(env),
            timeout=timeout,
        )

    def spawn_bash(
        self,
        script: str,
        *,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.Popen[str]:
        command = [
            "bash",
            "-c",
            f'set -euo pipefail\nsource "{LOCK_HELPER}"\n{script}',
            "bash",
            *(args or []),
        ]
        return subprocess.Popen(
            command,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(env),
        )

    def wait_for(self, path: Path, timeout: float = 10) -> None:
        deadline = time.monotonic() + timeout
        while not path.exists():
            if time.monotonic() >= deadline:
                raise AssertionError(f"timed out waiting for sentinel: {path}")
            time.sleep(0.02)

    # ------------------------------------------------------------------
    # 1. Deterministic generation-mismatch reproduction and prevention.
    # ------------------------------------------------------------------
    def test_unsynchronized_direct_writer_reproduces_generation_mismatch(self) -> None:
        ws = self.tmp / "repro"
        ws.mkdir(parents=True)
        final = ws / "rustcrypto-ffi" / "dist" / "linux-x86_64" / "plonky3-app"
        write_synthetic_schema1_bundle(
            final, target="linux-x86_64", profile="plonky3-app", generation=1
        )
        gen2_a = self.tmp / "gen2-sha.a"
        gen2_c = self.tmp / "gen2-common.a"
        gen2_a.write_bytes(b"schema1:linux-x86_64:plonky3-app:sha256:gen=2\n")
        gen2_c.write_bytes(b"schema1:linux-x86_64:plonky3-app:common:gen=2\n")
        manifest_written = self.tmp / "manifest-written"
        reader_done = self.tmp / "reader-done"
        writer = self.spawn_bash(
            r'''
final="$1"; gen2_a="$2"; gen2_c="$3"; manifest_written="$4"; reader_done="$5"
# Old destructive-directory direct writer: remove, write manifest, then
# archives (the exact window observed in the T08 race).
rm -rf "$final"
mkdir -p "$final"
python3 - "$final/manifest.json" "$gen2_a" "$gen2_c" <<'PY'
import hashlib, json, sys
manifest_path, a_path, c_path = sys.argv[1:4]
a = open(a_path, "rb").read()
c = open(c_path, "rb").read()
manifest = {
  "schemaVersion": 1, "package": "rustcrypto-ffi",
  "packageVersion": "0.4.0", "target": "linux-x86_64",
  "profile": "plonky3-app", "generation": 2,
  "commonArchive": "common", "algorithms": ["sha256"],
  "archives": {
    "sha256": {"file": "librust_crypto_ffi_sha256.a", "size": len(a),
               "objectCount": 1, "symbols": ["rustcrypto_sha256"],
               "sha256": hashlib.sha256(a).hexdigest()},
    "common": {"file": "librust_crypto_ffi_common.a", "size": len(c),
               "objectCount": 1, "symbols": [],
               "sha256": hashlib.sha256(c).hexdigest()},
  },
  "symbolOwners": {"rustcrypto_sha256": "sha256"},
}
open(manifest_path, "w", encoding="utf-8").write(json.dumps(manifest))
PY
touch "$manifest_written"
while [[ ! -e "$reader_done" ]]; do sleep 0.02; done
cp "$gen2_a" "$final/librust_crypto_ffi_sha256.a"
cp "$gen2_c" "$final/librust_crypto_ffi_common.a"
''',
            args=[str(final), str(gen2_a), str(gen2_c), str(manifest_written), str(reader_done)],
        )
        self.wait_for(manifest_written)
        # Reader runs in the deterministic mid-write window: manifest gen=2,
        # archive bytes still gen=1 (or absent).  This reproduces the exact
        # generation mismatch without timing guesses.
        with self.assertRaises((AssertionError, FileNotFoundError)):
            bundle_generation(final)
        reader_done.touch()
        _writer_out, writer_err = writer.communicate(timeout=10)
        self.assertEqual(writer.returncode, 0, writer_err)
        generation, identity = bundle_generation(final)
        self.assertEqual((generation, identity), (2, "linux-x86_64/plonky3-app"))

    def test_shared_lock_serializes_same_target_profile_prepare_and_read(self) -> None:
        ws = self.tmp / "workspace"
        final = ws / "rustcrypto-ffi" / "dist" / "linux-x86_64" / "plonky3-app"
        write_synthetic_schema1_bundle(
            final, target="linux-x86_64", profile="plonky3-app", generation=1
        )
        ready = self.tmp / "ready"
        go = self.tmp / "go"
        reader_log = self.tmp / "reader.log"
        writer_script = r'''
ws="$1"; final="$2"; ready="$3"; go="$4"; gen_tool="$5"
shared_archive_lock_acquire "$ws" 30
touch "$ready"
while [[ ! -e "$go" ]]; do sleep 0.02; done
staging="$(mktemp -d "$(dirname "$final")/.plonky3-app.staging.XXXXXX")"
python3 "$gen_tool" "$staging" linux-x86_64 plonky3-app 2
bash "''' + str(BUNDLE_VALIDATOR) + r'''" "$staging" linux-x86_64 0.4.0 plonky3-app any
if ! shared_archive_publish_dir "$staging" "$final"; then exit 1; fi
shared_archive_lock_release
'''
        reader_script = r'''
ws="$1"; final="$2"; check_tool="$3"; log="$4"
start="$(date +%s)"
shared_archive_lock_acquire "$ws" 30
end="$(date +%s)"
python3 "$check_tool" "$final" >>"$log"
echo "waited=$((end - start))" >>"$log"
shared_archive_lock_release
'''
        gen_tool = self.tmp / "make_schema1.py"
        gen_tool.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            f"sys.path.insert(0, {str(ROOT / 'ci')!r})\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(ROOT / 'ci')!r})\n"
            "import importlib.util\n"
            f"spec = importlib.util.spec_from_file_location('t11test', {str(Path(__file__))!r})\n"
            "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
            "mod.write_synthetic_schema1_bundle(Path(sys.argv[1]), target=sys.argv[2], "
            "profile=sys.argv[3], generation=int(sys.argv[4]))\n",
            encoding="utf-8",
        )
        check_tool = self.tmp / "check_schema1.py"
        check_tool.write_text(
            "#!/usr/bin/env python3\n"
            "import importlib.util, sys\n"
            "from pathlib import Path\n"
            f"spec = importlib.util.spec_from_file_location('t11test', {str(Path(__file__))!r})\n"
            "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
            "print(mod.bundle_generation(Path(sys.argv[1])))\n",
            encoding="utf-8",
        )
        writer = self.spawn_bash(
            writer_script,
            args=[str(ws), str(final), str(ready), str(go), str(gen_tool)],
        )
        self.wait_for(ready)
        # Writer holds the shared lock during staging/validation.  Reader must
        # wait and then observe only generation 2 (no partial/missing files).
        reader = subprocess.Popen(
            [
                "bash",
                "-c",
                f'set -euo pipefail\nsource "{LOCK_HELPER}"\n{reader_script}',
                "bash",
                str(ws),
                str(final),
                str(check_tool),
                str(reader_log),
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(),
        )
        time.sleep(0.3)
        self.assertIsNone(reader.poll(), "reader did not wait for the writer lock")
        go.touch()
        writer_out, writer_err = writer.communicate(timeout=20)
        reader_out, reader_err = reader.communicate(timeout=20)
        self.assertEqual(writer.returncode, 0, writer_err)
        self.assertEqual(reader.returncode, 0, reader_err)
        self.assertIn("waiting for shared archive lock", reader_err)
        self.assertIn("(2, 'linux-x86_64/plonky3-app')", reader_log.read_text())
        generation, identity = bundle_generation(final)
        self.assertEqual((generation, identity), (2, "linux-x86_64/plonky3-app"))

    # ------------------------------------------------------------------
    # 2. Separate target/profile concurrent writers and validation negatives.
    # ------------------------------------------------------------------
    def test_separate_target_profile_concurrent_writers_do_not_cross_read(self) -> None:
        ws = self.tmp / "workspace-multi"
        ws.mkdir(parents=True)
        final_a = ws / "rustcrypto-ffi" / "dist" / "linux-x86_64" / "plonky3-app"
        final_b = (
            ws
            / "rustcrypto-ffi"
            / "dist"
            / "wasm32-wasip1"
            / "plonky3-app-verify-only"
        )
        writer_script = r'''
ws="$1"; final="$2"; target="$3"; profile="$4"; generation="$5"; started="$6"; delay="$7"
shared_archive_lock_acquire "$ws" 60
touch "$started"
sleep "$delay"
mkdir -p "$(dirname "$final")"
staging="$(mktemp -d "$(dirname "$final")/.${profile}.staging.XXXXXX")"
python3 - "$staging" "$target" "$profile" "$generation" <<'PY'
import hashlib, json, pathlib, sys
out = pathlib.Path(sys.argv[1]); target, profile, gen = sys.argv[2], sys.argv[3], int(sys.argv[4])
out.mkdir(parents=True, exist_ok=True)
a = f"schema1:{target}:{profile}:sha256:gen={gen}\n".encode()
c = f"schema1:{target}:{profile}:common:gen={gen}\n".encode()
(out / "librust_crypto_ffi_sha256.a").write_bytes(a)
(out / "librust_crypto_ffi_common.a").write_bytes(c)
manifest = {
  "schemaVersion": 1, "package": "rustcrypto-ffi", "packageVersion": "0.4.0",
  "target": target, "profile": profile, "generation": gen,
  "commonArchive": "common", "algorithms": ["sha256"],
  "archives": {
    "sha256": {"file": "librust_crypto_ffi_sha256.a", "size": len(a),
               "objectCount": 1, "symbols": ["rustcrypto_sha256"],
               "sha256": hashlib.sha256(a).hexdigest()},
    "common": {"file": "librust_crypto_ffi_common.a", "size": len(c),
               "objectCount": 1, "symbols": [],
               "sha256": hashlib.sha256(c).hexdigest()},
  },
  "symbolOwners": {"rustcrypto_sha256": "sha256"},
}
(out / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
PY
bash "''' + str(BUNDLE_VALIDATOR) + r'''" "$staging" "$target" 0.4.0 "$profile" any
if ! shared_archive_publish_dir "$staging" "$final"; then exit 1; fi
shared_archive_lock_release
'''
        started_a = self.tmp / "started-a"
        started_b = self.tmp / "started-b"
        a = self.spawn_bash(
            writer_script,
            args=[
                str(ws), str(final_a), "linux-x86_64", "plonky3-app", "11",
                str(started_a), "0.2",
            ],
        )
        b = self.spawn_bash(
            writer_script,
            args=[
                str(ws), str(final_b), "wasm32-wasip1",
                "plonky3-app-verify-only", "22", str(started_b), "0.2",
            ],
        )
        stdout_a, stderr_a = a.communicate(timeout=30)
        stdout_b, stderr_b = b.communicate(timeout=30)
        self.assertEqual(a.returncode, 0, stderr_a)
        self.assertEqual(b.returncode, 0, stderr_b)
        self.assertTrue(started_a.exists() and started_b.exists())
        one_of_writer_waited = (
            "waiting for shared archive lock" in stderr_a
            or "waiting for shared archive lock" in stderr_b
        )
        self.assertTrue(one_of_writer_waited, (stderr_a, stderr_b))
        self.assertEqual(
            bundle_generation(final_a), (11, "linux-x86_64/plonky3-app")
        )
        self.assertEqual(
            bundle_generation(final_b),
            (22, "wasm32-wasip1/plonky3-app-verify-only"),
        )
        self.assertNotEqual((final_a / "manifest.json").read_bytes(), (final_b / "manifest.json").read_bytes())
        for target, profile, final in (
            ("linux-x86_64", "plonky3-app", final_a),
            ("wasm32-wasip1", "plonky3-app-verify-only", final_b),
        ):
            result = subprocess.run(
                [
                    "bash",
                    str(BUNDLE_VALIDATOR),
                    str(final),
                    target,
                    "0.4.0",
                    profile,
                    "any",
                ],
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
        # Cross target/profile selection must fail closed.
        cross = subprocess.run(
            [
                "bash",
                str(BUNDLE_VALIDATOR),
                str(final_a),
                "wasm32-wasip1",
                "0.4.0",
                "plonky3-app",
                "any",
            ],
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(cross.returncode, 0)
        self.assertIn("target must be", cross.stderr)

    def test_validation_rejects_missing_archive_wrong_hash_and_stale_generation(self) -> None:
        bundle = self.tmp / "validation-bundle"
        write_synthetic_schema1_bundle(
            bundle, target="linux-x86_64", profile="release", generation=1
        )

        def validate(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["bash", str(BUNDLE_VALIDATOR), *args],
                text=True,
                capture_output=True,
            )

        ok = validate(str(bundle), "linux-x86_64", "0.4.0", "release", "any")
        self.assertEqual(ok.returncode, 0, ok.stderr)

        # Wrong target/profile.
        wrong_target = validate(str(bundle), "wasm32-wasip1", "0.4.0", "release", "any")
        self.assertNotEqual(wrong_target.returncode, 0)
        self.assertIn("target must be", wrong_target.stderr)
        wrong_profile = validate(
            str(bundle), "linux-x86_64", "0.4.0", "plonky3-app", "any"
        )
        self.assertNotEqual(wrong_profile.returncode, 0)
        self.assertIn("profile must be", wrong_profile.stderr)

        # Wrong archive hash / stale generation mismatch.
        archive = bundle / "librust_crypto_ffi_sha256.a"
        original = archive.read_bytes()
        archive.write_bytes(original[:-1] + bytes([original[-1] ^ 0x01]))
        wrong_hash = validate(str(bundle), "linux-x86_64", "0.4.0", "release", "any")
        self.assertNotEqual(wrong_hash.returncode, 0)
        self.assertIn("sha256", wrong_hash.stderr)
        archive.write_bytes(original)

        # Missing archive.
        archive.unlink()
        missing = validate(str(bundle), "linux-x86_64", "0.4.0", "release", "any")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("archive file is missing", missing.stderr)
        archive.write_bytes(original)

        # Stale manifest/archive generation mismatch (manifest still gen=1 but
        # archive bytes changed and re-hashed individually -> generation text
        # mismatch must be caught by a consistent bundle audit).
        write_synthetic_schema1_bundle(
            bundle, target="linux-x86_64", profile="release", generation=2
        )
        archive = bundle / "librust_crypto_ffi_sha256.a"
        archive.write_bytes(
            b"schema1:linux-x86_64:release:sha256:gen=1\n"
        )
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["archives"]["sha256"]["size"] = archive.stat().st_size
        manifest["archives"]["sha256"]["sha256"] = sha256_bytes(archive.read_bytes())
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(AssertionError):
            bundle_generation(bundle)

    # ------------------------------------------------------------------
    # 3. Failure, interruption, recovery, cleanup, timeout, reentrancy.
    # ------------------------------------------------------------------
    def test_atomic_publish_keeps_previous_generation_on_failure_and_recovers_swap(self) -> None:
        ws = self.tmp / "publish-ws"
        final = ws / "rustcrypto-ffi" / "dist" / "linux-x86_64" / "prover"
        write_synthetic_schema1_bundle(
            final, target="linux-x86_64", profile="prover", generation=1
        )
        # Missing manifest in staging fails closed and leaves final untouched.
        bad_missing_manifest = self.tmp / "bad-missing-manifest"
        (bad_missing_manifest).mkdir()
        result = self.run_bash(
            'shared_archive_publish_dir "$1" "$2"',
            args=[str(bad_missing_manifest), str(final)],
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest.json", result.stderr)
        self.assertEqual(bundle_generation(final)[0], 1)

        # Staged bundle with missing archive fails validation; final unchanged.
        bad_missing_archive = self.tmp / "bad-missing-archive"
        write_synthetic_schema1_bundle(
            bad_missing_archive, target="linux-x86_64", profile="prover", generation=2
        )
        (bad_missing_archive / "librust_crypto_ffi_common.a").unlink()
        validation = subprocess.run(
            [
                "bash",
                str(BUNDLE_VALIDATOR),
                str(bad_missing_archive),
                "linux-x86_64",
                "0.4.0",
                "prover",
                "any",
            ],
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(validation.returncode, 0)
        self.assertEqual(bundle_generation(final)[0], 1)

        # Staged bundle with wrong hash fails validation; final unchanged.
        bad_hash = self.tmp / "bad-hash"
        write_synthetic_schema1_bundle(
            bad_hash, target="linux-x86_64", profile="prover", generation=2
        )
        archive = bad_hash / "librust_crypto_ffi_sha256.a"
        data = bytearray(archive.read_bytes())
        data[0] ^= 0xFF
        archive.write_bytes(bytes(data))
        validation = subprocess.run(
            [
                "bash",
                str(BUNDLE_VALIDATOR),
                str(bad_hash),
                "linux-x86_64",
                "0.4.0",
                "prover",
                "any",
            ],
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(validation.returncode, 0)
        self.assertEqual(bundle_generation(final)[0], 1)

        # Simulate an interrupted swap: previous generation is in the backup
        # path and final is absent.  The next publish restores then swaps.
        backup = final.parent / ".prover.previous"
        final.rename(backup)
        staging = final.parent / ".prover.staging.recover"
        write_synthetic_schema1_bundle(
            staging, target="linux-x86_64", profile="prover", generation=3
        )
        recover = self.run_bash(
            'shared_archive_publish_dir "$1" "$2"',
            args=[str(staging), str(final)],
        )
        self.assertEqual(recover.returncode, 0, recover.stderr)
        self.assertEqual(bundle_generation(final)[0], 3)
        self.assertFalse(backup.exists())
        self.assertFalse(staging.exists())

    def test_lock_timeout_cleanup_and_killed_holder_release(self) -> None:
        ws = self.tmp / "lock-ws"
        ws.mkdir(parents=True)
        ready = self.tmp / "holder-ready"
        release = self.tmp / "holder-release"
        holder = self.spawn_bash(
            r'''
ws="$1"; ready="$2"; release="$3"
shared_archive_lock_acquire "$ws" 10
touch "$ready"
while [[ ! -e "$release" ]]; do sleep 0.02; done
shared_archive_lock_release
''',
            args=[str(ws), str(ready), str(release)],
        )
        self.wait_for(ready)

        timed_out = self.run_bash(
            'shared_archive_lock_acquire "$1" 1', args=[str(ws)], timeout=10
        )
        self.assertNotEqual(timed_out.returncode, 0)
        self.assertIn("timed out", timed_out.stderr)
        self.assertIn("waiting for shared archive lock", timed_out.stderr)

        release.touch()
        holder.communicate(timeout=10)
        self.assertEqual(holder.returncode, 0)

        # Normal release leaves the lock immediately acquireable.
        after_release = self.run_bash(
            r'''
shared_archive_lock_acquire "$1" 2
touch "$2"
shared_archive_lock_release
''',
            args=[str(ws), str(self.tmp / "after-release")],
            timeout=10,
        )
        self.assertEqual(after_release.returncode, 0, after_release.stderr)
        self.assertTrue((self.tmp / "after-release").exists())

        # A SIGKILLed holder releases the OS file lock (no stale lock).
        killed_ready = self.tmp / "killed-ready"
        killed = self.spawn_bash(
            r'''
ws="$1"; ready="$2"
shared_archive_lock_acquire "$ws" 10
touch "$ready"
sleep 30
''',
            args=[str(ws), str(killed_ready)],
        )
        self.wait_for(killed_ready)
        killed.kill()
        killed.communicate(timeout=10)
        start = time.monotonic()
        after_kill = self.run_bash(
            'shared_archive_lock_acquire "$1" 2; shared_archive_lock_release',
            args=[str(ws)],
            timeout=10,
        )
        elapsed = time.monotonic() - start
        self.assertEqual(after_kill.returncode, 0, after_kill.stderr)
        self.assertLess(elapsed, 2.0)

    def test_nested_helper_is_reentrant_and_releases_only_at_owner_exit(self) -> None:
        ws = self.tmp / "nested-ws"
        ws.mkdir(parents=True)
        marker = self.tmp / "nested-child-ok"
        parent = self.run_bash(
            r'''
ws="$1"; marker="$2"
shared_archive_lock_acquire "$ws" 5
# Nested helper would deadlock/timeout without reentrancy.
bash -c 'set -euo pipefail; source "$1"; shared_archive_lock_acquire "$2" 2; touch "$3"; shared_archive_lock_release' \
  _ "''' + str(LOCK_HELPER) + r'''" "$ws" "$marker"
if [[ ! -e "$marker" ]]; then exit 1; fi
# While the parent still owns the lock, an independent shell with no
# inherited ownership marker must time out instead of bypassing the lock.
if env -u RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK \
    -u RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK_OWNER \
    bash -c 'set -euo pipefail; source "$1"; shared_archive_lock_acquire "$2" 1' \
    _ "''' + str(LOCK_HELPER) + r'''" "$ws" 2>/dev/null; then
  echo "unexpected concurrent acquire" >&2
  exit 1
fi
shared_archive_lock_release
bash -c 'set -euo pipefail; source "$1"; shared_archive_lock_acquire "$2" 2; shared_archive_lock_release' \
  _ "''' + str(LOCK_HELPER) + r'''" "$ws"
''',
            args=[str(ws), str(marker)],
            timeout=15,
        )
        self.assertEqual(parent.returncode, 0, parent.stderr)
        self.assertTrue(marker.exists())

    def test_mkdir_fallback_lock_cleanup_and_stale_owner_recovery(self) -> None:
        # Build a PATH that has the utilities used by the fallback but no
        # `flock`, forcing the mkdir lockdir implementation.
        bin_dir = self.tmp / "noflock-bin"
        bin_dir.mkdir()
        for tool in ("mkdir", "sleep", "cat", "rm", "touch", "bash"):
            source = shutil.which(tool)
            if source is None:
                self.skipTest(f"required shell tool missing: {tool}")
            target = bin_dir / tool
            target.symlink_to(source)
        ws = self.tmp / "fallback-ws"
        ws.mkdir(parents=True)
        lock_dir = ws / "rustcrypto-ffi" / "dist" / ".shared-archive.lock.dir"
        env = clean_env({"PATH": str(bin_dir)})
        fallback_script = r'''
ws="$1"; marker="$2"
shared_archive_lock_acquire "$ws" 5
bash -c 'set -euo pipefail; source "$1"; shared_archive_lock_acquire "$2" 2; touch "$3"; shared_archive_lock_release' \
  _ "$4" "$ws" "$marker"
shared_archive_lock_release
'''
        acquired = subprocess.run(
            [
                "bash",
                "-c",
                f'set -euo pipefail\nsource "{LOCK_HELPER}"\n{fallback_script}',
                "bash",
                str(ws),
                str(self.tmp / "fallback-nested"),
                "",
                str(LOCK_HELPER),
            ],
            text=True,
            capture_output=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(acquired.returncode, 0, acquired.stderr)
        self.assertIn("mode=mkdir", acquired.stderr)
        self.assertFalse(lock_dir.exists(), "mkdir lockdir was not cleaned up")

        # Stale lockdir owned by a dead PID is recovered fail-closed-safe.
        lock_dir.mkdir(parents=True)
        (lock_dir / "pid").write_text("999999\n", encoding="utf-8")
        recovered = subprocess.run(
            [
                "bash",
                "-c",
                f'set -euo pipefail\nsource "{LOCK_HELPER}"\nshared_archive_lock_acquire "$1" 2; shared_archive_lock_release',
                "bash",
                str(ws),
            ],
            text=True,
            capture_output=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self.assertFalse(lock_dir.exists())

    # ------------------------------------------------------------------
    # 4. Real FRI local manifest resolver capability/profile negatives.
    # ------------------------------------------------------------------
    def make_fri_local_manifest(self, bundle: Path) -> Path:
        bundle.mkdir(parents=True)
        app = b"plonky3-app-verify-only-fixture-archive\n"
        common = b"common-verify-only-fixture-archive\n"
        (bundle / "librust_crypto_ffi_plonky3_app.a").write_bytes(app)
        (bundle / "librust_crypto_ffi_common.a").write_bytes(common)
        root_owners = {root: "plonky3_app" for root in FRI_VERIFICATION_ROOTS}
        manifest = {
            "schemaVersion": 2,
            "manifestKind": "example-local-plonky3-bundle",
            "package": "plonky3-external-air",
            "packageVersion": "0.1.0",
            "description": "synthetic T11 capability fixture",
            "target": "wasm32-unknown-unknown",
            "profile": "plonky3-app-verify-only",
            "consumerFeatures": ["verify-only"],
            "systemLinkFlags": [],
            "linkOrder": ["plonky3_app", "common"],
            "archives": {
                "plonky3_app": {
                    "id": "plonky3_app",
                    "file": "librust_crypto_ffi_plonky3_app.a",
                    "profile": "plonky3-app-verify-only",
                    "features": ["verify-only"],
                    "dependencies": ["common"],
                    "symbols": FRI_VERIFICATION_ROOTS,
                    "size": len(app),
                    "sha256": sha256_bytes(app),
                },
                "common": {
                    "id": "common",
                    "file": "librust_crypto_ffi_common.a",
                    "profile": "plonky3-app-verify-only",
                    "features": ["verify-only"],
                    "dependencies": [],
                    "symbols": [],
                    "size": len(common),
                    "sha256": sha256_bytes(common),
                },
            },
            "symbolOwners": root_owners,
            "ownership": {
                "archiveIds": ["plonky3_app", "common"],
                "consumerRoots": FRI_VERIFICATION_ROOTS,
                "sharedRoots": [],
                "rootOwners": root_owners,
            },
        }
        path = bundle / "manifest.json"
        path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return path

    def run_fri_resolver(self, manifest: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(FRI_RESOLVER),
                str(manifest),
                "--target",
                "wasm32-unknown-unknown",
                "--profile",
                "plonky3-app-verify-only",
            ],
            text=True,
            capture_output=True,
        )

    def test_fri_resolver_capability_and_profile_mixups_fail_closed(self) -> None:
        bundle = self.tmp / "fri-bundle"
        manifest_path = self.make_fri_local_manifest(bundle)
        ok = self.run_fri_resolver(manifest_path)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(
            ok.stdout.strip(),
            f"{bundle / 'librust_crypto_ffi_plonky3_app.a'} "
            f"{bundle / 'librust_crypto_ffi_common.a'}",
        )

        def mutate_and_run(mutator, expected_error: str, label: str) -> None:
            case_bundle = self.tmp / f"fri-negative-{label}"
            if case_bundle.exists():
                shutil.rmtree(case_bundle)
            shutil.copytree(bundle, case_bundle)
            case_manifest = case_bundle / "manifest.json"
            data = json.loads(case_manifest.read_text(encoding="utf-8"))
            mutator(data, case_bundle)
            case_manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            result = self.run_fri_resolver(case_manifest)
            self.assertNotEqual(result.returncode, 0, f"{label} unexpectedly resolved")
            self.assertIn(expected_error, result.stderr, label)

        mutate_and_run(
            lambda data, _bundle: data.__setitem__("profile", "plonky3-app"),
            "generated manifest profile",
            "prover-profile",
        )
        mutate_and_run(
            lambda data, _bundle: data.__setitem__("target", "wasm32-wasip1"),
            "is not the required Bare target",
            "wrong-target",
        )
        mutate_and_run(
            lambda data, _bundle: data["archives"]["plonky3_app"].__setitem__(
                "id", "plonky3_app_prover"
            ),
            "wrong prover archive id",
            "prover-archive-id",
        )
        mutate_and_run(
            lambda data, _bundle: data["archives"]["plonky3_app"].__setitem__(
                "file", "librust_crypto_ffi_plonky3.a"
            ),
            "archive file selection mismatch",
            "prover-archive-file",
        )

        def add_prover_root(data: dict, _bundle: Path) -> None:
            data["archives"]["plonky3_app"]["symbols"] = sorted(
                FRI_VERIFICATION_ROOTS + ["rustcrypto_plonky3_app_prove"]
            )
            data["symbolOwners"]["rustcrypto_plonky3_app_prove"] = "plonky3_app"

        mutate_and_run(add_prover_root, "symbols mismatch", "prover-root")

        def missing_archive(data: dict, case_bundle: Path) -> None:
            (case_bundle / data["archives"]["common"]["file"]).unlink()

        mutate_and_run(missing_archive, "archive missing", "missing-archive")

        def wrong_hash(data: dict, case_bundle: Path) -> None:
            archive = case_bundle / data["archives"]["plonky3_app"]["file"]
            raw = bytearray(archive.read_bytes())
            raw[0] ^= 0xFF
            archive.write_bytes(bytes(raw))

        mutate_and_run(wrong_hash, "archive checksum mismatch", "wrong-hash")

        def legacy_aggregate(data: dict, _bundle: Path) -> None:
            data["archives"]["plonky3_app"]["file"] = "librust_crypto_ffi.a"

        mutate_and_run(legacy_aggregate, "legacy aggregate archive", "legacy-aggregate")

    # ------------------------------------------------------------------
    # 5. Static wiring contract for shared lock / publish helper.
    # ------------------------------------------------------------------
    def test_shared_lock_and_publish_wiring_present_in_gates_and_builders(self) -> None:
        locked_scripts = (
            "ci/build_test_archives.sh",
            "ci/build_plonky3_application_bundle.sh",
            "ci/build_plonky3_fresh_consumer_bundle.sh",
            "ci/build_wasm.sh",
            "ci/test_wasi.sh",
            "ci/test_proof_interop.sh",
            "ci/test_halo2_kzg_migration_fri.sh",
            "ci/test_halo2_kzg_migration.sh",
            "ci/test_plonky3_application.sh",
            "ci/test_wasi_profiles.sh",
            "ci/test_plonky3_app_wasi.sh",
            "ci/test_plonky3_bundle_tamper.sh",
            "ci/test_plonky3_fresh_consumer.sh",
            "ci/test_plonky3_fresh_air_consumer.sh",
            "ci/test_plonky3_removed_nim_api.sh",
            "ci/test_plonky3.sh",
            "ci/test_groth16_bls12381_interop.sh",
            "ci/build_bare_wasm_profiles.sh",
        )
        for relative in locked_scripts:
            text = (ROOT / relative).read_text(encoding="utf-8")
            with self.subTest(script=relative):
                self.assertIn("source \"$repo_root/ci/lib/shared_archive_lock.sh\"", text)
                self.assertIn('shared_archive_lock_acquire "$repo_root"', text)
                self.assertIn("shared_archive_lock_release", text)
        for relative in (
            "ci/build_test_archives.sh",
            "ci/build_plonky3_application_bundle.sh",
            "ci/build_plonky3_fresh_consumer_bundle.sh",
        ):
            text = (ROOT / relative).read_text(encoding="utf-8")
            with self.subTest(builder=relative):
                self.assertIn("shared_archive_publish_dir", text)
                self.assertNotIn('rm -rf "$output"', text)
                self.assertNotIn('rm -rf "$final_output"', text)
        helper = LOCK_HELPER.read_text(encoding="utf-8")
        self.assertIn("rustcrypto-ffi/dist", helper)
        self.assertIn("RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK", helper)
        self.assertIn("flock -w", helper)
        self.assertIn("shared_archive_publish_dir", helper)


class TargetScopedSyncContract(unittest.TestCase):
    def test_contract_and_retired_gate_hold_shared_lock(self):
        for name in ("ci/test_contract.sh", "ci/test_retired_bn254_rejection.sh"):
            script = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(script=name):
                self.assertIn('shared_archive_lock_acquire "$repo_root"', script)
                self.assertIn('shared_archive_lock_release', script)
                self.assertLess(script.index('shared_archive_lock_acquire "$repo_root"'),
                                script.index('ci/test_bn254_standalone.sh') if name.endswith('test_contract.sh')
                                else script.index('echo "==>'))

    def test_standalone_waits_for_lock_before_touching_shared_bundle(self):
        with tempfile.TemporaryDirectory(prefix="standalone-lock-") as tmp:
            root = Path(tmp)
            (root / "ci/lib").mkdir(parents=True)
            (root / "rustcrypto-ffi").mkdir()
            shutil.copy2(ROOT / "ci/test_bn254_standalone.sh", root / "ci")
            shutil.copy2(LOCK_HELPER, root / "ci/lib")
            (root / "rustcrypto-ffi/Cargo.toml").write_text('version = "0.4.0"\n')
            bundle = root / "rustcrypto-ffi/dist/linux-x86_64/bn254"
            bundle.mkdir(parents=True)
            sentinel = bundle / "sentinel"
            sentinel.write_text("preserve")
            ready = root / "ready"
            holder = subprocess.Popen(
                ["bash", "-c", 'source "$1"; shared_archive_lock_acquire "$2"; touch "$3"; sleep 30',
                 "bash", str(root / "ci/lib/shared_archive_lock.sh"), str(root), str(ready)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
            )
            contender = None
            try:
                for _ in range(100):
                    if ready.exists():
                        break
                    time.sleep(0.05)
                self.assertTrue(ready.exists())
                contender = subprocess.Popen(
                    ["bash", str(root / "ci/test_bn254_standalone.sh"), "--contract-only"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                )
                time.sleep(1)
                self.assertIsNone(contender.poll(), "standalone must wait for the shared lock")
                self.assertEqual(sentinel.read_text(), "preserve")
            finally:
                import signal
                if contender is not None and contender.poll() is None:
                    os.killpg(contender.pid, signal.SIGTERM)
                    contender.wait(timeout=10)
                if holder.poll() is None:
                    os.killpg(holder.pid, signal.SIGTERM)
                holder.wait(timeout=10)
            self.assertEqual(sentinel.read_text(), "preserve")

    def test_native_build_ignores_stale_other_target(self):
        with tempfile.TemporaryDirectory(prefix="rustcrypto-target-sync-") as tmp:
            root = Path(tmp) / "repo"
            subprocess.run(
                ["git", "clone", "--shared", "--quiet", str(ROOT), str(root)], check=True
            )
            shutil.copy2(ROOT / "ci/build_test_archives.sh", root / "ci/build_test_archives.sh")
            staging = root / "rustcrypto-ffi/target/wasm32-unknown-unknown/release/librust_crypto_ffi.a"
            staging.parent.mkdir(parents=True)
            staging.write_bytes(b"stale and invalid wasm staging archive\n")
            before = hashlib.sha256(staging.read_bytes()).digest()
            env = os.environ.copy()
            env["CARGO_TARGET_DIR"] = str(root / "rustcrypto-ffi/target")
            env["XDG_CACHE_HOME"] = str(Path(tmp) / "cache")
            result = subprocess.run(
                ["bash", "ci/build_test_archives.sh", "--target", "linux-x86_64",
                 "--no-default-features", "--features", "minimal,bn254",
                 "--profile-label", "bn254", "--policy", "bn254"],
                cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, timeout=900,
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertNotIn("optional target", result.stdout)
            self.assertEqual(before, hashlib.sha256(staging.read_bytes()).digest())
            self.assertFalse((root / "rustcrypto-ffi/dist/wasm32-unknown-unknown/bn254").exists())
            self.assertTrue((root / "src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/bn254/manifest.json").is_file())
            self.assertTrue((Path(tmp) / "cache/rustcrypto/ffi/v0.4.0/linux-x86_64/bn254/manifest.json").is_file())

    def test_archive_builder_syncs_only_the_requested_target(self):
        script = (ROOT / "ci/build_test_archives.sh").read_text(encoding="utf-8")
        sync = script.split('if [[ "$sync_bundle" -eq 1 ]]; then', 1)[1].split(
            '# Record the prepared-bundle identity', 1
        )[0]
        self.assertNotIn('src/rustcrypto/tools/sync_local_rustcrypto_ffi.nim', sync)
        self.assertIn('"$sync_helper" "$repo_root" "$target" "$profile_label" "$final_output"', sync)
        self.assertIn('moduleVendorBundleDir(rootPath, targetId, profileLabel)', sync)
        self.assertIn('cacheBundleDir(version, targetId, profileLabel)', sync)


if __name__ == "__main__":
    unittest.main()
