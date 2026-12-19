#!/usr/bin/env python3
"""Regression coverage for attaching release assets to an existing Release.

``gh`` is replaced by a stub that keeps the Release state in a JSON file, so
the tests run offline and exercise the real ``ci/publish_release_assets.py``
command line.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "ci/publish_release_assets.py"
REPO = "owner/repo"
TAG = "v9.9.9"

STUB = textwrap.dedent(
    r'''
    #!/usr/bin/env python3
    import hashlib, json, os, shutil, sys
    from pathlib import Path

    state_path = Path(os.environ["GH_STUB_STATE"])
    state = json.loads(state_path.read_text())
    args = sys.argv[1:]
    with open(os.environ["GH_STUB_LOG"], "a") as log:
        log.write(json.dumps(args) + "\n")

    def save():
        state_path.write_text(json.dumps(state))

    if args[:1] == ["api"]:
        tag = args[1].rsplit("/", 1)[-1]
        if state.get("tag") != tag:
            print("HTTP 404: Not Found", file=sys.stderr)
            sys.exit(1)
        assets = []
        for name, entry in sorted(state["assets"].items()):
            item = {"name": name}
            if not state.get("omit_digest"):
                item["digest"] = "sha256:" + hashlib.sha256(Path(entry).read_bytes()).hexdigest()
            assets.append(item)
        print(json.dumps({"tag_name": tag, "assets": assets}))
    elif args[:2] == ["release", "upload"]:
        if "--clobber" in args:
            print("clobber is forbidden", file=sys.stderr)
            sys.exit(2)
        files = [a for a in args[2:] if a not in ("--repo",) and "/" in a and a != os.environ["GH_STUB_REPO"]]
        store = Path(os.environ["GH_STUB_STORE"])
        for source in files:
            name = Path(source).name
            if name in state["assets"]:
                print(f"asset {name} already exists", file=sys.stderr)
                sys.exit(1)
            target = store / name
            shutil.copyfile(source, target)
            state["assets"][name] = str(target)
        if state.get("corrupt_upload"):
            first = sorted(state["assets"])[0]
            Path(state["assets"][first]).write_bytes(b"corrupted")
        save()
    elif args[:2] == ["release", "download"]:
        name = args[args.index("--pattern") + 1]
        directory = Path(args[args.index("--dir") + 1])
        shutil.copyfile(state["assets"][name], directory / name)
    else:
        print(f"unexpected gh call: {args}", file=sys.stderr)
        sys.exit(3)
    '''
).lstrip()


class PublishReleaseAssetsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.assets = self.root / "publish"
        self.assets.mkdir()
        self.store = self.root / "store"
        self.store.mkdir()
        for name, content in {
            "rustcrypto-ffi-v9.9.9-linux-x86_64.tar.gz": b"tarball-a",
            "rustcrypto-ffi-v9.9.9-linux-x86_64.tar.gz.sha256": b"sidecar-a",
            "rustcrypto-ffi-bn254-v9.9.9-linux-x86_64.tar.gz": b"tarball-b",
            "rustcrypto-ffi-bn254-v9.9.9-linux-x86_64.tar.gz.sha256": b"sidecar-b",
        }.items():
            (self.assets / name).write_bytes(content)
        self.stub = self.root / "gh"
        self.stub.write_text(STUB, encoding="utf-8")
        self.stub.chmod(self.stub.stat().st_mode | stat.S_IXUSR)
        self.state_path = self.root / "state.json"
        self.log = self.root / "gh.log"
        self.write_state({"tag": TAG, "assets": {}})

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write_state(self, state: dict) -> None:
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def state(self) -> dict:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def remote(self, name: str, content: bytes) -> str:
        path = self.store / name
        path.write_bytes(content)
        return str(path)

    def calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def run_publish(self, tag: str = TAG) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env.update({
            "GH_BIN": str(self.stub),
            "GH_STUB_STATE": str(self.state_path),
            "GH_STUB_LOG": str(self.log),
            "GH_STUB_STORE": str(self.store),
            "GH_STUB_REPO": REPO,
        })
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--repo", REPO, "--tag", tag, "--assets", str(self.assets)],
            capture_output=True, text=True, env=env, check=False,
        )

    def assert_remote_matches_local(self) -> None:
        remote = {
            name: hashlib.sha256(Path(path).read_bytes()).hexdigest()
            for name, path in self.state()["assets"].items()
        }
        local = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in self.assets.iterdir()
        }
        self.assertEqual(remote, local)

    def test_attaches_all_assets_to_existing_empty_release(self) -> None:
        result = self.run_publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_remote_matches_local()
        uploads = [call for call in self.calls() if call[:2] == ["release", "upload"]]
        self.assertEqual(len(uploads), 1)
        self.assertNotIn("--clobber", uploads[0])
        for call in self.calls():
            self.assertNotIn(call[:2], (["release", "create"], ["release", "edit"], ["release", "delete"]))

    def test_rerun_with_identical_assets_is_idempotent(self) -> None:
        self.assertEqual(self.run_publish().returncode, 0)
        self.log.unlink()
        result = self.run_publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse([call for call in self.calls() if call[:2] == ["release", "upload"]])
        self.assert_remote_matches_local()

    def test_partial_previous_upload_only_uploads_missing_assets(self) -> None:
        name = "rustcrypto-ffi-v9.9.9-linux-x86_64.tar.gz"
        self.write_state({"tag": TAG, "assets": {name: self.remote(name, b"tarball-a")}})
        result = self.run_publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        uploads = [call for call in self.calls() if call[:2] == ["release", "upload"]]
        self.assertEqual(len(uploads), 1)
        self.assertFalse(any(arg.endswith("/" + name) for arg in uploads[0]))
        self.assert_remote_matches_local()

    def test_same_name_with_different_content_fails_without_upload(self) -> None:
        name = "rustcrypto-ffi-v9.9.9-linux-x86_64.tar.gz"
        self.write_state({"tag": TAG, "assets": {name: self.remote(name, b"other")}})
        result = self.run_publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("different content", result.stderr)
        self.assertFalse([call for call in self.calls() if call[:2] == ["release", "upload"]])

    def test_unexpected_existing_asset_fails_without_upload(self) -> None:
        self.write_state({"tag": TAG, "assets": {"notes.txt": self.remote("notes.txt", b"x")}})
        result = self.run_publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside the verified set", result.stderr)
        self.assertFalse([call for call in self.calls() if call[:2] == ["release", "upload"]])

    def test_missing_release_fails(self) -> None:
        result = self.run_publish(tag="v0.0.0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("publish_release_assets: ERROR", result.stderr)
        self.assertFalse([call for call in self.calls() if call[:2] == ["release", "upload"]])

    def test_digest_is_downloaded_when_api_omits_it(self) -> None:
        name = "rustcrypto-ffi-v9.9.9-linux-x86_64.tar.gz"
        self.write_state({
            "tag": TAG, "omit_digest": True,
            "assets": {name: self.remote(name, b"tarball-a")},
        })
        result = self.run_publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue([call for call in self.calls() if call[:2] == ["release", "download"]])
        self.assert_remote_matches_local()

    def test_post_upload_verification_detects_corruption(self) -> None:
        self.write_state({"tag": TAG, "assets": {}, "corrupt_upload": True})
        result = self.run_publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("inventory mismatch after upload", result.stderr)

    def test_empty_asset_directory_fails(self) -> None:
        for path in self.assets.iterdir():
            path.unlink()
        result = self.run_publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("empty", result.stderr)


if __name__ == "__main__":
    unittest.main()
