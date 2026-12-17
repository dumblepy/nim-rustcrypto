#!/usr/bin/env python3
"""Positive/negative contract tests for the FRI migration Bare manifest tooling.

Exercises the generated schemaVersion 2 `example-local-plonky3-bundle`
manifest, the fail-closed resolver and the generator. Every negative case must
exit non-zero. Uses synthetic archive bytes with a fake llvm-nm so the tests
do not depend on a Rust build.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import pathlib
import stat
import subprocess
import sys
import tempfile

APP_FILE = "librust_crypto_ffi_plonky3_app.a"
COMMON_FILE = "librust_crypto_ffi_common.a"
REQUIRED_ROOTS = sorted(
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
FAKE_NM = """#!/usr/bin/env python3
import json
import pathlib
import sys

args = sys.argv[1:]
if not args:
    raise SystemExit(1)
target = pathlib.Path(args[-1]).name
data = json.loads((pathlib.Path(__file__).resolve().parent / "nm_map.json").read_text())
entry = data.get(target, {})
for symbol in entry.get("defined", []):
    print(f"00000000 T {symbol}")
"""


class Harness:
    def __init__(self, args: argparse.Namespace, root: pathlib.Path):
        self.resolver = args.resolver.resolve()
        self.generator = args.generator.resolve()
        self.root = root
        self.passed = 0
        self.nm = root / "fake-nm"
        self.nm.write_text(FAKE_NM, encoding="utf-8")
        self.nm.chmod(self.nm.stat().st_mode | stat.S_IEXEC)
        self.nm_map_path = root / "nm_map.json"
        self.source_dir = root / "source"
        self.source_dir.mkdir(parents=True)
        self.app_source = self.source_dir / APP_FILE
        self.common_source = self.source_dir / COMMON_FILE
        self.app_source.write_bytes(b"fake verify-only plonky3_app archive\n")
        self.common_source.write_bytes(b"fake verify-only common archive\n")
        self.set_nm(
            {
                APP_FILE: {"defined": REQUIRED_ROOTS},
                COMMON_FILE: {"defined": []},
            }
        )
        self.good_dir = root / "good"
        self.good_manifest = self.good_dir / "manifest.json"

    def run(self, command: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(command, capture_output=True, text=True)

    def set_nm(self, mapping: dict) -> None:
        self.nm_map_path.write_text(json.dumps(mapping), encoding="utf-8")

    def run_generator(
        self,
        app_archive: pathlib.Path,
        common_archive: pathlib.Path,
        output: pathlib.Path,
        *extra: str,
    ) -> subprocess.CompletedProcess:
        return self.run(
            [
                sys.executable,
                str(self.generator),
                "--plonky3-app-archive",
                str(app_archive),
                "--common-archive",
                str(common_archive),
                "--nm",
                str(self.nm),
                "--output",
                str(output),
                *extra,
            ]
        )

    def run_resolver(self, manifest: pathlib.Path, *extra: str) -> subprocess.CompletedProcess:
        return self.run([sys.executable, str(self.resolver), str(manifest), *extra])

    def expect_ok(self, label: str, result: subprocess.CompletedProcess, needle: str | None = None) -> None:
        if result.returncode != 0:
            raise AssertionError(
                f"{label}: expected exit 0, got {result.returncode}\n"
                f"stdout={result.stdout}\nstderr={result.stderr}"
            )
        if needle is not None and needle not in result.stdout:
            raise AssertionError(f"{label}: stdout missing {needle!r}: {result.stdout!r}")
        self.passed += 1
        print(f"FRI_MANIFEST_TEST PASS: {label} (exit=0)")

    def expect_fail(self, label: str, result: subprocess.CompletedProcess, needle: str | None = None) -> None:
        if result.returncode == 0:
            raise AssertionError(
                f"{label}: expected nonzero exit, got 0\n"
                f"stdout={result.stdout}\nstderr={result.stderr}"
            )
        if needle is not None and needle not in result.stderr:
            raise AssertionError(
                f"{label}: stderr missing {needle!r}: {result.stderr!r}"
            )
        self.passed += 1
        print(f"FRI_MANIFEST_TEST PASS: {label} (exit={result.returncode})")

    def clone_case(self, name: str) -> tuple[pathlib.Path, pathlib.Path]:
        case_dir = self.root / name
        case_dir.mkdir(parents=True, exist_ok=True)
        manifest = case_dir / "manifest.json"
        manifest.write_text(self.good_manifest.read_text(encoding="utf-8"), encoding="utf-8")
        for filename in (APP_FILE, COMMON_FILE):
            (case_dir / filename).write_bytes((self.good_dir / filename).read_bytes())
        return case_dir, manifest

    def mutate(self, manifest_path: pathlib.Path, callback) -> None:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        callback(data)
        manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def run_all(self) -> None:
        self.good_dir.mkdir(parents=True, exist_ok=True)
        gen = self.run_generator(self.app_source, self.common_source, self.good_manifest)
        self.expect_ok(
            "generate FRI local manifest",
            gen,
            "roots=12",
        )
        manifest_data = json.loads(self.good_manifest.read_text(encoding="utf-8"))
        if manifest_data["linkOrder"] != ["plonky3_app", "common"]:
            raise AssertionError("generated manifest linkOrder mismatch")
        for aid, filename in (("plonky3_app", APP_FILE), ("common", COMMON_FILE)):
            archive = self.good_dir / filename
            if manifest_data["archives"][aid]["size"] != archive.stat().st_size:
                raise AssertionError(f"generated size mismatch for {aid}")
            if manifest_data["archives"][aid]["sha256"] != hashlib.sha256(
                archive.read_bytes()
            ).hexdigest():
                raise AssertionError(f"generated sha256 mismatch for {aid}")

        positive = self.run_resolver(
            self.good_manifest,
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            "plonky3-app-verify-only",
            "--require-root",
            "rustcrypto_plonky3_app_verify",
        )
        self.expect_ok("positive generated manifest resolution", positive, APP_FILE)
        expected = (
            f"{self.good_dir / APP_FILE} {self.good_dir / COMMON_FILE}\n"
        )
        if positive.stdout != expected:
            raise AssertionError(f"resolver output mismatch: {positive.stdout!r} != {expected!r}")

        # Generator negatives.
        result = self.run_generator(
            self.app_source, self.common_source, self.root / "bad-target" / "manifest.json",
            "--target", "wasm32-wasip1",
        )
        self.expect_fail("generator rejects wrong target", result, "unsupported target")
        result = self.run_generator(
            self.app_source, self.common_source, self.root / "bad-profile" / "manifest.json",
            "--profile", "plonky3-app",
        )
        self.expect_fail("generator rejects prover profile overflow", result, "unsupported manifest profile")
        result = self.run_generator(
            self.root / "missing" / APP_FILE, self.common_source, self.root / "missing" / "manifest.json"
        )
        self.expect_fail("generator rejects missing archive", result, "missing")
        empty_dir = self.root / "empty-source"
        empty_dir.mkdir()
        empty_app = empty_dir / APP_FILE
        empty_app.write_bytes(b"")
        result = self.run_generator(empty_app, self.common_source, self.root / "empty-out" / "manifest.json")
        self.expect_fail("generator rejects empty archive", result, "empty")
        legacy_dir = self.root / "legacy-source"
        legacy_dir.mkdir()
        legacy_app = legacy_dir / "librust_crypto_ffi.a"
        legacy_app.write_bytes(b"legacy aggregate")
        result = self.run_generator(legacy_app, self.common_source, self.root / "legacy-out" / "manifest.json")
        self.expect_fail("generator rejects legacy aggregate archive", result, "legacy aggregate")
        prover_dir = self.root / "prover-source"
        prover_dir.mkdir()
        prover_app = prover_dir / APP_FILE
        prover_app.write_bytes(b"fake prover app")
        prover_common = prover_dir / COMMON_FILE
        prover_common.write_bytes(b"fake common")
        self.set_nm(
            {
                APP_FILE: {"defined": sorted(REQUIRED_ROOTS + ["rustcrypto_plonky3_app_prove"])},
                COMMON_FILE: {"defined": []},
            }
        )
        result = self.run_generator(prover_app, prover_common, self.root / "prover-out" / "manifest.json")
        self.expect_fail("generator rejects prover archive", result, "forbidden prover/PK/secret-RNG")
        if (self.root / "prover-out" / "manifest.json").exists() or (
            self.root / "prover-out" / APP_FILE
        ).exists():
            raise AssertionError("generator wrote artifacts for rejected archive")
        missing_root = [root for root in REQUIRED_ROOTS if root != "rustcrypto_plonky3_app_inspect"]
        self.set_nm({APP_FILE: {"defined": missing_root}, COMMON_FILE: {"defined": []}})
        result = self.run_generator(self.app_source, self.common_source, self.root / "missing-root" / "manifest.json")
        self.expect_fail("generator rejects missing required root", result, "roots mismatch")
        self.set_nm({APP_FILE: {"defined": REQUIRED_ROOTS + ["rustcrypto_plonky3_app_extra"]}, COMMON_FILE: {"defined": []}})
        result = self.run_generator(self.app_source, self.common_source, self.root / "extra-root" / "manifest.json")
        self.expect_fail("generator rejects extra unowned root", result, "extra")
        self.set_nm({APP_FILE: {"defined": REQUIRED_ROOTS}, COMMON_FILE: {"defined": []}})

        # Resolver manifest negatives.
        result = self.run_resolver(
            self.good_manifest, "--target", "wasm32-wasip1", "--profile", "plonky3-app-verify-only"
        )
        self.expect_fail("resolver rejects wrong target request", result, "target mismatch")
        _, manifest = self.clone_case("wrong-target-manifest")
        self.mutate(manifest, lambda data: data.__setitem__("target", "wasm32-wasip1"))
        result = self.run_resolver(manifest, "--target", "wasm32-wasip1")
        self.expect_fail("resolver rejects wrong target in manifest", result, "not the required Bare target")
        result = self.run_resolver(
            self.good_manifest, "--target", "wasm32-unknown-unknown", "--profile", "plonky3-app"
        )
        self.expect_fail("resolver rejects prover profile request", result, "profile mismatch")
        _, manifest = self.clone_case("wrong-profile-manifest")
        self.mutate(manifest, lambda data: data.__setitem__("profile", "plonky3-app"))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown", "--profile", "plonky3-app")
        self.expect_fail("resolver rejects wrong profile in manifest", result, "generated manifest profile")
        _, manifest = self.clone_case("wrong-archive-profile")
        self.mutate(manifest, lambda data: data["archives"]["plonky3_app"].__setitem__("profile", "plonky3-app"))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects archive profile mixing", result, "profile mismatch")
        _, manifest = self.clone_case("wrong-features")
        self.mutate(manifest, lambda data: data["archives"]["plonky3_app"].__setitem__("features", ["prover"]))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects archive feature mixing", result, "features mismatch")
        _, manifest = self.clone_case("wrong-deps")
        self.mutate(manifest, lambda data: data["archives"]["plonky3_app"].__setitem__("dependencies", []))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects wrong dependencies", result, "dependencies mismatch")
        _, manifest = self.clone_case("wrong-link-order")
        self.mutate(manifest, lambda data: data.__setitem__("linkOrder", ["common", "plonky3_app"]))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects linkOrder reorder", result, "linkOrder mismatch")
        _, manifest = self.clone_case("missing-archive-id")
        self.mutate(manifest, lambda data: data["archives"].pop("common"))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects missing archive id", result, "archive id set mismatch")

        case_dir, manifest = self.clone_case("missing-archive")
        (case_dir / APP_FILE).unlink()
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects missing archive", result, "archive missing")
        case_dir, manifest = self.clone_case("empty-archive")
        (case_dir / APP_FILE).write_bytes(b"")
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects empty archive", result, "archive is empty")
        _, manifest = self.clone_case("size-mismatch")
        self.mutate(
            manifest,
            lambda data: data["archives"]["plonky3_app"].__setitem__(
                "size", data["archives"]["plonky3_app"]["size"] + 1
            ),
        )
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects archive size mismatch", result, "size mismatch")
        case_dir, manifest = self.clone_case("checksum-mismatch")
        archive = case_dir / APP_FILE
        raw = bytearray(archive.read_bytes())
        raw[-1] ^= 0xFF
        archive.write_bytes(bytes(raw))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects archive checksum mismatch", result, "checksum mismatch")

        for flag in ("--whole-archive", "--allow-undefined", "-Wl,--no-gc-sections"):
            _, manifest = self.clone_case(
                "forbidden-flag-" + flag.replace("-", "_").replace(",", "_")
            )
            self.mutate(
                manifest,
                lambda data, flag=flag: data.__setitem__("systemLinkFlags", [flag]),
            )
            result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
            self.expect_fail(f"resolver rejects forbidden flag {flag}", result, "forbidden")
        _, manifest = self.clone_case("nonempty-benign-flag")
        self.mutate(manifest, lambda data: data.__setitem__("systemLinkFlags", ["-lm"]))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects nonempty systemLinkFlags", result, "empty systemLinkFlags")

        _, manifest = self.clone_case("legacy-aggregate-file")
        self.mutate(manifest, lambda data: data["archives"]["plonky3_app"].__setitem__("file", "librust_crypto_ffi.a"))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects legacy aggregate archive", result, "legacy aggregate")
        _, manifest = self.clone_case("wrong-prover-archive-id")
        self.mutate(
            manifest,
            lambda data: data["archives"]["plonky3_app"].__setitem__("id", "plonky3_app_prover"),
        )
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects wrong prover archive id", result, "wrong prover archive")
        _, manifest = self.clone_case("wrong-archive-file")
        self.mutate(manifest, lambda data: data["archives"]["plonky3_app"].__setitem__("file", COMMON_FILE))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects wrong archive file selection", result, "file selection mismatch")

        _, manifest = self.clone_case("missing-root-owner")
        def drop_symbol_owner(data):
            del data["symbolOwners"]["rustcrypto_plonky3_app_verify"]
        self.mutate(manifest, drop_symbol_owner)
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects missing required root owner", result, "symbolOwners")
        _, manifest = self.clone_case("missing-ownership-root")
        def drop_root_owner(data):
            del data["ownership"]["rootOwners"]["rustcrypto_plonky3_app_verify"]
        self.mutate(manifest, drop_root_owner)
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects missing ownership root", result, "rootOwners")
        _, manifest = self.clone_case("missing-archive-symbol")
        self.mutate(manifest, lambda data: data["archives"]["plonky3_app"]["symbols"].remove("rustcrypto_plonky3_app_verify"))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects missing archive symbol", result, "symbols mismatch")
        _, manifest = self.clone_case("wrong-root-owner")
        self.mutate(
            manifest,
            lambda data: data["ownership"]["rootOwners"].__setitem__("rustcrypto_plonky3_app_verify", "common"),
        )
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects wrong root owner", result, "rootOwners")
        result = self.run_resolver(
            self.good_manifest,
            "--target", "wasm32-unknown-unknown",
            "--require-root", "rustcrypto_plonky3_app_missing",
        )
        self.expect_fail("resolver rejects unknown --require-root", result, "required root missing")
        _, manifest = self.clone_case("schema-v1")
        self.mutate(manifest, lambda data: data.__setitem__("schemaVersion", 1))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects schemaVersion 1", result, "unsupported schemaVersion")
        _, manifest = self.clone_case("wrong-kind")
        self.mutate(manifest, lambda data: data.__setitem__("manifestKind", "example-local-consumer-staticlib"))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects wrong manifestKind", result, "manifestKind")
        _, manifest = self.clone_case("wrong-package")
        self.mutate(manifest, lambda data: data.__setitem__("package", "halo2-kzg-migration"))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects wrong package", result, "package must be")
        _, manifest = self.clone_case("wrong-ownership-archive-ids")
        self.mutate(manifest, lambda data: data["ownership"].__setitem__("archiveIds", ["common", "plonky3_app"]))
        result = self.run_resolver(manifest, "--target", "wasm32-unknown-unknown")
        self.expect_fail("resolver rejects ownership archiveIds mismatch", result, "archiveIds")

        print(f"FRI_MANIFEST_RESOLVER_TESTS PASS: {self.passed} cases")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolver", required=True, type=pathlib.Path)
    parser.add_argument("--generator", required=True, type=pathlib.Path)
    return parser.parse_args(argv)


def main() -> None:
    args = parse_args(sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="fri-manifest-tests.") as raw:
        Harness(args, pathlib.Path(raw)).run_all()


if __name__ == "__main__":
    main()
