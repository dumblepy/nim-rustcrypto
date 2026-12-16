#!/usr/bin/env python3
"""Validate the checked-in Zakura verify-only public fixture bundle.

The bundle under `tests/fixtures/zakura/verifyonly/` contains only synthetic
public artifacts: proof, public instances, VK/params digest sidecars and the
public params artifact.  No witness, proving key or secret material is stored.

Identity pins (circuit id/version/k, vk_digest, params_digest, instances and
params artifact bytes/sha256) are independently cross-checked against
`tests/fixtures/zakura/interop_expected.json`.  Proof bytes are produced with
fresh prover randomness, so only their length/sha256 are pinned in the bundle
manifest and are expected to change on regeneration.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

EXPECTED_REVISION = "zakura-verifyonly-fixtures-v1"
EXPECTED_NAMES = (
    "cubic",
    "poseidon_preimage",
    "range_u64",
    "value_conservation",
    "merkle_membership",
    "range_u128",
    "conditional_select",
    "equality_nonzero",
    "note_commitment",
    "nullifier",
    "arbitrary_depth_merkle",
    "u128_conservation",
)
SUFFIXES = {
    "proof": ".proof",
    "instances": ".instances",
    "vk_digest_file": ".vk_digest",
    "params_digest_file": ".params_digest",
    "params_artifact": ".params.artifact",
}


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"verifyonly fixture validation FAIL: {message}")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate(root: pathlib.Path, expected_path: pathlib.Path) -> tuple[int, int]:
    if not root.is_dir():
        fail(f"fixture directory missing: {root}")
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        fail(f"manifest missing: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as error:
        fail(f"invalid manifest JSON: {error}")
    if manifest.get("schema_version") != 1:
        fail("manifest schema_version must be 1")
    if manifest.get("kind") != "zakura-verifyonly-fixtures":
        fail("manifest kind mismatch")
    if manifest.get("profile") != "zakura":
        fail("manifest profile mismatch")
    if manifest.get("profile_id") != 1 or manifest.get("codec_version") != 1:
        fail("manifest profile_id/codec_version mismatch")
    if manifest.get("fixture_revision") != EXPECTED_REVISION:
        fail("manifest fixture_revision mismatch")
    for key in (
        "generated_by",
        "generator_target",
        "generated_from",
        "source_identity_pin",
        "witness_policy",
        "proof_regeneration_note",
        "regenerate",
    ):
        value = manifest.get(key)
        if not isinstance(value, str) or not value:
            fail(f"manifest {key} missing/empty")
    witness_policy = manifest["witness_policy"].lower()
    if "witness" not in witness_policy or not any(
        token in witness_policy for token in ("no ", "not ", "never ")
    ):
        fail("manifest witness_policy must forbid storing witness/PK/secret data")
    regen_note = manifest["proof_regeneration_note"].lower()
    if "random" not in regen_note or "proof" not in regen_note:
        fail("manifest must document that randomized proof bytes change on regeneration")

    try:
        expected_root = json.loads(expected_path.read_text(encoding="utf-8"))
    except Exception as error:
        fail(f"interop expected pin missing/invalid: {error}")
    expected_circuits = expected_root.get("circuits")
    if not isinstance(expected_circuits, dict) or len(expected_circuits) != len(EXPECTED_NAMES):
        fail("interop expected circuit set is not the reviewed 12 circuits")
    if set(expected_circuits) != set(EXPECTED_NAMES):
        fail("interop expected circuit names mismatch")

    circuits = manifest.get("circuits")
    if not isinstance(circuits, dict):
        fail("manifest circuits must be an object")
    if set(circuits) != set(EXPECTED_NAMES):
        fail(
            "manifest circuit set mismatch: "
            f"actual={sorted(circuits)} expected={sorted(EXPECTED_NAMES)}"
        )

    referenced = {"manifest.json"}
    total_bytes = 0
    seen_ids: set[int] = set()
    for name in EXPECTED_NAMES:
        entry = circuits[name]
        want = expected_circuits[name]
        if not isinstance(entry, dict):
            fail(f"{name}: manifest entry is not an object")
        for key in ("circuit_id", "circuit_version", "k"):
            if entry.get(key) != want.get(key):
                fail(f"{name}: manifest {key} does not match interop expected pin")
        if entry.get("name") != name:
            fail(f"{name}: manifest name mismatch")
        if entry["circuit_id"] in seen_ids:
            fail(f"{name}: duplicate circuit_id {entry['circuit_id']}")
        seen_ids.add(entry["circuit_id"])
        if entry.get("vk_digest") != want["vk_digest"]:
            fail(f"{name}: vk_digest does not match interop expected pin")
        if entry.get("params_digest") != want["params_digest"]:
            fail(f"{name}: params_digest does not match interop expected pin")

        for kind, suffix in SUFFIXES.items():
            meta = entry.get(kind)
            if not isinstance(meta, dict):
                fail(f"{name}: missing {kind} metadata")
            filename = meta.get("file")
            if not isinstance(filename, str) or filename != name + suffix:
                fail(f"{name}: invalid {kind} file name: {filename!r}")
            if "witness" in filename.lower() or "secret" in filename.lower() or filename.endswith(".pk"):
                fail(f"{name}: fixture references forbidden witness/PK file: {filename}")
            referenced.add(filename)
            path = root / filename
            if not path.is_file():
                fail(f"{name}: missing fixture file {filename}")
            data = path.read_bytes()
            total_bytes += len(data)
            expected_bytes = meta.get("bytes")
            if expected_bytes != len(data):
                fail(f"{name}: {kind} manifest bytes {expected_bytes} != actual {len(data)}")
            dig = sha256(data)
            if meta.get("sha256") != dig:
                fail(f"{name}: {kind} sha256 mismatch")
            if kind == "proof":
                if not data.startswith(b"RCZKURPF"):
                    fail(f"{name}: proof envelope magic missing")
            elif kind == "instances":
                if not data.startswith(b"RCZKURIN"):
                    fail(f"{name}: instances envelope magic missing")
                if len(data) != want["instances_bytes"] or dig != want["instances_sha256"]:
                    fail(f"{name}: instances bytes/sha256 do not match interop expected pin")
            elif kind == "params_artifact":
                if len(data) != want["params_artifact_bytes"] or dig != want["params_artifact_sha256"]:
                    fail(f"{name}: params_artifact bytes/sha256 do not match interop expected pin")
            elif kind == "vk_digest_file":
                text = data.decode("ascii")
                if text != want["vk_digest"] + "\n" or len(data) != 65:
                    fail(f"{name}: vk_digest sidecar content mismatch")
            elif kind == "params_digest_file":
                text = data.decode("ascii")
                if text != want["params_digest"] + "\n" or len(data) != 65:
                    fail(f"{name}: params_digest sidecar content mismatch")

    actual = {path.name for path in root.iterdir() if path.is_file()}
    if actual != referenced:
        fail(
            "fixture directory file set mismatch: "
            f"extra={sorted(actual - referenced)} missing={sorted(referenced - actual)}"
        )
    unexpected_dirs = [path.name for path in root.iterdir() if path.is_dir()]
    if unexpected_dirs:
        fail(f"fixture directory contains unexpected subdirectories: {sorted(unexpected_dirs)}")
    return len(EXPECTED_NAMES), total_bytes


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "fixture_dir",
        nargs="?",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[1]
        / "tests/fixtures/zakura/verifyonly",
    )
    parser.add_argument(
        "--interop-expected",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[1]
        / "tests/fixtures/zakura/interop_expected.json",
    )
    args = parser.parse_args()
    count, total_bytes = validate(args.fixture_dir.resolve(), args.interop_expected.resolve())
    proof_bytes = sum(
        (args.fixture_dir / (name + ".proof")).stat().st_size for name in EXPECTED_NAMES
    )
    print(
        f"verifyonly fixture manifest ok: circuits={count} files={count * 5} "
        f"bytes={total_bytes} proof_bytes={proof_bytes}"
    )


if __name__ == "__main__":
    main()
