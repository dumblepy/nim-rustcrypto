#!/usr/bin/env python3
"""Validate plonk-bn254-migration benchmark JSONL v2 records.

Schema: ``schema_version == "plonk-bn254-migration-bench-v2"`` (one complete
record per backend x target x statement).  The IPA records produced by
``ci/bench_plonk_bn254_migration.sh`` use backend ``pasta-ipa-zakura``.
The validator is backend-generic enough to validate appended Plonky3 FRI
records from the same T12/T13 schema (same required top-level fields, explicit
null + ``na_reasons`` for non-applicable values, 3 statements x 2 targets
coverage per backend).  IPA-specific fixture/digest/circuit checks are applied
only to the ``pasta-ipa-zakura`` backend.

Usage:
  python3 ci/validate_plonk_bn254_bench.py FILE.jsonl \
      [--backend BACKEND] [--expected-records 6|12] [--require-fri] \
      [--expect-fri] [--complete-12] [--fri-backend NAME] \
      [--no-check-repo] [--quiet]

Coverage options:
  --backend NAME       When validating 6 records, all records must have this
                       backend. When validating 12 records, NAME must be one
                       of the two present backend groups (IPA + FRI).
  --expected-records   Required total record count: 6 (one backend: 3
                       statements x 2 targets) or 12 (IPA + FRI: two backends
                       x 3 statements x 2 targets). Default: 12 with
                       --complete-12, otherwise 6.
  --require-fri        Require at least one non-IPA (FRI) backend group. With
                       expected 6, the single backend must be non-IPA; with
                       expected 12, both IPA and FRI groups are required.
  --expect-fri         Alias for --require-fri.
  --complete-12        Equivalent to --expected-records 12 --require-fri.
  --fri-backend NAME   Optionally pin the non-IPA backend name.
  --no-check-repo      Skip repository file/git cross-checks (structural
                       validation only; default verifies manifest/lock/git
                       identity against this checkout).
  --quiet              Print only errors (no PASS summary).

Exit status: 0 only when all records are valid and coverage is complete;
nonzero (1) on malformed JSON, missing/wrong fields, wrong schema, duplicate
keys/coverage, invalid/non-finite/negative timings, p95 < p50, runs < 20,
warmup < 2, valid_samples < runs, cold_runs < 20, invalid_runs < 20, invalid
proof accepted, wrong identity/fixture/lock values, or incomplete coverage.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

SCHEMA = "plonk-bn254-migration-bench-v2"
IPA_BACKEND = "pasta-ipa-zakura"
EXPECTED_STATEMENTS = ("add", "mul_add", "u128_conservation")
EXPECTED_TARGETS = ("native", "wasi")
MIN_RUNS = 20
MIN_WARMUP = 2
MIN_COLD_RUNS = 20
MIN_INVALID_RUNS = 20
TIMING_TOLERANCE_MS = 0.002

STATEMENT_ALIASES = {
    "add": "add",
    "addition": "add",
    "mul_add": "mul_add",
    "muladd": "mul_add",
    "mul_addition": "mul_add",
    "mul-add": "mul_add",
    "u128": "u128_conservation",
    "u128_conservation": "u128_conservation",
    "u128-conservation": "u128_conservation",
    "u128_range": "u128_conservation",
}

IPA_STATEMENT_SPECS = {
    "add": {
        "manifest_circuit": "add",
        "manifest_statement": "add",
        "circuit_or_air_id": "0x2_2001",
        "circuit_id": 0x2_2001,
        "circuit_version": 1,
        "k": 8,
        "rows": 2,
    },
    "mul_add": {
        "manifest_circuit": "mul_add",
        "manifest_statement": "mul_add",
        "circuit_or_air_id": "0x2_2002",
        "circuit_id": 0x2_2002,
        "circuit_version": 1,
        "k": 8,
        "rows": 2,
    },
    "u128_conservation": {
        "manifest_circuit": "u128",
        "manifest_statement": "u128",
        "circuit_or_air_id": "0x2_2003",
        "circuit_id": 0x2_2003,
        "circuit_version": 1,
        "k": 9,
        "rows": 48,
    },
}

IPA_FIXTURE_MANIFEST_PATH = "tests/fixtures/plonk_bn254_migration/manifest.json"
FRI_FIXTURE_MANIFEST_PATH = "tests/fixtures/plonk_bn254_migration/fri/manifest.json"
FRI_FIXTURE_MANIFEST_SHA256 = (
    "4de8ccbf742dbe9d0c73ba7df9cd519f982c6283045eb336976f0bc0d431b8ea"
)
FRI_FIXTURE_REVISION = "plonk-bn254-migration-fri-fixtures-v1"
FRI_STATEMENT_SPECS = {
    "add": {
        "manifest_entry": "add",
        "air_id": 11,
        "air_revision": 1,
        "circuit_or_air_id": "(11,1)",
        "descriptor_digest": (
            "ad5dcba0fd97a759cc142b86e3f001622660179fce24db592801ff0004603742"
        ),
        "descriptor_bytes": 261,
        "rows": 128,
        "k": 8,
        "domain_rows": 256,
        "trace_width": 8,
        "max_constraint_degree": 2,
        "constraint_count_bound": 128,
        "quotient_chunks": 4,
        "public_values": 1,
        "witness_bytes": 16,
        "expected_public_bytes": 70,
        "public_schema": "c",
        "witness_schema": "a,b",
    },
    "mul_add": {
        "manifest_entry": "mul_add",
        "air_id": 12,
        "air_revision": 1,
        "circuit_or_air_id": "(12,1)",
        "descriptor_digest": (
            "7fff79cad6c75a75c7d5cc17429a215a62d4308e9904f38929e6622ccae63efe"
        ),
        "descriptor_bytes": 257,
        "rows": 128,
        "k": 8,
        "domain_rows": 256,
        "trace_width": 7,
        "max_constraint_degree": 3,
        "constraint_count_bound": 128,
        "quotient_chunks": 8,
        "public_values": 1,
        "witness_bytes": 16,
        "expected_public_bytes": 70,
        "public_schema": "c",
        "witness_schema": "a,b",
    },
    "u128_conservation": {
        "manifest_entry": "u128",
        "air_id": 13,
        "air_revision": 1,
        "circuit_or_air_id": "(13,1)",
        "descriptor_digest": (
            "cd3a0658899e58607805701800128000c5a3ef23258853d51cf0d30e34ae715a"
        ),
        "descriptor_bytes": 1102,
        "rows": 128,
        "k": 8,
        "domain_rows": 256,
        "trace_width": 209,
        "max_constraint_degree": 2,
        "constraint_count_bound": 1024,
        "quotient_chunks": 4,
        "public_values": 16,
        "witness_bytes": 64,
        "expected_public_bytes": 190,
        "public_schema": "total_in,total_output",
        "witness_schema": "in0,in1,out0,out1",
    },
}

REQUIRED_FIELDS = (
    "schema_version",
    "backend",
    "scheme",
    "curve_field",
    "statement",
    "circuit_or_air_id",
    "circuit_id",
    "circuit_version",
    "air_id",
    "air_revision",
    "revision",
    "fixture_revision",
    "fixture_manifest_path",
    "fixture_manifest_sha256",
    "target",
    "target_triple",
    "runtime",
    "measurement_layer",
    "measurement_boundary",
    "process_isolation",
    "execution_mode",
    "measurement_date_utc",
    "commit",
    "source_tree_identity",
    "source_tree_dirty",
    "source_tree_dirty_path_count",
    "source_tree_note",
    "cargo_lock_sha256",
    "example_cargo_lock_sha256",
    "cargo_lock_files",
    "features",
    "profile",
    "build_command",
    "toolchain",
    "host",
    "statement_description",
    "constraints",
    "constraint_count",
    "rows",
    "rows_scope",
    "domain_rows",
    "k",
    "instance_columns",
    "public_values",
    "witness_bytes",
    "security_target_bits",
    "security_target_kind",
    "security_model",
    "security_parameters",
    "post_quantum",
    "ai_safe",
    "audit_status",
    "full_zk",
    "descriptor_digest",
    "circuit_digest",
    "vk_digest",
    "params_digest",
    "pk_digest",
    "proof_bytes",
    "proof_bytes_min",
    "proof_bytes_max",
    "instances_bytes",
    "params_artifact_bytes",
    "vk_artifact_bytes",
    "pk_artifact_bytes",
    "srs_artifact_bytes",
    "wasm_bytes",
    "bare_wasm_bytes",
    "timing_units",
    "size_units",
    "percentile_method",
    "warm_definition",
    "cold_definition",
    "prepare_scope",
    "setup_ms_p50",
    "setup_ms_p95",
    "keygen_ms_p50",
    "keygen_ms_p95",
    "prepare_p50_ms",
    "prepare_p95_ms",
    "prepare_min_ms",
    "prepare_max_ms",
    "prepare_runs",
    "runs",
    "warmup",
    "valid_samples",
    "warm_valid_samples",
    "warm_honest_proofs_verified",
    "valid_samples_all_verified",
    "warm_prove_ms_p50",
    "warm_prove_ms_p95",
    "warm_prove_ms_min",
    "warm_prove_ms_max",
    "warm_verify_ms_p50",
    "warm_verify_ms_p95",
    "warm_verify_ms_min",
    "warm_verify_ms_max",
    "cold_runs",
    "cold_valid_samples",
    "cold_honest_proofs_verified",
    "cold_all_proofs_verified",
    "cold_prove_ms_p50",
    "cold_prove_ms_p95",
    "cold_prove_ms_min",
    "cold_prove_ms_max",
    "cold_verify_ms_p50",
    "cold_verify_ms_p95",
    "cold_verify_ms_min",
    "cold_verify_ms_max",
    "cold_total_ms_p50",
    "cold_total_ms_p95",
    "cold_total_ms_min",
    "cold_total_ms_max",
    "invalid_runs",
    "invalid_rejected_count",
    "invalid_accepted_count",
    "invalid_proof_accepted",
    "invalid_proof_rejection_mode",
    "invalid_rejected_ok_false_count",
    "invalid_rejected_error_count",
    "invalid_definition",
    "invalid_verify_ms_p50",
    "invalid_verify_ms_p95",
    "invalid_verify_ms_min",
    "invalid_verify_ms_max",
    "peak_memory_kib",
    "peak_memory_units",
    "peak_memory_source",
    "peak_memory_scope",
    "peak_memory_scope_kind",
    "peak_memory_shared_across_circuits",
    "wasi_linear_memory_bytes",
    "raw_sample_units",
    "na_reasons",
)

# Required fields which may be JSON null when a nonempty na_reasons[field]
# explains why the value is not applicable / not exposed.  Backend-specific
# rules then enforce which of these must be present for IPA vs FRI.
NULLABLE_FIELDS = {
    "circuit_id",
    "circuit_version",
    "air_id",
    "air_revision",
    "descriptor_digest",
    "circuit_digest",
    "vk_digest",
    "params_digest",
    "pk_digest",
    "constraint_count",
    "setup_ms_p50",
    "setup_ms_p95",
    "keygen_ms_p50",
    "keygen_ms_p95",
    "prepare_p50_ms",
    "prepare_p95_ms",
    "prepare_min_ms",
    "prepare_max_ms",
    "prepare_runs",
    "params_artifact_bytes",
    "vk_artifact_bytes",
    "pk_artifact_bytes",
    "srs_artifact_bytes",
    "wasm_bytes",
    "bare_wasm_bytes",
    "wasi_linear_memory_bytes",
}

# Fields required to be identical between Native and WASI for the same
# backend/statement (identity/security/model metadata only; target-specific
# timings/sizes/execution fields are intentionally excluded).
PAIR_PARITY_FIELDS = (
    "scheme",
    "curve_field",
    "statements_canonical",
    "circuit_or_air_id",
    "circuit_id",
    "circuit_version",
    "air_id",
    "air_revision",
    "revision",
    "fixture_revision",
    "fixture_manifest_path",
    "fixture_manifest_sha256",
    "measurement_layer",
    "process_isolation",
    "commit",
    "source_tree_identity",
    "source_tree_dirty",
    "source_tree_dirty_path_count",
    "cargo_lock_sha256",
    "example_cargo_lock_sha256",
    "cargo_lock_files",
    "toolchain",
    "host",
    "statement_description",
    "constraints",
    "constraint_count",
    "rows",
    "domain_rows",
    "k",
    "instance_columns",
    "public_values",
    "witness_bytes",
    "security_target_bits",
    "security_target_kind",
    "security_model",
    "security_parameters",
    "post_quantum",
    "ai_safe",
    "audit_status",
    "full_zk",
    "descriptor_digest",
    "circuit_digest",
    "vk_digest",
    "params_digest",
    "pk_digest",
    "instances_bytes",
    "params_artifact_bytes",
    "bare_wasm_bytes",
    "profile",
    "runs",
    "warmup",
    "cold_runs",
    "invalid_runs",
    "prepare_runs",
)

# Fields that must match across all 6 records belonging to one backend run.
GROUP_PROVENANCE_FIELDS = (
    "commit",
    "source_tree_identity",
    "source_tree_dirty",
    "source_tree_dirty_path_count",
    "cargo_lock_sha256",
    "example_cargo_lock_sha256",
    "cargo_lock_files",
    "toolchain",
    "host",
    "profile",
    "measurement_layer",
    "process_isolation",
    "runs",
    "warmup",
    "cold_runs",
    "invalid_runs",
    "prepare_runs",
    "fixture_revision",
    "fixture_manifest_path",
    "fixture_manifest_sha256",
)


class ValidationError(Exception):
    pass


def fail(message: str) -> None:
    raise ValidationError(message)


def is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def require_present(record: dict, field: str, label: str) -> None:
    if field not in record:
        fail(f"{label}: missing required field {field!r}")


def require_str(record: dict, field: str, label: str, min_len: int = 1) -> str:
    value = record.get(field)
    if not isinstance(value, str) or len(value.strip()) < min_len:
        fail(f"{label}: {field} must be a nonempty string (got {value!r})")
    return value


def require_int(
    record: dict,
    field: str,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    value = record.get(field)
    if not is_int(value):
        fail(f"{label}: {field} must be an integer (got {value!r})")
    if minimum is not None and value < minimum:
        fail(f"{label}: {field} must be >= {minimum} (got {value})")
    if maximum is not None and value > maximum:
        fail(f"{label}: {field} must be <= {maximum} (got {value})")
    return value


def require_number(record: dict, field: str, label: str) -> float:
    value = record.get(field)
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(value)
        or value < 0
    ):
        fail(f"{label}: {field} must be a finite non-negative number (got {value!r})")
    return float(value)


def require_bool(record: dict, field: str, label: str) -> bool:
    value = record.get(field)
    if not isinstance(value, bool):
        fail(f"{label}: {field} must be a boolean (got {value!r})")
    return value


def require_hex64(record: dict, field: str, label: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        fail(f"{label}: {field} must be 64 lowercase hex characters (got {value!r})")
    return value


def require_reason_when_null(record: dict, field: str, reasons: dict, label: str) -> None:
    if record.get(field) is None:
        reason = reasons.get(field)
        if not isinstance(reason, str) or not reason.strip():
            fail(
                f"{label}: {field} is null but na_reasons has no nonempty reason "
                f"(got {reason!r})"
            )


def canonical_statement(record: dict, label: str) -> str:
    raw = require_str(record, "statement", label)
    key = raw.strip().lower()
    canonical = STATEMENT_ALIASES.get(key)
    if canonical is None:
        fail(f"{label}: unsupported statement {raw!r}")
    return canonical


def check_no_nonfinite(value: object, path: str, label: str) -> None:
    if isinstance(value, float):
        if not math.isfinite(value):
            fail(f"{label}: non-finite JSON number at {path}: {value!r}")
    elif isinstance(value, dict):
        for key, item in value.items():
            check_no_nonfinite(item, f"{path}.{key}", label)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            check_no_nonfinite(item, f"{path}[{index}]", label)


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        fail(f"JSONL file missing: {path}")
    try:
        raw = path.read_bytes()
    except OSError as error:
        fail(f"cannot read JSONL file {path}: {error}")
    if not raw:
        fail(f"JSONL file is empty: {path}")
    if not raw.endswith(b"\n"):
        fail(f"JSONL file does not end with a trailing newline: {path}")

    def reject_constant(token: str):
        raise ValueError(f"non-standard JSON constant {token} is forbidden")

    def no_duplicate_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON object key {key!r}")
            obj[key] = value
        return obj

    records = []
    for line_number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            fail(f"{path}:{line_number}: blank line is not valid JSONL")
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError as error:
            fail(f"{path}:{line_number}: invalid UTF-8: {error}")
        try:
            obj = json.loads(
                text,
                object_pairs_hook=no_duplicate_keys,
                parse_constant=reject_constant,
            )
        except (json.JSONDecodeError, ValueError) as error:
            fail(f"{path}:{line_number}: malformed JSON: {error}")
        if not isinstance(obj, dict):
            fail(f"{path}:{line_number}: JSONL record must be an object")
        check_no_nonfinite(obj, "$", f"{path}:{line_number}")
        records.append(obj)
    return records


def check_nested_metadata(record: dict, label: str) -> None:
    cargo_locks = record.get("cargo_lock_files")
    if not isinstance(cargo_locks, dict) or len(cargo_locks) < 2:
        fail(f"{label}: cargo_lock_files must be an object with >= 2 entries")
    for path, digest in cargo_locks.items():
        if not isinstance(path, str) or not path or path.startswith("/") or ".." in Path(path).parts:
            fail(f"{label}: invalid cargo_lock_files path {path!r}")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            fail(f"{label}: invalid cargo_lock_files hash for {path}: {digest!r}")
    flat_hashes = {
        require_hex64(record, "cargo_lock_sha256", label),
        require_hex64(record, "example_cargo_lock_sha256", label),
    }
    if not flat_hashes.issubset(set(cargo_locks.values())):
        fail(
            f"{label}: cargo_lock_sha256/example_cargo_lock_sha256 must appear in "
            f"cargo_lock_files"
        )

    toolchain = record.get("toolchain")
    if not isinstance(toolchain, dict):
        fail(f"{label}: toolchain must be an object")
    for key in ("rust", "cargo", "nim", "wasi_sdk", "wasmer"):
        value = toolchain.get(key)
        if not isinstance(value, str) or not value.strip():
            fail(f"{label}: toolchain.{key} must be a nonempty string (got {value!r})")

    host = record.get("host")
    if not isinstance(host, dict):
        fail(f"{label}: host must be an object")
    for key in ("os", "kernel", "arch", "cpu_model", "cpu_limit", "memory_limit_scope"):
        value = host.get(key)
        if not isinstance(value, str) or not value.strip():
            fail(f"{label}: host.{key} must be a nonempty string (got {value!r})")
    cpu_count = host.get("cpu_count")
    if not is_int(cpu_count) or cpu_count <= 0:
        fail(f"{label}: host.cpu_count must be a positive integer (got {cpu_count!r})")
    mem = host.get("memory_limit_bytes")
    if not is_int(mem) or mem <= 0:
        fail(f"{label}: host.memory_limit_bytes must be a positive integer (got {mem!r})")


def check_identity(record: dict, label: str) -> None:
    commit = record.get("commit")
    if not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{40}", commit) is None:
        fail(f"{label}: commit must be a 40-character lowercase hex SHA (got {commit!r})")
    dirty = require_bool(record, "source_tree_dirty", label)
    count = require_int(record, "source_tree_dirty_path_count", label, minimum=0)
    identity = require_str(record, "source_tree_identity", label)
    expected_clean = f"git:{commit}:clean-worktree"
    expected_dirty = f"git:{commit}:dirty-worktree(paths={count})"
    if dirty:
        if count <= 0:
            fail(f"{label}: source_tree_dirty=true requires dirty path count > 0")
        if identity != expected_dirty:
            fail(
                f"{label}: source_tree_identity must be {expected_dirty!r} for dirty worktree "
                f"(got {identity!r})"
            )
    else:
        if count != 0:
            fail(f"{label}: source_tree_dirty=false requires dirty path count == 0")
        if identity != expected_clean:
            fail(
                f"{label}: source_tree_identity must be {expected_clean!r} for clean worktree "
                f"(got {identity!r})"
            )
    require_str(record, "source_tree_note", label)
    require_str(record, "measurement_date_utc", label)

    target = require_str(record, "target", label)
    if target not in EXPECTED_TARGETS:
        fail(f"{label}: target must be one of {EXPECTED_TARGETS} (got {target!r})")
    triple = require_str(record, "target_triple", label)
    if target == "native" and triple != "x86_64-unknown-linux-gnu":
        fail(
            f"{label}: Native target_triple must be x86_64-unknown-linux-gnu "
            f"(got {triple!r})"
        )
    if target == "wasi" and triple != "wasm32-wasip1":
        fail(f"{label}: WASI target_triple must be wasm32-wasip1 (got {triple!r})")

    for field in (
        "backend",
        "scheme",
        "curve_field",
        "circuit_or_air_id",
        "revision",
        "fixture_revision",
        "fixture_manifest_path",
        "runtime",
        "measurement_layer",
        "measurement_boundary",
        "process_isolation",
        "execution_mode",
        "features",
        "profile",
        "build_command",
        "statement_description",
        "constraints",
        "rows_scope",
        "percentile_method",
        "warm_definition",
        "cold_definition",
        "prepare_scope",
        "invalid_proof_rejection_mode",
        "invalid_definition",
        "peak_memory_source",
        "peak_memory_scope",
        "peak_memory_scope_kind",
    ):
        require_str(record, field, label)

    manifest_path = require_str(record, "fixture_manifest_path", label)
    if manifest_path.startswith("/") or ".." in Path(manifest_path).parts:
        fail(f"{label}: fixture_manifest_path must be repository-relative (got {manifest_path!r})")
    require_hex64(record, "fixture_manifest_sha256", label)

    for field in ("measurement_layer", "measurement_boundary", "warm_definition", "cold_definition"):
        if len(record[field].strip()) < 30:
            fail(f"{label}: {field} is too short to be an explicit measurement definition")

    require_str(record, "percentile_method", label)
    if "ms" not in record.get("timing_units", "").lower():
        fail(f"{label}: timing_units must declare ms (got {record.get('timing_units')!r})")


def check_timing_group(
    record: dict,
    prefix: str,
    label: str,
    fields: tuple[str, str, str, str],
) -> None:
    values = [require_number(record, field, label) for field in fields]
    low, p50, p95, high = values
    if not (low <= p50 + 1e-9 and p50 <= p95 + 1e-9 and p95 <= high + 1e-9):
        fail(
            f"{label}: timing ordering invalid for {prefix}: "
            f"min={low} p50={p50} p95={p95} max={high}"
        )


def recover_percentile(sorted_values: list[float], pct: int) -> float:
    n = len(sorted_values)
    if n == 0:
        fail("cannot compute percentile of empty raw sample list")
    rank = (pct * n + 99) // 100
    rank = max(1, rank)
    index = min(rank - 1, n - 1)
    return sorted_values[index]


def check_raw_stats(
    label: str,
    raw: object,
    group: str,
    count: int,
    fields: tuple[str, str, str, str],
    record: dict,
) -> None:
    if not isinstance(raw, list):
        fail(f"{label}: raw_samples.{group} must be an array")
    if len(raw) != count:
        fail(
            f"{label}: raw_samples.{group} length {len(raw)} != expected sample count {count}"
        )
    samples = []
    for index, value in enumerate(raw):
        if (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not math.isfinite(value)
            or value < 0
        ):
            fail(f"{label}: raw_samples.{group}[{index}] invalid timing {value!r}")
        samples.append(float(value))
    sorted_samples = sorted(samples)
    expected = {
        fields[0]: sorted_samples[0],
        fields[1]: recover_percentile(sorted_samples, 50),
        fields[2]: recover_percentile(sorted_samples, 95),
        fields[3]: sorted_samples[-1],
    }
    for field, recomputed in expected.items():
        actual = require_number(record, field, label)
        if abs(actual - recomputed) > TIMING_TOLERANCE_MS:
            fail(
                f"{label}: {field}={actual} does not match recomputed raw-sample value "
                f"{recomputed} (tolerance {TIMING_TOLERANCE_MS} ms)"
            )


def check_timings_and_counts(record: dict, label: str) -> None:
    if record.get("timing_units") != "ms":
        fail(f"{label}: timing_units must be 'ms' (got {record.get('timing_units')!r})")
    if record.get("raw_sample_units") != "ms":
        fail(f"{label}: raw_sample_units must be 'ms' (got {record.get('raw_sample_units')!r})")

    runs = require_int(record, "runs", label, minimum=MIN_RUNS)
    warmup = require_int(record, "warmup", label, minimum=MIN_WARMUP)
    valid = require_int(record, "valid_samples", label, minimum=runs)
    warm_valid = require_int(record, "warm_valid_samples", label, minimum=runs)
    warm_verified = require_int(record, "warm_honest_proofs_verified", label, minimum=runs)
    if not require_bool(record, "valid_samples_all_verified", label):
        fail(f"{label}: valid_samples_all_verified must be true")
    if warm_verified < valid or warm_verified < warm_valid:
        fail(
            f"{label}: warm_honest_proofs_verified={warm_verified} must be >= "
            f"valid_samples={valid} and warm_valid_samples={warm_valid}"
        )

    cold_runs = require_int(record, "cold_runs", label, minimum=MIN_COLD_RUNS)
    cold_valid = require_int(record, "cold_valid_samples", label, minimum=cold_runs)
    cold_verified = require_int(record, "cold_honest_proofs_verified", label, minimum=cold_runs)
    if not require_bool(record, "cold_all_proofs_verified", label):
        fail(f"{label}: cold_all_proofs_verified must be true")
    if cold_verified < cold_valid:
        fail(
            f"{label}: cold_honest_proofs_verified={cold_verified} must be >= "
            f"cold_valid_samples={cold_valid}"
        )

    invalid_runs = require_int(record, "invalid_runs", label, minimum=MIN_INVALID_RUNS)
    rejected = require_int(record, "invalid_rejected_count", label, minimum=0)
    accepted = require_int(record, "invalid_accepted_count", label, minimum=0)
    ok_false = require_int(record, "invalid_rejected_ok_false_count", label, minimum=0)
    errors = require_int(record, "invalid_rejected_error_count", label, minimum=0)
    if require_bool(record, "invalid_proof_accepted", label):
        fail(f"{label}: invalid_proof_accepted marker is true (invalid proof accepted)")
    if accepted != 0:
        fail(f"{label}: invalid_accepted_count must be 0 (got {accepted})")
    if rejected != invalid_runs:
        fail(
            f"{label}: invalid_rejected_count={rejected} must equal invalid_runs={invalid_runs}"
        )
    if ok_false + errors != rejected:
        fail(
            f"{label}: invalid_rejected_ok_false_count + invalid_rejected_error_count "
            f"({ok_false}+{errors}) must equal invalid_rejected_count={rejected}"
        )

    timing_groups = (
        (
            "warm_prove",
            ("warm_prove_ms_min", "warm_prove_ms_p50", "warm_prove_ms_p95", "warm_prove_ms_max"),
        ),
        (
            "warm_verify",
            (
                "warm_verify_ms_min",
                "warm_verify_ms_p50",
                "warm_verify_ms_p95",
                "warm_verify_ms_max",
            ),
        ),
        (
            "cold_prove",
            ("cold_prove_ms_min", "cold_prove_ms_p50", "cold_prove_ms_p95", "cold_prove_ms_max"),
        ),
        (
            "cold_verify",
            (
                "cold_verify_ms_min",
                "cold_verify_ms_p50",
                "cold_verify_ms_p95",
                "cold_verify_ms_max",
            ),
        ),
        (
            "cold_total",
            ("cold_total_ms_min", "cold_total_ms_p50", "cold_total_ms_p95", "cold_total_ms_max"),
        ),
        (
            "invalid_verify",
            (
                "invalid_verify_ms_min",
                "invalid_verify_ms_p50",
                "invalid_verify_ms_p95",
                "invalid_verify_ms_max",
            ),
        ),
    )
    for prefix, fields in timing_groups:
        check_timing_group(record, prefix, label, fields)

    # setup/keygen/prepare are individually nullable with reasons; check any
    # present numeric pairs and ordering.
    for prefix, null_keys in (
        ("setup_ms", ("setup_ms_p50", "setup_ms_p95")),
        ("keygen_ms", ("keygen_ms_p50", "keygen_ms_p95")),
    ):
        p50, p95 = null_keys
        if record.get(p50) is not None or record.get(p95) is not None:
            if record.get(p50) is None or record.get(p95) is None:
                fail(f"{label}: {p50} and {p95} must both be numeric or both be null")
            p50v = require_number(record, p50, label)
            p95v = require_number(record, p95, label)
            if p95v < p50v:
                fail(f"{label}: {prefix} p95 < p50 ({p95v} < {p50v})")
    prepare_numeric = [
        record.get("prepare_p50_ms"),
        record.get("prepare_p95_ms"),
        record.get("prepare_min_ms"),
        record.get("prepare_max_ms"),
    ]
    if any(value is not None for value in prepare_numeric):
        if any(value is None for value in prepare_numeric):
            fail(
                f"{label}: prepare_p50/p95/min/max_ms must all be numeric or all be null"
            )
        check_timing_group(
            record,
            "prepare",
            label,
            (
                "prepare_min_ms",
                "prepare_p50_ms",
                "prepare_p95_ms",
                "prepare_max_ms",
            ),
        )
        require_int(record, "prepare_runs", label, minimum=1)

    raw = record.get("raw_samples")
    if raw is not None:
        if not isinstance(raw, dict):
            fail(f"{label}: raw_samples must be an object when present")
        required_raw = (
            "warm_prove_ms",
            "warm_verify_ms",
            "cold_prepare_ms",
            "cold_prove_ms",
            "cold_verify_ms",
            "cold_total_ms",
            "invalid_verify_ms",
        )
        for key in required_raw:
            if key not in raw:
                fail(f"{label}: raw_samples missing required array {key!r}")
        check_raw_stats(
            label,
            raw["warm_prove_ms"],
            "warm_prove_ms",
            runs,
            (
                "warm_prove_ms_min",
                "warm_prove_ms_p50",
                "warm_prove_ms_p95",
                "warm_prove_ms_max",
            ),
            record,
        )
        check_raw_stats(
            label,
            raw["warm_verify_ms"],
            "warm_verify_ms",
            runs,
            (
                "warm_verify_ms_min",
                "warm_verify_ms_p50",
                "warm_verify_ms_p95",
                "warm_verify_ms_max",
            ),
            record,
        )
        check_raw_stats(
            label,
            raw["cold_prove_ms"],
            "cold_prove_ms",
            cold_runs,
            (
                "cold_prove_ms_min",
                "cold_prove_ms_p50",
                "cold_prove_ms_p95",
                "cold_prove_ms_max",
            ),
            record,
        )
        check_raw_stats(
            label,
            raw["cold_verify_ms"],
            "cold_verify_ms",
            cold_runs,
            (
                "cold_verify_ms_min",
                "cold_verify_ms_p50",
                "cold_verify_ms_p95",
                "cold_verify_ms_max",
            ),
            record,
        )
        check_raw_stats(
            label,
            raw["cold_total_ms"],
            "cold_total_ms",
            cold_runs,
            (
                "cold_total_ms_min",
                "cold_total_ms_p50",
                "cold_total_ms_p95",
                "cold_total_ms_max",
            ),
            record,
        )
        check_raw_stats(
            label,
            raw["invalid_verify_ms"],
            "invalid_verify_ms",
            invalid_runs,
            (
                "invalid_verify_ms_min",
                "invalid_verify_ms_p50",
                "invalid_verify_ms_p95",
                "invalid_verify_ms_max",
            ),
            record,
        )
        if prepare_numeric[0] is not None:
            prepare_runs = require_int(record, "prepare_runs", label, minimum=1)
            check_raw_stats(
                label,
                raw["cold_prepare_ms"],
                "cold_prepare_ms",
                prepare_runs,
                (
                    "prepare_min_ms",
                    "prepare_p50_ms",
                    "prepare_p95_ms",
                    "prepare_max_ms",
                ),
                record,
            )
        else:
            # Even when prepare summary is N/A, raw cold_prepare must be a
            # valid finite non-negative array matching the cold sample count.
            raw_prepare = raw["cold_prepare_ms"]
            if not isinstance(raw_prepare, list) or len(raw_prepare) != cold_runs:
                fail(
                    f"{label}: raw_samples.cold_prepare_ms must have length cold_runs={cold_runs}"
                )
            for index, value in enumerate(raw_prepare):
                if (
                    not isinstance(value, (int, float))
                    or isinstance(value, bool)
                    or not math.isfinite(value)
                    or value < 0
                ):
                    fail(
                        f"{label}: raw_samples.cold_prepare_ms[{index}] invalid timing {value!r}"
                    )
        if "setup_ms" in raw:
            raw_setup = raw["setup_ms"]
            if not isinstance(raw_setup, list) or len(raw_setup) == 0:
                fail(f"{label}: raw_samples.setup_ms must be a nonempty array")
            if record.get("backend") != IPA_BACKEND and len(raw_setup) != cold_runs:
                fail(
                    f"{label}: raw_samples.setup_ms must have length cold_runs={cold_runs} "
                    f"(got {len(raw_setup)})"
                )
            setup_values = []
            for index, value in enumerate(raw_setup):
                if (
                    not isinstance(value, (int, float))
                    or isinstance(value, bool)
                    or not math.isfinite(value)
                    or value < 0
                ):
                    fail(
                        f"{label}: raw_samples.setup_ms[{index}] invalid timing {value!r}"
                    )
                setup_values.append(float(value))
            if record.get("setup_ms_p50") is not None or record.get("setup_ms_p95") is not None:
                if record.get("setup_ms_p50") is None or record.get("setup_ms_p95") is None:
                    fail(f"{label}: setup_ms_p50 and setup_ms_p95 must both be numeric or both be null")
                sorted_setup = sorted(setup_values)
                expected_setup = {
                    "setup_ms_p50": recover_percentile(sorted_setup, 50),
                    "setup_ms_p95": recover_percentile(sorted_setup, 95),
                }
                if "setup_ms_min" in record:
                    expected_setup["setup_ms_min"] = sorted_setup[0]
                if "setup_ms_max" in record:
                    expected_setup["setup_ms_max"] = sorted_setup[-1]
                for field, recomputed in expected_setup.items():
                    actual = require_number(record, field, label)
                    if abs(actual - recomputed) > TIMING_TOLERANCE_MS:
                        fail(
                            f"{label}: {field}={actual} does not match recomputed "
                            f"raw-sample value {recomputed} (tolerance {TIMING_TOLERANCE_MS} ms)"
                        )


def check_security(record: dict, label: str) -> None:
    bits = require_int(record, "security_target_bits", label, minimum=1)
    require_str(record, "security_target_kind", label)
    model = require_str(record, "security_model", label)
    params = require_str(record, "security_parameters", label)
    if require_bool(record, "post_quantum", label):
        fail(f"{label}: post_quantum must be false (this profile is not PQ-safe)")
    if require_bool(record, "ai_safe", label):
        fail(f"{label}: ai_safe must be false (this profile is not AI-safe)")
    require_bool(record, "full_zk", label)
    audit = require_str(record, "audit_status", label)
    if "classical" not in model.lower():
        fail(f"{label}: security_model must state classical assumption (got {model!r})")
    if not any(word in model.lower() for word in ("not post-quantum", "not pq", "not ai-safe")):
        fail(f"{label}: security_model must state not post-quantum / not AI-safe")
    if "not verified" not in model.lower() and "not a verified" not in model.lower():
        if "not verified" not in params.lower() and "not a verified" not in params.lower():
            fail(
                f"{label}: security model/parameters must not claim a verified bit guarantee"
            )
    if "unaudited" not in model.lower() and "unaudited" not in audit.lower():
        fail(f"{label}: security_model/audit_status must state experimental/unaudited")
    return bits


def check_sizes_and_peak(record: dict, label: str, backend: str) -> None:
    if record.get("size_units") != "bytes":
        fail(f"{label}: size_units must be 'bytes' (got {record.get('size_units')!r})")
    proof = require_int(record, "proof_bytes", label, minimum=1)
    proof_min = require_int(record, "proof_bytes_min", label, minimum=1)
    proof_max = require_int(record, "proof_bytes_max", label, minimum=1)
    if not (proof_min <= proof <= proof_max):
        fail(
            f"{label}: proof_bytes={proof} must be between proof_bytes_min={proof_min} "
            f"and proof_bytes_max={proof_max}"
        )
    if backend == IPA_BACKEND and not (proof_min == proof == proof_max):
        fail(f"{label}: IPA proof_bytes must be fixed (min==value==max)")
    require_int(record, "instances_bytes", label, minimum=1)
    require_int(record, "witness_bytes", label, minimum=1)

    for field in (
        "params_artifact_bytes",
        "vk_artifact_bytes",
        "pk_artifact_bytes",
        "srs_artifact_bytes",
    ):
        if record.get(field) is not None:
            require_int(record, field, label, minimum=1)

    target = record.get("target")
    wasm = record.get("wasm_bytes")
    if target == "wasi":
        if not is_int(wasm) or wasm <= 0:
            fail(f"{label}: wasi record requires positive integer wasm_bytes (got {wasm!r})")
    else:
        if wasm is not None:
            fail(f"{label}: native record wasm_bytes must be null (got {wasm!r})")
    bare = record.get("bare_wasm_bytes")
    if bare is not None:
        require_int(record, "bare_wasm_bytes", label, minimum=1)

    peak = record.get("peak_memory_kib")
    if not is_int(peak) or peak <= 0:
        fail(f"{label}: peak_memory_kib must be a positive integer (got {peak!r})")
    if record.get("peak_memory_units") != "KiB":
        fail(
            f"{label}: peak_memory_units must be 'KiB' (got {record.get('peak_memory_units')!r})"
        )
    source = record.get("peak_memory_source")
    if not isinstance(source, str) or "wait4" not in source.lower() or "child" not in source.lower():
        fail(
            f"{label}: peak_memory_source must identify wait4 child rusage "
            f"(got {source!r})"
        )
    scope_kind = record.get("peak_memory_scope_kind")
    scope = record.get("peak_memory_scope")
    if target == "native":
        if scope_kind != "native-child-process":
            fail(
                f"{label}: Native peak_memory_scope_kind must be native-child-process "
                f"(got {scope_kind!r})"
            )
        if not isinstance(scope, str) or "native" not in scope.lower():
            fail(f"{label}: Native peak_memory_scope must identify Native child process")
    elif target == "wasi":
        if scope_kind != "wasmer-host-process":
            fail(
                f"{label}: WASI peak_memory_scope_kind must be wasmer-host-process "
                f"(got {scope_kind!r})"
            )
        if not isinstance(scope, str) or "wasmer" not in scope.lower():
            fail(f"{label}: WASI peak_memory_scope must identify Wasmer host process")
    if record.get("wasi_linear_memory_bytes") is not None:
        require_int(record, "wasi_linear_memory_bytes", label, minimum=0)
    if not isinstance(record.get("peak_memory_shared_across_circuits"), bool):
        fail(f"{label}: peak_memory_shared_across_circuits must be a boolean")


def check_common(record: dict, index: int) -> tuple[str, str, str]:
    line_label = f"record {index}"

    if record.get("schema_version") != SCHEMA:
        fail(
            f"{line_label}: wrong schema_version {record.get('schema_version')!r} "
            f"(expected {SCHEMA!r})"
        )
    for field in REQUIRED_FIELDS:
        require_present(record, field, line_label)

    backend = require_str(record, "backend", line_label)
    statement = canonical_statement(record, line_label)
    record["statements_canonical"] = statement
    target = require_str(record, "target", line_label)
    label = f"{line_label} ({backend}/{target}/{statement})"

    reasons = record.get("na_reasons")
    if not isinstance(reasons, dict):
        fail(f"{label}: na_reasons must be an object")
    for key, reason in reasons.items():
        if not isinstance(key, str) or not isinstance(reason, str) or not reason.strip():
            fail(f"{label}: na_reasons[{key!r}] must be a nonempty reason string")
        if key not in record:
            fail(f"{label}: na_reasons refers to unknown field {key!r}")
        if record.get(key) is not None:
            fail(
                f"{label}: na_reasons supplies a reason for non-null field {key!r} "
                f"(value {record.get(key)!r})"
            )
    for field in NULLABLE_FIELDS:
        if record.get(field) is None:
            require_reason_when_null(record, field, reasons, label)
        elif field in reasons:
            fail(f"{label}: na_reasons[{field!r}] exists but field is not null")

    for field in REQUIRED_FIELDS:
        if field in NULLABLE_FIELDS or field == "na_reasons":
            continue
        if record.get(field) is None:
            fail(f"{label}: required field {field!r} must not be null")

    check_identity(record, label)
    check_nested_metadata(record, label)
    bits = check_security(record, label)
    check_timings_and_counts(record, label)
    check_sizes_and_peak(record, label, backend)

    # row / domain / instance consistency
    k = require_int(record, "k", label, minimum=1)
    rows = require_int(record, "rows", label, minimum=1)
    domain_rows = require_int(record, "domain_rows", label, minimum=1)
    if domain_rows != (1 << k):
        fail(f"{label}: domain_rows={domain_rows} must equal 1 << k ({1 << k})")
    cols = record.get("instance_columns")
    if not isinstance(cols, list) or not cols or not all(is_int(c) and c > 0 for c in cols):
        fail(f"{label}: instance_columns must be a nonempty array of positive integers")
    public_values = require_int(record, "public_values", label, minimum=1)
    if public_values != sum(cols):
        fail(
            f"{label}: public_values={public_values} must equal sum(instance_columns)={sum(cols)}"
        )
    if record.get("rows") is None or rows <= 0:
        fail(f"{label}: rows must be positive")

    # Wildcard N/A checks required by the schema.
    if backend == IPA_BACKEND:
        if bits != 128:
            fail(f"{label}: IPA security_target_bits must be 128 (classical design target)")
        if not (record.get("setup_ms_p50") is None and record.get("setup_ms_p95") is None):
            fail(f"{label}: IPA setup_ms_p50/p95 must be null with reasons (combined in prepare)")
        if not (record.get("keygen_ms_p50") is None and record.get("keygen_ms_p95") is None):
            fail(f"{label}: IPA keygen_ms_p50/p95 must be null with reasons (combined in prepare)")
        if record.get("prepare_p50_ms") is None or record.get("prepare_p95_ms") is None:
            fail(f"{label}: IPA prepare_p50_ms/p95_ms must be numeric")
        if record.get("prepare_runs") is None or record["prepare_runs"] < MIN_RUNS:
            fail(f"{label}: IPA prepare_runs must be >= {MIN_RUNS}")
        if record.get("descriptor_digest") is not None:
            fail(f"{label}: IPA descriptor_digest must be null with reason")
        if record.get("air_id") is not None or record.get("air_revision") is not None:
            fail(f"{label}: IPA air_id/air_revision must be null with reasons")
        if record.get("constraint_count") is not None:
            fail(f"{label}: IPA constraint_count must be null with reason (not exposed)")
        for field in ("vk_artifact_bytes", "pk_artifact_bytes", "srs_artifact_bytes"):
            if record.get(field) is not None:
                fail(f"{label}: IPA {field} must be null with reason")
        if record.get("bare_wasm_bytes") is not None:
            fail(f"{label}: IPA bare_wasm_bytes must be null with reason")
        if record.get("params_artifact_bytes") is None:
            fail(f"{label}: IPA params_artifact_bytes must be measured (non-null)")
        if not is_int(record.get("circuit_id")) or not is_int(record.get("circuit_version")):
            fail(f"{label}: IPA requires integer circuit_id and circuit_version")
        for field in ("circuit_digest", "vk_digest", "params_digest", "pk_digest"):
            if record.get(field) is None:
                fail(f"{label}: IPA {field} must be non-null 64-hex")
            require_hex64(record, field, label)
    else:
        # FRI: descriptor_digest is the pinned AIR identity; transparent FRI
        # has no SRS/PK/VK/params/keygen/prepare artifacts.
        spec = FRI_STATEMENT_SPECS[statement]
        if bits != 128:
            fail(f"{label}: FRI security_target_bits must be 128 (classical design target)")
        if record.get("descriptor_digest") is None:
            fail(f"{label}: FRI descriptor_digest must be non-null 64-hex")
        require_hex64(record, "descriptor_digest", label)
        if record.get("descriptor_digest") != spec["descriptor_digest"]:
            fail(
                f"{label}: FRI descriptor_digest mismatch against pinned review "
                f"(got {record.get('descriptor_digest')!r})"
            )
        if not is_int(record.get("air_id")) or record.get("air_id") != spec["air_id"]:
            fail(
                f"{label}: FRI air_id must be {spec['air_id']} (got {record.get('air_id')!r})"
            )
        if not is_int(record.get("air_revision")) or (
            record.get("air_revision") != spec["air_revision"]
        ):
            fail(
                f"{label}: FRI air_revision must be {spec['air_revision']} "
                f"(got {record.get('air_revision')!r})"
            )
        if record.get("circuit_or_air_id") != spec["circuit_or_air_id"]:
            fail(
                f"{label}: FRI circuit_or_air_id must be {spec['circuit_or_air_id']!r} "
                f"(got {record.get('circuit_or_air_id')!r})"
            )
        for field in (
            "circuit_id",
            "circuit_version",
            "circuit_digest",
            "vk_digest",
            "params_digest",
            "pk_digest",
            "constraint_count",
        ):
            if record.get(field) is not None:
                fail(f"{label}: FRI {field} must be null with reason")
        for field in (
            "params_artifact_bytes",
            "vk_artifact_bytes",
            "pk_artifact_bytes",
            "srs_artifact_bytes",
            "bare_wasm_bytes",
        ):
            if record.get(field) is not None:
                fail(f"{label}: FRI {field} must be null with reason")
        for field in (
            "prepare_p50_ms",
            "prepare_p95_ms",
            "prepare_min_ms",
            "prepare_max_ms",
            "prepare_runs",
            "keygen_ms_p50",
            "keygen_ms_p95",
        ):
            if record.get(field) is not None:
                fail(f"{label}: FRI {field} must be null with reason")
        if record.get("setup_ms_p50") is None or record.get("setup_ms_p95") is None:
            fail(f"{label}: FRI setup_ms_p50/p95 must be numeric descriptor setup timings")
        setup_p50 = require_number(record, "setup_ms_p50", label)
        setup_p95 = require_number(record, "setup_ms_p95", label)
        if setup_p95 < setup_p50:
            fail(f"{label}: FRI setup_ms p95 < p50 ({setup_p95} < {setup_p50})")
        if not require_bool(record, "full_zk", label):
            fail(f"{label}: FRI full_zk must be true for the HidingFRI profile")
        for field, expected, low, high in (
            ("descriptor_bytes", spec["descriptor_bytes"], 1, None),
            ("descriptor_digest_bytes", 32, 32, 32),
            ("rows", spec["rows"], 1, None),
            ("k", spec["k"], 1, None),
            ("domain_rows", spec["domain_rows"], 1, None),
            ("trace_width", spec["trace_width"], 1, None),
            ("max_constraint_degree", spec["max_constraint_degree"], 1, None),
            ("constraint_count_bound", spec["constraint_count_bound"], 1, None),
            ("quotient_chunks", spec["quotient_chunks"], 1, None),
            ("public_values", spec["public_values"], 1, None),
            ("witness_bytes", spec["witness_bytes"], 1, None),
            ("expected_public_bytes", spec["expected_public_bytes"], 1, None),
            ("instances_bytes", spec["expected_public_bytes"], 1, None),
        ):
            value = require_int(record, field, label, minimum=low, maximum=high)
            if value != expected:
                fail(f"{label}: FRI {field} must be {expected} (got {value})")
        if record.get("public_schema") != spec["public_schema"]:
            fail(
                f"{label}: FRI public_schema must be {spec['public_schema']!r} "
                f"(got {record.get('public_schema')!r})"
            )
        if record.get("witness_schema") != spec["witness_schema"]:
            fail(
                f"{label}: FRI witness_schema must be {spec['witness_schema']!r} "
                f"(got {record.get('witness_schema')!r})"
            )
        params = record.get("security_parameters", "")
        if not isinstance(params, str):
            fail(f"{label}: FRI security_parameters must be a string")
        for token in (
            "HidingFRI",
            "log_blowup=5",
            "num_queries=48",
            "127 bits",
            "not a verified guarantee",
        ):
            if token not in params:
                fail(f"{label}: FRI security_parameters missing required token {token!r}")
        if record.get("invalid_proof_rejection_mode") is None:
            fail(f"{label}: invalid_proof_rejection_mode missing")
        raw = record.get("raw_samples")
        if not isinstance(raw, dict) or "setup_ms" not in raw:
            fail(f"{label}: FRI requires raw_samples with a setup_ms array")

    return backend, statement, target


def safe_repo_path(repo_root: Path, relative: str, label: str) -> Path:
    if not isinstance(relative, str) or not relative:
        fail(f"{label}: invalid repository path {relative!r}")
    p = Path(relative)
    if p.is_absolute() or ".." in p.parts:
        fail(f"{label}: path must be repository-relative without '..': {relative!r}")
    resolved = (repo_root / p).resolve()
    try:
        resolved.relative_to(repo_root.resolve())
    except ValueError:
        fail(f"{label}: path escapes repository root: {relative!r}")
    return resolved


def sha256_file(path: Path, label: str) -> str:
    try:
        data = path.read_bytes()
    except OSError as error:
        fail(f"{label}: cannot read {path}: {error}")
    return hashlib.sha256(data).hexdigest()


def check_repo_identity(repo_root: Path, records: list[dict], groups: dict[str, list[dict]]) -> None:
    HEAD = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    if HEAD.returncode != 0:
        fail(f"git rev-parse HEAD failed: {HEAD.stderr.strip()}")
    head_sha = HEAD.stdout.strip()
    if re.fullmatch(r"[0-9a-f]{40}", head_sha) is None:
        fail(f"unexpected git HEAD output: {head_sha!r}")

    core_lock_path = repo_root / "rustcrypto-ffi" / "Cargo.lock"
    core_lock_sha = sha256_file(core_lock_path, "core Cargo.lock")

    ipa_manifest_path = repo_root / IPA_FIXTURE_MANIFEST_PATH
    try:
        ipa_manifest_bytes = ipa_manifest_path.read_bytes()
        ipa_manifest = json.loads(ipa_manifest_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"IPA fixture manifest invalid/missing: {error}")
    ipa_manifest_sha = hashlib.sha256(ipa_manifest_bytes).hexdigest()
    if ipa_manifest.get("revision") != "plonk-bn254-migration-pasta-ipa-fixtures-v1":
        fail("checked-in IPA fixture manifest revision mismatch")

    for backend, group in groups.items():
        is_ipa = backend == IPA_BACKEND
        for record in group:
            label = f"{backend}/{record.get('target')}/{record.get('statement')}"
            if record.get("commit") != head_sha:
                fail(
                    f"{label}: commit {record.get('commit')!r} does not match current git HEAD "
                    f"{head_sha!r}"
                )
            if record.get("cargo_lock_sha256") != core_lock_sha:
                fail(
                    f"{label}: cargo_lock_sha256 does not match actual "
                    f"rustcrypto-ffi/Cargo.lock sha256 {core_lock_sha}"
                )
            cargo_locks = record.get("cargo_lock_files")
            if not isinstance(cargo_locks, dict):
                fail(f"{label}: cargo_lock_files must be an object")
            for relative, recorded_sha in cargo_locks.items():
                path = safe_repo_path(repo_root, relative, label)
                if not path.is_file():
                    fail(f"{label}: cargo_lock_files path missing: {relative}")
                actual_sha = sha256_file(path, label)
                if actual_sha != recorded_sha:
                    fail(
                        f"{label}: cargo_lock_files[{relative!r}] sha mismatch: "
                        f"{recorded_sha} != actual {actual_sha}"
                    )

            manifest_path = safe_repo_path(
                repo_root, record["fixture_manifest_path"], label
            )
            if not manifest_path.is_file():
                fail(f"{label}: fixture manifest missing: {record['fixture_manifest_path']}")
            actual_manifest_sha = sha256_file(manifest_path, label)
            if record.get("fixture_manifest_sha256") != actual_manifest_sha:
                fail(
                    f"{label}: fixture_manifest_sha256 mismatch: "
                    f"{record.get('fixture_manifest_sha256')} != actual {actual_manifest_sha}"
                )
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                fail(f"{label}: fixture manifest invalid JSON: {error}")
            if not isinstance(manifest, dict):
                fail(f"{label}: fixture manifest must be a JSON object")
            if isinstance(manifest.get("revision"), str):
                if record.get("fixture_revision") != manifest["revision"]:
                    fail(
                        f"{label}: fixture_revision {record.get('fixture_revision')!r} != "
                        f"manifest revision {manifest['revision']!r}"
                    )

            if is_ipa:
                statement = record["statements_canonical"]
                spec = IPA_STATEMENT_SPECS[statement]
                if record.get("fixture_manifest_path") != IPA_FIXTURE_MANIFEST_PATH:
                    fail(
                        f"{label}: IPA fixture_manifest_path must be "
                        f"{IPA_FIXTURE_MANIFEST_PATH!r}"
                    )
                if record.get("fixture_manifest_sha256") != ipa_manifest_sha:
                    fail(f"{label}: IPA fixture_manifest_sha256 mismatch")
                if record.get("fixture_revision") != ipa_manifest["revision"]:
                    fail(f"{label}: IPA fixture_revision mismatch")
                if record.get("revision") != ipa_manifest["revision"]:
                    fail(f"{label}: IPA revision mismatch")
                circuits = ipa_manifest.get("circuits")
                if not isinstance(circuits, dict):
                    fail("IPA fixture manifest circuits missing")
                entry = circuits.get(spec["manifest_circuit"])
                if not isinstance(entry, dict):
                    fail(f"{label}: IPA fixture manifest missing circuit {spec['manifest_circuit']}")
                if record.get("circuit_or_air_id") != spec["circuit_or_air_id"]:
                    fail(f"{label}: circuit_or_air_id mismatch")
                if record.get("circuit_id") != entry.get("circuit_id") or record.get(
                    "circuit_id"
                ) != spec["circuit_id"]:
                    fail(f"{label}: circuit_id mismatch")
                if record.get("circuit_version") != entry.get("circuit_version") or record.get(
                    "circuit_version"
                ) != spec["circuit_version"]:
                    fail(f"{label}: circuit_version mismatch")
                if record.get("k") != entry.get("fixture_k") or record.get("k") != spec["k"]:
                    fail(f"{label}: k mismatch")
                if record.get("rows") != spec["rows"]:
                    fail(f"{label}: rows mismatch")
                if record.get("domain_rows") != (1 << spec["k"]):
                    fail(f"{label}: domain_rows mismatch")
                if record.get("instance_columns") != entry.get("instance_columns"):
                    fail(f"{label}: instance_columns mismatch")
                if record.get("public_values") != entry.get("public_values"):
                    fail(f"{label}: public_values mismatch")
                if record.get("witness_bytes") != entry.get("witness_len"):
                    fail(f"{label}: witness_bytes mismatch")
                if record.get("circuit_digest") != entry.get("circuit_digest"):
                    fail(f"{label}: circuit_digest mismatch against fixture manifest")
                if record.get("vk_digest") != entry.get("vk_digest", {}).get("hex"):
                    fail(f"{label}: vk_digest mismatch against fixture manifest")
                if record.get("params_digest") != entry.get("params_digest", {}).get("hex"):
                    fail(f"{label}: params_digest mismatch against fixture manifest")
                if record.get("instances_bytes") != entry.get("instances", {}).get("bytes"):
                    fail(f"{label}: instances_bytes mismatch against fixture manifest")
                if record.get("proof_bytes") != entry.get("proof", {}).get("bytes"):
                    fail(f"{label}: proof_bytes mismatch against fixture manifest")
                descriptions = ipa_manifest.get("statement_descriptions", {})
                if record.get("statement_description") != descriptions.get(
                    spec["manifest_statement"]
                ):
                    fail(f"{label}: statement_description mismatch against fixture manifest")
                if record.get("constraints") != entry.get("gate_constraints"):
                    fail(f"{label}: constraints mismatch against fixture manifest")
            else:
                if not is_int(record.get("k")) or record["k"] < 1:
                    fail(f"{label}: FRI k must be a positive integer")
                statement = record["statements_canonical"]
                spec = FRI_STATEMENT_SPECS[statement]
                if record.get("fixture_manifest_path") != FRI_FIXTURE_MANIFEST_PATH:
                    fail(
                        f"{label}: FRI fixture_manifest_path must be "
                        f"{FRI_FIXTURE_MANIFEST_PATH!r}"
                    )
                if actual_manifest_sha != FRI_FIXTURE_MANIFEST_SHA256:
                    fail(f"{label}: checked-in FRI fixture manifest sha256 mismatch")
                if record.get("fixture_manifest_sha256") != FRI_FIXTURE_MANIFEST_SHA256:
                    fail(f"{label}: FRI fixture_manifest_sha256 mismatch against pinned manifest")
                if manifest.get("revision") != FRI_FIXTURE_REVISION:
                    fail(f"{label}: checked-in FRI fixture manifest revision mismatch")
                if record.get("fixture_revision") != FRI_FIXTURE_REVISION:
                    fail(f"{label}: FRI fixture_revision mismatch")
                if record.get("revision") != FRI_FIXTURE_REVISION:
                    fail(f"{label}: FRI revision mismatch")
                if manifest.get("air_revision") != 1:
                    fail(f"{label}: checked-in FRI fixture air_revision mismatch")
                entries = manifest.get("entries")
                if not isinstance(entries, dict):
                    fail(f"{label}: FRI fixture manifest entries missing")
                entry = entries.get(spec["manifest_entry"])
                if not isinstance(entry, dict):
                    fail(
                        f"{label}: FRI fixture manifest missing entry "
                        f"{spec['manifest_entry']!r}"
                    )
                if entry.get("air_id") != spec["air_id"] or entry.get(
                    "air_revision"
                ) != spec["air_revision"]:
                    fail(f"{label}: FRI fixture manifest AIR identity mismatch")
                if record.get("air_id") != entry.get("air_id") or record.get(
                    "air_revision"
                ) != entry.get("air_revision"):
                    fail(f"{label}: FRI AIR id/revision mismatch against manifest")
                if record.get("public_values") != entry.get("public_values"):
                    fail(f"{label}: FRI public_values mismatch against manifest")
                if record.get("witness_bytes") != entry.get("witness_bytes"):
                    fail(f"{label}: FRI witness_bytes mismatch against manifest")
                if record.get("public_schema") != ",".join(entry.get("public_schema", [])):
                    fail(f"{label}: FRI public_schema mismatch against manifest")
                if record.get("witness_schema") != ",".join(entry.get("witness_schema", [])):
                    fail(f"{label}: FRI witness_schema mismatch against manifest")
                if record.get("statement_description") != entry.get("statement"):
                    fail(f"{label}: FRI statement_description mismatch against manifest")
                descriptor_meta = entry.get("descriptor")
                digest_meta = entry.get("descriptor_digest")
                public_meta = entry.get("public")
                proof_meta = entry.get("proof")
                if not all(
                    isinstance(item, dict)
                    for item in (descriptor_meta, digest_meta, public_meta, proof_meta)
                ):
                    fail(f"{label}: FRI fixture manifest artifact metadata missing")
                if descriptor_meta.get("bytes") != spec["descriptor_bytes"]:
                    fail(f"{label}: FRI manifest descriptor bytes mismatch")
                if descriptor_meta.get("sha256") != spec["descriptor_digest"]:
                    fail(f"{label}: FRI manifest descriptor sha mismatch")
                if digest_meta.get("hex") != spec["descriptor_digest"]:
                    fail(f"{label}: FRI manifest descriptor_digest hex mismatch")
                if digest_meta.get("bytes") != 65:
                    fail(f"{label}: FRI manifest descriptor_digest bytes mismatch")
                if public_meta.get("bytes") != spec["expected_public_bytes"]:
                    fail(f"{label}: FRI manifest public bytes mismatch")
                if record.get("descriptor_digest") != descriptor_meta.get("sha256"):
                    fail(f"{label}: FRI descriptor_digest mismatch against manifest")
                if record.get("descriptor_bytes") != descriptor_meta.get("bytes"):
                    fail(f"{label}: FRI descriptor_bytes mismatch against manifest")
                if record.get("instances_bytes") != public_meta.get("bytes"):
                    fail(f"{label}: FRI instances_bytes mismatch against manifest")
                if record.get("expected_public_bytes") != public_meta.get("bytes"):
                    fail(f"{label}: FRI expected_public_bytes mismatch against manifest")
                if record.get("proof_bytes_max", 0) > 0 and proof_meta.get("bytes", 0) <= 0:
                    fail(f"{label}: FRI fixture proof metadata invalid")
                fri_root = manifest_path.parent
                fixture_data = {}
                for key, meta in (
                    ("descriptor", descriptor_meta),
                    ("descriptor_digest", digest_meta),
                    ("public", public_meta),
                    ("proof", proof_meta),
                ):
                    filename = meta.get("file")
                    if not isinstance(filename, str) or not filename:
                        fail(f"{label}: FRI fixture {key} file missing")
                    relative = str(
                        Path(FRI_FIXTURE_MANIFEST_PATH).parent / filename
                    )
                    artifact_path = safe_repo_path(repo_root, relative, label)
                    if not artifact_path.is_file():
                        fail(f"{label}: FRI fixture {key} file missing: {relative}")
                    data = artifact_path.read_bytes()
                    if len(data) != meta.get("bytes"):
                        fail(f"{label}: FRI fixture {key} byte length mismatch")
                    if hashlib.sha256(data).hexdigest() != meta.get("sha256"):
                        fail(f"{label}: FRI fixture {key} sha256 mismatch")
                    fixture_data[key] = data
                descriptor_bytes = fixture_data["descriptor"]
                if hashlib.sha256(descriptor_bytes).hexdigest() != spec["descriptor_digest"]:
                    fail(f"{label}: FRI fixture descriptor does not match reviewed pin")
                if fixture_data["descriptor_digest"].decode("ascii") != (
                    spec["descriptor_digest"] + "\n"
                ):
                    fail(f"{label}: FRI fixture descriptor digest text mismatch")
                if len(fixture_data["public"]) != spec["expected_public_bytes"]:
                    fail(f"{label}: FRI fixture public byte length mismatch")
                expected_descriptor_digests = {
                    "descriptor_source_digest": descriptor_bytes[24:56].hex(),
                    "descriptor_layout_digest": descriptor_bytes[56:88].hex(),
                    "descriptor_dependency_digest": descriptor_bytes[88:120].hex(),
                    "descriptor_context_digest": descriptor_bytes[120:152].hex(),
                }
                for field, expected_value in expected_descriptor_digests.items():
                    if field in record and record.get(field) != expected_value:
                        fail(f"{label}: FRI {field} mismatch against descriptor bytes")
                cargo_locks = record.get("cargo_lock_files")
                if not isinstance(cargo_locks, dict):
                    fail(f"{label}: cargo_lock_files must be an object")
                plonky3_lock_rel = "examples/plonky3-external-air/Cargo.lock"
                if cargo_locks.get(plonky3_lock_rel) != record.get(
                    "example_cargo_lock_sha256"
                ):
                    fail(
                        f"{label}: FRI cargo_lock_files must map {plonky3_lock_rel!r} "
                        f"to example_cargo_lock_sha256"
                    )


def check_coverage(
    records: list[dict],
    groups: dict[str, list[dict]],
    args: argparse.Namespace,
) -> None:
    expected_total = args.expected_records
    if expected_total is None:
        expected_total = 12 if args.complete_12 else 6
    if expected_total not in (6, 12):
        fail(f"--expected-records must be 6 or 12 (got {expected_total})")
    if len(records) != expected_total:
        fail(
            f"expected {expected_total} records, found {len(records)} "
            f"(incomplete/excess coverage is rejected)"
        )

    # duplicate detection and per-record unique key coverage
    seen_keys = set()
    for record in records:
        key = (record["backend"], record["target"], record["statements_canonical"])
        if key in seen_keys:
            fail(f"duplicate (backend,target,statement) record: {key}")
        seen_keys.add(key)

    backend_names = sorted(groups)
    if expected_total == 6:
        if len(backend_names) != 1:
            fail(
                f"expected exactly 1 backend group for 6 records, found {backend_names}"
            )
        backend = backend_names[0]
        if args.backend is not None and backend != args.backend:
            fail(
                f"--backend {args.backend!r} does not match file backend {backend!r}"
            )
        if args.require_fri and backend == IPA_BACKEND:
            fail("--require-fri was requested but the file contains only IPA records")
        if args.fri_backend is not None and backend != IPA_BACKEND and backend != args.fri_backend:
            fail(
                f"--fri-backend {args.fri_backend!r} does not match file backend {backend!r}"
            )
        expected_groups = {backend: 6}
    else:
        if len(backend_names) != 2:
            fail(
                f"expected exactly 2 backend groups (IPA + FRI) for 12 records, "
                f"found {backend_names}"
            )
        if IPA_BACKEND not in backend_names:
            fail(f"12-record coverage must include IPA backend {IPA_BACKEND!r}")
        fri_backends = [b for b in backend_names if b != IPA_BACKEND]
        if len(fri_backends) != 1:
            fail(f"expected exactly one non-IPA FRI backend, found {backend_names}")
        fri_backend = fri_backends[0]
        if args.fri_backend is not None and fri_backend != args.fri_backend:
            fail(
                f"--fri-backend {args.fri_backend!r} does not match file FRI backend "
                f"{fri_backend!r}"
            )
        if args.backend is not None and args.backend not in backend_names:
            fail(
                f"--backend {args.backend!r} is not present in file backends {backend_names}"
            )
        expected_groups = {IPA_BACKEND: 6, fri_backend: 6}

    for backend, expected_count in expected_groups.items():
        group = groups.get(backend, [])
        if len(group) != expected_count:
            fail(
                f"backend {backend!r}: expected {expected_count} records, found {len(group)}"
            )
        pairs = {(r["target"], r["statements_canonical"]) for r in group}
        expected_pairs = {
            (target, statement)
            for target in EXPECTED_TARGETS
            for statement in EXPECTED_STATEMENTS
        }
        if pairs != expected_pairs:
            missing = sorted(expected_pairs - pairs)
            extra = sorted(pairs - expected_pairs)
            fail(
                f"backend {backend!r}: coverage mismatch; missing={missing}, extra={extra}"
            )
        # Within a backend run, provenance/toolchain/settings must agree across
        # all 6 records.
        for field in GROUP_PROVENANCE_FIELDS:
            values = {json.dumps(r.get(field), sort_keys=True) for r in group}
            if len(values) != 1:
                fail(
                    f"backend {backend!r}: provenance field {field!r} differs across "
                    f"records in one benchmark group"
                )
        # Native/WASI parity for identity/security fields per statement.
        for statement in EXPECTED_STATEMENTS:
            pair = {r["target"]: r for r in group if r["statements_canonical"] == statement}
            if set(pair) != set(EXPECTED_TARGETS):
                fail(f"backend {backend!r}/{statement}: missing Native/WASI pair")
            left = pair["native"]
            right = pair["wasi"]
            for field in PAIR_PARITY_FIELDS:
                if left.get(field) != right.get(field):
                    fail(
                        f"backend {backend!r}/{statement}: Native/WASI mismatch for "
                        f"{field!r}: {left.get(field)!r} != {right.get(field)!r}"
                    )
            # For fixed-size IPA proofs, target proof size must match too.
            # FRI proofs are variable length because fresh hiding randomness
            # changes encoded proof sizes, so FRI proof size parity is excluded.
            if backend == IPA_BACKEND:
                for field in ("proof_bytes", "proof_bytes_min", "proof_bytes_max"):
                    if left.get(field) != right.get(field):
                        fail(
                            f"backend {backend!r}/{statement}: IPA {field} target mismatch"
                        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate plonk-bn254-migration-bench-v2 JSONL schema, values, "
            "identity, and 3x2 / complete-12 coverage (fail closed)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("jsonl", type=Path, help="JSONL file to validate")
    parser.add_argument("--backend", default=None, help="expected/selected backend name")
    parser.add_argument(
        "--expected-records",
        type=int,
        default=None,
        help="expected total record count: 6 (one backend) or 12 (IPA + FRI)",
    )
    parser.add_argument(
        "--require-fri",
        action="store_true",
        help="require a non-IPA (FRI) backend group",
    )
    parser.add_argument(
        "--expect-fri",
        dest="require_fri",
        action="store_true",
        help="alias for --require-fri",
    )
    parser.add_argument(
        "--complete-12",
        action="store_true",
        help="validate combined IPA+FRI 12-record coverage (expected 12 + FRI)",
    )
    parser.add_argument(
        "--fri-backend",
        default=None,
        help="optional pinned name of the non-IPA FRI backend",
    )
    parser.add_argument(
        "--no-check-repo",
        action="store_true",
        help="skip repository manifest/lock/git cross-checks (structural only)",
    )
    parser.add_argument("--quiet", action="store_true", help="suppress PASS summary")
    args = parser.parse_args(argv)

    try:
        if args.complete_12:
            if args.expected_records is not None and args.expected_records != 12:
                fail("--complete-12 conflicts with --expected-records other than 12")
            args.expected_records = 12
            args.require_fri = True
        if args.expected_records is not None and args.expected_records not in (6, 12):
            fail(f"--expected-records must be 6 or 12 (got {args.expected_records})")
        if args.complete_12:
            args.expected_records = 12

        records = load_jsonl(args.jsonl)
        groups: dict[str, list[dict]] = {}
        for index, record in enumerate(records, start=1):
            backend, _statement, _target = check_common(record, index)
            groups.setdefault(backend, []).append(record)

        check_coverage(records, groups, args)
        if not args.no_check_repo:
            repo_root = Path(__file__).resolve().parent.parent
            check_repo_identity(repo_root, records, groups)
    except ValidationError as error:
        print(f"validate_plonk_bn254_bench: ERROR: {error}", file=sys.stderr)
        return 1

    if not args.quiet:
        summary = []
        for backend in sorted(groups):
            targets = sorted({r["target"] for r in groups[backend]})
            statements = sorted({r["statements_canonical"] for r in groups[backend]})
            summary.append(
                f"{backend}: {len(groups[backend])} records "
                f"(statements={','.join(statements)}; targets={','.join(targets)})"
            )
        print(
            f"validate_plonk_bn254_bench: PASS: {len(records)} v2 records; "
            + "; ".join(summary)
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
