#!/usr/bin/env python3
"""Verify a Bare Wasm S3 report.json produced by ci/build_wasm.sh.

Usage:
  python3 ci/wasm/verify_report.py REPORT
      --target wasm32-unknown-unknown --profile PROFILE
      [--export NAME ...] [--require-symbol NAME ...]

The check is intentionally strict: the final module must have no imports and
the expected exports/local symbols must be present in the report.
"""

import argparse
import hashlib
from verify_only_policy import fingerprint, policy
import json
import pathlib
import sys


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=pathlib.Path)
    parser.add_argument("--target", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--export", action="append", default=[])
    parser.add_argument("--require-symbol", action="append", default=[])
    args = parser.parse_args()

    if not args.report.is_file():
        raise SystemExit(f"report missing: {args.report}")
    report = json.loads(args.report.read_text(encoding="utf-8"))
    errors: list[str] = []
    if report.get("status") != "ok":
        errors.append(f"status is not ok: {report.get('status')!r}")
    if report.get("target") != args.target:
        errors.append(f"target mismatch: {report.get('target')!r}")
    if report.get("profile") != args.profile:
        errors.append(f"profile mismatch: {report.get('profile')!r}")
    validation = report.get("wasm_validation")
    if not isinstance(validation, dict):
        errors.append("wasm_validation is missing")
        validation = {}
    if validation.get("ok") is not True:
        errors.append("wasm_validation.ok is not true")
    imports = validation.get("imports")
    if imports != []:
        errors.append(f"unexpected imports: {imports!r}")
    unused_allowlist = validation.get("unused_allowlist")
    if unused_allowlist != []:
        errors.append(f"unused allowlist entries: {unused_allowlist!r}")
    exports = {
        item.get("name") for item in validation.get("exports", []) if isinstance(item, dict)
    }
    for name in ["memory", *args.export]:
        if name not in exports:
            errors.append(f"missing export: {name}")
    symbols = validation.get("required_symbols")
    if not isinstance(symbols, dict):
        errors.append("required_symbols is missing")
        symbols = {}
    for name in args.require_symbol:
        if not symbols.get(name):
            errors.append(f"missing required symbol: {name}")
    if "forbidden_symbol_hits" not in validation:
        errors.append("forbidden_symbol_hits is missing")
    elif validation.get("forbidden_symbol_hits") not in ([], 0):
        errors.append(f"forbidden symbol hits: {validation.get('forbidden_symbol_hits')!r}")
    # Bind the report to the actual output bytes and the resolved manifest.
    wasm = args.report.parent / "probe.wasm"
    if not wasm.is_file():
        errors.append("actual probe.wasm is missing")
    else:
        digest = hashlib.sha256(wasm.read_bytes()).hexdigest()
        if digest != report.get("wasm_sha256") or digest != validation.get("sha256"):
            errors.append("wasm sha256 mismatch")
    manifest = pathlib.Path(report.get("manifest", ""))
    if not manifest.is_file():
        errors.append("resolved manifest missing")
    elif hashlib.sha256(manifest.read_bytes()).hexdigest() != report.get("manifest_sha256"):
        errors.append("manifest sha256 mismatch")
    spec = policy(args.profile)
    if spec is not None and validation.get("verify_only_policy_sha256") != fingerprint(spec):
        errors.append("verify-only policy was not applied or has changed")
    if errors:
        for error in errors:
            print(f"verify_report: FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
    print(
        f"verify_report: OK {args.report} target={args.target} profile={args.profile} "
        f"exports={sorted(exports)} symbols={len(symbols)}"
    )


if __name__ == "__main__":
    main()
