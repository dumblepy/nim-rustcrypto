#!/usr/bin/env python3
"""Fail-closed parser for Zakura `cargo test` logs.

M01 of #124 / PR #127: the previous inline parser in ci/test_zakura.sh matched
``^\\s*Running ...``, so Cargo's coloured status line
(``ESC[1mESC[92m     RunningESC[0m tests/external_circuit.rs (...)``) never
matched.  All eight (now nine, including descriptor_binding) required external
targets then looked "missing" and the gate failed with exit 1 even though the
targets had run passing tests.

T13 extends the same parser, without duplicating its pairing/validation rules,
to the core rustcrypto-ffi integration targets for the prover profile and the
verify-only profile.  This script normalises ANSI SGR/OSC escapes and CRLF
first, then pairs every Cargo ``Running``/``Doc-tests`` header with the libtest
block that follows it, so the result is independent of the terminal/Cargo
colour mode.

A log is accepted only when all of the following hold:

* every required integration target of the selected suite is executed exactly
  once as ``Running tests/<name>.rs`` with a matching libtest result, and no
  unit/doc/example/bench target reuses a required name;
* each block reports ``running N tests`` with ``N == passed + failed + ignored``
  and the number of ``test ... ok|FAILED|ignored`` lines matches the summary
  (this rejects duplicated/moved result lines and truncated logs);
* every required target has ``passed > 0``, ``failed == 0``, no ``filtered
  out`` tests, ``measured == 0`` and status ``ok``;
* ignored tests are accepted only when both the target and the exact test name
  match the suite's documented allowlist:
  - external: ``prf::dump_native_kat`` (manual self-generated KAT helper);
  - core-prover: ``zakura_range_lookup::benchmark_range_lookup_vs_boolean``
    (comparison benchmark, run explicitly with ``--ignored``);
  - core-verify-only: none.
  Any other ignored test, and any ignored count that disagrees with the printed
  ``... ignored`` lines, is rejected.

Extra integration targets that are not in the required list are allowed (the
whole crate is executed, so new regression targets stay connected) but they are
reported so a renamed/moved target is visible.  Adding a target to a suite's
required list removes it from "extra": missing, zero-test, failed, filtered or
unexpectedly ignored blocks of that target are then rejected.

Usage:
    python3 ci/parse_zakura_external_log.py [--suite SUITE] <cargo-test-log>

SUITE is one of: external (default), core-prover, core-verify-only.

Exit status: 0 = all required targets ran and passed, 1 = log rejected,
2 = usage/IO error.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field

# Manifest integration tests of examples/zakura-external-circuit (Cargo.toml
# auto-discovers tests/*.rs).  Order is the one used for reporting.  T13b adds
# `descriptor_binding` (T01 descriptor/digest binding regression) as a required
# target instead of leaving it as an unchecked extra.
EXTERNAL_REQUIRED_TARGETS = (
    "external_circuit",
    "ffi",
    "prf",
    "prf_independent_kat",
    "prf_real",
    "two_path_u128",
    "two_path_u128_prf",
    "two_path_u128_prf_matrix",
    "descriptor_binding",
)

# Core rustcrypto-ffi integration targets connected by ci/test_zakura.sh.
# Prover profile: codec props, raw FFI hardening, application fixture, the
# independent Poseidon KAT and the range-lookup circuit/benchmark suite.
CORE_PROVER_REQUIRED_TARGETS = (
    "zakura_application",
    "zakura_codec_props",
    "zakura_ffi_hardening",
    "zakura_poseidon_kat",
    "zakura_range_lookup",
)

# Verify-only profile: only targets whose code does not require the prover
# path.  `zakura_application` / `zakura_poseidon_kat` are compiled out by
# `#![cfg(not(feature = "zakura-verify-only"))]`; `zakura_range_lookup` has a
# real proof roundtrip (keygen/create_proof), so it remains prover-only.
CORE_VERIFY_ONLY_REQUIRED_TARGETS = (
    "zakura_codec_props",
    "zakura_ffi_hardening",
)

# Backward-compatible name for the original external suite.
REQUIRED_TARGETS = EXTERNAL_REQUIRED_TARGETS

# target name -> ignored tests explicitly allowed by exact test name.
# - external `prf`: `dump_native_kat` is
#   `#[ignore = "manual helper to regenerate the self-generated regression
#   vectors"]` in tests/prf.rs; it is not extra coverage for the default suite.
# - core-prover `zakura_range_lookup`: `benchmark_range_lookup_vs_boolean` is
#   `#[ignore = "comparison benchmark; run explicitly with --ignored
#   --nocapture"]` in rustcrypto-ffi/tests/zakura_range_lookup.rs.
# All required positive/negative tests stay unignored.
ALLOWED_IGNORED = {"prf": ("dump_native_kat",)}
CORE_ALLOWED_IGNORED = {
    "zakura_range_lookup": ("benchmark_range_lookup_vs_boolean",),
}


@dataclass(frozen=True)
class SuiteSpec:
    name: str
    required_targets: tuple[str, ...]
    allowed_ignored: dict[str, tuple[str, ...]]
    report_label: str


SUITES = {
    "external": SuiteSpec(
        name="external",
        required_targets=EXTERNAL_REQUIRED_TARGETS,
        allowed_ignored=ALLOWED_IGNORED,
        report_label="external zakura test",
    ),
    "core-prover": SuiteSpec(
        name="core-prover",
        required_targets=CORE_PROVER_REQUIRED_TARGETS,
        allowed_ignored=CORE_ALLOWED_IGNORED,
        report_label="core prover zakura integration",
    ),
    "core-verify-only": SuiteSpec(
        name="core-verify-only",
        required_targets=CORE_VERIFY_ONLY_REQUIRED_TARGETS,
        allowed_ignored={},
        report_label="core verify-only zakura integration",
    ),
}

_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_TWO_BYTE = re.compile(r"\x1b[@-Z\\-_]")

_RUNNING_RE = re.compile(
    r"^\s*Running\s+(?:(unittests|benchmarks|benches|examples)\s+)?(\S+)\s+\((.*)\)\s*$"
)
_DOC_RE = re.compile(r"^\s*Doc-tests\s+(\S+)\s*$")
_DECLARED_RE = re.compile(r"^running (\d+) tests?$")
_RESULT_RE = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out(?:;.*)?$"
)
# Libtest pretty output appends " - should panic" between the test name and
# "... ok" for `#[should_panic]` tests (e.g. zakura_range_lookup's unsupported
# width contract), so it is part of the normal test-line grammar.
_TEST_LINE_RE = re.compile(
    r"^test (\S+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)(?:, .*)?$"
)


class Rejected(Exception):
    """The log cannot prove that every required target executed and passed."""


@dataclass
class Block:
    """One Cargo test-binary header plus the libtest block that follows it."""

    kind: str  # integration | unittests | benches | benchmarks | examples | doc
    path: str
    line: int
    declared: int | None = None
    status: str | None = None
    passed: int = 0
    failed: int = 0
    ignored: int = 0
    measured: int = 0
    filtered: int = 0
    test_lines: int = 0
    ignored_tests: list[str] = field(default_factory=list)
    closed: bool = False

    def label(self) -> str:
        if self.kind == "doc":
            return f"Doc-tests {self.path}"
        if self.kind == "unittests":
            return f"unittests {self.path}"
        return self.path

    def name(self) -> str:
        base = self.path.rsplit("/", 1)[-1]
        if base.endswith(".rs"):
            base = base[:-3]
        return base

    def summary(self) -> str:
        ignored = f"{self.ignored} ignored"
        if self.ignored_tests:
            ignored += f" ({', '.join(self.ignored_tests)})"
        return (
            f"{self.passed} passed, {self.failed} failed, {ignored}, "
            f"{self.filtered} filtered out"
        )


def normalize(text: str) -> str:
    """Strip ANSI escapes and CRLF so Cargo/libtest output is mode-independent."""

    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _ANSI_OSC.sub("", text)
    text = _ANSI_CSI.sub("", text)
    text = _ANSI_TWO_BYTE.sub("", text)
    return text


def parse_blocks(text: str) -> list[Block]:
    """Pair Cargo headers with libtest summaries, rejecting ambiguous pairing."""

    blocks: list[Block] = []
    pending: Block | None = None

    def close_pending_if_open(next_line: int) -> None:
        nonlocal pending
        if pending is not None and not pending.closed:
            raise Rejected(
                f"line {pending.line}: {pending.label()} has no libtest "
                f"`test result:` line before line {next_line}"
            )

    for lineno, raw in enumerate(normalize(text).split("\n"), start=1):
        line = raw.rstrip()
        if not line.strip():
            continue

        match = _RUNNING_RE.match(line)
        if match:
            close_pending_if_open(lineno)
            keyword, path = match.group(1), match.group(2)
            pending = Block(kind=keyword or "integration", path=path, line=lineno)
            blocks.append(pending)
            continue

        match = _DOC_RE.match(line)
        if match:
            close_pending_if_open(lineno)
            pending = Block(kind="doc", path=match.group(1), line=lineno)
            blocks.append(pending)
            continue

        match = _DECLARED_RE.match(line)
        if match:
            if pending is None or pending.closed:
                raise Rejected(
                    f"line {lineno}: `{line}` appears outside a test binary block"
                )
            if pending.declared is not None:
                raise Rejected(
                    f"line {lineno}: duplicate `running N tests` line in "
                    f"{pending.label()}"
                )
            pending.declared = int(match.group(1))
            continue

        match = _RESULT_RE.match(line)
        if match:
            if pending is None or pending.closed:
                raise Rejected(
                    f"line {lineno}: result line without a preceding "
                    f"Cargo `Running`/`Doc-tests` header: {line}"
                )
            status, passed, failed, ignored, measured, filtered = match.groups()
            pending.status = status
            pending.passed = int(passed)
            pending.failed = int(failed)
            pending.ignored = int(ignored)
            pending.measured = int(measured)
            pending.filtered = int(filtered)
            pending.closed = True
            pending = None
            continue

        match = _TEST_LINE_RE.match(line)
        if match:
            if pending is None or pending.closed:
                raise Rejected(
                    f"line {lineno}: test line without a preceding "
                    f"Cargo `Running`/`Doc-tests` header: {line}"
                )
            pending.test_lines += 1
            if match.group(2) == "ignored":
                pending.ignored_tests.append(match.group(1))
            continue

    close_pending_if_open(len(normalize(text).split("\n")) + 1)
    return blocks


def validate(
    blocks: list[Block],
    *,
    suite: str = "external",
    required_targets: tuple[str, ...] | None = None,
    allowed_ignored: dict[str, tuple[str, ...]] | None = None,
) -> list[Block]:
    """Return the required blocks in manifest order, or raise Rejected."""

    if suite not in SUITES:
        raise ValueError(f"unknown parser suite: {suite}")
    spec = SUITES[suite]
    if required_targets is None:
        required_targets = spec.required_targets
    if allowed_ignored is None:
        allowed_ignored = spec.allowed_ignored

    errors: list[str] = []
    collisions: list[str] = []
    executed: dict[str, list[Block]] = {}

    for block in blocks:
        name = block.name()
        if block.kind == "integration":
            if name in required_targets:
                expected = f"tests/{name}.rs"
                if block.path != expected:
                    collisions.append(
                        f"required target {name!r} is executed as {block.path!r} "
                        f"instead of {expected!r}"
                    )
                    continue
                executed.setdefault(name, []).append(block)
        elif name in required_targets:
            collisions.append(
                f"required target name {name!r} is also used by "
                f"{block.kind} target {block.path!r}"
            )

    errors.extend(collisions)

    for name in required_targets:
        runs = executed.get(name, [])
        if not runs:
            errors.append(f"required target tests/{name}.rs was not executed")
            continue
        if len(runs) > 1:
            errors.append(
                f"required target tests/{name}.rs was executed "
                f"{len(runs)} times (ambiguous result)"
            )
            continue
        errors.extend(
            _validate_block(name, runs[0], allowed_ignored.get(name, ()))
        )

    if errors:
        raise Rejected("\n".join(errors))
    return [executed[name][0] for name in required_targets]


def _validate_block(
    name: str,
    block: Block,
    allowed: tuple[str, ...] = (),
) -> list[str]:
    errors: list[str] = []
    label = block.label()

    if block.declared is None:
        errors.append(f"{label}: missing `running N tests` line")
    if block.status is None:
        errors.append(f"{label}: missing `test result:` line")
        return errors

    total = block.passed + block.failed + block.ignored
    if block.declared is not None and block.declared != total:
        errors.append(
            f"{label}: declared {block.declared} tests but result reports "
            f"{block.passed} passed + {block.failed} failed + "
            f"{block.ignored} ignored = {total}"
        )
    if block.test_lines != total:
        errors.append(
            f"{label}: {block.test_lines} `test ...` lines do not match "
            f"the result total {total} (duplicated or mis-attributed result)"
        )
    if block.status != "ok":
        errors.append(f"{label}: result status is {block.status}, expected ok")
    if block.failed > 0:
        errors.append(f"{label}: {block.failed} test(s) failed")
    if block.passed == 0:
        errors.append(f"{label}: executed 0 passing tests")
    if block.filtered > 0:
        errors.append(
            f"{label}: {block.filtered} test(s) were filtered out; the "
            f"required target was not executed in full"
        )
    if block.measured > 0:
        errors.append(f"{label}: {block.measured} benchmark measurement(s) recorded")

    if block.ignored != len(block.ignored_tests):
        errors.append(
            f"{label}: result reports {block.ignored} ignored test(s) but "
            f"{len(block.ignored_tests)} `test ... ignored` line(s) were found"
        )
    unexpected = [test for test in block.ignored_tests if test not in allowed]
    if unexpected:
        errors.append(
            f"{label}: unexpected ignored test(s) {unexpected}; only "
            f"{list(allowed)} may be ignored"
        )
    return errors


def report(
    blocks: list[Block],
    required: list[Block],
    *,
    suite: str = "external",
) -> str:
    spec = SUITES[suite]
    required_ids = {id(block) for block in required}
    lines = [
        f"{spec.report_label} targets: {len(required)}/"
        f"{len(spec.required_targets)} required executed"
    ]
    for block in required:
        ignored = ""
        if block.ignored_tests:
            ignored = f" (allowed ignore: {', '.join(block.ignored_tests)})"
        lines.append(f"  {block.name()}: {block.summary()}{ignored} [{block.path}]")

    others = [block for block in blocks if id(block) not in required_ids]
    lines.append(f"other test binaries executed: {len(others)}")
    for block in others:
        lines.append(f"  {block.label()}: {block.summary()}")

    total_passed = sum(block.passed for block in required)
    total_failed = sum(block.failed for block in required)
    total_ignored = sum(block.ignored for block in required)
    lines.append(
        f"{spec.report_label} totals: {total_passed} passed, "
        f"{total_failed} failed, {total_ignored} ignored"
    )
    return "\n".join(lines)


def _parse_cli(argv: list[str]) -> tuple[str, str] | None:
    suite = "external"
    positional: list[str] = []
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg == "--suite":
            if index + 1 >= len(argv):
                return None
            suite = argv[index + 1]
            index += 2
        elif arg.startswith("--suite="):
            suite = arg.split("=", 1)[1]
            index += 1
        elif arg == "--":
            positional.extend(argv[index + 1:])
            break
        elif arg.startswith("-"):
            return None
        else:
            positional.append(arg)
            index += 1
    if len(positional) != 1 or suite not in SUITES:
        return None
    return suite, positional[0]


def main(argv: list[str]) -> int:
    parsed = _parse_cli(argv)
    if parsed is None:
        print(
            f"usage: {argv[0]} [--suite {'|'.join(SUITES)}] <cargo-test-log>",
            file=sys.stderr,
        )
        return 2
    suite, log_path = parsed
    try:
        with open(log_path, "rb") as handle:
            text = handle.read().decode("utf-8", "replace")
    except OSError as exc:
        print(f"cannot read {log_path}: {exc}", file=sys.stderr)
        return 2

    try:
        blocks = parse_blocks(text)
        required = validate(blocks, suite=suite)
    except Rejected as exc:
        print(f"{SUITES[suite].report_label} log rejected:\n{exc}", file=sys.stderr)
        return 1

    print(report(blocks, required, suite=suite))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
