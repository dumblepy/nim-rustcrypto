#!/usr/bin/env python3
"""Validate pinned test toolchains and host tool policy across repository files.

`ci/toolchain.env` is the canonical pin set. This checker cross-checks:
  * rust-toolchain.toml channel/components against the Rust pin;
  * docker/app/develop.Dockerfile ARG defaults, checksums, targets and host policy;
  * test/release workflow toolchain/Nim setup, SDK/Wasmer checksum installs,
    required Rust targets and cache keys (target/profile/features/toolchain/lock);
  * ci/lib toolchain scripts reference the canonical values and validate them.

It uses only the Python standard library so it can run in minimal CI images.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
import tomllib

REQUIRED_ENV_KEYS = (
    "RUST_TEST_VERSION",
    "NIM_TEST_VERSION",
    "WASI_SDK_TEST_VERSION",
    "WASI_SDK_TEST_TARBALL_VERSION",
    "WASI_SDK_TEST_SHA256",
    "WASI_SDK_TEST_LLVM_VERSION",
    "WASMER_TEST_VERSION",
    "WASMER_TEST_SHA256",
    "HOST_CLANG_MIN_MAJOR",
    "HOST_CLANG_MAX_MAJOR",
    "HOST_LLVM_MIN_MAJOR",
    "HOST_LLVM_MAX_MAJOR",
    "HOST_WASM_LD_MIN_MAJOR",
    "HOST_WASM_LD_MAX_MAJOR",
    "HOST_NM_POLICY",
    "HOST_NM_MIN_VERSION",
    "HOST_NM_MAX_VERSION",
)
HOST_RANGE_KEYS = (
    ("HOST_CLANG_MIN_MAJOR", "HOST_CLANG_MAX_MAJOR"),
    ("HOST_LLVM_MIN_MAJOR", "HOST_LLVM_MAX_MAJOR"),
    ("HOST_WASM_LD_MIN_MAJOR", "HOST_WASM_LD_MAX_MAJOR"),
)
KNOWN_TARGETS = ("linux-x86_64", "macos-arm64", "wasm32-unknown-unknown", "wasm32-wasip1")
FLOATING_PATTERN = re.compile(
    r"""(?:toolchain|nim-version)\s*:\s*["']?(?:stable|beta|nightly|latest|\^|~|[0-9]+(?:\.[0-9]+)*\.x)\b""",
    re.IGNORECASE,
)
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


class Result:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def add(self, message: str) -> None:
        self.errors.append(message)


def read_env(path: Path, result: Result) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        result.add(f"missing toolchain env: {path}")
        return values
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            result.add(f"{path}:{lineno}: expected KEY=VALUE")
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            result.add(f"{path}:{lineno}: invalid key {key!r}")
            continue
        if key in values:
            result.add(f"{path}:{lineno}: duplicate key {key}")
        if not value:
            result.add(f"{path}:{lineno}: empty value for {key}")
        values[key] = value
    for key in REQUIRED_ENV_KEYS:
        if not values.get(key):
            result.add(f"ci/toolchain.env: missing required key {key}")
    for key in ("RUST_TEST_VERSION", "NIM_TEST_VERSION", "WASMER_TEST_VERSION", "WASI_SDK_TEST_LLVM_VERSION"):
        val = values.get(key)
        if val and not SEMVER.fullmatch(val):
            result.add(f"ci/toolchain.env: {key} must be an exact x.y.z version, got {val!r}")
    if values.get("WASI_SDK_TEST_VERSION") and not values["WASI_SDK_TEST_VERSION"].isdigit():
        result.add("ci/toolchain.env: WASI_SDK_TEST_VERSION must be an exact integer major")
    if values.get("WASI_SDK_TEST_TARBALL_VERSION") and not re.fullmatch(r"[0-9]+\.[0-9]+", values["WASI_SDK_TEST_TARBALL_VERSION"]):
        result.add("ci/toolchain.env: WASI_SDK_TEST_TARBALL_VERSION must be x.y")
    for key in ("WASI_SDK_TEST_SHA256", "WASMER_TEST_SHA256"):
        val = values.get(key, "")
        if val and not HEX64.fullmatch(val):
            result.add(f"ci/toolchain.env: {key} must be a lowercase 64-hex sha256")
    if values.get("HOST_NM_POLICY") not in (None, "llvm-nm-or-gnu-nm"):
        result.add(f"ci/toolchain.env: unsupported HOST_NM_POLICY {values.get('HOST_NM_POLICY')!r}")
    for low, high in HOST_RANGE_KEYS:
        try:
            lo = int(values.get(low, ""))
            hi = int(values.get(high, ""))
        except ValueError:
            result.add(f"ci/toolchain.env: {low}/{high} must be integers")
            continue
        if lo > hi:
            result.add(f"ci/toolchain.env: {low}={lo} exceeds {high}={hi}")
    return values


def check_rust_toolchain(root: Path, env: dict[str, str], result: Result) -> None:
    path = root / "rust-toolchain.toml"
    if not path.is_file():
        result.add("missing rust-toolchain.toml")
        return
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError) as exc:
        result.add(f"rust-toolchain.toml: invalid TOML: {exc}")
        return
    toolchain = data.get("toolchain", {})
    channel = toolchain.get("channel")
    expected = env.get("RUST_TEST_VERSION")
    if channel != expected:
        result.add(f"rust-toolchain.toml: channel {channel!r} != RUST_TEST_VERSION {expected!r}")
    if not isinstance(channel, str) or not SEMVER.fullmatch(channel):
        result.add(f"rust-toolchain.toml: channel must be exact x.y.z, got {channel!r}")
    if toolchain.get("profile") != "minimal":
        result.add(f"rust-toolchain.toml: profile must be 'minimal', got {toolchain.get('profile')!r}")
    components = toolchain.get("components", [])
    if "llvm-tools-preview" not in components:
        result.add("rust-toolchain.toml: components must include llvm-tools-preview")
    if "targets" in toolchain:
        targets = toolchain.get("targets", [])
        for required in ("wasm32-wasip1", "wasm32-unknown-unknown"):
            if required not in targets:
                result.add(f"rust-toolchain.toml: targets is present but missing {required}")


def check_dockerfile(root: Path, env: dict[str, str], result: Result) -> None:
    path = root / "docker/app/develop.Dockerfile"
    if not path.is_file():
        result.add("missing docker/app/develop.Dockerfile")
        return
    text = path.read_text(encoding="utf-8")
    args: dict[str, str] = {}
    for raw in text.splitlines():
        match = re.match(r"^\s*ARG\s+([A-Z0-9_]+)=(.*)$", raw)
        if match:
            args[match.group(1)] = match.group(2).strip().strip('"').strip("'")
    expected_args = {
        "RUST_VERSION": env.get("RUST_TEST_VERSION"),
        "NIM_VERSION": env.get("NIM_TEST_VERSION"),
        "WASI_SDK_VERSION": env.get("WASI_SDK_TEST_VERSION"),
        "WASI_SDK_TARBALL_VERSION": env.get("WASI_SDK_TEST_TARBALL_VERSION"),
        "WASI_SDK_SHA256": env.get("WASI_SDK_TEST_SHA256"),
        "WASI_SDK_LLVM_VERSION": env.get("WASI_SDK_TEST_LLVM_VERSION"),
        "WASMER_VERSION": env.get("WASMER_TEST_VERSION"),
        "WASMER_SHA256": env.get("WASMER_TEST_SHA256"),
        "HOST_CLANG_MIN_MAJOR": env.get("HOST_CLANG_MIN_MAJOR"),
        "HOST_CLANG_MAX_MAJOR": env.get("HOST_CLANG_MAX_MAJOR"),
        "HOST_LLVM_MIN_MAJOR": env.get("HOST_LLVM_MIN_MAJOR"),
        "HOST_LLVM_MAX_MAJOR": env.get("HOST_LLVM_MAX_MAJOR"),
        "HOST_WASM_LD_MIN_MAJOR": env.get("HOST_WASM_LD_MIN_MAJOR"),
        "HOST_WASM_LD_MAX_MAJOR": env.get("HOST_WASM_LD_MAX_MAJOR"),
        "HOST_NM_POLICY": env.get("HOST_NM_POLICY"),
        "HOST_NM_MIN_VERSION": env.get("HOST_NM_MIN_VERSION"),
        "HOST_NM_MAX_VERSION": env.get("HOST_NM_MAX_VERSION"),
    }
    for name, expected in expected_args.items():
        if name not in args:
            result.add(f"develop.Dockerfile: missing ARG {name}")
        elif args[name] != expected:
            result.add(f"develop.Dockerfile: ARG {name}={args[name]!r} != {expected!r}")
    if "rustup component add llvm-tools-preview" not in text:
        result.add("develop.Dockerfile: must install rustup llvm-tools-preview component")
    if "rustup target add wasm32-wasip1 wasm32-unknown-unknown" not in text:
        result.add("develop.Dockerfile: must install Rust targets wasm32-wasip1 and wasm32-unknown-unknown")
    sdk_url = "wasi-sdk-${WASI_SDK_VERSION}/wasi-sdk-${WASI_SDK_TARBALL_VERSION}-x86_64-linux.tar.gz"
    if sdk_url not in text:
        result.add("develop.Dockerfile: WASI SDK URL must derive from WASI_SDK_VERSION and WASI_SDK_TARBALL_VERSION")
    if "${WASI_SDK_SHA256}  /tmp/wasi-sdk.tar.gz" not in text or "sha256sum -c -" not in text:
        result.add("develop.Dockerfile: WASI SDK download must verify WASI_SDK_SHA256 with sha256sum -c")
    if f"clang version ${{WASI_SDK_LLVM_VERSION}}-wasi-sdk" not in text:
        result.add("develop.Dockerfile: must verify WASI SDK clang LLVM version from WASI_SDK_LLVM_VERSION")
    wasmer_url = "releases/download/v${WASMER_VERSION}/wasmer-linux-amd64.tar.gz"
    if wasmer_url not in text:
        result.add("develop.Dockerfile: Wasmer URL must derive from WASMER_VERSION")
    if "${WASMER_SHA256}  /tmp/wasmer.tar.gz" not in text or "sha256sum -c -" not in text:
        result.add("develop.Dockerfile: Wasmer download must verify WASMER_SHA256 with sha256sum -c")
    for name in ("HOST_CLANG_MIN_MAJOR", "HOST_NM_POLICY"):
        if f"ENV " not in text or f"{name}=${{{name}}}" not in text:
            result.add(f"develop.Dockerfile: host policy ENV {name} must mirror ci/toolchain.env")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _collect_block_value(lines: list[str], index: int, key_indent: int, rest: str) -> tuple[str, int]:
    if rest.startswith(("|", ">")):
        grouped: list[str] = []
        content_indent: int | None = None
        j = index + 1
        while j < len(lines):
            line = lines[j]
            if not line.strip():
                grouped.append("")
                j += 1
                continue
            indent = _indent(line)
            if indent <= key_indent:
                break
            if content_indent is None:
                content_indent = indent
            grouped.append(line[content_indent:] if indent >= content_indent else line.lstrip())
            j += 1
        while grouped and grouped[-1] == "":
            grouped.pop()
        return "\n".join(grouped), j
    return _unquote(rest), index + 1


def _parse_step(block: list[str]) -> dict:
    first = block[0]
    normalized = ["        " + first[8:]] + block[1:]
    step = {"uses": "", "with": {}, "run": "", "raw": "\n".join(block)}
    section = ""
    i = 0
    while i < len(normalized):
        line = normalized[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        indent = _indent(line)
        stripped = line.strip()
        if indent == 8:
            if ":" not in stripped:
                i += 1
                continue
            key, _, rest = stripped.partition(":")
            key = key.strip()
            rest = rest.strip()
            if key == "with":
                section = "with"
                i += 1
                continue
            if key == "run":
                value, next_i = _collect_block_value(normalized, i, indent, rest)
                step["run"] = value
                i = next_i
                continue
            if key == "uses":
                step["uses"] = _unquote(rest)
                section = ""
                i += 1
                continue
            section = ""
            i += 1
            continue
        if section == "with" and indent == 10 and ":" in stripped:
            key, _, rest = stripped.partition(":")
            key = key.strip()
            value, next_i = _collect_block_value(normalized, i, indent, rest.strip())
            step["with"][key] = value
            i = next_i
            continue
        i += 1
    return step


def parse_workflow(path: Path) -> dict[str, dict]:
    lines = path.read_text(encoding="utf-8").splitlines()
    jobs: dict[str, dict] = {}
    in_jobs = False
    current_id: str | None = None
    current_lines: list[str] = []

    def flush() -> None:
        nonlocal current_id, current_lines
        if current_id is None:
            return
        steps: list[dict] = []
        i = 0
        while i < len(current_lines):
            line = current_lines[i]
            if _indent(line) == 6 and line.lstrip().startswith("- "):
                block = [line]
                j = i + 1
                while j < len(current_lines):
                    nxt = current_lines[j]
                    if nxt.strip() and _indent(nxt) <= 6:
                        break
                    block.append(nxt)
                    j += 1
                steps.append(_parse_step(block))
                i = j
            else:
                i += 1
        jobs[current_id] = {
            "steps": steps,
            "text": "\n".join(line for line in current_lines if not line.lstrip().startswith("#")),
        }
        current_id = None
        current_lines = []

    for raw in lines:
        stripped = raw.strip()
        indent = _indent(raw)
        if indent == 0:
            if stripped == "jobs:":
                in_jobs = True
                continue
            if stripped and not stripped.startswith("#") and in_jobs:
                flush()
                in_jobs = False
            continue
        if not in_jobs:
            continue
        if stripped.startswith("#"):
            continue
        if indent == 2 and stripped.endswith(":") and " " not in stripped[:-1]:
            flush()
            current_id = stripped[:-1]
            continue
        if current_id:
            current_lines.append(raw)
    flush()
    return jobs


def _check_cache_text(
    text: str,
    env: dict[str, str],
    result: Result,
    context: str,
    *,
    is_key: bool,
    matrix_targets: set[str] | None = None,
) -> None:
    if not text.strip():
        result.add(f"{context}: empty cache key/restore-key")
        return
    job_id = context.split("job ", 1)[1].split(" ", 1)[0] if "job " in context else ""
    if job_id and f"job-{job_id}" not in text:
        result.add(f"{context}: cache token must include job-{job_id}")
    match = re.search(r"-target-(.+?)-profile-(.+?)-features-(.+?)-lock-", text)
    if not match:
        result.add(
            f"{context}: cache token must contain target/profile/features/lock segments "
            "(-target-<targets>-profile-<profiles>-features-<features>-lock-)"
        )
    else:
        target_part, profile_part, features_part = (part.strip() for part in match.groups())
        if not target_part:
            result.add(f"{context}: cache token target segment is empty")
        dynamic_target_ok = "${{ matrix.target }}" in target_part and bool(matrix_targets)
        if dynamic_target_ok:
            dynamic_target_ok = all(target in KNOWN_TARGETS for target in matrix_targets or set())
        if not dynamic_target_ok and not any(target in target_part for target in KNOWN_TARGETS):
            result.add(f"{context}: cache token target segment has no known target: {target_part!r}")
        if not profile_part:
            result.add(f"{context}: cache token profile segment is empty")
        if not features_part:
            result.add(f"{context}: cache token features segment is empty")
    rust_version = env.get("RUST_TEST_VERSION", "")
    if f"rust-{rust_version}" not in text:
        result.add(f"{context}: cache token must include rust-{rust_version}")
    if "rust-toolchain.toml" not in text or "ci/toolchain.env" not in text or "hashFiles(" not in text:
        result.add(f"{context}: cache token must hash rust-toolchain.toml and ci/toolchain.env")
    if is_key:
        if not re.search(r"hashFiles\([^)]*rustcrypto-ffi/Cargo\.lock[^)]*\)", text):
            result.add(f"{context}: cache key must hash rustcrypto-ffi/Cargo.lock")


def check_workflows(root: Path, env: dict[str, str], result: Result) -> None:
    workflow_paths = [root / ".github/workflows/test.yml", root / ".github/workflows/release.yml"]
    expected_sdk_url = (
        "https://github.com/WebAssembly/wasi-sdk/releases/download/"
        f"wasi-sdk-{env.get('WASI_SDK_TEST_VERSION')}/"
        f"wasi-sdk-{env.get('WASI_SDK_TEST_TARBALL_VERSION')}-x86_64-linux.tar.gz"
    )
    expected_wasmer_url = (
        "https://github.com/wasmerio/wasmer/releases/download/"
        f"v{env.get('WASMER_TEST_VERSION')}/wasmer-linux-amd64.tar.gz"
    )
    sdk_sha = env.get("WASI_SDK_TEST_SHA256", "")
    wasmer_sha = env.get("WASMER_TEST_SHA256", "")
    for path in workflow_paths:
        rel = path.relative_to(root)
        if not path.is_file():
            result.add(f"missing workflow: {rel}")
            continue
        raw = path.read_text(encoding="utf-8")
        for match in FLOATING_PATTERN.finditer(raw):
            result.add(f"{rel}: floating toolchain pin: {match.group(0)!r}")
        for bad in ("2.2.x",):
            if re.search(rf"\b{re.escape(bad)}\b", raw):
                result.add(f"{rel}: floating Nim pin {bad!r}")
        jobs = parse_workflow(path)
        if not jobs:
            result.add(f"{rel}: no jobs parsed")
            continue
        sdk_steps = []
        wasmer_steps = []
        saw_cache = False
        for job_id, job in jobs.items():
            steps = job["steps"]
            job_text = job["text"]
            matrix_targets = set(re.findall(r"^\s+- target: ([A-Za-z0-9_-]+)\s*$", job_text, re.MULTILINE))
            is_docker_job = "docker compose" in job_text
            is_release_control_job = (
                path.name == "release.yml" and job_id in {"resolve-release", "publish"}
            )
            rust_steps = [s for s in steps if "dtolnay/rust-toolchain" in s.get("uses", "")]
            nim_steps = [s for s in steps if "setup-nim-action" in s.get("uses", "")]
            if not is_docker_job and not is_release_control_job:
                if not rust_steps:
                    result.add(f"{rel}: job {job_id} has no dtolnay/rust-toolchain step")
                if re.search(r"\bnim\b|\bnimble\b", job_text, re.IGNORECASE) and not nim_steps:
                    result.add(f"{rel}: job {job_id} uses Nim but has no setup-nim-action step")
            for step in rust_steps:
                toolchain = step.get("with", {}).get("toolchain", "")
                if toolchain != env.get("RUST_TEST_VERSION"):
                    result.add(
                        f"{rel}: job {job_id} Rust toolchain {toolchain!r} != {env.get('RUST_TEST_VERSION')!r}"
                    )
                targets_raw = step.get("with", {}).get("targets", "")
                target_set = {item.strip() for item in targets_raw.split(",") if item.strip()}
                for required_target in ("wasm32-wasip1", "wasm32-unknown-unknown"):
                    if required_target in job_text and required_target not in target_set:
                        result.add(f"{rel}: job {job_id} needs Rust target {required_target} in targets: {targets_raw!r}")
                for item in target_set:
                    if not re.fullmatch(r"[a-z0-9_]+-[a-z0-9_-]+", item):
                        result.add(f"{rel}: job {job_id} has invalid Rust target {item!r}")
            for step in nim_steps:
                nim_version = step.get("with", {}).get("nim-version", "")
                if nim_version != env.get("NIM_TEST_VERSION"):
                    result.add(
                        f"{rel}: job {job_id} Nim version {nim_version!r} != {env.get('NIM_TEST_VERSION')!r}"
                    )
            for step in steps:
                uses = step.get("uses", "")
                if uses.startswith("actions/cache@"):
                    saw_cache = True
                    with_data = step.get("with", {})
                    key = with_data.get("key", "")
                    _check_cache_text(
                        key, env, result, f"{rel}: job {job_id} cache key",
                        is_key=True, matrix_targets=matrix_targets,
                    )
                    restore = with_data.get("restore-keys", "")
                    restore_lines = [line.strip() for line in restore.splitlines() if line.strip()]
                    if not restore_lines:
                        result.add(f"{rel}: job {job_id} cache restore-keys is empty")
                    for restore_line in restore_lines:
                        _check_cache_text(
                            restore_line,
                            env,
                            result,
                            f"{rel}: job {job_id} cache restore-key",
                            is_key=False,
                            matrix_targets=matrix_targets,
                        )
                run_text = step.get("run", "")
                if "github.com/WebAssembly/wasi-sdk/releases/download/" in run_text:
                    sdk_steps.append((job_id, run_text))
                if "github.com/wasmerio/wasmer/releases/download/" in run_text:
                    wasmer_steps.append((job_id, run_text))
        if not saw_cache:
            result.add(f"{rel}: expected at least one actions/cache step")
        needs_wasi = "ci/test_wasi.sh" in raw or "test_wasi" in raw
        if needs_wasi and not sdk_steps:
            result.add(f"{rel}: missing pinned WASI SDK install step")
        if needs_wasi and not wasmer_steps:
            result.add(f"{rel}: missing pinned Wasmer install step")
        for job_id, run_text in sdk_steps:
            urls = re.findall(r"https://github\.com/WebAssembly/wasi-sdk/releases/download/[^\s'\"]+", run_text)
            if not urls:
                result.add(f"{rel}: job {job_id} WASI SDK step has no release URL")
            for url in urls:
                if url != expected_sdk_url:
                    result.add(f"{rel}: job {job_id} WASI SDK URL {url!r} != {expected_sdk_url!r}")
            if sdk_sha not in run_text:
                result.add(f"{rel}: job {job_id} WASI SDK step missing pinned sha256 {sdk_sha}")
            hexes = set(re.findall(r"\b[0-9a-f]{64}\b", run_text))
            if hexes != {sdk_sha}:
                result.add(f"{rel}: job {job_id} WASI SDK checksums {sorted(hexes)} != [{sdk_sha}]")
            if "sha256sum -c -" not in run_text:
                result.add(f"{rel}: job {job_id} WASI SDK step must verify with sha256sum -c -")
            if "WASI_SDK_PATH" not in run_text:
                result.add(f"{rel}: job {job_id} WASI SDK step must export WASI_SDK_PATH")
        for job_id, run_text in wasmer_steps:
            urls = re.findall(r"https://github\.com/wasmerio/wasmer/releases/download/[^\s'\"]+", run_text)
            if not urls:
                result.add(f"{rel}: job {job_id} Wasmer step has no release URL")
            for url in urls:
                if url != expected_wasmer_url:
                    result.add(f"{rel}: job {job_id} Wasmer URL {url!r} != {expected_wasmer_url!r}")
            if wasmer_sha not in run_text:
                result.add(f"{rel}: job {job_id} Wasmer step missing pinned sha256 {wasmer_sha}")
            hexes = set(re.findall(r"\b[0-9a-f]{64}\b", run_text))
            if hexes != {wasmer_sha}:
                result.add(f"{rel}: job {job_id} Wasmer checksums {sorted(hexes)} != [{wasmer_sha}]")
            if "sha256sum -c -" not in run_text:
                result.add(f"{rel}: job {job_id} Wasmer step must verify with sha256sum -c -")
            if "WASMER=" not in run_text:
                result.add(f"{rel}: job {job_id} Wasmer step must export WASMER")


def check_scripts(root: Path, env: dict[str, str], result: Result) -> None:
    lib_test = root / "ci/lib/test_toolchain.sh"
    lib_wasi = root / "ci/lib/wasi_toolchain.sh"
    if not lib_test.is_file():
        result.add("missing ci/lib/test_toolchain.sh")
    else:
        text = lib_test.read_text(encoding="utf-8")
        for needle in (
            "toolchain.env",
            "RUST_TEST_VERSION",
            "NIM_TEST_VERSION",
            "check_toolchain.py",
            "HOST_CLANG_MIN_MAJOR",
            "HOST_CLANG_MAX_MAJOR",
            "HOST_LLVM_MIN_MAJOR",
            "HOST_LLVM_MAX_MAJOR",
            "HOST_WASM_LD_MIN_MAJOR",
            "HOST_WASM_LD_MAX_MAJOR",
            "HOST_NM_POLICY",
            "HOST_NM_MIN_VERSION",
            "HOST_NM_MAX_VERSION",
            "wasi-sdk",
        ):
            if needle not in text:
                result.add(f"ci/lib/test_toolchain.sh: missing required reference/validation {needle!r}")
    if not lib_wasi.is_file():
        result.add("missing ci/lib/wasi_toolchain.sh")
    else:
        text = lib_wasi.read_text(encoding="utf-8")
        for needle in (
            "WASI_SDK_TEST_VERSION",
            "WASI_SDK_TEST_LLVM_VERSION",
            "WASMER_TEST_VERSION",
            "NIM_TEST_VERSION",
            "test_toolchain_validate",
            "host_toolchain_validate",
            "wasi-sdk",
        ):
            if needle not in text:
                result.add(f"ci/lib/wasi_toolchain.sh: missing required reference/validation {needle!r}")
    artifacts = root / "ci/lib/wasi_artifacts.sh"
    if artifacts.is_file():
        text = artifacts.read_text(encoding="utf-8")
        for variable in (
            "NIM_TEST_VERSION",
            "RUST_TEST_VERSION",
            "WASMER_TEST_VERSION",
            "WASI_SDK_TEST_VERSION",
        ):
            if variable not in text:
                result.add(f"ci/lib/wasi_artifacts.sh: must reference canonical {variable}")
    test_sh = root / "test.sh"
    if test_sh.is_file():
        text = test_sh.read_text(encoding="utf-8")
        for needle in ("test_toolchain_validate", "host_toolchain_validate"):
            if needle not in text:
                result.add(f"test.sh: must invoke {needle}")


def check(root: Path) -> list[str]:
    result = Result()
    env = read_env(root / "ci/toolchain.env", result)
    check_rust_toolchain(root, env, result)
    check_dockerfile(root, env, result)
    check_workflows(root, env, result)
    check_scripts(root, env, result)
    return result.errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    root = args.root.resolve()
    errors = check(root)
    if errors:
        for error in errors:
            print(f"toolchain contract: ERROR: {error}", file=sys.stderr)
        print(f"toolchain contract: FAIL ({len(errors)} error(s))", file=sys.stderr)
        return 1
    print(f"toolchain contract: OK ({root})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
