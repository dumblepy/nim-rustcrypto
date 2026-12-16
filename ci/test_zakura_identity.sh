#!/usr/bin/env bash
# Cross-process deterministic Zakura artifact identity gate.
#
# Emits proofs, public instances, params/VK digests and the public params
# artifact in one child process, then verifies them from a separate child
# process with pinned digests.  No witness or secret material may be written.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

for tool in cargo rustc python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail "required tool not found on PATH: $tool"
  fi
done

example_source="$crate_dir/examples/zakura_identity_probe.rs"
[[ -f "$example_source" ]] || fail "identity probe example is missing: $example_source"

cargo_target_dir="${ZAKURA_IDENTITY_CARGO_TARGET_DIR:-${CARGO_TARGET_DIR:-$crate_dir/target}}"
mkdir -p "$cargo_target_dir" || fail "failed to create Cargo target dir: $cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base" || fail "failed to create temporary base directory: $tmp_base"
tmp="$(mktemp -d "$tmp_base/zakura-identity.XXXXXX")" || fail "failed to create temporary workspace"
cleanup() {
  rm -rf -- "$tmp"
}
trap cleanup EXIT

cd "$crate_dir"
echo "==> Build Zakura identity probe example"
cargo build --locked --release --no-default-features --features zakura \
  --example zakura_identity_probe

probe_bin="$cargo_target_dir/release/examples/zakura_identity_probe"
[[ -x "$probe_bin" ]] || fail "identity probe executable is missing: $probe_bin"

artifacts="$tmp/artifacts"
emit_log="$tmp/emit.log"
verify_log="$tmp/verify.log"

echo "==> Process 1: emit identity artifacts"
if ! "$probe_bin" emit "$artifacts" >"$emit_log" 2>&1; then
  cat "$emit_log" >&2
  fail "emit process failed"
fi
cat "$emit_log"

echo "==> Process 2: verify identity artifacts (separate process)"
if ! "$probe_bin" verify "$artifacts" >"$verify_log" 2>&1; then
  cat "$verify_log" >&2
  fail "verify process failed"
fi
cat "$verify_log"

grep -Fq 'emit cubic: ok' "$emit_log" || fail "emit log missing cubic success"
grep -Fq 'emit range-u64: ok' "$emit_log" || fail "emit log missing range-u64 success"
grep -Fq 'verify cubic: ok' "$verify_log" || fail "verify log missing cubic success"
grep -Fq 'verify range-u64: ok' "$verify_log" || fail "verify log missing range-u64 success"

python3 - "$artifacts" <<'PY'
import pathlib
import sys

artifact_dir = pathlib.Path(sys.argv[1])
if not artifact_dir.is_dir():
    raise SystemExit(f"artifact directory is missing: {artifact_dir}")

cases = ("cubic", "range-u64")
suffixes = ("proof", "instances", "vkdigest", "paramsdigest", "params.artifact")
expected = {f"{case}.{suffix}" for case in cases for suffix in suffixes}

entries = list(artifact_dir.iterdir())
non_files = sorted(entry.name for entry in entries if not entry.is_file())
if non_files:
    raise SystemExit(f"unexpected non-file entries in artifact directory: {non_files}")

actual = {entry.name for entry in entries}
missing = sorted(expected - actual)
unexpected = sorted(actual - expected)
if missing or unexpected:
    raise SystemExit(
        f"artifact set mismatch: missing={missing} unexpected={unexpected}"
    )

for name in sorted(expected):
    path = artifact_dir / name
    if path.stat().st_size <= 0:
        raise SystemExit(f"artifact is empty: {path}")
    lowered = name.lower()
    if "witness" in lowered or "secret" in lowered:
        raise SystemExit(f"forbidden witness/secret artifact written: {name}")

print(f"artifact set ok: {len(actual)} public files, no witness/secret files")
PY

echo "==> Zakura cross-process identity gate PASS"
