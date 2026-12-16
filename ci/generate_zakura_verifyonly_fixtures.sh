#!/usr/bin/env bash
# Regenerate the reviewed synthetic public fixtures for the Zakura verify-only
# Native/WASI suite (all 12 built-in circuits).
#
# The generator is deliberately separated from the verify-only consumer:
#   * it builds the prover-enabled `full,zakura` Native archive and runs the
#     shared interop producer (`tests/interop/zakura_interop.nim`,
#     `-d:rustcryptoInteropProducer`);
#   * the producer constructs the same synthetic witnesses as T06, verifies
#     every freshly generated proof (verify, verifyPinned, wrong statement,
#     tamper, internal trailing), and writes ONLY public proof/instances/digest/
#     params-artifact files to a temporary exchange directory;
#   * this script independently checks vk_digest/params_digest/instances/
#     params.artifact against `tests/fixtures/zakura/interop_expected.json`
#     before replacing the output directory and writing `manifest.json`.
#
# No witness, proving key or secret material is written.  Proofs use fresh
# prover randomness, so `proof` bytes and `proof.sha256` in the manifest change
# on every regeneration; the identity pins above are deterministic and stay
# pinned to interop_expected.json.
#
# Usage:
#   bash ci/generate_zakura_verifyonly_fixtures.sh [--out DIR] [--skip-archive-build]
#
# Default --out: tests/fixtures/zakura/verifyonly
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

out_dir="$repo_root/tests/fixtures/zakura/verifyonly"
skip_archive_build=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { echo "generate_zakura_verifyonly_fixtures: --out requires a value" >&2; exit 2; }
      out_dir="$2"; shift 2 ;;
    --out=*)
      out_dir="${1#*=}"; shift ;;
    --skip-archive-build)
      skip_archive_build=1; shift ;;
    -h|--help)
      sed -n '2,28p' "$0"; exit 0 ;;
    *)
      echo "generate_zakura_verifyonly_fixtures: unknown argument: $1" >&2; exit 2 ;;
  esac
done

fail() {
  echo "generate_zakura_verifyonly_fixtures: ERROR: $*" >&2
  exit 1
}

for tool in cargo rustc nim python3 timeout; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found on PATH: $tool"
done

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *) fail "unsupported fixture generation host: $(uname -s) $(uname -m)" ;;
esac

if [[ -z "$out_dir" || "$out_dir" == "/" || "$out_dir" == "." ]]; then
  fail "refusing unsafe --out directory: '$out_dir'"
fi

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/zakura-verifyonly-fixtures.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

exchange="$tmp/exchange"
mkdir -p "$exchange"

if [[ "$skip_archive_build" -eq 0 ]]; then
  echo "==> Build prover-enabled Native archive bundle (full,zakura)"
  bash "$repo_root/ci/build_test_archives.sh" \
    --target "$native_target" \
    --profile release \
    --features full,zakura \
    --profile-label zakura \
    --policy any
else
  [[ -f "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/zakura/manifest.json" ]] ||
    fail "--skip-archive-build requested but the zakura vendor bundle is missing"
fi

producer="$tmp/zakura_interop_producer"
producer_log="$tmp/zakura_interop_producer.log"
echo "==> Compile interop producer (tests/interop/zakura_interop.nim)"
if ! nim c -d:release --hints:off --warnings:off --path:src \
    --nimcache:"$tmp/nimcache-producer" \
    -d:rustcryptoZakura \
    -d:rustcryptoInteropProducer \
    -d:rustCryptoProfile=zakura \
    -d:rustcryptoTestProfile=zakura \
    -d:rustcryptoTestEntrypoint=zakura_interop \
    -o:"$producer" \
    tests/interop/zakura_interop.nim >"$producer_log" 2>&1; then
  cat "$producer_log" >&2
  fail "producer compile failed"
fi
[[ -x "$producer" ]] || fail "producer binary missing: $producer"

echo "==> Generate and verify 12 synthetic public fixtures"
run_log="$tmp/producer-run.log"
if ! timeout --signal=TERM --kill-after=15 1200 "$producer" "$exchange" \
    >"$run_log" 2>&1; then
  cat "$run_log" >&2
  fail "interop producer failed or timed out"
fi
if ! python3 "$repo_root/ci/validate_test_cases.py" \
    --target native --profile zakura --entry zakura_interop --log "$run_log"; then
  cat "$run_log" >&2
  fail "producer test log failed case inventory validation"
fi

# Reject anything witness/PK/secret-like before materializing fixtures.
if find "$exchange" -maxdepth 1 -type f | grep -Eiq '(witness|secret|proving|\.pk$|\.key$)'; then
  fail "producer exchange directory contains forbidden witness/PK/secret-like artifact"
fi

staging="$tmp/staging"
mkdir -p "$staging"

python3 - "$repo_root" "$exchange" "$staging" "$native_target" <<'PY'
import hashlib
import json
import pathlib
import sys

repo_root = pathlib.Path(sys.argv[1])
exchange = pathlib.Path(sys.argv[2])
staging = pathlib.Path(sys.argv[3])
target = sys.argv[4]
expected = json.loads(
    (repo_root / "tests/fixtures/zakura/interop_expected.json").read_text(encoding="utf-8")
)
if expected.get("profile_id") != 1 or expected.get("codec_version") != 1:
    raise SystemExit("unexpected interop expected profile header")
circuits = expected["circuits"]
if len(circuits) != 12:
    raise SystemExit(f"expected 12 interop circuits, got {len(circuits)}")

expected_files = set()
for name in circuits:
    expected_files.update(
        {
            name + ".proof",
            name + ".instances",
            name + ".vkdigest",
            name + ".paramsdigest",
            name + ".params.artifact",
        }
    )
actual_files = {path.name for path in exchange.iterdir() if path.is_file()}
if actual_files != expected_files:
    raise SystemExit(
        "producer exchange file set mismatch: "
        f"extra={sorted(actual_files - expected_files)} missing={sorted(expected_files - actual_files)}"
    )


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


manifest_circuits = {}
for index, (name, pin) in enumerate(circuits.items(), start=1):
    proof = (exchange / (name + ".proof")).read_bytes()
    instances = (exchange / (name + ".instances")).read_bytes()
    artifact = (exchange / (name + ".params.artifact")).read_bytes()
    vk_text = (exchange / (name + ".vkdigest")).read_text(encoding="utf-8").strip()
    params_text = (exchange / (name + ".paramsdigest")).read_text(encoding="utf-8").strip()

    if vk_text != pin["vk_digest"]:
        raise SystemExit(f"{name}: generated vk digest differs from interop expected pin")
    if params_text != pin["params_digest"]:
        raise SystemExit(f"{name}: generated params digest differs from interop expected pin")
    if len(instances) != pin["instances_bytes"] or sha256(instances) != pin["instances_sha256"]:
        raise SystemExit(f"{name}: generated instances do not match interop expected pin")
    if len(artifact) != pin["params_artifact_bytes"] or sha256(artifact) != pin["params_artifact_sha256"]:
        raise SystemExit(f"{name}: generated params artifact does not match interop expected pin")
    if not proof.startswith(b"RCZKURPF"):
        raise SystemExit(f"{name}: proof envelope magic missing")
    if not instances.startswith(b"RCZKURIN"):
        raise SystemExit(f"{name}: instances envelope magic missing")

    files = {
        "proof": (name + ".proof", proof),
        "instances": (name + ".instances", instances),
        "vk_digest_file": (name + ".vk_digest", (vk_text + "\n").encode("ascii")),
        "params_digest_file": (name + ".params_digest", (params_text + "\n").encode("ascii")),
        "params_artifact": (name + ".params.artifact", artifact),
    }
    entry = {
        "name": name,
        "circuit_id": pin["circuit_id"],
        "circuit_version": pin["circuit_version"],
        "k": pin["k"],
        "vk_digest": vk_text,
        "params_digest": params_text,
    }
    for kind, (filename, data) in files.items():
        (staging / filename).write_bytes(data)
        entry[kind] = {
            "file": filename,
            "bytes": len(data),
            "sha256": sha256(data),
        }
    manifest_circuits[name] = entry

manifest = {
    "schema_version": 1,
    "kind": "zakura-verifyonly-fixtures",
    "profile": "zakura",
    "profile_id": 1,
    "codec_version": 1,
    "fixture_revision": "zakura-verifyonly-fixtures-v1",
    "generated_by": (
        "ci/generate_zakura_verifyonly_fixtures.sh --out <dir>: prover-enabled "
        "Native producer tests/interop/zakura_interop.nim "
        "(-d:rustcryptoInteropProducer; shared T06 buildCase/witness construction)"
    ),
    "generator_target": target,
    "generated_from": "checked-out source tree (profile 1 codec 1; synthetic witnesses only)",
    "source_identity_pin": "tests/fixtures/zakura/interop_expected.json",
    "witness_policy": (
        "No witness bytes, proving keys, or secret material are stored, copied "
        "to fixture output, or logged; only synthetic public proof/instances/"
        "digests/params artifact files are materialized after real proof "
        "verification by the producer."
    ),
    "proof_regeneration_note": (
        "Proofs use fresh prover randomness on every generation, so proof bytes "
        "and proof.sha256 change on regeneration. circuit id/version/k, "
        "vk_digest, params_digest, instances bytes/sha256 and params_artifact "
        "bytes/sha256 are deterministic and independently matched to "
        "tests/fixtures/zakura/interop_expected.json."
    ),
    "regenerate": (
        "bash ci/generate_zakura_verifyonly_fixtures.sh --out "
        "tests/fixtures/zakura/verifyonly && "
        "python3 ci/validate_zakura_verifyonly_fixtures.py "
        "tests/fixtures/zakura/verifyonly"
    ),
    "circuits": manifest_circuits,
}
(staging / "manifest.json").write_text(
    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
)
print(
    f"staged {len(manifest_circuits)} circuits "
    f"({sum(entry['proof']['bytes'] for entry in manifest_circuits.values())} proof bytes, "
    f"{sum(path.stat().st_size for path in staging.iterdir())} total bytes)"
)
PY

echo "==> Validate staged manifest and independent identity pins"
python3 "$repo_root/ci/validate_zakura_verifyonly_fixtures.py" "$staging"

out_dir="$(mkdir -p "$(dirname "$out_dir")" && cd "$(dirname "$out_dir")" && pwd)/$(basename "$out_dir")"
echo "==> Replace output fixture directory: $out_dir"
rm -rf -- "$out_dir"
mkdir -p "$out_dir"
cp -a "$staging"/. "$out_dir"/
python3 "$repo_root/ci/validate_zakura_verifyonly_fixtures.py" "$out_dir"

echo "==> Zakura verify-only fixture regeneration complete (proof sha changes are expected)"
