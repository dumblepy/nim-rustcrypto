#!/usr/bin/env bash
# Generate and verify the deterministic public ParamsIPA artifacts.
#
# The generated files are build inputs, not source: `rustcrypto-ffi/artifacts/`
# is gitignored. The approved payload SHA-256 values are pinned in
# `rustcrypto-ffi/src/halo2_ipa_params.rs`; the generator asserts every
# regenerated artifact against them.
#
# Usage:
#   bash ci/halo2_ipa_params_artifacts.sh [out-dir]
#
# Environment:
#   HALO2_IPA_PARAMS_REGENERATE=1  always regenerate (CI release gate)
#   HALO2_IPA_PARAMS_K_FIRST/K_LAST are fixed by the generator (8..15).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
out_dir="${1:-$crate_dir/artifacts}"
mkdir -p "$out_dir"

all_present=1
for k in 8 9 10 11 12 13 14 15; do
  for suffix in prover verifier; do
    if [[ ! -s "$out_dir/halo2_ipa_bn254_k${k}_${suffix}.bin" ]]; then
      all_present=0
    fi
  done
  if [[ ! -s "$out_dir/halo2_ipa_bn254_k${k}.manifest.json" ]]; then
    all_present=0
  fi
done
if [[ ! -s "$out_dir/halo2_ipa_bn254.manifest.json" ]]; then
  all_present=0
fi

if [[ "${HALO2_IPA_PARAMS_REGENERATE:-0}" != "1" && "$all_present" == "1" ]]; then
  echo "Halo2 IPA params artifacts: reusing existing files in $out_dir"
  echo "  set HALO2_IPA_PARAMS_REGENERATE=1 to force regeneration"
else
  echo "Halo2 IPA params artifacts: generating k=8..15 in $out_dir"
  (
    cd "$crate_dir"
    cargo run --locked --release --features full,bn254-legacy \
      --example halo2_ipa_params_gen -- "$out_dir"
  )
fi

# Independent file-level check: manifest payload_sha256 must match the bytes.
python3 - "$out_dir" <<'PY'
import hashlib, json, pathlib, sys

out = pathlib.Path(sys.argv[1])
manifest_path = out / "halo2_ipa_bn254.manifest.json"
manifest = json.loads(manifest_path.read_text())
errors = []
for entry in manifest["artifacts"]:
    path = out / entry["file"]
    if not path.is_file():
        errors.append(f"missing {path}")
        continue
    data = path.read_bytes()
    payload_len = int(entry["payload_len"])
    if len(data) != 64 + payload_len:
        errors.append(f"{path.name}: encoded length {len(data)} != {64 + payload_len}")
        continue
    payload = data[32 : 32 + payload_len]
    digest = hashlib.sha256(payload).hexdigest()
    if digest != entry["payload_sha256"]:
        errors.append(f"{path.name}: payload digest {digest} != {entry['payload_sha256']}")
if errors:
    print("Halo2 IPA params artifact verification FAILED", file=sys.stderr)
    for error in errors:
        print(f"  {error}", file=sys.stderr)
    sys.exit(1)
print(f"Halo2 IPA params artifacts verified: {len(manifest['artifacts'])} files")
PY
