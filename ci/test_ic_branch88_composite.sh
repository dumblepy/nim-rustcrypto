#!/usr/bin/env bash
# Builds and exercises the branch-88 composite-circuit verify-only ICP
# canister under PocketIC.
#
# Circuits (application-independent):
#   - u128 range/add/boolean/select/equality composite (min k=9)
#   - two independent depth-32 binary Merkle paths, H(left, right) (min k=13)
#   - the same two paths with H(domain, left, right) (min k=13)
#   - secret-preimage chained Poseidon2 hash (min k=8)
#   - the u128 composite with 8-bit range lookup checks (min k=9)
#   - the u128 composite with 4-bit range lookup checks (min k=8)
#
# The VK for each circuit is generated natively first and then pinned into the
# wasm at build time through HALO2_IPA_COMPOSITE_*_VK. The canister never
# accepts a caller VK, witness, params, or RNG.
#
# Usage: ci/test_ic_branch88_composite.sh [artifact-dir]
#
# The script fails on fixture verification, tampered proof/instances,
# cross-circuit proofs, bad envelopes, non-canonical field elements, trailing
# bytes, oversized arguments, WASM imports other than `ic0`, or prover symbols
# in the module.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"

# Public params artifacts are generated inputs (gitignored).
bash "$repo_root/ci/halo2_ipa_params_artifacts.sh"

crate_dir="$repo_root/examples/halo2-ipa-composite-ic-verifier"
cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"

if [[ "${ZKP_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  rustup target add wasm32-unknown-unknown
fi

if [[ ! -d "$repo_root/web/groth16-prover/node_modules/@dfinity/pic" ]]; then
  echo "PocketIC is required. Run: (cd web/groth16-prover && npm ci)" >&2
  exit 1
fi

echo "[1/4] generating deterministic native fixtures"
if [[ "${COMPOSITE_SKIP_FIXTURE_GEN:-0}" == "1" ]]; then
  echo "  COMPOSITE_SKIP_FIXTURE_GEN=1: reusing fixtures in $artifacts"
else
  cargo run --locked --release --example generate_fixture \
    --manifest-path "$crate_dir/Cargo.toml" \
    -- --out-dir "$artifacts"
fi
for fixture in u128 merkle2 merkle2_domain chained range_lookup8 range_lookup4; do
  if [[ ! -f "$artifacts/$fixture.vk" || ! -f "$artifacts/$fixture.proof" || ! -f "$artifacts/$fixture.instances" ]]; then
    echo "missing $fixture fixture in $artifacts" >&2
    exit 1
  fi
done

echo "[2/4] building verify-only canister wasm"
cd "$repo_root"
HALO2_IPA_COMPOSITE_U128_VK="$artifacts/u128.vk" \
HALO2_IPA_COMPOSITE_MERKLE2_VK="$artifacts/merkle2.vk" \
HALO2_IPA_COMPOSITE_MERKLE2_DOMAIN_VK="$artifacts/merkle2_domain.vk" \
HALO2_IPA_COMPOSITE_CHAINED_VK="$artifacts/chained.vk" \
HALO2_IPA_COMPOSITE_RANGE_LOOKUP_VK="$artifacts/range_lookup8.vk" \
HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_VK="$artifacts/range_lookup4.vk" \
  cargo build --locked --release \
    --features canister,halo2-ipa-verify-only,halo2-ipa-params-cache,halo2-ipa-params-artifact-multi-verifier-only \
    --manifest-path "$crate_dir/Cargo.toml" \
    --target wasm32-unknown-unknown

wasm="$artifacts/composite.wasm"
bash "$crate_dir/link-canister.sh" "$wasm"
if [[ ! -f "$wasm" ]]; then
  echo "missing wasm: $wasm" >&2
  exit 1
fi

echo "[3/4] inspecting wasm symbols and imports"
find_nm() {
  if command -v llvm-nm >/dev/null 2>&1; then
    command -v llvm-nm
    return
  fi
  local candidate
  for candidate in /usr/lib/llvm-*/bin/llvm-nm "$(rustc --print sysroot)"/lib/rustlib/*/bin/llvm-nm; do
    if [[ -x "$candidate" ]]; then
      echo "$candidate"
      return
    fi
  done
  return 1
}

nm_bin="$(find_nm)" || {
  echo "llvm-nm is required for the symbol check" >&2
  exit 1
}
symbols="$artifacts/wasm-symbols.txt"
"$nm_bin" "$wasm" >"$symbols"

for required in \
  "canister_update verify_u128" \
  "canister_update verify_merkle2" \
  "canister_update verify_merkle2_domain" \
  "canister_update verify_chained" \
  "canister_update verify_range_lookup8" \
  "canister_update verify_range_lookup4"; do
  if ! grep -Fq " T $required" "$symbols"; then
    echo "missing verifier symbol: $required" >&2
    cat "$symbols" >&2
    exit 1
  fi
done

if grep -Eq '[[:space:]]T[[:space:]].*(_prepare|_prove|_pk_validate|keygen|create_proof)' "$symbols"; then
  echo "prover/keygen symbol found in verify-only wasm" >&2
  grep -E '[[:space:]]T[[:space:]].*(_prepare|_prove|_pk_validate|keygen|create_proof)' "$symbols" >&2
  exit 1
fi

echo "wasm symbols: $(wc -l <"$symbols") exports, six verifier update methods present, prover absent"

echo "[4/4] running PocketIC measurements"
node "$repo_root/web/ic-branch88-composite/ic-smoke.cjs" "$artifacts" "$wasm"

node -e '
const fs = require("node:fs");
const path = require("node:path");
const [artifactDir] = process.argv.slice(1);
const report = JSON.parse(fs.readFileSync(path.join(artifactDir, "ic-measurements.json"), "utf8"));
for (const required of ["range_lookup8", "range_lookup4"]) {
  if (!report.circuits[required] || !report.freshComparison[required]) {
    throw new Error(`missing ${required} in the PocketIC report`);
  }
  if (report.circuits[required].status !== 0 || report.circuits[required].warmStatus !== 0) {
    throw new Error(`${required} did not verify`);
  }
}
const imports = report.wasm.imports.map((entry) => entry.module + "." + entry.name).join(", ");
console.log("IC branch-88 composite verify measurements");
console.log(`  wasm: ${report.wasm.bytes} bytes, ${report.wasm.functions.total} functions, imports: ${imports}`);
for (const [name, result] of Object.entries(report.circuits)) {
  console.log(`  ${name} (id 0x${result.circuitId.toString(16)}, k=${result.k}): VK ${result.vkBytes} B, proof ${result.proofBytes} B, instances ${result.instancesBytes} B`);
  console.log(`    cold ${result.coldInstructions} instructions, warm ${result.warmInstructions} instructions, memory ${result.memoryPages} pages (${result.memoryBytes} B), update cycles ${result.updateCyclesDebited}`);
  console.log(`    negative statuses: tampered-proof ${result.tamperedProofStatus}, wrong-instance ${result.wrongInstancesStatus}, non-canonical ${result.nonCanonicalStatus}, trailing ${result.trailingStatus}`);
}
const negatives = report.negatives;
console.log(`  fresh-canister same-statement comparison (independent memory):`);
for (const [name, result] of Object.entries(report.freshComparison)) {
  console.log(`    ${name} (id 0x${result.circuitId.toString(16)}, k=${result.k}): cold ${result.coldInstructions}, warm ${result.warmInstructions}, memory ${result.coldMemoryPages} pages (${result.coldMemoryBytes} B), update cycles ${result.updateCyclesDebited}`);
}
console.log(`  framing negatives: cross-circuit ${negatives.crossCircuitStatus}, cross-circuit-lookup ${negatives.crossCircuitLookupStatus}, cross-circuit-bit ${negatives.crossCircuitBitStatus}, cross-width ${negatives.crossWidthStatus}, bad-envelope ${negatives.badEnvelopeStatus}, v1-magic ${negatives.v1MagicStatus}, vk-artifact ${negatives.vkArtifactStatus}, oversized ${negatives.oversizedDirectGuard.status} (copied=${negatives.oversizedDirectGuard.copied}), oversized-lookup ${negatives.oversizedLookupGuard.status} (copied=${negatives.oversizedLookupGuard.copied})`);
console.log(`  alternating calls: ${report.alternating.map((entry) => entry.circuit + "=" + entry.instructions).join(", ")}`);
' "$artifacts"

echo "Measurements: $artifacts/ic-measurements.json"
