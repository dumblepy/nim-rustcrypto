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
# The same two range-lookup circuit shapes are also measured at larger domain
# sizes: 4-bit at k=8/10/11/12/13 and 8-bit at k=9/10/11/12/13. Each k is a
# separate pinned-VK update method (`verify_range_lookup4_k10` ...), with the
# circuit id/shape unchanged and Params/VK/PK/proof distinct.
#
# The VK for each circuit is generated natively first and then pinned into the
# wasm at build time through HALO2_IPA_COMPOSITE_*_VK. The canister never
# accepts a caller VK, witness, params, RNG, or k. It is built with the strict
# `halo2-ipa-params-artifact-required` mode on top of the verifier-only k=8..15
# artifacts, so a missing/unapproved k fails closed instead of falling back to
# runtime `ParamsIPA::new(k)` generation.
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
    -- --out-dir "$artifacts" \
    --range-lookup-ks 9,10,11,12,13 \
    --range-lookup4-ks 8,10,11,12,13
fi
for fixture in u128 merkle2 merkle2_domain chained range_lookup8 range_lookup4 \
  range_lookup4_k8 range_lookup4_k10 range_lookup4_k11 range_lookup4_k12 range_lookup4_k13 \
  range_lookup8_k9 range_lookup8_k10 range_lookup8_k11 range_lookup8_k12 range_lookup8_k13; do
  if [[ ! -f "$artifacts/$fixture.vk" || ! -f "$artifacts/$fixture.pk" || ! -f "$artifacts/$fixture.proof" || ! -f "$artifacts/$fixture.instances" ]]; then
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
HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K10_VK="$artifacts/range_lookup4_k10.vk" \
HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K11_VK="$artifacts/range_lookup4_k11.vk" \
HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K12_VK="$artifacts/range_lookup4_k12.vk" \
HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K13_VK="$artifacts/range_lookup4_k13.vk" \
HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K10_VK="$artifacts/range_lookup8_k10.vk" \
HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K11_VK="$artifacts/range_lookup8_k11.vk" \
HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K12_VK="$artifacts/range_lookup8_k12.vk" \
HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K13_VK="$artifacts/range_lookup8_k13.vk" \
  cargo build --locked --release \
    --features canister,halo2-ipa-verify-only,halo2-ipa-params-cache,halo2-ipa-params-artifact-multi-verifier-only,rustcrypto-ffi/halo2-ipa-params-artifact-required \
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
  "canister_update verify_range_lookup4" \
  "canister_update verify_range_lookup4_k10" \
  "canister_update verify_range_lookup4_k11" \
  "canister_update verify_range_lookup4_k12" \
  "canister_update verify_range_lookup4_k13" \
  "canister_update verify_range_lookup8_k10" \
  "canister_update verify_range_lookup8_k11" \
  "canister_update verify_range_lookup8_k12" \
  "canister_update verify_range_lookup8_k13"; do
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

echo "wasm symbols: $(wc -l <"$symbols") exports, six circuits + eight k-scaled range-lookup update methods present, prover absent"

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
const scalingNames = [
  "range_lookup4_k8", "range_lookup4_k10", "range_lookup4_k11", "range_lookup4_k12", "range_lookup4_k13",
  "range_lookup8_k9", "range_lookup8_k10", "range_lookup8_k11", "range_lookup8_k12", "range_lookup8_k13",
];
for (const name of scalingNames) {
  const result = report.kscaling[name];
  if (!result) throw new Error(`missing ${name} in the k-scaling report`);
  if (result.status !== 0 || result.warmStatus !== 0) {
    throw new Error(`${name} did not verify`);
  }
  if (result.tamperedProofStatus === 0 || result.wrongInstancesStatus === 0) {
    throw new Error(`${name} accepted a negative input`);
  }
  if (result.recoveryStatus !== 0) {
    throw new Error(`${name} failed a valid call after negative inputs`);
  }
}
for (const [label, result] of Object.entries(report.kscalingNegatives.crossK)) {
  if (result.status === 0) throw new Error(`cross-k/cross-width ${label} was accepted`);
}
if (report.kscalingNegatives.badEnvelopeStatus === 0) {
  throw new Error("k-scaled method accepted an impossible proof envelope length");
}
if (report.kscalingNegatives.oversizedDirectGuard.status === 0 ||
    report.kscalingNegatives.oversizedDirectGuard.copied) {
  throw new Error("k-scaled method copied/executed an oversized argument");
}
for (const entry of report.alternatingK) {
  if (entry.status !== 0) throw new Error(`alternating-k ${entry.circuit} failed`);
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
console.log(`  framing negatives: cross-circuit ${negatives.crossCircuitStatus}, cross-circuit-lookup ${negatives.crossCircuitLookupStatus}, cross-circuit-bit ${negatives.crossCircuitBitStatus}, cross-width ${negatives.crossWidthStatus}, bad-envelope ${negatives.badEnvelopeStatus}, non-canonical-magic ${negatives.nonCanonicalMagicStatus}, vk-artifact ${negatives.vkArtifactStatus}, oversized ${negatives.oversizedDirectGuard.status} (copied=${negatives.oversizedDirectGuard.copied}), oversized-lookup ${negatives.oversizedLookupGuard.status} (copied=${negatives.oversizedLookupGuard.copied})`);
console.log(`  alternating calls: ${report.alternating.map((entry) => entry.circuit + "=" + entry.instructions).join(", ")}`);
const scalingRows = Object.values(report.kscaling).sort((a, b) => a.width - b.width || a.k - b.k);
const minByWidth = {};
for (const row of scalingRows) {
  if (!(row.width in minByWidth)) minByWidth[row.width] = row;
}
console.log("  range-lookup k scaling (fresh canister per point; cold includes the Params artifact load and VK decode for that k):");
for (const row of scalingRows) {
  const min = minByWidth[row.width];
  const coldPct = (100 * Number(row.coldInstructions) / Number(min.coldInstructions)).toFixed(1);
  const warmPct = (100 * Number(row.warmInstructions) / Number(min.warmInstructions)).toFixed(1);
  console.log(`    lookup${row.width} k=${row.k} (${row.method}): VK ${row.vkBytes} B, PK ${row.pkBytes} B, proof ${row.proofBytes} B, instances ${row.instancesBytes} B`);
  console.log(`      cold ${row.coldInstructions} (${coldPct}% of k${min.k}), warm ${row.warmInstructions} (${warmPct}% of k${min.k}), memory ${row.coldMemoryPages} pages (${row.coldMemoryBytes} B), warm memory ${row.warmMemoryPages} pages`);
  console.log(`      cold update cycles ${row.coldUpdateCycles}, warm update cycles ${row.warmUpdateCycles}, tampered ${row.tamperedProofStatus}, wrong-instance ${row.wrongInstancesStatus}, recovery ${row.recoveryStatus}@${row.recoveryInstructions}`);
}
console.log(`  k-scaling framing negatives: bad-envelope ${report.kscalingNegatives.badEnvelopeStatus}, oversized ${report.kscalingNegatives.oversizedDirectGuard.status} (copied=${report.kscalingNegatives.oversizedDirectGuard.copied})`);
console.log(`  cross-k / cross-width replays: ${Object.entries(report.kscalingNegatives.crossK).map(([label, result]) => label + "=" + result.status).join(", ")}`);
console.log(`  alternating calls across k: ${report.alternatingK.map((entry) => entry.circuit + "=" + entry.instructions).join(", ")}`);
' "$artifacts"

echo "Measurements: $artifacts/ic-measurements.json"
