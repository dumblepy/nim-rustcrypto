#!/usr/bin/env bash
# Cold/warm target benchmark for the experimental Groth16/BLS12-381 profile.
#
# Targets:
#   - Node WASM smoke (sanity; not a browser or ICP measurement),
#   - Chromium single-thread Worker prove + WASI verify statistics,
#   - local PocketIC verify-only canister instruction/cycle/memory statistics.
#
# The driver reuses already-built artifacts when present:
#   - committed fixture: tests/fixtures/groth16_bls12381_v1.hex
#   - fixture-derived circuit/PK/VK: BLS12381_ARTIFACT_DIR or an existing
#     evidence artifacts directory or /tmp/opencode/bls-artifacts
#   - WASI verifier and ICP canister: $CARGO_TARGET_DIR wasm release outputs
#   - browser wasm-bindgen pkg: web/groth16-bls12381-prover/pkg
# Only missing pieces are built. A missing browser/PocketIC environment is
# reported as NOT MEASURED; no browser or ICP number is claimed unless it ran.
#
# Usage:
#   bash ci/bench_groth16_bls12381_targets.sh [evidence-dir]
#
# Env:
#   BLS12381_BENCH_RUNS          measured warm runs (default 20, minimum 20)
#   BLS12381_BENCH_WARMUP        discarded warmup runs (default 2)
#   BLS12381_ARTIFACT_DIR        fixture artifact source directory
#   CARGO_TARGET_DIR             shared Cargo target directory
#
# Exit codes: 0 = all targets PASS, 1 = required prerequisite/measurement
# failure, 2 = PASS for executed targets but at least one target NOT MEASURED.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
evidence_dir="${1:-${EVIDENCE_DIR:-/tmp/opencode/groth16-bls12381-target-bench}}"
runs="${BLS12381_BENCH_RUNS:-20}"
warmup="${BLS12381_BENCH_WARMUP:-2}"

if [[ ! "$runs" =~ ^[0-9]+$ ]] || (( runs < 20 )); then
  echo "FAIL: BLS12381_BENCH_RUNS must be an integer >= 20, got '$runs'" >&2
  exit 1
fi
if [[ ! "$warmup" =~ ^[0-9]+$ ]]; then
  echo "FAIL: BLS12381_BENCH_WARMUP must be an integer >= 0, got '$warmup'" >&2
  exit 1
fi

tmp_build=""
cleanup() {
  # Never delete the caller-provided evidence directory.
  if [[ -n "$tmp_build" && -d "$tmp_build" ]]; then
    rm -rf "$tmp_build"
  fi
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

require_file() {
  [[ -s "$1" ]] || fail "missing artifact: $1"
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

ensure_wasm_target() {
  local target="$1"
  if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
      echo "Installing Rust target: $target"
      rustup target add "$target"
    fi
  fi
}

mkdir -p "$evidence_dir"
evidence_dir="$(cd "$evidence_dir" && pwd)"
web_dir="$repo_root/web/groth16-bls12381-prover"
fixture_src="$repo_root/tests/fixtures/groth16_bls12381_v1.hex"
require_file "$fixture_src"

fixture="$evidence_dir/fixture.hex"
cp -f "$fixture_src" "$fixture"

artifacts="$evidence_dir/artifacts"
mkdir -p "$artifacts"
# The benchmark scripts read the fixture from the artifact directory. Always use
# the committed fixture as the single source of truth.
cp -f "$fixture_src" "$artifacts/fixture.hex"
required_artifacts=(circuit.bin proving-key.bin verifying-key.bin proof.bin public-inputs.bin)

artifacts_ready=1
for name in "${required_artifacts[@]}"; do
  [[ -s "$artifacts/$name" ]] || artifacts_ready=0
done

artifact_src="${BLS12381_ARTIFACT_DIR:-}"
if [[ "$artifacts_ready" != "1" && -z "$artifact_src" && -d /tmp/opencode/bls-artifacts ]]; then
  artifact_src=/tmp/opencode/bls-artifacts
fi

if [[ "$artifacts_ready" != "1" && -n "$artifact_src" ]]; then
  source_ready=1
  for name in "${required_artifacts[@]}"; do
    [[ -s "$artifact_src/$name" ]] || source_ready=0
  done
  if [[ "$source_ready" == "1" ]]; then
    echo "Reusing fixture artifacts from: $artifact_src"
    for name in "${required_artifacts[@]}"; do
      cp -f "$artifact_src/$name" "$artifacts/$name"
    done
    artifacts_ready=1
  else
    echo "Artifact source is incomplete: $artifact_src" >&2
  fi
fi

cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"
wasi_verifier_src="$CARGO_TARGET_DIR/wasm32-wasip1/release/groth16_bls12381_verify_stdin.wasm"
ic_verifier_src="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/groth16_bls12381_ic_verifier.wasm"
pkg_dir="$web_dir/pkg"
pkg_js="$pkg_dir/groth16_bls12381_browser.js"
pkg_wasm="$pkg_dir/groth16_bls12381_browser_bg.wasm"

need_cargo=0
if [[ "$artifacts_ready" != "1" || ! -s "$wasi_verifier_src" || ! -s "$ic_verifier_src" || ! -s "$pkg_js" || ! -s "$pkg_wasm" ]]; then
  need_cargo=1
fi

if [[ "$need_cargo" == "1" ]]; then
  require_command cargo
fi

# Fixture generator / keygen is only needed when no complete artifact set exists.
if [[ "$artifacts_ready" != "1" ]]; then
  tmp_build="$(mktemp -d "${TMPDIR:-/tmp}/groth16-bls12381-target-bench.XXXXXX")"
  echo "Generating fixture artifacts (no complete reusable set found)"
  cd "$repo_root/rustcrypto-ffi"
  generated_fixture="$tmp_build/fixture.hex"
  cargo run --locked --release --no-default-features \
    --features groth16-bls12381-prover \
    --example groth16_bls12381_fixture -- "$generated_fixture"
  if ! cmp -s "$generated_fixture" "$fixture_src"; then
    fail "regenerated fixture does not match the committed fixture"
  fi
  cargo run --locked --release \
    --manifest-path "$web_dir/Cargo.toml" \
    --example fixture_keygen -- "$fixture_src" "$artifacts"
  for name in "${required_artifacts[@]}"; do
    require_file "$artifacts/$name"
  done
  artifacts_ready=1
fi

# Validate that the artifact circuit is exactly the committed fixture circuit.
node - "$fixture" "$artifacts/circuit.bin" <<'NODE'
const fs = require("node:fs");
const [fixturePath, circuitPath] = process.argv.slice(2);
const text = fs.readFileSync(fixturePath, "utf8");
const line = text.split("\n").find(candidate => candidate.startsWith("CIRCUIT="));
if (!line) throw new Error("committed fixture is missing CIRCUIT=");
const expected = Buffer.from(line.slice("CIRCUIT=".length), "hex");
const actual = fs.readFileSync(circuitPath);
if (!expected.equals(actual)) throw new Error("artifact circuit does not match committed fixture");
NODE

# WASI verifier (reuse if present, otherwise build once).
if [[ ! -s "$wasi_verifier_src" ]]; then
  echo "Building WASI verifier"
  ensure_wasm_target wasm32-wasip1
  cd "$repo_root/rustcrypto-ffi"
  GROTH16_BLS12381_APPROVED_VK="$artifacts/verifying-key.bin" \
    cargo build --locked --release \
    --manifest-path "$repo_root/examples/groth16-bls12381-ic-verifier/Cargo.toml" \
    --target wasm32-wasip1 --bin groth16_bls12381_verify_stdin
fi
require_file "$wasi_verifier_src"

# ICP canister (reuse if present, otherwise build once).
if [[ ! -s "$ic_verifier_src" ]]; then
  echo "Building ICP verify-only canister"
  ensure_wasm_target wasm32-unknown-unknown
  cd "$repo_root/rustcrypto-ffi"
  GROTH16_BLS12381_APPROVED_VK="$artifacts/verifying-key.bin" \
    cargo build --locked --release \
    --manifest-path "$repo_root/examples/groth16-bls12381-ic-verifier/Cargo.toml" \
    --target wasm32-unknown-unknown --lib
fi
require_file "$ic_verifier_src"

# Browser wasm-bindgen pkg (reuse if present, otherwise build once).
if [[ ! -s "$pkg_js" || ! -s "$pkg_wasm" ]]; then
  echo "Building browser wasm-bindgen pkg"
  require_command wasm-bindgen
  ensure_wasm_target wasm32-unknown-unknown
  cd "$repo_root/rustcrypto-ffi"
  cargo build --locked --release \
    --manifest-path "$web_dir/Cargo.toml" \
    --target wasm32-unknown-unknown
  wasm-bindgen "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/groth16_bls12381_browser.wasm" \
    --target web --out-dir "$pkg_dir"
fi
require_file "$pkg_js"
require_file "$pkg_wasm"

# Copy the two WebAssembly verifier artifacts into the evidence directory so
# the recorded results point at immutable local copies.
mkdir -p "$evidence_dir/wasm"
wasi_verifier="$evidence_dir/wasm/groth16_bls12381_verify_stdin.wasm"
ic_verifier="$evidence_dir/wasm/groth16_bls12381_ic_verifier.wasm"
cp -f "$wasi_verifier_src" "$wasi_verifier"
cp -f "$ic_verifier_src" "$ic_verifier"
require_file "$wasi_verifier"
require_file "$ic_verifier"

echo "Experimental Groth16/BLS12-381 target benchmark"
echo "  NOT PRODUCTION: development fixed-seed fixture; hardware NOT RECORDED."
echo "  Evidence directory: $evidence_dir"
echo "  Fixture: $fixture"
echo "  WASI verifier: $wasi_verifier"
echo "  ICP canister: $ic_verifier"
echo "  Browser pkg: $pkg_dir"

# 1. Node WASM smoke as a sanity check.
node_status="FAIL"
echo "== Node WASM smoke"
cd "$web_dir"
node node-smoke.cjs "$artifacts" "$wasi_verifier" "$fixture"
node_status="PASS"

# 2. Browser Worker statistics (optional environment).
browser_status="NOT MEASURED"
browser_reason=""
browser_ready=0
if [[ -d "$web_dir/node_modules/playwright" ]]; then
  if (cd "$web_dir" && node -e '
    const fs = require("node:fs");
    const { chromium } = require("playwright");
    const executable = chromium.executablePath();
    process.exit(fs.existsSync(executable) ? 0 : 1);
  ' >/dev/null 2>&1); then
    browser_ready=1
  else
    browser_reason="Playwright is installed but its Chromium executable is missing (run: npx playwright install chromium)"
  fi
else
  browser_reason="Playwright is not installed in web/groth16-bls12381-prover/node_modules"
fi

if [[ "$browser_ready" == "1" ]]; then
  echo "== Browser Worker statistics (warmup=$warmup, runs=$runs)"
  set +e
  BLS12381_BENCH_RUNS="$runs" BLS12381_BENCH_WARMUP="$warmup" \
    node "$web_dir/bench-worker.mjs" "$artifacts" "$wasi_verifier" \
    "$evidence_dir/browser-worker-bench.json" "$runs"
  browser_rc=$?
  set -e
  if [[ "$browser_rc" == "0" ]]; then
    browser_status="PASS"
  elif [[ "$browser_rc" == "3" ]]; then
    browser_status="NOT MEASURED"
    browser_reason="bench-worker reported that the browser environment is unavailable"
    if [[ -s "$evidence_dir/browser-worker-bench.json" ]]; then
      reported_reason="$(node -e '
        try {
          const report = require(process.argv[1]);
          if (report.reason) process.stdout.write(String(report.reason));
        } catch {}
      ' "$evidence_dir/browser-worker-bench.json")"
      [[ -z "$reported_reason" ]] || browser_reason="$reported_reason"
    fi
  else
    fail "browser Worker benchmark failed (exit $browser_rc)"
  fi
else
  echo "NOT MEASURED: browser Worker statistics. Reason: $browser_reason" >&2
fi

# 3. Local PocketIC statistics (optional environment).
ic_status="NOT MEASURED"
ic_reason=""
ic_ready=0
if (cd "$web_dir" && node -e 'require("@dfinity/pic")' >/dev/null 2>&1); then
  ic_ready=1
else
  ic_reason="@dfinity/pic is not installed in web/groth16-bls12381-prover/node_modules"
fi

if [[ "$ic_ready" == "1" ]]; then
  echo "== ICP PocketIC statistics (warmup=$warmup, runs=$runs)"
  set +e
  BLS12381_BENCH_RUNS="$runs" BLS12381_BENCH_WARMUP="$warmup" \
    node "$web_dir/bench-ic.cjs" "$artifacts" "$ic_verifier" \
    "$evidence_dir/ic-bench.json" "$runs"
  ic_rc=$?
  set -e
  if [[ "$ic_rc" == "0" ]]; then
    ic_status="PASS"
  elif [[ "$ic_rc" == "3" ]]; then
    ic_status="NOT MEASURED"
    ic_reason="bench-ic reported that the PocketIC environment is unavailable"
    if [[ -s "$evidence_dir/ic-bench.json" ]]; then
      reported_reason="$(node -e '
        try {
          const report = require(process.argv[1]);
          if (report.reason) process.stdout.write(String(report.reason));
        } catch {}
      ' "$evidence_dir/ic-bench.json")"
      [[ -z "$reported_reason" ]] || ic_reason="$reported_reason"
    fi
  else
    fail "ICP PocketIC benchmark failed (exit $ic_rc)"
  fi
else
  echo "NOT MEASURED: ICP PocketIC statistics. Reason: $ic_reason" >&2
fi

# 4. Machine-readable summary plus a short human summary.
date_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
head="$(git -C "$repo_root" rev-parse HEAD)"
node_version="$(node -v)"
rustc_version="$(rustc --version 2>/dev/null || echo 'NOT RECORDED')"

node - "$evidence_dir" "$date_utc" "$head" "$node_version" "$rustc_version" \
  "$runs" "$warmup" "$node_status" "$browser_status" "$browser_reason" \
  "$ic_status" "$ic_reason" "$fixture" "$artifacts" "$wasi_verifier" \
  "$ic_verifier" "$pkg_js" "$pkg_wasm" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const [
  dir, date, head, nodeVersion, rustcVersion, runs, warmup,
  nodeStatus, browserStatus, browserReason, icStatus, icReason,
  fixture, artifacts, wasiVerifier, icVerifier, pkgJs, pkgWasm,
] = process.argv.slice(2);

const readJson = file => {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
};
const sha256 = file => {
  try {
    return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
  } catch {
    return null;
  }
};
const browser = readJson(path.join(dir, "browser-worker-bench.json"));
const ic = readJson(path.join(dir, "ic-bench.json"));
const overall =
  nodeStatus === "PASS" && browserStatus === "PASS" && icStatus === "PASS"
    ? "PASS"
    : "PARTIAL";

const summary = {
  target: "groth16-bls12381-target-bench",
  status: overall,
  date,
  head,
  hardware: "NOT RECORDED",
  toolchain: { node: nodeVersion, rustc: rustcVersion },
  configuration: { warmup: Number(warmup), runs: Number(runs), coldSeparated: true },
  fixture: {
    path: fixture,
    sha256: sha256(fixture),
    profile: "groth16-bls12381-rccirb1-rcg16b1",
    semantics: "square: public[0] = private[0]^2 (9 = 3^2); witness 3 is synthetic",
  },
  targets: {
    nodeSmoke: { status: nodeStatus, report: path.join(dir, "artifacts/node-measurements.json") },
    browserWorker: {
      status: browserStatus,
      reason: browserReason || null,
      report: fs.existsSync(path.join(dir, "browser-worker-bench.json"))
        ? path.join(dir, "browser-worker-bench.json")
        : null,
      csv: fs.existsSync(path.join(dir, "worker-samples.csv"))
        ? path.join(dir, "worker-samples.csv")
        : null,
      environment: browser?.status === "PASS" ? browser.environment : null,
      cold: browser?.status === "PASS" ? browser.cold : null,
      warm: browser?.status === "PASS" ? browser.warm.stats : null,
      proof: browser?.status === "PASS" ? browser.proof : null,
      verification: browser?.status === "PASS" ? browser.verification : null,
    },
    icPocketIc: {
      status: icStatus,
      reason: icReason || null,
      report: fs.existsSync(path.join(dir, "ic-bench.json"))
        ? path.join(dir, "ic-bench.json")
        : null,
      csv: fs.existsSync(path.join(dir, "ic-samples.csv"))
        ? path.join(dir, "ic-samples.csv")
        : null,
      environment: ic?.status === "PASS" ? ic.environment : null,
      cold: ic?.status === "PASS" ? ic.cold : null,
      warm: ic?.status === "PASS" ? ic.warm.stats : null,
      negative: ic?.status === "PASS" ? ic.negative : null,
    },
  },
  artifacts: {
    fixtureArtifactsDir: artifacts,
    wasiVerifier: { path: wasiVerifier, sha256: sha256(wasiVerifier) },
    icCanister: { path: icVerifier, sha256: sha256(icVerifier) },
    browserPkgJs: { path: pkgJs, sha256: sha256(pkgJs) },
    browserPkgWasm: { path: pkgWasm, sha256: sha256(pkgWasm) },
  },
  evidence: {
    summary: path.join(dir, "summary.json"),
    browserJson: path.join(dir, "browser-worker-bench.json"),
    browserCsv: path.join(dir, "worker-samples.csv"),
    icJson: path.join(dir, "ic-bench.json"),
    icCsv: path.join(dir, "ic-samples.csv"),
    nodeMeasurement: path.join(dir, "artifacts/node-measurements.json"),
  },
  caveats: [
    "Development fixed-seed fixture and local PocketIC only; not a production, audit, or ceremony approval.",
    "Hardware NOT RECORDED; single-machine numbers are not a portable guarantee.",
    "Browser is a single-thread module Worker with no COOP/COEP and no SharedArrayBuffer claim.",
    "WASI verification timing is not an ICP instruction/cycle measurement.",
    "A NOT MEASURED target was not executed and must not be inferred from another target.",
  ],
};
fs.writeFileSync(path.join(dir, "summary.json"), `${JSON.stringify(summary, null, 2)}\n`);
console.log(JSON.stringify({ status: overall, summary: path.join(dir, "summary.json") }));
NODE

echo "----------------------------------------------------------------"
if [[ "$node_status" == "PASS" && "$browser_status" == "PASS" && "$ic_status" == "PASS" ]]; then
  echo "PASS: Groth16/BLS12-381 target benchmark"
  echo "  HEAD: $head"
  echo "  Node smoke: PASS ($evidence_dir/artifacts/node-measurements.json)"
  echo "  Browser Worker: PASS ($evidence_dir/browser-worker-bench.json)"
  echo "  ICP PocketIC: PASS ($evidence_dir/ic-bench.json)"
  echo "  CSV: $evidence_dir/worker-samples.csv, $evidence_dir/ic-samples.csv"
  echo "  Summary: $evidence_dir/summary.json"
  exit 0
fi

echo "PARTIAL: Groth16/BLS12-381 target benchmark (at least one target NOT MEASURED)"
echo "  HEAD: $head"
echo "  Node smoke: $node_status ($evidence_dir/artifacts/node-measurements.json)"
if [[ "$browser_status" == "PASS" ]]; then
  echo "  Browser Worker: PASS ($evidence_dir/browser-worker-bench.json)"
else
  echo "  Browser Worker: NOT MEASURED - $browser_reason"
fi
if [[ "$ic_status" == "PASS" ]]; then
  echo "  ICP PocketIC: PASS ($evidence_dir/ic-bench.json)"
else
  echo "  ICP PocketIC: NOT MEASURED - $ic_reason"
fi
echo "  Summary: $evidence_dir/summary.json"
exit 2
