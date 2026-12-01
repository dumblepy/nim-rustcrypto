#!/usr/bin/env bash
# Audit the narrow Plonky3 browser-Worker dependency graph.
#
# This script intentionally does NOT run the full browser Worker smoke
# (ci/test_plonky3_application_web.sh owns that).  It proves the repeatable
# dependency/size contract of the `minimal` feature:
#   * the normal dependency tree for `plonky3,minimal` excludes heavy
#     algorithm/prover crates,
#   * the required shared/P3 crates are still present,
#   * the graph stays below a small line-count budget,
#   * the wasm-bindgen web package still builds and remains < 4 MiB,
#   * a tiny Node smoke covers inspect/sponge and the public wasm exports.
#
# Usage: ci/test_plonky3_minimal_deps.sh [output-dir]
set -euo pipefail

usage() {
  echo "usage: $(basename "$0") [output-dir]" >&2
}

if [[ $# -gt 1 ]]; then
  usage
  exit 2
fi

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-}"
if [[ -z "$out" ]]; then
  out="$(mktemp -d)"
else
  mkdir -p "$out"
fi
out="$(cd "$out" && pwd)"

# All generated files live under "$out".  If the caller did not choose a
# CARGO_TARGET_DIR, keep Cargo's build products there too.
cargo_target="${CARGO_TARGET_DIR:-$out/cargo-target}"
mkdir -p "$cargo_target"
CARGO_TARGET_DIR="$(cd "$cargo_target" && pwd)"
export CARGO_TARGET_DIR

# The report file is created up front so failures still leave an artifact.
report="$out/minimal-deps-report.txt"
: > "$report"
tree_file="$out/minimal-deps-tree.txt"
packages_file="$out/minimal-packages.txt"
environment_file="$out/environment.txt"

# Remove only our own package output directories so a re-run cannot pass on
# stale wasm/JS from an earlier graph.
rm -rf "$out/pkg" "$out/pkg-node"

passes=0
failures=0
skips=0
pass() { printf 'PASS: %s\n' "$*" >>"$report"; passes=$((passes + 1)); }
fail() { printf 'FAIL: %s\n' "$*" >>"$report"; failures=$((failures + 1)); }
skip() { printf 'SKIP: %s\n' "$*" >>"$report"; skips=$((skips + 1)); }

# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------
rustc_version="$(rustc --version 2>&1 || true)"
cargo_version="$(cargo --version 2>&1 || true)"
wasm_bindgen_version="$(wasm-bindgen --version 2>&1 || true)"
node_version="$(node --version 2>&1 || true)"
uname_value="$(uname -a 2>&1 || true)"
date_utc="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>&1 || true)"
installed_targets="$(rustup target list --installed 2>&1 || echo '(rustup unavailable)')"

{
  echo "== Environment =="
  echo "date_utc=$date_utc"
  echo "repo=$repo"
  echo "output_dir=$out"
  echo "cargo_target_dir=$CARGO_TARGET_DIR"
  echo "uname=$uname_value"
  echo "rustc=$rustc_version"
  echo "cargo=$cargo_version"
  echo "wasm-bindgen=$wasm_bindgen_version"
  echo "node=$node_version"
  echo "installed_targets:"
  printf '%s\n' "$installed_targets" | sed 's/^/  /'
  echo
  echo "Output files:"
  echo "  report:   $report"
  echo "  tree:     $tree_file"
  echo "  packages: $packages_file"
  echo "  web pkg:  $out/pkg"
  echo "  node pkg: $out/pkg-node"
} >"$environment_file"
cat "$environment_file" >>"$report"

# ---------------------------------------------------------------------------
# Minimal normal dependency tree
# ---------------------------------------------------------------------------
tree_ok=false
if (
  cd "$repo/rustcrypto-ffi"
  cargo tree --locked --no-default-features --features plonky3,minimal \
    --edges normal --prefix none
) >"$tree_file" 2>"$out/cargo-tree.stderr"; then
  tree_ok=true
  pass "cargo tree --no-default-features --features plonky3,minimal completed"
else
  fail "cargo tree --no-default-features --features plonky3,minimal failed (see cargo-tree.stderr)"
fi

# First token of every `--prefix none` line is the package name; the second is
# `vX.Y.Z`.  Deduplicate names so a crate appearing on several paths is checked
# once.
awk 'NF { print $1 }' "$tree_file" | sort -u >"$packages_file" || true

tree_lines="$(wc -l <"$tree_file" | tr -d '[:space:]')"
unique_packages="$(wc -l <"$packages_file" | tr -d '[:space:]')"
printf 'tree_lines=%s\nunique_packages=%s\n' "$tree_lines" "$unique_packages" >>"$report"

# Heavy crates that must not be linked into the minimal Worker graph.  Matching
# is deliberately a substring match on the parsed *package name* (not on the
# whole line), so `p3-*` package names cannot accidentally match these tokens.
heavy_patterns=(
  "aes-gcm-siv"
  "aes-gcm"
  "argon2"
  "bcrypt"
  "blst"
  "blake2"
  "ark-"
  "bulletproofs"
  "chacha20poly1305"
  "curve25519-dalek"
  "ed25519-dalek"
  "ed25519"
  "genshi"
  "halo2-axiom"
  "hkdf"
  "hmac"
  "hpke"
  "k256"
  "light-poseidon"
  "merlin"
  "p256"
  "p384"
  "password-hash"
  "pbkdf2"
  "pem-rfc7468"
  "plonky2"
  "qp-plonky2-verifier"
  "rsa"
  "scrypt"
  "snark-verifier"
  "x25519-dalek"
  "x509-cert"
)

declare -a heavy_found=()
declare -a accepted_transitive=()
if [[ "$tree_ok" == true ]]; then
  while IFS= read -r package; do
    [[ -z "$package" ]] && continue
    # Explicit guard: never classify a Plonky3 crate as a heavy dependency.
    [[ "$package" == p3-* ]] && continue
    for pattern in "${heavy_patterns[@]}"; do
      if [[ "$package" == *"$pattern"* ]]; then
        heavy_found+=("$pattern -> $package")
        break
      fi
    done
  done <"$packages_file"

  # Some names in the heavy list also exist as small, unavoidable transitive
  # crates of the required minimal surface.  Reject the legacy/direct version
  # line, accept the modern transitive line, and record the reason explicitly.
  #
  #   rand_core 0.6  = legacy RNG path; rand_core 0.10 comes via rand10.
  #   chacha20 0.9   = legacy direct stream cipher; 0.10 comes via rand10's
  #                    `std_rng` (Plonky3's required RNG).
  #   const-oid 0.9  = direct X.509 OID crate; 0.10 comes via digest 0.11,
  #                    which is required by the minimal sha2/sha3 surface.
  while IFS= read -r version; do
    [[ -z "$version" ]] && continue
    case "$version" in
      v0.6.*) heavy_found+=("rand_core $version (legacy 0.6 RNG line)") ;;
      v0.10.*) accepted_transitive+=("rand_core $version (via rand10)") ;;
    esac
  done < <(awk '$1 == "rand_core" { print $2 }' "$tree_file" | sort -u)

  while IFS= read -r version; do
    [[ -z "$version" ]] && continue
    case "$version" in
      v0.9.*) heavy_found+=("chacha20 $version (legacy direct stream cipher)") ;;
      v0.10.*) accepted_transitive+=("chacha20 $version (via rand10 std_rng)") ;;
    esac
  done < <(awk '$1 == "chacha20" { print $2 }' "$tree_file" | sort -u)

  while IFS= read -r version; do
    [[ -z "$version" ]] && continue
    case "$version" in
      v0.9.*) heavy_found+=("const-oid $version (legacy direct X.509 OID crate)") ;;
      v0.10.*) accepted_transitive+=("const-oid $version (via digest 0.11 sha2/sha3)") ;;
    esac
  done < <(awk '$1 == "const-oid" { print $2 }' "$tree_file" | sort -u)

  rand_core_versions="$(awk '$1 == "rand_core" { print $2 }' "$tree_file" | sort -u | paste -sd, - || true)"
  echo "rand_core_versions=${rand_core_versions:-none}" >>"$report"
  if ((${#accepted_transitive[@]} > 0)); then
    {
      printf '%s\n' "${accepted_transitive[@]}" | sort -u | sed 's/^/accepted_transitive=/'
      echo "NOTE: accepted_transitive lines are modern transitive versions required by rand10/digest 0.11; the direct heavy 0.6/0.9 lines are rejected by this audit."
    } >>"$report"
  fi

  if ((${#heavy_found[@]} > 0)); then
    {
      echo "heavy_dependencies_found=${#heavy_found[@]}"
      printf '%s\n' "${heavy_found[@]}" | sort -u | sed 's/^/  /'
    } >>"$report"
    fail "minimal tree contains heavy crates (${#heavy_found[@]} package/pattern hits)"
  else
    echo "heavy_dependencies_found=0" >>"$report"
    pass "minimal tree contains none of the forbidden heavy crates"
  fi
else
  fail "cannot assert heavy crates because cargo tree did not complete"
fi

# Required shared/P3 surface.  Exact names for shared crates; any `p3-` prefix
# proves the Plonky3 stack survived the feature narrowing.
required_packages=(sha2 sha3 zeroize bincode)
if [[ "$tree_ok" == true ]]; then
  if awk '$1 ~ /^p3-/ { found = 1 } END { exit !found }' "$tree_file"; then
    pass "minimal tree contains p3-* crates"
  else
    fail "minimal tree is missing p3-* crates"
  fi
  for package in "${required_packages[@]}"; do
    if awk -v wanted="$package" '$1 == wanted { found = 1 } END { exit !found }' "$tree_file"; then
      pass "minimal tree contains required package: $package"
    else
      fail "minimal tree is missing required package: $package"
    fi
  done
else
  fail "cannot assert required packages because cargo tree did not complete"
fi

# A narrow graph should be a few hundred lines at most.  The full graph is
# currently ~800 lines; the P3 + SHA/SHA3/zeroize/bincode surface is expected
# to be well under 300 even with duplicate paths and host-only target entries.
max_tree_lines=300
if [[ "$tree_ok" == true ]] && ((tree_lines < max_tree_lines)); then
  pass "minimal tree line count $tree_lines is below the budget of $max_tree_lines"
else
  fail "minimal tree line count $tree_lines is not below the budget of $max_tree_lines"
fi

# ---------------------------------------------------------------------------
# Minimal wasm package and size
# ---------------------------------------------------------------------------
wasm_manifest="$repo/examples/plonky3-external-air-wasm/Cargo.toml"
wasm_package="plonky3_external_air_wasm"
wasm_file="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/${wasm_package}.wasm"
web_pkg="$out/pkg"
max_wasm_bytes=$((4 * 1024 * 1024))
section_flags=()
bindgen_ready=false

if [[ "$wasm_bindgen_version" == "wasm-bindgen 0.2.129" ]]; then
  pass "wasm-bindgen 0.2.129 is available"
  bindgen_ready=true
else
  fail "wasm-bindgen 0.2.129 is required, found: ${wasm_bindgen_version:-unavailable}"
fi

if [[ "$bindgen_ready" == true ]] && wasm-bindgen --help 2>&1 | grep -q -- '--remove-name-section'; then
  section_flags=(--remove-name-section --remove-producers-section)
fi
echo "wasm_bindgen_section_flags=${section_flags[*]:-none}" >>"$report"

build_ok=false
if (
  cd "$repo/rustcrypto-ffi"
  cargo build --locked --release --target wasm32-unknown-unknown \
    --manifest-path "$wasm_manifest"
) >"$out/cargo-build.log" 2>&1; then
  build_ok=true
  pass "minimal wasm package built with cargo build --locked --release"
else
  fail "minimal wasm package build failed (see cargo-build.log)"
  if grep -q 'cannot update the lock file' "$out/cargo-build.log"; then
    echo "NOTE: --locked was blocked by a stale lock file, usually after a concurrent Cargo.toml edit. This audit did not modify the lock; update the owning Cargo.lock and re-run for size/smoke coverage." >>"$report"
  fi
fi

web_ok=false
if [[ "$build_ok" == true && -f "$wasm_file" && "$bindgen_ready" == true ]]; then
  if wasm-bindgen --target web --out-dir "$web_pkg" \
    "${section_flags[@]}" "$wasm_file" >"$out/wasm-bindgen-web.log" 2>&1; then
    web_ok=true
    pass "wasm-bindgen --target web generated the minimal package"
  else
    fail "wasm-bindgen --target web failed (see wasm-bindgen-web.log)"
  fi
elif [[ "$build_ok" == true && ! -f "$wasm_file" ]]; then
  fail "expected wasm artifact was not produced: $wasm_file"
fi

web_wasm="$web_pkg/${wasm_package}_bg.wasm"
if [[ -f "$web_wasm" ]]; then
  wasm_size="$(wc -c <"$web_wasm" | tr -d '[:space:]')"
  wasm_size_mib="$(awk -v bytes="$wasm_size" 'BEGIN { printf "%.3f", bytes / 1048576 }')"
  {
    echo "web_wasm_bytes=$wasm_size"
    echo "web_wasm_mib=$wasm_size_mib"
    echo "web_wasm_size_limit_bytes=$max_wasm_bytes"
    wc -c "$web_wasm" | sed 's/^/  /'
  } >>"$report"
  if ((wasm_size < max_wasm_bytes)); then
    pass "minimal web wasm size $wasm_size bytes (${wasm_size_mib} MiB) is below 4 MiB"
  else
    fail "minimal web wasm size $wasm_size bytes is not below 4 MiB"
  fi
else
  fail "minimal web _bg.wasm was not produced"
fi

# Generated wasm-bindgen bindings are the stable source for the exported API.
# This check also works when the Node smoke below cannot run.
if [[ "$web_ok" == true && -f "$web_pkg/${wasm_package}.d.ts" ]]; then
  for export_name in inspect limits prove verify; do
    if grep -qE "export function ${export_name}\\(" "$web_pkg/${wasm_package}.d.ts"; then
      pass "web package exports function: $export_name"
    else
      fail "web package is missing exported function: $export_name"
    fi
  done
else
  skip "web package export check skipped because the web package was not generated"
fi

# ---------------------------------------------------------------------------
# Optional tiny Node smoke (wasm-bindgen --target nodejs)
# ---------------------------------------------------------------------------
if [[ "$build_ok" == true && -f "$wasm_file" && "$bindgen_ready" == true ]] \
  && command -v node >/dev/null 2>&1; then
  node_pkg="$out/pkg-node"
  if wasm-bindgen --target nodejs --out-dir "$node_pkg" \
    "${section_flags[@]}" "$wasm_file" >"$out/wasm-bindgen-node.log" 2>&1; then
    cat >"$out/node-smoke.cjs" <<'NODE_SMOKE'
"use strict";

const path = require("node:path");

const package_dir = process.argv[2];
const wasm = require(path.join(package_dir, "plonky3_external_air_wasm.js"));

function asBytes(value, label) {
  if (!(value instanceof Uint8Array)) {
    throw new Error(`${label} did not return Uint8Array`);
  }
  return value;
}

for (const name of ["inspect", "limits", "prove", "verify", "sponge", "merkle"]) {
  if (typeof wasm[name] !== "function") {
    throw new Error(`missing wasm export: ${name}`);
  }
}

const manifest32 = asBytes(wasm.inspect(3, 2), "inspect(3,2)");
const manifest42 = asBytes(wasm.inspect(4, 2), "inspect(4,2)");
if (manifest32.length === 0) throw new Error("inspect(3,2) returned an empty manifest");
if (manifest42.length === 0) throw new Error("inspect(4,2) returned an empty manifest");

const digest = asBytes(wasm.sponge(42, new Uint8Array(16)), "sponge(42,16)");
if (digest.length !== 32) {
  throw new Error(`sponge(42,16) returned ${digest.length} bytes, expected 32`);
}

const limits = wasm.limits(3, 2);
if (limits == null || limits.length !== 3) {
  throw new Error("limits(3,2) did not return three values");
}

console.log(
  `node smoke: inspect(3,2)=${manifest32.length}B inspect(4,2)=${manifest42.length}B sponge=32B exports=ok`
);
NODE_SMOKE
    if node "$out/node-smoke.cjs" "$node_pkg" >"$out/node-smoke.log" 2>&1; then
      pass "Node smoke: inspect/sponge/manifest and wasm exports passed"
    else
      fail "Node smoke failed (see node-smoke.log)"
    fi
  else
    fail "wasm-bindgen --target nodejs failed (see wasm-bindgen-node.log)"
  fi
elif [[ "$bindgen_ready" != true ]]; then
  skip "Node smoke skipped because wasm-bindgen 0.2.129 is unavailable"
elif ! command -v node >/dev/null 2>&1; then
  skip "Node smoke skipped because node is unavailable"
else
  skip "Node smoke skipped because the wasm build did not complete"
fi

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
{
  echo
  echo "== Result =="
  echo "PASS lines: $passes"
  echo "FAIL lines: $failures"
  echo "SKIP lines: $skips"
  if ((failures == 0)); then
    echo "RESULT: PASS"
  else
    echo "RESULT: FAIL"
  fi
  echo
  echo "== cargo tree (minimal, normal edges) =="
  if [[ -s "$tree_file" ]]; then
    cat "$tree_file"
  else
    echo "(tree unavailable)"
  fi
} >>"$report"

echo "Plonky3 minimal dependency audit report: $report"
echo "tree lines: $tree_lines (unique packages: $unique_packages, budget: < $max_tree_lines)"
if ((${#heavy_found[@]} > 0)); then
  echo "heavy crates still present:" >&2
  printf '%s\n' "${heavy_found[@]}" | sort -u | sed 's/^/  /' >&2
fi
if [[ -n "${wasm_size:-}" ]]; then
  echo "web wasm: ${wasm_size} bytes (${wasm_size_mib} MiB, limit $max_wasm_bytes)"
fi
echo "PASS=$passes FAIL=$failures SKIP=$skips"

if ((failures > 0)); then
  exit 1
fi
