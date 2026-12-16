#!/usr/bin/env bash
# T16c/T16d/T16e: external-circuit verify-only closure and consumer gate.
#
# Consumer-owned compile-time circuits:
#   * 0x2_0002 two-path-u128       (k=14)
#   * 0x2_0003 two-path-u128-prf   (k=14)
#   * 0x2_0004 prf                 (k=8)
#
# This gate is intentionally separate from the prover-enabled external gate
# (`ci/test_zakura_external_nim.sh`).  It builds the example staticlib with
# `--features verify-only` for:
#   * Native linux-x86_64,
#   * wasm32-wasip1 (WASI_SDK_PATH / WASMER; executed with Wasmer),
#   * wasm32-unknown-unknown (Bare S3 link-only, never executed).
#
# Root contracts are deliberately separate:
#   * Prover ABI roots (the existing 15-symbol contract):
#       three profiles x {prepare, prove, verify, verify_pinned, instances}.
#   * Verify-only ABI roots (actual expected set):
#       the same 15 literal C ABI roots remain exported by the macro, but the
#       three `_prove` roots are unsupported ABI stubs returning status 27
#       (UNSUPPORTED_PROFILE) without keygen/prover work.  Dedicated consumer
#       calls with a non-null output buffer verify that exact status and that
#       output/length are untouched.  The archive/final wasm must not contain
#       create_proof/keygen_pk/Prover/PK/secret RNG internals; upstream VK
#       keygen helpers (for example keygen_vk / SynthesisBackend /
#       WitnessCollection / AdviceWitness) are allowed for verifier prepare.
#
# Both Native and WASI run the same Nim consumer source
# (`examples/zakura-external-circuit/nim/verifyonly_consumer.nim`) against the
# checked-in public fixtures.  The k=14 measurements are bounded by a
# fail-closed timeout (default 600 s per process; override with the validated
# ZAKURA_EXTERNAL_VERIFYONLY_TIMEOUT).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
example="$repo_root/examples/zakura-external-circuit"
fixture_dir="$repo_root/tests/fixtures/zakura/external"

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

fail() {
  printf 'test_zakura_external_verifyonly: ERROR: %s\n' "$*" >&2
  exit 1
}

for tool in cargo rustc python3 timeout nim nm; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found on PATH: $tool"
done
unset CARGO_TARGET_DIR

wasi_validate_toolchain

run_timeout="${ZAKURA_EXTERNAL_VERIFYONLY_TIMEOUT:-600}"
if ! [[ "$run_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "ZAKURA_EXTERNAL_VERIFYONLY_TIMEOUT must be a positive integer: $run_timeout"
fi
[[ "$run_timeout" -ge 300 ]] || fail "timeout too small for measured k=14 verify-only prepare (minimum 300s): $run_timeout"

run_limited() {
  local seconds="$1"
  shift
  timeout --signal=TERM --kill-after=15 "$seconds" "$@"
}

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/zakura-external-verifyonly.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
[[ -x "$llvm_nm" ]] || fail "WASI SDK llvm-nm missing: $llvm_nm"
rust_sysroot="$(rustc --print sysroot)"
rust_host="$(rustc -vV | sed -n 's/^host: //p')"
rust_bin="$rust_sysroot/lib/rustlib/$rust_host/bin"
rust_lld="$rust_bin/rust-lld"
rust_llvm_nm="$rust_bin/llvm-nm"
[[ -x "$rust_lld" ]] || fail "rust-lld missing: $rust_lld"
[[ -x "$rust_llvm_nm" ]] || fail "llvm-nm missing: $rust_llvm_nm"

helper_manifest="$example/nim/zakura_external_verifyonly_manifest.json"
prover_manifest="$example/nim/zakura_external_prf_manifest.json"
[[ -f "$helper_manifest" ]] || fail "verify-only consumer manifest missing: $helper_manifest"
[[ -f "$prover_manifest" ]] || fail "prover consumer manifest missing: $prover_manifest"

echo "==> validating checked-in public fixtures and manifests"
python3 "$repo_root/ci/validate_zakura_verifyonly_fixtures.py" \
  "$repo_root/tests/fixtures/zakura/verifyonly"
python3 - "$fixture_dir" <<'PY'
import hashlib
import json
import os
import sys

root = os.path.abspath(sys.argv[1])
manifest = json.load(open(os.path.join(root, "manifest.json"), encoding="utf-8"))
if manifest.get("schemaVersion") != 1 or manifest.get("revision") != "zakura-external-consumer-fixtures-v1":
    raise SystemExit("external fixture manifest header mismatch")
if "witness" not in manifest.get("witness_policy", "").lower():
    raise SystemExit("external fixture manifest missing no-witness policy")
circuits = manifest.get("circuits")
if not isinstance(circuits, dict) or len(circuits) != 3:
    raise SystemExit("external fixture manifest must contain 3 circuits")
for name, entry in circuits.items():
    for kind in ("proof", "instances", "vk_digest", "params_digest"):
        meta = entry[kind]
        filename = meta["file"]
        if "witness" in filename.lower() or "/" in filename:
            raise SystemExit(f"{name}: forbidden fixture file {filename}")
        path = os.path.join(root, filename)
        if not os.path.isfile(path):
            raise SystemExit(f"{name}: missing fixture {filename}")
        data = open(path, "rb").read()
        if len(data) != meta["bytes"] or hashlib.sha256(data).hexdigest() != meta["sha256"]:
            raise SystemExit(f"{name}: {kind} fixture bytes/hash mismatch")
print("external fixture manifest ok: 3 circuits, no witness/PK files")
PY

echo "==> build external verify-only staticlibs (native, wasi, bare)"
target_dir="$example/target/verifyonly"
(
  cd "$example"
  run_limited 900 cargo build --locked --release --lib --features verify-only \
    --target-dir "$target_dir"
  run_limited 900 cargo build --locked --release --lib --features verify-only \
    --target wasm32-wasip1 --target-dir "$target_dir"
  run_limited 900 cargo build --locked --release --lib --features verify-only \
    --target wasm32-unknown-unknown --target-dir "$target_dir"
)

native_archive="$target_dir/release/libzakura_external_circuit.a"
wasi_archive="$target_dir/wasm32-wasip1/release/libzakura_external_circuit.a"
bare_archive="$target_dir/wasm32-unknown-unknown/release/libzakura_external_circuit.a"
for archive in "$native_archive" "$wasi_archive" "$bare_archive"; do
  [[ -s "$archive" ]] || fail "verify-only consumer staticlib missing: $archive"
done

echo "==> check resolver target selection (prover manifest untouched)"
for target in linux-x86_64 wasm32-wasip1 wasm32-unknown-unknown; do
  case "$target" in
    linux-x86_64) expected="$native_archive"; expected_prover="$example/target/release/libzakura_external_circuit.a" ;;
    wasm32-wasip1) expected="$wasi_archive"; expected_prover="$example/target/wasm32-wasip1/release/libzakura_external_circuit.a" ;;
    wasm32-unknown-unknown) expected="$bare_archive"; expected_prover="" ;;
  esac
  resolved="$(python3 "$example/nim/resolve_external_manifest.py" "$helper_manifest" --target "$target")"
  case "$resolved" in
    "$expected"|"$expected "*) ;;
    *) fail "verify-only manifest selected unexpected archive for $target: $resolved" ;;
  esac
  if [[ -n "$expected_prover" ]]; then
    resolved_prover="$(python3 "$example/nim/resolve_external_manifest.py" "$prover_manifest" --target "$target")"
    case "$resolved_prover" in
      "$expected_prover"|"$expected_prover "*) ;;
      *) fail "prover manifest was changed for $target: $resolved_prover" ;;
    esac
  fi
done

# Prover ABI contract remains the existing 15 literal roots; verify-only keeps
# the same archive C ABI surface with prove roots as unsupported stubs.
# Independent contract A: prover-enabled archive exposes all 15 roots with
# working prove implementations (checked by ci/test_zakura_external_nim.sh).
prover_abi_roots="$(
  printf '%s\n' \
    zakura_external_two_path_u128_prepare \
    zakura_external_two_path_u128_prove \
    zakura_external_two_path_u128_verify \
    zakura_external_two_path_u128_verify_pinned \
    zakura_external_two_path_u128_instances \
    zakura_external_prf_prepare \
    zakura_external_prf_prove \
    zakura_external_prf_verify \
    zakura_external_prf_verify_pinned \
    zakura_external_prf_instances \
    zakura_external_prf_unit_prepare \
    zakura_external_prf_unit_prove \
    zakura_external_prf_unit_verify \
    zakura_external_prf_unit_verify_pinned \
    zakura_external_prf_unit_instances | sort -u
)"
# Independent contract B: verify-only archive keeps the same 15 literal C ABI
# roots for ABI compatibility, with *_prove as unsupported status-27 stubs
# (runtime-verified by verifyonly_consumer.nim; not prover-capable roots).
verifyonly_expected_roots="$(
  printf '%s\n' \
    zakura_external_two_path_u128_prepare \
    zakura_external_two_path_u128_prove \
    zakura_external_two_path_u128_verify \
    zakura_external_two_path_u128_verify_pinned \
    zakura_external_two_path_u128_instances \
    zakura_external_prf_prepare \
    zakura_external_prf_prove \
    zakura_external_prf_verify \
    zakura_external_prf_verify_pinned \
    zakura_external_prf_instances \
    zakura_external_prf_unit_prepare \
    zakura_external_prf_unit_prove \
    zakura_external_prf_unit_verify \
    zakura_external_prf_unit_verify_pinned \
    zakura_external_prf_unit_instances | sort -u
)"
[[ "$prover_abi_roots" == "$verifyonly_expected_roots" ]] || \
  fail "prover/verify-only ABI root contract declarations diverged"

echo "==> check external verify-only archive roots and forbidden symbols"
scan_archive_symbols() {
  local archive="$1" tool="$2" label="$3" roots_file="$4"
  "$tool" -g --defined-only "$archive" > "$tmp/$label.nm" 2>/dev/null ||
    fail "symbol scan failed for $label: $archive"
  awk '$3 ~ /^zakura_external_/ {print $3}' "$tmp/$label.nm" | sort -u > "$roots_file"
  local actual
  actual="$(cat "$roots_file")"
  [[ "$actual" == "$verifyonly_expected_roots" ]] || {
    printf 'verify-only external roots mismatch for %s:\n%s\n' "$label" "$actual" >&2
    fail "verify-only external roots mismatch for $label"
  }
  # Prove roots remain as ABI stubs in the archive (documented separately from
  # the 15-symbol prover root contract above).
  local prove_count
  prove_count="$(grep -c '_prove$' "$roots_file" || true)"
  [[ "$prove_count" == "3" ]] ||
    fail "$label: expected 3 archive prove ABI stubs, found $prove_count"

  python3 - "$tmp/$label.nm" "$label" <<'PY'
import re
import sys

path, label = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8", errors="replace").read()
# Rust mangled/global names may be demangled partially; inspect raw and
# demangled if rustfilt is available. High-confidence forbidden internals:
forbidden = re.compile(
    r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|random_cb|Prover)"
)
hits = sorted({line.split()[-1] for line in text.splitlines()
               if line.strip() and forbidden.search(line)})
if hits:
    raise SystemExit(f"{label}: forbidden prover/PK/secret-RNG symbols: {hits[:8]}")
allowed_helpers = ("keygen_vk", "SynthesisBackend", "WitnessCollection", "AdviceWitness")
helper_hits = sorted({line.split()[-1] for line in text.splitlines()
                      if line.strip() and any(t in line for t in allowed_helpers)})
if helper_hits:
    preview = ", ".join(hit[:80] for hit in helper_hits[:3])
    print(f"{label}: allowed upstream VK/prepare helpers present ({len(helper_hits)}; e.g. {preview})")
print(f"{label}: forbidden prover/PK/secret-RNG symbols absent")
PY
}
scan_archive_symbols "$native_archive" nm native "$tmp/roots-native.txt"
scan_archive_symbols "$wasi_archive" "$llvm_nm" wasi "$tmp/roots-wasi.txt"
scan_archive_symbols "$bare_archive" "$llvm_nm" bare "$tmp/roots-bare.txt"

echo "==> confirm core verify-only archives exclude consumer-owned roots"
checked_core=0
for target in linux-x86_64 wasm32-unknown-unknown wasm32-wasip1; do
  bundle="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$target/zakura-verify-only"
  [[ -d "$bundle" ]] || continue
  tool=nm
  if [[ "$target" != "linux-x86_64" ]]; then tool="$llvm_nm"; fi
  shopt -s nullglob
  archives=("$bundle"/librust_crypto_ffi_*.a)
  shopt -u nullglob
  ((${#archives[@]} > 0)) || fail "core verify-only bundle has no archives: $bundle"
  "$tool" -g --defined-only "${archives[@]}" > "$tmp/core-$target.nm" 2>/dev/null ||
    fail "core archive symbol scan failed: $target"
  if grep -q 'zakura_external_' "$tmp/core-$target.nm"; then
    fail "core verify-only archive contains consumer-owned external roots: $target"
  fi
  python3 - "$tmp/core-$target.nm" "core-$target" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
forbidden = re.compile(r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng)")
hits = sorted({line.split()[-1] for line in text.splitlines()
               if line.strip() and forbidden.search(line)})
if hits:
    raise SystemExit(f"{sys.argv[2]}: forbidden symbols in core verify-only archive: {hits[:8]}")
PY
  checked_core=$((checked_core + 1))
  echo "core verify-only isolation ok ($target)"
done
[[ "$checked_core" -ge 1 ]] || fail "no core verify-only archive bundle found for isolation check"

echo "==> compile and run Native verify-only consumer (same source as WASI)"
native_bin="$tmp/external_verifyonly_consumer_native"
if ! (
  cd "$repo_root"
  "$NIM_BIN" c --hints:off --warnings:off --path:"$repo_root/src" \
    --path:"$example/nim" -d:release -d:zakuraExternalVerifyOnly \
    -o:"$native_bin" "$example/nim/verifyonly_consumer.nim"
) >"$tmp/nim-native-build.log" 2>&1; then
  cat "$tmp/nim-native-build.log" >&2
  fail "Native verify-only consumer compile failed"
fi
[[ -x "$native_bin" ]] || fail "Native verify-only consumer binary missing"

validate_consumer_log() {
  local log="$1" label="$2"
  [[ -s "$log" ]] || { cat "$log" >&2; fail "$label: empty consumer log"; }
  if grep -q 'EXTERNAL_VERIFYONLY_FAIL' "$log"; then
    cat "$log" >&2
    fail "$label: check failure marker present"
  fi
  local executed failed_count pass_count profile_lines
  executed="$(awk '$1 == "EXTERNAL_VERIFYONLY_TESTS_EXECUTED" && NF == 2 {count++; value=$2} END {if (count == 1) print value; else print ""}' "$log")"
  failed_count="$(awk '$1 == "EXTERNAL_VERIFYONLY_TESTS_FAILED" && NF == 2 {count++; value=$2} END {if (count == 1) print value; else print ""}' "$log")"
  pass_count="$(grep -c '^NIM_EXTERNAL_VERIFYONLY=PASS$' "$log" || true)"
  profile_lines="$(grep -c '^EXTERNAL_VERIFYONLY_PROFILE ' "$log" || true)"
  [[ "$executed" =~ ^[0-9]+$ ]] || { cat "$log" >&2; fail "$label: missing/invalid executed count"; }
  # Stable lower bound for this table-driven 3-profile fixture/negative suite.
  [[ "$executed" -ge 40 ]] || { cat "$log" >&2; fail "$label: too few checks ($executed)"; }
  [[ "$failed_count" == "0" ]] || { cat "$log" >&2; fail "$label: failed count must be 0"; }
  [[ "$pass_count" == "1" ]] || { cat "$log" >&2; fail "$label: missing/duplicate PASS marker"; }
  [[ "$profile_lines" == "3" ]] || { cat "$log" >&2; fail "$label: expected 3 profile lines"; }
  for id in 0x20002 0x20003 0x20004; do
    grep -qx "EXTERNAL_VERIFYONLY_PROFILE $id fixture=pass prove=stub27" "$log" ||
      { cat "$log" >&2; fail "$label: missing profile summary for $id"; }
  done
  echo "$label PASS: checks=$executed failed=0 profiles=3 prove=stub27"
}

native_log="$tmp/native-consumer.log"
native_start=$(date +%s)
if ! run_limited "$run_timeout" "$native_bin" >"$native_log" 2>&1; then
  cat "$native_log" >&2
  fail "Native verify-only consumer failed or timed out (${run_timeout}s)"
fi
native_elapsed=$(( $(date +%s) - native_start ))
validate_consumer_log "$native_log" "native verify-only"
echo "native verify-only elapsed=${native_elapsed}s timeout=${run_timeout}s"

echo "==> compile and run WASI verify-only consumer (same Nim source)"
wrapper_c="$tmp/wasi_main.c"
wrapper_o="$tmp/wasi_main.o"
wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"
wasi_wasm="$tmp/external_verifyonly_consumer.wasm"
if ! (
  cd "$repo_root"
  "$NIM_BIN" c \
    --os:linux --cpu:wasm32 --cc:clang \
    "--clang.exe:$WASI_CLANG" \
    "--clang.linkerexe:$WASI_CLANG" \
    "--passC:--target=wasm32-wasip1" \
    "--passC:--sysroot=$WASI_SYSROOT" \
    "--passL:--target=wasm32-wasip1" \
    "--passL:--sysroot=$WASI_SYSROOT" \
    --mm:arc --threads:off --exceptions:goto \
    -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi -d:release \
    -d:zakuraExternalVerifyOnly \
    --noMain "--passL:$wrapper_o" \
    "--path:$repo_root/src" \
    "--path:$example/nim" \
    "--nimcache:$tmp/nimcache-wasi" \
    "-o:$wasi_wasm" \
    "$example/nim/verifyonly_consumer.nim"
) >"$tmp/nim-wasi-build.log" 2>&1; then
  cat "$tmp/nim-wasi-build.log" >&2
  fail "WASI verify-only consumer compile/link failed"
fi
[[ -s "$wasi_wasm" ]] || fail "WASI verify-only consumer wasm missing"

wasi_validate_wasm_imports "$wasi_wasm"
"$llvm_nm" "$wasi_wasm" > "$tmp/wasi-consumer.nm"
if grep -Fq 'undefined_weak:' "$tmp/wasi-consumer.nm"; then
  fail "WASI verify-only consumer contains unresolved weak symbol stub"
fi
for symbol in $verifyonly_expected_roots; do
  grep -Eq "(^|[[:space:]])[tT] ${symbol}\$" "$tmp/wasi-consumer.nm" ||
    fail "WASI verify-only consumer does not define $symbol"
done
python3 - "$tmp/wasi-consumer.nm" "WASI verify-only final wasm" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
forbidden = re.compile(r"(?:create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover)")
hits = sorted({line.split()[-1] for line in text.splitlines()
               if line.strip() and forbidden.search(line)})
if hits:
    raise SystemExit(f"{sys.argv[2]}: forbidden symbols: {hits[:8]}")
print(f"{sys.argv[2]}: 15 external ABI roots present, forbidden internals absent")
PY

wasi_log="$tmp/wasi-consumer.log"
wasi_start=$(date +%s)
if ! run_limited "$run_timeout" "$WASMER_BIN" run \
    --disable-cache \
    --deny-multiple-wasi-versions \
    --stack-size=1048576 \
    "$wasi_wasm" >"$wasi_log" 2>&1; then
  cat "$wasi_log" >&2
  fail "WASI verify-only consumer failed or timed out under Wasmer (${run_timeout}s)"
fi
wasi_elapsed=$(( $(date +%s) - wasi_start ))
validate_consumer_log "$wasi_log" "WASI verify-only"
echo "wasi verify-only elapsed=${wasi_elapsed}s timeout=${run_timeout}s"

echo "==> Bare Wasm (wasm32-unknown-unknown) external verify-only final link (NOT executed)"
bare_object="$tmp/verifyonly_external_probe.o"
bare_wasm="$tmp/verifyonly_external_probe.wasm"
run_limited 300 rustc --edition=2024 --target wasm32-unknown-unknown \
  --crate-type=lib --emit=obj -C opt-level=3 -C panic=abort \
  -o "$bare_object" "$example/bare/verifyonly_probe.rs"
[[ -s "$bare_object" ]] || fail "external Bare probe object missing"
run_limited 300 "$rust_lld" -flavor wasm --no-entry --gc-sections \
  --export-memory --stack-first -z stack-size=1048576 --strip-debug -O3 \
  --export=verifyonly_external_probe \
  -o "$bare_wasm" \
  "$bare_object" "$bare_archive" "$bare_archive"
[[ -s "$bare_wasm" ]] || fail "external Bare verify-only final wasm missing"

cat > "$tmp/bare_reports.json" <<'JSON'
{"s3_scope":"bare external verify-only link-only; never executed","executed":false}
JSON
python3 "$repo_root/ci/wasm/validate_wasm.py" \
  --wasm "$bare_wasm" \
  --import-allowlist "$repo_root/ci/wasm/import_allowlist.txt" \
  --nm "$rust_llvm_nm" \
  --require-export memory \
  --require-func-export verifyonly_external_probe \
  --require-symbol rustcrypto_zakura_release \
  --require-symbol zakura_external_two_path_u128_prepare \
  --require-symbol zakura_external_two_path_u128_verify \
  --require-symbol zakura_external_two_path_u128_verify_pinned \
  --require-symbol zakura_external_two_path_u128_instances \
  --require-symbol zakura_external_prf_prepare \
  --require-symbol zakura_external_prf_verify \
  --require-symbol zakura_external_prf_verify_pinned \
  --require-symbol zakura_external_prf_instances \
  --require-symbol zakura_external_prf_unit_prepare \
  --require-symbol zakura_external_prf_unit_verify \
  --require-symbol zakura_external_prf_unit_verify_pinned \
  --require-symbol zakura_external_prf_unit_instances \
  --forbid-symbol-regex 'create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover' \
  --json-out "$tmp/bare_validation.json" >/dev/null
"$rust_llvm_nm" "$bare_wasm" > "$tmp/bare-probe.nm"
if grep -Eq '(^|[[:space:]])[tT] zakura_external_[a-z0-9_]+_prove$' "$tmp/bare-probe.nm"; then
  fail "Bare verify-only external probe unexpectedly linked unreferenced prove stub roots"
fi
echo "Bare external verify-only final link OK (12 non-prove external roots; prove stubs GC'd; not executed)"

# Existing IC verify-only consumer canisters are linked against the same Bare
# staticlib to confirm the established consumer contract still links without
# prover internals.  They are never executed (no PocketIC/ICP host runtime).
link_ic_canister() {
  local src="$1" label="$2" expected_prepare="$3"
  local obj="$tmp/$label.o" wasm="$tmp/$label.wasm" allow="$tmp/$label-imports.txt"
  run_limited 300 rustc --edition=2024 --target wasm32-unknown-unknown \
    --crate-type=lib --emit=obj -C opt-level=3 -C panic=abort \
    -o "$obj" "$src"
  run_limited 300 "$rust_lld" -flavor wasm --no-entry --gc-sections \
    --export-memory --stack-first -z stack-size=1048576 --strip-debug -O3 \
    --export=canister_init --export="canister_update verify" \
    --export="canister_update release" \
    -o "$wasm" "$obj" "$bare_archive" "$bare_archive"
  [[ -s "$wasm" ]] || fail "$label: final wasm missing"
  cat > "$allow" <<'EOF'
ic0::msg_arg_data_size
ic0::msg_arg_data_copy
ic0::msg_reply_data_append
ic0::msg_reply
ic0::performance_counter
EOF
  python3 "$repo_root/ci/wasm/validate_wasm.py" \
    --wasm "$wasm" \
    --import-allowlist "$allow" \
    --nm "$rust_llvm_nm" \
    --require-export memory \
    --require-func-export canister_init \
    --require-func-export "canister_update verify" \
    --require-func-export "canister_update release" \
    --require-symbol "$expected_prepare" \
    --require-symbol rustcrypto_zakura_release \
    --forbid-symbol-regex 'create_proof|keygen_pk|SecretWitness|new_prover_rng|prover_rng|Prover' \
    --json-out "$tmp/$label-validation.json" >/dev/null
  echo "$label final link OK (link-only, not executed)"
}
link_ic_canister \
  "$repo_root/examples/zakura-external-circuit-ic-verifier/canister.rs" \
  "ic-verifier-0x20003" \
  "zakura_external_prf_prepare"
link_ic_canister \
  "$repo_root/examples/zakura-external-circuit-ic-verifier-prf/canister.rs" \
  "ic-verifier-0x20004" \
  "zakura_external_prf_unit_prepare"

echo "external verify-only gate passed (Native + Wasmer WASI runtime; Bare link-only)"
