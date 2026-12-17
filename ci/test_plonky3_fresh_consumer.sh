#!/usr/bin/env bash
# Fresh-consumer proof for the external Plonky3 application AIR bundle.
#
# Usage: ci/test_plonky3_fresh_consumer.sh [output-dir]
#
# The script builds the linux-x86_64 prover application bundle with
# ci/build_plonky3_application_bundle.sh, generates the shared DepositLike /
# SpendLike fixtures, and then compiles and runs a consumer whose sources live
# OUTSIDE the repository.  The consumer links only through the explicit
# example provider and the manifest (`-d:rustCryptoProfile=plonky3-app`); the
# script passes no `--passL`, no raw archive path and no aggregate
# `librust_crypto_ffi.a`.
#
# The consumer checks in the same process:
#   * DepositLike / SpendLike proof verification and one-byte tamper rejection,
#   * the `RCP3AIR2` descriptor magic,
#   * deterministic 32-byte application sponge output,
#   * SHA-256("abc") through the standard rustcrypto archive.
#
# Everything generated at runtime lives under the output directory.  The bundle
# itself is still written to rustcrypto-ffi/dist by the existing build script.
# Supported scope: linux-x86_64 prover bundle only.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"

usage() {
  echo "usage: $0 [output-dir]" >&2
}

if [[ $# -gt 1 ]]; then
  usage
  exit 2
fi

if [[ $# -eq 1 ]]; then
  out_dir="$1"
else
  out_dir="$(mktemp -d "${TMPDIR:-/tmp}/plonky3-fresh-consumer.XXXXXX")"
fi
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd -P)"

cleanup_fresh_consumer() {
  local status=$?
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup_fresh_consumer EXIT
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "fresh consumer check FAILED: cannot acquire shared archive lock" >&2
  exit 1
fi

consumer_dir="$out_dir/consumer"
fixtures="$out_dir/fixtures"
consumer_output="$out_dir/consumer-output.txt"
consumer_build_log="$out_dir/consumer-build.log"
link_cmd_log="$out_dir/link-command.log"
link_cmd_file="$out_dir/link-command.txt"
report="$out_dir/fresh-consumer-report.txt"

fail() {
  echo "fresh consumer check FAILED: $*" >&2
  exit 1
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

for tool in bash cargo nim python3; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found: $tool"
done

# The whole point is a consumer outside the repository.  Refuse an output
# directory that would put the consumer back inside the checkout.
case "$consumer_dir" in
  "$repo_root" | "$repo_root"/*)
    fail "output-dir must be outside the repository ($repo_root): $out_dir"
    ;;
esac

echo "==> Fresh consumer check"
echo "==> repo: $repo_root"
echo "==> out:  $out_dir"

# ---------------------------------------------------------------------------
# Application bundle (linux x86_64 prover)
# ---------------------------------------------------------------------------
echo "==> Build linux-x86_64 prover application bundle"
bundle_build_log="$out_dir/bundle-build.log"
if ! bash "$repo_root/ci/build_plonky3_application_bundle.sh" \
  linux-x86_64 prover >"$bundle_build_log" 2>&1; then
  cat "$bundle_build_log" >&2
  fail "application bundle build failed"
fi
bundle="$(tail -n 1 "$bundle_build_log" | tr -d '\r')"
[[ -d "$bundle" ]] || fail "build script did not print a bundle directory: $bundle"
echo "==> bundle: $bundle"

for required in manifest.json librust_crypto_ffi_plonky3_app.a \
  librust_crypto_ffi_sha256.a librust_crypto_ffi_common.a; do
  [[ -s "$bundle/$required" ]] || fail "bundle is missing $required"
done
[[ ! -e "$bundle/librust_crypto_ffi.a" ]] \
  || fail "aggregate archive librust_crypto_ffi.a must not be present"
shopt -s nullglob
legacy_archives=("$bundle"/librust_crypto_ffi-*.a)
shopt -u nullglob
if [[ ${#legacy_archives[@]} -ne 0 ]]; then
  fail "legacy target-named aggregates present: ${legacy_archives[*]}"
fi

manifest_sha256="$(sha256_file "$bundle/manifest.json")"
archive_sha256_list="$out_dir/archive-sha256.txt"
(
  cd "$bundle"
  sha256sum ./*.a | sort
) >"$archive_sha256_list"

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
echo "==> Generate DepositLike / SpendLike fixtures"
mkdir -p "$fixtures"
(
  cd "$repo_root/rustcrypto-ffi"
  cargo run --locked --release \
    --manifest-path "$repo_root/examples/plonky3-external-air/Cargo.toml" \
    --example fixtures -- "$fixtures"
)
for fixture in deposit.proof deposit.public spend.proof spend.public; do
  [[ -s "$fixtures/$fixture" ]] || fail "missing or empty fixture: $fixtures/$fixture"
done
export PLONKY3_APP_FIXTURES="$fixtures"
(
  cd "$fixtures"
  sha256sum deposit.proof deposit.public spend.proof spend.public
) >"$out_dir/fixtures-sha256.txt"

# ---------------------------------------------------------------------------
# Fresh consumer outside the repository
# ---------------------------------------------------------------------------
echo "==> Create consumer outside the repository: $consumer_dir"
mkdir -p "$consumer_dir"
cat >"$consumer_dir/consumer.nim" <<'NIM'
import std/os

import rustcrypto/algorithm/plonky3_app
import plonky3_app_example
import rustcrypto/algorithm/sha256

const
  DepositPublicLen = 62 + 17 * 8
  SpendPublicLen = 62 + 27 * 8
  Sha256Abc =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

proc readBytes(path: string): seq[byte] =
  let data = readFile(path)
  result = newSeq[byte](data.len)
  for index in 0 ..< data.len:
    result[index] = byte(ord(data[index]))

proc bytesOf(text: string): seq[byte] =
  result = newSeq[byte](text.len)
  for index in 0 ..< text.len:
    result[index] = byte(ord(text[index]))

proc rejected(verify: proc(): bool): bool =
  ## A tampered proof may either return false or raise ValueError; both are
  ## rejections.  Anything else (including a true result) fails the check.
  try:
    result = not verify()
  except ValueError:
    result = true

let fixtureDir = getEnv("PLONKY3_APP_FIXTURES")
doAssert fixtureDir.len > 0, "PLONKY3_APP_FIXTURES is not set"

let depositProof = readBytes(fixtureDir / "deposit.proof")
let depositPublic = readBytes(fixtureDir / "deposit.public")
let spendProof = readBytes(fixtureDir / "spend.proof")
let spendPublic = readBytes(fixtureDir / "spend.public")

doAssert depositPublic.len == DepositPublicLen
doAssert spendPublic.len == SpendPublicLen

# Positive verification through the split application archive.
doAssert Plonky3DepositLike.verify(depositProof, depositPublic)
echo "PASS deposit-verify"

doAssert Plonky3SpendLike.verify(spendProof, spendPublic)
echo "PASS spend-verify"

# One-byte tampering must be rejected (false or ValueError).
var alteredDeposit = depositProof
let depositIndex = alteredDeposit.len div 2
alteredDeposit[depositIndex] = alteredDeposit[depositIndex] xor 1'u8
doAssert rejected(proc(): bool =
  Plonky3DepositLike.verify(alteredDeposit, depositPublic)
)
echo "PASS deposit-tamper"

var alteredSpend = spendProof
let spendIndex = alteredSpend.len div 2
alteredSpend[spendIndex] = alteredSpend[spendIndex] xor 1'u8
doAssert rejected(proc(): bool =
  Plonky3SpendLike.verify(alteredSpend, spendPublic)
)
echo "PASS spend-tamper"

# Descriptor inspection through the same archive.
let descriptor = Plonky3DepositLike.inspect()
doAssert descriptor.len > 8
doAssert descriptor[0 ..< 8] == bytesOf("RCP3AIR2")
echo "PASS deposit-inspect"

# Deterministic application sponge over 16 zero bytes (two field elements).
let zeros = newSeq[byte](16)
let spongeA = Plonky3ExampleBackend.sponge(42'u32, zeros)
let spongeB = Plonky3ExampleBackend.sponge(42'u32, zeros)
doAssert spongeA.len == 32
doAssert spongeA == spongeB
echo "PASS sponge"

# Standard crypto coexists with the app archive in the same link.
doAssert sha256Hex("abc") == Sha256Abc
doAssert sha256("abc") == Sha256Digest.fromHex(Sha256Abc)
echo "PASS sha256"

echo "PASS consumer"
NIM

# The consumer source and the command must not smuggle a link instruction.
if grep -Eq -- '(--passL|passL|rustCrypto[A-Za-z]*Archive|librust_crypto_ffi)' \
  "$consumer_dir/consumer.nim"; then
  fail "consumer source must not use passL or a raw archive name"
fi

nim_args=(
  c -r
  --hints:off
  --warnings:off
  --path:"$repo_root/src"
  --path:"$repo_root/examples/plonky3-external-air/nim"
  -d:rustCryptoProfile=plonky3-app
  --nimcache:"$out_dir/nimcache"
  -o:"$out_dir/consumer_bin"
  consumer.nim
)
printf '%q ' nim "${nim_args[@]}" >"$out_dir/nim-command.txt"
printf '\n' >>"$out_dir/nim-command.txt"
if grep -Eq -- '(--passL|librust_crypto_ffi)' "$out_dir/nim-command.txt"; then
  fail "consumer compile command must not pass archives directly"
fi

echo "==> Compile and run consumer (cwd outside the repository)"
if ! (
  cd "$consumer_dir"
  nim "${nim_args[@]}" >"$consumer_output" 2>"$consumer_build_log"
); then
  cat "$consumer_build_log" >&2
  cat "$consumer_output" >&2
  fail "consumer compile/run failed"
fi
cat "$consumer_output"
[[ -x "$out_dir/consumer_bin" ]] || fail "consumer binary was not produced"

for marker in deposit-verify deposit-tamper spend-verify spend-tamper \
  deposit-inspect sponge sha256 consumer; do
  grep -qx "PASS $marker" "$consumer_output" \
    || fail "consumer did not print PASS $marker"
done

# ---------------------------------------------------------------------------
# Record and audit the exact link command
# ---------------------------------------------------------------------------
# Re-running Nim with --listCmd --hint:exec:on prints the real linker command.
# Nim's --listCmd still executes, but the Nim cache from the run above makes
# this a cheap relink.  --hint:exec:on is incompatible with --hints:off, so the
# audit invocation intentionally omits those display flags.
echo "==> Record exact link command"
if ! (
  cd "$consumer_dir"
  nim c --listCmd --hint:exec:on \
    --path:"$repo_root/src" \
    --path:"$repo_root/examples/plonky3-external-air/nim" \
    -d:rustCryptoProfile=plonky3-app \
    --nimcache:"$out_dir/nimcache" \
    -o:"$out_dir/consumer_bin" \
    consumer.nim
) >"$link_cmd_log" 2>&1; then
  cat "$link_cmd_log" >&2
  fail "failed to record the link command"
fi
link_cmd="$(
  grep ' \[Link\]$' "$link_cmd_log" | tail -n 1 |
    sed -e 's/^Hint: //' -e 's/ \[Link\]$//'
)"
[[ -n "$link_cmd" ]] || fail "could not extract the linker command"
printf '%s\n' "$link_cmd" >"$link_cmd_file"

if grep -Eq '(^|[^A-Za-z0-9_])librust_crypto_ffi\.a([^A-Za-z0-9_]|$)' \
  "$link_cmd_file"; then
  fail "link command contains the aggregate archive librust_crypto_ffi.a"
fi
if grep -Eq 'librust_crypto_ffi-[^[:space:]]*\.a' "$link_cmd_file"; then
  fail "link command contains a legacy target-named aggregate archive"
fi
if grep -Eq -- '(--whole-archive|--passL)' "$link_cmd_file"; then
  fail "link command contains a forbidden archive/link flag"
fi
for archive in librust_crypto_ffi_plonky3_app.a librust_crypto_ffi_sha256.a \
  librust_crypto_ffi_common.a; do
  grep -Fq -- "$bundle/$archive" "$link_cmd_file" \
    || fail "link command does not reference $bundle/$archive"
done

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
echo "==> Write report: $report"
{
  echo "plonky3 fresh consumer report"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "repo=$repo_root"
  echo "out=$out_dir"
  echo "consumer_dir=$consumer_dir"
  echo "consumer_cwd=outside repository"
  echo "target=linux-x86_64"
  echo "profile=plonky3-app"
  echo "bundle=$bundle"
  echo "bundle_manifest_sha256=$manifest_sha256"
  echo "nim=$(nim --version 2>/dev/null | head -n 1)"
  echo "rustc=$(rustc --version 2>/dev/null)"
  echo "cargo=$(cargo --version 2>/dev/null | head -n 1)"
  echo "uname=$(uname -a)"
  echo "limitation=only the linux-x86_64 prover bundle is exercised; wasm and verify-only bundles are covered elsewhere"
  echo
  echo "nim command:"
  cat "$out_dir/nim-command.txt"
  echo
  echo "exact link command:"
  cat "$link_cmd_file"
  echo
  echo "bundle archive sha256:"
  cat "$archive_sha256_list"
  echo
  echo "fixture sha256:"
  cat "$out_dir/fixtures-sha256.txt"
  echo
  echo "consumer output:"
  cat "$consumer_output"
} >"$report"

echo "==> Fresh consumer check PASS"
echo "==> report: $report"
