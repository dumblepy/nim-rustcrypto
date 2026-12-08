#!/usr/bin/env bash
# Build a tiny standalone consumer that imports the opt-in Zakura API and runs a
# cubic prepare/prove/verify roundtrip plus negative checks.
#
# This deliberately compiles a consumer *outside* the repository test tree so it
# exercises the same import + manifest resolver path a downstream project uses.
# It requires the normal vendor bundle to contain `librust_crypto_ffi_zakura.a`.
# When that archive is missing, the script builds and syncs it with the same
# cargo + build_archives + vendor-copy flow as `ci/test_zakura.sh`, without
# running the full repository test suite.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *)
    echo "unsupported zakura consumer host: $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

bundle_dir="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/release"
zakura_archive="$bundle_dir/librust_crypto_ffi_zakura.a"

if [[ ! -s "$zakura_archive" ]]; then
  echo "==> Zakura archive missing from vendor bundle; building and syncing it"
  echo "    (cargo build --features full,zakura + build_archives.py + vendor copy)"
  cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
  mkdir -p "$cargo_target_dir"
  cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
  export CARGO_TARGET_DIR="$cargo_target_dir"
  (
    cd "$crate_dir"
    cargo build --locked --release --lib --features full,zakura
    test -s "$CARGO_TARGET_DIR/release/librust_crypto_ffi.a"
    rm -rf "dist/$native_target/release"
    python3 tools/build_archives.py \
      --target "$native_target" \
      --profile release \
      --staging "$CARGO_TARGET_DIR/release/librust_crypto_ffi.a"
  )
  rm -rf "$bundle_dir"
  mkdir -p "$(dirname "$bundle_dir")"
  cp -a "$crate_dir/dist/$native_target/release" "$bundle_dir"
  rm -f "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/librust_crypto_ffi.a"
  find "$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target" -maxdepth 1 -type f \
    -name 'librust_crypto_ffi-*.a' -delete
fi

test -s "$zakura_archive" || {
  echo "zakura archive still missing after build: $zakura_archive" >&2
  exit 1
}

tmp="$(mktemp -d "${TMPDIR:-/tmp}/zakura-consumer.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

cat > "$tmp/consumer.nim" <<'NIM'
import rustcrypto/algorithm/zakura

proc smallField(value: byte): array[32, byte] =
  ## Canonical big-endian Fp encoding of a small value (fits in one byte).
  result[31] = value

proc main() =
  let x = smallField(3)
  let keys = Zakura.prepare(zcCubic, k = 8)
  defer:
    keys.release()

  let instances = Zakura.encodeInstances(zcCubic, 8, [Zakura.cubicOutput(x)])
  let proof = Zakura.prove(keys, Zakura.fieldWitness(x), instances)
  doAssert proof.bytes.len > 0, "empty proof"

  doAssert Zakura.verify(keys, proof, instances), "valid proof rejected"
  doAssert Zakura.verifyPinned(keys, keys.vkDigest(), proof, instances),
    "valid proof rejected by pinned verification"

  # Negative: a tampered proof must verify as false, not raise.
  var tamperedBytes = newSeq[byte](proof.bytes.len)
  for index in 0 ..< proof.bytes.len:
    tamperedBytes[index] = proof.bytes[index]
  tamperedBytes[^1] = tamperedBytes[^1] xor 1'u8
  let tampered = ZakuraProof(bytes: tamperedBytes)
  doAssert not Zakura.verify(keys, tampered, instances), "tampered proof accepted"

  # Negative: a proof about x=3 must not verify against the x=4 statement.
  let wrongInstances =
    Zakura.encodeInstances(zcCubic, 8, [Zakura.cubicOutput(smallField(4))])
  doAssert not Zakura.verify(keys, proof, wrongInstances),
    "proof accepted for the wrong statement"

  echo "zakura consumer PASS"

main()
NIM

echo "==> Compile and run standalone consumer ($native_target)"
cd "$repo_root"
nim c -r --hints:off --warnings:off \
  --path:"$repo_root/src" \
  -d:rustcryptoZakura \
  -o:"$tmp/consumer" \
  "$tmp/consumer.nim" | tee "$tmp/consumer.out"

grep -qx 'zakura consumer PASS' "$tmp/consumer.out" || {
  echo "consumer did not print the expected PASS line" >&2
  exit 1
}

echo "==> Zakura consumer passed ($native_target)"
