## Groth16 / BLS12-381 verifier for the canonical `RCCIRB2` / `RCG16B2`
## profile (experimental, opt-in).
##
## **Status:** experimental. Not a production approval, not proof that
## BLS12-381 meets a strict 128-bit target, and not a substitute for an
## independent audit. Legacy Groth16/BN254 remains a separate deprecated API.
##
## Only the canonical `RCG16B2P` proof and `RCG16B2V` verifying-key envelopes
## with codec version 2 and profile id 2 are accepted. Revision-1
## (`RCG16B1P`/`RCG16B1V`, codec version 1) bytes are rejected fail-closed; the
## Nim layer delegates the magic/version/profile checks to the Rust verifier and
## mirrors the length constants.
##
## The caller must supply the approved verifying key independently (for example
## a build-time pin). A proof only binds to its key by digest; it cannot make an
## arbitrary key trustworthy.
##
## **Not interchangeable with BLS signatures:** the compressed G1/G2 encoding
## in this profile is arkworks' checked compressed format, not the Zcash/blst
## encoding used by `rustcrypto/algorithm/bls`.

import ./ffi/types
import ./ffi/groth16_bls12381
import ./common

const
  Groth16Bls12381FrLen* = 32
  Groth16Bls12381G1CompressedLen* = 48
  Groth16Bls12381G2CompressedLen* = 96
  Groth16Bls12381DigestLen* = 32
  Groth16Bls12381ProofLen* = 276
  Groth16Bls12381ProofHeaderLen* = 84
  Groth16Bls12381VkFixedLen* = 388
  Groth16Bls12381MaxIcLen* = 4096
  Groth16Bls12381MaxPublicInputs* = Groth16Bls12381MaxIcLen - 1
  Groth16Bls12381VkMaxLen* =
    Groth16Bls12381VkFixedLen +
      Groth16Bls12381MaxIcLen * Groth16Bls12381G1CompressedLen
  Groth16Bls12381ProfileId* = 2'u32
  Groth16Bls12381CodecVersion* = 2'u32

type
  Groth16Bls12381* = object
    ## Marker namespace type. Use `Groth16Bls12381.verify(...)`.
  Groth16Bls12381Fr* = array[Groth16Bls12381FrLen, byte]
    ## Canonical big-endian BLS12-381 `Fr`.
  Groth16Bls12381Digest* = array[Groth16Bls12381DigestLen, byte]

# BLS12-381 scalar field modulus, big-endian.
const Bls12381FrModulus = [
  0x73'u8, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48,
  0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
  0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe,
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
]

proc isCanonicalFr*(T: type Groth16Bls12381; value: Groth16Bls12381Fr): bool =
  ## Returns `true` only for canonical big-endian BLS12-381 `Fr` values.
  ## Non-canonical values are never reduced implicitly.
  for i in 0 ..< Groth16Bls12381FrLen:
    if value[i] < Bls12381FrModulus[i]:
      return true
    if value[i] > Bls12381FrModulus[i]:
      return false
  false

proc fromHexFr*(hex: string): Groth16Bls12381Fr =
  ## Parses exactly 32 bytes of hex. Canonicality is not checked here.
  fromHexDigest[Groth16Bls12381Fr](hex, Groth16Bls12381FrLen)

proc frToHex*(value: Groth16Bls12381Fr): string =
  bytesToHexString(value)

proc publicInputsBuffer(publicInputs: openArray[Groth16Bls12381Fr]): seq[byte] =
  result = newSeq[byte](publicInputs.len * Groth16Bls12381FrLen)
  for i in 0 ..< publicInputs.len:
    for j in 0 ..< Groth16Bls12381FrLen:
      result[i * Groth16Bls12381FrLen + j] = publicInputs[i][j]

proc validateVerifyingKey*(
    T: type Groth16Bls12381; verifyingKey: openArray[byte]
  ): bool =
  ## Validates the canonical `RCG16B2V` verifying-key envelope without a
  ## pairing check.
  if verifyingKey.len < Groth16Bls12381VkFixedLen or
      verifyingKey.len > Groth16Bls12381VkMaxLen:
    return false
  groth16Bls12381VkValidateRaw(
    bytesPtr(verifyingKey), csize_t(verifyingKey.len)
  ) == RustCryptoOk

proc validateProof*(
    T: type Groth16Bls12381; proof: openArray[byte]
  ): bool =
  ## Validates the canonical `RCG16B2P` proof envelope without a pairing check.
  if proof.len != Groth16Bls12381ProofLen:
    return false
  groth16Bls12381ProofValidateRaw(
    bytesPtr(proof), csize_t(proof.len)
  ) == RustCryptoOk

proc vkDigest*(
    T: type Groth16Bls12381; verifyingKey: openArray[byte]
  ): Groth16Bls12381Digest =
  ## Returns the SHA-256 digest of a complete verifying-key envelope.
  ## This is an identity helper, not key-provenance approval.
  if verifyingKey.len < Groth16Bls12381VkFixedLen or
      verifyingKey.len > Groth16Bls12381VkMaxLen:
    raise newException(
      ValueError, "Groth16Bls12381.vkDigest: invalid verifying key length"
    )
  let status = groth16Bls12381VkDigestRaw(
    bytesPtr(verifyingKey),
    csize_t(verifyingKey.len),
    cast[ptr uint8](addr result[0]),
    csize_t(result.len),
  )
  raiseRustCryptoStatus(status, "rustcrypto_groth16_bls12381_vk_digest")

proc verify*(
    T: type Groth16Bls12381;
    verifyingKey: openArray[byte];
    proof: openArray[byte];
    publicInputs: openArray[Groth16Bls12381Fr];
  ): bool =
  ## Verifies a Groth16/BLS12-381 proof against a caller-pinned verifying key.
  ##
  ## - `true`: the proof verifies.
  ## - `false`: the encodings are structurally valid but the proof does not
  ##   verify.
  ## - `ValueError`: malformed key/proof, wrong version/profile/circuit/key
  ##   binding, non-canonical field element, or a public-input count mismatch.
  if verifyingKey.len < Groth16Bls12381VkFixedLen or
      verifyingKey.len > Groth16Bls12381VkMaxLen:
    raise newException(
      ValueError, "Groth16Bls12381.verify: invalid verifying key length"
    )
  if proof.len != Groth16Bls12381ProofLen:
    raise newException(
      ValueError, "Groth16Bls12381.verify: invalid proof length"
    )
  if publicInputs.len > Groth16Bls12381MaxPublicInputs:
    raise newException(
      ValueError, "Groth16Bls12381.verify: too many public inputs"
    )
  for input in publicInputs:
    if not Groth16Bls12381.isCanonicalFr(input):
      raise newException(
        ValueError, "Groth16Bls12381.verify: non-canonical public input"
      )

  let inputBytes = publicInputsBuffer(publicInputs)
  let status = groth16Bls12381VerifyRaw(
    bytesPtr(verifyingKey),
    csize_t(verifyingKey.len),
    bytesPtr(proof),
    csize_t(proof.len),
    bytesPtr(inputBytes),
    csize_t(inputBytes.len),
    csize_t(publicInputs.len),
  )
  case status
  of RustCryptoOk:
    result = true
  of RustCryptoErrVerificationFailed:
    result = false
  of RustCryptoErrVersionMismatch:
    raise newException(
      ValueError, "Groth16Bls12381.verify: version or circuit mismatch"
    )
  of RustCryptoErrUnsupportedProfile:
    raise newException(
      ValueError, "Groth16Bls12381.verify: unsupported curve/profile"
    )
  of RustCryptoErrInvalidProofFormat:
    raise newException(
      ValueError, "Groth16Bls12381.verify: invalid proof format"
    )
  of RustCryptoErrInvalidVerifyingKey:
    raise newException(
      ValueError, "Groth16Bls12381.verify: invalid verifying key or key digest"
    )
  of RustCryptoErrInvalidPublicInputCount:
    raise newException(
      ValueError, "Groth16Bls12381.verify: public input count mismatch"
    )
  of RustCryptoErrInvalidFieldElement:
    raise newException(
      ValueError, "Groth16Bls12381.verify: non-canonical public input"
    )
  else:
    raiseRustCryptoStatus(status, "rustcrypto_groth16_bls12381_verify")

proc profileId*(T: type Groth16Bls12381): uint32 =
  ## Runtime profile id reported by the linked Rust archive.
  groth16Bls12381ProfileIdRaw()

proc codecVersion*(T: type Groth16Bls12381): uint32 =
  ## Runtime wire codec version reported by the linked Rust archive.
  groth16Bls12381CodecVersionRaw()

proc parseFrHex*(T: type Groth16Bls12381; hex: string): Groth16Bls12381Fr =
  ## Parses and canonicality-checks a 32-byte big-endian scalar hex string.
  result = fromHexDigest[Groth16Bls12381Fr](hex, Groth16Bls12381FrLen)
  if not Groth16Bls12381.isCanonicalFr(result):
    raise newException(
      ValueError, "Groth16Bls12381: non-canonical field element: " & hex
    )
