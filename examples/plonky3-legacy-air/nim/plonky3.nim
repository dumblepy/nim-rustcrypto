## Plonky3 transparent STARK profile (experimental).
##
## This is a deliberately narrow high-level API over the fixed native profile:
## Goldilocks base field, quintic extension challenge field, Poseidon2 width 12
## and the hiding FRI PCS. The verifier accepts only the compile-time
## registered AIRs below. There is no trusted setup and no SRS.
##
## Proofs and public-value envelopes are versioned canonical byte strings.
## Witness bytes are AIR-specific canonical field elements; see
## `docs/plonky3.md`.
##
## This profile has not been independently audited. Do not enable it for
## mainnet asset custody.

import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/common
import ./ffi/plonky3

const
  Plonky3ProfileId* = 0x5033_0001'u32
  Plonky3ProfileRevision* = 1'u32
  Plonky3MaxProofLen* = 1_048_576
  Plonky3DigestBytes* = 32
  Plonky3PublicEnvelopeHeaderLen* = 26

  Plonky3AirPoseidon2Preimage* = 1'u32
  Plonky3AirMerklePath1* = 2'u32
  Plonky3AirMerklePath2* = 3'u32
  Plonky3AirComposite* = 4'u32
  Plonky3AirU128Gadget* = 5'u32
  Plonky3AirU64Add* = 6'u32
  Plonky3AirU80Add* = 7'u32
  Plonky3AirHashChain* = 8'u32
  Plonky3AirU64Sub* = 9'u32

type
  Plonky3Stark* = object

proc publicValueCount*(airId: uint32): int =
  ## Number of canonical field elements in the expected-value envelope for
  ## `airId`. Unknown ids raise `ValueError`.
  case airId
  of Plonky3AirPoseidon2Preimage, Plonky3AirMerklePath1, Plonky3AirMerklePath2,
      Plonky3AirU128Gadget, Plonky3AirU64Add, Plonky3AirU80Add,
      Plonky3AirHashChain, Plonky3AirU64Sub:
    4
  of Plonky3AirComposite:
    8
  else:
    raise newException(ValueError, "Plonky3Stark: unknown AIR id " & $airId)

proc appendU32Le(output: var seq[byte]; value: uint32) =
  output.add byte(value and 0xFF'u32)
  output.add byte((value shr 8) and 0xFF'u32)
  output.add byte((value shr 16) and 0xFF'u32)
  output.add byte((value shr 24) and 0xFF'u32)

proc appendU16Le(output: var seq[byte]; value: uint16) =
  output.add byte(value and 0xFF'u16)
  output.add byte((value shr 8) and 0xFF'u16)

proc encodePublicValues*(
    T: type Plonky3Stark; airId: uint32; values: openArray[uint64]
  ): seq[byte] =
  ## Builds a `RCP3PUB1` public-value envelope from canonical field elements.
  ##
  ## Every value must be a Goldilocks element (`< 2^64 - 2^32 + 1`). The
  ## count is fixed by the AIR.
  let expected = publicValueCount(airId)
  if values.len != expected:
    raise newException(
      ValueError,
      "Plonky3Stark.encodePublicValues: expected " & $expected &
        " values for AIR " & $airId & ", got " & $values.len,
    )
  const modulus = 0xFFFF_FFFF_0000_0001'u64
  result = newSeqOfCap[byte](Plonky3PublicEnvelopeHeaderLen + values.len * 8)
  result.add "RCP3PUB1".toOpenArrayByte(0, 7)
  result.appendU16Le(1'u16)
  result.appendU32Le(Plonky3ProfileId)
  result.appendU32Le(airId)
  result.appendU32Le(Plonky3ProfileRevision)
  result.appendU32Le(uint32(values.len * 8))
  for value in values:
    if value >= modulus:
      raise newException(
        ValueError,
        "Plonky3Stark.encodePublicValues: non-canonical Goldilocks element",
      )
    for i in 0 ..< 8:
      result.add byte((value shr (i * 8)) and 0xFF'u64)

proc prove*(
    T: type Plonky3Stark;
    airId: uint32;
    witness: openArray[byte];
    expectedValues: openArray[byte];
  ): seq[byte] =
  ## Proves a registered statement using OS entropy.
  ##
  ## `witness` uses the AIR's fixed canonical schema. `expectedValues` is a
  ## `RCP3PUB1` envelope and is never derived from the witness by the prover.
  ## Malformed input raises `ValueError`; the C ABI bounds all lengths before
  ## any trace allocation.
  if witness.len == 0:
    raise newException(ValueError, "Plonky3Stark.prove: empty witness")
  if expectedValues.len == 0:
    raise newException(ValueError, "Plonky3Stark.prove: empty expected values")
  result = newSeq[byte](Plonky3MaxProofLen)
  var written: csize_t
  let status = plonky3ProveRaw(
    Plonky3ProfileId,
    airId,
    Plonky3ProfileRevision,
    bytesPtr(witness),
    csize_t(witness.len),
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
    cast[ptr uint8](addr result[0]),
    csize_t(result.len),
    addr written,
  )
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "rustcrypto_plonky3_prove")
  if written == 0 or written > csize_t(Plonky3MaxProofLen):
    raise newException(ValueError, "Plonky3Stark.prove: invalid proof length")
  result.setLen(int(written))

proc verify*(
    T: type Plonky3Stark;
    airId: uint32;
    proof: openArray[byte];
    expectedValues: openArray[byte];
  ): bool =
  ## Verifies a proof against independent expected public values.
  ##
  ## Returns `false` only for a structurally well-formed proof that fails
  ## cryptographic verification. Malformed envelopes, wrong AIR/profile/
  ## revision, non-canonical field elements and oversized inputs raise
  ## `ValueError`.
  if proof.len == 0:
    raise newException(ValueError, "Plonky3Stark.verify: empty proof")
  if proof.len > Plonky3MaxProofLen:
    raise newException(ValueError, "Plonky3Stark.verify: proof too large")
  if expectedValues.len == 0:
    raise newException(ValueError, "Plonky3Stark.verify: empty expected values")
  let status = plonky3VerifyRaw(
    Plonky3ProfileId,
    airId,
    Plonky3ProfileRevision,
    bytesPtr(proof),
    csize_t(proof.len),
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
  )
  case status
  of RustCryptoOk:
    result = true
  of RustCryptoErrVerificationFailed:
    result = false
  else:
    raiseRustCryptoStatus(status, "rustcrypto_plonky3_verify")

proc validateProof*(T: type Plonky3Stark; airId: uint32; proof: openArray[byte]): bool =
  ## Structural proof validation. This is not cryptographic verification and
  ## must not be treated as a successful proof.
  if proof.len == 0 or proof.len > Plonky3MaxProofLen:
    return false
  plonky3ProofValidateRaw(
    Plonky3ProfileId,
    airId,
    Plonky3ProfileRevision,
    bytesPtr(proof),
    csize_t(proof.len),
  ) == RustCryptoOk

proc validatePublicValues*(
    T: type Plonky3Stark; airId: uint32; expectedValues: openArray[byte]
  ): bool =
  ## Structural public-value validation.
  if expectedValues.len == 0:
    return false
  plonky3PublicValuesValidateRaw(
    Plonky3ProfileId,
    airId,
    Plonky3ProfileRevision,
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
  ) == RustCryptoOk

proc maxProofLen*(T: type Plonky3Stark): int =
  ## Maximum proof envelope length accepted by the profile.
  int(plonky3MaxProofLenRaw())
