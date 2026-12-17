## Consumer-owned typed helpers for the Plonky3 PLONK/BN254 migration AIRs
## `(11, 1)` addition, `(12, 1)` multiplication/addition, and
## `(13, 1)` u128 2-in/2-out value conservation.
##
## These examples live in the example package.  The descriptor digest is
## derived from the inspected canonical manifest, and the caller supplies the
## independent expected public values.  No legacy genshi/RCPLK1 bytes, proof or
## verifying key are accepted or reinterpreted.

import rustcrypto/algorithm/common
import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/ffi/sha256 as ffiSha256
import rustcrypto/algorithm/plonky3_app
import ./plonky3_app_example
import ./plonky3_app_example_provider

export plonky3_app_example
export plonky3_app_example_provider

const
  PlonkBn254AddAirId* = 11'u32
  PlonkBn254MulAddAirId* = 12'u32
  PlonkBn254U128AirId* = 13'u32
  PlonkBn254MigrationAirRevision* = 1'u32

  PlonkBn254AddPublicFields* = 1
  PlonkBn254MulAddPublicFields* = 1
  PlonkBn254U128PublicFields* = 16

  PlonkBn254AddWitnessBytes* = 16
  PlonkBn254MulAddWitnessBytes* = 16
  PlonkBn254U128WitnessBytes* = 64

  PlonkBn254DescriptorMagic* = "RCP3AIR2"

type
  PlonkBn254MigrationAir* = object

proc sha256Bytes(data: openArray[byte]): array[32, byte] =
  let status = ffiSha256.sha256Raw(
    bytesPtr(data),
    csize_t(data.len),
    cast[ptr uint8](addr result[0]),
    csize_t(result.len),
  )
  if status != RustCryptoOk:
    raise newException(ValueError, "sha256 failed with status " & $status)

proc descriptorManifest*(
    airId: uint32;
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): seq[byte] =
  ## Returns the canonical descriptor manifest for a registered migration AIR.
  Plonky3ExampleBackend.inspect(airId, revision)

proc descriptorDigest*(
    airId: uint32;
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): array[32, byte] =
  ## Computes the SHA-256 of the canonical descriptor manifest.
  result = sha256Bytes(descriptorManifest(airId, revision))

proc expectedPublicValues*(
    airId: uint32;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): seq[byte] =
  ## Independently encodes an `RCP3PUB2` envelope for the caller's expected
  ## public values.
  if descriptorDigest.len != 32:
    raise newException(ValueError, "descriptor digest must be 32 bytes")
  case airId
  of PlonkBn254AddAirId, PlonkBn254MulAddAirId:
    if fields.len != 1:
      raise newException(
        ValueError, "expected exactly 1 public field for AIR " & $airId
      )
  of PlonkBn254U128AirId:
    if fields.len != 16:
      raise newException(
        ValueError, "expected exactly 16 public limbs for AIR 13"
      )
    for index in 8 ..< 16:
      if fields[index] > 0xFFFF'u64:
        raise newException(ValueError, "public u128 limb exceeds 16 bits")
    for index in 0 ..< 8:
      if fields[index] > 0xFFFF'u64:
        raise newException(ValueError, "public u128 limb exceeds 16 bits")
  else:
    raise newException(ValueError, "unknown PLONK/BN254 migration AIR " & $airId)
  Plonky3ExampleBackend.encodePublicValues(
    airId, revision, descriptorDigest, fields
  )

proc prove*(
    airId: uint32;
    witness, expectedValues: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): Plonky3Proof =
  when Plonky3AppProverEnabled:
    Plonky3ExampleBackend.prove(airId, revision, witness, expectedValues)
  else:
    raise newException(
      ValueError, "prove is not available in a verify-only build"
    )

proc verify*(
    airId: uint32;
    proof, expectedValues: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): bool =
  Plonky3ExampleBackend.verify(airId, revision, proof, expectedValues)

proc validateProof*(
    airId: uint32;
    proof: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): bool =
  Plonky3ExampleBackend.validateProof(airId, revision, proof)

proc validatePublicValues*(
    airId: uint32;
    expectedValues: openArray[byte];
    revision: uint32 = PlonkBn254MigrationAirRevision;
  ): bool =
  Plonky3ExampleBackend.validatePublicValues(
    airId, revision, expectedValues
  )
