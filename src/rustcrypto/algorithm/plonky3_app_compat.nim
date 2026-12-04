## Explicit compatibility provider for the bundled `plonky3_app` C ABI.
##
## The generic `plonky3_app` module no longer imports a fixed symbol prefix or
## archive.  This module is the only place that maps `AppPlonky3Stark` and the
## historical `rustcrypto_plonky3_app_*` entry points onto the generic backend.
##
## Consumers that want the old surface must import this module explicitly and
## provide the matching archive/profile selection (for example
## `-d:rustcryptoPlonky3App -d:rustCryptoProfile=plonky3-app`).  Importing the
## generic module or the `rustcrypto` umbrella alone does not pull this
## provider or its archive into the link closure.
##
## The application profile is experimental and has not been independently
## audited. Do not use it for mainnet asset custody.

import ./ffi/link
import ./ffi/plonky3_app
import ./plonky3_app

linkRustCryptoArchive("plonky3_app")

type
  ## Namespace marker for the historical application provider.
  AppPlonky3Stark* = object
  ## Compile-time compatibility provider for `rustcrypto_plonky3_app_*`.
  Plonky3AppCompatProvider* = object

type
  AppCompatBackend = Plonky3Backend[Plonky3AppCompatProvider]

template providerProfileId*(P: typedesc[Plonky3AppCompatProvider]): uint32 =
  plonky3AppProfileIdRaw()

template providerProfileRevision*(
    P: typedesc[Plonky3AppCompatProvider]
): uint32 =
  plonky3AppProfileRevisionRaw()

template providerHeaderLen*(P: typedesc[Plonky3AppCompatProvider]): csize_t =
  plonky3AppHeaderLenRaw()

template providerDigestLen*(P: typedesc[Plonky3AppCompatProvider]): csize_t =
  plonky3AppDigestLenRaw()

template providerMaxPublicFields*(
    P: typedesc[Plonky3AppCompatProvider]
): csize_t =
  plonky3AppMaxPublicFieldsRaw()

template providerMaxProofLen*(P: typedesc[Plonky3AppCompatProvider]): csize_t =
  plonky3AppMaxProofLenRaw()

when Plonky3AppProverEnabled:
  template providerHasProve*(
      P: typedesc[Plonky3AppCompatProvider]
    ): bool =
    true

template providerHasSponge*(P: typedesc[Plonky3AppCompatProvider]): bool =
  true

template providerHasMerkle*(P: typedesc[Plonky3AppCompatProvider]): bool =
  true

template providerInspect*(
    P: typedesc[Plonky3AppCompatProvider];
    airId: uint32;
    revision: uint32;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppInspectRaw(airId, revision, output, capacity, written)

template providerVerify*(
    P: typedesc[Plonky3AppCompatProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  plonky3AppVerifyRaw(
    airId, revision, proof, proofLen, expectedValues, expectedValuesLen
  )

template providerProofValidate*(
    P: typedesc[Plonky3AppCompatProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint =
  plonky3AppProofValidateRaw(airId, revision, proof, proofLen)

template providerPublicValuesValidate*(
    P: typedesc[Plonky3AppCompatProvider];
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  plonky3AppPublicValuesValidateRaw(
    airId, revision, expectedValues, expectedValuesLen
  )

template providerProve*(
    P: typedesc[Plonky3AppCompatProvider];
    airId: uint32;
    revision: uint32;
    witness: ptr uint8;
    witnessLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppProveRaw(
    airId,
    revision,
    witness,
    witnessLen,
    expectedValues,
    expectedValuesLen,
    output,
    capacity,
    written,
  )

template providerSponge*(
    P: typedesc[Plonky3AppCompatProvider];
    domain: uint32;
    message: ptr uint8;
    messageLen: csize_t;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppSpongeRaw(
    domain, message, messageLen, output, capacity, written
  )

template providerMerkle*(
    P: typedesc[Plonky3AppCompatProvider];
    left: ptr uint8;
    leftLen: csize_t;
    right: ptr uint8;
    rightLen: csize_t;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppMerkleRaw(
    left, leftLen, right, rightLen, output, capacity, written
  )

proc publicHeaderLen*(T: type AppPlonky3Stark): int =
  ## Length of the canonical `RCP3PUB2`/`RCP3PRF2` header.
  AppCompatBackend.publicHeaderLen

proc profileId*(T: type AppPlonky3Stark): uint32 =
  ## Profile id reported by the linked Rust archive.
  AppCompatBackend.profileId

proc profileRevision*(T: type AppPlonky3Stark): uint32 =
  ## Profile revision reported by the linked Rust archive.
  AppCompatBackend.profileRevision

proc headerLen*(T: type AppPlonky3Stark): int =
  ## Canonical envelope header length reported by the linked Rust archive.
  AppCompatBackend.headerLen

proc digestLen*(T: type AppPlonky3Stark): int =
  ## Goldilocks digest length in bytes reported by the linked Rust archive.
  AppCompatBackend.digestLen

proc maxPublicFields*(T: type AppPlonky3Stark): int =
  ## Maximum descriptor public-field count reported by the linked archive.
  AppCompatBackend.maxPublicFields

proc maxProofLen*(T: type AppPlonky3Stark): int =
  ## Maximum proof envelope length accepted by the application registry.
  AppCompatBackend.maxProofLen

proc abiMatchesRust*(T: type AppPlonky3Stark): bool =
  ## True when the Nim constants and the linked Rust archive agree.
  AppCompatBackend.abiMatchesRust

proc verify*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Compatibility verification through `rustcrypto_plonky3_app_verify`.
  AppCompatBackend.verify(airId, revision, proof, expectedValues)

proc verify*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed compatibility verification overload.
  AppCompatBackend.verify(airId, revision, proof, expectedValues)

when Plonky3AppProverEnabled:
  proc prove*(
      T: type AppPlonky3Stark;
      airId, revision: uint32;
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    ## Compatibility proving through `rustcrypto_plonky3_app_prove`.
    AppCompatBackend.prove(airId, revision, witness, expectedValues)

proc validateProof*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    proof: openArray[byte];
  ): bool =
  ## Compatibility structural proof validation. This is not verification.
  AppCompatBackend.validateProof(airId, revision, proof)

proc validateProof*(
    T: type AppPlonky3Stark; airId, revision: uint32; proof: Plonky3Proof
  ): bool =
  ## Typed compatibility structural proof validation.
  AppCompatBackend.validateProof(airId, revision, proof)

proc validatePublicValues*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    expectedValues: openArray[byte];
  ): bool =
  ## Compatibility structural public-value validation. Not verification.
  AppCompatBackend.validatePublicValues(airId, revision, expectedValues)

proc validatePublicValues*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed compatibility structural public-value validation.
  AppCompatBackend.validatePublicValues(airId, revision, expectedValues)

proc inspect*(
    T: type AppPlonky3Stark; airId, revision: uint32
  ): seq[byte] =
  ## Compatibility descriptor-manifest lookup.
  AppCompatBackend.inspect(airId, revision)

proc encodePublicValues*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Compatibility canonical `RCP3PUB2` envelope builder.
  AppCompatBackend.encodePublicValues(
    airId, revision, descriptorDigest, fields
  )

proc sponge*(
    T: type AppPlonky3Stark; domain: uint32; message: openArray[byte]
  ): seq[byte] =
  ## Compatibility application sponge.
  AppCompatBackend.sponge(domain, message)

proc merkle*(
    T: type AppPlonky3Stark; left, right: openArray[byte]
  ): seq[byte] =
  ## Compatibility ordered Merkle compression.
  AppCompatBackend.merkle(left, right)
