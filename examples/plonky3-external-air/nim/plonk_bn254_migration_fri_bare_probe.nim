## Freestanding Bare Wasm Nim consumer probe for the legacy PLONK/BN254 ->
## Plonky3 FRI migration AIRs `(11, 1)` addition, `(12, 1)` multiplication/add
## and `(13, 1)` u128 conservation under the `plonky3-app-verify-only` profile
## (`wasm32-unknown-unknown`).
##
## Build compatibility only: the module is linked and statically validated and
## is NEVER executed in Browser/Node/Wasmer/PocketIC. The exported probe calls
## the public-only fixtures and reviewed descriptor pins through the generic
## Nim provider API for all three AIRs: inspect, public-values validation,
## proof validation and verify against independently re-encoded expected public
## values. The inspected descriptor bytes are compared against the embedded
## descriptor fixture, its digest file and the reviewed pin constants. Every
## result is folded into the return value so section GC retains the required
## verifier roots and drops any unreferenced prover path.
##
## The probe uses the generic typed provider plus the FFI-free FRI pin/fixture
## modules instead of importing the typed FRI consumer's SHA-256 helper
## archive, keeping this example-local Bare bundle limited to the two official
## `plonky3-app-verify-only` archives (`plonky3_app` + `common`).

import ./plonky3_app_example_provider
import ./plonk_bn254_migration_fri_pin
import ./plonk_bn254_migration_fri_fixture
import rustcrypto/algorithm/plonky3_app

when Plonky3AppProverEnabled:
  {.error: "the PLONK/BN254 migration FRI Bare probe must be built with plonky3-app-verify-only".}

proc u128PublicFields(totalIn, totalOut: uint64): seq[uint64] =
  result = newSeq[uint64](16)
  for limb in 0 ..< 8:
    result[limb] = (totalIn shr (16 * limb)) and 0xFFFF'u64
    result[8 + limb] = (totalOut shr (16 * limb)) and 0xFFFF'u64

proc scoreAir(
    airId, revision: uint32;
    fields: openArray[uint64];
    expectedDigest: array[32, byte];
    expectedDescriptorHex: string;
    descriptorBytes: int;
    proof: seq[byte];
    fixturePublic: seq[byte];
    fixtureDescriptor: seq[byte];
    fixtureDescriptorDigestText: string;
  ): cint =
  let expected = Plonky3ExampleBackend.encodePublicValues(
    airId, revision, expectedDigest, fields
  )
  let descriptor = Plonky3ExampleBackend.inspect(airId, revision)
  let descriptorLenOk =
    descriptor.len == descriptorBytes and
      fixtureDescriptor.len == descriptorBytes
  let descriptorFixtureOk = descriptor == fixtureDescriptor
  let descriptorPinOk =
    fixtureDescriptorDigestText == expectedDescriptorHex & "\n"
  let publicMatch = fixturePublic == expected
  let publicOk = Plonky3ExampleBackend.validatePublicValues(
    airId, revision, expected
  )
  let fixturePublicOk = Plonky3ExampleBackend.validatePublicValues(
    airId, revision, fixturePublic
  )
  let proofOk = Plonky3ExampleBackend.validateProof(airId, revision, proof)
  let verifyOk = Plonky3ExampleBackend.verify(
    airId, revision, proof, expected
  )
  result = cint(
    ord(descriptorLenOk) + ord(descriptorFixtureOk) +
      ord(descriptorPinOk) + ord(publicMatch) + ord(publicOk) +
      ord(fixturePublicOk) + ord(proofOk) + ord(verifyOk) +
      descriptor.len + expected.len + fixturePublic.len + proof.len +
      fixtureDescriptor.len
  )

proc nim_probe_plonk_bn254_migration_fri*(): cint {.
    exportc: "nim_probe_plonk_bn254_migration_fri", cdecl.} =
  let addProof = plonkBn254MigrationFriBytes(PlonkBn254MigrationFriAddProofText)
  let addPublic =
    plonkBn254MigrationFriBytes(PlonkBn254MigrationFriAddPublicText)
  let addDescriptor =
    plonkBn254MigrationFriBytes(PlonkBn254MigrationFriAddDescriptorText)
  let mulAddProof =
    plonkBn254MigrationFriBytes(PlonkBn254MigrationFriMulAddProofText)
  let mulAddPublic =
    plonkBn254MigrationFriBytes(PlonkBn254MigrationFriMulAddPublicText)
  let mulAddDescriptor =
    plonkBn254MigrationFriBytes(PlonkBn254MigrationFriMulAddDescriptorText)
  let u128Proof =
    plonkBn254MigrationFriBytes(PlonkBn254MigrationFriU128ProofText)
  let u128Public =
    plonkBn254MigrationFriBytes(PlonkBn254MigrationFriU128PublicText)
  let u128Descriptor =
    plonkBn254MigrationFriBytes(PlonkBn254MigrationFriU128DescriptorText)

  let addScore = scoreAir(
    PlonkBn254AddAirId,
    PlonkBn254AddAirRevision,
    @[8'u64],
    PlonkBn254AddDescriptorDigest,
    PlonkBn254AddDescriptorDigestHex,
    PlonkBn254AddDescriptorBytes,
    addProof,
    addPublic,
    addDescriptor,
    PlonkBn254MigrationFriAddDescriptorDigestText,
  )
  let mulAddScore = scoreAir(
    PlonkBn254MulAddAirId,
    PlonkBn254MulAddAirRevision,
    @[18'u64],
    PlonkBn254MulAddDescriptorDigest,
    PlonkBn254MulAddDescriptorDigestHex,
    PlonkBn254MulAddDescriptorBytes,
    mulAddProof,
    mulAddPublic,
    mulAddDescriptor,
    PlonkBn254MigrationFriMulAddDescriptorDigestText,
  )
  let u128Score = scoreAir(
    PlonkBn254U128AirId,
    PlonkBn254U128AirRevision,
    u128PublicFields(18'u64, 18'u64),
    PlonkBn254U128DescriptorDigest,
    PlonkBn254U128DescriptorDigestHex,
    PlonkBn254U128DescriptorBytes,
    u128Proof,
    u128Public,
    u128Descriptor,
    PlonkBn254MigrationFriU128DescriptorDigestText,
  )
  result = cint(addScore) + cint(mulAddScore) + cint(u128Score)
