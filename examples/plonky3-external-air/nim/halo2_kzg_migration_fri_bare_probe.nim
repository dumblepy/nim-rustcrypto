## Freestanding Bare Wasm Nim consumer probe for the Plonky3 FRI migration
## AIR `(10, 2)` verify-only profile (`wasm32-unknown-unknown`).
##
## Build compatibility only: the module is linked and statically validated and
## is NEVER executed in Browser/Node/Wasmer/PocketIC. The exported probe calls
## the fixed checked-in fixture and reviewed descriptor pin through the real
## Nim provider API: inspect, public-values validation, proof validation and
## verify. The descriptor manifest bytes are compared against the checked-in
## reviewed pin (the same pin used by the typed Native/WASI consumer) and the
## result depends on every call so section GC retains the required verifier
## roots and drops any unreferenced prover path.
##
## The probe intentionally uses the generic typed provider plus the FFI-free FRI
## pin/fixture modules instead of importing the typed FRI consumer's SHA-256
## helper archive, keeping this example-local Bare bundle limited to the two
## official `plonky3-app-verify-only` archives (`plonky3_app` + `common`).

import ./plonky3_app_example_provider
import ./halo2_kzg_migration_fri_pin
import ./halo2_kzg_migration_fri_fixture
import rustcrypto/algorithm/plonky3_app

when Plonky3AppProverEnabled:
  {.error: "the FRI migration Bare probe must be built with plonky3-app-verify-only".}

proc nim_probe_halo2_kzg_migration_fri*(): cint {.
    exportc: "nim_probe_halo2_kzg_migration_fri", cdecl.} =
  let proof = halo2KzgMigrationFriBytes(Halo2KzgMigrationFriV2ProofText)
  let publicValues = halo2KzgMigrationFriBytes(Halo2KzgMigrationFriV2PublicText)
  let expectedDescriptor =
    halo2KzgMigrationFriBytes(Halo2KzgMigrationFriV2DescriptorText)
  let expectedDigestFile = Halo2KzgMigrationFriV2DescriptorDigestText
  let expectedDigestHex = Halo2KzgMigrationFriDescriptorDigestHex & "\n"
  let expected = Plonky3ExampleBackend.encodePublicValues(
    Halo2KzgMigrationFriAirId,
    Halo2KzgMigrationFriAirRevision,
    Halo2KzgMigrationFriDescriptorDigest,
    @[1'u64, 2'u64, 2'u64, 4'u64],
  )
  let descriptor = Plonky3ExampleBackend.inspect(
    Halo2KzgMigrationFriAirId, Halo2KzgMigrationFriAirRevision
  )
  let descriptorLenOk =
    descriptor.len == Halo2KzgMigrationFriDescriptorBytes
  let descriptorPinOk =
    descriptor == expectedDescriptor and
      expectedDigestFile == expectedDigestHex and
      expectedDescriptor.len == Halo2KzgMigrationFriDescriptorBytes
  let publicOk = Plonky3ExampleBackend.validatePublicValues(
    Halo2KzgMigrationFriAirId,
    Halo2KzgMigrationFriAirRevision,
    publicValues,
  )
  let proofOk = Plonky3ExampleBackend.validateProof(
    Halo2KzgMigrationFriAirId,
    Halo2KzgMigrationFriAirRevision,
    proof,
  )
  let verifyOk = Plonky3ExampleBackend.verify(
    Halo2KzgMigrationFriAirId,
    Halo2KzgMigrationFriAirRevision,
    proof,
    expected,
  )
  let publicMatch = publicValues == expected
  result = cint(
    ord(descriptorLenOk) + ord(descriptorPinOk) + ord(publicOk) +
      ord(proofOk) + ord(verifyOk) + ord(publicMatch) + proof.len +
      publicValues.len + expected.len + descriptor.len
  )
