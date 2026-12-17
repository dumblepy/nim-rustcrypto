## Public-only fixture bytes for the Plonky3 FRI migration AIR `(10, 2)`.
##
## The checked-in fixture under `tests/fixtures/halo2_kzg_migration/fri` is
## embedded at compile time so Native and WASI execute against exactly the same
## bytes without a filesystem preopen. Only public proof, public envelope,
## descriptor manifest and descriptor digest files are embedded. No witness,
## proving key or secret is stored in the fixture tree.

import std/os

const
  FriFixtureDir =
    currentSourcePath.parentDir / "../../../tests/fixtures/halo2_kzg_migration/fri"

  Halo2KzgMigrationFriManifestJson* =
    staticRead(FriFixtureDir / "manifest.json")

  Halo2KzgMigrationFriV2ProofText* =
    staticRead(FriFixtureDir / "v2/fixture.proof")
  Halo2KzgMigrationFriV2PublicText* =
    staticRead(FriFixtureDir / "v2/fixture.public")
  Halo2KzgMigrationFriV2DescriptorText* =
    staticRead(FriFixtureDir / "v2/fixture.descriptor")
  Halo2KzgMigrationFriV2DescriptorDigestText* =
    staticRead(FriFixtureDir / "v2/fixture.descriptor.sha256")

  Halo2KzgMigrationFriV1ProofText* =
    staticRead(FriFixtureDir / "v1/fixture.proof")
  Halo2KzgMigrationFriV1PublicText* =
    staticRead(FriFixtureDir / "v1/fixture.public")
  Halo2KzgMigrationFriV1DescriptorText* =
    staticRead(FriFixtureDir / "v1/fixture.descriptor")
  Halo2KzgMigrationFriV1DescriptorDigestText* =
    staticRead(FriFixtureDir / "v1/fixture.descriptor.sha256")

proc halo2KzgMigrationFriBytes*(text: string): seq[byte] =
  ## Converts embedded fixture text bytes into an owned byte sequence.
  result = newSeq[byte](text.len)
  if text.len > 0:
    copyMem(addr result[0], unsafeAddr text[0], text.len)

proc halo2KzgMigrationFriText*(bytes: openArray[byte]): string =
  ## Converts public bytes to a binary string for hashing.
  result = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)
