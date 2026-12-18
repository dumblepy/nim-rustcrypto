## Public-only fixture bytes for the legacy PLONK/BN254 -> Plonky3 FRI
## migration AIRs `(11, 1)` add, `(12, 1)` mul-add and `(13, 1)` u128
## conservation.
##
## The checked-in fixture under `tests/fixtures/plonk_bn254_migration/fri` is
## embedded at compile time so Native and WASI execute against exactly the same
## bytes without a filesystem preopen. Only public proof, public envelope,
## descriptor manifest, descriptor digest and manifest files are embedded. No
## witness, proving key, secret, RNG state or legacy RCPLK1 bytes are stored in
## the fixture tree.

import std/os

const
  FriFixtureDir =
    currentSourcePath.parentDir /
      "../../../tests/fixtures/plonk_bn254_migration/fri"

  PlonkBn254MigrationFriManifestJson* =
    staticRead(FriFixtureDir / "manifest.json")

  PlonkBn254MigrationFriAddProofText* =
    staticRead(FriFixtureDir / "add.proof")
  PlonkBn254MigrationFriAddPublicText* =
    staticRead(FriFixtureDir / "add.public")
  PlonkBn254MigrationFriAddDescriptorText* =
    staticRead(FriFixtureDir / "add.descriptor")
  PlonkBn254MigrationFriAddDescriptorDigestText* =
    staticRead(FriFixtureDir / "add.descriptor.sha256")

  PlonkBn254MigrationFriMulAddProofText* =
    staticRead(FriFixtureDir / "mul_add.proof")
  PlonkBn254MigrationFriMulAddPublicText* =
    staticRead(FriFixtureDir / "mul_add.public")
  PlonkBn254MigrationFriMulAddDescriptorText* =
    staticRead(FriFixtureDir / "mul_add.descriptor")
  PlonkBn254MigrationFriMulAddDescriptorDigestText* =
    staticRead(FriFixtureDir / "mul_add.descriptor.sha256")

  PlonkBn254MigrationFriU128ProofText* =
    staticRead(FriFixtureDir / "u128.proof")
  PlonkBn254MigrationFriU128PublicText* =
    staticRead(FriFixtureDir / "u128.public")
  PlonkBn254MigrationFriU128DescriptorText* =
    staticRead(FriFixtureDir / "u128.descriptor")
  PlonkBn254MigrationFriU128DescriptorDigestText* =
    staticRead(FriFixtureDir / "u128.descriptor.sha256")

  ## Expected fixture bytes/hashes used by Native/WASI verification suites.
  FriManifestSha256* =
    "4de8ccbf742dbe9d0c73ba7df9cd519f982c6283045eb336976f0bc0d431b8ea"
  FriAddProofBytes* = 141_019
  FriAddProofSha256* =
    "dd3c8ce24d286410a6c0fac367496a750913095d95ee108b3283277833336ab9"
  FriAddPublicSha256* =
    "6482321fd9f315528333dc23f5a9623312a0d430a614898a29d62268e5942f12"
  FriAddDescriptorSha256* =
    "ad5dcba0fd97a759cc142b86e3f001622660179fce24db592801ff0004603742"
  FriAddDigestFileSha256* =
    "c4884691f7e7865364e09cf9c93bc45ff95f47fcac9e7dd9fdf8c0c1309348c8"
  FriMulAddProofBytes* = 171_179
  FriMulAddProofSha256* =
    "2f6d1bd0afd17f6ccbc797cc4022b3a01cac98cc265e4818cdb0d7f52f321912"
  FriMulAddPublicSha256* =
    "472376e27ed6e0f7445cca289ed74cf22825f5d0c77335f851a4bf03e01b6e7b"
  FriMulAddDescriptorSha256* =
    "7fff79cad6c75a75c7d5cc17429a215a62d4308e9904f38929e6622ccae63efe"
  FriMulAddDigestFileSha256* =
    "894d2176e66c0f95870cb99b0f6d20c239fcb8680ea26a761703e9d83143ef3d"
  FriU128ProofBytes* = 234_475
  FriU128ProofSha256* =
    "0c4eb75e0a4e0ebaddc0bd7f75eabe8eda56f76fb4da30782fd8b3ec14a4e97d"
  FriU128PublicSha256* =
    "95f64d4244a235d9927cd7d2fb202e7a0a81f041bc05cf3bbf83f93024c3d062"
  FriU128DescriptorSha256* =
    "cd3a0658899e58607805701800128000c5a3ef23258853d51cf0d30e34ae715a"
  FriU128DigestFileSha256* =
    "1c72333336438ed14b54f67619e42131cc559d09634043b0741b1b5e7bf27afe"

proc plonkBn254MigrationFriBytes*(text: string): seq[byte] =
  ## Converts embedded fixture bytes into an owned byte sequence.
  result = newSeq[byte](text.len)
  if text.len > 0:
    copyMem(addr result[0], unsafeAddr text[0], text.len)

proc plonkBn254MigrationFriText*(bytes: openArray[byte]): string =
  ## Converts public bytes to a binary string for hashing/comparison.
  result = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)

proc plonkBn254MigrationFriFixtureText*(relative: string): string =
  ## Returns embedded fixture bytes as text by fixture-relative path.
  case relative
  of "manifest.json": PlonkBn254MigrationFriManifestJson
  of "add.proof": PlonkBn254MigrationFriAddProofText
  of "add.public": PlonkBn254MigrationFriAddPublicText
  of "add.descriptor": PlonkBn254MigrationFriAddDescriptorText
  of "add.descriptor.sha256": PlonkBn254MigrationFriAddDescriptorDigestText
  of "mul_add.proof": PlonkBn254MigrationFriMulAddProofText
  of "mul_add.public": PlonkBn254MigrationFriMulAddPublicText
  of "mul_add.descriptor": PlonkBn254MigrationFriMulAddDescriptorText
  of "mul_add.descriptor.sha256":
    PlonkBn254MigrationFriMulAddDescriptorDigestText
  of "u128.proof": PlonkBn254MigrationFriU128ProofText
  of "u128.public": PlonkBn254MigrationFriU128PublicText
  of "u128.descriptor": PlonkBn254MigrationFriU128DescriptorText
  of "u128.descriptor.sha256":
    PlonkBn254MigrationFriU128DescriptorDigestText
  else:
    raise newException(
      ValueError, "unknown plonk-bn254-migration FRI fixture: " & relative
    )

proc plonkBn254MigrationFriFixtureBytes*(relative: string): seq[byte] =
  plonkBn254MigrationFriBytes(plonkBn254MigrationFriFixtureText(relative))
