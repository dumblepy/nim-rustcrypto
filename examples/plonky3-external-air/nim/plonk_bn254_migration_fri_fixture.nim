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
    "a3d119e5ee0deff033546eaf7930848a0e99725710ddf1a3dfdb4e112392e89b"
  FriAddProofBytes* = 142_203
  FriAddProofSha256* =
    "c4f345b30164cda2322702ed07db413153c32c248892f8a51c466650013b73e7"
  FriAddPublicSha256* =
    "0fbd33a8843007f0e3be1ee6ddd37769f50518b7c1c73a4c2882dec6d76c6713"
  FriAddDescriptorSha256* =
    "7662a223aaf53cdc2e476256d2da4e5bea6ad3ba4aa40df4912a7ec58db67771"
  FriAddDigestFileSha256* =
    "25870db4004886e3ce8661e35b05936f6f9a9007c9e9e47246ab5ee7ad7a13c3"
  FriMulAddProofBytes* = 169_995
  FriMulAddProofSha256* =
    "89e8b90c182e57dc506d0de04ea7e0bf1b8085a25343085ec4245a95bd0ec82c"
  FriMulAddPublicSha256* =
    "4300906058b204d27b2cdb70d44a95c735636b3465f3ae3eb20611cee26372ee"
  FriMulAddDescriptorSha256* =
    "4ab3e5802e624534aa2ae189c2b918b372e8df796a8571873e9566eb51b5634d"
  FriMulAddDigestFileSha256* =
    "523d25f03b05d58d4338fa4f234a442fdca494c198c546d4ee031228a1125c2e"
  FriU128ProofBytes* = 235_531
  FriU128ProofSha256* =
    "474224e89e4273081775f7164e0457e8a4da24cff07010d5b6dddd7523849058"
  FriU128PublicSha256* =
    "881ef68ec08b56cb17db3d3e68e83a0d41296c84e832db84acce2b1d086156bb"
  FriU128DescriptorSha256* =
    "d01cd8ac88b6c2a65ae55e154d8822a6c59da1678fc13b39d7b11e91134650cd"
  FriU128DigestFileSha256* =
    "38db47061acb8b853e73cee219eb1a09761bee0b90c3931634a236cdbe2f1c99"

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
