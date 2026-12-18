## Consumer-owned reviewed pin for the legacy PLONK/BN254 -> Plonky3 FRI
## migration AIRs `(11, 1)` addition, `(12, 1)` multiplication/addition and
## `(13, 1)` u128 2-in/2-out value conservation.
##
## This module contains only fixed constants and has no archive/FFI link
## dependency, so Bare Wasm probes and the Native/WASI typed consumer share
## one reviewed source without pulling any unrelated archive into a probe.
##
## Descriptor digests are the SHA-256 of the canonical `RCP3AIR2` manifest
## bytes for the reviewed AIR source in
## `examples/plonky3-external-air/src/plonk_bn254_migration.rs`. The proof or
## public envelope is never the approval root for these constants.

const
  ## Air ids and the single supported AIR revision.
  PlonkBn254AddAirId* = 11'u32
  PlonkBn254MulAddAirId* = 12'u32
  PlonkBn254U128AirId* = 13'u32
  PlonkBn254AddAirRevision* = 1'u32
  PlonkBn254MulAddAirRevision* = 1'u32
  PlonkBn254U128AirRevision* = 1'u32
  PlonkBn254MigrationAirRevision* = 1'u32

  ## Canonical public field counts.
  PlonkBn254AddPublicFieldCount* = 1
  PlonkBn254MulAddPublicFieldCount* = 1
  PlonkBn254U128PublicFieldCount* = 16

  ## Exact `RCP3PUB2` public envelope sizes (62-byte header + body).
  PlonkBn254AddPublicBytes* = 62 + PlonkBn254AddPublicFieldCount * 8
  PlonkBn254MulAddPublicBytes* = 62 + PlonkBn254MulAddPublicFieldCount * 8
  PlonkBn254U128PublicBytes* = 62 + PlonkBn254U128PublicFieldCount * 8

  ## Exact canonical witness sizes.
  PlonkBn254AddWitnessBytes* = 16
  PlonkBn254MulAddWitnessBytes* = 16
  PlonkBn254U128WitnessBytes* = 64

  ## Descriptor proof-size caps (shared 1 MiB application cap).
  PlonkBn254AddMaxProofBytes* = 1 shl 20
  PlonkBn254MulAddMaxProofBytes* = 1 shl 20
  PlonkBn254U128MaxProofBytes* = 1 shl 20

  ## Canonical `RCP3AIR2` descriptor manifest byte lengths.
  PlonkBn254AddDescriptorBytes* = 261
  PlonkBn254MulAddDescriptorBytes* = 257
  PlonkBn254U128DescriptorBytes* = 1102

  ## Reviewed descriptor manifest SHA-256 pins (64 lowercase hex).
  PlonkBn254AddDescriptorDigestHex* =
    "ad5dcba0fd97a759cc142b86e3f001622660179fce24db592801ff0004603742"
  PlonkBn254MulAddDescriptorDigestHex* =
    "7fff79cad6c75a75c7d5cc17429a215a62d4308e9904f38929e6622ccae63efe"
  PlonkBn254U128DescriptorDigestHex* =
    "cd3a0658899e58607805701800128000c5a3ef23258853d51cf0d30e34ae715a"

  ## 32-byte descriptor digest arrays matching the reviewed hex pins.
  PlonkBn254AddDescriptorDigest* = [
    0xad'u8, 0x5d'u8, 0xcb'u8, 0xa0'u8, 0xfd'u8, 0x97'u8, 0xa7'u8, 0x59'u8,
    0xcc'u8, 0x14'u8, 0x2b'u8, 0x86'u8, 0xe3'u8, 0xf0'u8, 0x01'u8, 0x62'u8,
    0x26'u8, 0x60'u8, 0x17'u8, 0x9f'u8, 0xce'u8, 0x24'u8, 0xdb'u8, 0x59'u8,
    0x28'u8, 0x01'u8, 0xff'u8, 0x00'u8, 0x04'u8, 0x60'u8, 0x37'u8, 0x42'u8,
  ]
  PlonkBn254MulAddDescriptorDigest* = [
    0x7f'u8, 0xff'u8, 0x79'u8, 0xca'u8, 0xd6'u8, 0xc7'u8, 0x5a'u8, 0x75'u8,
    0xc7'u8, 0xd5'u8, 0xcc'u8, 0x17'u8, 0x42'u8, 0x9a'u8, 0x21'u8, 0x5a'u8,
    0x62'u8, 0xd4'u8, 0x30'u8, 0x8e'u8, 0x99'u8, 0x04'u8, 0xf3'u8, 0x89'u8,
    0x29'u8, 0xe6'u8, 0x62'u8, 0x2c'u8, 0xca'u8, 0xe6'u8, 0x3e'u8, 0xfe'u8,
  ]
  PlonkBn254U128DescriptorDigest* = [
    0xcd'u8, 0x3a'u8, 0x06'u8, 0x58'u8, 0x89'u8, 0x9e'u8, 0x58'u8, 0x60'u8,
    0x78'u8, 0x05'u8, 0x70'u8, 0x18'u8, 0x00'u8, 0x12'u8, 0x80'u8, 0x00'u8,
    0xc5'u8, 0xa3'u8, 0xef'u8, 0x23'u8, 0x25'u8, 0x88'u8, 0x53'u8, 0xd5'u8,
    0x1c'u8, 0xf0'u8, 0xd3'u8, 0x0e'u8, 0x34'u8, 0xae'u8, 0x71'u8, 0x5a'u8,
  ]

  ## Canonical schema encoding tags from the Rust descriptor contract.
  ## `ValueEncoding::Field = 1`, `ValueEncoding::U128 = 5`.
  PlonkBn254FieldEncoding* = 1'u8
  PlonkBn254U128Encoding* = 5'u8

  ## Reviewed public schema names and wire encodings.
  PlonkBn254AddPublicSchema* = ["c"]
  PlonkBn254AddPublicEncodings* = [PlonkBn254FieldEncoding]
  PlonkBn254MulAddPublicSchema* = ["c"]
  PlonkBn254MulAddPublicEncodings* = [PlonkBn254FieldEncoding]
  PlonkBn254U128PublicSchema* = ["total_in", "total_output"]
  PlonkBn254U128PublicEncodings* = [
    PlonkBn254U128Encoding, PlonkBn254U128Encoding,
  ]

  ## Reviewed witness schema names and compact encodings.
  PlonkBn254AddWitnessSchema* = ["a", "b"]
  PlonkBn254AddWitnessEncodings* = [
    PlonkBn254FieldEncoding, PlonkBn254FieldEncoding,
  ]
  PlonkBn254MulAddWitnessSchema* = ["a", "b"]
  PlonkBn254MulAddWitnessEncodings* = [
    PlonkBn254FieldEncoding, PlonkBn254FieldEncoding,
  ]
  PlonkBn254U128WitnessSchema* = ["in0", "in1", "out0", "out1"]
  PlonkBn254U128WitnessEncodings* = [
    PlonkBn254U128Encoding,
    PlonkBn254U128Encoding,
    PlonkBn254U128Encoding,
    PlonkBn254U128Encoding,
  ]

  ## Convenience aliases used by compatibility helpers.
  PlonkBn254AddPublicFields* = PlonkBn254AddPublicFieldCount
  PlonkBn254MulAddPublicFields* = PlonkBn254MulAddPublicFieldCount
  PlonkBn254U128PublicFields* = PlonkBn254U128PublicFieldCount
  PlonkBn254AddWitnessLen* = PlonkBn254AddWitnessBytes
  PlonkBn254MulAddWitnessLen* = PlonkBn254MulAddWitnessBytes
  PlonkBn254U128WitnessLen* = PlonkBn254U128WitnessBytes
