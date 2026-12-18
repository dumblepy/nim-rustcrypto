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
    "7662a223aaf53cdc2e476256d2da4e5bea6ad3ba4aa40df4912a7ec58db67771"
  PlonkBn254MulAddDescriptorDigestHex* =
    "4ab3e5802e624534aa2ae189c2b918b372e8df796a8571873e9566eb51b5634d"
  PlonkBn254U128DescriptorDigestHex* =
    "d01cd8ac88b6c2a65ae55e154d8822a6c59da1678fc13b39d7b11e91134650cd"

  ## 32-byte descriptor digest arrays matching the reviewed hex pins.
  PlonkBn254AddDescriptorDigest* = [
    0x76'u8, 0x62'u8, 0xa2'u8, 0x23'u8, 0xaa'u8, 0xf5'u8, 0x3c'u8, 0xdc'u8,
    0x2e'u8, 0x47'u8, 0x62'u8, 0x56'u8, 0xd2'u8, 0xda'u8, 0x4e'u8, 0x5b'u8,
    0xea'u8, 0x6a'u8, 0xd3'u8, 0xba'u8, 0x4a'u8, 0xa4'u8, 0x0d'u8, 0xf4'u8,
    0x91'u8, 0x2a'u8, 0x7e'u8, 0xc5'u8, 0x8d'u8, 0xb6'u8, 0x77'u8, 0x71'u8,
  ]
  PlonkBn254MulAddDescriptorDigest* = [
    0x4a'u8, 0xb3'u8, 0xe5'u8, 0x80'u8, 0x2e'u8, 0x62'u8, 0x45'u8, 0x34'u8,
    0xaa'u8, 0x2a'u8, 0xe1'u8, 0x89'u8, 0xc2'u8, 0xb9'u8, 0x18'u8, 0xb3'u8,
    0x72'u8, 0xe8'u8, 0xdf'u8, 0x79'u8, 0x6a'u8, 0x85'u8, 0x71'u8, 0x87'u8,
    0x3e'u8, 0x95'u8, 0x66'u8, 0xeb'u8, 0x51'u8, 0xb5'u8, 0x63'u8, 0x4d'u8,
  ]
  PlonkBn254U128DescriptorDigest* = [
    0xd0'u8, 0x1c'u8, 0xd8'u8, 0xac'u8, 0x88'u8, 0xb6'u8, 0xc2'u8, 0xa6'u8,
    0x5a'u8, 0xe5'u8, 0x5e'u8, 0x15'u8, 0x4d'u8, 0x88'u8, 0x22'u8, 0xa6'u8,
    0xc5'u8, 0x9d'u8, 0xa1'u8, 0x67'u8, 0x8f'u8, 0xc1'u8, 0x3b'u8, 0x39'u8,
    0xd7'u8, 0xb1'u8, 0x1e'u8, 0x91'u8, 0x13'u8, 0x46'u8, 0x50'u8, 0xcd'u8,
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
