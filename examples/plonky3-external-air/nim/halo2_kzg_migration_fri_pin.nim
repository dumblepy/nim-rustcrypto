## Consumer-owned FRI migration AIR `(10, 2)` identity and descriptor pin.
##
## This module contains only fixed constants and has no archive/FFI link
## dependency, so the Bare Wasm link probe can validate the reviewed pin
## without pulling an unrelated SHA-256 archive into the example-local bundle.
## The typed consumer re-exports these constants from the same single source.

const
  Halo2KzgMigrationFriAirId* = 10'u32
  Halo2KzgMigrationFriAirRevision* = 2'u32
  Halo2KzgMigrationFriPublicFieldCount* = 4
  Halo2KzgMigrationFriPublicBytes* = 62 + 4 * 8
  Halo2KzgMigrationFriWitnessLen* = 16
  Halo2KzgMigrationFriMaxProofBytes* = 262_144
  Halo2KzgMigrationFriDescriptorBytes* = 334
  ## Reviewed descriptor manifest SHA-256 pin (v2, 334-byte manifest).
  Halo2KzgMigrationFriDescriptorDigestHex* =
    "614a7cb760bfb3b5c5f579ed7057bf8ddea1864ab8945aaa38c8aadbc0d06eed"
  Halo2KzgMigrationFriDescriptorDigest* = [
    0x61'u8, 0x4a'u8, 0x7c'u8, 0xb7'u8, 0x60'u8, 0xbf'u8, 0xb3'u8, 0xb5'u8,
    0xc5'u8, 0xf5'u8, 0x79'u8, 0xed'u8, 0x70'u8, 0x57'u8, 0xbf'u8, 0x8d'u8,
    0xde'u8, 0xa1'u8, 0x86'u8, 0x4a'u8, 0xb8'u8, 0x94'u8, 0x5a'u8, 0xaa'u8,
    0x38'u8, 0xc8'u8, 0xaa'u8, 0xdb'u8, 0xc0'u8, 0xd0'u8, 0x6e'u8, 0xed'u8,
  ]
  Halo2KzgMigrationFriPublicSchema* = [
    "instance0_value0",
    "instance0_value1",
    "instance1_value0",
    "instance1_value1",
  ]
  Halo2KzgMigrationFriWitnessSchema* = [
    "advice0_start",
    "advice1_start",
  ]
  ## Boundary maximum for the private starting value.
  Halo2KzgMigrationFriMaxAdvice0Start* = 65280'u64
