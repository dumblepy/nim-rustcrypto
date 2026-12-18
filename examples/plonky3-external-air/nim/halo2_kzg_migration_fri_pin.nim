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
    "35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d"
  Halo2KzgMigrationFriDescriptorDigest* = [
    0x35'u8, 0xef'u8, 0x18'u8, 0x98'u8, 0x38'u8, 0x51'u8, 0x5e'u8, 0x8d'u8,
    0xf3'u8, 0xe9'u8, 0x9c'u8, 0x71'u8, 0x16'u8, 0xbe'u8, 0xc1'u8, 0x0e'u8,
    0xbc'u8, 0xd8'u8, 0x2e'u8, 0xd6'u8, 0xfe'u8, 0x2c'u8, 0xd5'u8, 0x79'u8,
    0xd1'u8, 0xc6'u8, 0xbb'u8, 0x9c'u8, 0x15'u8, 0xad'u8, 0x00'u8, 0x3d'u8,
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
