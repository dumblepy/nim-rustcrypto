## Import-coexistence regression for the generic backend, the example provider
## and the typed example adapter.
##
## All three modules are compiled into one translation unit on purpose.  The
## generic backend must resolve the exported provider hooks without ambiguity,
## the example adapter must keep re-exporting the provider, and the library
## must not depend on either example module.

import unittest
import ../support/test_event_formatter

import "../../examples/plonky3-external-air/nim/plonky3_app_example"
import "../../examples/plonky3-external-air/nim/plonky3_app_example_provider"
import "rustcrypto/algorithm/plonky3_app"

const
  DescriptorDigestLen = 32
  ArbitraryAirId = 0x7000_0001'u32
  ArbitraryAirRevision = 7'u32

let descriptorDigest = newSeq[byte](DescriptorDigestLen)

static:
  doAssert Plonky3ExampleBackend is Plonky3Backend[Plonky3ExampleProvider]

# The generic backend must see every required hook through the exported
# provider module.  This is a compile-time assertion; it never calls the FFI.
when not compiles(providerProfileId(Plonky3ExampleProvider)):
  {.error: "example providerProfileId hook is not visible to the generic backend".}
when not compiles(providerProfileRevision(Plonky3ExampleProvider)):
  {.error: "example providerProfileRevision hook is not visible".}
when not compiles(providerHeaderLen(Plonky3ExampleProvider)):
  {.error: "example providerHeaderLen hook is not visible".}
when not compiles(providerDigestLen(Plonky3ExampleProvider)):
  {.error: "example providerDigestLen hook is not visible".}
when not compiles(providerMaxPublicFields(Plonky3ExampleProvider)):
  {.error: "example providerMaxPublicFields hook is not visible".}
when not compiles(providerMaxProofLen(Plonky3ExampleProvider)):
  {.error: "example providerMaxProofLen hook is not visible".}
when not compiles(providerVerify(
    Plonky3ExampleProvider, 0'u32, 0'u32, nil, 0.csize_t, nil, 0.csize_t
  )):
  {.error: "example providerVerify hook is not visible".}

suite "generic and example modules coexist":
  test "the typed adapter re-exports the single example provider":
    check Plonky3ExampleBackend.abiMatchesRust()
    check Plonky3ExampleBackend.profileId == Plonky3AppProfileId
    check Plonky3ExampleBackend.profileRevision == Plonky3AppProfileRevision
    check Plonky3ExampleBackend.headerLen == Plonky3AppHeaderLen
    check Plonky3ExampleBackend.digestLen == Plonky3AppDigestLen
    check Plonky3ExampleBackend.maxPublicFields == Plonky3AppMaxPublicFields

  test "generic and typed example entry points share one link closure":
    let fields = @[1'u64, 2'u64, 3'u64]
    let genericEnvelope = Plonky3ExampleBackend.encodePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, descriptorDigest, fields
    )
    check genericEnvelope.len == Plonky3AppHeaderLen + fields.len * 8

    let depositEnvelope = Plonky3DepositLike.encodePublicValues(
      descriptorDigest, newSeq[uint64](Plonky3DepositLikePublicFieldCount)
    )
    check depositEnvelope.len ==
      Plonky3AppHeaderLen + Plonky3DepositLikePublicFieldCount * 8
    check not Plonky3DepositLike.validatePublicValues(depositEnvelope)

    check not Plonky3ExampleBackend.validatePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, genericEnvelope
    )

  test "example capabilities are exposed once through the provider":
    check Plonky3ExampleBackend.supportsSponge
    check Plonky3ExampleBackend.supportsMerkle
    when Plonky3AppProverEnabled:
      check Plonky3ExampleBackend.supportsProve
    else:
      check not Plonky3ExampleBackend.supportsProve
