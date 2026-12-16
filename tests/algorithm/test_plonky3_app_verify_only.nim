## Verify-only capability regression for the example provider.
##
## This test is compiled with `-d:rustCryptoProfile=plonky3-app-verify-only`.
## It must prove, at compile time, that the prover hook and the raw
## `rustcrypto_plonky3_app_prove` declaration are absent.  At runtime it uses a
## verify-only archive to exercise verification, descriptor inspection and
## structural validation.

import std/os
import unittest
import ../support/test_event_formatter

import "./utils"
import "../../examples/plonky3-external-air/nim/plonky3_app_example"
import "../../examples/plonky3-external-air/nim/plonky3_app_example_provider"
import "../../examples/plonky3-external-air/nim/plonky3_app_raw"
import "rustcrypto/algorithm/plonky3_app"

const
  DepositPublicLen = Plonky3AppHeaderLen + 17 * 8
  SpendPublicLen = Plonky3AppHeaderLen + 27 * 8

when Plonky3AppProverEnabled:
  {.error: "the verify-only capability test must not be built with the prover enabled".}

when declared(plonky3AppProveRaw):
  {.error: "verify-only must not declare the raw plonky3AppProveRaw entry point".}

when compiles(providerHasProve(Plonky3ExampleProvider)):
  {.error: "verify-only must not expose the example providerHasProve hook".}

when compiles(providerProve(
    Plonky3ExampleProvider, 0'u32, 0'u32, nil, 0.csize_t, nil, 0.csize_t,
    nil, 0.csize_t, nil
  )):
  {.error: "verify-only must not expose the example providerProve hook".}

when compiles(Plonky3ExampleBackend.prove(
    0'u32, 0'u32, newSeq[byte](1), newSeq[byte](1)
  )):
  {.error: "verify-only must not expose the generic prove entry point".}

suite "verify-only example provider":
  test "prove capability is absent":
    check not Plonky3ExampleBackend.supportsProve
    check Plonky3ExampleBackend.supportsSponge
    check Plonky3ExampleBackend.supportsMerkle

  test "verification, inspection and validation use the verify-only archive":
    let fixtureDir = getEnv("PLONKY3_APP_FIXTURES")
    check fixtureDir.len > 0
    if fixtureDir.len > 0:
      let depositProof = bytesFromString(readFile(fixtureDir / "deposit.proof"))
      let depositPublic =
        bytesFromString(readFile(fixtureDir / "deposit.public"))
      let spendProof = bytesFromString(readFile(fixtureDir / "spend.proof"))
      let spendPublic = bytesFromString(readFile(fixtureDir / "spend.public"))
      check depositPublic.len == DepositPublicLen
      check spendPublic.len == SpendPublicLen

      check Plonky3DepositLike.verify(depositProof, depositPublic)
      check Plonky3SpendLike.verify(spendProof, spendPublic)
      check Plonky3ExampleBackend.verify(
        Plonky3AppAirDepositLike,
        Plonky3AppAirRevision,
        depositProof,
        depositPublic,
      )
      check Plonky3ExampleBackend.verify(
        Plonky3AppAirSpendLike,
        Plonky3AppAirRevision,
        spendProof,
        spendPublic,
      )

      check Plonky3DepositLike.validateProof(depositProof)
      check Plonky3DepositLike.validatePublicValues(depositPublic)
      check Plonky3ExampleBackend.validateProof(
        Plonky3AppAirSpendLike, Plonky3AppAirRevision, spendProof
      )
      check Plonky3ExampleBackend.validatePublicValues(
        Plonky3AppAirSpendLike, Plonky3AppAirRevision, spendPublic
      )

      let descriptor = Plonky3DepositLike.inspect()
      check descriptor.len > Plonky3AppHeaderLen
      check descriptor[0 ..< 8] == bytesFromString("RCP3AIR2")
      check Plonky3ExampleBackend.inspect(
        Plonky3AppAirDepositLike, Plonky3AppAirRevision
      ) == descriptor

      # Tampering is a rejection in verify-only too; false or ValueError both
      # count as rejection and neither is acceptance.
      var altered = depositProof
      altered[altered.len div 2] = altered[altered.len div 2] xor 1'u8
      var rejected = false
      try:
        rejected = not Plonky3DepositLike.verify(altered, depositPublic)
      except ValueError:
        rejected = true
      check rejected
