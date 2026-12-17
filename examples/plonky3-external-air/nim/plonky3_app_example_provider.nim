## Compile-time provider for the bundled `plonky3_app` example C ABI.
##
## This module lives in the example package, not in the library.  It is the
## single owner of the example archive selection and maps the fixed
## `rustcrypto_plonky3_app_*` raw entry points onto the generic
## `Plonky3Backend[Plonky3ExampleProvider]`.  The library does not import or
## export it.
##
## The provider hooks are exported so the generic backend resolves them from
## every instantiation site, including consumers that import the typed example
## adapter which re-exports this module.  There is no dynamic registration
## table and the generic library never learns the fixed symbol prefix.
##
## The application profile is experimental and has not been independently
## audited. Do not use it for mainnet asset custody.

import std/[os, strutils]

import rustcrypto/algorithm/ffi/link
import rustcrypto/algorithm/plonky3_app
import ./plonky3_app_raw

const
  ## Optional example-local Bare bundle manifest. Empty by default, in which
  ## case the standard manifest-aware link registration below is unchanged.
  ## Set only by an example-local Bare probe (for example the FRI migration
  ## verify-only probe) to link its generated schemaVersion 2 bundle through
  ## the fail-closed local resolver instead of the core dist manifest.
  rustcryptoPlonky3LocalManifest {.strdefine.} = ""

when rustcryptoPlonky3LocalManifest.len > 0:
  const rustcryptoPlonky3LocalProfile {.strdefine: "rustCryptoProfile".} =
    "plonky3-app-verify-only"
  when defined(wasm32) and defined(rustcryptoBare):
    const rustcryptoPlonky3LocalTarget = "wasm32-unknown-unknown"
  else:
    {.error: "rustcryptoPlonky3LocalManifest is supported only for the Bare wasm32-unknown-unknown target".}
  const rustcryptoPlonky3LocalResolver =
    currentSourcePath.parentDir / "resolve_halo2_kzg_migration_fri_manifest.py"
  const localResolverRun = gorgeEx(
    "python3 " & quoteShell(rustcryptoPlonky3LocalResolver) & " " &
      quoteShell(rustcryptoPlonky3LocalManifest) &
      " --target " & quoteShell(rustcryptoPlonky3LocalTarget) &
      " --profile " & quoteShell(rustcryptoPlonky3LocalProfile)
  )
  when localResolverRun.exitCode != 0:
    {.error: "Plonky3 example-local manifest resolver failed: " &
      localResolverRun.output.}
  const plonky3LocalLinkArgs = localResolverRun.output.strip
  when plonky3LocalLinkArgs.len == 0:
    {.error: "Plonky3 example-local manifest resolver produced empty link arguments".}
  {.passL: plonky3LocalLinkArgs.}
else:
  linkRustCryptoArchive("plonky3_app")

type
  ## Compile-time provider for the bundled example C ABI.
  Plonky3ExampleProvider* = object
  ## Generic backend instantiated for the bundled example archive.
  Plonky3ExampleBackend* = Plonky3Backend[Plonky3ExampleProvider]

template providerProfileId*(P: typedesc[Plonky3ExampleProvider]): uint32 =
  plonky3AppProfileIdRaw()

template providerProfileRevision*(
    P: typedesc[Plonky3ExampleProvider]
): uint32 =
  plonky3AppProfileRevisionRaw()

template providerHeaderLen*(P: typedesc[Plonky3ExampleProvider]): csize_t =
  plonky3AppHeaderLenRaw()

template providerDigestLen*(P: typedesc[Plonky3ExampleProvider]): csize_t =
  plonky3AppDigestLenRaw()

template providerMaxPublicFields*(
    P: typedesc[Plonky3ExampleProvider]
): csize_t =
  plonky3AppMaxPublicFieldsRaw()

template providerMaxProofLen*(P: typedesc[Plonky3ExampleProvider]): csize_t =
  plonky3AppMaxProofLenRaw()

when Plonky3AppProverEnabled:
  template providerHasProve*(
      P: typedesc[Plonky3ExampleProvider]
    ): bool =
    true

template providerHasSponge*(P: typedesc[Plonky3ExampleProvider]): bool =
  true

template providerHasMerkle*(P: typedesc[Plonky3ExampleProvider]): bool =
  true

template providerInspect*(
    P: typedesc[Plonky3ExampleProvider];
    airId: uint32;
    revision: uint32;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppInspectRaw(airId, revision, output, capacity, written)

template providerVerify*(
    P: typedesc[Plonky3ExampleProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  plonky3AppVerifyRaw(
    airId, revision, proof, proofLen, expectedValues, expectedValuesLen
  )

template providerProofValidate*(
    P: typedesc[Plonky3ExampleProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint =
  plonky3AppProofValidateRaw(airId, revision, proof, proofLen)

template providerPublicValuesValidate*(
    P: typedesc[Plonky3ExampleProvider];
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  plonky3AppPublicValuesValidateRaw(
    airId, revision, expectedValues, expectedValuesLen
  )

when Plonky3AppProverEnabled:
  template providerProve*(
      P: typedesc[Plonky3ExampleProvider];
      airId: uint32;
      revision: uint32;
      witness: ptr uint8;
      witnessLen: csize_t;
      expectedValues: ptr uint8;
      expectedValuesLen: csize_t;
      output: ptr uint8;
      capacity: csize_t;
      written: ptr csize_t;
    ): cint =
    plonky3AppProveRaw(
      airId,
      revision,
      witness,
      witnessLen,
      expectedValues,
      expectedValuesLen,
      output,
      capacity,
      written,
    )

template providerSponge*(
    P: typedesc[Plonky3ExampleProvider];
    domain: uint32;
    message: ptr uint8;
    messageLen: csize_t;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppSpongeRaw(
    domain, message, messageLen, output, capacity, written
  )

template providerMerkle*(
    P: typedesc[Plonky3ExampleProvider];
    left: ptr uint8;
    leftLen: csize_t;
    right: ptr uint8;
    rightLen: csize_t;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppMerkleRaw(
    left, leftLen, right, rightLen, output, capacity, written
  )
