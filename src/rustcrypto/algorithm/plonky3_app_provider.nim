## Compile-time provider contract for externally linked Plonk3 application AIRs.
##
## The generic `plonky3_app` module owns the canonical envelope types, wire
## validation, status mapping and FFI pointer handling.  It deliberately does
## **not** own a C ABI prefix or an archive name.  A consumer supplies both by
## defining a provider type and a small set of static hooks in its own module:
##
## ```nim
## import rustcrypto/algorithm/plonky3_app
## import rustcrypto/algorithm/ffi/link
##
## linkRustCryptoArchive("my_air_bundle")
##
## proc myVerifyRaw(...): cint {.cdecl, importc: "my_air_verify".}
##
## type MyProvider = object
##
## template providerProfileId*(P: typedesc[MyProvider]): uint32 =
##   myProfileIdRaw()
## template providerProfileRevision*(P: typedesc[MyProvider]): uint32 =
##   myProfileRevisionRaw()
## template providerHeaderLen*(P: typedesc[MyProvider]): csize_t =
##   myHeaderLenRaw()
## template providerDigestLen*(P: typedesc[MyProvider]): csize_t =
##   myDigestLenRaw()
## template providerMaxPublicFields*(P: typedesc[MyProvider]): csize_t =
##   myMaxPublicFieldsRaw()
## template providerMaxProofLen*(P: typedesc[MyProvider]): csize_t =
##   myMaxProofLenRaw()
## template providerInspect*(P: typedesc[MyProvider], ...): cint = myInspectRaw(...)
## template providerVerify*(P: typedesc[MyProvider], ...): cint = myVerifyRaw(...)
## template providerProofValidate*(P: typedesc[MyProvider], ...): cint =
##   myProofValidateRaw(...)
## template providerPublicValuesValidate*(P: typedesc[MyProvider], ...): cint =
##   myPublicValuesValidateRaw(...)
##
## type MyBackend = Plonky3Backend[MyProvider]
## ```
##
## Hooks must be exported when the backend is instantiated from a different
## module than the one that defines the provider type.  They are ordinary
## templates and add no runtime dispatch.  The provider type is a compile-time
## namespace: hooks are resolved when a generic operation is instantiated.
## There is no dynamic plugin load, runtime symbol lookup or descriptor-driven
## dispatch.  A verify-only consumer simply omits the optional
## `providerHasProve`/`providerProve` pair; the generic prover is then not
## instantiable and references no prover symbol.
##
## Required hooks:
##   * `providerProfileId(P): uint32`
##   * `providerProfileRevision(P): uint32`
##   * `providerHeaderLen(P): csize_t`
##   * `providerDigestLen(P): csize_t`
##   * `providerMaxPublicFields(P): csize_t`
##   * `providerMaxProofLen(P): csize_t`
##   * `providerInspect(P, airId, revision, output, capacity, written): cint`
##   * `providerVerify(P, airId, revision, proof, proofLen, expected,
##     expectedLen): cint`
##   * `providerProofValidate(P, airId, revision, proof, proofLen): cint`
##   * `providerPublicValuesValidate(P, airId, revision, expected,
##     expectedLen): cint`
##
## Optional hooks:
##   * `providerHasProve(P): bool`, `providerProve(P, airId, revision, witness,
##     witnessLen, expected, expectedLen, output, capacity, written): cint`
##   * `providerHasSponge(P): bool`, `providerSponge(P, domain, message,
##     messageLen, output, capacity, written): cint`
##   * `providerHasMerkle(P): bool`, `providerMerkle(P, left, leftLen, right,
##     rightLen, output, capacity, written): cint`
##
## A provider opts into an optional capability by defining its `providerHas*`
## marker (a compile-time `bool`) and the matching operation hook.  A
## verify-only consumer omits the prover marker and hook entirely; the generic
## prover is then not instantiable and references no prover symbol.
##
## Profile identity, header length and digest length are *identity* checks.
## They use exact equality.  Capability limits are separate: a provider may
## advertise a proof envelope smaller than the library-wide hard cap, but an
## invalid or nonsensical cap is rejected rather than clamped.

const
  ## Normative application profile identity.
  ##
  ## This is a deliberate identity cutover: the current profile is
  ## `0x5033_0003` revision 1, replacing the retired `0x5033_0002` revision 1,
  ## `0x5033_0002` revision 2 and `0x5033_0003` revision 3. Old proofs, public
  ## values and fixtures are rejected; no fallback or migration is provided.
  Plonky3AppProfileId* = 0x5033_0003'u32
  Plonky3AppProfileRevision* = 1'u32
  ## `RCP3PUB2`/`RCP3PRF2` application header length in bytes.
  Plonky3AppHeaderLen* = 62
  ## Canonical Goldilocks digest length in bytes.
  Plonky3AppDigestLen* = 32
  ## Maximum number of fields in a canonical public-value envelope.
  Plonky3AppMaxPublicFields* = 128
  ## Library-wide hard cap for a proof envelope (header included).
  ##
  ## A provider may advertise a smaller value.  It must not advertise zero, a
  ## value that cannot hold at least one body byte after the header, or a value
  ## above this cap.
  Plonky3AppMaxProofLen* = 1_048_576
  ## Maximum public-value envelope length derived from the global field cap.
  Plonky3AppMaxPublicEnvelopeLen* =
    Plonky3AppHeaderLen + Plonky3AppMaxPublicFields * 8

type
  ## Validated provider metadata returned by `providerInfo`.
  Plonky3ProviderInfo* = object
    profileId*: uint32
    profileRevision*: uint32
    headerLen*: int
    digestLen*: int
    maxPublicFields*: int
    maxProofLen*: int

proc checkedCsizeToInt(value: csize_t; label, operation: string): int =
  ## Converts a provider-reported `csize_t` after checking that it fits in a
  ## Nim `int`.  No clamping is performed: an out-of-range provider ABI is a
  ## hard error.
  if uint64(value) > uint64(high(int)):
    raise newException(
      ValueError,
      operation & ": provider " & label & " does not fit in int",
    )
  int(value)

proc providerInfo*[P](
    T: typedesc[P]; operation = "Plonky3Backend"
  ): Plonky3ProviderInfo =
  ## Calls and validates the required provider ABI hooks.
  ##
  ## Raises `ValueError` for a mismatched profile id/revision, header length,
  ## digest length or public-field cap, and for an invalid proof cap.  This is
  ## a trusted-link compatibility check, not proof verification.
  mixin providerProfileId, providerProfileRevision, providerHeaderLen,
    providerDigestLen, providerMaxPublicFields, providerMaxProofLen

  result.profileId = providerProfileId(P)
  result.profileRevision = providerProfileRevision(P)
  result.headerLen = checkedCsizeToInt(
    providerHeaderLen(P), "header length", operation
  )
  result.digestLen = checkedCsizeToInt(
    providerDigestLen(P), "digest length", operation
  )
  result.maxPublicFields = checkedCsizeToInt(
    providerMaxPublicFields(P), "max public fields", operation
  )
  result.maxProofLen = checkedCsizeToInt(
    providerMaxProofLen(P), "max proof length", operation
  )

  if result.profileId != Plonky3AppProfileId or
      result.profileRevision != Plonky3AppProfileRevision:
    raise newException(
      ValueError,
      operation & ": provider profile identity " & $result.profileId & "/" &
        $result.profileRevision & " does not match " & $Plonky3AppProfileId &
        "/" & $Plonky3AppProfileRevision,
    )
  if result.headerLen != Plonky3AppHeaderLen:
    raise newException(
      ValueError,
      operation & ": provider header length " & $result.headerLen &
        " does not match " & $Plonky3AppHeaderLen,
    )
  if result.digestLen != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": provider digest length " & $result.digestLen &
        " does not match " & $Plonky3AppDigestLen,
    )
  if result.maxPublicFields != Plonky3AppMaxPublicFields:
    raise newException(
      ValueError,
      operation & ": provider max public fields " & $result.maxPublicFields &
        " does not match the global contract " & $Plonky3AppMaxPublicFields,
    )
  if result.maxProofLen <= 0:
    raise newException(
      ValueError, operation & ": provider max proof length must be positive"
    )
  if result.maxProofLen < result.headerLen + 1:
    raise newException(
      ValueError,
      operation & ": provider max proof length " & $result.maxProofLen &
        " cannot hold a header-only envelope",
    )
  if result.maxProofLen > Plonky3AppMaxProofLen:
    raise newException(
      ValueError,
      operation & ": provider max proof length " & $result.maxProofLen &
        " exceeds global cap " & $Plonky3AppMaxProofLen,
    )
