import ./ffi/types
import ./ffi/field_profile
import ./common

type
  FieldProfileId* = enum
    ## Explicit field profiles.  A profile never accepts another field's
    ## encoding implicitly; callers must select the profile themselves.
    fpBn254FrLegacy = 1'u32
    fpPastaFp = 2'u32
    fpBls12381Scalar = 3'u32
    fpGoldilocks = 4'u32

  FieldProfileStatus* = enum
    fpsCanonical
    fpsNonCanonical
    fpsInvalidLength
    fpsUnsupportedProfile
    fpsFfiError

  FieldProfile* = object
    ## Namespace for the field-specific checked canonical codec.

const
  KnownFieldProfileIds = {
    uint32(ord(fpBn254FrLegacy)),
    uint32(ord(fpPastaFp)),
    uint32(ord(fpBls12381Scalar)),
    uint32(ord(fpGoldilocks)),
  }

proc canonicalLength*(T: type FieldProfile; profile: FieldProfileId): int =
  ## Returns the canonical byte length for `profile` (32 for the BN254,
  ## Pasta and BLS12-381 profiles, 8 for Goldilocks).
  int(fieldProfileCanonicalLenRaw(uint32(ord(profile))))

proc mapStatus(raw: cint): FieldProfileStatus =
  case raw
  of RustCryptoOk:
    fpsCanonical
  of RustCryptoErrInvalidFieldElement:
    fpsNonCanonical
  of RustCryptoErrInvalidLength:
    fpsInvalidLength
  of RustCryptoErrUnsupportedProfile:
    fpsUnsupportedProfile
  else:
    # NULL input with data, panic and any unexpected status fail closed.
    fpsFfiError

proc statusRaw*(
    T: type FieldProfile; profileId: uint32; encoding: openArray[byte]
): FieldProfileStatus =
  ## Validates `encoding` against an explicit numeric profile id.
  ##
  ## Unknown ids return `fpsUnsupportedProfile` without calling into the FFI.
  ## Empty input is passed as a non-NULL pointer with length 0, so the codec
  ## reports `fpsInvalidLength` rather than a null-input error.
  if profileId notin KnownFieldProfileIds:
    return fpsUnsupportedProfile

  var empty: byte
  let data =
    if encoding.len == 0:
      addr empty
    else:
      bytesPtr(encoding)

  mapStatus(
    fieldProfileValidateRaw(profileId, data, csize_t(encoding.len))
  )

proc status*(
    T: type FieldProfile; profile: FieldProfileId; encoding: openArray[byte]
): FieldProfileStatus =
  ## Validates `encoding` against the selected field profile.
  ##
  ## Values greater than or equal to the modulus are `fpsNonCanonical`; they are
  ## never reduced.  Endianness is fixed by the profile.
  statusRaw(T, uint32(ord(profile)), encoding)

proc validate*(
    T: type FieldProfile; profile: FieldProfileId; encoding: openArray[byte]
): bool =
  ## Returns `true` only for a canonical encoding of `profile`.
  status(T, profile, encoding) == fpsCanonical

proc name*(profile: FieldProfileId): string =
  ## Returns the human-readable field profile name.
  case profile
  of fpBn254FrLegacy:
    "bn254_fr_legacy"
  of fpPastaFp:
    "pasta_fp"
  of fpBls12381Scalar:
    "bls12_381_scalar"
  of fpGoldilocks:
    "goldilocks"

proc requireCanonical*(
    T: type FieldProfile; profile: FieldProfileId; encoding: openArray[byte]
): void =
  ## Raises `ValueError` unless `encoding` is canonical for `profile`.
  let current = status(T, profile, encoding)
  if current != fpsCanonical:
    raise newException(
      ValueError,
      "FieldProfile " & name(profile) & " rejected encoding: " & $current,
    )
