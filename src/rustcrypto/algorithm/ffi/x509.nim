## Raw C ABI declarations for the `x509` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("x509")

proc x509CertValidateDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_x509_cert_validate_der".}
proc x509CertFromPemRaw*(
    pem: ptr uint8,
    pemLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_x509_cert_from_pem".}
proc x509CertToPemRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_x509_cert_to_pem".}
proc x509CertSubjectPublicKeyInfoDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_x509_cert_subject_public_key_info_der".}
proc x509CertSignatureAlgorithmOidRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_x509_cert_signature_algorithm_oid".}
proc x509CertSubjectDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_x509_cert_subject_der".}
proc x509CertIssuerDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_x509_cert_issuer_der".}
