import std/os

when defined(rustcryptoPlonky3):
  const rustCryptoPlonky3Archive {.strdefine.} = ""
  when rustCryptoPlonky3Archive.len == 0:
    {.error: "Set -d:rustCryptoPlonky3Archive=/absolute/path/to/librust_crypto_ffi.a built with --features plonky3.".}
  const rustCryptoStaticLib* = rustCryptoPlonky3Archive
  {.passL: quoteShell(rustCryptoStaticLib).}
elif defined(rustcryptoBulletproofsR1csPoc):
  const rustCryptoBulletproofsArchive {.strdefine.} = ""
  when rustCryptoBulletproofsArchive.len == 0:
    {.error: "Set -d:rustCryptoBulletproofsArchive=/absolute/path/to/librust_crypto_ffi.a built with bulletproofs-r1cs-poc.".}
  const rustCryptoStaticLib* = rustCryptoBulletproofsArchive
  {.passL: quoteShell(rustCryptoStaticLib).}
else:
  import std/strutils

  const rustCryptoResolveScript = currentSourcePath.parentDir.parentDir / "tools" / "resolve_rustcrypto_ffi.nim"

  when defined(linux) and defined(amd64):
    const rustCryptoTargetArg = "linux-x86_64"
  elif defined(wasi) or defined(rustcryptoWasi):
    const rustCryptoTargetArg = "wasm32-wasip1"
  elif defined(wasm32):
    const rustCryptoTargetArg = "wasm32-unknown-unknown"
  elif defined(macosx) and defined(arm64):
    const rustCryptoTargetArg = "macos-arm64"
  elif defined(macosx):
    {.error: "rustcrypto FFI on macOS is supported only on Apple Silicon (arm64). macOS x86_64 is not supported.".}
  else:
    {.error: "rustcrypto FFI static archive currently supports only Linux x86_64, macOS arm64, wasm32-unknown-unknown, and wasm32-wasip1.".}

  const rustCryptoStaticLib* = staticExec(
    "nim r --hints:off --warnings:off " & rustCryptoResolveScript & " -- " & rustCryptoTargetArg
  ).strip

  when rustCryptoStaticLib.len == 0:
    when defined(linux) and defined(amd64):
      {.error: "rustcrypto FFI static archive is not available for Linux x86_64. Run `nimble fetchRustFfi` or `nimble buildRustFfiLocal` from `/application`.".}
    elif defined(macosx) and defined(arm64):
      {.error: "rustcrypto FFI static archive is not available for macOS arm64. Run `nimble fetchRustFfi` or `nimble buildRustFfiLocal` from `/application`, or place the macos-arm64 vendor/cache archive before compiling.".}
    elif defined(wasi) or defined(rustcryptoWasi):
      {.error: "rustcrypto FFI static archive is not available for wasm32-wasip1. Run `nimble fetchRustFfi` from `/application`, or place the wasm32-wasip1 vendor/cache archive before compiling.".}
    elif defined(wasm32):
      {.error: "rustcrypto FFI static archive is not available for wasm32-unknown-unknown. Run `nimble fetchRustFfi` from `/application`, or place the vendor/cache archive before compiling.".}

  {.passL: rustCryptoStaticLib.}

# arkworks/light-poseidon/genshi pull in num-integer, which may call libm functions.
# The archive must precede this flag, hence a second `-lm` after the static library.
when not defined(wasm32):
  {.passL: "-lm".}

const
  SHA256DigestLen* = 32
  HmacSha256MacLen* = 32
  Sha3_256DigestLen* = 32
  Keccak256DigestLen* = 32
  Secp256k1SecretKeyLen* = 32
  Secp256k1PublicKeyCompressedLen* = 33
  Secp256k1PublicKeyUncompressedLen* = 65
  Secp256k1SignatureLen* = 64
  Secp256k1RecoverableSignatureLen* = 65
  Secp256k1SignatureDerMaxLen* = 72
  Secp256k1MessageDigestLen* = 32
  SchnorrPublicKeyLen* = 32
  SchnorrSignatureLen* = 64
  Ed25519PrivateKeyLen* = 32
  Ed25519PublicKeyLen* = 32
  Ed25519SignatureLen* = 64
  Ed25519PrivateKeyDerMaxLen* = 48
  Ed25519PublicKeyDerMaxLen* = 44
  Ed25519PrivateKeyPemMaxLen* = 119
  Ed25519PublicKeyPemMaxLen* = 113
  ChaCha20Poly1305KeyLen* = 32
  ChaCha20Poly1305NonceLen* = 12
  ChaCha20Poly1305TagLen* = 16
  Aes256GcmKeyLen* = 32
  Aes256GcmNonceLen* = 12
  Aes256GcmTagLen* = 16
  Aes256GcmSivKeyLen* = 32
  Aes256GcmSivNonceLen* = 12
  Aes256GcmSivTagLen* = 16
  Blake2b512DigestLen* = 64
  Blake2s256DigestLen* = 32
  RustCryptoOk* = 0.cint
  RustCryptoErrNullOutput* = 1.cint
  RustCryptoErrOutputTooShort* = 2.cint
  RustCryptoErrNullInputWithData* = 3.cint
  RustCryptoErrInvalidSecretKey* = 4.cint
  RustCryptoErrInvalidPublicKeyFormat* = 5.cint
  RustCryptoErrInvalidMessageDigest* = 6.cint
  RustCryptoErrInvalidSignature* = 7.cint
  RustCryptoErrVerificationFailed* = 8.cint
  RustCryptoErrInvalidLength* = 9.cint
  RustCryptoErrInvalidPrkLength* = 10.cint
  RustCryptoErrAuthenticationFailed* = 11.cint
  RustCryptoErrInvalidKeyLength* = 12.cint
  RustCryptoErrInvalidNonceLength* = 13.cint
  RustCryptoErrInvalidTagLength* = 14.cint
  RustCryptoErrInvalidParameter* = 15.cint
  RustCryptoErrInvalidPasswordHashFormat* = 16.cint
  RustCryptoErrInvalidCertificate* = 17.cint
  RustCryptoErrDecryptionFailed* = 18.cint
  RustCryptoErrRandomFailed* = 19.cint
  RustCryptoErrInvalidFieldElement* = 20.cint
  RustCryptoErrInvalidCurvePoint* = 21.cint
  RustCryptoErrInvalidProofFormat* = 22.cint
  RustCryptoErrInvalidVerifyingKey* = 23.cint
  RustCryptoErrInvalidPublicInputCount* = 24.cint
  RustCryptoErrInvalidCircuitData* = 25.cint
  RustCryptoErrPanic* = -1.cint
  Secp256k1PublicKeyFormatUncompressed* = 0.cint
  Secp256k1PublicKeyFormatCompressed* = 1.cint
  HkdfSha256PrkLen* = 32
  HkdfSha256MaxOkmLen* = 32 * 255
  ScryptMaxOkmLen* = 137_438_953_440
  Argon2idMinHashLen* = 4
  Argon2idMaxHashLen* = 4_294_967_295
  BcryptHashLen* = 60
  BcryptMinCost* = 4
  BcryptMaxCost* = 31
  BcryptDefaultCost* = 12
  BcryptMaxPasswordLen* = 71
  Bls12381ScalarLen* = 32
  Bls12381G1CompressedLen* = 48
  Bls12381G1UncompressedLen* = 96
  Bls12381G2CompressedLen* = 96
  Bls12381G2UncompressedLen* = 192
  BlsPointFormatUncompressed* = 0.cint
  BlsPointFormatCompressed* = 1.cint
  Bn254FrLen* = 32
  Bn254G1Len* = 64
  Bn254G2Len* = 128
  Groth16Bn254ProofV1Len* = 256
  Groth16Bn254VkV1HeaderLen* = 8
  Groth16Bn254MaxIcLen* = 4096
  Groth16Bn254MaxPublicInputs* = 4095
  PoseidonBn254MaxInputs* = 12
  Poseidon2Bn254Width* = 4
  Poseidon2Bn254Rate* = 3
  Poseidon2Bn254MaxInputs* = 12
  Halo2IpaBn254CircuitCubic* = 1'u32
  ## Poseidon2 hash circuit ids are `Halo2IpaBn254CircuitPoseidon2HashBase +
  ## arity` for arity 0..=12. Circuit id 2 is reserved and not accepted.
  Halo2IpaBn254CircuitPoseidon2HashBase* = 0x100'u32
  Halo2IpaBn254MinK* = 4'u32
  Halo2IpaBn254MaxK* = 16'u32
  Halo2IpaBn254MaxVkLen* = 4 * 1024 * 1024
  Halo2IpaBn254MaxPkLen* = 64 * 1024 * 1024
  Halo2IpaBn254MaxProofLen* = 4 * 1024 * 1024
  Halo2IpaBn254MaxInstanceColumns* = 8
  Halo2IpaBn254MaxInstanceValues* = 4096
  Halo2IpaBn254VkDigestLen* = 32
  PlonkBn254VkV1Len* = 1148
  PlonkBn254ProofV1MinLen* = 1028
  PlonkBn254MaxPublicInputs* = 4096
  Plonky2MaxBlobLen* = 16 * 1024 * 1024
  Halo2KzgBn254ParamsV1Len* = 328
  Halo2KzgBn254MaxProtocolLen* = 2 * 1024 * 1024
  Halo2KzgBn254MaxProofLen* = 16 * 1024 * 1024

proc sha256Raw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_sha256".}

proc blake2b512Raw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_blake2b_512".}

proc blake2s256Raw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_blake2s_256".}

proc hmacSha256Raw*(
    key: ptr uint8,
    keyLen: csize_t,
    message: ptr uint8,
    messageLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_hmac_sha256".}

proc pbkdf2HmacSha256Raw*(
    password: ptr uint8,
    passwordLen: csize_t,
    salt: ptr uint8,
    saltLen: csize_t,
    iterations: cuint,
    output: ptr uint8,
    outputLen: csize_t,
    derivedLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_pbkdf2_hmac_sha256".}

proc scryptRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    salt: ptr uint8,
    saltLen: csize_t,
    n: csize_t,
    r: csize_t,
    p: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    derivedLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_scrypt".}

proc argon2idDeriveRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    salt: ptr uint8,
    saltLen: csize_t,
    mCost: cuint,
    tCost: cuint,
    pCost: cuint,
    output: ptr uint8,
    outputLen: csize_t,
    derivedLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_argon2id_derive".}

proc argon2idHashPasswordRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    salt: ptr uint8,
    saltLen: csize_t,
    mCost: cuint,
    tCost: cuint,
    pCost: cuint,
    hashLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_argon2id_hash_password".}

proc argon2idVerifyPasswordRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    phc: ptr uint8,
    phcLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_argon2id_verify_password".}

proc passwordHashValidateRaw*(
    input: ptr uint8,
    inputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_password_hash_validate".}

proc passwordHashCanonicalizeRaw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_password_hash_canonicalize".}

proc bcryptHashPasswordRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    cost: cuint,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bcrypt_hash_password".}

proc bcryptVerifyPasswordRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    hash: ptr uint8,
    hashLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bcrypt_verify_password".}

proc bcryptValidateHashRaw*(
    hash: ptr uint8,
    hashLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bcrypt_validate_hash".}

proc bcryptCostRaw*(
    hash: ptr uint8,
    hashLen: csize_t,
    cost: ptr cuint,
  ): cint {.cdecl, importc: "rustcrypto_bcrypt_cost".}

proc hkdfSha256ExtractRaw*(
    salt: ptr uint8,
    saltLen: csize_t,
    ikm: ptr uint8,
    ikmLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_hkdf_sha256_extract".}

proc hkdfSha256ExpandRaw*(
    prk: ptr uint8,
    prkLen: csize_t,
    info: ptr uint8,
    infoLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_hkdf_sha256_expand".}

proc hkdfSha256DeriveRaw*(
    salt: ptr uint8,
    saltLen: csize_t,
    ikm: ptr uint8,
    ikmLen: csize_t,
    info: ptr uint8,
    infoLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_hkdf_sha256_derive".}

proc chacha20Poly1305EncryptRaw*(
    key: ptr uint8,
    keyLen: csize_t,
    nonce: ptr uint8,
    nonceLen: csize_t,
    aad: ptr uint8,
    aadLen: csize_t,
    plaintext: ptr uint8,
    plaintextLen: csize_t,
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    tag: ptr uint8,
    tagLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_chacha20poly1305_encrypt".}

proc chacha20Poly1305DecryptRaw*(
    key: ptr uint8,
    keyLen: csize_t,
    nonce: ptr uint8,
    nonceLen: csize_t,
    aad: ptr uint8,
    aadLen: csize_t,
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    tag: ptr uint8,
    tagLen: csize_t,
    plaintext: ptr uint8,
    plaintextLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_chacha20poly1305_decrypt".}

proc aes256GcmEncryptRaw*(
    key: ptr uint8,
    keyLen: csize_t,
    nonce: ptr uint8,
    nonceLen: csize_t,
    aad: ptr uint8,
    aadLen: csize_t,
    plaintext: ptr uint8,
    plaintextLen: csize_t,
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    tag: ptr uint8,
    tagLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_aes256gcm_encrypt".}

proc aes256GcmDecryptRaw*(
    key: ptr uint8,
    keyLen: csize_t,
    nonce: ptr uint8,
    nonceLen: csize_t,
    aad: ptr uint8,
    aadLen: csize_t,
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    tag: ptr uint8,
    tagLen: csize_t,
    plaintext: ptr uint8,
    plaintextLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_aes256gcm_decrypt".}

proc aes256GcmSivEncryptRaw*(
    key: ptr uint8,
    keyLen: csize_t,
    nonce: ptr uint8,
    nonceLen: csize_t,
    aad: ptr uint8,
    aadLen: csize_t,
    plaintext: ptr uint8,
    plaintextLen: csize_t,
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    tag: ptr uint8,
    tagLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_aes256gcmsiv_encrypt".}

proc aes256GcmSivDecryptRaw*(
    key: ptr uint8,
    keyLen: csize_t,
    nonce: ptr uint8,
    nonceLen: csize_t,
    aad: ptr uint8,
    aadLen: csize_t,
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    tag: ptr uint8,
    tagLen: csize_t,
    plaintext: ptr uint8,
    plaintextLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_aes256gcmsiv_decrypt".}

proc sha3_256Raw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_sha3_256".}

proc keccak256Raw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_keccak_256".}

proc secp256k1PublicKeyFromSecretKeyRaw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_public_key_from_secret_key".}

proc secp256k1EcdsaSignRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_sign_prehash".}

proc secp256k1EcdsaSignSha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_sign_sha256".}

proc secp256k1EcdsaSignSha3_256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_sign_sha3_256".}

proc secp256k1EcdsaSignKeccak256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_sign_keccak_256".}

proc secp256k1EcdsaSignRecoverablePrehashRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_sign_recoverable_prehash".}

proc secp256k1EcdsaVerifyRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_verify_prehash".}

proc secp256k1EcdsaVerifySha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_verify_sha256".}

proc secp256k1EcdsaVerifySha3_256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_verify_sha3_256".}

proc secp256k1EcdsaVerifyKeccak256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_verify_keccak_256".}

proc secp256k1EcdsaRecoverPublicKeyRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    recoverableSignature: ptr uint8,
    recoverableSignatureLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_recover_public_key".}

proc secp256k1EcdsaSignatureToDerRaw*(
    signature: ptr uint8,
    signatureLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_signature_to_der".}

proc secp256k1EcdsaSignatureFromDerRaw*(
    derSignature: ptr uint8,
    derSignatureLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_ecdsa_signature_from_der".}

proc schnorrPublicKeyFromSecretKeyRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_schnorr_public_key_from_secret_key".}

proc schnorrSignRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_schnorr_sign".}

proc schnorrVerifyRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_secp256k1_schnorr_verify".}

proc ed25519PrivateKeyToPkcs8DerRaw*(
    privateKey: ptr uint8,
    privateKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_private_key_to_pkcs8_der".}

proc ed25519PrivateKeyFromPkcs8DerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_private_key_from_pkcs8_der".}

proc ed25519PublicKeyToSpkiDerRaw*(
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_to_spki_der".}

proc ed25519PublicKeyFromSpkiDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_from_spki_der".}

proc ed25519PublicKeyFromSecretKeyRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_from_secret_key".}

proc ed25519SignRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_sign".}

proc ed25519VerifyRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_verify".}

proc ed25519PrivateKeyToPkcs8PemRaw*(
    privateKey: ptr uint8,
    privateKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_private_key_to_pkcs8_pem".}

proc ed25519PrivateKeyFromPkcs8PemRaw*(
    pem: ptr uint8,
    pemLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_private_key_from_pkcs8_pem".}

proc ed25519PublicKeyToSpkiPemRaw*(
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_to_spki_pem".}

proc ed25519PublicKeyFromSpkiPemRaw*(
    pem: ptr uint8,
    pemLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_ed25519_public_key_from_spki_pem".}

const
  P256SecretKeyLen* = 32
  P256PublicKeyCompressedLen* = 33
  P256PublicKeyUncompressedLen* = 65
  P256SignatureLen* = 64
  P256MessageDigestLen* = 32
  P256PrivateKeyDerMaxLen* = 256
  P256PublicKeyDerMaxLen* = 128
  P256PrivateKeyPemMaxLen* = 512
  P256PublicKeyPemMaxLen* = 256
  P384SecretKeyLen* = 48
  P384PublicKeyCompressedLen* = 49
  P384PublicKeyUncompressedLen* = 97
  P384SignatureLen* = 96
  P384MessageDigestLen* = 48
  P384PrivateKeyDerMaxLen* = 256
  P384PublicKeyDerMaxLen* = 160
  P384PrivateKeyPemMaxLen* = 512
  P384PublicKeyPemMaxLen* = 320
  X509CertDerMaxLen* = 8192
  X509CertPemMaxLen* = 11000
  RsaPrivateKeyDerMaxLen* = 4096
  RsaPublicKeyDerMaxLen* = 2048
  RsaPssSignatureMaxLen* = 4096
  RsaPkcs1v15SignatureMaxLen* = 4096
  P256PublicKeyFormatUncompressed* = 0.cint
  P256PublicKeyFormatCompressed* = 1.cint
  P384PublicKeyFormatUncompressed* = 0.cint
  P384PublicKeyFormatCompressed* = 1.cint

proc p256PublicKeyFromSecretKeyRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_p256_public_key_from_secret_key".}

proc p256EcdsaSignSha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p256_ecdsa_sign_sha256".}

proc p256EcdsaVerifySha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p256_ecdsa_verify_sha256".}

proc p256EcdsaSignPrehashRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p256_ecdsa_sign_prehash".}

proc p256EcdsaVerifyPrehashRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p256_ecdsa_verify_prehash".}

proc p256PrivateKeyToPkcs8DerRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p256_private_key_to_pkcs8_der".}

proc p256PrivateKeyFromPkcs8DerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p256_private_key_from_pkcs8_der".}

proc p256PublicKeyToSpkiDerRaw*(
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p256_public_key_to_spki_der".}

proc p256PublicKeyFromSpkiDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    outputFormat: cint,
  ): cint {.cdecl, importc: "rustcrypto_p256_public_key_from_spki_der".}

proc p384PublicKeyFromSecretKeyRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_p384_public_key_from_secret_key".}

proc p384EcdsaSignSha384Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_ecdsa_sign_sha384".}

proc p384EcdsaVerifySha384Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_ecdsa_verify_sha384".}

proc p384EcdsaSignPrehashRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_ecdsa_sign_prehash".}

proc p384EcdsaVerifyPrehashRaw*(
    messageDigest: ptr uint8,
    messageDigestLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_ecdsa_verify_prehash".}

proc p384PrivateKeyToPkcs8DerRaw*(
    secretKey: ptr uint8,
    secretKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_private_key_to_pkcs8_der".}

proc p384PrivateKeyFromPkcs8DerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_private_key_from_pkcs8_der".}

proc p384PublicKeyToSpkiDerRaw*(
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    publicKeyFormat: cint,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_p384_public_key_to_spki_der".}

proc p384PublicKeyFromSpkiDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    outputFormat: cint,
  ): cint {.cdecl, importc: "rustcrypto_p384_public_key_from_spki_der".}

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

proc rsaPrivateKeyToPkcs8DerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_private_key_to_pkcs8_der".}

proc rsaPrivateKeyFromPkcs8DerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_private_key_from_pkcs8_der".}

proc rsaPublicKeyToSpkiDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_public_key_to_spki_der".}

proc rsaPublicKeyFromSpkiDerRaw*(
    der: ptr uint8,
    derLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_public_key_from_spki_der".}

proc rsaPssSignSha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    privateKeyDer: ptr uint8,
    privateKeyDerLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pss_sign_sha256".}

proc rsaPssVerifySha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKeyDer: ptr uint8,
    publicKeyDerLen: csize_t,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pss_verify_sha256".}

proc rsaPkcs1v15SignSha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    privateKeyDer: ptr uint8,
    privateKeyDerLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pkcs1v15_sign_sha256".}

proc rsaPkcs1v15VerifySha256Raw*(
    message: ptr uint8,
    messageLen: csize_t,
    publicKeyDer: ptr uint8,
    publicKeyDerLen: csize_t,
    signature: ptr uint8,
    signatureLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pkcs1v15_verify_sha256".}

proc rsaOaepSha256EncryptRaw*(
    plaintext: ptr uint8,
    plaintextLen: csize_t,
    publicKeyDer: ptr uint8,
    publicKeyDerLen: csize_t,
    label: ptr uint8,
    labelLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_oaep_sha256_encrypt".}

proc rsaOaepSha256DecryptRaw*(
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    privateKeyDer: ptr uint8,
    privateKeyDerLen: csize_t,
    label: ptr uint8,
    labelLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_oaep_sha256_decrypt".}

proc rsaPkcs1v15EncryptRaw*(
    plaintext: ptr uint8,
    plaintextLen: csize_t,
    publicKeyDer: ptr uint8,
    publicKeyDerLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pkcs1v15_encrypt".}

proc rsaPkcs1v15DecryptRaw*(
    ciphertext: ptr uint8,
    ciphertextLen: csize_t,
    privateKeyDer: ptr uint8,
    privateKeyDerLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_rsa_pkcs1v15_decrypt".}

proc bls12_381ScalarValidateRaw*(
    scalar: ptr uint8,
    scalarLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_scalar_validate".}

proc bls12_381ScalarRandomRaw*(
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_scalar_random".}

proc bls12_381ScalarAddRaw*(
    lhs: ptr uint8,
    lhsLen: csize_t,
    rhs: ptr uint8,
    rhsLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_scalar_add".}

proc bls12_381ScalarMulRaw*(
    lhs: ptr uint8,
    lhsLen: csize_t,
    rhs: ptr uint8,
    rhsLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_scalar_mul".}

proc bls12_381ScalarInvertRaw*(
    scalar: ptr uint8,
    scalarLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_scalar_invert".}

proc bls12_381G1GeneratorRaw*(
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g1_generator".}

proc bls12_381G2GeneratorRaw*(
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g2_generator".}

proc bls12_381G1ValidateRaw*(
    point: ptr uint8,
    pointLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g1_validate".}

proc bls12_381G2ValidateRaw*(
    point: ptr uint8,
    pointLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g2_validate".}

proc bls12_381G1AddRaw*(
    lhs: ptr uint8,
    lhsLen: csize_t,
    rhs: ptr uint8,
    rhsLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g1_add".}

proc bls12_381G2AddRaw*(
    lhs: ptr uint8,
    lhsLen: csize_t,
    rhs: ptr uint8,
    rhsLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g2_add".}

proc bls12_381G1NegRaw*(
    point: ptr uint8,
    pointLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g1_neg".}

proc bls12_381G2NegRaw*(
    point: ptr uint8,
    pointLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g2_neg".}

proc bls12_381G1MulRaw*(
    point: ptr uint8,
    pointLen: csize_t,
    scalar: ptr uint8,
    scalarLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g1_mul".}

proc bls12_381G2MulRaw*(
    point: ptr uint8,
    pointLen: csize_t,
    scalar: ptr uint8,
    scalarLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    compressed: cint,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_g2_mul".}

proc bls12_381PairingEqRaw*(
    g1Lhs: ptr uint8,
    g1LhsLen: csize_t,
    g2Lhs: ptr uint8,
    g2LhsLen: csize_t,
    g1Rhs: ptr uint8,
    g1RhsLen: csize_t,
    g2Rhs: ptr uint8,
    g2RhsLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_pairing_eq".}

proc bls12_381PairingProductIsIdentityRaw*(
    g1Points: ptr uint8,
    g1PointsLen: csize_t,
    g2Points: ptr uint8,
    g2PointsLen: csize_t,
    pairCount: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_pairing_product_is_identity".}

proc bls12_381SignaturePrivateKeyFromSeedRaw*(
    seed: ptr uint8,
    seedLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_private_key_from_seed".}

proc bls12_381SignaturePrivateKeyGenerateRaw*(
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_private_key_generate".}

proc bls12_381SignaturePrivateKeyFromDecimalStringRaw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_private_key_from_decimal_string".}

proc bls12_381SignaturePublicKeyRaw*(
    privateKey: ptr uint8,
    privateKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_public_key".}

proc bls12_381SignatureHashRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_hash".}

proc bls12_381SignatureSignRaw*(
    message: ptr uint8,
    messageLen: csize_t,
    privateKey: ptr uint8,
    privateKeyLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_sign".}

proc bls12_381SignatureAggregateRaw*(
    signatures: ptr uint8,
    signaturesLen: csize_t,
    signatureCount: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_aggregate".}

proc bls12_381SignatureVerifyRaw*(
    signature: ptr uint8,
    signatureLen: csize_t,
    hashes: ptr uint8,
    hashesLen: csize_t,
    publicKeys: ptr uint8,
    publicKeysLen: csize_t,
    pairCount: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_verify".}

proc bls12_381SignatureVerifyMessagesRaw*(
    signature: ptr uint8,
    signatureLen: csize_t,
    messages: ptr ptr uint8,
    messageLens: ptr csize_t,
    messageCount: csize_t,
    publicKeys: ptr uint8,
    publicKeysLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_verify_messages".}

proc bls12_381SignatureHashG1AugRaw*(
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
    message: ptr uint8,
    messageLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_hash_g1_aug".}

proc bls12_381SignatureVerifyG1AugHashRaw*(
    signature: ptr uint8,
    signatureLen: csize_t,
    messageHash: ptr uint8,
    messageHashLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_verify_g1_aug_hash".}

proc bls12_381SignatureVerifyG1AugMessageRaw*(
    signature: ptr uint8,
    signatureLen: csize_t,
    message: ptr uint8,
    messageLen: csize_t,
    publicKey: ptr uint8,
    publicKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bls12_381_signature_verify_g1_aug_message".}

proc bn254FrValidateRaw*(
    input: ptr uint8,
    inputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bn254_fr_validate".}

proc bn254G1ValidateRaw*(
    point: ptr uint8,
    pointLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bn254_g1_validate".}

proc bn254G2ValidateRaw*(
    point: ptr uint8,
    pointLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bn254_g2_validate".}

proc poseidonBn254HashRaw*(
    inputs: ptr uint8,
    inputsLen: csize_t,
    inputCount: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_poseidon_bn254_hash".}

proc poseidon2Bn254PermuteRaw*(
    state: ptr uint8,
    stateLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_poseidon2_bn254_permute".}

proc poseidon2Bn254HashRaw*(
    inputs: ptr uint8,
    inputsLen: csize_t,
    inputCount: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_poseidon2_bn254_hash".}

proc halo2IpaBn254PrepareRaw*(
    circuitId: uint32,
    k: uint32,
    vk: ptr uint8,
    vkCap: csize_t,
    vkLen: ptr csize_t,
    pk: ptr uint8,
    pkCap: csize_t,
    pkLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_prepare".}

proc halo2IpaBn254ProveRaw*(
    pk: ptr uint8,
    pkLen: csize_t,
    witness: ptr uint8,
    witnessLen: csize_t,
    instances: ptr uint8,
    instancesLen: csize_t,
    proof: ptr uint8,
    proofCap: csize_t,
    proofLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_prove".}

proc halo2IpaBn254VerifyRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    proof: ptr uint8,
    proofLen: csize_t,
    publicInstances: ptr uint8,
    publicInstancesLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_verify".}

proc halo2IpaBn254VerifyPinnedRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    verifyingKeySha256: ptr uint8,
    verifyingKeySha256Len: csize_t,
    proof: ptr uint8,
    proofLen: csize_t,
    publicInstances: ptr uint8,
    publicInstancesLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_verify_pinned".}

proc halo2IpaBn254VkValidatePinnedRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    verifyingKeySha256: ptr uint8,
    verifyingKeySha256Len: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_vk_validate_pinned".}

proc halo2IpaBn254VkValidateRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_vk_validate".}

proc halo2IpaBn254PkValidateRaw*(
    provingKey: ptr uint8,
    provingKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_pk_validate".}

proc halo2IpaBn254ProofValidateRaw*(
    proof: ptr uint8,
    proofLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_proof_validate".}

proc halo2IpaBn254InstancesValidateRaw*(
    publicInstances: ptr uint8,
    publicInstancesLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_instances_validate".}

proc groth16Bn254VerifyRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    proof: ptr uint8,
    proofLen: csize_t,
    publicInputs: ptr uint8,
    publicInputsLen: csize_t,
    publicInputCount: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_verify".}

proc groth16Bn254VkValidateRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_vk_validate".}

proc groth16Bn254ProofValidateRaw*(
    proof: ptr uint8,
    proofLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_proof_validate".}

proc plonkBn254VerifyRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    proof: ptr uint8,
    proofLen: csize_t,
    publicInputs: ptr uint8,
    publicInputsLen: csize_t,
    publicInputCount: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonk_bn254_verify".}

proc plonkBn254VkValidateRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonk_bn254_vk_validate".}

proc plonkBn254ProofValidateRaw*(
    proof: ptr uint8,
    proofLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonk_bn254_proof_validate".}

proc plonky2VerifyRaw*(
    proofWithPublicInputs: ptr uint8,
    proofWithPublicInputsLen: csize_t,
    verifierOnlyCircuitData: ptr uint8,
    verifierOnlyCircuitDataLen: csize_t,
    commonCircuitData: ptr uint8,
    commonCircuitDataLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonky2_verify".}

proc plonky2VerifierValidateRaw*(
    verifierOnlyCircuitData: ptr uint8,
    verifierOnlyCircuitDataLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonky2_verifier_validate".}

proc plonky2CommonValidateRaw*(
    commonCircuitData: ptr uint8,
    commonCircuitDataLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonky2_common_validate".}

proc halo2KzgBn254VerifyRaw*(
  params: ptr uint8,
  paramsLen: csize_t,
  verifyingKey: ptr uint8,
  verifyingKeyLen: csize_t,
  proof: ptr uint8,
  proofLen: csize_t,
  publicInstances: ptr uint8,
  publicInstancesLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_halo2_kzg_bn254_verify".}

proc halo2KzgBn254ParamsValidateRaw*(
  params: ptr uint8,
  paramsLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_halo2_kzg_bn254_params_validate".}

proc halo2KzgBn254VkValidateRaw*(
  verifyingKey: ptr uint8,
  verifyingKeyLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_halo2_kzg_bn254_vk_validate".}

proc halo2KzgBn254InstancesValidateRaw*(
  publicInstances: ptr uint8,
  publicInstancesLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_halo2_kzg_bn254_instances_validate".}

# Groth16 circuit-bound prover. Callbacks fill all requested bytes using a CSPRNG.
type Groth16RandomCallback* = proc(output: ptr uint8; length: csize_t): cint {.cdecl.}
proc groth16Bn254ProveRaw*(
    circuit: ptr uint8; circuitLen: csize_t; key: ptr uint8; keyLen: csize_t;
    publicInputs: ptr uint8; publicLen: csize_t; witness: ptr uint8; witnessLen: csize_t;
    random: Groth16RandomCallback; output: ptr uint8; outputLen: csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_prove".}
proc groth16Bn254SetupRaw*(
    circuit: ptr uint8; circuitLen: csize_t; random: Groth16RandomCallback;
    key: ptr uint8; keyCap: csize_t; keyLen: ptr csize_t;
    vk: ptr uint8; vkCap: csize_t; vkLen: ptr csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_setup".}

# RFC 9180 Base mode: X25519 / HKDF-SHA256 / ChaCha20-Poly1305.
proc hpkeGenerateSecretKeyRaw*(output: ptr uint8, outputLen: csize_t): cint
  {.importc: "rustcrypto_hpke_generate_secret_key", cdecl.}
proc hpkePublicKeyRaw*(key: ptr uint8, keyLen: csize_t,
    output: ptr uint8, outputLen: csize_t): cint
  {.importc: "rustcrypto_hpke_public_key", cdecl.}
proc hpkeSealRaw*(key: ptr uint8, keyLen: csize_t,
    info: ptr uint8, infoLen: csize_t, aad: ptr uint8, aadLen: csize_t,
    plaintext: ptr uint8, plaintextLen: csize_t,
    output: ptr uint8, outputLen: csize_t): cint
  {.importc: "rustcrypto_hpke_seal", cdecl.}
proc hpkeOpenRaw*(key: ptr uint8, keyLen: csize_t,
    info: ptr uint8, infoLen: csize_t, aad: ptr uint8, aadLen: csize_t,
    sealed: ptr uint8, sealedLen: csize_t,
    output: ptr uint8, outputLen: csize_t): cint
  {.importc: "rustcrypto_hpke_open", cdecl.}
proc hpkeClearSecretKeyRaw*(key: ptr uint8, keyLen: csize_t): cint
  {.importc: "rustcrypto_hpke_clear_secret_key", cdecl.}

when defined(rustcryptoBulletproofsR1csPoc):
  proc bulletproofsR1csInspectRaw*(
      circuit: ptr byte; circuitLen: csize_t;
      output: ptr byte; capacity: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_inspect".}

  proc bulletproofsR1csRequiredProofLenRaw*(
      circuit: ptr byte; circuitLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_required_proof_len".}

  proc bulletproofsR1csProveRaw*(
      circuit: ptr byte; circuitLen: csize_t;
      publicInputs: ptr byte; publicLen: csize_t;
      witness: ptr byte; witnessLen: csize_t;
      blindings: ptr byte; blindingsLen: csize_t;
      context: ptr byte; contextLen: csize_t;
      output: ptr byte; capacity: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_prove".}

  proc bulletproofsR1csVerifyRaw*(
      circuit: ptr byte; circuitLen: csize_t;
      publicInputs: ptr byte; publicLen: csize_t;
      context: ptr byte; contextLen: csize_t;
      proof: ptr byte; proofLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_verify".}

  proc bulletproofsR1csVerifyWithCommitmentsRaw*(
      circuit: ptr byte; circuitLen: csize_t;
      publicInputs: ptr byte; publicLen: csize_t;
      context: ptr byte; contextLen: csize_t;
      proof: ptr byte; proofLen: csize_t;
      expected: ptr byte; expectedLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_verify_with_commitments".}

  proc bulletproofsR1csValidateRaw*(
      kind: uint32; data: ptr byte; len: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_validate".}

# Plonky3 transparent STARK profile (experimental; built with the `plonky3`
# Cargo feature). All buffers are caller-owned; this ABI never returns Rust
# allocations.
proc plonky3ProveRaw*(
    profileId: uint32;
    airId: uint32;
    revision: uint32;
    witness: ptr uint8;
    witnessLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
    output: ptr uint8;
    outputCapacity: csize_t;
    writtenLen: ptr csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_prove".}

proc plonky3VerifyRaw*(
    profileId: uint32;
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_verify".}

proc plonky3ProofValidateRaw*(
    profileId: uint32;
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_proof_validate".}

proc plonky3PublicValuesValidateRaw*(
    profileId: uint32;
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_public_values_validate".}

proc plonky3ProfileIdRaw*(): uint32
  {.cdecl, importc: "rustcrypto_plonky3_profile_id".}

proc plonky3ProfileRevisionRaw*(): uint32
  {.cdecl, importc: "rustcrypto_plonky3_profile_revision".}

proc plonky3MaxProofLenRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_plonky3_max_proof_len".}
