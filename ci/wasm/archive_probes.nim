## Static per-archive link-only probes (Bare Wasm build compatibility only).
##
## Exactly one `coverage_<archive>` define selects the probe compiled for a
## profile.  Every exported entry point calls the public Nim API and returns a
## value derived from the representative FFI root, so section GC cannot drop
## the root or produce an empty module.  Inputs need not be valid: these
## exports are validated statically and MUST NOT be executed.
##
## BN254 legacy `groth16_prover` is the one intentional raw-ABI build-only
## probe: the high-level prover is Native-only at the WASI/Bare surface and
## this probe only proves that the legacy archive links.

when defined(coverage_profile_bls_verifier):
  ## The bls-verifier Bare policy requires the verifier root in every final
  ## module built from that profile, so each per-archive probe also keeps the
  ## verifier archive root live.
  import rustcrypto/algorithm/groth16_bls12381
  proc coverageProfileExtra(): cint =
    let blob = newSeq[byte](0)
    var input: array[1, Groth16Bls12381Fr]
    result = cint(ord(Groth16Bls12381.verify(blob, blob, input)))
elif defined(coverage_profile_plonky3_app_verify_only):
  ## The plonky3-app verify-only policy requires all five metadata roots in
  ## every final module built from that profile.
  import rustcrypto/algorithm/plonky3_app
  import "../../examples/plonky3-external-air/nim/plonky3_app_example_provider"
  proc coverageProfileExtra(): cint =
    let profileId = Plonky3ExampleBackend.profileId()
    let profileRevision = Plonky3ExampleBackend.profileRevision()
    let headerLen = Plonky3ExampleBackend.headerLen()
    let digestLen = Plonky3ExampleBackend.digestLen()
    let maxProofLen = Plonky3ExampleBackend.maxProofLen()
    result = if profileId != 0'u32 and profileRevision != 0'u32 and
        headerLen > 0 and digestLen > 0 and maxProofLen > 0:
      cint(1)
    else:
      cint(0)
else:
  template coverageProfileExtra(): cint = cint(0)

when defined(coverage_sha256):
  import rustcrypto/algorithm/sha256
  proc nim_probe_archive_sha256*(n: cint): cint {.exportc, cdecl.} =
    result = cint(sha256("abc")[0]) + coverageProfileExtra()

when defined(coverage_sha3):
  import rustcrypto/algorithm/sha3
  proc nim_probe_archive_sha3*(n: cint): cint {.exportc, cdecl.} =
    result = cint(sha3_256("abc")[0]) + coverageProfileExtra()

when defined(coverage_blake2):
  import rustcrypto/algorithm/blake2
  proc nim_probe_archive_blake2*(n: cint): cint {.exportc, cdecl.} =
    result = cint(blake2b512("abc")[0]) + coverageProfileExtra()

when defined(coverage_hmac):
  import rustcrypto/algorithm/hmac
  proc nim_probe_archive_hmac*(n: cint): cint {.exportc, cdecl.} =
    result = cint(hmacSha256("key", "abc")[0]) + coverageProfileExtra()

when defined(coverage_hkdf):
  import rustcrypto/algorithm/hkdf
  proc nim_probe_archive_hkdf*(n: cint): cint {.exportc, cdecl.} =
    result = cint(hkdfSha256Extract("salt", "ikm")[0]) + coverageProfileExtra()

when defined(coverage_pbkdf2):
  import rustcrypto/algorithm/pbkdf2
  proc nim_probe_archive_pbkdf2*(n: cint): cint {.exportc, cdecl.} =
    result = cint(pbkdf2HmacSha256("password", "salt", 1, 32)[0]) + coverageProfileExtra()

when defined(coverage_scrypt):
  import rustcrypto/algorithm/scrypt
  proc nim_probe_archive_scrypt*(n: cint): cint {.exportc, cdecl.} =
    result = cint(scrypt("", "", 16, 1, 1, 32)[0]) + coverageProfileExtra()

when defined(coverage_argon2):
  import rustcrypto/algorithm/argon2
  proc nim_probe_archive_argon2*(n: cint): cint {.exportc, cdecl.} =
    result = cint(argon2idDerive("password", "somesalt", 8, 1, 1, 32)[0]) + coverageProfileExtra()

when defined(coverage_password_hash):
  import rustcrypto/algorithm/passwordhash
  proc nim_probe_archive_password_hash*(n: cint): cint {.exportc, cdecl.} =
    result = cint(ord(passwordHashValidate("$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHQ$YWJj"))) + coverageProfileExtra()

when defined(coverage_bcrypt):
  import rustcrypto/algorithm/bcrypt
  proc nim_probe_archive_bcrypt*(n: cint): cint {.exportc, cdecl.} =
    result = cint(ord(Bcrypt.validateHash("$2b$04$abcdefghijklmnopqrstuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu"))) + coverageProfileExtra()

when defined(coverage_aes_gcm):
  import rustcrypto/algorithm/aesgcm
  proc nim_probe_archive_aes_gcm*(n: cint): cint {.exportc, cdecl.} =
    result = cint(aes256gcmEncrypt(default(Aes256GcmKey), default(Aes256GcmNonce), [1'u8], []).tag[0]) + coverageProfileExtra()

when defined(coverage_aes_gcm_siv):
  import rustcrypto/algorithm/aesgcmsiv
  proc nim_probe_archive_aes_gcm_siv*(n: cint): cint {.exportc, cdecl.} =
    result = cint(aes256gcmsivEncrypt(default(Aes256GcmSivKey), default(Aes256GcmSivNonce), [1'u8], []).tag[0]) + coverageProfileExtra()

when defined(coverage_chacha20poly1305):
  import rustcrypto/algorithm/chacha20poly1305
  proc nim_probe_archive_chacha20poly1305*(n: cint): cint {.exportc, cdecl.} =
    result = cint(chacha20poly1305Encrypt(default(ChaCha20Poly1305Key), default(ChaCha20Poly1305Nonce), [1'u8], []).tag[0]) + coverageProfileExtra()

when defined(coverage_secp256k1):
  import rustcrypto/algorithm/secp256k1
  proc nim_probe_archive_secp256k1*(n: cint): cint {.exportc, cdecl.} =
    var sk: Secp256k1SecretKey
    sk[^1] = 1
    result = cint(Secp256k1.publicKeyCompressed(sk)[0]) + coverageProfileExtra()

when defined(coverage_schnorr):
  import rustcrypto/algorithm/schnorr
  proc nim_probe_archive_schnorr*(n: cint): cint {.exportc, cdecl.} =
    var sk: SchnorrSecretKey
    sk[^1] = 1
    result = cint(Schnorr.publicKey(sk)[0]) + coverageProfileExtra()

when defined(coverage_p256):
  import rustcrypto/algorithm/p256
  proc nim_probe_archive_p256*(n: cint): cint {.exportc, cdecl.} =
    var sk: P256SecretKey
    sk[^1] = 1
    result = cint(P256.publicKeyCompressed(sk)[0]) + coverageProfileExtra()

when defined(coverage_p384):
  import rustcrypto/algorithm/p384
  proc nim_probe_archive_p384*(n: cint): cint {.exportc, cdecl.} =
    var sk: P384SecretKey
    sk[^1] = 1
    result = cint(P384.publicKeyCompressed(sk)[0]) + coverageProfileExtra()

when defined(coverage_ed25519):
  import rustcrypto/algorithm/ed25519
  proc nim_probe_archive_ed25519*(n: cint): cint {.exportc, cdecl.} =
    result = cint(Ed25519.publicKey(default(Ed25519SecretKey))[0]) + coverageProfileExtra()

when defined(coverage_rsa):
  import rustcrypto/algorithm/rsa
  proc nim_probe_archive_rsa*(n: cint): cint {.exportc, cdecl.} =
    let der = newSeq[byte](int(n))
    result = cint(Rsa.publicKeyToSpkiDer(der).len) + coverageProfileExtra()

when defined(coverage_hpke):
  import rustcrypto/algorithm/hpke
  proc nim_probe_archive_hpke*(n: cint): cint {.exportc, cdecl.} =
    var sk: HpkeSecretKey
    sk[0] = 1
    result = cint(Hpke.publicKey(sk)[0]) + coverageProfileExtra()

when defined(coverage_x509):
  import rustcrypto/algorithm/x509
  proc nim_probe_archive_x509*(n: cint): cint {.exportc, cdecl.} =
    let der = newSeq[byte](int(n))
    result = cint(ord(x509CertValidateDer(der))) + coverageProfileExtra()

when defined(coverage_bls):
  import rustcrypto/algorithm/bls
  proc nim_probe_archive_bls*(n: cint): cint {.exportc, cdecl.} =
    result = cint(Bls.g1Generator(BlsG1Compressed)[0]) + coverageProfileExtra()

when defined(coverage_field_profile):
  import rustcrypto/algorithm/field_profile
  proc nim_probe_archive_field_profile*(n: cint): cint {.exportc, cdecl.} =
    var input: array[32, byte]
    result = cint(ord(FieldProfile.validate(fpBls12381Scalar, input))) + coverageProfileExtra()

when defined(coverage_plonky2):
  import rustcrypto/algorithm/plonky2
  proc nim_probe_archive_plonky2*(n: cint): cint {.exportc, cdecl.} =
    let blob = newSeq[byte](int(n))
    result = cint(ord(Plonky2Goldilocks.verify(blob, blob, blob))) + coverageProfileExtra()

when defined(coverage_bn254):
  import rustcrypto/algorithm/bn254
  proc nim_probe_archive_bn254*(n: cint): cint {.exportc, cdecl.} =
    var point: Bn254G1
    result = cint(ord(Bn254.isValidG1(point))) + coverageProfileExtra()

when defined(coverage_bn254_field):
  import rustcrypto/algorithm/bn254_field
  proc nim_probe_archive_bn254_field*(n: cint): cint {.exportc, cdecl.} =
    var x: Bn254Fr
    result = cint(ord(Bn254Field.isCanonicalFr(x))) + coverageProfileExtra()

when defined(coverage_poseidon):
  import rustcrypto/algorithm/poseidon
  import rustcrypto/algorithm/bn254_field
  proc nim_probe_archive_poseidon*(n: cint): cint {.exportc, cdecl.} =
    var x: Bn254Fr
    result = cint(PoseidonBn254.hash([x, x])[0]) + coverageProfileExtra()

when defined(coverage_poseidon2):
  import rustcrypto/algorithm/poseidon2
  import rustcrypto/algorithm/bn254_field
  proc nim_probe_archive_poseidon2*(n: cint): cint {.exportc, cdecl.} =
    var x: Bn254Fr
    result = cint(Poseidon2Bn254.hash([x, x])[0]) + coverageProfileExtra()

when defined(coverage_groth16):
  import rustcrypto/algorithm/groth16
  import rustcrypto/algorithm/bn254_field
  proc nim_probe_archive_groth16*(n: cint): cint {.exportc, cdecl.} =
    let blob = newSeq[byte](int(n))
    var input: array[1, Bn254Fr]
    result = cint(ord(Groth16Bn254.verify(blob, blob, input))) + coverageProfileExtra()

when defined(coverage_plonk_bn254):
  import rustcrypto/algorithm/plonk
  import rustcrypto/algorithm/bn254_field
  proc nim_probe_archive_plonk_bn254*(n: cint): cint {.exportc, cdecl.} =
    let blob = newSeq[byte](int(n))
    var input: array[1, Bn254Fr]
    result = cint(ord(PlonkBn254.verify(blob, blob, input))) + coverageProfileExtra()

when defined(coverage_halo2_kzg):
  import rustcrypto/algorithm/halo2
  proc nim_probe_archive_halo2_kzg*(n: cint): cint {.exportc, cdecl.} =
    let blob = newSeq[byte](int(n))
    result = cint(ord(Halo2KzgBn254.verify(blob, blob, blob, blob))) + coverageProfileExtra()

when defined(coverage_halo2_ipa):
  import rustcrypto/algorithm/halo2_ipa
  proc nim_probe_archive_halo2_ipa*(n: cint): cint {.exportc, cdecl.} =
    let blob = newSeq[byte](int(n))
    result = cint(ord(Halo2IpaBn254.verify(blob, blob, blob))) + coverageProfileExtra()

when defined(coverage_groth16_prover):
  import rustcrypto/algorithm/ffi/groth16_prover
  proc nim_probe_archive_groth16_prover*(n: cint): cint {.exportc, cdecl.} =
    var keyLen, vkLen: csize_t
    result = groth16Bn254SetupRaw(
      nil, 0, nil, nil, 0, addr keyLen, nil, 0, addr vkLen
    ) + coverageProfileExtra()

when defined(coverage_groth16_bls12381):
  import rustcrypto/algorithm/groth16_bls12381
  proc nim_probe_archive_groth16_bls12381*(n: cint): cint {.exportc, cdecl.} =
    let blob = newSeq[byte](int(n))
    var input: array[1, Groth16Bls12381Fr]
    result = cint(ord(Groth16Bls12381.verify(blob, blob, input))) + coverageProfileExtra()

when defined(coverage_zakura):
  import rustcrypto/algorithm/zakura
  proc nim_probe_archive_zakura*(n: cint): cint {.exportc, cdecl.} =
    var keys: ZakuraPreparedKeys
    var proof: ZakuraProof
    var instances: ZakuraInstances
    result = cint(ord(Zakura.verify(keys, proof, instances))) + coverageProfileExtra()

when defined(coverage_bulletproofs_r1cs):
  import rustcrypto/algorithm/bulletproofs_r1cs
  proc nim_probe_archive_bulletproofs_r1cs*(n: cint): cint {.exportc, cdecl.} =
    ## Bare Wasm is import-free: the prove/verify paths pull the wasm-bindgen
    ## getrandom entropy adapter for OsRng, so the representative semantic root
    ## is the public structural validation API (proof/public-input/commitment).
    let proofValid = BulletproofsR1cs.validateProof([])
    let inputsValid = BulletproofsR1cs.validatePublicInputs([])
    let commitmentsValid = BulletproofsR1cs.validateCommitments([])
    result = cint(
      ord(proofValid) + ord(inputsValid) + ord(commitmentsValid)
    ) + coverageProfileExtra()

when defined(coverage_plonky3_app):
  import rustcrypto/algorithm/plonky3_app
  import "../../examples/plonky3-external-air/nim/plonky3_app_example_provider"
  proc nim_probe_archive_plonky3_app*(n: cint): cint {.exportc, cdecl.} =
    let blob = newSeq[byte](int(n))
    result = cint(ord(Plonky3ExampleBackend.verify(3'u32, 1'u32, blob, blob))) + coverageProfileExtra()
