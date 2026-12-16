## Freestanding Bare Wasm consumer/link probe for the Zakura verify-only
## profile. Build compatibility only; the module is never executed.
##
## References the public high-level APIs, including the ID12 (u128
## conservation) witness/domain/commitment/instances/prepare/verify and the
## C ABI prove stub, so the final link keeps the verifier, VK prepare (upstream
## keygen_vk path), public params artifact and instruction/statement helpers
## reachable.  The verify-only profile intentionally keeps
## `rustcrypto_zakura_prove` as an unsupported ABI stub (status 27) but must
## never link secret RNG/PK/create_proof/keygen_pk/Prover internals.

import rustcrypto/algorithm/zakura

proc nim_probe_zakura_verify_only*(): cint {.
    exportc: "nim_probe_zakura_verify_only", cdecl.} =
  let profile = Zakura.profileInfo()
  let cubic = Zakura.circuitInfo(zcCubic)
  let u128Info = Zakura.circuitInfo(zcU128Conservation)

  let domain = Zakura.u64ToField(0x5a4b3c2d'u64)
  let totalIn = Zakura.u128ToField(18'u64, 0'u64)
  let totalOut = Zakura.u128ToField(18'u64, 0'u64)
  let commitment = Zakura.u128ConservationCommitment(
    domain,
    7'u64, 0'u64, 11'u64, 0'u64, 5'u64, 0'u64, 13'u64, 0'u64,
  )
  let witness = Zakura.u128ConservationWitness(
    domain,
    7'u64, 0'u64, 11'u64, 0'u64, 5'u64, 0'u64, 13'u64, 0'u64,
  )
  let domainTag = Zakura.u128ConservationDomainTag()
  let instances = Zakura.encodeInstances(
    zcU128Conservation, 11,
    [totalIn, totalOut, domain, commitment],
  )

  let keys = Zakura.prepare(zcU128Conservation, k = 11)
  let vkDigest = keys.vkDigest()
  let paramsDigest = keys.paramsDigest()
  Zakura.validateVkPinned(keys, vkDigest)

  let proof = ZakuraProof(bytes: @[0'u8])
  let verifyInputs = ZakuraInstances(bytes: instances.bytes)
  let checkedProof = proof
  Zakura.validateProof(checkedProof)
  Zakura.validateInstances(verifyInputs)
  let verified = Zakura.verify(keys, proof, instances)
  let pinned = Zakura.verifyPinned(keys, vkDigest, proof, instances)

  # Verify-only ABI stub: the call is retained so the distinction between the
  # public unsupported prove root and forbidden internal prover symbols is
  # visible in the final link (S3 never executes this module).
  let proveStubResult = Zakura.prove(keys, witness, instances)

  let artifact = Zakura.paramsArtifact(11'u32)
  let artifactDigest = Zakura.validateParamsArtifact(artifact)
  Zakura.loadParamsArtifact(artifact, artifactDigest)
  let paramsDigestByK = Zakura.paramsDigest(11'u32)
  keys.release()

  result = cint(
    ord(profile.profileId == 1'u32) +
      ord(profile.codecVersion == 1'u32) +
      ord(profile.capabilities != 0'u32) +
      ord(cubic.circuitId == 1'u32) +
      ord(u128Info.circuitId == 12'u32) +
      ord(u128Info.circuitVersion == 1'u32) +
      ord(u128Info.witnessLen == 96'u32) +
      ord(u128Info.instanceValues == 4'u32) +
      ord(verified) + ord(pinned) +
      ord(paramsDigest == paramsDigestByK) +
      witness.len + domainTag[0].int + domain[0].int +
      commitment[0].int + totalIn[0].int + totalOut[0].int +
      proof.bytes.len + proveStubResult.bytes.len +
      artifact.len + artifactDigest.toBytes()[0].int +
      vkDigest.toBytes()[0].int + paramsDigest.toBytes()[0].int
  )
