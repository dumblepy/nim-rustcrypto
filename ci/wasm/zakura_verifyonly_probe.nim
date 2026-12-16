## Freestanding Bare Wasm consumer/link probe for the Zakura verify-only
## profile. Build compatibility only; the module is never executed.
##
## References the public high-level APIs so the final link keeps the verifier,
## pinned verifier and public params artifact roots reachable without touching
## entropy or host I/O at build time.

import rustcrypto/algorithm/zakura

proc nim_probe_zakura_verify_only*(): cint {.
    exportc: "nim_probe_zakura_verify_only", cdecl.} =
  let profile = Zakura.profileInfo()
  let circuit = Zakura.circuitInfo(zcCubic)
  let keys = ZakuraPreparedKeys(handle: 0'u64)
  let proof = ZakuraProof(bytes: @[0'u8])
  let instances = ZakuraInstances(bytes: @[0'u8])
  var digestBytes: array[32, byte]
  let digest = ZakuraDigest(digestBytes)
  let verified = Zakura.verify(keys, proof, instances)
  let pinned = Zakura.verifyPinned(keys, digest, proof, instances)
  let artifact = Zakura.paramsArtifact(8'u32)
  let artifactDigest = Zakura.validateParamsArtifact(artifact)
  Zakura.loadParamsArtifact(artifact, artifactDigest)
  result = cint(
    ord(profile.profileId == 1'u32) +
      ord(circuit.circuitId == 1'u32) +
      ord(verified) + ord(pinned) +
      artifact.len + artifactDigest.toBytes()[0].int
  )
