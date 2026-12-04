## leanSPHINCS / leanXMSS / leanVM example.
##
## Build after `bash ci/test_lean.sh` has produced and synced the opt-in bundle:
##   nim c -r -d:release --path:../../src -d:rustcryptoLean lean_pq.nim
##
## The VM aggregate is the expensive step (seconds to minutes). Remove that
## block if you only want to exercise the signature schemes.
import std/[os, sequtils]

import rustcrypto/algorithm/lean_sphincs
import rustcrypto/algorithm/lean_xmss
import rustcrypto/algorithm/lean_vm

# leanSPHINCS: stateless, exactly 32-byte messages.
let sphincsSeed = LeanSphincsSeed.fromBytes(newSeqWith(32, 0xA1'u8))
let sphincsKey = LeanSphincs.privateKeyFromSeed(sphincsSeed)
let sphincsPublicKey = LeanSphincs.publicKey(sphincsKey)
let message = LeanSphincsMessageDigest.fromBytes(newSeqWith(32, 0xB2'u8))
let sphincsSignature = LeanSphincs.sign(message, sphincsKey)
doAssert LeanSphincs.verify(message, sphincsPublicKey, sphincsSignature)

# leanXMSS: stateful, requires a durable store. Use a real path in production.
let stateRoot = getTempDir() / "rustcrypto-lean-pq-example"
removeDir(stateRoot)
var xmssKey = LeanXmss.privateKeyFromSeed(
  seedFromBytes(newSeqWith(32, 0xC3'u8)), openStateStore(stateRoot))
let xmssMessage = messageFromBytes(newSeqWith(32, 0xD4'u8))
let xmssSignature = LeanXmss.sign(xmssMessage, xmssKey)
doAssert LeanXmss.verify(
  xmssMessage, LeanXmss.publicKey(xmssKey), xmssSignature)

# leanVM: aggregate raw signatures into one proof; claims stay separate.
let sphincsClaim = LeanSphincsClaim(
  publicKey: sphincsPublicKey, message: message)
let xmssClaim = LeanXmssClaim(
  publicKey: LeanXmss.publicKey(xmssKey), message: xmssMessage)
var proof = LeanVM.aggregate(
  [LeanXmssSignedMessage(claim: xmssClaim, signature: xmssSignature)],
  [LeanSphincsSignedMessage(claim: sphincsClaim, signature: sphincsSignature)])
doAssert LeanVM.verify(proof, [xmssClaim], [sphincsClaim])
let proofBytes = proof.toBytes()
doAssert proofBytes.len > 0
close(proof)

close(xmssKey)
removeDir(stateRoot)
echo "leanPQ example ok: proof ", proofBytes.len, " bytes"
