import unittest
import ../support/test_event_formatter
import std/[os, sequtils]

import rustcrypto/algorithm/lean_vm
import rustcrypto/algorithm/lean_sphincs
import rustcrypto/algorithm/lean_xmss

suite "leanVM recursive aggregation":
  test "setup, metadata and argument validation":
    LeanVM.setup()
    LeanVM.setup(0)
    expect ValueError:
      LeanVM.setup(1)
    LeanVM.setLowMemory(false)
    LeanVM.setLowMemory(true)
    LeanVM.setLowMemory(false)
    check LeanVM.protocolVersion() == 2'u32
    check LeanVM.maxChildren() == 16
    check LeanVM.maxProofLen() == 64 * 1024 * 1024
    var noChildren: seq[LeanVmVerifiedAggregate]
    expect ValueError:
      discard LeanVM.merge(noChildren)
    expect ValueError:
      discard LeanVM.aggregate([], [])
    expect ValueError:
      discard LeanVM.fromBytes(@[], [], [])

  test "one leanSPHINCS claim end-to-end":
    let seed = LeanSphincsSeed.fromBytes(newSeqWith(32, 7'u8))
    let sk = LeanSphincs.privateKeyFromSeed(seed)
    let pk = LeanSphincs.publicKey(sk)
    let message = LeanSphincsMessageDigest.fromBytes(newSeqWith(32, 9'u8))
    let signature = LeanSphincs.sign(message, sk)
    check LeanSphincs.verify(message, pk, signature)

    let claim = LeanSphincsClaim(publicKey: pk, message: message)
    let signed = LeanSphincsSignedMessage(claim: claim, signature: signature)

    # The same signed claim is supplied twice: the canonical claim list must
    # collapse the duplicate to one entry.
    let proof = LeanVM.aggregate([], [signed, signed])
    check LeanVM.verify(proof, [], [claim])

    let wrongMessage = LeanSphincsMessageDigest.fromBytes(newSeqWith(32, 10'u8))
    let wrongClaim = LeanSphincsClaim(publicKey: pk, message: wrongMessage)
    check not LeanVM.verify(proof, [], [wrongClaim])

    let bytes = proof.toBytes()
    check bytes.len > 0
    check bytes.len <= LeanVM.maxProofLen()

    # Proof bytes are verified before they become a verified aggregate.
    let verified = LeanVM.fromBytes(bytes, [], [claim])
    let claims = verified.sphincsClaims()
    check claims.len == 1
    check claims[0].publicKey == claim.publicKey
    check claims[0].message == claim.message
    check verified.xmssClaims().len == 0

    # verify does not consume the proof: it is still usable afterwards.
    check LeanVM.verify(proof, [], [claim])

    expect ValueError:
      discard LeanVM.fromBytes(bytes, [], [wrongClaim])
    expect ValueError:
      let truncated = bytes[0 ..< bytes.len - 1]
      discard LeanVM.fromBytes(truncated, [], [claim])

    # verifyAggregate produces another verified handle from the same proof.
    let verifiedAgain = LeanVM.verifyAggregate(proof, [], [claim])
    check verifiedAgain.sphincsClaims().len == 1

  test "mixed leanXMSS and leanSPHINCS claims":
    let root = getTempDir() / "rustcrypto-lean-vm-mixed" /
      $getCurrentProcessId()
    removeDir(root)
    var xmssKey: LeanXmssSecretKey
    try:
      let store = openStateStore(root)
      xmssKey = LeanXmss.privateKeyFromSeed(
        seedFromBytes(newSeqWith(32, 0x21'u8)), store)
      let xmssPublicKey = LeanXmss.publicKey(xmssKey)
      let xmssMessage = messageFromBytes(newSeqWith(32, 0x22'u8))
      let xmssSignature = LeanXmss.sign(xmssMessage, xmssKey)
      check LeanXmss.verify(xmssMessage, xmssPublicKey, xmssSignature)
      let xmssClaim = LeanXmssClaim(
        publicKey: xmssPublicKey, message: xmssMessage)
      let xmssSigned = LeanXmssSignedMessage(
        claim: xmssClaim, signature: xmssSignature)

      let sphincsSeed = LeanSphincsSeed.fromBytes(newSeqWith(32, 0x23'u8))
      let sphincsKey = LeanSphincs.privateKeyFromSeed(sphincsSeed)
      let sphincsPublicKey = LeanSphincs.publicKey(sphincsKey)
      let sphincsMessage = LeanSphincsMessageDigest.fromBytes(
        newSeqWith(32, 0x24'u8))
      let sphincsSignature = LeanSphincs.sign(sphincsMessage, sphincsKey)
      let sphincsClaim = LeanSphincsClaim(
        publicKey: sphincsPublicKey, message: sphincsMessage)
      let sphincsSigned = LeanSphincsSignedMessage(
        claim: sphincsClaim, signature: sphincsSignature)

      var proof = LeanVM.aggregate([xmssSigned], [sphincsSigned])
      check LeanVM.verify(proof, [xmssClaim], [sphincsClaim])
      let verified = LeanVM.verifyAggregate(proof, [xmssClaim], [sphincsClaim])
      check verified.xmssClaims().len == 1
      check verified.sphincsClaims().len == 1
      check verified.xmssClaims()[0].publicKey == xmssPublicKey
      check verified.sphincsClaims()[0].publicKey == sphincsPublicKey
      check not LeanVM.verify(proof, [], [sphincsClaim])
      close(proof)
    finally:
      close(xmssKey)
      removeDir(root)
