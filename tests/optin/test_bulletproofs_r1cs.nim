when not defined(rustcryptoBulletproofsR1csPoc):
  {.error: "Bulletproofs R1CS tests require -d:rustcryptoBulletproofsR1csPoc".}
else:
  import std/[os, unittest]
  import ../support/test_event_formatter
  import rustcrypto

  proc bytes(path: string): seq[byte] =
    let encoded = readFile(path)
    result = newSeq[byte](encoded.len)
    for i, value in encoded:
      result[i] = byte(value)

  proc asString(encoded: openArray[byte]): string =
    result = newString(encoded.len)
    for i, value in encoded:
      result[i] = char(value)

  proc elements[T](path: string): seq[T] =
    let encoded = bytes(path)
    doAssert encoded.len mod 32 == 0
    result = newSeq[T](encoded.len div 32)
    if encoded.len > 0:
      copyMem(addr result[0], unsafeAddr encoded[0], encoded.len)

  proc writeBytes(path: string; encoded: openArray[byte]) =
    writeFile(path, asString(encoded))

  proc scalar(value: int): array[32, byte] =
    doAssert value >= 0 and value < 256
    result[0] = byte(value)

  proc publicInput(value: int): BulletproofsR1csPublicInput =
    BulletproofsR1csPublicInput(scalar(value))

  proc readU16Le(encoded: openArray[byte]; offset: int): uint16 =
    uint16(encoded[offset]) or (uint16(encoded[offset + 1]) shl 8)

  proc readU32Le(encoded: openArray[byte]; offset: int): uint32 =
    uint32(encoded[offset]) or
      (uint32(encoded[offset + 1]) shl 8) or
      (uint32(encoded[offset + 2]) shl 16) or
      (uint32(encoded[offset + 3]) shl 24)

  proc inspectMatches(
      encoded: openArray[byte]; info: BulletproofsR1csInspect
  ): bool =
    if encoded.len != BulletproofsR1csInspectBytes or
        asString(encoded[0 ..< 5]) != "BPR1I" or
        readU16Le(encoded, 5) != BulletproofsR1csSpecRevision:
      return false
    for i in 0 ..< 32:
      if encoded[7 + i] != info.circuitId[i]:
        return false
    var offset = BulletproofsR1csInspectFieldsOffset
    for expected in [
        info.publicInputs,
        info.witness,
        info.committed,
        info.constraints,
        info.linearConstraints,
        info.multiplyConstraints,
        info.totalTerms,
        info.actualGates,
        info.paddedGates,
        info.proofBodyLen,
        info.proofLen,
        info.generatorBytes,
        info.circuitBytes,
      ]:
      if readU32Le(encoded, offset) != expected:
        return false
      offset += 4
    offset == encoded.len

  proc rejected(
      circuit: BulletproofsR1csCircuit;
      publicInputs: openArray[BulletproofsR1csPublicInput];
      context: openArray[byte];
      encoding: openArray[byte],
  ): bool =
    try:
      let proof = BulletproofsR1cs.loadProof(encoding)
      result = not BulletproofsR1cs.verify(circuit, publicInputs, context, proof)
    except BulletproofsR1csError:
      result = true

  disableParamFiltering()
  let dir = paramStr(1)
  let compositeCircuitBytes = bytes(dir / "circuit.bin")
  let compositeCircuit = BulletproofsR1cs.loadCircuit(compositeCircuitBytes)
  let compositePublic =
    elements[BulletproofsR1csPublicInput](dir / "public.bin")
  let compositeWitness =
    elements[BulletproofsR1csWitness](dir / "witness.bin")
  let compositeContext = bytes(dir / "context.bin")
  let native = BulletproofsR1cs.loadProof(bytes(dir / "native.bin"))

  suite "Bulletproofs R1CS inspect":
    test "composite metadata is canonical":
      let info = BulletproofsR1cs.inspect(compositeCircuit)
      check info.specRevision == BulletproofsR1csSpecRevision
      check info.publicInputs == 3'u32
      check info.witness == 648'u32
      check info.committed == 5'u32
      check info.constraints == 649'u32
      check info.linearConstraints == 72'u32
      check info.multiplyConstraints == 577'u32
      check info.totalTerms == 2511'u32
      check info.actualGates == 899'u32
      check info.paddedGates == 1024'u32
      check info.proofBodyLen == 1057'u32
      check info.proofLen == 1264'u32
      check info.generatorBytes == 65600'u32
      check info.circuitBytes == uint32(compositeCircuitBytes.len)
      check info.circuitId == sha256(asString(compositeCircuitBytes))
      check BulletproofsR1cs.requiredProofLen(compositeCircuit) ==
        int(info.proofLen)

    test "range128 metadata and gate accounting":
      let circuitBytes = bytes(dir / "range128.bin")
      let circuit = BulletproofsR1cs.loadCircuit(circuitBytes)
      let info = BulletproofsR1cs.inspect(circuit)
      check info.publicInputs == 0'u32
      check info.witness == 129'u32
      check info.committed == 1'u32
      check info.constraints == 129'u32
      check info.linearConstraints == 1'u32
      check info.multiplyConstraints == 128'u32
      check info.totalTerms == 513'u32
      check info.actualGates == 192'u32
      check info.paddedGates == 256'u32
      check info.proofBodyLen == 929'u32
      check info.proofLen == 1008'u32
      check info.generatorBytes == 16448'u32
      check info.circuitBytes == uint32(circuitBytes.len)
      check info.circuitId == sha256(asString(circuitBytes))
      check BulletproofsR1cs.requiredProofLen(circuit) == int(info.proofLen)

    test "inspect.bin matches the approved circuit":
      let path = dir / "inspect.bin"
      if fileExists(path):
        let encoded = bytes(path)
        if encoded.len != BulletproofsR1csInspectBytes:
          check false
        else:
          let compositeInfo = BulletproofsR1cs.inspect(compositeCircuit)
          let rangeCircuit =
            BulletproofsR1cs.loadCircuit(bytes(dir / "range128.bin"))
          let rangeInfo = BulletproofsR1cs.inspect(rangeCircuit)
          if asString(encoded[7 ..< 39]) == asString(compositeInfo.circuitId):
            check inspectMatches(encoded, compositeInfo)
          elif asString(encoded[7 ..< 39]) == asString(rangeInfo.circuitId):
            check inspectMatches(encoded, rangeInfo)
          else:
            check false
      let rangePath = dir / "range128-inspect.bin"
      if fileExists(rangePath):
        let rangeCircuit =
          BulletproofsR1cs.loadCircuit(bytes(dir / "range128.bin"))
        check inspectMatches(
          bytes(rangePath), BulletproofsR1cs.inspect(rangeCircuit)
        )

    test "old and malformed circuits are rejected":
      let oldBpc1 = @[
        byte('B'), byte('P'), byte('C'), byte('1'),
        1'u8, 0'u8, 0'u8, 0'u8, 1'u8, 0'u8, 0'u8, 0'u8, 1'u8, 0'u8, 0'u8,
        0'u8,
      ]
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.loadCircuit(oldBpc1)
      var wrongRevision = compositeCircuitBytes
      wrongRevision[5] = 1
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.loadCircuit(wrongRevision)
      let trailing = compositeCircuitBytes & @[0'u8]
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.loadCircuit(trailing)

  suite "Bulletproofs R1CS proof envelopes":
    test "native proof interoperability and independent commitments":
      check compositePublic.len == 3
      check BulletproofsR1cs.verify(
        compositeCircuit, compositePublic, compositeContext, native
      )
      check BulletproofsR1cs.validatePublicInputs(compositePublic)
      let commitments = native.commitments
      check commitments.len == 5
      check BulletproofsR1cs.validateCommitments(commitments)
      check BulletproofsR1cs.verifyWithCommitments(
        compositeCircuit, compositePublic, compositeContext, native,
        commitments,
      )
      check not BulletproofsR1cs.verifyWithCommitments(
        compositeCircuit, compositePublic, compositeContext, native,
        [
          commitments[4], commitments[3], commitments[2], commitments[1],
          commitments[0],
        ],
      )
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.verifyWithCommitments(
          compositeCircuit, compositePublic, compositeContext, native,
          [commitments[0]],
        )

    test "prove, roundtrip and buffer sizing":
      let required = BulletproofsR1cs.requiredProofLen(compositeCircuit)
      let proof = BulletproofsR1csProver.prove(
        compositeCircuit, compositePublic, compositeWitness, compositeContext
      )
      check proof.toBytes.len == required
      check BulletproofsR1cs.verify(
        compositeCircuit, compositePublic, compositeContext, proof
      )
      let encoded = proof.toBytes
      let roundtrip = BulletproofsR1cs.loadProof(encoded)
      check roundtrip.toBytes == encoded
      check BulletproofsR1cs.verify(
        compositeCircuit, compositePublic, compositeContext, roundtrip
      )
      check not BulletproofsR1cs.validateProof(encoded[0 ..< encoded.len - 1])
      writeBytes(dir / "nim.bin", encoded)

    test "range128 prove and optional native proof":
      let circuitBytes = bytes(dir / "range128.bin")
      let circuit = BulletproofsR1cs.loadCircuit(circuitBytes)
      let publicInputs =
        elements[BulletproofsR1csPublicInput](dir / "range128-public.bin")
      let witness =
        elements[BulletproofsR1csWitness](dir / "range128-witness.bin")
      check publicInputs.len == 0
      var rangeContext = compositeContext
      let rangeContextPath = dir / "range128-context.bin"
      if fileExists(rangeContextPath):
        rangeContext = bytes(rangeContextPath)
      let nativePath = dir / "range128-native.bin"
      if fileExists(nativePath):
        let nativeRange = BulletproofsR1cs.loadProof(bytes(nativePath))
        let withContext = BulletproofsR1cs.verify(
          circuit, publicInputs, rangeContext, nativeRange
        )
        let withoutContext =
          BulletproofsR1cs.verify(circuit, publicInputs, [], nativeRange)
        check withContext or withoutContext
      let proof = BulletproofsR1csProver.prove(
        circuit, publicInputs, witness, rangeContext
      )
      check proof.toBytes.len == BulletproofsR1cs.requiredProofLen(circuit)
      check BulletproofsR1cs.verify(circuit, publicInputs, rangeContext, proof)

    test "malformed and legacy proofs are rejected":
      let original = native.toBytes

      var wrongMagic = original
      wrongMagic[0] = byte('X')
      check not BulletproofsR1cs.validateProof(wrongMagic)
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.loadProof(wrongMagic)

      var oldBppf = @[byte('B'), byte('P'), byte('P'), byte('F'), 1'u8, 1'u8]
      oldBppf.setLen(BulletproofsR1csProofHeaderBytes)
      check not BulletproofsR1cs.validateProof(oldBppf)
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.loadProof(oldBppf)

      let truncated = original[0 ..< original.len - 1]
      check not BulletproofsR1cs.validateProof(truncated)
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.loadProof(truncated)

      let trailing = original & @[0'u8]
      check not BulletproofsR1cs.validateProof(trailing)
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.loadProof(trailing)

      var zeroCommitment = original
      for i in original.len - 32 ..< original.len:
        zeroCommitment[i] = 0
      check not BulletproofsR1cs.validateProof(zeroCommitment)
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.loadProof(zeroCommitment)

      # Structurally valid but bound to a different circuit id.
      var tamperedId = original
      tamperedId[7] = tamperedId[7] xor 0xFF
      check BulletproofsR1cs.validateProof(tamperedId)
      check rejected(
        compositeCircuit, compositePublic, compositeContext, tamperedId
      )

      # Tampered body/commitments must either fail structural validation or
      # cryptographic verification.
      var tamperedCommitment = original
      tamperedCommitment[^1] = tamperedCommitment[^1] xor 0xFF
      check rejected(
        compositeCircuit, compositePublic, compositeContext,
        tamperedCommitment,
      )

    test "statement binding rejects tampered context, public and proof":
      let changedContext = compositeContext & @[0'u8]
      check rejected(
        compositeCircuit, compositePublic, changedContext, native.toBytes
      )

      var tamperedPublic = @compositePublic
      tamperedPublic[0] = publicInput(43)
      check BulletproofsR1cs.validatePublicInputs(tamperedPublic)
      check not BulletproofsR1cs.verify(
        compositeCircuit, tamperedPublic, compositeContext, native
      )

      var tamperedProof = native.toBytes
      tamperedProof[^1] = tamperedProof[^1] xor 0xFF
      check rejected(
        compositeCircuit, compositePublic, compositeContext, tamperedProof
      )

    test "noncanonical public scalars are rejected":
      var noncanonical = newSeq[BulletproofsR1csPublicInput](
        compositePublic.len
      )
      for i in 0 ..< noncanonical.len:
        var encoded: array[32, byte]
        for value in encoded.mitems:
          value = 255
        noncanonical[i] = BulletproofsR1csPublicInput(encoded)
      check not BulletproofsR1cs.validatePublicInputs(noncanonical)
      expect BulletproofsR1csError:
        discard BulletproofsR1cs.verify(
          compositeCircuit, noncanonical, compositeContext, native
        )

    test "invalid witness length raises a controlled error":
      expect BulletproofsR1csError:
        discard BulletproofsR1csProver.prove(
          compositeCircuit, compositePublic, [], compositeContext
        )

    test "existing commitment openings can be re-proved":
      var blindings: array[5, BulletproofsR1csBlinding]
      for i in 0 ..< blindings.len:
        blindings[i] = BulletproofsR1csBlinding(scalar(2 + i))
      let original = BulletproofsR1csProver.prove(
        compositeCircuit, compositePublic, compositeWitness, compositeContext,
        blindings,
      )
      let fresh = BulletproofsR1csProver.prove(
        compositeCircuit, compositePublic, compositeWitness, compositeContext,
        blindings,
      )
      check BulletproofsR1cs.verify(
        compositeCircuit, compositePublic, compositeContext, fresh
      )
      check BulletproofsR1cs.verifyWithCommitments(
        compositeCircuit, compositePublic, compositeContext, fresh,
        original.commitments,
      )
      var differentBlindings: array[5, BulletproofsR1csBlinding]
      for i in 0 ..< differentBlindings.len:
        differentBlindings[i] = BulletproofsR1csBlinding(scalar(7 + i))
      let different = BulletproofsR1csProver.prove(
        compositeCircuit, compositePublic, compositeWitness, compositeContext,
        differentBlindings,
      )
      check not BulletproofsR1cs.verifyWithCommitments(
        compositeCircuit, compositePublic, compositeContext, different,
        original.commitments,
      )
