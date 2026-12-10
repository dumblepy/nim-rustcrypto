import std/[strutils, unittest]
import ../../src/rustcrypto/algorithm/[groth16_bls12381, groth16_bls12381_prover]

proc fr(n: int): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex("00".repeat(31) & toHex(n, 2))

suite "Groth16 BLS12-381 prover":
  test "square roundtrip through the profile verifier":
    var circuit = Groth16Bls12381Prover.circuit(1, 1)
    let secret = circuit.privateInput(0)
    let squared = circuit.mul(secret, secret)
    circuit.enforceEqual(squared, circuit.publicInput(0))
    let keys = Groth16Bls12381Prover.setup(circuit)
    check Groth16Bls12381.validateVerifyingKey(keys.verifyingKey)
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, [fr(9)], [fr(3)]
    )
    check proof.len == Groth16Bls12381ProofV1Len
    check Groth16Bls12381.validateProof(proof)
    check Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(9)])
    check not Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(8)])
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, [fr(9)], [fr(4)]
      )

  test "prepared key handles avoid repeated key decode":
    var circuit = Groth16Bls12381Prover.circuit(1, 1)
    let secret = circuit.privateInput(0)
    let squared = circuit.mul(secret, secret)
    circuit.enforceEqual(squared, circuit.publicInput(0))
    let keys = Groth16Bls12381Prover.setup(circuit)
    var prepared = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
    let proofA = Groth16Bls12381Prover.prove(prepared, [fr(9)], [fr(3)])
    let proofB = Groth16Bls12381Prover.prove(prepared, [fr(9)], [fr(3)])
    check Groth16Bls12381.verify(keys.verifyingKey, proofA, [fr(9)])
    check Groth16Bls12381.verify(keys.verifyingKey, proofB, [fr(9)])
    Groth16Bls12381Prover.release(prepared)
    check prepared.handle == 0
    expect ValueError:
      discard Groth16Bls12381Prover.prove(prepared, [fr(9)], [fr(3)])
    expect ValueError:
      Groth16Bls12381Prover.release(prepared)

  test "prepared key registry is bounded":
    var circuit = Groth16Bls12381Prover.circuit(1, 1)
    let secret = circuit.privateInput(0)
    let squared = circuit.mul(secret, secret)
    circuit.enforceEqual(squared, circuit.publicInput(0))
    let keys = Groth16Bls12381Prover.setup(circuit)
    var prepared: array[Groth16Bls12381MaxPreparedKeys, Groth16Bls12381PreparedKey]
    for i in 0 ..< prepared.len:
      prepared[i] = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
    expect ValueError:
      discard Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
    for i in 0 ..< prepared.len:
      Groth16Bls12381Prover.release(prepared[i])

  test "cubic statement y = x^3 + x + 5 is constrained":
    var circuit = Groth16Bls12381Prover.circuit(1, 1)
    let x = circuit.privateInput(0)
    let x2 = circuit.mul(x, x)
    let x3 = circuit.mul(x2, x)
    let five = circuit.constant(fr(5))
    let y = circuit.add(x3, circuit.add(x, five))
    circuit.enforceEqual(y, circuit.publicInput(0))
    let keys = Groth16Bls12381Prover.setup(circuit)
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, [fr(35)], [fr(3)]
    )
    check Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(35)])
    check not Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(36)])
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, [fr(35)], [fr(4)]
      )

  test "select requires a boolean selector":
    var circuit = Groth16Bls12381Prover.circuit(1, 2)
    let selector = circuit.privateInput(0)
    let chosen = circuit.select(
      selector, circuit.privateInput(0), circuit.privateInput(1)
    )
    circuit.enforceEqual(chosen, circuit.publicInput(0))
    let keys = Groth16Bls12381Prover.setup(circuit)
    # selector=1 selects private[0]=1; public output is 1.
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, [fr(1)], [fr(1), fr(7)]
    )
    check Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(1)])
    # selector=0 selects private[1]=7; public output is 7.
    let zeroProof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, [fr(7)], [fr(0), fr(7)]
    )
    check Groth16Bls12381.verify(keys.verifyingKey, zeroProof, [fr(7)])
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, [fr(1)], [fr(2), fr(7)]
      )

  test "range and bounded sum reject overflow witnesses":
    var circuit = Groth16Bls12381Prover.circuit(1, 4)
    var values: array[4, Groth16Bls12381Wire]
    for i in 0 ..< 4:
      values[i] = circuit.privateInput(i)
    let total = circuit.boundedSum(values, 64)
    circuit.enforceEqual(total, circuit.publicInput(0))
    let keys = Groth16Bls12381Prover.setup(circuit)
    let publicInputs = [fr(18)]
    let witness = [fr(7), fr(11), fr(0), fr(0)]
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, publicInputs, witness
    )
    check Groth16Bls12381.verify(keys.verifyingKey, proof, publicInputs)

    # 2^64-1 + 1 is out of range; the range constraint rejects it even though
    # the field sum would fit.
    let badWitness = [
      Groth16Bls12381.parseFrHex("00".repeat(24) & "ffffffffffffffff"),
      fr(1),
      fr(0),
      fr(0),
    ]
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, [fr(0)], badWitness
      )

  test "range 128 boundaries and overflow":
    var circuit = Groth16Bls12381Prover.circuit(1, 1)
    let value = circuit.privateInput(0)
    circuit.enforceRange(value, 128)
    circuit.enforceEqual(value, circuit.publicInput(0))
    let keys = Groth16Bls12381Prover.setup(circuit)
    let max = Groth16Bls12381.parseFrHex("00".repeat(16) & "ff".repeat(16))
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, [max], [max]
    )
    check Groth16Bls12381.verify(keys.verifyingKey, proof, [max])
    let overflow = Groth16Bls12381.parseFrHex(
      "00".repeat(15) & "01" & "00".repeat(16)
    )
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, [overflow], [overflow]
      )

  test "2-in/2-out value conservation is constrained":
    var circuit = Groth16Bls12381Prover.circuit(2, 4)
    let inSum = circuit.boundedSum(
      [circuit.privateInput(0), circuit.privateInput(1)], 64
    )
    let outSum = circuit.boundedSum(
      [circuit.privateInput(2), circuit.privateInput(3)], 64
    )
    circuit.enforceEqual(inSum, circuit.publicInput(0))
    circuit.enforceEqual(outSum, circuit.publicInput(1))
    let keys = Groth16Bls12381Prover.setup(circuit)
    let publicInputs = [fr(18), fr(18)]
    let witness = [fr(7), fr(11), fr(5), fr(13)]
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, publicInputs, witness
    )
    check Groth16Bls12381.verify(keys.verifyingKey, proof, publicInputs)
    check not Groth16Bls12381.verify(
      keys.verifyingKey, proof, [fr(19), fr(18)]
    )
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, publicInputs, [fr(7), fr(11), fr(5), fr(14)]
      )

  test "hash gadgets are explicitly unsupported in profile revision 1":
    var circuit = Groth16Bls12381Prover.circuit(1, 1)
    let before = circuit.toBytes()
    expect ValueError:
      discard circuit.poseidon([circuit.privateInput(0)])
    # A failed capability lookup must not leave a partial operation behind.
    check circuit.toBytes() == before
    expect ValueError:
      discard circuit.merkleRoot(
        circuit.privateInput(0), [circuit.privateInput(0)],
        [circuit.publicInput(0)]
      )
    check circuit.toBytes() == before
    expect ValueError:
      discard circuit.prf(
        fr(1), circuit.privateInput(0), circuit.publicInput(0)
      )
    check circuit.toBytes() == before

    # The same circuit remains usable for hash-free arithmetic statements.
    let secret = circuit.privateInput(0)
    let squared = circuit.mul(secret, secret)
    circuit.enforceEqual(squared, circuit.publicInput(0))
    let keys = Groth16Bls12381Prover.setup(circuit)
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, [fr(9)], [fr(3)]
    )
    check Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(9)])

  test "builder validates bounds":
    expect ValueError:
      discard Groth16Bls12381Prover.circuit(0, 1)
    var circuit = Groth16Bls12381Prover.circuit(1, 1)
    expect ValueError:
      circuit.enforceRange(circuit.privateInput(0), 129)
    expect ValueError:
      discard circuit.boundedSum([], 64)

  test "non-canonical constants are rejected":
    var circuit = Groth16Bls12381Prover.circuit(1, 0)
    var bad: Groth16Bls12381Fr
    for i in 0 ..< bad.len:
      bad[i] = 0xff
    expect ValueError:
      discard circuit.constant(bad)

  test "caller-owned witness can be cleared":
    var witness = [fr(3), fr(7)]
    Groth16Bls12381Prover.clearWitness(witness)
    check witness == [
      default(Groth16Bls12381Fr), default(Groth16Bls12381Fr)
    ]
