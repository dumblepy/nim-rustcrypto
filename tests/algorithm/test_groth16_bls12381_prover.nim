## Canonical `RCCIRB2` Groth16 / BLS12-381 prover tests.
##
## These are regression tests for the Nim wrapper and the canonical C ABI. They
## are not an independent KAT, an audit, or a production approval. Verification
## always uses the canonical `Groth16Bls12381` verifier.

import std/[strutils, unittest]
import ../../src/rustcrypto/algorithm/[
  common, groth16_bls12381, groth16_bls12381_prover,
]
import ../../src/rustcrypto/algorithm/ffi/groth16_bls12381_prover as ffiProver
import ../../src/rustcrypto/algorithm/ffi/types

const
  # Self-generated regression vectors from the pinned Neptune / Filecoin
  # Poseidon profile (BLS12-381 Fr). They are not third-party KATs.
  Poseidon12Hex =
    "6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be"
  MerkleRootHex =
    "7380346e644c7ac0783d8c80ce7bd2aa8697742d434e40db5966eb552faf78d6"
  # H3 field-native PRF KAT from `rustcrypto-ffi/tests/groth16_bls12381_hash.rs`
  # (`prf_kat_cases`). The Rust vectors are canonical little-endian `Fr` bytes;
  # these are the same values re-encoded as canonical 32-byte big-endian for
  # `parseFrHex`.
  #
  #   small_key_domain_context: key=1, domain=2, context=3
  PrfKatHex =
    "5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048"
  #   zero_key_and_inputs: key=0, domain=0, context=0
  PrfZeroKatHex =
    "2d760560a0179f6afb6c050cd4b7dfcf01e56eb7a388835356c2b6a62bf1c2b8"

proc fr(n: int): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex("00".repeat(31) & toHex(n, 2))

proc poseidon12(): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex(Poseidon12Hex)

proc merkleRootVector(): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex(MerkleRootHex)

proc prfKatVector(): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex(PrfKatHex)

proc prfZeroKatVector(): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex(PrfZeroKatHex)

proc nonCanonicalFr(): Groth16Bls12381Fr =
  for i in 0 ..< result.len:
    result[i] = 0xff

proc putU32BE(buffer: var seq[byte]; offset: int; value: uint32) =
  for i in 0 ..< 4:
    buffer[offset + i] = byte((value shr (24 - 8 * i)) and 0xff)

proc u32BE(buffer: openArray[byte]; offset: int): uint32 =
  result = 0
  for i in 0 ..< 4:
    result = (result shl 8) or uint32(buffer[offset + i])

proc appendU32(buffer: var seq[byte]; value: uint32) =
  for i in 0 ..< 4:
    buffer.add(byte((value shr (24 - 8 * i)) and 0xff))

proc appendU16(buffer: var seq[byte]; value: uint16) =
  buffer.add(byte((value shr 8) and 0xff))
  buffer.add(byte(value and 0xff))

proc appendCircuitHeader(
    buffer: var seq[byte]; publicCount, privateCount, opCount: uint32
  ) =
  for ch in "RCCIRB2\0":
    buffer.add(byte(ord(ch)))
  buffer.appendU32(publicCount)
  buffer.appendU32(privateCount)
  buffer.appendU32(opCount)

proc zeroRandom(output: ptr uint8; length: csize_t): cint {.cdecl.} =
  if output == nil or length != 32:
    return RustCryptoErrRandomFailed
  zeroMem(output, length)
  RustCryptoOk

proc poseidonCircuit(): Groth16Bls12381Circuit =
  result = Groth16Bls12381Prover.circuit(1, 2)
  let digest = result.poseidon(
    result.privateInput(0), result.privateInput(1)
  )
  result.enforceEqual(digest, result.publicInput(0))

proc addMerkleStatement(c: var Groth16Bls12381Circuit; leafIndex: int) =
  var siblings: array[Groth16Bls12381MerkleDepth, Groth16Bls12381Wire]
  var directions: array[Groth16Bls12381MerkleDepth, Groth16Bls12381Wire]
  for i in 0 ..< Groth16Bls12381MerkleDepth:
    siblings[i] = c.privateInput(1 + i)
    directions[i] = c.privateInput(1 + Groth16Bls12381MerkleDepth + i)
  let root = c.merkleRoot32(c.privateInput(leafIndex), siblings, directions)
  c.enforceEqual(root, c.publicInput(0))

proc merkleCircuit(): Groth16Bls12381Circuit =
  result = Groth16Bls12381Prover.circuit(1, 65)
  result.addMerkleStatement(0)

proc merkleWitness(): seq[Groth16Bls12381Fr] =
  result.add(fr(7))
  for i in 0 ..< Groth16Bls12381MerkleDepth:
    result.add(fr(100 + i))
  for i in 0 ..< Groth16Bls12381MerkleDepth:
    result.add(fr(if i mod 3 == 0: 1 else: 0))

proc legacyV1CircuitBytes(): seq[byte] =
  ## Fixed RCCIRB1 square statement bytes (`public[0] = private[0]^2`). Kept
  ## only as a rejection input; the revision-1 builder no longer exists.
  result = @[]
  for ch in "RCCIRB1\0":
    result.add(byte(ord(ch)))
  for n in [1'u32, 1'u32, 2'u32]:
    result.appendU32(n)
  # mul(private0, private0) -> slot 2
  result.add([2'u8, 0'u8, 2'u8])
  result.appendU32(1'u32)
  result.appendU32(1'u32)
  # equal(slot2, public0)
  result.add([3'u8, 0'u8, 2'u8])
  result.appendU32(2'u32)
  result.appendU32(0'u32)

proc prfCircuit(): Groth16Bls12381Circuit =
  ## `public[0] == prf(domain, key, context)` with private slots
  ## `[domain, key, context]`.
  result = Groth16Bls12381Prover.circuit(1, 3)
  let domain = result.privateInput(0)
  let key = result.privateInput(1)
  let context = result.privateInput(2)
  let digest = result.prf(domain, key, context)
  result.enforceEqual(digest, result.publicInput(0))

let poseidonCircuitFixture = poseidonCircuit()
let poseidonKeysFixture = Groth16Bls12381Prover.setup(poseidonCircuitFixture)

suite "Groth16 BLS12-381 canonical prover":
  test "square statement roundtrip through the canonical verifier":
    var circuit = Groth16Bls12381Prover.circuit(1, 1)
    let secret = circuit.privateInput(0)
    let squared = circuit.mul(secret, secret)
    circuit.enforceEqual(squared, circuit.publicInput(0))
    let keys = Groth16Bls12381Prover.setup(circuit)
    check Groth16Bls12381.validateVerifyingKey(keys.verifyingKey)
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, [fr(9)], [fr(3)]
    )
    check proof.len == Groth16Bls12381ProofLen
    check Groth16Bls12381.validateProof(proof)
    check Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(9)])
    check not Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(8)])
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, [fr(9)], [fr(4)]
      )

  test "Poseidon setup, prove and verify roundtrip":
    let proof = Groth16Bls12381Prover.prove(
      poseidonCircuitFixture,
      poseidonKeysFixture.provingKey,
      [poseidon12()],
      [fr(1), fr(2)],
    )
    check proof.len == Groth16Bls12381ProofLen
    check Groth16Bls12381.validateProof(proof)
    check Groth16Bls12381.validateVerifyingKey(
      poseidonKeysFixture.verifyingKey
    )
    check Groth16Bls12381.verify(
      poseidonKeysFixture.verifyingKey, proof, [poseidon12()]
    )

    const pkMagic = "RCG16B2K"
    const vkMagic = "RCG16B2V"
    for i in 0 ..< pkMagic.len:
      check poseidonKeysFixture.provingKey[i] == byte(ord(pkMagic[i]))
      check poseidonKeysFixture.verifyingKey[i] == byte(ord(vkMagic[i]))

  test "Poseidon rejects a wrong public input and wrong witness":
    let proof = Groth16Bls12381Prover.prove(
      poseidonCircuitFixture,
      poseidonKeysFixture.provingKey,
      [poseidon12()],
      [fr(1), fr(2)],
    )
    check not Groth16Bls12381.verify(
      poseidonKeysFixture.verifyingKey, proof, [fr(0)]
    )
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        poseidonCircuitFixture,
        poseidonKeysFixture.provingKey,
        [poseidon12()],
        [fr(1), fr(3)],
      )

  test "proving key is bound to circuit, profile, revision and codec":
    var otherCircuit = Groth16Bls12381Prover.circuit(1, 2)
    let digest = otherCircuit.poseidon(
      otherCircuit.privateInput(0), otherCircuit.privateInput(1)
    )
    otherCircuit.enforceEqual(digest, otherCircuit.publicInput(0))
    # Same statement plus a trivial extra equality: the digest changes.
    otherCircuit.enforceEqual(
      otherCircuit.publicInput(0), otherCircuit.publicInput(0)
    )
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        otherCircuit,
        poseidonKeysFixture.provingKey,
        [poseidon12()],
        [fr(1), fr(2)],
      )

    var wrongProfile = poseidonKeysFixture.provingKey
    putU32BE(wrongProfile, 12, 2'u32)
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        poseidonCircuitFixture, wrongProfile, [poseidon12()], [fr(1), fr(2)]
      )

    var wrongRevision = poseidonKeysFixture.provingKey
    putU32BE(wrongRevision, 16, 2'u32)
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        poseidonCircuitFixture, wrongRevision, [poseidon12()],
        [fr(1), fr(2)],
      )

    # Canonical key codec version is 2; version 1 is the deleted revision.
    var wrongCodec = poseidonKeysFixture.provingKey
    putU32BE(wrongCodec, 8, 1'u32)
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        poseidonCircuitFixture, wrongCodec, [poseidon12()], [fr(1), fr(2)]
      )

  test "rejects non-canonical public inputs, witnesses and constants":
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        poseidonCircuitFixture,
        poseidonKeysFixture.provingKey,
        [nonCanonicalFr()],
        [fr(1), fr(2)],
      )
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        poseidonCircuitFixture,
        poseidonKeysFixture.provingKey,
        [poseidon12()],
        [nonCanonicalFr(), fr(2)],
      )

    var circuit = Groth16Bls12381Prover.circuit(1, 0)
    let before = circuit.toBytes()
    expect ValueError:
      discard circuit.constant(nonCanonicalFr())
    check circuit.toBytes() == before

  test "Merkle32 builder serialization and negative arity":
    let circuit = merkleCircuit()
    let bytes = circuit.toBytes()

    const magic = "RCCIRB2\0"
    for i in 0 ..< magic.len:
      check bytes[i] == byte(ord(magic[i]))
    check u32BE(bytes, 8) == 1'u32
    check u32BE(bytes, 12) == 65'u32
    check u32BE(bytes, 16) == 2'u32

    # merkle32: tag 8, aux 1, argc 65, then 65 u32 arguments.
    check bytes[20] == 8'u8
    check bytes[21] == Groth16Bls12381HashProfileAux
    check bytes[22] == 0'u8
    check bytes[23] == 65'u8
    # Public slot 0 precedes the 65 private slots, so the leaf is slot 1.
    check u32BE(bytes, 24) == 1'u32
    check u32BE(bytes, 28) == 2'u32
    check u32BE(bytes, 24 + 32 * 4) == 33'u32
    check u32BE(bytes, 24 + 33 * 4) == 34'u32
    check u32BE(bytes, 24 + 64 * 4) == 65'u32

    # equal op: tag 3, aux 0, argc 2, args are the root slot and public input 0.
    const equalOffset = 24 + Groth16Bls12381MerkleArgCount * 4
    check bytes.len == equalOffset + 4 + 2 * 4
    check bytes[equalOffset] == 3'u8
    check bytes[equalOffset + 1] == 0'u8
    check bytes[equalOffset + 2] == 0'u8
    check bytes[equalOffset + 3] == 2'u8
    check u32BE(bytes, equalOffset + 4) == 66'u32
    check u32BE(bytes, equalOffset + 8) == 0'u32

    check circuit.operationCount == 2
    check circuit.estimatedConstraints ==
      Groth16Bls12381Merkle32Constraints + 2

    # Deterministic serialization, and a different wiring changes the bytes.
    check merkleCircuit().toBytes() == bytes
    var variant = Groth16Bls12381Prover.circuit(1, 65)
    variant.addMerkleStatement(1)
    check variant.toBytes() != bytes

    # Wrong sibling/direction arity is rejected before any mutation.
    var bad = Groth16Bls12381Prover.circuit(1, 65)
    var siblings: array[Groth16Bls12381MerkleDepth, Groth16Bls12381Wire]
    var directions: array[Groth16Bls12381MerkleDepth, Groth16Bls12381Wire]
    for i in 0 ..< Groth16Bls12381MerkleDepth:
      siblings[i] = bad.privateInput(1 + i)
      directions[i] = bad.privateInput(1 + Groth16Bls12381MerkleDepth + i)
    let before = bad.toBytes()
    expect ValueError:
      discard bad.merkleRoot32(bad.privateInput(0), siblings[0 ..< 31], directions)
    check bad.toBytes() == before
    expect ValueError:
      discard bad.merkleRoot32(bad.privateInput(0), siblings, directions[0 ..< 31])
    check bad.toBytes() == before

  test "Merkle32 resource cap is enforced transactionally":
    var circuit = Groth16Bls12381Prover.circuit(1, 65)
    for _ in 0 ..< 4:
      circuit.addMerkleStatement(0)
    # Each statement is one merkle32 op (7584) plus one equal op (2).
    check circuit.estimatedConstraints ==
      4 * (Groth16Bls12381Merkle32Constraints + 2)
    let before = circuit.toBytes()
    expect ValueError:
      circuit.addMerkleStatement(0)
    check circuit.toBytes() == before
    check circuit.estimatedConstraints ==
      4 * (Groth16Bls12381Merkle32Constraints + 2)

  test "Merkle32 setup, prove and verify roundtrip":
    let circuit = merkleCircuit()
    let keys = Groth16Bls12381Prover.setup(circuit)
    let publicInputs = [merkleRootVector()]
    let witness = merkleWitness()
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, publicInputs, witness
    )
    check proof.len == Groth16Bls12381ProofLen
    check Groth16Bls12381.verify(keys.verifyingKey, proof, publicInputs)
    check not Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(0)])

    var wrongDirection = witness
    wrongDirection[1 + Groth16Bls12381MerkleDepth] = fr(0)
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, publicInputs, wrongDirection
      )

    var wrongSibling = witness
    wrongSibling[1] = fr(99)
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, publicInputs, wrongSibling
      )

  test "PRF KAT roundtrip through the canonical verifier":
    let circuit = prfCircuit()
    check circuit.operationCount == 2
    check circuit.estimatedConstraints ==
      Groth16Bls12381PrfConstraints + 2

    # prf: tag 9, aux 1, argc 3, then domain/key/context wire indices.
    let bytes = circuit.toBytes()
    check bytes[20] == 9'u8
    check bytes[21] == Groth16Bls12381HashProfileAux
    check bytes[22] == 0'u8
    check bytes[23] == 3'u8
    check u32BE(bytes, 24) == 1'u32
    check u32BE(bytes, 28) == 2'u32
    check u32BE(bytes, 32) == 3'u32
    # equal op follows: tag 3, aux 0, argc 2, result slot -> public 0.
    const equalOffset = 20 + 4 + 3 * 4
    check bytes[equalOffset] == 3'u8
    check bytes[equalOffset + 1] == 0'u8
    check bytes[equalOffset + 2] == 0'u8
    check bytes[equalOffset + 3] == 2'u8
    check u32BE(bytes, equalOffset + 4) == 4'u32
    check u32BE(bytes, equalOffset + 8) == 0'u32

    let keys = Groth16Bls12381Prover.setup(circuit)
    check Groth16Bls12381.validateVerifyingKey(keys.verifyingKey)
    let publicInputs = [prfKatVector()]
    let witness = [fr(2), fr(1), fr(3)]
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, publicInputs, witness
    )
    check proof.len == Groth16Bls12381ProofLen
    check Groth16Bls12381.validateProof(proof)
    check Groth16Bls12381.verify(keys.verifyingKey, proof, publicInputs)
    check not Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(0)])

    # A second pinned KAT: zero key/domain/context. The circuit accepts any
    # canonical key; the zero-key rejection is a high-level policy only.
    let zeroProof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, [prfZeroKatVector()], [fr(0), fr(0), fr(0)]
    )
    check Groth16Bls12381.verify(
      keys.verifyingKey, zeroProof, [prfZeroKatVector()]
    )

  test "PRF rejects wrong output, key, domain and context":
    let circuit = prfCircuit()
    let keys = Groth16Bls12381Prover.setup(circuit)
    let publicInputs = [prfKatVector()]
    let witness = [fr(2), fr(1), fr(3)]
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, publicInputs, witness
    )
    check Groth16Bls12381.verify(keys.verifyingKey, proof, publicInputs)

    # Wrong public output: the honest proof cannot verify against it.
    check not Groth16Bls12381.verify(
      keys.verifyingKey, proof, [prfZeroKatVector()]
    )

    # Wrong key, domain or context: the R1CS binding to the pinned KAT output
    # is unsatisfied, so proof generation fails.
    for mutated in [
      [fr(2), fr(4), fr(3)], # key
      [fr(3), fr(1), fr(3)], # domain
      [fr(2), fr(1), fr(4)], # context
    ]:
      expect ValueError:
        discard Groth16Bls12381Prover.prove(
          circuit, keys.provingKey, publicInputs, mutated
        )

  test "PRF unknown tag, wrong arity and wrong profile are rejected":
    var keyLen, vkLen: csize_t

    # Unknown tag 10 is invalid circuit data, never silently accepted.
    var unknown: seq[byte] = @[]
    unknown.appendCircuitHeader(1, 3, 1)
    unknown.add([10'u8, 0'u8])
    unknown.appendU16(0)
    check ffiProver.groth16Bls12381SetupRaw(
      bytesPtr(unknown), csize_t(unknown.len), zeroRandom,
      nil, csize_t(0), addr keyLen, nil, csize_t(0), addr vkLen
    ) == RustCryptoErrInvalidCircuitData

    # Tag 9 with argc 2 (instead of 3) is rejected before any argument use.
    var wrongArity: seq[byte] = @[]
    wrongArity.appendCircuitHeader(1, 3, 1)
    wrongArity.add([9'u8, Groth16Bls12381HashProfileAux])
    wrongArity.appendU16(2)
    wrongArity.appendU32(0)
    wrongArity.appendU32(1)
    check ffiProver.groth16Bls12381SetupRaw(
      bytesPtr(wrongArity), csize_t(wrongArity.len), zeroRandom,
      nil, csize_t(0), addr keyLen, nil, csize_t(0), addr vkLen
    ) == RustCryptoErrInvalidCircuitData

    # Tag 9 with a non-pinned hash profile selector is unsupported.
    var wrongProfile: seq[byte] = @[]
    wrongProfile.appendCircuitHeader(1, 3, 1)
    wrongProfile.add([9'u8, 0'u8])
    wrongProfile.appendU16(3)
    for index in 0'u32 .. 2'u32:
      wrongProfile.appendU32(index)
    check ffiProver.groth16Bls12381SetupRaw(
      bytesPtr(wrongProfile), csize_t(wrongProfile.len), zeroRandom,
      nil, csize_t(0), addr keyLen, nil, csize_t(0), addr vkLen
    ) == RustCryptoErrUnsupportedProfile

    # The prove entry point also rejects the unknown-tag definition first.
    var proof: array[Groth16Bls12381ProofLen, byte]
    check ffiProver.groth16Bls12381ProveRaw(
      bytesPtr(unknown), csize_t(unknown.len), nil, csize_t(0),
      nil, csize_t(0), nil, csize_t(0), zeroRandom,
      addr proof[0], csize_t(proof.len)
    ) == RustCryptoErrInvalidCircuitData

  test "PRF constraint cost accumulates and respects the resource cap":
    var circuit = Groth16Bls12381Prover.circuit(1, 3)
    let domain = circuit.privateInput(0)
    let key = circuit.privateInput(1)
    let context = circuit.privateInput(2)
    for _ in 0 ..< 138:
      discard circuit.prf(domain, key, context)
    check circuit.estimatedConstraints ==
      138 * Groth16Bls12381PrfConstraints
    check circuit.operationCount == 138

    let before = circuit.toBytes()
    expect ValueError:
      discard circuit.prf(domain, key, context)
    check circuit.toBytes() == before
    check circuit.estimatedConstraints ==
      138 * Groth16Bls12381PrfConstraints

  test "revision-1 circuit bytes are rejected fail-closed":
    let v1Bytes = legacyV1CircuitBytes()
    var keyLen, vkLen: csize_t

    # Canonical setup rejects an RCCIRB1 definition before generating a key.
    check ffiProver.groth16Bls12381SetupRaw(
      bytesPtr(v1Bytes), csize_t(v1Bytes.len), zeroRandom,
      nil, csize_t(0), addr keyLen, nil, csize_t(0), addr vkLen
    ) == RustCryptoErrInvalidCircuitData

    # Canonical prove rejects an RCCIRB1 definition before touching the key.
    var proof: array[Groth16Bls12381ProofLen, byte]
    check ffiProver.groth16Bls12381ProveRaw(
      bytesPtr(v1Bytes), csize_t(v1Bytes.len), nil, csize_t(0),
      nil, csize_t(0), nil, csize_t(0), zeroRandom,
      addr proof[0], csize_t(proof.len)
    ) == RustCryptoErrInvalidCircuitData

  test "builder validates bounds and failed calls are transactional":
    expect ValueError:
      discard Groth16Bls12381Prover.circuit(0, 1)
    expect ValueError:
      discard Groth16Bls12381Prover.circuit(1, 257)

    var circuit = Groth16Bls12381Prover.circuit(1, 1)
    expect ValueError:
      discard circuit.publicInput(1)
    expect ValueError:
      discard circuit.privateInput(1)
    expect ValueError:
      circuit.enforceRange(circuit.privateInput(0), 0)
    expect ValueError:
      circuit.enforceRange(circuit.privateInput(0), 129)

    let before = circuit.toBytes()
    expect ValueError:
      discard circuit.boundedSum([], 64)
    check circuit.toBytes() == before

    # Fill the constraint budget, then let a boundedSum fail mid-way.
    var nearCap = Groth16Bls12381Prover.circuit(1, 1)
    for _ in 0 ..< 42:
      nearCap.enforceRange(nearCap.privateInput(0), 64)
    let nearCapBytes = nearCap.toBytes()
    let nearCapCost = nearCap.estimatedConstraints
    expect ValueError:
      discard nearCap.boundedSum([nearCap.privateInput(0)], 64)
    check nearCap.toBytes() == nearCapBytes
    check nearCap.estimatedConstraints == nearCapCost

  test "caller-owned witness can be cleared":
    var witness = [fr(1), fr(2)]
    Groth16Bls12381Prover.clearWitness(witness)
    check witness == [
      default(Groth16Bls12381Fr), default(Groth16Bls12381Fr)
    ]
