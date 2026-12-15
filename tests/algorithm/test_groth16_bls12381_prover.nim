## Canonical `RCCIRB2` Groth16 / BLS12-381 prover tests.
##
## These are regression tests for the Nim wrapper and the canonical C ABI. They
## are not an independent KAT, an audit, or a production approval. Verification
## always uses the canonical `Groth16Bls12381` verifier.

import std/[strutils, unittest]
import ../support/test_event_formatter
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
  #   one_key: key=1, domain=0, context=0
  PrfKat2Hex =
    "5dc82f0e980a0381665b6c1d5757dc25f2b367f93aca5f4e70229c0d27ff1666"
  #   p_minus_one_key: key=p-1, domain=0, context=0
  PrfKat3Hex =
    "671cc2ad1cc7b58d50cac0f79db4c8312c2e665aa809f15e53757c075060a6ef"
  #   negative_key_domain_context: key=p-1, domain=1, context=p-2
  PrfKat5Hex =
    "0033af1f4f5c2e69e546dedde5a8c5e46fe2939bbd438df19b206ee13e59a80e"
  #   fixed_random_looking
  PrfKat6Hex =
    "680a007072c8ac7ad00d5d35935be26a4702f60737347fca9da648ddf08cb321"
  #   negative_capacity_tag_key: key=-CAP_TAG, domain=1, context=2
  PrfKat7Hex =
    "0106f5f58a687d47c68235834c3a46f843d253af0207f417409ad8e7db8d8e9b"
  # Poseidon node hash `native_poseidon([0, 0])` (H0d `zeros`, BE).
  PoseidonZeroHex =
    "48fe0b1331196f6cdb33a7c6e5af61b76fd388e1ef1d3d418be5147f0e4613d4"
  # Poseidon node hash `native_poseidon([p-1, 0])` (H0d `p_minus_one_zero`, BE).
  PoseidonPMinusOneZeroHex =
    "552f67590dc235deab3edc5f6d3250a36580d241b01735290881d1902f017004"

  FrZeroHex =
    "0000000000000000000000000000000000000000000000000000000000000000"
  FrOneHex =
    "0000000000000000000000000000000000000000000000000000000000000001"
  FrTwoHex =
    "0000000000000000000000000000000000000000000000000000000000000002"
  FrThreeHex =
    "0000000000000000000000000000000000000000000000000000000000000003"
  FrPMinusOneHex =
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000"
  FrPMinusTwoHex =
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfefffffffeffffffff"
  # `-CAP_TAG mod p` for the Rust `negative_capacity_tag_key` vector.
  FrNegativeCapTagHex =
    "33a9185a75ff290e6c5063073c45b20fca319fad6c6e62918ea8da98f9c7eea7"
  # Rust `fixed_random_looking` canonical little-endian inputs, byte-reversed.
  FrFixedKeyHex =
    "0201eeddccbbaa998877665544332211edcba9876543210fd8b694725e3c1a8f"
  FrFixedDomainHex =
    "02695a4b3c2d1e0f1032547698badcfeffeeddccbbaa99887766554433221100"
  FrFixedContextHex =
    "03695a4b3c2d1e0f1032547698badcfeffeeddccbbaa99887766554433221100"

type PrfKatCase = tuple[label, key, domain, context, expected: string]

const PrfKatCases: array[7, PrfKatCase] = [
  (label: "zero_key_and_inputs", key: FrZeroHex, domain: FrZeroHex,
   context: FrZeroHex, expected: PrfZeroKatHex),
  (label: "one_key", key: FrOneHex, domain: FrZeroHex, context: FrZeroHex,
   expected: PrfKat2Hex),
  (label: "p_minus_one_key", key: FrPMinusOneHex, domain: FrZeroHex,
   context: FrZeroHex, expected: PrfKat3Hex),
  (label: "small_key_domain_context", key: FrOneHex, domain: FrTwoHex,
   context: FrThreeHex, expected: PrfKatHex),
  (label: "negative_key_domain_context", key: FrPMinusOneHex, domain: FrOneHex,
   context: FrPMinusTwoHex, expected: PrfKat5Hex),
  (label: "fixed_random_looking", key: FrFixedKeyHex,
   domain: FrFixedDomainHex, context: FrFixedContextHex,
   expected: PrfKat6Hex),
  (label: "negative_capacity_tag_key", key: FrNegativeCapTagHex,
   domain: FrOneHex, context: FrTwoHex, expected: PrfKat7Hex),
]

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

proc frFromHex(hex: string): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex(hex)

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

  test "PRF 7-vector canonical KAT: expected public, real prove and verify":
    # The seven vectors are the pinned Rust `prf_kat_cases` regression values
    # (self-generated, not third-party KATs), re-encoded as canonical big-endian
    # Fr hex. Each witness `[domain, key, context]` is proven against the
    # expected digest as a public input; the digest is circuit output, never a
    # witness injection.
    let circuit = prfCircuit()
    let keys = Groth16Bls12381Prover.setup(circuit)
    for kat in PrfKatCases:
      let expected = frFromHex(kat.expected)
      let witness = [
        frFromHex(kat.domain), frFromHex(kat.key), frFromHex(kat.context)
      ]
      let proof = Groth16Bls12381Prover.prove(
        circuit, keys.provingKey, [expected], witness
      )
      check proof.len == Groth16Bls12381ProofLen
      check Groth16Bls12381.validateProof(proof)
      check Groth16Bls12381.verify(keys.verifyingKey, proof, [expected])
      let wrongHex =
        if kat.expected == PrfZeroKatHex: PrfKat2Hex else: PrfZeroKatHex
      check not Groth16Bls12381.verify(
        keys.verifyingKey, proof, [frFromHex(wrongHex)]
      )

  test "Poseidon arity-2 KAT: 0, 1 and p-1 boundaries":
    # H0d `zeros`, `one_two` and `p_minus_one_zero` native Neptune outputs,
    # re-encoded as canonical big-endian Fr hex. Proofs bind the digest as the
    # public input and take `[a, b]` as private witnesses.
    const poseidonKatCases = [
      (label: "zeros", a: FrZeroHex, b: FrZeroHex,
       expected: PoseidonZeroHex),
      (label: "one_two", a: FrOneHex, b: FrTwoHex,
       expected: Poseidon12Hex),
      (label: "p_minus_one_zero", a: FrPMinusOneHex, b: FrZeroHex,
       expected: PoseidonPMinusOneZeroHex),
    ]
    for kat in poseidonKatCases:
      let expected = frFromHex(kat.expected)
      let proof = Groth16Bls12381Prover.prove(
        poseidonCircuitFixture, poseidonKeysFixture.provingKey,
        [expected], [frFromHex(kat.a), frFromHex(kat.b)],
      )
      check proof.len == Groth16Bls12381ProofLen
      check Groth16Bls12381.verify(
        poseidonKeysFixture.verifyingKey, proof, [expected]
      )
      let wrongHex =
        if kat.expected == PoseidonZeroHex: Poseidon12Hex else: PoseidonZeroHex
      check not Groth16Bls12381.verify(
        poseidonKeysFixture.verifyingKey, proof, [frFromHex(wrongHex)]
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

proc squareCircuit(): Groth16Bls12381Circuit =
  result = Groth16Bls12381Prover.circuit(1, 1)
  let secret = result.privateInput(0)
  let squared = result.mul(secret, secret)
  result.enforceEqual(squared, result.publicInput(0))

suite "Groth16 BLS12-381 prepared proving key":
  test "prepare, repeated prove, verify and single release":
    let circuit = squareCircuit()
    let keys = Groth16Bls12381Prover.setup(circuit)
    check Groth16Bls12381.validateVerifyingKey(keys.verifyingKey)

    Groth16Bls12381Prover.clearPrepared()
    let baseCount = Groth16Bls12381Prover.preparedCount
    let baseBytes = Groth16Bls12381Prover.preparedBytes
    check baseCount == 0
    check baseBytes == 0

    var prepared = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
    check prepared.handle != 0
    check Groth16Bls12381Prover.preparedCount == baseCount + 1
    check Groth16Bls12381Prover.preparedBytes ==
      baseBytes + keys.provingKey.len

    # The same live handle can prove more than once.
    let firstProof = Groth16Bls12381Prover.prove(
      prepared, circuit, [fr(9)], [fr(3)]
    )
    let secondProof = Groth16Bls12381Prover.prove(
      prepared, circuit, [fr(9)], [fr(3)]
    )
    for proof in [firstProof, secondProof]:
      check proof.len == Groth16Bls12381ProofLen
      check Groth16Bls12381.validateProof(proof)
      check Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(9)])
      check not Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(8)])

    # Wrong witness fails but keeps the handle live.
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        prepared, circuit, [fr(9)], [fr(4)]
      )
    check prepared.handle != 0
    check Groth16Bls12381Prover.preparedCount == baseCount + 1
    let thirdProof = Groth16Bls12381Prover.prove(
      prepared, circuit, [fr(9)], [fr(3)]
    )
    check Groth16Bls12381.verify(keys.verifyingKey, thirdProof, [fr(9)])

    Groth16Bls12381Prover.release(prepared)
    check prepared.handle == 0
    check Groth16Bls12381Prover.preparedCount == baseCount
    check Groth16Bls12381Prover.preparedBytes == baseBytes

    # Released handles are invalid for both prove and a second release.
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        prepared, circuit, [fr(9)], [fr(3)]
      )
    expect ValueError:
      Groth16Bls12381Prover.release(prepared)

  test "prepared prove validates inputs like the canonical prove":
    let circuit = squareCircuit()
    let keys = Groth16Bls12381Prover.setup(circuit)
    var prepared = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
    defer:
      if prepared.handle != 0:
        Groth16Bls12381Prover.release(prepared)

    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        prepared, circuit, [], [fr(3)]
      )
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        prepared, circuit, [fr(9)], []
      )
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        prepared, circuit, [nonCanonicalFr()], [fr(3)]
      )
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        prepared, circuit, [fr(9)], [nonCanonicalFr()]
      )
    check prepared.handle != 0
    let proof = Groth16Bls12381Prover.prove(
      prepared, circuit, [fr(9)], [fr(3)]
    )
    check Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(9)])

  test "prepared key cap is 8 and release recovers capacity":
    let circuit = squareCircuit()
    let keys = Groth16Bls12381Prover.setup(circuit)
    Groth16Bls12381Prover.clearPrepared()
    check Groth16Bls12381Prover.preparedCount == 0
    check Groth16Bls12381Prover.preparedBytes == 0

    var prepared: array[
      Groth16Bls12381MaxPreparedKeys, Groth16Bls12381PreparedKey
    ]
    for i in 0 ..< Groth16Bls12381MaxPreparedKeys:
      prepared[i] = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
      check prepared[i].handle != 0
    check Groth16Bls12381Prover.preparedCount ==
      Groth16Bls12381MaxPreparedKeys
    check Groth16Bls12381Prover.preparedBytes ==
      Groth16Bls12381MaxPreparedKeys * keys.provingKey.len

    # The 9th live handle exceeds the process cap; nothing is stored.
    expect ValueError:
      discard Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
    check Groth16Bls12381Prover.preparedCount ==
      Groth16Bls12381MaxPreparedKeys
    check Groth16Bls12381Prover.preparedBytes ==
      Groth16Bls12381MaxPreparedKeys * keys.provingKey.len

    Groth16Bls12381Prover.release(prepared[0])
    check Groth16Bls12381Prover.preparedCount ==
      Groth16Bls12381MaxPreparedKeys - 1
    var replacement = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
    check replacement.handle != 0
    check Groth16Bls12381Prover.preparedCount ==
      Groth16Bls12381MaxPreparedKeys

    Groth16Bls12381Prover.release(replacement)
    for i in 1 ..< Groth16Bls12381MaxPreparedKeys:
      Groth16Bls12381Prover.release(prepared[i])
    check Groth16Bls12381Prover.preparedCount == 0
    check Groth16Bls12381Prover.preparedBytes == 0

  test "wrong circuit, wrong key, invalid handle and clear":
    let circuit = squareCircuit()
    let keys = Groth16Bls12381Prover.setup(circuit)
    Groth16Bls12381Prover.clearPrepared()
    check Groth16Bls12381Prover.preparedCount == 0

    # Same shape, different circuit digest: the key is not bound to it.
    var otherCircuit = Groth16Bls12381Prover.circuit(1, 1)
    let otherSecret = otherCircuit.privateInput(0)
    let otherSquared = otherCircuit.mul(otherSecret, otherSecret)
    otherCircuit.enforceEqual(otherSquared, otherCircuit.publicInput(0))
    otherCircuit.enforceEqual(
      otherCircuit.publicInput(0), otherCircuit.publicInput(0)
    )
    expect ValueError:
      discard Groth16Bls12381Prover.prepare(otherCircuit, keys.provingKey)
    check Groth16Bls12381Prover.preparedCount == 0
    check Groth16Bls12381Prover.preparedBytes == 0

    # Malformed RCG16B2K bytes and an empty key are rejected.
    var wrongKey = keys.provingKey
    wrongKey[0] = wrongKey[0] xor 0xff
    expect ValueError:
      discard Groth16Bls12381Prover.prepare(circuit, wrongKey)
    expect ValueError:
      discard Groth16Bls12381Prover.prepare(circuit, newSeq[byte](0))
    check Groth16Bls12381Prover.preparedCount == 0

    # Handle 0 is invalid before the C call; unknown non-zero handles are
    # rejected by the C ABI with INVALID_PARAMETER.
    var zeroHandle = Groth16Bls12381PreparedKey(handle: 0)
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        zeroHandle, circuit, [fr(9)], [fr(3)]
      )
    expect ValueError:
      Groth16Bls12381Prover.release(zeroHandle)
    var unknownHandle = Groth16Bls12381PreparedKey(handle: high(uint64))
    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        unknownHandle, circuit, [fr(9)], [fr(3)]
      )

    var prepared = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
    check Groth16Bls12381Prover.preparedCount == 1
    check Groth16Bls12381Prover.preparedBytes == keys.provingKey.len

    # clearPrepared drops every live handle and is idempotent.
    Groth16Bls12381Prover.clearPrepared()
    check Groth16Bls12381Prover.preparedCount == 0
    check Groth16Bls12381Prover.preparedBytes == 0
    Groth16Bls12381Prover.clearPrepared()
    check Groth16Bls12381Prover.preparedCount == 0

    expect ValueError:
      discard Groth16Bls12381Prover.prove(
        prepared, circuit, [fr(9)], [fr(3)]
      )
    expect ValueError:
      Groth16Bls12381Prover.release(prepared)
