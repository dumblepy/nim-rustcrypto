## Circuit-bound Groth16 / BLS12-381 prover for the experimental revision-2
## `RCCIRB2` profile with the pinned Poseidon / Merkle32 hash opcodes.
##
## **Status:** experimental. Not production-approved, not audited, and not a
## strict 128-bit security claim. Setup here is a development single-party
## operation and carries no ceremony or key provenance. Verify-only deployments
## must not import this module (or link the prover archive).
##
## Revision 2 is **not** interchangeable with revision 1 (`RCCIRB1`): the magic,
## operation encoding (`argc` is `u16`), hash opcodes and proving-key envelope
## (`RCG16B2K`) all differ. The proof (`RCG16B1P`) and verifying key
## (`RCG16B1V`) envelopes are unchanged, so verification uses the existing
## `Groth16Bls12381.verify`.
##
## The pinned hash profile is Neptune / Filecoin Poseidon over BLS12-381 `Fr`
## (`t = 3`, `R_F = 8`, `R_P = 55`, `alpha = 5`, domain tag 3,
## `HASH_PROFILE_AUX = 1`). A circuit supports exactly one hash profile; the
## builder never lets the caller select a different parameter set.

import std/sysrand
import ./ffi/types
import ./ffi/groth16_bls12381
import ./ffi/groth16_bls12381_prover_v2
import ./common
import ./groth16_bls12381

type
  Groth16Bls12381ProverV2* = object
    ## Marker namespace type. Use `Groth16Bls12381ProverV2.setup(...)` etc.
  Groth16Bls12381WireV2* = object
    ## Slot index in a revision-2 circuit (public, private, then op results).
    index: uint32
  Groth16Bls12381CircuitV2* = object
    ## Witness-independent `RCCIRB2` circuit definition.
    publicCount, privateCount, nodes, cost: int
    operations: seq[byte]
  Groth16Bls12381KeyPairV2* = object
    ## `RCG16B2K` proving key and `RCG16B1V` verifying key envelopes.
    provingKey*, verifyingKey*: seq[byte]

const
  Groth16Bls12381V2CircuitMagic* = "RCCIRB2\0"
  Groth16Bls12381V2MaxInputs* = 256
  Groth16Bls12381V2MaxNodes* = 1024
  Groth16Bls12381V2MaxConstraints* = 32768
  Groth16Bls12381V2MaxCircuitBytes* = 65536
  Groth16Bls12381ProverV2MaxKeyBytes* = 16 * 1024 * 1024
  Groth16Bls12381V2HashProfileAux* = 1'u8
  Groth16Bls12381V2PoseidonConstraints* = 234
  Groth16Bls12381V2MerkleDepth* = 32
  Groth16Bls12381V2Merkle32Constraints* = 7584
  Groth16Bls12381V2MerkleArgCount* =
    1 + 2 * Groth16Bls12381V2MerkleDepth

# Volatile writes prevent dead-store elimination before releasing temporary
# buffers. The C symbol is distinct from the revision-1 helper so both modules
# can be linked into one consumer.
{.emit: """
static void rustcrypto_groth16_bls12381_v2_wipe(void *buffer, size_t length) {
  volatile unsigned char *p = (volatile unsigned char *)buffer;
  while (length != 0) { *p++ = 0; --length; }
}
""".}
proc wipeSecretV2(buffer: pointer; length: csize_t) {.
  importc: "rustcrypto_groth16_bls12381_v2_wipe", nodecl.}

proc clearWitness*(
    T: type Groth16Bls12381ProverV2;
    witness: var openArray[Groth16Bls12381Fr],
  ) =
  ## Clears the caller-owned witness array. Other copies remain caller-owned.
  if witness.len > 0:
    wipeSecretV2(
      addr witness[0], csize_t(witness.len * sizeof(Groth16Bls12381Fr))
    )

proc appendU16(outBytes: var seq[byte]; value: uint16) =
  outBytes.add(byte((value shr 8) and 0xff))
  outBytes.add(byte(value and 0xff))

proc appendU32(outBytes: var seq[byte]; value: uint32) =
  for shift in [24, 16, 8, 0]:
    outBytes.add(byte((value shr shift) and 255))

proc circuit*(
    T: type Groth16Bls12381ProverV2; publicCount, privateCount: int
  ): Groth16Bls12381CircuitV2 =
  if publicCount notin 1 .. Groth16Bls12381V2MaxInputs or
      privateCount notin 0 .. Groth16Bls12381V2MaxInputs:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: input count out of bounds"
    )
  Groth16Bls12381CircuitV2(
    publicCount: publicCount, privateCount: privateCount
  )

proc publicInput*(
    c: Groth16Bls12381CircuitV2; index: int
  ): Groth16Bls12381WireV2 =
  if index < 0 or index >= c.publicCount:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: public input index"
    )
  Groth16Bls12381WireV2(index: uint32(index))

proc privateInput*(
    c: Groth16Bls12381CircuitV2; index: int
  ): Groth16Bls12381WireV2 =
  if index < 0 or index >= c.privateCount:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: private input index"
    )
  Groth16Bls12381WireV2(index: uint32(c.publicCount + index))

proc expectedArgCount(tag: byte): int =
  case tag
  of 0: 0
  of 1, 2, 3: 2
  of 5: 1
  of 6: 3
  of 7: 2
  of 8: Groth16Bls12381V2MerkleArgCount
  else: -1

proc operationCost(tag: byte): int =
  case tag
  of 0: 1
  of 1, 2, 3: 2
  of 5: 768
  of 6: 6
  of 7: Groth16Bls12381V2PoseidonConstraints
  of 8: Groth16Bls12381V2Merkle32Constraints
  else: -1

proc operation(
    c: var Groth16Bls12381CircuitV2;
    tag, aux: byte;
    args: openArray[Groth16Bls12381WireV2];
    constant: Groth16Bls12381Fr = default(Groth16Bls12381Fr);
  ): Groth16Bls12381WireV2 =
  ## Appends one canonical revision-2 operation.
  ##
  ## All validation happens before the circuit is mutated, so a rejected call
  ## never leaves a partial operation behind.
  if c.publicCount == 0:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: uninitialized"
    )
  let expected = expectedArgCount(tag)
  let cost = operationCost(tag)
  if expected < 0 or cost < 0 or args.len != expected:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: unsupported opcode/arity"
    )
  if (tag == 7 or tag == 8) and
      aux != Groth16Bls12381V2HashProfileAux:
    raise newException(
      ValueError,
      "Groth16Bls12381ProverV2 circuit: unsupported hash profile selector",
    )
  if tag == 0 and not Groth16Bls12381.isCanonicalFr(constant):
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: non-canonical constant"
    )

  let next = c.publicCount + c.privateCount + c.nodes
  if c.nodes >= Groth16Bls12381V2MaxNodes or
      c.cost + cost > Groth16Bls12381V2MaxConstraints:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: resource limit"
    )
  for arg in args:
    if int(arg.index) >= next:
      raise newException(
        ValueError, "Groth16Bls12381ProverV2 circuit: forward reference"
      )

  c.operations.add([tag, aux])
  c.operations.appendU16(uint16(args.len))
  for arg in args:
    c.operations.appendU32(arg.index)
  if tag == 0:
    c.operations.add(constant)
  inc c.nodes
  c.cost += cost
  Groth16Bls12381WireV2(index: uint32(next))

proc constant*(
    c: var Groth16Bls12381CircuitV2; value: Groth16Bls12381Fr
  ): Groth16Bls12381WireV2 =
  if not Groth16Bls12381.isCanonicalFr(value):
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: non-canonical constant"
    )
  c.operation(0, 0, [], value)

proc add*(
    c: var Groth16Bls12381CircuitV2;
    a, b: Groth16Bls12381WireV2;
  ): Groth16Bls12381WireV2 =
  c.operation(1, 0, [a, b])

proc mul*(
    c: var Groth16Bls12381CircuitV2;
    a, b: Groth16Bls12381WireV2;
  ): Groth16Bls12381WireV2 =
  c.operation(2, 0, [a, b])

proc enforceEqual*(
    c: var Groth16Bls12381CircuitV2;
    a, b: Groth16Bls12381WireV2;
  ) =
  discard c.operation(3, 0, [a, b])

proc poseidon*(
    c: var Groth16Bls12381CircuitV2;
    a, b: Groth16Bls12381WireV2;
  ): Groth16Bls12381WireV2 =
  ## Constrained pinned-profile Poseidon hash of exactly two wires.
  c.operation(7, Groth16Bls12381V2HashProfileAux, [a, b])

proc enforceRange*(
    c: var Groth16Bls12381CircuitV2;
    value: Groth16Bls12381WireV2;
    bits: int;
  ) =
  if bits notin 1 .. 128:
    raise newException(
      ValueError,
      "Groth16Bls12381ProverV2 circuit: range must be 1..128 bits",
    )
  discard c.operation(5, byte(bits), [value])

proc select*(
    c: var Groth16Bls12381CircuitV2;
    selector, yes, no: Groth16Bls12381WireV2;
  ): Groth16Bls12381WireV2 =
  c.operation(6, 0, [selector, yes, no])

proc boundedSum*(
    c: var Groth16Bls12381CircuitV2;
    values: openArray[Groth16Bls12381WireV2];
    bits: int;
  ): Groth16Bls12381WireV2 =
  ## Constraints every value and every partial sum to `bits`, then returns the
  ## total. The whole call is transactional: a failure restores the circuit.
  if values.len == 0:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: empty sum"
    )
  let savedOperations = c.operations
  let savedNodes = c.nodes
  let savedCost = c.cost
  try:
    result = c.constant(default(Groth16Bls12381Fr))
    for value in values:
      c.enforceRange(value, bits)
      result = c.add(result, value)
      c.enforceRange(result, bits)
  except CatchableError:
    c.operations = savedOperations
    c.nodes = savedNodes
    c.cost = savedCost
    raise

proc merkleRoot32*(
    c: var Groth16Bls12381CircuitV2;
    leaf: Groth16Bls12381WireV2;
    siblings, directions: openArray[Groth16Bls12381WireV2];
  ): Groth16Bls12381WireV2 =
  ## Fixed depth-32 Merkle root. `directions[i] == 0` places the current node on
  ## the left; `1` places it on the right. Level 0 is adjacent to the leaf.
  if siblings.len != Groth16Bls12381V2MerkleDepth or
      directions.len != Groth16Bls12381V2MerkleDepth:
    raise newException(
      ValueError,
      "Groth16Bls12381ProverV2 circuit: merkle32 requires exactly 32 " &
        "siblings and 32 directions",
    )
  var args = newSeq[Groth16Bls12381WireV2](
    Groth16Bls12381V2MerkleArgCount
  )
  args[0] = leaf
  for i in 0 ..< Groth16Bls12381V2MerkleDepth:
    args[1 + i] = siblings[i]
    args[1 + Groth16Bls12381V2MerkleDepth + i] = directions[i]
  c.operation(8, Groth16Bls12381V2HashProfileAux, args)

proc toBytes*(c: Groth16Bls12381CircuitV2): seq[byte] =
  ## Canonical `RCCIRB2` definition bytes.
  if c.publicCount == 0:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 circuit: uninitialized"
    )
  result = @[]
  for ch in Groth16Bls12381V2CircuitMagic:
    result.add(byte(ord(ch)))
  for n in [c.publicCount, c.privateCount, c.nodes]:
    result.appendU32(uint32(n))
  result.add(c.operations)

proc estimatedConstraints*(
    c: Groth16Bls12381CircuitV2
  ): int =
  ## Accumulated conservative constraint cost of the operations added so far.
  c.cost

proc operationCount*(c: Groth16Bls12381CircuitV2): int =
  ## Number of operations in the circuit.
  c.nodes

proc hostRandom(output: ptr uint8; length: csize_t): cint {.cdecl.} =
  try:
    if length != 32 or output == nil:
      return RustCryptoErrRandomFailed
    var random = newSeq[byte](int(length))
    defer:
      if random.len > 0:
        wipeSecretV2(addr random[0], csize_t(random.len))
    if not urandom(random):
      return RustCryptoErrRandomFailed
    if random.len > 0:
      copyMem(output, addr random[0], random.len)
    RustCryptoOk
  except:
    RustCryptoErrRandomFailed

proc setup*(
    T: type Groth16Bls12381ProverV2;
    circuit: Groth16Bls12381CircuitV2,
  ): Groth16Bls12381KeyPairV2 =
  ## Development single-party setup. Production needs a reviewed ceremony and
  ## approved key provenance.
  let definition = circuit.toBytes()
  if definition.len > Groth16Bls12381V2MaxCircuitBytes:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 setup: circuit too large"
    )
  result.provingKey = newSeq[byte](Groth16Bls12381ProverV2MaxKeyBytes)
  result.verifyingKey = newSeq[byte](Groth16Bls12381VkMaxLen)
  var pkLen, vkLen: csize_t
  let status = groth16Bls12381V2SetupRaw(
    bytesPtr(definition),
    csize_t(definition.len),
    hostRandom,
    addr result.provingKey[0],
    csize_t(result.provingKey.len),
    addr pkLen,
    addr result.verifyingKey[0],
    csize_t(result.verifyingKey.len),
    addr vkLen,
  )
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "Groth16Bls12381ProverV2.setup")
  result.provingKey.setLen(int(pkLen))
  result.verifyingKey.setLen(int(vkLen))

proc encodeFields(
    values: openArray[Groth16Bls12381Fr]
  ): seq[byte] =
  for value in values:
    result.add(value)

proc prove*(
    T: type Groth16Bls12381ProverV2;
    circuit: Groth16Bls12381CircuitV2;
    provingKey: openArray[byte];
    publicInputs, witness: openArray[Groth16Bls12381Fr];
  ): array[Groth16Bls12381ProofV1Len, byte] =
  ## Proves the revision-2 circuit statement and returns the unchanged
  ## profile-v1 (`RCG16B1P`) proof envelope. Verify with
  ## `Groth16Bls12381.verify`.
  if publicInputs.len != circuit.publicCount or
      witness.len != circuit.privateCount or
      provingKey.len == 0 or
      provingKey.len > Groth16Bls12381ProverV2MaxKeyBytes:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 prover: invalid input/key length"
    )
  for value in publicInputs:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError,
        "Groth16Bls12381ProverV2 prover: non-canonical public input",
      )
  for value in witness:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError, "Groth16Bls12381ProverV2 prover: non-canonical witness"
      )
  let definition = circuit.toBytes()
  if definition.len > Groth16Bls12381V2MaxCircuitBytes:
    raise newException(
      ValueError, "Groth16Bls12381ProverV2 prover: circuit too large"
    )
  let inputs = encodeFields(publicInputs)
  var secrets = encodeFields(witness)
  defer:
    if secrets.len > 0:
      wipeSecretV2(addr secrets[0], csize_t(secrets.len))
  let status = groth16Bls12381V2ProveRaw(
    bytesPtr(definition),
    csize_t(definition.len),
    bytesPtr(provingKey),
    csize_t(provingKey.len),
    bytesPtr(inputs),
    csize_t(inputs.len),
    bytesPtr(secrets),
    csize_t(secrets.len),
    hostRandom,
    addr result[0],
    csize_t(result.len),
  )
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "Groth16Bls12381ProverV2.prove")
