## Experimental Bulletproofs R1CS over Ristretto255.
##
## This module exposes the single current Bulletproofs R1CS profile. Circuit
## artifacts, proofs, public inputs and commitments are canonical byte strings;
## the caller owns every buffer. Witness and blinding bytes are borrowed only
## for the duration of a prove call and are never copied into Nim-owned storage.
##
## The profile is experimental and has not been independently audited. Do not
## use it for production asset custody.

import ./common
import ./ffi/types
import ./ffi/bulletproofs_r1cs

const
  BulletproofsR1csProfile* = "bulletproofs-r1cs-ristretto255"
  BulletproofsR1csSpecRevision* = 2'u16

  ## Resource policy shared with the Rust core.
  BulletproofsR1csMaxPublicInputs* = 128
  BulletproofsR1csMaxWitness* = 65536
  BulletproofsR1csMaxCommitted* = 64
  BulletproofsR1csMaxConstraints* = 65536
  BulletproofsR1csMaxGates* = 65536
  BulletproofsR1csMaxCircuitBytes* = 32 * 1024 * 1024
  BulletproofsR1csMaxTotalTerms* = 800_000
  BulletproofsR1csMaxContextBytes* = 1024

  scalarBytes = 32
  maxRounds = 16

  ## Envelope sizes. The proof header is
  ## `magic[5] | revision[2] | circuit-id[32] | count[4] | body-len[4]`.
  BulletproofsR1csCircuitHeaderBytes* = 5 + 2 + 4 * 4
  BulletproofsR1csProofHeaderBytes* = 5 + 2 + 32 + 4 + 4
  BulletproofsR1csInspectBytes* = 5 + 2 + 32 + 13 * 4
  BulletproofsR1csMaxProofBodyBytes* = 1 + (13 + 2 * maxRounds) * 32
  BulletproofsR1csMaxProofBytes* =
    BulletproofsR1csProofHeaderBytes + BulletproofsR1csMaxProofBodyBytes +
    BulletproofsR1csMaxCommitted * scalarBytes

  ## Byte offsets in the proof envelope and inspect blob.
  BulletproofsR1csCommitmentCountOffset* = 5 + 2 + 32
  BulletproofsR1csProofBodyLenOffset* = BulletproofsR1csCommitmentCountOffset + 4
  BulletproofsR1csInspectFieldsOffset* = 5 + 2 + 32

  circuitMagic = "BPR1C"
  proofMagic = "BPR1P"
  inspectMagic = "BPR1I"

type
  BulletproofsR1cs* = object
  BulletproofsR1csProver* = object
  BulletproofsR1csError* = object of ValueError
    status*: cint
  BulletproofsR1csCircuit* = object
    encoding: seq[byte]
  BulletproofsR1csProof* = object
    encoding: seq[byte]
  BulletproofsR1csPublicInput* = distinct array[32, byte]
  BulletproofsR1csWitness* = distinct array[32, byte]
  BulletproofsR1csBlinding* = distinct array[32, byte]
  BulletproofsR1csCommitment* = distinct array[32, byte]
  BulletproofsR1csInspect* = object
    circuitId*: array[32, byte]
    specRevision*: uint16
    publicInputs*: uint32
    witness*: uint32
    committed*: uint32
    constraints*: uint32
    linearConstraints*: uint32
    multiplyConstraints*: uint32
    totalTerms*: uint32
    actualGates*: uint32
    paddedGates*: uint32
    proofBodyLen*: uint32
    proofLen*: uint32
    generatorBytes*: uint32
    circuitBytes*: uint32

proc checkStatus(status: cint) =
  if status < 0:
    var error = newException(
      BulletproofsR1csError, "Bulletproofs R1CS error " & $status
    )
    error.status = status
    raise error

proc packedPtr[T](values: openArray[T]): ptr byte =
  static:
    doAssert sizeof(T) == scalarBytes
  if values.len > 0:
    cast[ptr byte](unsafeAddr values[0])
  else:
    nil

proc scalarByteLen(count, limit: int): csize_t =
  ## Checked conversion for `count * 32`. Every caller supplies a fixed
  ## profile limit, so the multiplication cannot overflow a Nim `int`.
  if count < 0 or count > limit:
    checkStatus(-2)
  csize_t(count * scalarBytes)

proc requireBytes(data: openArray[byte]; offset, count: int) =
  if offset < 0 or count < 0 or offset > data.len or count > data.len - offset:
    checkStatus(-1)

proc readU16Le(data: openArray[byte]; offset: int): uint16 =
  requireBytes(data, offset, 2)
  uint16(data[offset]) or (uint16(data[offset + 1]) shl 8)

proc readU32Le(data: openArray[byte]; offset: int): uint32 =
  requireBytes(data, offset, 4)
  uint32(data[offset]) or
    (uint32(data[offset + 1]) shl 8) or
    (uint32(data[offset + 2]) shl 16) or
    (uint32(data[offset + 3]) shl 24)

proc checkMagic(data: openArray[byte]; expected: string) =
  if data.len < expected.len:
    checkStatus(-1)
  for i in 0 ..< expected.len:
    if data[i] != byte(expected[i]):
      checkStatus(-1)

proc eraseBytes(data: var seq[byte]) =
  for value in data.mitems:
    value = 0

proc loadCircuit*(
    T: type BulletproofsR1cs; approvedEncoding: openArray[byte]
): BulletproofsR1csCircuit =
  ## Loads a locally approved circuit artifact. Old BPC1 artifacts, unknown
  ## revisions, malformed constraints and trailing bytes are rejected.
  checkMagic(approvedEncoding, circuitMagic)
  if readU16Le(approvedEncoding, 5) != BulletproofsR1csSpecRevision:
    checkStatus(-1)
  checkStatus bulletproofsR1csValidateRaw(
    3, bytesPtr(approvedEncoding), csize_t(approvedEncoding.len)
  )
  result.encoding = @approvedEncoding

proc loadProof*(
    T: type BulletproofsR1cs; encoding: openArray[byte]
): BulletproofsR1csProof =
  ## Validates the canonical envelope, body shape points and commitments.
  ## This is structural validation, not cryptographic verification.
  checkMagic(encoding, proofMagic)
  if readU16Le(encoding, 5) != BulletproofsR1csSpecRevision:
    checkStatus(-1)
  checkStatus bulletproofsR1csValidateRaw(
    0, bytesPtr(encoding), csize_t(encoding.len)
  )
  result.encoding = @encoding

proc toBytes*(proof: BulletproofsR1csProof): seq[byte] =
  result = newSeq[byte](proof.encoding.len)
  for i, value in proof.encoding:
    result[i] = value

proc validateProof*(
    T: type BulletproofsR1cs; encoding: openArray[byte]
): bool =
  ## Structural validation only. A well-formed proof can still fail `verify`.
  bulletproofsR1csValidateRaw(
    0, bytesPtr(encoding), csize_t(encoding.len)
  ) == 0

proc validatePublicInputs*(
    T: type BulletproofsR1cs; values: openArray[BulletproofsR1csPublicInput]
): bool =
  values.len <= BulletproofsR1csMaxPublicInputs and
    bulletproofsR1csValidateRaw(
      1, packedPtr(values), csize_t(values.len * scalarBytes)
    ) == 0

proc validateCommitments*(
    T: type BulletproofsR1cs; values: openArray[BulletproofsR1csCommitment]
): bool =
  values.len <= BulletproofsR1csMaxCommitted and
    bulletproofsR1csValidateRaw(
      2, packedPtr(values), csize_t(values.len * scalarBytes)
    ) == 0

proc commitments*(
    proof: BulletproofsR1csProof
): seq[BulletproofsR1csCommitment] =
  ## Returns the commitments carried by the proof envelope. These are the
  ## prover's self-reported values and must not be treated as independent
  ## evidence about a previously agreed statement.
  checkStatus bulletproofsR1csValidateRaw(
    0, bytesPtr(proof.encoding), csize_t(proof.encoding.len)
  )
  if proof.encoding.len < BulletproofsR1csProofHeaderBytes:
    checkStatus(-1)
  let count = int(
    readU32Le(proof.encoding, BulletproofsR1csCommitmentCountOffset)
  )
  if count > BulletproofsR1csMaxCommitted:
    checkStatus(-1)
  let byteCount = count * scalarBytes
  if byteCount > proof.encoding.len:
    checkStatus(-1)
  result = newSeq[BulletproofsR1csCommitment](count)
  if count > 0:
    copyMem(
      addr result[0],
      unsafeAddr proof.encoding[proof.encoding.len - byteCount],
      byteCount,
    )

proc inspect*(
    T: type BulletproofsR1cs; circuit: BulletproofsR1csCircuit
): BulletproofsR1csInspect =
  ## Reads the canonical 91-byte inspect blob from the Rust core.
  var encoded = newSeq[byte](BulletproofsR1csInspectBytes)
  let status = bulletproofsR1csInspectRaw(
    bytesPtr(circuit.encoding), csize_t(circuit.encoding.len),
    bytesPtr(encoded), csize_t(encoded.len),
  )
  checkStatus(status)
  if status != cint(BulletproofsR1csInspectBytes):
    checkStatus(-6)
  checkMagic(encoded, inspectMagic)
  result.specRevision = readU16Le(encoded, 5)
  if result.specRevision != BulletproofsR1csSpecRevision:
    checkStatus(-1)
  copyMem(
    addr result.circuitId[0],
    unsafeAddr encoded[BulletproofsR1csInspectFieldsOffset - 32],
    scalarBytes,
  )
  var offset = BulletproofsR1csInspectFieldsOffset
  template field(target: untyped) =
    target = readU32Le(encoded, offset)
    offset += 4
  field result.publicInputs
  field result.witness
  field result.committed
  field result.constraints
  field result.linearConstraints
  field result.multiplyConstraints
  field result.totalTerms
  field result.actualGates
  field result.paddedGates
  field result.proofBodyLen
  field result.proofLen
  field result.generatorBytes
  field result.circuitBytes
  if offset != encoded.len:
    checkStatus(-1)

proc requiredProofLen*(
    T: type BulletproofsR1cs; circuit: BulletproofsR1csCircuit
): int =
  ## Returns the exact envelope size required by `prove` for this circuit.
  let status = bulletproofsR1csRequiredProofLenRaw(
    bytesPtr(circuit.encoding), csize_t(circuit.encoding.len)
  )
  checkStatus(status)
  result = int(status)
  if result < BulletproofsR1csProofHeaderBytes or
      result > BulletproofsR1csMaxProofBytes:
    checkStatus(-6)

proc prove*(
    T: type BulletproofsR1csProver;
    circuit: BulletproofsR1csCircuit;
    publicInputs: openArray[BulletproofsR1csPublicInput];
    witness: openArray[BulletproofsR1csWitness];
    context: openArray[byte];
    blindings: openArray[BulletproofsR1csBlinding] = [],
): BulletproofsR1csProof =
  ## Empty blindings select fresh OS randomness. Supply existing secret
  ## openings only when proving a statement about previously agreed
  ## commitments. Witness and blinding buffers are borrowed, not copied.
  if context.len > BulletproofsR1csMaxContextBytes:
    checkStatus(-2)
  let publicLen = scalarByteLen(publicInputs.len, BulletproofsR1csMaxPublicInputs)
  let witnessLen = scalarByteLen(witness.len, BulletproofsR1csMaxWitness)
  let blindingsLen = scalarByteLen(blindings.len, BulletproofsR1csMaxCommitted)
  let needed = BulletproofsR1cs.requiredProofLen(circuit)
  result.encoding = newSeq[byte](needed)
  let status = bulletproofsR1csProveRaw(
    bytesPtr(circuit.encoding), csize_t(circuit.encoding.len),
    packedPtr(publicInputs), publicLen,
    packedPtr(witness), witnessLen,
    packedPtr(blindings), blindingsLen,
    bytesPtr(context), csize_t(context.len),
    addr result.encoding[0], csize_t(result.encoding.len),
  )
  if status < 0:
    result.encoding.eraseBytes()
    checkStatus(status)
  if status != cint(needed):
    result.encoding.eraseBytes()
    checkStatus(-6)
  result.encoding.setLen(int(status))

proc verify*(
    T: type BulletproofsR1cs;
    circuit: BulletproofsR1csCircuit;
    publicInputs: openArray[BulletproofsR1csPublicInput];
    context: openArray[byte];
    proof: BulletproofsR1csProof;
): bool =
  ## Verifies the proof against the approved circuit, ordered public inputs and
  ## application context. Returns `false` for a well-formed proof that does not
  ## verify; malformed input and limit violations raise `BulletproofsR1csError`.
  if publicInputs.len > BulletproofsR1csMaxPublicInputs or
      context.len > BulletproofsR1csMaxContextBytes:
    checkStatus(-2)
  let status = bulletproofsR1csVerifyRaw(
    bytesPtr(circuit.encoding), csize_t(circuit.encoding.len),
    packedPtr(publicInputs), csize_t(publicInputs.len * scalarBytes),
    bytesPtr(context), csize_t(context.len),
    bytesPtr(proof.encoding), csize_t(proof.encoding.len),
  )
  checkStatus(status)
  result = status == 1

proc `==`*(
    left, right: BulletproofsR1csCommitment
): bool {.borrow.}

proc verifyWithCommitments*(
    T: type BulletproofsR1cs;
    circuit: BulletproofsR1csCircuit;
    publicInputs: openArray[BulletproofsR1csPublicInput];
    context: openArray[byte];
    proof: BulletproofsR1csProof;
    expected: openArray[BulletproofsR1csCommitment];
): bool =
  ## Verifies a statement whose ordered commitments were supplied
  ## independently. The proof's self-reported commitments are only compared
  ## with `expected`; they are never accepted as independent evidence.
  if publicInputs.len > BulletproofsR1csMaxPublicInputs or
      context.len > BulletproofsR1csMaxContextBytes or
      expected.len > BulletproofsR1csMaxCommitted:
    checkStatus(-2)
  if not T.validateCommitments(expected):
    checkStatus(-1)
  let status = bulletproofsR1csVerifyWithCommitmentsRaw(
    bytesPtr(circuit.encoding), csize_t(circuit.encoding.len),
    packedPtr(publicInputs), csize_t(publicInputs.len * scalarBytes),
    bytesPtr(context), csize_t(context.len),
    bytesPtr(proof.encoding), csize_t(proof.encoding.len),
    packedPtr(expected), csize_t(expected.len * scalarBytes),
  )
  checkStatus(status)
  result = status == 1
