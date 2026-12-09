## Circuit-bound Groth16 / BLS12-381 prover (experimental, opt-in profile v1).
##
## Setup here is a **development single-party** operation. It is not a
## production ceremony and carries no key provenance. Verify-only deployments
## must not import this module (or link the prover archive).
##
## The circuit IR is `RCCIRB1`, a new version. It is not interchangeable with
## the legacy BN254 `RCCIR01` format. Hash gadgets (Poseidon/Merkle/PRF) are not
## part of profile revision 1 and raise `ValueError`.

import std/sysrand
import ./ffi/types
import ./ffi/groth16_bls12381
import ./ffi/groth16_bls12381_prover
import ./common
import ./groth16_bls12381

type
  Groth16Bls12381Prover* = object
    ## Marker namespace type. Use `Groth16Bls12381Prover.setup(...)` etc.
  Groth16Bls12381Wire* = object
    index: uint32
  Groth16Bls12381Circuit* = object
    publicCount, privateCount, nodes, cost: int
    operations: seq[byte]
  Groth16Bls12381KeyPair* = object
    provingKey*, verifyingKey*: seq[byte]
  Groth16Bls12381PreparedKey* = object
    ## Opaque process-local handle for a checked proving key.
    ## Call `release` explicitly; handles are never reused.
    handle*: uint64

const
  Groth16Bls12381ProverMaxKeyBytes* = 16 * 1024 * 1024
  Groth16Bls12381MaxPreparedKeys* = 8
  Groth16Bls12381CircuitMagic* = "RCCIRB1\0"
  Groth16Bls12381MaxInputs* = 256
  Groth16Bls12381MaxNodes* = 1024
  Groth16Bls12381MaxConstraints* = 32768
  Groth16Bls12381MaxCircuitBytes* = 65536

# Volatile writes prevent dead-store elimination before releasing temporary buffers.
{.emit: """
static void rustcrypto_groth16_bls12381_wipe(void *buffer, size_t length) {
  volatile unsigned char *p = (volatile unsigned char *)buffer;
  while (length != 0) { *p++ = 0; --length; }
}
""".}
proc wipeSecret(buffer: pointer; length: csize_t) {.
  importc: "rustcrypto_groth16_bls12381_wipe", nodecl.}

proc clearWitness*(
    T: type Groth16Bls12381Prover; witness: var openArray[Groth16Bls12381Fr]
  ) =
  ## Clears the caller-owned witness array. Other copies remain caller-owned.
  if witness.len > 0:
    wipeSecret(addr witness[0], csize_t(witness.len * sizeof(Groth16Bls12381Fr)))

proc appendU32(outBytes: var seq[byte]; value: uint32) =
  for shift in [24, 16, 8, 0]:
    outBytes.add(byte((value shr shift) and 255))

proc circuit*(
    T: type Groth16Bls12381Prover; publicCount, privateCount: int
  ): Groth16Bls12381Circuit =
  if publicCount notin 1 .. Groth16Bls12381MaxInputs or
      privateCount notin 0 .. Groth16Bls12381MaxInputs:
    raise newException(
      ValueError, "Groth16Bls12381 circuit: input count out of bounds"
    )
  Groth16Bls12381Circuit(
    publicCount: publicCount, privateCount: privateCount
  )

proc publicInput*(c: Groth16Bls12381Circuit; index: int): Groth16Bls12381Wire =
  if index < 0 or index >= c.publicCount:
    raise newException(
      ValueError, "Groth16Bls12381 circuit: public input index"
    )
  Groth16Bls12381Wire(index: uint32(index))

proc privateInput*(c: Groth16Bls12381Circuit; index: int): Groth16Bls12381Wire =
  if index < 0 or index >= c.privateCount:
    raise newException(
      ValueError, "Groth16Bls12381 circuit: private input index"
    )
  Groth16Bls12381Wire(index: uint32(c.publicCount + index))

proc operation(
    c: var Groth16Bls12381Circuit;
    tag, aux: byte;
    args: openArray[Groth16Bls12381Wire];
    constant: Groth16Bls12381Fr = default(Groth16Bls12381Fr);
  ): Groth16Bls12381Wire =
  let next = c.publicCount + c.privateCount + c.nodes
  let cost =
    case tag
    of 0: 1
    of 5: 768
    of 6: 6
    else: 2
  if c.publicCount == 0 or c.nodes >= Groth16Bls12381MaxNodes or
      c.cost + cost > Groth16Bls12381MaxConstraints:
    raise newException(ValueError, "Groth16Bls12381 circuit: resource limit")
  for arg in args:
    if int(arg.index) >= next:
      raise newException(
        ValueError, "Groth16Bls12381 circuit: forward reference"
      )
  c.operations.add([tag, aux, byte(args.len)])
  for arg in args:
    c.operations.appendU32(arg.index)
  if tag == 0:
    c.operations.add(constant)
  inc c.nodes
  c.cost += cost
  Groth16Bls12381Wire(index: uint32(next))

proc constant*(
    c: var Groth16Bls12381Circuit; value: Groth16Bls12381Fr
  ): Groth16Bls12381Wire =
  if not Groth16Bls12381.isCanonicalFr(value):
    raise newException(
      ValueError, "Groth16Bls12381 circuit: non-canonical constant"
    )
  c.operation(0, 0, [], value)

proc add*(
    c: var Groth16Bls12381Circuit;
    a, b: Groth16Bls12381Wire;
  ): Groth16Bls12381Wire =
  c.operation(1, 0, [a, b])

proc mul*(
    c: var Groth16Bls12381Circuit;
    a, b: Groth16Bls12381Wire;
  ): Groth16Bls12381Wire =
  c.operation(2, 0, [a, b])

proc enforceEqual*(
    c: var Groth16Bls12381Circuit;
    a, b: Groth16Bls12381Wire;
  ) =
  discard c.operation(3, 0, [a, b])

proc poseidon*(
    c: var Groth16Bls12381Circuit;
    inputs: openArray[Groth16Bls12381Wire];
  ): Groth16Bls12381Wire =
  ## Profile revision 1 has no hash gadget; this is an explicit error.
  raise newException(
    ValueError,
    "Groth16Bls12381 circuit: Poseidon is unsupported in profile revision 1",
  )

proc enforceRange*(
    c: var Groth16Bls12381Circuit;
    value: Groth16Bls12381Wire;
    bits: int;
  ) =
  if bits notin 1 .. 128:
    raise newException(
      ValueError, "Groth16Bls12381 circuit: range must be 1..128 bits"
    )
  discard c.operation(5, byte(bits), [value])

proc select*(
    c: var Groth16Bls12381Circuit;
    selector, yes, no: Groth16Bls12381Wire;
  ): Groth16Bls12381Wire =
  c.operation(6, 0, [selector, yes, no])

proc boundedSum*(
    c: var Groth16Bls12381Circuit;
    values: openArray[Groth16Bls12381Wire];
    bits: int;
  ): Groth16Bls12381Wire =
  if values.len == 0:
    raise newException(ValueError, "Groth16Bls12381 circuit: empty sum")
  result = c.constant(default(Groth16Bls12381Fr))
  for value in values:
    c.enforceRange(value, bits)
    result = c.add(result, value)
    c.enforceRange(result, bits)

proc merkleRoot*(
    c: var Groth16Bls12381Circuit;
    leaf: Groth16Bls12381Wire;
    siblings, directions: openArray[Groth16Bls12381Wire];
  ): Groth16Bls12381Wire =
  ## Profile revision 1 has no hash gadget; this is an explicit error.
  raise newException(
    ValueError,
    "Groth16Bls12381 circuit: Merkle root is unsupported in profile revision 1",
  )

proc prf*(
    c: var Groth16Bls12381Circuit;
    domain: Groth16Bls12381Fr;
    secret, context: Groth16Bls12381Wire;
  ): Groth16Bls12381Wire =
  ## Profile revision 1 has no hash gadget; this is an explicit error.
  raise newException(
    ValueError,
    "Groth16Bls12381 circuit: PRF is unsupported in profile revision 1",
  )

proc toBytes*(c: Groth16Bls12381Circuit): seq[byte] =
  if c.publicCount == 0:
    raise newException(
      ValueError, "Groth16Bls12381 circuit: uninitialized"
    )
  result = @[]
  for ch in Groth16Bls12381CircuitMagic:
    result.add(byte(ord(ch)))
  for n in [c.publicCount, c.privateCount, c.nodes]:
    result.appendU32(uint32(n))
  result.add(c.operations)

proc hostRandom(output: ptr uint8; length: csize_t): cint {.cdecl.} =
  try:
    if length != 32 or output == nil:
      return RustCryptoErrRandomFailed
    var random = newSeq[byte](int(length))
    defer:
      if random.len > 0:
        wipeSecret(addr random[0], csize_t(random.len))
    if not urandom(random):
      return RustCryptoErrRandomFailed
    if random.len > 0:
      copyMem(output, addr random[0], random.len)
    RustCryptoOk
  except:
    RustCryptoErrRandomFailed

proc setup*(
    T: type Groth16Bls12381Prover; circuit: Groth16Bls12381Circuit
  ): Groth16Bls12381KeyPair =
  ## Development single-party setup. Production needs reviewed key provenance.
  let definition = circuit.toBytes()
  if definition.len > Groth16Bls12381MaxCircuitBytes:
    raise newException(ValueError, "Groth16Bls12381 setup: circuit too large")
  result.provingKey = newSeq[byte](Groth16Bls12381ProverMaxKeyBytes)
  result.verifyingKey = newSeq[byte](Groth16Bls12381VkMaxLen)
  var pkLen, vkLen: csize_t
  let status = groth16Bls12381SetupRaw(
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
    raiseRustCryptoStatus(status, "Groth16Bls12381Prover.setup")
  result.provingKey.setLen(int(pkLen))
  result.verifyingKey.setLen(int(vkLen))

proc encodeFields(values: openArray[Groth16Bls12381Fr]): seq[byte] =
  for value in values:
    result.add(value)

proc prove*(
    T: type Groth16Bls12381Prover;
    circuit: Groth16Bls12381Circuit;
    provingKey: openArray[byte];
    publicInputs, witness: openArray[Groth16Bls12381Fr];
  ): array[Groth16Bls12381ProofV1Len, byte] =
  ## Proves the circuit statement and returns a profile-v1 proof envelope.
  if publicInputs.len != circuit.publicCount or
      witness.len != circuit.privateCount or
      provingKey.len == 0 or
      provingKey.len > Groth16Bls12381ProverMaxKeyBytes:
    raise newException(
      ValueError, "Groth16Bls12381 prover: invalid input/key length"
    )
  for value in publicInputs:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError, "Groth16Bls12381 prover: non-canonical public input"
      )
  for value in witness:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError, "Groth16Bls12381 prover: non-canonical witness"
      )
  let definition = circuit.toBytes()
  if definition.len > Groth16Bls12381MaxCircuitBytes:
    raise newException(ValueError, "Groth16Bls12381 prover: circuit too large")
  let inputs = encodeFields(publicInputs)
  var secrets = encodeFields(witness)
  defer:
    if secrets.len > 0:
      wipeSecret(addr secrets[0], csize_t(secrets.len))
  let status = groth16Bls12381ProveRaw(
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
    raiseRustCryptoStatus(status, "Groth16Bls12381Prover.prove")

proc prepare*(
    T: type Groth16Bls12381Prover;
    circuit: Groth16Bls12381Circuit;
    provingKey: openArray[byte];
  ): Groth16Bls12381PreparedKey =
  ## Checked-decodes a proving key once and binds it to the circuit.
  ## The returned handle is process-local and bounded by
  ## `Groth16Bls12381MaxPreparedKeys`.
  if provingKey.len == 0 or
      provingKey.len > Groth16Bls12381ProverMaxKeyBytes:
    raise newException(
      ValueError, "Groth16Bls12381 prepare: invalid proving key length"
    )
  let definition = circuit.toBytes()
  if definition.len > Groth16Bls12381MaxCircuitBytes:
    raise newException(ValueError, "Groth16Bls12381 prepare: circuit too large")
  var handle: uint64
  let status = groth16Bls12381KeyPrepareRaw(
    bytesPtr(definition),
    csize_t(definition.len),
    bytesPtr(provingKey),
    csize_t(provingKey.len),
    addr handle,
  )
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "Groth16Bls12381Prover.prepare")
  result = Groth16Bls12381PreparedKey(handle: handle)

proc release*(
    T: type Groth16Bls12381Prover; prepared: var Groth16Bls12381PreparedKey
  ) =
  ## Releases a prepared key. A second release, or a stale handle, raises
  ## `ValueError`.
  let status = groth16Bls12381KeyReleaseRaw(prepared.handle)
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "Groth16Bls12381Prover.release")
  prepared.handle = 0

proc prove*(
    T: type Groth16Bls12381Prover;
    prepared: Groth16Bls12381PreparedKey;
    publicInputs, witness: openArray[Groth16Bls12381Fr];
  ): array[Groth16Bls12381ProofV1Len, byte] =
  ## Proves with an already checked key. The circuit and key binding come from
  ## the handle; callers cannot substitute a different circuit.
  if prepared.handle == 0:
    raise newException(
      ValueError, "Groth16Bls12381 prover: released or invalid handle"
    )
  for value in publicInputs:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError, "Groth16Bls12381 prover: non-canonical public input"
      )
  for value in witness:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError, "Groth16Bls12381 prover: non-canonical witness"
      )
  let inputs = encodeFields(publicInputs)
  var secrets = encodeFields(witness)
  defer:
    if secrets.len > 0:
      wipeSecret(addr secrets[0], csize_t(secrets.len))
  let status = groth16Bls12381ProvePreparedRaw(
    prepared.handle,
    bytesPtr(inputs),
    csize_t(inputs.len),
    bytesPtr(secrets),
    csize_t(secrets.len),
    hostRandom,
    addr result[0],
    csize_t(result.len),
  )
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "Groth16Bls12381Prover.provePrepared")
