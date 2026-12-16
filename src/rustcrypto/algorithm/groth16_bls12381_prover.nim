## Circuit-bound Groth16 / BLS12-381 prover for the canonical experimental
## `RCCIRB2` profile with the pinned Poseidon / Merkle32 hash opcodes.
##
## **Status:** experimental. Not production-approved, not audited, and not a
## strict 128-bit security claim. Setup here is a development single-party
## operation and carries no ceremony or key provenance. Verify-only deployments
## must not import this module (or link the prover archive).
##
## This is the only circuit revision: the deleted revision 1 (`RCCIRB1`) bytes,
## proving keys and prepared-key handles are rejected fail-closed and are not
## re-interpreted. The canonical proving-key envelope is `RCG16B2K` (key codec
## version 2) and the proof / verifying-key envelopes are `RCG16B2P` /
## `RCG16B2V`, so verification uses `Groth16Bls12381.verify`.
##
## The pinned hash profile is Neptune / Filecoin Poseidon over BLS12-381 `Fr`
## (`t = 3`, `R_F = 8`, `R_P = 55`, `alpha = 5`, domain tag 3,
## `HASH_PROFILE_AUX = 1`). A circuit supports exactly one hash profile; the
## builder never lets the caller select a different parameter set.

when not defined(wasm32):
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
    ## Slot index in a canonical `RCCIRB2` circuit (public, private, then op
    ## results).
    index: uint32
  Groth16Bls12381Circuit* = object
    ## Witness-independent `RCCIRB2` circuit definition.
    publicCount, privateCount, nodes, cost: int
    operations: seq[byte]
  Groth16Bls12381KeyPair* = object
    ## `RCG16B2K` proving key and `RCG16B2V` verifying key envelopes.
    provingKey*, verifyingKey*: seq[byte]
  Groth16Bls12381PreparedKey* = object
    ## Opaque v2 prepared proving-key handle from `prepare`. Handle 0 is never
    ## valid; release a live handle exactly once with `release`.
    handle*: uint64

const
  Groth16Bls12381CircuitMagic* = "RCCIRB2\0"
  Groth16Bls12381MaxInputs* = 256
  Groth16Bls12381MaxNodes* = 1024
  Groth16Bls12381MaxConstraints* = 32768
  Groth16Bls12381MaxCircuitBytes* = 65536
  Groth16Bls12381ProverMaxKeyBytes* = 16 * 1024 * 1024
  Groth16Bls12381HashProfileAux* = 1'u8
  Groth16Bls12381PoseidonConstraints* = 234
  Groth16Bls12381MerkleDepth* = 32
  Groth16Bls12381Merkle32Constraints* = 7584
  Groth16Bls12381MerkleArgCount* = 1 + 2 * Groth16Bls12381MerkleDepth
  Groth16Bls12381PrfArgCount* = 3
  Groth16Bls12381PrfConstraints* = 237
  Groth16Bls12381PrfProfile* = "RCCIRB2/H3/Poseidon-keyed-sponge/v1"
  Groth16Bls12381MaxPreparedKeys* = 8

# Volatile writes prevent dead-store elimination before releasing temporary
# buffers.
{.emit: """
static void rustcrypto_groth16_bls12381_wipe(void *buffer, size_t length) {
  volatile unsigned char *p = (volatile unsigned char *)buffer;
  while (length != 0) { *p++ = 0; --length; }
}
""".}
proc wipeSecret(buffer: pointer; length: csize_t) {.
  importc: "rustcrypto_groth16_bls12381_wipe", nodecl.}

proc clearWitness*(
    T: type Groth16Bls12381Prover;
    witness: var openArray[Groth16Bls12381Fr],
  ) =
  ## Clears the caller-owned witness array. Other copies remain caller-owned.
  if witness.len > 0:
    wipeSecret(
      addr witness[0], csize_t(witness.len * sizeof(Groth16Bls12381Fr))
    )

proc appendU16(outBytes: var seq[byte]; value: uint16) =
  outBytes.add(byte((value shr 8) and 0xff))
  outBytes.add(byte(value and 0xff))

proc appendU32(outBytes: var seq[byte]; value: uint32) =
  for shift in [24, 16, 8, 0]:
    outBytes.add(byte((value shr shift) and 255))

proc circuit*(
    T: type Groth16Bls12381Prover; publicCount, privateCount: int
  ): Groth16Bls12381Circuit =
  if publicCount notin 1 .. Groth16Bls12381MaxInputs or
      privateCount notin 0 .. Groth16Bls12381MaxInputs:
    raise newException(
      ValueError, "Groth16Bls12381Prover circuit: input count out of bounds"
    )
  Groth16Bls12381Circuit(
    publicCount: publicCount, privateCount: privateCount
  )

proc publicInput*(
    c: Groth16Bls12381Circuit; index: int
  ): Groth16Bls12381Wire =
  if index < 0 or index >= c.publicCount:
    raise newException(
      ValueError, "Groth16Bls12381Prover circuit: public input index"
    )
  Groth16Bls12381Wire(index: uint32(index))

proc privateInput*(
    c: Groth16Bls12381Circuit; index: int
  ): Groth16Bls12381Wire =
  if index < 0 or index >= c.privateCount:
    raise newException(
      ValueError, "Groth16Bls12381Prover circuit: private input index"
    )
  Groth16Bls12381Wire(index: uint32(c.publicCount + index))

proc expectedArgCount(tag: byte): int =
  case tag
  of 0: 0
  of 1, 2, 3: 2
  of 5: 1
  of 6: 3
  of 7: 2
  of 8: Groth16Bls12381MerkleArgCount
  of 9: Groth16Bls12381PrfArgCount
  else: -1

proc operationCost(tag: byte): int =
  case tag
  of 0: 1
  of 1, 2, 3: 2
  of 5: 768
  of 6: 6
  of 7: Groth16Bls12381PoseidonConstraints
  of 8: Groth16Bls12381Merkle32Constraints
  of 9: Groth16Bls12381PrfConstraints
  else: -1

proc operation(
    c: var Groth16Bls12381Circuit;
    tag, aux: byte;
    args: openArray[Groth16Bls12381Wire];
    constant: Groth16Bls12381Fr = default(Groth16Bls12381Fr);
  ): Groth16Bls12381Wire =
  ## Appends one canonical `RCCIRB2` operation.
  ##
  ## All validation happens before the circuit is mutated, so a rejected call
  ## never leaves a partial operation behind.
  if c.publicCount == 0:
    raise newException(
      ValueError, "Groth16Bls12381Prover circuit: uninitialized"
    )
  let expected = expectedArgCount(tag)
  let cost = operationCost(tag)
  if expected < 0 or cost < 0 or args.len != expected:
    raise newException(
      ValueError, "Groth16Bls12381Prover circuit: unsupported opcode/arity"
    )
  if (tag == 7 or tag == 8 or tag == 9) and
      aux != Groth16Bls12381HashProfileAux:
    raise newException(
      ValueError,
      "Groth16Bls12381Prover circuit: unsupported hash profile selector",
    )
  if tag == 0 and not Groth16Bls12381.isCanonicalFr(constant):
    raise newException(
      ValueError, "Groth16Bls12381Prover circuit: non-canonical constant"
    )

  let next = c.publicCount + c.privateCount + c.nodes
  if c.nodes >= Groth16Bls12381MaxNodes or
      c.cost + cost > Groth16Bls12381MaxConstraints:
    raise newException(
      ValueError, "Groth16Bls12381Prover circuit: resource limit"
    )
  for arg in args:
    if int(arg.index) >= next:
      raise newException(
        ValueError, "Groth16Bls12381Prover circuit: forward reference"
      )

  c.operations.add([tag, aux])
  c.operations.appendU16(uint16(args.len))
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
      ValueError, "Groth16Bls12381Prover circuit: non-canonical constant"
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
    a, b: Groth16Bls12381Wire;
  ): Groth16Bls12381Wire =
  ## Constrained pinned-profile Poseidon hash of exactly two wires.
  c.operation(7, Groth16Bls12381HashProfileAux, [a, b])

proc prf*(
    c: var Groth16Bls12381Circuit;
    domain, key, context: Groth16Bls12381Wire;
  ): Groth16Bls12381Wire =
  ## Constrained H3 field-native keyed-sponge PRF over the pinned profile:
  ## `RCCIRB2` tag 9, `aux = 1`, `argc = 3`.
  ##
  ## The state is `[key + CAP_TAG, domain, context]`, the pinned Neptune /
  ## Filecoin Poseidon permutation is applied once, and the result is the
  ## constrained `state[1]`. The caller binds it to an approved public output
  ## with `enforceEqual` or feeds it into another constrained gadget; it is
  ## never a host-computed value.
  ##
  ## Key policy: `key` is a canonical big-endian `Fr` wire. High-level callers
  ## MUST generate it with a CSPRNG (at least 128-bit entropy) and reject
  ## `key == 0` and `key == -CAP_TAG` before proving; otherwise the capacity
  ## lane becomes public. The circuit itself accepts any canonical key, so this
  ## check is deliberately the caller/API's responsibility (see
  ## `Groth16Bls12381PrfProfile`).
  ##
  ## Domain policy: `domain` is a caller-registered public `Fr` that separates
  ## purposes (for example by binding it as a circuit constant or public input).
  ## Do not reuse one domain across purposes. `context` is a caller `Fr`, public
  ## or private as appropriate. Both are constrained wires, never host-only.
  ##
  ## The output is a single `Fr` digest: do not describe it as strict 128-bit
  ## and do not truncate a multi-element digest into it. Experimental; not
  ## audited or production-approved.
  c.operation(
    9, Groth16Bls12381HashProfileAux, [domain, key, context]
  )

proc enforceRange*(
    c: var Groth16Bls12381Circuit;
    value: Groth16Bls12381Wire;
    bits: int;
  ) =
  if bits notin 1 .. 128:
    raise newException(
      ValueError,
      "Groth16Bls12381Prover circuit: range must be 1..128 bits",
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
  ## Constraints every value and every partial sum to `bits`, then returns the
  ## total. The whole call is transactional: a failure restores the circuit.
  if values.len == 0:
    raise newException(
      ValueError, "Groth16Bls12381Prover circuit: empty sum"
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
    c: var Groth16Bls12381Circuit;
    leaf: Groth16Bls12381Wire;
    siblings, directions: openArray[Groth16Bls12381Wire];
  ): Groth16Bls12381Wire =
  ## Fixed depth-32 Merkle root. `directions[i] == 0` places the current node on
  ## the left; `1` places it on the right. Level 0 is adjacent to the leaf.
  if siblings.len != Groth16Bls12381MerkleDepth or
      directions.len != Groth16Bls12381MerkleDepth:
    raise newException(
      ValueError,
      "Groth16Bls12381Prover circuit: merkle32 requires exactly 32 " &
        "siblings and 32 directions",
    )
  var args = newSeq[Groth16Bls12381Wire](Groth16Bls12381MerkleArgCount)
  args[0] = leaf
  for i in 0 ..< Groth16Bls12381MerkleDepth:
    args[1 + i] = siblings[i]
    args[1 + Groth16Bls12381MerkleDepth + i] = directions[i]
  c.operation(8, Groth16Bls12381HashProfileAux, args)

proc toBytes*(c: Groth16Bls12381Circuit): seq[byte] =
  ## Canonical `RCCIRB2` definition bytes.
  if c.publicCount == 0:
    raise newException(
      ValueError, "Groth16Bls12381Prover circuit: uninitialized"
    )
  result = @[]
  for ch in Groth16Bls12381CircuitMagic:
    result.add(byte(ord(ch)))
  for n in [c.publicCount, c.privateCount, c.nodes]:
    result.appendU32(uint32(n))
  result.add(c.operations)

proc estimatedConstraints*(c: Groth16Bls12381Circuit): int =
  ## Accumulated conservative constraint cost of the operations added so far.
  c.cost

proc operationCount*(c: Groth16Bls12381Circuit): int =
  ## Number of operations in the circuit.
  c.nodes

proc hostRandom(output: ptr uint8; length: csize_t): cint {.cdecl.} =
  try:
    if length != 32 or output == nil:
      return RustCryptoErrRandomFailed
    when defined(wasm32) and defined(rustcryptoWasi):
      var bytes = urandomBytes[32]()
      defer:
        wipeSecret(addr bytes[0], csize_t(bytes.len))
      copyMem(output, addr bytes[0], bytes.len)
    elif defined(wasm32):
      # wasm32-unknown-unknown has no OS/WASI CSPRNG available to this library.
      return RustCryptoErrRandomFailed
    else:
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
    T: type Groth16Bls12381Prover;
    circuit: Groth16Bls12381Circuit,
  ): Groth16Bls12381KeyPair =
  ## Development single-party setup. Production needs a reviewed ceremony and
  ## approved key provenance.
  let definition = circuit.toBytes()
  if definition.len > Groth16Bls12381MaxCircuitBytes:
    raise newException(
      ValueError, "Groth16Bls12381Prover setup: circuit too large"
    )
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
  ): array[Groth16Bls12381ProofLen, byte] =
  ## Proves the canonical `RCCIRB2` circuit statement and returns a `RCG16B2P`
  ## proof envelope. Verify with `Groth16Bls12381.verify`.
  if publicInputs.len != circuit.publicCount or
      witness.len != circuit.privateCount or
      provingKey.len == 0 or
      provingKey.len > Groth16Bls12381ProverMaxKeyBytes:
    raise newException(
      ValueError, "Groth16Bls12381Prover prover: invalid input/key length"
    )
  for value in publicInputs:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError,
        "Groth16Bls12381Prover prover: non-canonical public input",
      )
  for value in witness:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError, "Groth16Bls12381Prover prover: non-canonical witness"
      )
  let definition = circuit.toBytes()
  if definition.len > Groth16Bls12381MaxCircuitBytes:
    raise newException(
      ValueError, "Groth16Bls12381Prover prover: circuit too large"
    )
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
  ## Parses a canonical `RCG16B2K` envelope once and returns a v2 prepared-key
  ## handle for repeated proofs of the same circuit.
  ##
  ## This is the v2-only prepared-key API backed by the canonical C ABI
  ## `rustcrypto_groth16_bls12381_prepare`. It is not the deleted revision-1
  ## `_key_prepare` ABI. The same magic / codec / profile / revision / circuit
  ## digest / point checks as `prove` run here exactly once.
  ##
  ## Handles are process-global and capped at
  ## `Groth16Bls12381MaxPreparedKeys` (8) and 64 MiB of canonical key bytes.
  ## Exceeding a cap raises `ValueError` (RustCrypto `RESOURCE_LIMIT`).
  ## Release every live handle with `release` (or drop them with
  ## `clearPrepared`).
  if provingKey.len == 0 or
      provingKey.len > Groth16Bls12381ProverMaxKeyBytes:
    raise newException(
      ValueError, "Groth16Bls12381Prover prepare: invalid key length"
    )
  let definition = circuit.toBytes()
  if definition.len > Groth16Bls12381MaxCircuitBytes:
    raise newException(
      ValueError, "Groth16Bls12381Prover prepare: circuit too large"
    )
  var handle: uint64
  let status = groth16Bls12381PrepareRaw(
    bytesPtr(definition),
    csize_t(definition.len),
    bytesPtr(provingKey),
    csize_t(provingKey.len),
    addr handle,
  )
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "Groth16Bls12381Prover.prepare")
  if handle == 0:
    raise newException(
      ValueError, "Groth16Bls12381Prover prepare: zero handle"
    )
  Groth16Bls12381PreparedKey(handle: handle)

proc prove*(
    T: type Groth16Bls12381Prover;
    prepared: var Groth16Bls12381PreparedKey;
    circuit: Groth16Bls12381Circuit;
    publicInputs, witness: openArray[Groth16Bls12381Fr];
  ): array[Groth16Bls12381ProofLen, byte] =
  ## Proves with a live prepared handle and returns the same `RCG16B2P` proof
  ## as `prove`.
  ##
  ## A handle is reusable for any number of proofs while it is live. Failure
  ## raises `ValueError` and leaves the handle untouched (it remains live).
  ## An invalid, released or cleared handle raises `ValueError`
  ## (RustCrypto `INVALID_PARAMETER`). Handle 0 is rejected before the C call.
  if prepared.handle == 0:
    raise newException(
      ValueError, "Groth16Bls12381Prover prepared prove: invalid handle"
    )
  if publicInputs.len != circuit.publicCount or
      witness.len != circuit.privateCount:
    raise newException(
      ValueError, "Groth16Bls12381Prover prepared prove: invalid input length"
    )
  for value in publicInputs:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError,
        "Groth16Bls12381Prover prepared prove: non-canonical public input",
      )
  for value in witness:
    if not Groth16Bls12381.isCanonicalFr(value):
      raise newException(
        ValueError,
        "Groth16Bls12381Prover prepared prove: non-canonical witness",
      )
  let definition = circuit.toBytes()
  if definition.len > Groth16Bls12381MaxCircuitBytes:
    raise newException(
      ValueError, "Groth16Bls12381Prover prepared prove: circuit too large"
    )
  let inputs = encodeFields(publicInputs)
  var secrets = encodeFields(witness)
  defer:
    if secrets.len > 0:
      wipeSecret(addr secrets[0], csize_t(secrets.len))
  let status = groth16Bls12381PreparedProveRaw(
    prepared.handle,
    bytesPtr(definition),
    csize_t(definition.len),
    bytesPtr(inputs),
    csize_t(inputs.len),
    bytesPtr(secrets),
    csize_t(secrets.len),
    hostRandom,
    addr result[0],
    csize_t(result.len),
  )
  if status != RustCryptoOk:
    raiseRustCryptoStatus(
      status, "Groth16Bls12381Prover.preparedProve"
    )

proc release*(
    T: type Groth16Bls12381Prover;
    prepared: var Groth16Bls12381PreparedKey;
  ) =
  ## Releases one live prepared handle and resets `prepared.handle` to 0.
  ##
  ## Handle 0 and a double release raise `ValueError`. Releasing a handle does
  ## not invalidate an already running prepared proof; the C ABI keeps it
  ## alive internally.
  if prepared.handle == 0:
    raise newException(
      ValueError, "Groth16Bls12381Prover release: invalid handle"
    )
  let status = groth16Bls12381PreparedReleaseRaw(prepared.handle)
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "Groth16Bls12381Prover.release")
  prepared.handle = 0

proc preparedCount*(T: type Groth16Bls12381Prover): int =
  ## Number of live prepared handles in this process (observation helper).
  int(groth16Bls12381PreparedCountRaw())

proc preparedBytes*(T: type Groth16Bls12381Prover): int =
  ## Total canonical `RCG16B2K` envelope bytes held by live prepared handles.
  ## This is not process RSS.
  int(groth16Bls12381PreparedBytesRaw())

proc clearPrepared*(T: type Groth16Bls12381Prover) =
  ## Drops every live prepared handle. Handles become invalid immediately;
  ## already running prepared proofs still finish safely. Idempotent.
  let status = groth16Bls12381PreparedClearRaw()
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "Groth16Bls12381Prover.clearPrepared")
