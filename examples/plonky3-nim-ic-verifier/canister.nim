## Freestanding Nim canister using the external AIR and SHA-256 static archives.

import rustcrypto/algorithm/ffi/link
import rustcrypto/algorithm/ffi/sha256

linkRustCryptoArchive("plonky3_app")

const
  blobPrefix = [0x44'u8, 0x49, 0x44, 0x4c, 1, 0x6d, 0x7b, 1, 0]
  maxProof = 1 shl 20
  maxPublic = 62 + 128 * 8
  maxInput = maxProof + maxPublic
  headerLen = 16
  prefixLen = blobPrefix.len + 3 + headerLen
  maxHash = 65536
  invalidArgument = -100'i32

# Each update executes synchronously without a cross-canister call.
var inputBuffer: array[maxInput, uint8]

proc verifyRaw(
    air, revision: uint32,
    proof: ptr uint8, proofLen: csize_t,
    expected: ptr uint8, expectedLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_plonky3_app_verify".}

{.emit: """
__attribute__((import_module("ic0"), import_name("msg_arg_data_size"))) int ic_arg_size(void);
__attribute__((import_module("ic0"), import_name("msg_arg_data_copy"))) void ic_arg_copy(int, int, int);
__attribute__((import_module("ic0"), import_name("msg_reply_data_append"))) void ic_reply_append(int, int);
__attribute__((import_module("ic0"), import_name("msg_reply"))) void ic_reply(void);
__attribute__((import_module("ic0"), import_name("performance_counter"))) unsigned long long ic_counter(int);
static unsigned int ic_memory_pages(void) { return __builtin_wasm_memory_size(0); }
""".}

proc argSize(): int32 {.cdecl, importc: "ic_arg_size", nodecl.}
proc argCopy(dst, offset, count: int32) {.cdecl, importc: "ic_arg_copy", nodecl.}
proc replyAppend(src, count: int32) {.cdecl, importc: "ic_reply_append", nodecl.}
proc reply() {.cdecl, importc: "ic_reply", nodecl.}
proc counter(which: int32): uint64 {.cdecl, importc: "ic_counter", nodecl.}
proc memoryPages(): uint32 {.cdecl, importc: "ic_memory_pages", nodecl.}

proc readArgument(max: int, prefix: var array[prefixLen, uint8],
    body, total: var int): bool =
  total = argSize()
  if total < blobPrefix.len + 1 or total > max:
    return false
  let copied = min(total, prefix.len)
  argCopy(cast[int32](addr prefix[0]), 0, int32(copied))
  for i, expected in blobPrefix:
    if prefix[i] != expected:
      return false
  var length = 0
  for i in 0 ..< min(3, copied - blobPrefix.len):
    let value = int(prefix[blobPrefix.len + i])
    length = length or ((value and 127) shl (7 * i))
    if value < 128:
      body = blobPrefix.len + 1 + i
      return (i == 0 or value != 0) and length == total - body
  false

proc readLE(header: openArray[uint8], offset: int): uint32 =
  for i in 0 ..< 4:
    result = result or (uint32(header[offset + i]) shl (8 * i))

proc writeLE(output: var openArray[uint8], offset, count: int, value: uint64) =
  for i in 0 ..< count:
    output[offset + i] = uint8((value shr (8 * i)) and 255)

proc replyBlob(payload: ptr uint8, size: int32) =
  var prefix {.noinit.}: array[blobPrefix.len + 1, uint8]
  for i, value in blobPrefix:
    prefix[i] = value
  prefix[blobPrefix.len] = uint8(size)
  replyAppend(cast[int32](addr prefix[0]), int32(prefix.len))
  if size > 0:
    replyAppend(cast[int32](payload), size)
  reply()

proc verify() {.exportc: "nim_plonky3_verify", cdecl.} =
  let entry = counter(0)
  var status = invalidArgument
  var instructions = 0'u64
  var prefix {.noinit.}: array[prefixLen, uint8]
  var body, total: int
  if readArgument(maxInput + prefixLen, prefix, body, total) and total >= body + headerLen:
    let air = readLE(prefix, body)
    let revision = readLE(prefix, body + 4)
    let proofLen = readLE(prefix, body + 8)
    let expectedLen = readLE(prefix, body + 12)
    let payloadStart = body + headerLen
    if (air == 3 or air == 4 or air == 6 or air == 8 or air == 9) and
        (revision == 1 or revision == 2) and proofLen > 0 and
        proofLen <= uint32(maxProof) and expectedLen > 0 and expectedLen <= uint32(maxPublic) and
        proofLen + expectedLen == uint32(total - payloadStart):
      argCopy(cast[int32](addr inputBuffer[0]), int32(payloadStart), int32(total - payloadStart))
      let start = counter(0)
      status = verifyRaw(air, revision, addr inputBuffer[0], csize_t(proofLen),
        addr inputBuffer[int(proofLen)], csize_t(expectedLen))
      instructions = counter(0) - start
  var payload {.noinit.}: array[24, uint8]
  writeLE(payload, 0, 4, uint64(cast[uint32](status)))
  writeLE(payload, 4, 8, instructions)
  writeLE(payload, 20, 4, memoryPages())
  writeLE(payload, 12, 8, counter(0) - entry)
  replyBlob(addr payload[0], int32(payload.len))

proc hashInput() {.exportc: "nim_plonky3_sha256", cdecl.} =
  var prefix {.noinit.}: array[prefixLen, uint8]
  var body, total: int
  if readArgument(maxHash + blobPrefix.len + 3, prefix, body, total) and total - body <= maxHash:
    let count = total - body
    if count > 0:
      argCopy(cast[int32](addr inputBuffer[0]), int32(body), int32(count))
    var digest {.noinit.}: array[32, uint8]
    if sha256Raw(addr inputBuffer[0], csize_t(count), addr digest[0], csize_t(digest.len)) == 0:
      replyBlob(addr digest[0], int32(digest.len))
      return
  replyBlob(nil, 0)

{.emit: """
void nim_plonky3_verify(void);
void nim_plonky3_sha256(void);
__attribute__((export_name("canister_update verify")))
void ic_verify_update(void) { nim_plonky3_verify(); }
__attribute__((export_name("canister_update sha256")))
void ic_sha256_update(void) { nim_plonky3_sha256(); }
""".}
