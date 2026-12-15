## Freestanding Bare Wasm consumer/link probe for the Zakura/Pasta profile.
## Build compatibility only; the module is never executed.
##
## Calls the public high-level Zakura namespace APIs that reach deterministic
## field/profile/circuit FFI roots without entropy or file I/O.

import rustcrypto/algorithm/zakura

proc nim_probe_zakura*(): cint {.exportc: "nim_probe_zakura", cdecl.} =
  let profile = Zakura.profileInfo()
  let circuit = Zakura.circuitInfo(zcCubic)
  let fldLen = fieldLen()
  let dgstLen = digestLen()
  var x: array[32, byte]
  x[31] = 2'u8
  let cubic = Zakura.cubicOutput(x)
  let poseidon = Zakura.poseidonPreimageDigest([x, x])
  let encoded = Zakura.u64ToField(42'u64)
  let decoded = Zakura.fieldToU64(encoded)
  result = if profile.profileId != 0'u32 and
      profile.codecVersion != 0'u32 and
      circuit.circuitId == uint32(ord(zcCubic)) and
      fldLen == uint32(ZakuraFieldLen) and
      dgstLen == uint32(ZakuraDigestLen) and
      cubic[31] != 0'u8 and
      poseidon[31] != 0'u8 and
      decoded == 42'u64:
    cint(1)
  else:
    cint(0)
