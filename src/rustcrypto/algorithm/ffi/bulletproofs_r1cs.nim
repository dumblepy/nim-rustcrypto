## Raw C ABI declarations for the `bulletproofs_r1cs` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

when defined(rustcryptoBulletproofsR1csPoc):
  linkRustCryptoArchive("bulletproofs_r1cs")

proc bulletproofsR1csInspectRaw*(
      circuit: ptr byte; circuitLen: csize_t;
      output: ptr byte; capacity: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_inspect".}
proc bulletproofsR1csRequiredProofLenRaw*(
      circuit: ptr byte; circuitLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_required_proof_len".}
proc bulletproofsR1csProveRaw*(
      circuit: ptr byte; circuitLen: csize_t;
      publicInputs: ptr byte; publicLen: csize_t;
      witness: ptr byte; witnessLen: csize_t;
      blindings: ptr byte; blindingsLen: csize_t;
      context: ptr byte; contextLen: csize_t;
      output: ptr byte; capacity: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_prove".}
proc bulletproofsR1csVerifyRaw*(
      circuit: ptr byte; circuitLen: csize_t;
      publicInputs: ptr byte; publicLen: csize_t;
      context: ptr byte; contextLen: csize_t;
      proof: ptr byte; proofLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_verify".}
proc bulletproofsR1csVerifyWithCommitmentsRaw*(
      circuit: ptr byte; circuitLen: csize_t;
      publicInputs: ptr byte; publicLen: csize_t;
      context: ptr byte; contextLen: csize_t;
      proof: ptr byte; proofLen: csize_t;
      expected: ptr byte; expectedLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_verify_with_commitments".}
proc bulletproofsR1csValidateRaw*(
      kind: uint32; data: ptr byte; len: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_bulletproofs_r1cs_validate".}
