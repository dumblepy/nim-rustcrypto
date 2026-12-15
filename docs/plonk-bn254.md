# PLONK / BN254 verification (genshi-core profile)

> **DEPRECATED — legacy opt-in only（0.4.0 Stage C で標準 bundle / `full` から除外済み）。**
> この PLONK/BN254 verifier は新規資産の発行・支出認可に使用しない。標準 default
> bundle に `plonk_bn254` archive は含まれない。0.4.0 以降は明示 opt-in が必要:
> Cargo `full,bn254-legacy` / `minimal,bn254-legacy`、Nim
> `-d:rustcryptoBn254Legacy` + `nimble fetchRustFfiBn254Legacy`、または
> `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`（+ `.sha256`）。
> define なしの直接 import は compile-time fail closed、archive 欠落は link fail closed
> で silent fallback しない。opt-in 時の既存 API / wire の意味は不変。
> 旧 proof / VK / SRS / params の再利用・変換・cast は禁止し、旧 proof の検証成功は
> 履歴互換のみで新規認可の根拠にしない。移行先は **Goldilocks / Plonky3**、次に
> **Pasta / Zakura（Halo2 IPA）**。**Groth16/BLS12-381** は experimental / opt-in
> fallback であり、BN254 からの暗黙移行はない（KZG 互換が必要なら別 backend / profile
> の独立評価が必要）。詳細は [v0.4.0 release notes](releases/v0.4.0.md)、
> [migration guide](migration-bn254-field-profiles.md)、
> [ADR-0114](adr/ADR-0114-migration-priority.md) を参照する。

Module: `rustcrypto/algorithm/plonk` (marker type `PlonkBn254`)

> **This is a fixed, non-gnark profile.** It does not accept generic "PLONK" proofs.
> The target implementation is **genshi-core 0.3.0**, a 4-wire PLONKish/KZG system over
> BN254 with its own Keccak Fiat-Shamir transcript. gnark, snarkjs, dusk-plonk, and
> PSE-halo2 proofs are different formats and are rejected.

## Why this profile

The design document asks for a PLONK/BN254 verifier with a precisely identified target
implementation, proof/VK format, KZG handling, and transcript. At the time of this
implementation there is no mature, audited Rust verifier that accepts gnark's PLONK
wire format directly. Instead of pretending byte compatibility, this module pins a
single data-only implementation and documents the incompatibility.

- **Curve/field:** BN254 (`ark-bn254` 0.5), scalar field `Fr`.
- **Arithmetization:** 4-wire PLONKish with selector commitments.
- **PCS:** KZG with a universal SRS.
- **Transcript:** genshi's Keccak-based transcript (`b"genshi_plonk"` domain separator).
- **Serialization:** genshi-core canonical big-endian encodings.
- **Dependency:** `genshi-core` / `genshi-math` 0.3.0, MIT OR Apache-2.0, pinned in `Cargo.lock`.

## API

0.4.0 以降、直接 import には `-d:rustcryptoBn254Legacy` と legacy asset
（`nimble fetchRustFfiBn254Legacy`）が必要である。

```nim
# 例: nim c -d:rustcryptoBn254Legacy ...
import rustcrypto/algorithm/bn254
import rustcrypto/algorithm/plonk

let vk: seq[byte] = ...      # v1 verifying key
let proof: seq[byte] = ...   # genshi-core proof bytes
let publicInputs = @[fromHexFr("...")]

if PlonkBn254.verify(vk, proof, publicInputs):
  echo "valid for this profile and key"
```

Helpers: `PlonkBn254.validateVerifyingKey(vk)`, `PlonkBn254.validateProof(proof)`.

`false` means structurally valid but not verifying; malformed inputs raise `ValueError`.

## Wire format v1

### Verifying key (`1148` bytes)

| Offset | Size | Field |
|---|---:|---|
| 0 | 8 | magic `"RCPLK1\0\0"` |
| 8 | 128 | KZG SRS `[1]_2` (G2) |
| 136 | 128 | KZG SRS `[tau]_2` (G2) |
| 264 | 4 | `vk_len` (`u32`, must be 880) |
| 268 | 880 | genshi-core `vk_to_bytes` |

The blob includes the selector commitments, permutation commitments, domain size,
public-input count, domain generator `omega`, and wire-copy permutation parameters.
The KZG verifier assumes `[1]_1` is the BN254 G1 generator. The SRS G2 elements must
come from the same trusted setup that produced the commitments.

### Proof

`genshi-core::proving::serialization::proof_to_bytes`. The exact length is
`1028 + 64 * num_t_comms`, where `num_t_comms` is the little-endian `u32` at offset 320.
`num_t_comms` is bounded at 1024 and trailing bytes are rejected. The encoding contains:

```text
w_comms[4] || z_comm || num_t_comms (u32 LE) || t_comms[num_t]
|| w_evals[4] || sigma_evals[4] || z_eval || z_omega_eval
|| selector_evals[7] || t_eval || w_zeta || w_zeta_omega
```

### Public inputs

A flat array of canonical 32-byte big-endian `Fr` values, in the order expected by the
circuit. The count must equal the verifying key's `num_public_inputs`.

## Fixtures and tests

`rustcrypto-ffi/examples/plonk_fixture.rs` generates a proof with genshi's
**insecure test SRS** (`SRS::insecure_for_testing(128)`) for a small addition circuit.
The fixture is committed at `tests/fixtures/plonk_bn254_v1.hex`.

Nim tests cover valid verification, a modified public input, a modified proof point,
a modified VK point, truncated/oversized proofs, wrong input counts, and non-canonical
field elements. Rust tests cover malformed VK/proof structures and panic containment.

## Target support

The verifier path is pure Rust and builds on native Linux x86_64, macOS arm64, and both
wasm targets in the legacy opt-in configuration (`full,bn254-legacy` or
`minimal,bn254-legacy`). Since 0.4.0 it is not in the standard bundle; obtain it via the
legacy opt-in asset/define/fetch task. The wasm build only proves compilation;
execution/performance has not been measured in this repository. The SRS/proof fixture
is test-only and must not be used in production.

## Security notes

- **No gnark compatibility is claimed.** Do not feed gnark/snarkjs PLONK artifacts to
  this API.
- genshi-core is a young implementation and is not audited by this project or, to our
  knowledge, by a third party. Treat it as experimental.
- The verifying key and SRS are caller-supplied. Approving a circuit/key and using a
  trustworthy SRS ceremony are the application's responsibility.
- The verifier only checks the PLONK constraints and KZG pairing equations. It does not
  establish that a circuit encodes a meaningful statement.
- BN254 is deprecated due to the BN254 security warning. This profile is legacy opt-in,
  not production-approved, not independently audited, and not AI-proof / PQ-safe.
