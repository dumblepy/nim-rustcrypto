# PLONK / BN254 verification (genshi-core profile)

> **DEPRECATED / 新規用途廃止 — legacy opt-in only（#115 Stage C / #120 / ADR-0131）。**
> この PLONK/BN254 verifier（genshi-core 0.3.0 / KZG / Keccak transcript / RCPLK1 v1）は
> 新規資産の発行・支出認可に使用しない。標準 default bundle / `full` に `plonk_bn254`
> archive は含まれず、新規の推奨 build に genshi / KZG / plonk symbol が含まれては
> ならない。0.4.0 以降は明示 opt-in が必要:
> Cargo `full,bn254-legacy`（または `minimal,bn254-legacy`）、Nim
> `-d:rustcryptoBn254Legacy` + `nimble fetchRustFfiBn254Legacy`、または
> `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`（+ `.sha256`）。
> define なしの直接 import は compile-time fail closed、archive 欠落は link fail closed
> で silent fallback しない。opt-in 時の既存 API / wire の意味は不変。
> 旧 proof / VK / SRS / params の再利用・変換・cast・reduce・再解釈は禁止し、旧 proof の
> 検証成功は履歴互換のみで新規認可の根拠にしない（旧 proof の再帰ラップでも回復しない）。
> 移行先は **Goldilocks / Plonky3 Hiding FRI external AIR** と
> **Pasta / Zakura IPA ApprovedCircuit** の再設計・再証明であり、旧 bytes は再利用しない。
> **Groth16/BLS12-381** は experimental / opt-in fallback であり、BN254 からの暗黙移行は
> ない。KZG 相互運用を維持する必要は本 Issue では確認されず、新 BLS12-381 KZG は
> **NOT ADOPTED / unsupported**（別 ADR の adoption gate が必要）。BN254 への rollback は
> 禁止する。詳細は [ADR-0131](adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md)、
> [PLONK/BN254 移行ガイド](engineering/plonk-bn254-migration-guide.md)、
> [移行 evidence](engineering/plonk-bn254-migration-evidence.md)、
> [v0.4.0 release notes](releases/v0.4.0.md)、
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
circuit. The count must equal the verifying key's `num_public_inputs`; the legacy decoder
caps the array at 4096 elements. Non-canonical field encodings, wrong lengths / counts,
and trailing bytes are rejected.

## Fixtures and tests

`rustcrypto-ffi/examples/plonk_fixture.rs` generates a proof with genshi's
**insecure test SRS** (`SRS::insecure_for_testing(128)`) for a small addition circuit
(`a=3, b=5`, public `c=8`). The fixture is committed at
`tests/fixtures/plonk_bn254_v1.hex` and is kept unchanged for legacy regression.

Nim tests cover valid verification, a modified public input, a modified proof point,
a modified VK point, truncated/oversized proofs, wrong input counts, and non-canonical
field elements. Rust tests cover malformed VK/proof structures and panic containment.

## Migration（#120 / ADR-0131）

この legacy profile は履歴検証専用であり、新規 circuit の移行先ではない。移行は旧 proof /
VK / SRS / public inputs の変換ではなく、原 source statement の再設計と再証明で行う。

| 経路 | 移行例 | 内容 |
|---|---|---|
| Pasta / Zakura IPA | [`examples/plonk-bn254-migration`](../examples/plonk-bn254-migration) | compile-time `ApprovedCircuit` / `ExternalCircuitProfile`。`0x2_2001` v1 addition + copy（`a=3,b=5,c=8`）、`0x2_2002` v1 mul-add + copy（`a=3,b=5,c=18`）、`0x2_2003` v1 u128 conservation（8×16-bit limb / boolean carry / total equality、`[18,18]`） |
| Goldilocks / Plonky3 Hiding FRI AIR | `examples/plonky3-external-air/src/plonk_bn254_migration.rs` | consumer-owned AIR `(11,1)` add（`3,5,8`）、`(12,1)` mul-add（`3,5,18`）、`(13,1)` u128 conservation `[18,18]`。descriptor digest pin、expected public の外部供給、旧 `RCPLK1` bytes 拒否 |

- 新 profile は旧 `RCPLK1` VK / proof / public inputs を受理せず、逆に新 proof を旧 legacy
  verifier が受理しない。cast / reduce / truncate / reinterpret / silent fallback を禁止する。
- Pasta / Zakura 例は `vk_digest` / `params_digest` を独立 pin し、`from_witness` で
  非 canonical / trailing / wrong length を拒否する。動的 circuit / 任意 VK bytes の
  ロードはない。verify-only profile は prover roots を持たない。
- Plonky3 例は AIR id / revision と descriptor の source / layout / dependency digest を
  consumer が pin し、expected public を proof 外部から渡す。Hiding FRI の本番 gate は
  別途の experimental gate である。
- 詳細・source statement / gate / public schema・再現コマンド・ローカル検証 status は
  [ADR-0131](adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md)、
  [移行ガイド](engineering/plonk-bn254-migration-guide.md)、
  [移行 evidence](engineering/plonk-bn254-migration-evidence.md) を参照する。移行例も
  **experimental / 未監査 / production-blocked** であり、Browser / JS / Node / ICP /
  macOS / GitHub Actions / 外部監査は本 Issue の対象外・未主張である。

## Target support

The verifier path is pure Rust and builds on native Linux x86_64, macOS arm64, and both
wasm targets in the legacy opt-in configuration (`full,bn254-legacy` or
`minimal,bn254-legacy`). Since 0.4.0 it is not in the standard bundle; obtain it via the
legacy opt-in asset/define/fetch task. The wasm build only proves compilation;
execution/performance has not been measured in this repository. The SRS/proof fixture
is test-only and must not be used in production. Standard/default builds must not contain
genshi / KZG / plonk symbols; the legacy isolation and regression gate is
`ci/test_plonk_bn254_legacy.sh` (local execution results are recorded in the evidence /
branch rule, and unrun checks are not claimed as PASS).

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
- Old proof verification is historical compatibility only and must never authorize new
  assets or spending. Do not roll back to BN254 from the new Pasta / Goldilocks profiles.
