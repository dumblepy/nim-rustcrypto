# Groth16 / BLS12-381 verifier（experimental, opt-in）

Module: `rustcrypto/algorithm/groth16_bls12381`（marker type `Groth16Bls12381`）

> **Status: experimental.** production / 実資産用途の承認ではない。BLS12-381 が
> strict 128-bit を満たすこと、耐量子（PQ）であることを主張しない。独立監査は
> 未実施。設計と未了 gate は [ADR-0110](adr/ADR-0110-groth16-bls12381.md) を
> 参照する。

Groth16 proof を **BLS12-381** の `Bls12_381` pairing で検証する opt-in profile。
`ark-groth16` 0.5.0 / `ark-bls12-381` 0.5.0 を使い、独自 pairing は実装しない。
この module は **verifier only** であり、proof 生成・回路・trusted setup を
含まない。prover は [groth16-bls12381-prover.md](groth16-bls12381-prover.md) を
参照する。

legacy の [Groth16 / BN254](groth16-bn254.md) とは curve / field / encoding /
magic / profile がすべて異なる。**相互互換はない。**

## 最重要: `bls.nim` と交換できない

この profile の G1 / G2 は arkworks の **checked compressed** encoding
（G1 48 bytes、G2 96 bytes）である。`rustcrypto/algorithm/bls`（`blst`）が使う
Zcash 系 compressed encoding や BLS signature の wire とは**別物**である。
BLS signature の公開鍵・署名・aggregate をこの verifier に渡してはならない。
逆も同様である。用途も異なる（署名検証 vs Groth16 proof 検証）。

## Opt-in と配布

- Cargo feature: `groth16-bls12381`（verify-only）
- archive ID: `groth16_bls12381`
- 既定の `full` / 標準 release bundle には**含まれない**。
- verify-only archive は `rustcrypto_groth16_bls12381_verify`、
  `_vk_validate`、`_proof_validate`、`_vk_digest`、`_profile_id`、
  `_codec_version` を公開し、`_prove` / `_setup` を含まない。
- Nim は `-d:rustcryptoGroth16Bls12381` で umbrella から export するか、
  `import rustcrypto/algorithm/groth16_bls12381` を直接使う。リンクは
  manifest resolver が行い、consumer は `--passL` を書かない。
- この archive の system link flag は `-lm`。

feature を有効にした bundle は、たとえば次のように生成する。

```sh
cd /application/rustcrypto-ffi
cargo build --locked --release --lib --no-default-features \
  --features "minimal,groth16-bls12381"
python3 tools/build_archives.py --target linux-x86_64 --profile release
```

既存の標準 bundle と同居させる場合だけ `full,groth16-bls12381` を明示する。
verify-only と prover を同じリンクに混ぜない。

## Nim API

```nim
import std/[strutils]
import rustcrypto/algorithm/groth16_bls12381

proc bytesFromHex(hex: string): seq[byte] =
  result = newSeq[byte](hex.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(parseHexInt(hex[2 * i .. 2 * i + 1]))

func fixtureValue(path, name: string): string =
  for line in readFile(path).splitLines:
    let separator = line.find('=')
    if separator > 0 and line[0 ..< separator] == name:
      return line[separator + 1 .. ^1]
  raise newException(ValueError, "missing fixture: " & name)

# 開発用 fixture。本番では承認済み VK / proof を独立に取得する。
const Path = "tests/fixtures/groth16_bls12381_v1.hex"
let
  vk = bytesFromHex(fixtureValue(Path, "VK"))
  proof = bytesFromHex(fixtureValue(Path, "PROOF"))
  inputs = @[Groth16Bls12381.parseFrHex(fixtureValue(Path, "INPUTS"))]

doAssert Groth16Bls12381.validateVerifyingKey(vk)
doAssert Groth16Bls12381.validateProof(proof)
doAssert Groth16Bls12381.verify(vk, proof, inputs)

# VK の同一性 helper。承認・provenance の証明ではない。
let digest = Groth16Bls12381.vkDigest(vk)
```

`verify` の戻り値:

- `true`: proof が caller-supplied VK に対して成立する。
- `false`: encoding は構造的に valid だが proof が成立しない。
- `ValueError`: malformed key / proof、wrong version / profile / circuit /
  key binding、非 canonical field、public input count mismatch、など。

補助 API:

| API | 内容 |
|---|---|
| `Groth16Bls12381.validateVerifyingKey(vk)` | VK envelope の構造検証（pairing なし） |
| `Groth16Bls12381.validateProof(proof)` | proof envelope の構造検証（pairing なし） |
| `Groth16Bls12381.vkDigest(vk)` | VK envelope 全体の SHA-256 |
| `Groth16Bls12381.profileId()` | リンクされた archive の profile id（`2`） |
| `Groth16Bls12381.codecVersion()` | wire codec version（`2`） |
| `Groth16Bls12381.isCanonicalFr(value)` | 32-byte BE `Fr` の canonicality |
| `Groth16Bls12381.parseFrHex(hex)` | canonical 32-byte BE `Fr` の parse |
| `Groth16Bls12381.fromHexFr(hex)` / `frToHex(value)` | 変換 helper（`fromHexFr` は canonicality を検査しない） |

## C ABI

C header: [`groth16-bls12381.h`](groth16-bls12381.h)

```c
int rustcrypto_groth16_bls12381_verify(
    const uint8_t *vk, size_t vk_len,
    const uint8_t *proof, size_t proof_len,
    const uint8_t *inputs, size_t inputs_len,
    size_t input_count);
int rustcrypto_groth16_bls12381_vk_validate(const uint8_t *vk, size_t vk_len);
int rustcrypto_groth16_bls12381_proof_validate(const uint8_t *proof, size_t proof_len);
int rustcrypto_groth16_bls12381_vk_digest(
    const uint8_t *vk, size_t vk_len, uint8_t *out, size_t out_len);
uint32_t rustcrypto_groth16_bls12381_profile_id(void);
uint32_t rustcrypto_groth16_bls12381_codec_version(void);
```

status は `0` が成功、`8` が「構造は valid だが不成立」、その他は malformed /
binding mismatch。完全な表は [ADR-0110](adr/ADR-0110-groth16-bls12381.md) の
failure / status mapping を参照する。panic は ABI の外へ出さない。

## Wire format v2

すべて big-endian。point は arkworks checked compressed（G1 48 / G2 96）。
proof の点は infinity を許容するが、VK の点は infinity を拒否する。
旧 v1（`RCG16B1P` / `RCG16B1V`、version 1、profile 1）は廃止され、fail closed
で拒否される。magic の書き換えによる移行はできない。

### Proof（exactly 276 bytes）

| offset | size | field |
|---:|---:|---|
| 0 | 8 | magic `"RCG16B2P"` |
| 8 | 4 | codec version `u32`（`2`） |
| 12 | 4 | profile id `u32`（`2`） |
| 16 | 32 | circuit digest（SHA-256） |
| 48 | 32 | VK digest（VK envelope 全体の SHA-256） |
| 80 | 4 | body length `u32`（`192`） |
| 84 | 48 | `A` compressed G1 |
| 132 | 96 | `B` compressed G2 |
| 228 | 48 | `C` compressed G1 |

header 84 bytes + body 192 bytes = 276 bytes。trailing bytes は拒否する。

### Verifying key（`388 + 48 * ic_count` bytes）

| offset | size | field |
|---:|---:|---|
| 0 | 8 | magic `"RCG16B2V"` |
| 8 | 4 | codec version `u32`（`2`） |
| 12 | 4 | profile id `u32`（`2`） |
| 16 | 32 | circuit digest |
| 48 | 48 | `alpha_g1` compressed G1 |
| 96 | 96 | `beta_g2` compressed G2 |
| 192 | 96 | `gamma_g2` compressed G2 |
| 288 | 96 | `delta_g2` compressed G2 |
| 384 | 4 | `ic_count` `u32`（`1..=4096`） |
| 388 | `48 * ic_count` | `ic[]` compressed G1 |

全長は `388 + 48 * ic_count` に完全一致する必要がある。`ic_count` は
`1..=4096`、public input は最大 4095。

### Public inputs と digest binding

- public input は canonical 32-byte big-endian BLS12-381 `Fr` の連結。
  `inputs_len` は `input_count * 32` と一致しなければならない。
- 非 canonical な `Fr` は reduce せず status 20（`INVALID_FIELD_ELEMENT`）。
- public input 数は VK の `ic_count - 1` と一致しなければならない。
- proof の `vk_digest` は caller-supplied VK の SHA-256 と一致しなければ
  ならない（不一致は status 23）。
- proof の `circuit_digest` は VK の circuit digest（offset 16..48）と一致
  しなければならない（不一致は status 32）。
- この binding は proof と VK の対応を示すが、**VK 自体の承認を証明しない。**
  verifier は proof に同梱された情報を信頼の根拠にしない。

### Circuit digest framing

```text
circuit_digest = SHA-256("RCG16B2-CIRC-v1-neptune-filecoin-poseidon13\0" ||
                         canonical RCCIRB2 circuit bytes)
vk_digest      = SHA-256(complete RCG16B2V envelope)
```

circuit IR の layout は [prover ドキュメント](groth16-bls12381-prover.md) を
参照する。

## Failure modes

Nim 層の代表例:

| 状況 | 結果 |
|---|---|
| proof が成立しない | `verify` が `false`（status 8） |
| VK / proof の magic・長さ・body 不正 | `ValueError`（status 22 / 23） |
| codec version 不一致 | `ValueError`（status 32） |
| profile id 不一致 | `ValueError`（status 27） |
| VK digest 不一致 | `ValueError`（status 23） |
| circuit digest 不一致 | `ValueError`（status 32） |
| public input 数不一致 | `ValueError`（status 24） |
| 非 canonical `Fr` | `ValueError`（status 20） |
| 点の decode / subgroup / VK infinity | `ValueError`（status 21） |
| 入力長の overflow / 不整合 | `ValueError`（status 9） |
| CSPRNG（prover のみ）失敗 | `ValueError`（status 19） |

v2 の prover は `RCCIRB2` の Poseidon（2 入力）と Merkle32（固定 depth 32）を
experimental で提供する。verifier 自体は circuit opcode を解釈せず、proof/VK の
digest binding のみを行う。PRF は product IR に含まれず、未知 tag として
fail closed で拒否される（[ADR-0117](adr/ADR-0117-h3-hmac-constraint-cap.md)）。
旧 revision 1 の互換経路は
[ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md) で廃止された。

## Security notes

- **未監査。** upstream arkworks と本 wrapper / codec に独立監査はない。
  実資産用途に使用しない。
- **鍵の信頼。** proof は VK digest で鍵に束縛されるが、その VK が承認済みで
  あることは保証しない。consumer が VK と circuit digest を独立に固定する。
- **構造検証は認可ではない。** `validateVerifyingKey` / `validateProof` の成功は
  pairing 検証やアプリの認可を意味しない。
- **BLS12-381 の security margin。** strict 128-bit / PQ safe を主張しない。
  CFRG の pairing-friendly curves 文書を一般的な参照とするが、本実装の
  security level を本ドキュメントで保証しない。
- **side-channel。** upstream の field / curve / MSM は variable-time を含み得る。
  verifier の side-channel 耐性を保証しない。
- **non-interchangeability。** BN254 Groth16、`bls.nim`、snarkjs artifacts と
  相互運用しない。既存 proof / VK / field を流用しない。
- **verify-only packaging。** verifier-only bundle の archive / symbol closure
  は `ci/test_groth16_bls12381.sh` で検証済み（`_prove` / `_setup` と legacy
  BN254 root の不在）。これは Native の archive/build 契約検証であり、WASI/Browser/
  ICP 実行保証ではない。current WASI/Bare status は
  [`docs/engineering/wasi-capability-table.md`](engineering/wasi-capability-table.md)
  を参照する。default `full` bundle は本 profile を含まない。
- **性能・監査の非主張。** 性能値は
  [benchmark doc](engineering/groth16-bls12381-benchmark.md) に記録した
  development measurement であり、production SLA ではない。独立監査は
  **NONE** であり、production gate の合格記録ではない。

## 関連

- [ADR-0110: Groth16/BLS12-381 experimental profile](adr/ADR-0110-groth16-bls12381.md)
- [ADR-0113: BLS12-381 hash gadget blocked（#124）](adr/ADR-0113-bls12381-hash-gadget-blocked.md)
- [Groth16/BLS12-381 prover / circuit IR](groth16-bls12381-prover.md)
- [legacy Groth16/BN254 verifier（deprecated）](groth16-bn254.md)
- [ZKP dependencies / licenses / targets](zkp-dependencies.md)
- [release artifacts](release-artifacts.md)
