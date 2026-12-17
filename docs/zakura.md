# Zakura transparent ZKP namespace（Pasta/Vesta IPA / Zakura Common 4.0.0）

- Module: `rustcrypto/algorithm/zakura`（marker type `Zakura`）
- Rust core: `rustcrypto-ffi/src/zakura/{mod,profile,codec,circuits,registry,ffi}.rs`
- C ABI prefix: `rustcrypto_zakura_*`
- Cargo features: `zakura`（opt-in）、`zakura-verify-only`
- Umbrella export: `-d:rustcryptoZakura`
- Profile id: `1`（`PROFILE_VESTA_IPA`）、codec version: `1`
- #122 関連文書: [`adr/ADR-0127-zakura-pasta-migration.md`](adr/ADR-0127-zakura-pasta-migration.md)、
  [`adr/ADR-0128-zakura-hardening-and-u128-conservation.md`](adr/ADR-0128-zakura-hardening-and-u128-conservation.md)、
  [`adr/ADR-0129-zakura-highload-optin-profile.md`](adr/ADR-0129-zakura-highload-optin-profile.md)、
  [`adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md`](adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md)、
  [`engineering/halo2-kzg-migration-guide.md`](engineering/halo2-kzg-migration-guide.md)、
  [`engineering/halo2-kzg-migration-evidence.md`](engineering/halo2-kzg-migration-evidence.md)、
  [`engineering/zakura-capability-audit.md`](engineering/zakura-capability-audit.md)、
  [`engineering/zakura-security-review.md`](engineering/zakura-security-review.md)、
  [`engineering/zakura-migration-guide.md`](engineering/zakura-migration-guide.md)、
  [`engineering/zakura-evidence-122.md`](engineering/zakura-evidence-122.md)、
  [`engineering/zakura-resource-admission.md`](engineering/zakura-resource-admission.md)、
  [`engineering/zakura-verifyonly-coverage-122.md`](engineering/zakura-verifyonly-coverage-122.md)、
  [`engineering/zakura-native-execution-modes.md`](engineering/zakura-native-execution-modes.md)、
  [`engineering/zakura-profiling-optimization-122.md`](engineering/zakura-profiling-optimization-122.md)

> **未監査・非保証。** `zakura-halo2-proofs` / `zakura-halo2-gadgets` /
> `zakura-halo2-poseidon` は本プロジェクトによる監査を受けていない。本ドキュメントに
> 性能値・監査済みという主張はない。実資産用途には使用しない。
>
> **BN254 と非互換。** 既存 Halo2 IPA / BN254（`Halo2IpaBn254`、`RCH2IP*`）とは
> 曲線・体・transcript・鍵・proof・wire format のすべてが異なる。相互変換・
> fallback・暗黙の切り替えは行わない。
>
> **テスト基盤と現行検証の注記（ADR-0126 / #122 T13–T20）:** 本書の
> Node/WASM、wasm-bindgen、Browser Web Worker、Playwright/Chromium、PocketIC/ICP の
> テスト手順・実行結果は、記録時点の歴史的証跡であり、現在のテスト実行経路・継続保証
> としては superseded である。現行の Native/WASI 検証は共通 Nim prover suite 13 cases
> と verify-only suite 9 cases（全12 built-in fixture、Native/WASI 同一 source）、
> Native↔WASI fresh proof interop 12 cases 各方向、external example 3 profile の
> Native/WASI verify-only 63 checks×2 target（15 C ABI roots）で行う。Bare Wasm は
> final link / import-export / symbol closure の build/link validation only
> （verify-only probe 19 roots、1,819,567 bytes、imports 0、実行しない）であり実行 PASS
> ではない。Wasmer/WASI は Browser / Web Crypto / ICP host API の実行を保証しない。
> 現在の手順は [test-platform-runbook.md](engineering/test-platform-runbook.md)、対応は
> [wasi-capability-table.md](engineering/wasi-capability-table.md) を参照する。

## 目次

- [スコープと非目標](#スコープと非目標)
- [upstream pin](#upstream-pin)
- [profile と組み込み回路](#profile-と組み込み回路)
- [Nim API](#nim-api)
- [C ABI](#c-abi)
- [handle の寿命とプロセス内状態](#handle-の寿命とプロセス内状態)
- [wire format](#wire-format)
- [エラー意味論](#エラー意味論)
- [verifyPinned の使い方](#verifypinned-の使い方)
- [feature と archive のビルド](#feature-と-archive-のビルド)
- [検証チェックリスト](#検証チェックリスト)
- [既知の制限と未実装項目](#既知の制限と未実装項目)
- [セキュリティノート](#セキュリティノート)
- [再現コマンド](#再現コマンド)

## スコープと非目標

この namespace は、Zakura Common の Halo2/Pasta 実装を直接利用する
**transparent（trusted setup 不要）IPA profile** を、既存方式から独立した
opt-in の backend として公開する。Nim 側は marker type + type-first API だけを
公開し、Pasta の体演算・Poseidon・transcript・IPA 検証を再実装しない。

| できること | API / 実装 |
|---|---|
| 承認済み組み込み回路の決定的 keygen | `Zakura.prepare`、`rustcrypto_zakura_prepare` |
| 秘密 witness からの proof 生成 | `Zakura.prove`、`rustcrypto_zakura_prove` |
| proof 検証（handle の VK を使用） | `Zakura.verify`、`rustcrypto_zakura_verify` |
| 承認済み VK digest に固定した検証 | `Zakura.verifyPinned`、`rustcrypto_zakura_verify_pinned` |
| canonical instances の生成 | `Zakura.encodeInstances`、`rustcrypto_zakura_encode_instances` |
| 文生成用 helper（cubic / Poseidon / u64 / Merkle） | `Zakura.cubicOutput` / `poseidonPreimageDigest` / `u64ToField` / `fieldToU64` / `merkleRoot` |
| profile / circuit の introspection | `Zakura.profileInfo` / `circuitInfo` ほか |
| 公開 params artifact の strict load / pin | C ABI `rustcrypto_zakura_params_artifact*`、§公開 params artifact |
| verify-only ビルド | feature `zakura-verify-only` |

提供しないもの（意図的な非目標）:

- 任意の回路記述子、Noir/R1CS frontend、実行時の回路コードロード。
- 外部アプリ回路の**実行時**登録。compile-time の `external::ApprovedCircuit` +
  `external_circuit_ffi!` は提供するが、回路コードを byte からロードしない。
- VK/PK の永続 artifact、プロセスをまたぐ鍵の受け渡し、cold-start 配布。
- BN254 / Zcash Sapling / Orchard / Zcash consensus との互換。
- Zcash ノード、ウォレット、台帳、コンセンサス、Note/Nullifier/Merkle の
  アプリ固有 semantics。
- Udon / Bento の proof-engine adapter、Sinsemilla circuit profile、
  MT Browser Worker、ICP canister、4 軸ベンチマーク
  （[既知の制限](#既知の制限と未実装項目)を参照）。ST Browser Worker と
  Udon/ Sinsemilla の native PoC は提供する。

## upstream pin

`rustcrypto-ffi/Cargo.lock` で crates.io の以下 3 crate を固定している。
vendored patch はない。

| crate | version | license | Cargo.lock checksum |
|---|---|---|---|
| `zakura-halo2-proofs` | 4.0.0 | MIT OR Apache-2.0 | `75017874a7c0e2f8f1ffacf5b68ca96951cd4e470f2eb9aa3822becb19453d25` |
| `zakura-halo2-gadgets` | 4.0.0 | MIT OR Apache-2.0 | `bef6f7773ca5b921daadbe5e9af0c9f79cfcadf06d32ed064f40df2ed852ba59` |
| `zakura-halo2-poseidon` | 4.0.0 | MIT OR Apache-2.0 | `dd0834743e66872b7d4fb793eec6e04792fa4bf8820247ba2a074827dd9e081b` |

- upstream package: `edition = "2024"`、`rust-version = "1.97"`。
- 使用 feature: `zakura-halo2-proofs` は `default-features = false` で `batch`。
  native target では追加で `multicore` を有効にする（後述）。
- `zakura-halo2-gadgets` / `zakura-halo2-poseidon` は default features を使用する。
- RNG は `rand` 0.10.1（Cargo alias `rand10`）。prover は `SysRng` から
  `StdRng` を seed する。固定 seed の本番利用はない。

### 暗号 profile

| 項目 | 値 |
|---|---|
| commitment curve | Vesta（`pasta::vesta::Affine`） |
| 外部 field 型 | Pasta `Fp`（Pallas base field = Vesta scalar field） |
| PCS / opening | IPA |
| transcript | upstream `Blake2bRead` / `Blake2bWrite`、`Challenge255` |
| verifier strategy | `SingleVerifier`（乱数を要求しない単一 proof 検証） |
| trusted setup | **不要**。`Params::new(k)` が決定的に生成する |
| proof encoding | upstream transcript の生バイトを opaque に包む |

`Params` は `k` から決定的に再生成できる公開値である。VK/PK の wire format
には params を含めない。プロセス内では `k` ごとに `Arc<Params>` を最大 4 個
キャッシュする（後述）。

## profile と組み込み回路

`profile` id は `1`、組み込み circuit は `u32` の ID `1..=12` を受け付ける。
外部回路 ID の下限は `0x1_0000`（`EXTERNAL_CIRCUIT_ID_BASE`）で、consumer crate が
compile-time の `external::ApprovedCircuit` + `external_circuit_ffi!` で登録する
（後述の[外部回路](#外部回路compile-time-adapter)）。raw
`rustcrypto_zakura_prepare` は外部 ID を引き続き
`RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE` (27) で拒否し、実行時の回路コードロード経路は
作らない。

| id | 名前 | version | k | witness | 公開 instance（列 0） | 関係 |
|---:|---|---:|---:|---|---|---|
| 1 | `cubic` | 1 | 8..=15 | 32 bytes（canonical BE `Fp` の `x`） | 1 値（`out`） | `out = x^3 + x + 5` |
| 2 | `poseidon-preimage` | 1 | 8..=15 | 64 bytes（canonical BE `Fp` × 2） | 1 値（digest） | `digest = Poseidon_P128Pow5T3(preimage[0], preimage[1])`、width 3 / rate 2 / `ConstantLength<2>` |
| 3 | `range-u64` | 1 | 8..=15 | 8 bytes（little-endian `u64`） | 1 値（amount） | 64-bit boolean decomposition の総和が `amount` に一致 |
| 4 | `value-conservation-2x2` | 1 | 9..=15 | 32 bytes（LE `u64` × 4: `in0,in1,out0,out1`） | 2 値 `[total_out, domain_tag]` | 4 値すべてが u64。`in0+in1 == out0+out1`、`out0+out1 == total_out` |
| 5 | `merkle-membership-32` | 1 | 11..=15 | 1056 bytes（`leaf[32] \|\| sibling[32][32] \|\| direction[32]`、direction は 0/1） | 1 値（root） | 固定 depth 32 の Poseidon Merkle membership。`1` は current が右子 |
| 6 | `range-u128` | 1 | 9..=15 | 16 bytes（little-endian `u128`） | 1 値（amount） | 128-bit boolean decomposition の総和が `amount` に一致 |
| 7 | `conditional-select` | 1 | 8..=15 | 96 bytes（canonical BE `Fp` × 3: `a,b,bit`） | 1 値（out） | `bit` は boolean。`out = bit ? b : a` |
| 8 | `equality-nonzero` | 1 | 8..=15 | 96 bytes（`a,b,inv`） | 2 値 `[is_equal, is_nonzero]` | 逆元 witness で `a==b` と `a!=0` を判定 |
| 9 | `note-commitment` | 1 | 8..=15 | 72 bytes（`amount u64 LE \|\| owner \|\| randomness`） | 3 値 `[owner, domain, commitment]` | `commitment = Poseidon_{ConstantLength<4>}(domain, amount, owner, randomness)` |
| 10 | `nullifier` | 1 | 8..=15 | 64 bytes（`commitment \|\| owner_secret`） | 2 値 `[domain, nullifier]` | `nullifier = Poseidon_{ConstantLength<3>}(domain, commitment, owner_secret)` |
| 11 | `arbitrary-depth-merkle` | 1 | 11..=15 | 1089 bytes（`depth \|\| leaf \|\| sibling[32][32] \|\| direction[32]`） | 2 値 `[root, depth]` | depth 1..=32。未使用 level は sibling=0 / direction=0 の canonical zero padding |
| 12 | `u128-conservation-2x2-domain` | 1 | 11..=15 | 96 bytes（LE `u128` × 4: `in0,in1,out0,out1` \|\| canonical BE `Fp` `domain`） | 4 値 `[total_in, total_out, domain, statement_commitment]` | 4 金額と両合計は 128-bit 範囲拘束。`in0+in1 == total_in`、`out0+out1 == total_out`、`total_in == total_out`、`total_in/out >= 2^128` は constraint level で拒否。`domain` は instance 2 に束縛し、`statement_commitment` は承認済み arity-2 Pasta Poseidon chain で `domain,total_in,total_out,in0,in1,out0,out1` を拘束（instance 3） |

補足:

- すべての外部 field 値は **canonical 32-byte big-endian** で、modulus 以上の
  値は `INVALID_FIELD_ELEMENT` (20) として拒否する。u64 witness だけは
  little-endian 8 bytes である。
- `k` はグローバルに `8..=15`、circuit 4 は `9..=15`、circuit 12 は `11..=15`。`k` が範囲外・
  未満・未知回路は `prepare` が拒否する。
- circuit 2 の Poseidon は upstream Pasta Poseidon（`P128Pow5T3`、width 3 / rate 2 /
  capacity 1、`ConstantLength<2>`）であり、既存 BN254 Poseidon1/Poseidon2 とは
  定数・体・digest が異なる。独立ローカル参照 KAT の承認範囲は **arity 2 のみ**で
  あり、第三者 KAT / 監査ではない（[`zakura-poseidon-verification.md`](engineering/zakura-poseidon-verification.md)）。
  note commitment（ID9、`ConstantLength<4>`）と nullifier（ID10、`ConstantLength<3>`）は
  別 circuit statement の experimental profile、外部 PRF も別 experimental profile であり、
  arity 2 の検証はこれらの arity/PRF を承認しない。既存 circuit の意味変更や新しい
  hash API の追加も行わない。
- circuit 4 の `domain_tag`（列 0 の 2 番目）は canonical field として
  decode・shape 検査されるが、**現在の組み込みゲートは in-circuit で拘束して
  いない**。拘束されるのは `total_out` のみである。domain tag を認可境界や
  domain separation として使う場合は、アプリ側の回路で明示的に拘束するまで
  信用してはならない。
- circuit 12 はこの警告と別に、固定 `DOMAIN_TAG = Fp::from_u128(u128::from_be_bytes(*b"RCZP-U128-CONSV1"))`
  と `arity-2` Pasta Poseidon chain（`P(DOMAIN_TAG,domain) -> P(...,total_in) ->
  P(...,total_out) -> P(...,in0) -> P(...,in1) -> P(...,out0) -> P(...,out1)`）を
  用いて domain と全 statement 値を in-circuit で束縛する。`statement_commitment` は
  呼び出し側が期待 public instance として独立に渡す。
  **注意:** この commitment は決定的（乱数 blinding なし）であり、低 entropy な金額の
  秘匿を単独では保証しない。金額を隠す用途では consumer 側の別設計・独立レビューが必要である。
  arity 2 Poseidon の独立ローカル KAT 範囲はこの chain にも対応する arity 2 に限られ、
  note/nullifier の `ConstantLength<4>` / `<3>` や外部 PRF を承認するものではない。
- 組み込み回路は `SimpleFloorPlanner` と `without_witnesses()` を使い、
  witness の値で layout を変えない。
- circuit id の追加は Rust ソース変更とレビューを要する。入力バイト列から
  回路コードをロードする経路は存在しない。

## Nim API

```nim
import rustcrypto/algorithm/zakura
```

`Zakura` は marker type であり、公開 API はすべて `Zakura.xxx(...)` の
type-first 形式である。raw pointer と長さは公開しない。

### 型

| 型 | 内容 |
|---|---|
| `ZakuraCircuit` | `zcCubic`(1) / `zcPoseidonPreimage`(2) / `zcRangeU64`(3) / `zcValueConservation`(4) / `zcMerkleMembership`(5) / `zcRangeU128`(6) / `zcConditionalSelect`(7) / `zcEqualityNonzero`(8) / `zcNoteCommitment`(9) / `zcNullifier`(10) / `zcArbitraryDepthMerkle`(11) / `zcU128Conservation`(12) |
| `ZakuraPreparedKeys` | プロセス内 handle（`handle: uint64`）。明示的に `release` する |
| `ZakuraProof` | canonical `RCZKURPF` envelope（`bytes: seq[byte]`） |
| `ZakuraInstances` | canonical `RCZKURIN` envelope（`bytes: seq[byte]`） |
| `ZakuraDigest` | `distinct array[32, byte]`。`$` は hex、`toBytes` で取り出す |
| `ZakuraProfileInfo` | profile / codec / `k` 範囲 / 最大長 / capability bitmask |
| `ZakuraCircuitInfo` | circuit id / version / `k` 範囲 / witness 長 / instance 形状 |
| `ZakuraError` | `CatchableError`。`code: cint` に status を保持 |

### cubic

```nim
let keys = Zakura.prepare(zcCubic, 8)          # circuitVersion = 0 -> profile version 1
try:
  # x は canonical 32-byte big-endian Fp。アプリ側で用意する。
  let witness = Zakura.fieldWitness(x)
  let out = Zakura.cubicOutput(witness)
  let instances = Zakura.encodeInstances(zcCubic, 8, [out])
  let proof = Zakura.prove(keys, witness, instances)
  doAssert Zakura.verify(keys, proof, instances)
  doAssert Zakura.verifyPinned(keys, keys.vkDigest(), proof, instances)
finally:
  keys.release()
```

### Poseidon preimage

```nim
let keys = Zakura.prepare(zcPoseidonPreimage, 8)
try:
  let witness = Zakura.preimageWitness(a, b)             # 64 bytes
  let digest = Zakura.poseidonPreimageDigest([a, b])
  let instances = Zakura.encodeInstances(zcPoseidonPreimage, 8, [digest])
  let proof = Zakura.prove(keys, witness, instances)
  doAssert Zakura.verify(keys, proof, instances)
finally:
  keys.release()
```

### u64 range / amount

```nim
let keys = Zakura.prepare(zcRangeU64, 8)
try:
  let amount = 1_234_567_890'u64
  let witness = Zakura.u64Witness(amount)                # 8 bytes LE
  let instances = Zakura.encodeInstances(zcRangeU64, 8, [Zakura.u64ToField(amount)])
  let proof = Zakura.prove(keys, witness, instances)
  doAssert Zakura.verify(keys, proof, instances)
finally:
  keys.release()
```

### u128 range / amount

```nim
let keys = Zakura.prepare(zcRangeU128, 9)
try:
  # value = low + (high << 64)
  let witness = Zakura.u128Witness(low, high)       # 16 bytes LE
  let instances = Zakura.encodeInstances(zcRangeU128, 9, [Zakura.u128ToField(low, high)])
  let proof = Zakura.prove(keys, witness, instances)
  doAssert Zakura.verify(keys, proof, instances)
finally:
  keys.release()
```

### 2-in / 2-out value conservation

```nim
let keys = Zakura.prepare(zcValueConservation, 9)
try:
  let in0 = Zakura.u64Witness(10)
  let in1 = Zakura.u64Witness(20)
  let out0 = Zakura.u64Witness(5)
  let out1 = Zakura.u64Witness(25)
  let witness = in0 & in1 & out0 & out1                    # 32 bytes
  let domainTag: array[32, byte] = [...]                   # canonical Fp
  let instances = Zakura.encodeInstances(
    zcValueConservation, 9,
    [Zakura.u64ToField(30'u64), domainTag],
  )
  let proof = Zakura.prove(keys, witness, instances)
  doAssert Zakura.verify(keys, proof, instances)
finally:
  keys.release()
```

### depth-32 Merkle membership

```nim
let keys = Zakura.prepare(zcMerkleMembership, 11)
try:
  var siblings: array[32, array[32, byte]]  # canonical Fp の sibling
  var directions: array[32, byte]            # 0 = current is left, 1 = right
  # leaf / siblings / directions はアプリが用意する。
  let root = Zakura.merkleRoot(leaf, siblings, directions)
  let witness = Zakura.merkleWitness(leaf, siblings, directions)  # 1056 bytes
  let instances = Zakura.encodeInstances(zcMerkleMembership, 11, [root])
  let proof = Zakura.prove(keys, witness, instances)
  doAssert Zakura.verify(keys, proof, instances)
finally:
  keys.release()
```

### gadget circuits（conditional / equality / note / nullifier / arbitrary Merkle）

```nim
# conditional select: out = bit ? b : a
let csKeys = Zakura.prepare(zcConditionalSelect, 8)
let csWitness = Zakura.conditionalSelectWitness(a32, b32, 1)
let csInstances = Zakura.encodeInstances(zcConditionalSelect, 8, [b32])
discard Zakura.verify(csKeys, Zakura.prove(csKeys, csWitness, csInstances), csInstances)

# note commitment + nullifier
let domain = Zakura.u64ToField(0x5a4b)
let commitment = Zakura.noteCommitment(domain, amount, owner32, randomness32)
let noteWitness = Zakura.noteCommitmentWitness(amount, owner32, randomness32)
let noteInstances = Zakura.encodeInstances(
  zcNoteCommitment, 8, [owner32, domain, commitment])
let nullifierValue = Zakura.nullifier(domain, commitment, ownerSecret32)
let nullifierWitness = Zakura.nullifierWitness(commitment, ownerSecret32)
let nullifierInstances = Zakura.encodeInstances(
  zcNullifier, 8, [domain, nullifierValue])

# arbitrary depth (1..=32) Merkle; unused levels are zero-padded
let root = Zakura.arbitraryMerkleRoot(leaf32, siblings, directions, uint32(depth))
let merkleWitness = Zakura.arbitraryMerkleWitness(byte(depth), leaf32, siblings, directions)
let merkleInstances = Zakura.encodeInstances(
  zcArbitraryDepthMerkle, 11, [root, Zakura.u64ToField(uint64(depth))])
```

`zcEqualityNonzero` の公開 instance は `[is_equal, is_nonzero]` で、witness の
`inv` は `a` の逆元（`a == 0` なら 0）です。`inv` はアプリ側で用意し、回路は
field inversion を行いません。

### 主要 proc

| proc | 返り値 | 説明 |
|---|---|---|
| `Zakura.profileInfo()` | `ZakuraProfileInfo` | profile / codec / `k` / 最大長 / capabilities |
| `Zakura.circuitInfo(circuit)` | `ZakuraCircuitInfo` | circuit の shape |
| `Zakura.prepare(circuit, k, circuitVersion = 0)` | `ZakuraPreparedKeys` | 決定的 keygen。`0` は profile version |
| `keys.release()` | `void` | handle を破棄。二重 release は raise |
| `keys.vkDigest()` / `keys.paramsDigest()` / `keys.pkDigest()` | `ZakuraDigest` | 承認済み binding / params pin 用 digest（下記） |
| `Zakura.paramsDigest(k)` | `ZakuraDigest` | 決定的 params digest（params を生成し得る） |
| `Zakura.paramsArtifact(k)` / `validateParamsArtifact(artifact)` / `loadParamsArtifact(artifact, expected)` | `seq[byte]` / `ZakuraDigest` / `void` | strict `RCZKURPS` artifact 生成・canonical pinned validate・pinned load |
| `Zakura.encodeInstances(circuit, k, values, circuitVersion = 0)` | `ZakuraInstances` | canonical instances |
| `Zakura.prove(keys, witness, instances)` | `ZakuraProof` | proof 生成。witness は秘密 |
| `Zakura.verify(keys, proof, instances)` | `bool` | handle の VK を信頼する低レベル検証 |
| `Zakura.verifyPinned(keys, approvedVkDigest, proof, instances)` | `bool` | digest 一致後の検証（推奨） |
| `Zakura.validateVkPinned(keys, approvedVkDigest)` | `void` | digest 一致のみ確認 |
| `Zakura.validateProof(proof)` / `validateInstances(instances)` | `void` | envelope 構造のみ確認 |
| `Zakura.cubicOutput(x)` / `poseidonPreimageDigest([a, b])` | `array[32, byte]` | 文生成用 helper |
| `Zakura.merkleRoot(leaf, siblings, directions)` | `array[32, byte]` | depth-32 Poseidon Merkle root |
| `Zakura.merkleWitness(leaf, siblings, directions)` | `seq[byte]` | Merkle membership witness 組み立て |
| `Zakura.conditionalSelectWitness(a,b,bit)` / `equalityNonzeroWitness(a,b,inv)` | `array[96, byte]` | gadget witness 組み立て |
| `Zakura.noteCommitment(domain,amount,owner,randomness)` / `noteCommitmentWitness(...)` | `array[32]/array[72, byte]` | note commitment と witness |
| `Zakura.nullifier(domain,commitment,ownerSecret)` / `nullifierWitness(...)` | `array[32]/array[64, byte]` | domain-separated nullifier |
| `Zakura.arbitraryMerkleRoot(...)` / `arbitraryMerkleWitness(depth,...)` | `array[32]/seq[byte]` | depth 1..=32 Merkle（zero padding） |
| `Zakura.u128ConservationWitness(...)` / `u128ConservationCommitment(...)` / `u128ConservationDomainTag()` | `seq[byte]` / `array[32, byte]` / `array[32, byte]` | circuit 12 の 96B witness、7-step arity-2 Poseidon commitment、固定 domain tag |
| `keys.prepareZeroChecks()` | `bool` | upstream prepared zero-check cache を arm（性能 probe。orbits off/decline は false） |
| `Zakura.u64ToField(value)` / `fieldToU64(value)` | `array[32, byte]` / `uint64` | 公開値の変換 |
| `Zakura.u64Witness(value)` / `u128Witness(low, high)` / `fieldWitness(x)` / `preimageWitness(a, b)` | `array[8/16/32/64, byte]` | witness 組み立て helper |
| `Zakura.fieldLen()` / `digestLen()` | `uint32` | 32 / 32 |

`verify` は「構造は正しいが proof が不正」の場合だけ `false` を返し、
malformed envelope・未知回路・handle 不正などは `ZakuraError` を raise する。
`verifyPinned` も同様だが、digest 不一致は `RustCryptoErrInvalidVerifyingKey`
(23) として raise する。

`prove` は witness を Rust 境界へコピーし、Rust 側のコピーを `zeroize` する。
Nim の `seq`/`array` は呼び出し側の責任であり、自動では消去されない。

> **sizing:** `prove` の sizing 呼び出し（`proof_out == NULL`）は、証明を
> 生成せずに固定上限 `MAX_PROOF_LEN`（1 MiB）だけを返す。実 proof は
> 上限容量を確保した 1 回の呼び出しで生成し、`*proof_len` に実際の長さを
> 書き戻す。秘密 witness を保持する prover キャッシュは作らない。

### 外部回路（compile-time adapter）

外部アプリは Rust crate 内で `Circuit<Fp>` を実装し、`external::ApprovedCircuit`
で profile と witness decoder を固定できます。Nim/JS から回路コードを動的ロード
することはありません。

```rust
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, ExternalCircuitProfile, prepare_external, prove_external,
};

#[derive(Default)]
struct MyCircuit { /* ... */ }

impl ApprovedCircuit for MyCircuit {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        0x1_0000, 1, "my-circuit", 8, 15, &[1], 32, [0u8; 32]);
    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> { /* strict decode */ }
}

let handle = prepare_external::<MyCircuit>(8)?;
let proof = prove_external::<MyCircuit>(handle, witness, instances)?;
// verification uses registry::verify / verify_pinned with the same handle.
```

`external_circuit_ffi!` はアプリ側 crate で C ABI entry point を生成します。
外部 ID は `0x1_0000` 以上で、built-in ID の shadow は拒否されます。同一 process 内で
同一 id/version に異なる `circuit_digest` または instance shape を登録すると
`VersionMismatch` (32) で拒否され、同一契約の重複登録のみ共有されます。独立 crate 間の
ID 衝突や descriptor provenance の承認は consumer が source/revision/build provenance と
out-of-band pin で保証します（proof/caller の自己申告を承認根拠にしない）。

#### External circuit example（実験的・未監査）

最小の consumer 例は
[`examples/zakura-external-circuit/`](../examples/zakura-external-circuit/README.md)
にあります。`Fp` 上の `y = x^2` を `ApprovedCircuit` で compile-time 登録し、
`prepare_external` / `encode_external_instances` / `prove_external` /
`registry::verify` の往復と負例（公開出力不一致、relation を満たさない
witness、改ざん proof、release 後の stale handle）を公開 API だけで確認します。

```sh
cd examples/zakura-external-circuit
cargo test --locked
```

実験的な consumer example であり、監査済み・本番利用可能という主張はありません。
upstream 4.0.0 に VK/PK の公開 serialization がないため、鍵はプロセス内 handle
のみで、永続 artifact や cross-process の鍵受け渡しは扱いません。PRF は含みません。

#### Halo2 KZG/BN254 からの移行例（#121、experimental・未監査）

[`examples/halo2-kzg-migration`](../examples/halo2-kzg-migration) は、legacy Halo2
KZG/BN254 SHPLONK の single/multi instance statement を Pasta/Vesta IPA の
compile-time `ApprovedCircuit` として再記述する consumer-owned 例です（実測は
[`engineering/halo2-kzg-migration-evidence.md`](engineering/halo2-kzg-migration-evidence.md)）。
Native/WASI の `ci/test_halo2_kzg_migration.sh` で正負・pinned digest・instance shape
改変拒否・両方向 proof 交換・Bare link-only を検証済みです（experimental・未監査）。

| circuit id | version | k | witness | public instance |
|---:|---:|---|---|---|
| `0x2_1001` | 1 | 8..=10 | canonical 32B BE `Fp` `x` | 1 列 `[x]`（既定 42） |
| `0x2_1002` | 2 | 10..=12 | canonical 32B BE `Fp` `s`（既定 1、0..=65280） | 2 列 `[1, 2]` / `[2, 4]`（256 rows、copy + gate `b=2a` + transition `a[r+1]=a[r]+1` r=0..254 + 16-bit boolean+recomposition range） |

独立 C ABI roots は `zakura_halo2_kzg_single_*` / `zakura_halo2_kzg_multi_*` で、
core archive には含まれません。旧 `RCH2P1` / `RCH2V1` / `RCH2I1` / raw SHPLONK とは
非互換の `RCZKURPF` / `RCZKURIN` / `RCZKURPS` を使い、任意の旧 VK bytes は受理しません。
fixture は revision `halo2-kzg-migration-pasta-ipa-fixtures-v2`（現行 `single_v1.*` /
`multi_v2.*`、historical `history/multi_v1.*` は拒否、public-only）。multi v2 の
`vk_digest` は `1f55b797...`、`params_digest` は `a7615f17...`、circuit digest は
`9972b56b...`（single v1 は `aed476d7...` / `d8f7f29d...` 不変）。2026-12-17 実測では
Rust 20 tests / verify-only 14 tests、Native/WASI consumer `--emit` 各 356 / cross 各 354
checks failed 0、verify-only 3 target archives 各 10 roots / prove stubs 2、Nim pinned
360 / fresh 372 checks 各 target failed 0、Bare verify-only Nim final link 1,301,833 B
`61abc6be...` imports 0 / exports 2 / required roots 9（link-only、実行しない）、
local manifest 負例 20 PASS。旧 2026-12-16 v1 の数値（Rust 11 tests、333/331 checks、
Bare 1,265,863 B）は履歴。詳細は
[`engineering/halo2-kzg-migration-evidence.md`](engineering/halo2-kzg-migration-evidence.md) §7
（§6 は旧 v1 履歴）。公式の移行手順・rollback policy（BN254 へ戻さない）は
[`engineering/halo2-kzg-migration-guide.md`](engineering/halo2-kzg-migration-guide.md)、
決定は [ADR-0130](adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) を参照。

#### Two-path Merkle32 / u128 external circuit（実験的・未監査）

同じ example crate の `src/two_path_u128.rs` は、compile-time
`ApprovedCircuit`（`circuit_id = 0x2_0002`、version `1`）として次を単一回路に
まとめた consumer example です。

- 2 本の独立した Merkle32 membership path と共有 public root、
- 秘密 leaf、`2 x 32` siblings、`2 x 32` direction bits、
- 4 つの u128 amount `[in0, in1, out0, out1]`、
- public fee を含む 2-in/2-out value conservation、
- direction の boolean 制約、共通 Poseidon `P128Pow5T3` gadget、
  16-bit limb range、checked add と carry 制約。

公開 instance は 1 列 4 値 `[root, total_in, total_out, fee]`、witness は
2256 bytes（`path0 || path1 || amounts || carries`）です。64 回の Poseidon
permutation が必要なため `k = 14..=15` を使います。

```sh
cd examples/zakura-external-circuit
cargo test --locked --test two_path_u128
```

負例として wrong root、wrong total/fee、u128 overflow/underflow、
non-boolean direction、改ざん proof、release 後 handle を確認します。
**NOT MEASURED**: 性能・監査・本番安全性の主張はありません。

## C ABI

C ヘッダは [`zakura.h`](zakura.h)。C smoke は `bash ci/test_zakura_c_header.sh`
で header 宣言と manifest の zakura symbol を突き合わせ、実際に
prepare→prove→verify→release をリンク実行する。

すべての入口は `catch_unwind` で panic を境界外に出さない。バッファは
caller 所有で、`out_len` に必要長を書き込む 2 回呼び出し規約を使う。

| 関数 | 用途 |
|---|---|
| `rustcrypto_zakura_profile_info(out)` | `ZakuraProfileInfo` を書く |
| `rustcrypto_zakura_circuit_info(circuit, out)` | circuit shape を書く |
| `rustcrypto_zakura_circuit_count()` / `circuit_info_at(index, out)` | 組み込み回路の列挙 |
| `rustcrypto_zakura_prepare(circuit, version, k, &handle)` | keygen。handle を返す |
| `rustcrypto_zakura_release(handle)` | handle 破棄 |
| `rustcrypto_zakura_handle_digest(handle, kind, out, cap, &len)` | kind 0=params / 1=vk / 2=pk |
| `rustcrypto_zakura_params_digest(k, out, cap, &len)` | 決定的 params digest |
| `rustcrypto_zakura_params_artifact(k, out, cap, &len)` | 公開 params artifact（`RCZKURPS`）を生成。caller-owned buffer |
| `rustcrypto_zakura_params_artifact_validate(input, len, out_digest, digest_cap, &digest_len)` | 公開 params artifact を strict 検証し params digest を返す |
| `rustcrypto_zakura_params_artifact_load(input, len, expected_digest, 32)` | 独立に pin した params digest と照合して cache へロード |
| `rustcrypto_zakura_prove(handle, witness, wlen, instances, ilen, out, cap, &len)` | proof 生成 |
| `rustcrypto_zakura_verify(handle, proof, plen, instances, ilen)` | 検証。OK / 8 |
| `rustcrypto_zakura_verify_pinned(handle, digest, 32, proof, plen, instances, ilen)` | digest 一致後の検証 |
| `rustcrypto_zakura_vk_validate_pinned(handle, digest, 32)` | digest 一致のみ |
| `rustcrypto_zakura_proof_validate(proof, len)` | proof envelope 検査 |
| `rustcrypto_zakura_instances_validate(instances, len)` | instances envelope 検査 |
| `rustcrypto_zakura_encode_instances(circuit, version, k, values, vlen, out, cap, &len)` | canonical instances 生成 |
| `rustcrypto_zakura_field_reencode(input, 32, out, 32)` | canonical field の正規化 |
| `rustcrypto_zakura_cubic_output(x, 32, out)` / `poseidon_preimage_digest(input, 64, out)` / `merkle_root(leaf,siblings,directions,out)` / `prepare_zero_checks(handle)` | helper |
| `rustcrypto_zakura_u64_to_field(value, out)` / `field_to_u64(input, 32, &value)` | 変換 |
| `rustcrypto_zakura_field_len()` / `digest_len()` | 32 / 32 |
| `rustcrypto_zakura_verify_bool(...)` | valid=1 / invalid=0 / その他は負の status |
| `rustcrypto_zakura_status_name(status)` | 静的な NUL 終端文字列へのポインタ |

- `ZakuraProfileInfo` / `ZakuraCircuitInfo` は native-endian の `u32` フィールド
  からなる `repr(C)` 構造体である。wire format ではない。
- `status_name` は静的文字列を返し、呼び出し側は free しない。
- 入力長の上限: witness / proof は 1 MiB、instances envelope は
  `4096 * 32 + 64` bytes。超過は `INVALID_LENGTH` (9)。
- `verify_bool` は JS/wasm などの単純な probe 用で、`verify` の status を
  1/0/負値に圧縮する。

## handle の寿命とプロセス内状態

- `prepare` は `u64` の **プロセス内 handle** を返す。wire artifact ではない。
  プロセス外へ保存・転送・再利用してはならない。
- 同時に保持できる handle は最大 **64**。65 個目は
  `RUSTCRYPTO_ERR_RESOURCE_LIMIT` (28)。
- handle `0` は無効。`release` 済み・未知の handle は
  `RUSTCRYPTO_ERR_INVALID_PARAMETER` (15)。
- `release` は明示的に呼ぶ。Nim の GC や `=destroy` に依存しない。
- registry はプロセス全体の `Mutex<HashMap<u64, Arc<PreparedKeys>>>` であり、
  同一 handle を複数 thread から参照しても `Arc` clone で安全に読み出せる。
  handle の所有権はプロセスに属し、thread-local ではない。
- `PreparedKeys` は profile・`k`・`Arc<Params>`・VK・（prover ビルドのみ）PK・
  params/VK/PK digest を保持する。秘密 witness は保持しない。
- `Params` キャッシュはプロセス全体で最大 4 エントリかつ総バイト上限 16 MiB の
  byte-bounded LRU。`k` ごとに `Arc<Params>` を共有し、上限超過時は最も古い
  エントリを evict する。params は公開・決定的再生成可能なので eviction は
  認可判断を変えない。
- `release` 後も、実行中の呼び出しが `Arc` を保持している間は鍵が生存する。
  新しい呼び出しは handle を解決できないため失敗する。
- `PreparedKeys` は built-in / external の `CircuitDescriptor`（origin、id、version、
  `circuit_digest`、shape、実 `k`）を保持する。external descriptor は compile-time
  `C::PROFILE` からのみ設定され、typed/FFI 経路は解決済み `Arc` snapshot に対して共通照合する。
  同一 process の同一 id/version で digest または shape が異なる登録は `VersionMismatch` (32) で拒否、
  built-in shadow は `InvalidParameter` (15)、profile 64 超過は `ResourceLimit` (28)。
- handle は keygen 前に RAII reservation で予約し、live + pending <= 64 を常時保証する。
  同時 keygen/params generation は `MAX_CONCURRENT_KEYGEN = 1` の bounded admission と
  single-flight で制御し、失敗/unwind 時に予約と waiter を解放する。crypto 中に global mutex を保持しない。
  16 MiB は serialized params body bytes の cache 上限であり RSS/PK/VK/Arc の実メモリ上限ではない。
- **T19 weighted resource budget:** process 単位の deterministic weighted budget
  `DEFAULT_RESOURCE_BUDGET_UNITS = 1024` units を追加制限として持つ。
  `k_weight(k) = 1 << (k - 8)`（k=8..=15）で、prepared prover key は 4x
  （VK+PK）、prepared verify-only key は 1x（VK）、transient params work
  （generation / decode / validate / load / serialize）は 1x、in-flight prove は 2x、
  in-flight verify は 1x。checked overflow と budget 超過は `RESOURCE_LIMIT` (28) で
  早期拒否する。handle 上限 64 とは別上限であり、`MAX_HANDLES=64` はそのまま残る。
  permit は keygen 前に取得し、`PreparedKeys` の最後の `Arc` snapshot まで保持、
  release 後は lookup のみ無効化、失敗/unwind/panic は RAII 解放、in-flight
  prove/verify も error/panic で解放する。lock order を固定し crypto 中は budget
  mutex を保持せず、poison は fail closed。この上限は trusted build 定数であり、
  Nim/C ABI/環境変数で変更できない。
- **重要:** budget units は相対的な admission 制御であり、RSS bytes、PK/VK の実
  バイト数、allocator footprint、rayon/OS thread stack、一時 MSM/FFT allocation を
  保証しない。budget 内でも個別処理の一時 allocation が成功するとは限らず、Rust
  allocator abort / OS OOM / guest grow trap は捕捉を主張しない。詳細と before/after
  計測は [`engineering/zakura-resource-admission.md`](engineering/zakura-resource-admission.md)。

### verify-only ビルド

`zakura-verify-only` では:

- `prepare` は VK のみを保持する handle を返す（PK は keygen しない）。
- `prove` は `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE` (27) を返す。
- capability bitmask は通常 build で `PREPARE` (bit 0) / `PROVE` (bit 1) /
  `VERIFY` (bit 2) / `VERIFY_PINNED` (bit 3) / `PARAMS_ARTIFACT` (bit 5) を立て、
  verify-only では `ZAKURA_CAP_PROVE` (bit 1) が落ちる。
- `ZAKURA_CAP_KEY_ARTIFACTS` (bit 4) は永続 VK/PK artifact 非対応を表し常に 0。
  公開 params artifact は `ZAKURA_CAP_PARAMS_ARTIFACT` (bit 5) で表す。
- verify / verifyPinned / digest / introspection は利用できる。
- archive の symbol closure は `ci/test_zakura_verifyonly.sh` と
  `ci/wasm/verify_only_policy.py` がローカル CI で確認する（第三者監査ではない）。
- T16 以降、`tests/wasi/zakura_verifyonly_suite.nim` は全12 built-in の public
  fixture（`tests/fixtures/zakura/verifyonly/`、60 files + manifest、witness/PK なし）を
  9 cases で Native/WASI 共通検証し、external 3 profile は専用 consumer で
  Native/WASI 各 63 checks、Bare は final link / symbol closure のみ（19 roots、
  1,819,567 bytes、実行しない）を検査する。verify-only consumer は `prove` を
  status 27 stub として呼び出し、暗号結果ではなく ABI 互換の拒否のみを確認する。
  prepare が upstream `keygen_vk` の共有 generic helper（`SynthesisBackend` /
  `WitnessCollection` / `AdviceWitness`）や compiler drop-glue 1 symbol を final wasm に
  残す場合があるが、`create_proof` / `keygen_pk` / uppercase `Prover` / PK 生成 /
  secret RNG root ではないことを policy/report と `nm` で確認する。既存 allowlist は
  緩和せず、scoped `prover` 規則と forbidden token を final wasm に適用する。

## wire format

すべての整数は **big-endian**。外部 field は 32-byte big-endian。proof と
instances は 1 つの magic を共有し、circuit ごとに magic を切り替えない。
decoder は magic・version・profile・truncation・trailing bytes・非 canonical
field・列数/値数・長上限をすべて検査する。

共通ヘッダ（20 bytes）:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `version`（= 1） |
| 4 | 4 | `profile`（= 1） |
| 8 | 4 | `circuit_id` |
| 12 | 4 | `circuit_version` |
| 16 | 4 | `k` |

### Proof envelope（`RCZKURPF`）

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | magic `"RCZKURPF"` |
| 8 | 20 | 共通ヘッダ |
| 28 | 4 | `proof_len`（0..=1 MiB） |
| 32 | `proof_len` | upstream transcript の生バイト |

全体長は `32 + proof_len` に一致しなければならない。`proof_len` は
1 MiB 以下。proof bytes 自体は opaque であり、wrapper は内容を解釈しない。
ただし T14 以降、共通 snapshot verifier は upstream transcript の **payload 全 byte を
消費**したことを `CountingReader` で確認する（canonical framing）。エンベロープの
長さと `proof_len` を正しく更新しても内部 transcript 末尾に余剰 byte がある場合は
fail closed とし、`verify` / `verifyPinned` は false（raw FFI は status 8
`VERIFICATION_FAILED`）を返す。`proof_validate` は envelope の構造検査のみで
内部 transcript の暗号学的検証・完全消費は行わないため、このような構造的に正しい
余剰 payload を成功扱いし得る。malformed envelope は従来どおり個別のエラー status で
拒否される。

### Instances envelope（`RCZKURIN`）

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | magic `"RCZKURIN"` |
| 8 | 20 | 共通ヘッダ |
| 28 | 4 | `column_count`（0..=8） |
| 32 | — | 各列: `value_count` u32 + `value_count * 32` bytes |

- 値数合計は 4096 以下。
- 各値は canonical 32-byte BE `Fp`。modulus 以上・余剰バイトは拒否。
- 組み込み回路の正規 shape は上表「公開 instance（列 0）」のとおり
  （例: id 1/2/3/6/7 は 1 値、id 4 は 2 値 `[total_out, domain_tag]`、id 5/11 は
  1/2 値、id 8/9/10/12 は 2/3/2/4 値）。これ以外は `INVALID_PUBLIC_INPUT_COUNT` (24)。
- `column_count == 0` は組み込み profile の shape 検査で拒否される。
- `instances_validate` は回路 handle を受け取らないため、envelope と
  profile shape（circuit id/version/k）を検査する。handle との binding は
  `prove` / `verify` が行う。

### 共通ヘッダの binding

`prove` / `verify` / `verify_pinned` は、proof と instances のヘッダが
handle の `(profile, circuit_id, circuit_version, k)` と完全一致することを
要求する。不一致は `RUSTCRYPTO_ERR_VERSION_MISMATCH` (32)。
`validate_proof` / `validate_instances` は handle を持たないため、
envelope 単体の構造と組み込み profile の整合だけを検査する。

### 公開 params artifact（`RCZKURPS`、本ブランチ実装）

`Params` は trusted SRS ではなく、`k` から決定的に再生成できる公開値である。
cold 費用を下げるため、独立に承認・pin した公開 params artifact を strict に
検証してロードできる。任意の点列や caller 自己申告の params を受理しない。

```text
magic "RCZKURPS" (8)
| format_version u32 BE = 1
| profile u32 BE = 1
| derivation_revision u32 BE = 1
| upstream_encoding_version u32 BE = 1
| k u32 BE
| body_len u32 BE
| sha256(body) [32]
| body (upstream Params::write)
```

- `body_len = 4 + (((1 << k) * 2) + 2) * 32` と完全一致すること。
- strict load は magic / 各 version / profile / `k` 範囲 / `k` / `body_len` /
  body 長の不一致・truncation・trailing bytes・noncanonical encoding・
  `sha256(body)` 不一致をすべて拒否し、部分 params を返さず cache にも入れない。
- pinned load は `params_digest = SHA256("RCZKURPA" || k_be(4) || body)` と照合する。
  承認済み digest は独立した manifest / 配布経路で固定する。
- 正本は pinned upstream `Params::new(k)` と derivation/encoding revision で、`k=8..=15` の
  canonical digest を実装定数と `tests/fixtures/zakura/params_digests.txt` に pin する。
  validate は header/size/hash/expected digest 長を curve decode より前に検査した後、checked
  `Params::read`・canonical 再 serialize・canonical pinned digest 一致を確認する。
  構文的に正しい点列並べ替え等の非生成 artifact は `InvalidCircuitData` (25) で拒否する（TOFU 禁止）。
- cache は `(profile, derivation_revision, encoding_version, k, canonical_digest)` を identity とし、
  返却 `Arc` の digest 一致・同一 slot の別 digest 拒否・失敗 load 非変更・concurrent insert を検証する。
- C ABI: `rustcrypto_zakura_params_artifact` /
  `rustcrypto_zakura_params_artifact_validate` /
  `rustcrypto_zakura_params_artifact_load`。capability は
  `ZAKURA_CAP_PARAMS_ARTIFACT = 1 << 5`。正確な関数シグネチャは
  `docs/zakura.h` と実装を正本とする。
- params cache は count 4 + 16 MiB の bounded LRU。artifact を使わない経路は
  deterministic `Params::new(k)` を基盤とし、不正 artifact を検証済みとして
  受け入れる silent fallback はない。
- **VK/PK は別で blocked**。upstream 4.0.0 に公開 VK/PK serialization がないため
  永続 VK/PK artifact は存在せず、`ZAKURA_CAP_KEY_ARTIFACTS` (bit 4) は 0。

### params / VK / PK digest（wire format ではない）

上流 4.0.0 は `Params::write/read` 以外に公開 VK/PK serialization を持たない。
この変更では鍵 artifact を発明せず、次の framed digest だけを提供する。
params digest は公開 params artifact の pinned load に使える。VK digest は
同一 pinned upstream 4.0.0・同一ビルド/feature/target の fresh process 間では
再現することを cross-process probe で確認するが、canonical wire format ではなく、
永続 VK/PK artifact・バージョン間比較・相互運用には使ってはならない。

```text
params_digest = SHA-256( "RCZKURPA" || k_be(4) || Params::write(k) )
vk_digest     = SHA-256( "RCZKURVK" || header20 || params_digest
                         || Debug(vk.pinned()) )
pk_digest     = SHA-256( "RCZKURPK" || header20 || vk_digest )
```

- `header20` は上記共通ヘッダ（circuit/profile/version/k）である。
- `Debug(vk.pinned())` は upstream の `PinnedVerificationKey` の Debug 表現で
  あり、**安定した wire encoding ではない**。upstream のバージョン変更、
  target/feature、Debug 実装の変更で値が変わり得る。同一 pinned upstream/build/target で
  独立配布した承認済み digest と照合する用途に限定し、永続 artifact として扱わない。
- `pk_digest` は PK バイトの hash ではなく、header と VK digest から導く
  記述子 digest である。PK の同一性保証には使えない。
- params digest には upstream `Params::write` が含む LE の `k` も入る。
  外側の `k_be` と合わせて `k` を二重に bind する。

### 長さ・上限

| 項目 | 上限 |
|---|---|
| `k` | 8..=15（circuit 4 は 9..=15） |
| witness | 1 MiB |
| proof | 1 MiB |
| instance 列数 | 8 |
| instance 値数合計 | 4096 |
| 同時 handle | 64 |
| params キャッシュ | 4 エントリ + 総バイト上限 16 MiB（byte-bounded LRU） |
| params artifact body | `Params::write`、`body_len = 4 + (((1 << k) * 2) + 2) * 32` |

## エラー意味論

`RUSTCRYPTO_OK = 0` 以外はすべてエラー。Zakura の内部エラーは既存の
RustCrypto status に次のように写像される。

| 内部エラー | status | 主な発生条件 |
|---|---:|---|
| `InvalidHandle` | 15 `INVALID_PARAMETER` | handle 0 / release 済み / 未知 handle |
| `UnknownCircuit` | 25 `INVALID_CIRCUIT_DATA` | `1..0x1_0000` の未知 circuit id |
| `UnsupportedCircuit` | 27 `UNSUPPORTED_PROFILE` | `>= 0x1_0000`（raw built-in API。外部回路は compile-time adapter の専用 API を使う） |
| `UnsupportedProfile` | 27 | 未知 profile id / verify-only の `prove` |
| `VersionMismatch` | 32 `VERSION_MISMATCH` | codec version・circuit version・`k`・header binding の不一致 |
| `InvalidLength` | 9 `INVALID_LENGTH` | 32 bytes でない field、8/32/64 bytes でない witness、truncation、digest 長 != 32 |
| `InvalidFieldElement` | 20 `INVALID_FIELD_ELEMENT` | 非 canonical / modulus 以上 / u64 に収まらない `fieldToU64` |
| `InvalidProofFormat` | 22 `INVALID_PROOF_FORMAT` | proof の magic 不一致・trailing bytes |
| `InvalidPublicInputCount` | 24 `INVALID_PUBLIC_INPUT_COUNT` | instances の magic 不一致・列/値数不一致・trailing |
| `ResourceLimit` | 28 `RESOURCE_LIMIT` | 長上限超過、handle 64 個超過 |
| `InvalidParameter` | 15 | `k` 範囲外、digest kind 不正、params 生成失敗 |
| `InvalidCircuitData` | 25 | keygen 失敗 |
| `InvalidWitness` | 26 `INVALID_WITNESS` | witness decode 失敗、proving 失敗、instances の値長不一致 |
| `RandomFailed` | 19 `RANDOM_FAILED` | OS entropy 初期化失敗 |
| `VerifyingKeyMismatch` | 23 `INVALID_VERIFYING_KEY` | pinned VK digest 不一致 |
| `UnsupportedCapability` | 27 | verify-only の `prove`（PK 不在） |
| `InternalError` | -1 `PANIC` | 内部 lock 失敗、panic 捕捉 |

呼び出し側の観測値:

- `verify`: valid -> 0、invalid proof -> 8 `VERIFICATION_FAILED`、
  malformed -> 上表のいずれか。
- `verify_pinned`: digest 不一致 -> 23、invalid proof -> 8、valid -> 0。
- `vk_validate_pinned`: 一致 -> 0、不一致 -> 23。
- digest 長が 32 以外は 9、長さ 32 で NULL ポインタは 3
  `NULL_INPUT_WITH_DATA`。
- 出力 `NULL` は 1 `NULL_OUTPUT`（`*out_len` に必要長を設定）、容量不足は
  2 `OUTPUT_TOO_SHORT`、`out_len` が `NULL` は 1。

`Zakura` の Nim API はこの status を `ZakuraError.code` に保持して raise する。
`verify` / `verifyPinned` の `false` は「proof が不正」だけを意味し、
構造エラーを握りつぶさない。

## verifyPinned の使い方

`verify` は handle が保持する VK を信頼する **低レベル関数** である。
handle はプロセス内で `prepare` が生成したものなので、通常はアプリが
自分で作った鍵である。しかし、承認済み artifact の同一性を別経路で固定
したい場合（設定ファイル、ビルド時 pin、監査済み manifest など）は、
`vkDigest` を独立に配布し、`verifyPinned` で照合する。

```nim
import rustcrypto/algorithm/zakura

# アプリが独立に固定した承認済み digest（32 bytes）。
const ApprovedVkDigest: array[32, byte] = [...]

let keys = Zakura.prepare(zcCubic, 8)
try:
  # まず pin だけを確認する（proof 検証は行わない）。
  Zakura.validateVkPinned(keys, ZakuraDigest(ApprovedVkDigest))

  # digest 一致後に proof を検証する。不一致は 23 を raise。
  if Zakura.verifyPinned(keys, ZakuraDigest(ApprovedVkDigest), proof, instances):
    echo "valid against the approved VK"
finally:
  keys.release()
```

- `verifyPinned` は **digest 照合を最初に行い**、一致した場合だけ instances
   decode と proof 検証へ進む。不一致では proof 検証を実行しない。
- digest 比較は 32 bytes の早期終了なし比較である。
- `vkDigest` は上記のとおり `Debug(vk.pinned())` に依存する framed binding
  であり、canonical wire format ではない。同一 pinned upstream/build/target の
  fresh process 間で再現することは `ci/test_zakura_identity.sh` で確認しているが、
  **永続 VK/PK artifact として保存・バージョン跨ぎで比較してはならない。**
  永続 artifact の pin が必要な場合は、upstream の VK serialization 拡張または
  承認済み local patch を待つ（[既知の制限](#既知の制限と未実装項目)）。
- `verify`（unpinned）は構造検証と証明検証だけを行い、VK がアプリの意図する
  回路かまでは保証しない。承認済み artifact の検証には使わない。

## feature と archive のビルド

`zakura` は `full` に含まれない。既定の archive と既存方式を変えないため、
明示的に追加する。

```bash
# native（prover 込み）
cd /application/rustcrypto-ffi
cargo build --locked --release --lib --features full,zakura

# 公開 zakura bundle を vendor/cache へ取得（標準 bundle には含まれない）
cd /application
nimble fetchRustFfiZakura

# verify-only
cargo build --locked --release --lib --features full,zakura-verify-only

# wasm archive build/split/verify（compile/archive check。現在の S3 は ci/build_wasm.sh）
bash ci/test_zakura_wasm_archive.sh
ZAKURA_WASM_TARGET=wasm32-wasip1 bash ci/test_zakura_wasm_archive.sh

# Historical / superseded（ADR-0126）: 以下は旧 JS/Browser テスト経路であり現在の正規入口ではない
# wasm-bindgen adapter + Node/WASM prove/verify smoke（Browser Worker 実行ではない）
bash ci/test_zakura_web.sh

# single-thread Browser Web Worker smoke（Chromium/Playwright、COOP/COEP なし）
bash ci/test_zakura_browser.sh

# 方式別 archive（ADR-0097 の object provenance 分割）
python3 tools/build_archives.py --target linux-x86_64 --profile release
python3 tools/build_archives.py --target linux-x86_64 --profile release --check-only
```

- `tools/archives.json` に optional ID `zakura` が登録されている。root は
  `src/zakura/{mod,profile,codec,circuits,gadget_circuits,external,registry,ffi}.rs`
  のうち `ffi.rs` の `rustcrypto_zakura_*`。`external.rs` の macro はアプリ側
  crate が生成する。
- archive 名は `librust_crypto_ffi_zakura.a`。`common.a` と manifest は
  ADR-0097 の共通規則に従う。
- `zakura` archive は `rustcrypto_halo2_` / `rustcrypto_groth16_` /
  `rustcrypto_plonk_` / `rustcrypto_plonky2_` / `rustcrypto_plonky3_` /
  `rustcrypto_bn254_` / `rustcrypto_poseidon` / `rustcrypto_bulletproofs_` /
  `rustcrypto_lean_` を forbidden prefix として持つ。逆に `halo2_ipa`
  archive は `rustcrypto_zakura_` を forbidden とする。
- system link flags は `-lm` と `-lpthread`（native）。
- Nim の raw module は `linkRustCryptoArchive("zakura")` を使う。consumer が
  手動 `--passL` を書くことはない。bundle に `zakura` archive がない場合、
  resolver は fail closed する。
- 既存の release tarball 契約で `librust_crypto_ffi_zakura.a` を含む
  tarball/checksum を stage できる（`ci/test_zakura_release_tarball.sh`）。
- 公開 release では標準 bundle と別に
  `rustcrypto-ffi-zakura-v<version>-<target>.tar.gz`（+ `.sha256`）を
  linux-x86_64 / wasm32-unknown-unknown / wasm32-wasip1 向けに発行する。
  `nimble fetchRustFfiZakura` はこの asset を vendor/cache に導入する。
  zakura archive を含まない標準 bundle を「導入済み」と誤認しない。
  zakura bundle は `full,zakura` なので、通常の全アルゴリズム archive も含む。
  標準 bundle に戻す場合は `nimble fetchRustFfi` を再実行する。
- consumer smoke は `bash ci/test_zakura_consumer.sh`。
  C header は [`zakura.h`](zakura.h)、C smoke は
  `bash ci/test_zakura_c_header.sh`。
- Nim で使う場合は umbrella を opt-in する。

```bash
cd /application
nim c -d:rustcryptoZakura your_app.nim
```

### feature unification の注意

- **Native 実行モデル（T17 現行）:** Native target は upstream
  `zakura-halo2-proofs` の `batch,multicore` と `zakura-pasta-curves/multicore` を
  有効化し、`maybe-rayon/threads` → `rayon v1.12.0` の global pool で並列実行する。
  Native default はこの multicore 有効構成を維持する。single-worker control は
  別 process で `RAYON_NUM_THREADS=1` を設定して再現する（観測最大 OS threads は
  1/2/4/default で 2/3/5/9）。strict serial Native build は CLI からは選択できず、
  一時 manifest 検証で compile/実行可能（threads 1）であることを確認したが恒久
  feature/profile にはしない。Cargo.toml/Cargo.lock は変更していない。詳細と
  p50/p95・cross-mode interop は
  [`engineering/zakura-native-execution-modes.md`](engineering/zakura-native-execution-modes.md)。
- **WASI / Bare:** wasm32（wasm32-wasip1 / wasm32-unknown-unknown）では
  `zakura-halo2-proofs` を `batch` のみ（serial/portable、`maybe-rayon` なし、rayon
  なし）でビルドする。WASI は Wasmer 上で serial 実行、Bare は build/link-only で
  実行しない。`full` は `zakura` を含まないため、既定の wasm 配布物は影響を受けない。
  `full,zakura` の wasm32 archive は `ci/test_zakura_wasm_archive.sh` で
  build/split/verify する（zakura archive の symbol 数は manifest を正本とする。
  params artifact 3 関数を含む）。
- `zakura` と `zakura-verify-only` を同時に有効にしない。verify-only は
  `zakura` を含意する。
- `zakura-orbits-experimental` は upstream の Pasta GLV/orbit MSM を選ぶ
  実験 feature。`prepare` は `Params::prepare_zero_checks()` を arm し、
  `keys.prepareZeroChecks()` / `rustcrypto_zakura_prepare_zero_checks` で
  結果を確認できる（capability は k=11/12 で true、k=13/14 で false、orbits off の
  baseline は全 k で false の no-op。T11/T18 の測定で一貫した速度改善がないため
  既定不採用・opt-in 維持）。final-MSM の実 instrumentation、prepared cache の
  再利用測定、reference backend との differential test は未実装で、速度改善は主張しない。
- `zakura-web` は旧 wasm-bindgen adapter / Node/WASM smoke / Browser Web Worker smoke
  の**歴史的（superseded, ADR-0126）**経路であり、現行テスト実行入口ではない。
  旧 `ci/test_zakura_web.sh` / `ci/test_zakura_browser.sh` を正規手順として復帰させない。
- `zakura-udon-experimental` は Udon の field/FFT/MSM PoC 用で、proof engine
  への統合ではない。Native/WASI の PoC 隔離を維持し、既定採用しない。結果は
  [`engineering/zakura-udon-poc.md`](engineering/zakura-udon-poc.md) に記録する。
- Sinsemilla は native hash cost のみ評価済み
  ([`engineering/zakura-sinsemilla-evaluation.md`](engineering/zakura-sinsemilla-evaluation.md))。
  同 statement の Sinsemilla circuit profile は未実装。
- 異なる feature 集合でビルドした archive を同一リンクに混ぜない。

## 検証チェックリスト

`tests/algorithm/test_zakura.nim`（13 cases）が Nim API の roundtrip と負例を、
`ci/test_zakura.sh` が Rust unit・core prover/verify-only integration targets・
external 9 required targets（parser `ci/parse_zakura_external_log.py`）・codec
property・application fixture・archive 分割・Nim 実行・T15 entropy fault gate を
まとめて確認する。`ci/test_zakura_isolation.sh` は minimal zakura-only archive の分離、
`ci/test_zakura_verifyonly.sh` は verify-only archive の prover symbol closure と
全12 fixture suite（9 cases）・Bare final link（19 roots）・external 3 profile
verify-only consumer（Native/WASI 63 checks×2、Bare link-only）を確認する。
ベンチマークは `ci/bench_zakura.sh` / `ci/bench_zakura_native_wasi.sh` 等と
`docs/engineering/zakura-evidence-122.md` §10 に記録する。
以下は実装の性質に対する検証項目の一覧である。T13–T20 の最新の個別実行結果は
[`engineering/zakura-evidence-122.md`](engineering/zakura-evidence-122.md) §10 と
branch rule §27 を参照する。

1. **Rust unit / roundtrip**
   ```bash
   cd /application/rustcrypto-ffi
   cargo test --locked --release --no-default-features --features zakura --lib
   # full との同時 build も確認する場合
   cargo test --locked --features full,zakura --lib zakura
   ```
   全12 built-in（cubic / Poseidon preimage / range-u64 / value-conservation /
   depth-32 Merkle / u128 range / conditional-select / equality-nonzero /
   note-commitment / nullifier / arbitrary-depth Merkle / ID12 u128 conservation）の
   prepare→prove→verify と、改ざん instance / 改ざん proof、T14 内部 transcript
   trailing 拒否を確認する。既存 CI script は前者の command を使う。
2. **verifier-only**
   ```bash
   cargo build --locked --release --lib --features full,zakura-verify-only
   ```
   `rustcrypto_zakura_prove` が 27 を返し、capability から
   `ZAKURA_CAP_PROVE` が落ちることを確認する。
3. **codec 負例**: 各 envelope について
   - magic の 1 byte 変更（proof -> 22、instances -> 24）
   - version / profile の変更（32 / 27）
   - 全 prefix の切り詰め（9）
   - 末尾 1 byte 追加（proof -> 22、instances -> 24）
   - `proof_len` / `column_count` / `value_count` の 0、上限、`u32::MAX`
   - 非 canonical `Fp`（modulus、modulus-1、`0xff`×32）
   - NULL + 非ゼロ長（3）、NULL + 長さ 0、有効ポインタ + 長さ 0
4. **binding**: 異なる circuit id / circuit version / `k` の header を
   handle に渡すと 32。未登録 ID は 25、`>= 0x1_0000` は 27。
5. **handle**: 二重 release、release 後の verify、handle 0、65 個目の
   prepare（28）、`handle_digest` の kind 不正（15）。
6. **pin**: 正しい `vkDigest` で `verifyPinned` が通り、1 bit 変更した
   digest が 23 で拒否されること。digest 長 0 / 31 / 33 が 9。
7. **archive 閉包**: `librust_crypto_ffi_zakura.a` の `nm` で
   `rustcrypto_zakura_*` root の所有を確認し、forbidden prefix が混入して
   いないこと、未解決の `rustcrypto_zakura_*` がないことを確認する。
   verify-only では prover 経路のシンボル/依存が最終成果物に残らないことを
   `ci/test_zakura_verifyonly.sh`（manifest roots + defined prover symbol 不在）と
   `ci/wasm/verify_only_policy.py` がローカル CI で確認する。これはローカル
   policy / symbol 検査であり、第三者監査や全依存に対する完全性の証明ではない。
- **公開 params artifact**: `RCZKURPS` の strict load が
   magic/version/profile/derivation/encoding version/`k`/`body_len`/hash 不一致、
   truncation、trailing bytes、noncanonical encoding を拒否し、pinned load が
   `params_digest = SHA256("RCZKURPA" || k_be(4) || body)` と照合すること。
   C ABI は `rustcrypto_zakura_params_artifact` /
   `rustcrypto_zakura_params_artifact_validate` /
   `rustcrypto_zakura_params_artifact_load`、capability bit は
   `1 << 5`（`ZAKURA_CAP_PARAMS_ARTIFACT`）、cache は count 4 + 16 MiB LRU。
   実行結果は evidence report を参照。
8. **Nim**: `-d:rustcryptoZakura` で import し、`prepare` / `prove` /
   `verifyPinned` / `release` が FFI 経由で動作すること。digest 不一致・
   malformed envelope が `ZakuraError` になること。
   ```bash
   bash ci/test_zakura.sh
   ```
   `tests/algorithm/test_zakura.nim` は profile shape、全12 回路の roundtrip、
   tampered proof / wrong instance の `false`、T14 内部 transcript trailing の
   拒否、pinned digest 不一致の raise、release 後 handle の raise、`k=7` の拒否を
   確認する（13 cases）。verify-only は `tests/wasi/zakura_verifyonly_suite.nim`
   9 cases を Native/WASI 共通で実行する。
9. **WASM**: `bash ci/test_zakura_wasm_archive.sh` で unknown-unknown / wasip1
   の archive を build/split/verify（symbol 数は manifest を正本とする。params artifact
   3 関数を含む）。これは旧記録の build/split
   検証であり、現在の標準入口は Bare Wasm が `ci/build_wasm.sh`（build/link 検証
   のみ）、WASI は `ci/test_wasi.sh` である。以下は **historical / superseded
   （ADR-0126）**: 旧 `bash ci/test_zakura_web.sh` は wasm-bindgen adapter を Node で
   実行し、cubic の prepare/prove/verify/pinned verify と tamper 負例を確認した。
   旧 `bash ci/test_zakura_browser.sh` は Playwright/Chromium の **single-thread
   module Web Worker** で同じ roundtrip と負例を確認した（COOP/COEP なし、
   SharedArrayBuffer なし）。これらは現在のテスト実行経路・継続保証ではなく、
   **MT Worker / threads / ICP でもない。**
10. **分離**: `bash ci/test_zakura_isolation.sh` で minimal,zakura bundle が
    zakura/common のみを含み、BN254/Halo2/Groth16/Plonk/Plonky2 archive と
   foreign C ABI symbol を含まないことを確認する。

## 既知の制限と未実装項目

### 鍵 artifact と永続化（重要）

- upstream 4.0.0 は公開 `VerifyingKey` / `ProvingKey` の serialization を
  持たない（`Params::write/read` のみ）。このため本変更は canonical VK/PK
  artifact を実装していない。
- 鍵は **プロセス内の bounded handle** である。canonical VK/PK の
  load/prepare、cold-start 配布、プロセスをまたぐ cache eviction は未実装。
- `vkDigest` は upstream `vk.pinned()` の Debug 表現・params digest・profile
  header から導く framed binding であり、同一 pinned upstream/build/target の
  fresh process 間で再現することを cross-process probe で確認している。
  ただし canonical wire format ではないため、永続 VK/PK artifact や
  バージョン間比較には使えない。
- 永続鍵 artifact は、upstream の serialization 拡張または承認済み local
  patch が入るまで **blocked**。実装済みと主張しない。

### Phase 3–6（branch rule）の未実装（ADR-0105 時点の履歴）

以下は ADR-0105 時点の履歴記述であり、現行の T01–T20 実装・検証状況は本節末尾の
「T13–T20 追加実装の現行仕様」、[`engineering/zakura-evidence-122.md`](engineering/zakura-evidence-122.md)
§10、および branch rule §27 を正本とする。

- 公開 params artifact（`RCZKURPS`）の strict load / pin と count 4 + 16 MiB
  LRU cache は本ブランチで実装済み（Rust / C ABI。実行結果は evidence を参照）。
  永続 VK/PK artifact、canonical VK/PK key identity、bounded VK/PK cache、
  final-MSM instrumentation は未実装・blocked（upstream に VK/PK serialization が
  ない）。`orbits` feature と `prepare_zero_checks` probe は実装済み。
- Udon/Bento proof-engine adapter、Bento artifact、Sensei 比較、decoded
  PK/workspace cache、Browser MT（Phase 4）。Udon native PoC と Browser ST
  Worker は実装済み。
- Sinsemilla circuit profile、MT Browser Worker、ICP verify-only canister、
  bindings/header、完全な release workflow（Phase 5）。Node/WASM と ST
  Browser smoke、release tarball は実装済み。
- 同一条件の 4 軸ベンチマーク、cold/upgrade・実 browser/ICP 計測、fuzz、
  独立 security review（Phase 6）。cold/warm/`k` 交互・in-process cache・
  不正 proof の簡易 matrix は
  [`engineering/zakura-benchmark-matrix.md`](engineering/zakura-benchmark-matrix.md)
  に記録済み。

### その他の制限

- `zakura-verify-only` の archive symbol closure は
  `ci/test_zakura_verifyonly.sh` と `ci/wasm/verify_only_policy.py` がローカル
  CI で確認する。これはローカル policy / symbol 検査であり、第三者による
  バイナリ監査・外部監査ではない。T16 の full 12 fixture suite、external
  verify-only consumer、Bare 19-root link-only 検証を含む詳細は
  [`engineering/zakura-verifyonly-coverage-122.md`](engineering/zakura-verifyonly-coverage-122.md)。
- 外部回路 adapter は Rust の compile-time `external::ApprovedCircuit` +
  `external_circuit_ffi!` として実装済み。Nim/JS からの外部回路の実行時登録はない
  （`>= 0x1_0000` の raw `rustcrypto_zakura_prepare` は引き続き 27）。
- circuit 4 の `domain_tag` は in-circuit 拘束されていない。circuit 12 の
  deterministic commitment は低 entropy 金額の秘匿を単独保証しない。
- Nim `prove` は sizing 呼び出しで prover を実行しない（固定上限
  `MAX_PROOF_LEN` を返す）。実 proof は 1 回だけ生成する。
- Native/WASI の正式計測は全 12 built-in + external 3 profile を
  [`engineering/zakura-benchmark-122-expanded.md`](engineering/zakura-benchmark-122-expanded.md)
  と [`engineering/zakura-memory-lifecycle-measurement.md`](engineering/zakura-memory-lifecycle-measurement.md)
  に記録済み。external k=14 は 5s warm p95 参考目標を超過し、性能保証・production SLO ではない。
  lookup gadget は同一 k で proof が大きく遅いため opt-in prototype のみ（既定は boolean decomposition）、
  orbits は既定不採用、Udon/Bento は PoC 隔離のまま、Native 既定は upstream multicore（single-thread
  control は `RAYON_NUM_THREADS=1`）である。Pasta Poseidon は independent local reference
  KAT を arity 2 のみに追加したが第三者 KAT / 監査ではない（note/nullifier の
  `ConstantLength<4>` / `<3>` と外部 PRF は別 profile/experimental）。
- セキュリティ監査は未実施。実資産用途は禁止。
- BN254 との互換はない。Zcash ノード/ウォレット/コンセンサス移植ではない。

### T13–T20 追加実装の現行仕様（2026-12-16）

- **T13 runner/parser:** `ci/test_zakura.sh` は core prover 5 targets
  （`zakura_application` / `zakura_codec_props` / `zakura_ffi_hardening` /
  `zakura_poseidon_kat` / `zakura_range_lookup`）と verify-only 2 targets
  （`zakura_codec_props` / `zakura_ffi_hardening`）を実行し、external は
  `ci/parse_zakura_external_log.py`（suites `external` / `core-prover` /
  `core-verify-only`）が `descriptor_binding` を含む 9 required targets を検査する。
  missing/0 tests/failed/filtered/unexpected ignore/非0 exit は fail closed。
  parser 回帰 21 tests、consolidation 13 tests。
- **T14 transcript canonicality:** 共通 snapshot verifier は `CountingReader` で
  transcript payload を完全消費する。内部に trailing byte を持つが `proof_len` を
  正しく更新した envelope は `proof_validate` の構造検査を通っても
  `verify` / `verifyPinned` は false（FFI status 8 `VERIFICATION_FAILED`）で拒否される。
  malformed envelope のエラー status と既存 proof wire は不変。
- **T15 entropy fail-closed:** `ci/test_zakura_entropy_fault.sh` が Native と
  wasm32-wasip1（Wasmer）で 3 entropy failure tests と verify-only 3 tests を実実行し、
  entropy 失敗は `RANDOM_FAILED` (19)、proof 非生成、固定 seed/時刻 fallback なし、
  verify-only は entropy 不要で `prove` は `UNSUPPORTED_PROFILE` (27) を確認する。
  3 target の製品 / verify-only archive に test-only hook symbol が含まれないことも
  nm/llvm-nm で検査する。注入は cfg(test) seed 取得 seam の失敗であり、production
  FFI/環境変数 backdoor ではない。
- **T16 verify-only / Bare coverage:** 全12 built-in fixture（60 public files +
  manifest、witness/PK なし）を `tests/fixtures/zakura/verifyonly/` に固定し、
  Native/WASI 9 cases、external 3 profile verify-only consumer 63 checks×2 target、
  Bare built-in probe 19 roots / 1,819,567 bytes の final link を検証する。
  `ci/generate_zakura_verifyonly_fixtures.sh` / `ci/validate_zakura_verifyonly_fixtures.py` /
  `ci/test_zakura_external_verifyonly.sh` を追加。Bare/external Bare は link-only で
  実行 PASS ではない。
- **T17 Native thread modes:** Native default は upstream multicore / rayon global
  pool を維持（観測 threads 2/3/5/9 for 1/2/4/default）。single-worker control は
  `RAYON_NUM_THREADS=1`。strict serial は CLI 選択不可で一時検証のみ。WASI は serial、
  Bare は build/link-only。cross-mode proof interop は 1↔default 両方向で確認済み。
- **T18 heavy k=14 opt-in profile:** `0x2_0002` / `0x2_0003` は k=14 の重い opt-in
  external profile として維持し、[`ADR-0129`](adr/ADR-0129-zakura-highload-optin-profile.md)
  に採否と 5s 超過理由を記録。T18 phase/profiling（gates 16/17、constraints 41/42、
  `max_rows` 2,624/2,706、MockProver min feasible k=12 だが既存 `min_k=14` 契約は不変）、
  Native default multicore formal candidate prove p50/p95
  `0x2_0002` 1,396/1,849 ms・`0x2_0003` 1,556/1,784 ms（T08 1-worker baseline
  7,122/7,713 ms・7,767/8,474 ms）を記録。5s warm p95 は参考値で SLO ではなく、
  WASI/single-worker では超過する。orbits k>=13 decline、既定不採用。
- **T19 weighted budget:** `DEFAULT_RESOURCE_BUDGET_UNITS = 1024` units
  （prepared prover 4x / verify-only 1x、transient params 1x、prove 2x / verify 1x、
  `k_weight=1<<(k-8)`）、超過は status 28。64 handles は別上限。RSS 保証ではなく
  OOM/allocator abort を捕捉しない。before/after 計測は
  [`engineering/zakura-resource-admission.md`](engineering/zakura-resource-admission.md)。

## セキュリティノート

- **未監査。** upstream 3 crate と wrapper のいずれも本プロジェクトの監査を
  受けていない。proof の検証成功はアプリケーションの安全性を意味しない。
- VK は handle が保持する信頼入力である。構造検証（magic・circuit id・
  header binding）は認可境界ではない。承認済み VK の同一性が必要な場合は
  `verifyPinned` と独立配布した digest を使う。`vkDigest` は同一 pinned
  upstream 4.0.0・同一ビルド/feature/target の fresh process 間で再現することを
  cross-process probe で確認しているが、canonical VK wire ではなく永続 VK/PK
  artifact の pin には使えない。
- handle はプロセス内に閉じる。別プロセスの handle 値を再利用してはならない。
  `vkDigest` を process 間で使う場合は独立承認と同一 upstream/build/target の
  provenance を伴い、永続 VK/PK artifact として保存しない。
- prover は `SysRng` から `StdRng` を seed する。固定 seed・時刻・
  `Math.random` への fallback はない。entropy 失敗は 19 で fail closed。
  T15 で Native と wasm32-wasip1 の両方の実 prover RNG 失敗経路（cfg(test) seed 取得
  seam）と verify-only の entropy 非要求・prove 27 を実行検証済み。
- T14 の transcript 完全消費により、`proof_validate` が構造上受理し得る内部 trailing
  payload も `verify` / `verifyPinned` は false、raw FFI は status 8 で拒否する。
- T19 の weighted budget（既定 1024 units、超過 status 28）は admission 制御であり、
  RSS/PK/VK/allocator の実メモリ上限を保証しない。64 handles 上限と params cache
  4 entries / 16 MiB serialized-body cap は別上限である。
- Rust 側は witness のコピーを `Zeroizing` ベースの RAII で保持し、成功・decode/proof error・
  panic unwind の drop で `zeroize` する。Nim / JS / OS のコピー、decode 後回路/upstream 内部、
  allocator abort、GC、crash dump までの消去は保証しない。秘密 witness は最小寿命で扱い、
  必要なら呼び出し側でも消去する。entropy は共通 `SysRng -> StdRng` 経路で、失敗は 19 で fail closed。
- upstream の field/curve/MSM/FFT は variable-time を含み得る。prover の
  witness/blinding に対する side-channel 耐性は保証しない。観測者モデルは
  アプリ側で定義する。
- `Params` は `k` から決定的に再生成できる公開値であり、trusted SRS では
  ない。公開 params artifact（`RCZKURPS`）も独立に pin した manifest / digest と
  照合して strict load する。cache はプロセス heap のみで、upgrade/終了で失われる。
- `domain_tag`（circuit 4）は canonical field として decode・shape 検査されるが
  in-circuit では拘束されていない。認可境界や domain separation に使う前に
  アプリ側の回路で束縛する。
- `fieldToU64` は利便性のための変換であり、値が u64 に収まることだけを
  検査する。回路の u64 range 制約の代用にはならない。
- `zakura` と `halo2-ipa`（BN254）の proof・鍵・field・wire を混在させない。
  magic と profile id が異なるため、誤って混ぜた場合は decode で拒否される。

## 再現コマンド

```bash
# Rust unit / integration
cd /application/rustcrypto-ffi
cargo test --locked --release --no-default-features --features zakura --lib
cargo test --locked --features full,zakura --lib zakura

# native build
cargo build --locked --release --lib --features full,zakura

# verify-only build
cargo build --locked --release --lib --features full,zakura-verify-only

# archive split / validation
python3 tools/build_archives.py --target linux-x86_64 --profile release
python3 tools/build_archives.py --target linux-x86_64 --profile release --check-only

# symbol inspection（例）
nm -g --defined-only dist/linux-x86_64/release/librust_crypto_ffi_zakura.a \
  | grep 'rustcrypto_zakura_'

# archive split + Nim integration tests（native）
cd /application
bash ci/test_zakura.sh

# cross-process identity probe（emit / verify）
cd /application/rustcrypto-ffi
cargo run --locked --release --no-default-features --features zakura \
  --example zakura_identity_probe -- emit /tmp/zakura-id
cargo run --locked --release --no-default-features --features zakura \
  --example zakura_identity_probe -- verify /tmp/zakura-id

# Native + Wasmer WASI 性能計測（runs>=20 / warmup>=2）
cd /application
bash ci/bench_zakura_native_wasi.sh
bash ci/bench_zakura_external_native_wasi.sh
bash ci/bench_zakura.sh

# 追加の契約 / 分離 / verify-only / consumer / interop
cd /application
bash ci/test_zakura_isolation.sh
bash ci/test_zakura_verifyonly.sh
bash ci/test_zakura_c_header.sh
bash ci/test_zakura_consumer.sh
bash ci/test_zakura_release_tarball.sh
bash ci/test_proof_interop.sh --profile zakura
bash ci/test_zakura_external_nim.sh
bash ci/test_zakura_external_verifyonly.sh
bash ci/test_zakura_verifyonly_wasm.sh
bash ci/test_zakura_entropy_fault.sh
python3 ci/validate_zakura_verifyonly_fixtures.py tests/fixtures/zakura/verifyonly
python3 ci/test_parse_zakura_external_log.py
python3 ci/test_ci_consolidation.py
bash ci/test_wasi_profiles.sh
bash ci/build_bare_wasm_profiles.sh

# T17 / T18 / T19 の設計・計測証跡（正式比較は runs>=20 / warmup>=2）
bash ci/bench_zakura_execution_modes.sh
bash ci/bench_zakura_highload_profiling.sh

# 外部回路 example
cd examples/zakura-external-circuit
cargo test --locked

# Nim consumer（bundle に zakura archive が必要）
cd /application
nim c -d:rustcryptoZakura your_app.nim
```

関連ドキュメント:

- [`adr/ADR-0127-zakura-pasta-migration.md`](adr/ADR-0127-zakura-pasta-migration.md) —
  #122 の Pasta 共通 Plonkish/IPA 移行決定・params artifact schema・VK digest 限界
- [`adr/ADR-0128-zakura-hardening-and-u128-conservation.md`](adr/ADR-0128-zakura-hardening-and-u128-conservation.md) —
  T01–T12 追加実装（descriptor binding、params canonical pin、handle 予約/admission、
  witness RAII、circuit 12、interop、codec hardening、lookup/orbits/Udon/Bento 評価、Poseidon 検証）
  と T13–T20 追補（runner/parser、transcript 完全消費、WASI entropy 実行検証、verify-only/Bare
  coverage、Native thread modes、k=14 heavy profile、weighted budget、文書整合）
- [`adr/ADR-0129-zakura-highload-optin-profile.md`](adr/ADR-0129-zakura-highload-optin-profile.md) —
  k=14 external 2 profile の重い opt-in 位置付け・T18 profiling 採否・5s 超過理由
- [`engineering/zakura-resource-admission.md`](engineering/zakura-resource-admission.md) —
  T19 weighted budget 1024 units・admission・before/after lifecycle 計測
- [`engineering/zakura-verifyonly-coverage-122.md`](engineering/zakura-verifyonly-coverage-122.md) —
  T16 全12 verify-only fixture・external 3 profile verify-only・Bare 19 roots
- [`engineering/zakura-native-execution-modes.md`](engineering/zakura-native-execution-modes.md) /
  [`engineering/zakura-profiling-optimization-122.md`](engineering/zakura-profiling-optimization-122.md) —
  T17 Native multicore/control 設計・実測、T18 高負荷 profiling と採否
- [`engineering/zakura-codec-hardening.md`](engineering/zakura-codec-hardening.md)、
  [`engineering/zakura-poseidon-verification.md`](engineering/zakura-poseidon-verification.md)、
  [`engineering/zakura-range-lookup-evaluation.md`](engineering/zakura-range-lookup-evaluation.md)、
  [`engineering/zakura-optimization-evaluation.md`](engineering/zakura-optimization-evaluation.md)、
  [`engineering/zakura-external-consumer-evidence.md`](engineering/zakura-external-consumer-evidence.md)
- [`engineering/zakura-capability-audit.md`](engineering/zakura-capability-audit.md) —
  旧 Halo2 IPA/BN254 との capability parity 監査
- [`engineering/zakura-security-review.md`](engineering/zakura-security-review.md) —
  ローカルセキュリティレビュー（第三者監査ではない）
- [`engineering/zakura-migration-guide.md`](engineering/zakura-migration-guide.md) —
  consumer 移行ガイド・FRI 代替経路・rollback policy
- [`engineering/zakura-evidence-122.md`](engineering/zakura-evidence-122.md) —
  #122 の証跡・再現コマンド・未測定項目
- [`adr/ADR-0105-zakura.md`](adr/ADR-0105-zakura.md) — 設計判断・upstream pin・
  未実装 Phase・セキュリティ（初期設計。#122 の更新は ADR-0127 を参照）
- [`halo2-ipa.md`](halo2-ipa.md) — 既存 Halo2 IPA / BN254（別 profile）
- [`halo2-kzg.md`](halo2-kzg.md) — Halo2 KZG / BN254（別 profile）
- [`release-artifacts.md`](release-artifacts.md) — 方式別 archive の配布・pin
- [`zkp-dependencies.md`](zkp-dependencies.md) — 依存 crate / license / target
- [`../.agent/rules/branch/105-設計実装-zakura-zkp-namespace追加pastaipazakura-commonudonbento活用汎用回路browser-wasmicp.mdc`](../.agent/rules/branch/105-設計実装-zakura-zkp-namespace追加pastaipazakura-commonudonbento活用汎用回路browser-wasmicp.mdc)
  — Phase 0–6 の進捗と元要件
