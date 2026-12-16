# H1/H2 `RCCIRB2` experimental product-side integration

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **V2-CUTOVER 追記（2026-12-11）:** 本文は additive だった experimental 段階の
> 履歴である。現在は [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md)
> により v2 が唯一の正規実装で、`_v2_*` C ABI、`CircuitV2` 名、
> `groth16-bls12381-hash` feature は削除された。現行 API は version suffix の
> ない `groth16_bls12381_prover` / `groth16_circuit` を参照する。

- status: **experimental / Rust only**
- scope: revision-2 circuit IR, typed Poseidon/Merkle32 builder, Rust-only
  setup/prove/verify for the selected Neptune / Filecoin Poseidon profile
- non-scope: C ABI, Nim, FFI, Browser/WASM, ICP/PocketIC, production ceremony,
  audit, strict 128-bit claim

この文書は #124 の H1/H2 を product 側の Rust 実験レイヤーとして接続した結果を
記録する。既存の `RCCIRB1` revision 1 semantics、既存 C ABI symbol、default
`full` graph、Nim/FFI は変更していない。

---

## 1. 追加・変更ファイル

| 種別 | パス | 内容 |
|---|---|---|
| NEW | `rustcrypto-ffi/src/groth16_circuit_v2.rs` | `RCCIRB2` parser/serializer/builder/digest |
| NEW | `rustcrypto-ffi/src/groth16_bls12381_prover_v2.rs` | `AssignedV2` / `setup_v2` / `prove_v2` / `verify_v2` |
| MOD | `rustcrypto-ffi/src/lib.rs` | `groth16-bls12381-hash` 配下の module 宣言のみ追加 |
| NEW | `rustcrypto-ffi/tests/groth16_bls12381_v2.rs` | IR + setup/prove/verify + negative tests |
| NEW | `docs/engineering/h1-h2-rccirb2-experimental.md` | 本稿 |

`groth16_circuit.rs`、`groth16_bls12381_prover.rs`、`groth16_bls12381.rs`、
`groth16_bls12381_hash.rs`、Cargo manifest/lock、Nim/FFI は変更していない。

---

## 2. `RCCIRB2` IR

### 2.1 magic と header

```text
magic                8   "RCCIRB2\0"
public count         u32 big-endian
private count        u32 big-endian
operation count      u32 big-endian
operations[]         ...
```

slot 順は revision 1 と同じ。

1. public inputs (`public` slots)
2. private witnesses (`private` slots)
3. operation result slot（operation 順に 1 個）

operation は前方の slot しか参照できない。constant は canonical 32-byte
big-endian BLS12-381 `Fr` で、modulus 以上は silently reduce せず拒否する。

### 2.2 operation encoding

```text
tag                  u8
aux                  u8
argument count       u16 big-endian   ← revision 1 の u8 ではない
arguments[]          u32 big-endian wire index
constant             32 bytes (tag 0 のみ)
```

`argc` は tag ごとの固定値と照合してから読み込む。tag 8 は 65 args なので
`u16` が必要になる。

### 2.3 opcodes

| tag | 意味 | argc | aux | cost | 備考 |
|---|---|---|---|---|---|
| 0 | constant | 0 | 0 | 1 | canonical BE のみ |
| 1 | add | 2 | 0 | 2 | `materialize` |
| 2 | mul | 2 | 0 | 2 | |
| 3 | equal | 2 | 0 | 2 | `enforce_equal` |
| 5 | range | 1 | 1..=128 | 768 | revision 1 と同じ |
| 6 | select | 3 | 0 | 6 | selector booleanity を拘束 |
| 7 | poseidon | 2 | `HASH_PROFILE_AUX` | 234 | 2 入力固定 |
| 8 | merkle32 | 65 | `HASH_PROFILE_AUX` | 7584 | leaf + 32 siblings + 32 directions |

- tag 7 は `poseidon([a, b]) -> Wire`。
- tag 8 は `merkle_root32(leaf, siblings[32], directions[32]) -> Wire`。
  `args[0]` が leaf、`args[1..33]` が sibling、`args[33..65]` が direction。
- direction `0` は current node が左、`1` は右。level 0 が leaf 隣接。
- tag 7/8 の `aux` は pinned profile selector `HASH_PROFILE_AUX = 1` のみ。
  それ以外、および同一回路内で異なる selector を混在させる入力は
  `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE` で拒否する。定数や round 数を
  witness / proof から選ばせない。

### 2.4 資源上限

revision 1 と同じ保守的上限を使用する。

| 定数 | 値 |
|---|---|
| `MAX_INPUTS` (public/private 各) | 256 |
| `MAX_NODES` | 1024 |
| `MAX_CONSTRAINTS` | 32768 |
| `MAX_CIRCUIT_BYTES` | 65536 |
| `MAX_KEY_BYTES` | 16 MiB |

Merkle32 は 1 op 7584 constraints なので、1 回路あたり最大 4 op
(30336 constraints) まで。5 op 目は builder が
`RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA` で拒否する。synthesis 中は各 op 後に
`cs.num_constraints()` を確認して超過を fail closed し、setup/prove では
synthesis 後にも `cs.num_constraints()` を再検査する。

### 2.5 digest と hash profile/revision

```text
CIRCUIT_DIGEST_DOMAIN = "RCG16B2-CIRC-v1-neptune-filecoin-poseidon13\0"
digest = SHA-256(
    CIRCUIT_DIGEST_DOMAIN
    || HASH_PROFILE_ID (u32 BE)
    || HASH_PROFILE_REVISION (u32 BE)
    || canonical RCCIRB2 bytes
)
```

revision 1 の `RCG16B1-CIRC-v1\0` とは domain が異なるため、revision 1 と 2 の
digest は構造的に交差しない。

pinned hash profile:

```text
profile              Neptune / Filecoin Poseidon
field                BLS12-381 Fr
width t              3 (arity 2 + capacity 1)
R_F / R_P            8 / 55
S-box                 x^5 (alpha = 5)
domain tag           3 (HashType::MerkleTree, 2^2 - 1)
output               state[1]
provenance           neptune 13.0.0 (Grain LFSR constants + Cauchy MDS)
HASH_PROFILE_ID      1
HASH_PROFILE_REVISION 1
HASH_PROFILE_AUX     1
```

parameters は `groth16_bls12381_hash` の compilation-time constants として
embed され、circuit の `aux` から別 profile を選ぶことはできない。

---

## 3. Circuit 合成 (`AssignedV2`)

`AssignedV2` は `CircuitV2` に対して `ConstraintSynthesizer<Fr>` を実装する。

- public/private slot を順に allocate する。
- Merkle op の direction wire は **Boolean slot** として allocate する。
  arkworks の Boolean allocation が in-circuit に `(1 - d) * d = 0` を
  enforce する。raw witness が `0`/`1` 以外なら assignment で fail closed。
- operation 結果が direction として使われる場合（input ではない場合）は
  `field_to_boolean` で booleanity constraint と元 FpVar への equality
  binding を追加する。host 側の事前検査だけで Merkle gadget に渡すことはない。
- tag 7 は `groth16_bls12381_hash::poseidon_hash_var` を呼ぶ。
- tag 8 は `groth16_bls12381_hash::merkle_root32_var` を呼ぶ。
- tag 8 の direction は `Boolean<Fr>` として gadget に渡す。
- setup と prove は同一 synthesizer を使う。witness によって制約数や shape は
  変化しない。
- private assignment は `Drop` で zeroize し、prove 中の assignment も
  `WipeAssignment` で zeroize する。エラーに secret 値を含めない。

### 3.1 native / circuit equality

期待値は `groth16_bls12381_hash::native_poseidon` と
`native_merkle_root32` から独立に計算し、gadget の witness に注入しない。
テストでは次の等式を確認する。

- `poseidon_hash_var([a,b]) == native_poseidon([a,b])`
- `merkle_root32_var(leaf, siblings, directions) ==
  native_merkle_root32(leaf, siblings, directions)`
- all-left / all-right / mixed の 3 方向列で一致

### 3.2 constraint counts

| 対象 | 実測 | 内訳 |
|---|---|---|
| Poseidon (2 witness inputs) | **234** | `8 * 3 * 3 + 55 * 3 = 237` から、最初の full round lane 0 が constant domain tag で fold され `-3` |
| Merkle32 (depth 32) | **7584** | `32 * (234 + 2) + 32 = 7584` |

Merkle32 の内訳は 32 level × (Poseidon 234 + left/right select 2) と、
32 direction bits の booleanity constraint 32。statement で digest/root を
public input に結び付ける `equal` op は、通常の equality constraint を追加する
（IR の cost model は gadget 本体の 234 / 7584 を記録する）。

テストは gadget-only circuit を setup mode で合成してこの値を assert する。

---

## 4. Rust API と key envelope

`groth16-bls12381-hash` 配下、Rust のみ。C ABI symbol は追加していない。

```rust
pub fn setup_v2<R: RngCore + CryptoRng>(
    circuit: &CircuitV2,
    rng: &mut R,
) -> Result<(Vec<u8>, Vec<u8>)>;

pub fn prove_v2<R: RngCore + CryptoRng>(
    circuit: &CircuitV2,
    key: &[u8],
    public: &[u8],
    private: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>>;

pub fn verify_v2(
    circuit: &CircuitV2,
    vk: &[u8],
    proof: &[u8],
    public: &[u8],
) -> i32;
```

### 4.1 `RCG16B2K` proving-key envelope

revision 1 の `RCG16B1K` semantics を silent に流用せず、v2 専用 envelope を
新設した。

```text
magic                8   "RCG16B2K"
key codec version    u32 big-endian
hash profile id      u32 big-endian
hash revision        u32 big-endian
circuit digest       32  RCCIRB2 digest
circuit length       u32 big-endian
circuit bytes        canonical RCCIRB2 definition
alpha_g1             48
beta_g2              96
gamma_g2             96
delta_g2             96
ic count             u32 big-endian
ic[]                 48 each
beta_g1              48
delta_g1             48
a_query              u32 count + 48 each
b_g1_query           u32 count + 48 each
b_g2_query           u32 count + 96 each
h_query              u32 count + 48 each
l_query              u32 count + 48 each
```

`load_key_v2` は magic、key codec version、hash profile id/revision、
v2 digest、canonical circuit bytes を照合する。回路を 1 byte でも変えると
digest が変わり、`RUSTCRYPTO_ERR_VERSION_MISMATCH` で失敗する。

### 4.2 proof / verifying key

proof と VK は既存の `RCG16B1P` / `RCG16B1V` encoding helper を再利用する。
これらは circuit digest と complete VK digest を既に binding している。
`verify_v2` は追加で「caller が渡した `CircuitV2` の digest が VK の
circuit digest と一致すること」を検証してから既存 BLS12-381 verifier に渡す。

proof envelope 長は **276 bytes**:

```text
header 84 (magic 8 + codec 4 + profile 4 + circuit digest 32 + vk digest 32 + body len 4)
body  192 (A G1 48 + B G2 96 + C G1 48)
```

### 4.3 status discipline

| 条件 | status |
|---|---|
| malformed circuit / wrong arity / forward ref / trailing bytes | `RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA` |
| non-canonical constant | `RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT` |
| invalid/mixed hash profile selector | `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE` |
| wrong key circuit digest / codec version | `RUSTCRYPTO_ERR_VERSION_MISMATCH` |
| invalid query lengths / key envelope | `RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA` |
| non-boolean direction / bad witness | `RUSTCRYPTO_ERR_INVALID_WITNESS` |
| unsatisfied R1CS / wrong public / wrong witness | `RUSTCRYPTO_ERR_VERIFICATION_FAILED` |
| synthesis 中 / 合成後の constraint cap | `RUSTCRYPTO_ERR_INVALID_WITNESS`（synthesis abort）/ `RUSTCRYPTO_ERR_RESOURCE_LIMIT`（post-synthesis guard） |
| wrong VK / tampered proof envelope | `RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY` / `RUSTCRYPTO_ERR_INVALID_CURVE_POINT` |

---

## 5. tests

### 5.1 実行コマンドと結果

```sh
cd rustcrypto-ffi

cargo test --locked --no-default-features --features groth16-bls12381-hash \
  --test groth16_bls12381_v2
# 6 passed; 0 failed (debug build, measured ~651 s)

cargo test --locked --no-default-features --features groth16-bls12381-hash \
  --lib groth16_circuit_v2
# 7 passed; 0 failed

cargo test --locked --no-default-features --features groth16-bls12381-hash \
  --lib groth16_bls12381_prover_v2
# 5 passed; 0 failed (measured ~129 s)

cargo check --locked --lib
# Finished (no warnings from the new modules)
```

`--locked` はそのまま成功し、新しい dependency は追加していない。Rust test は
debug build のため Merkle32 の setup/prove が遅い。release 測定は未実施
（H5 / Gate D 残課題）。

### 5.2 coverage

| ケース | 内容 |
|---|---|
| Poseidon honest | public expected output + private 2 inputs で setup/prove/verify |
| Poseidon wrong output | public 差し替え、prove/verify 双方で拒否 |
| Poseidon wrong input | private 差し替えで拒否 |
| Poseidon digest/roundtrip | `to_bytes`/`from_bytes`/`digest` の決定性 |
| Merkle32 all-left | native root と一致、valid proof |
| Merkle32 all-right | native root と一致、valid proof |
| Merkle32 mixed | native root と一致、valid proof |
| Merkle wrong sibling | R1CS unsatisfied |
| Merkle wrong direction | R1CS unsatisfied |
| Merkle wrong root | prove/verify 双方で拒否 |
| Merkle non-boolean direction (2) | witness assignment fail、in-circuit booleanity も存在 |
| tampered proof | compressed point / verify failure |
| wrong VK | VK digest mismatch |
| wrong key/circuit digest | version mismatch（prove/verify） |
| key profile/revision tamper | unsupported profile |
| key codec version tamper | version mismatch |
| too many Merkle ops | 5 op 目を builder が拒否 |
| op count over cap | parser が拒否 |
| parser negatives | wrong arity / unknown tag / invalid profile / forward ref / non-canonical constant / trailing bytes / RCCIRB1 magic |
| canonical encoding | v2 field helper が revision 1 と同じ canonical BE codec |
| constraint counts | Poseidon 234 / Merkle32 7584 |
| proof size | 276 bytes |

---

## 6. scope / non-claims

- **Rust experimental only**。`groth16-bls12381-hash` を明示的に有効化した
  build でのみ存在する。
- C ABI symbol は追加していない。既存の `rustcrypto_groth16_bls12381_*` の
  semantics は変わらない。`RCCIRB1` revision 1 parser/serializer も不変。
- Nim / FFI / Browser Worker / WASM / WASI / ICP/PocketIC への統合は未実施。
  cross-runtime 検証、archive isolation、fresh consumer は未測定。
- setup は development single-party であり、ceremony、key provenance、
  transcript、participant 管理、release 承認を意味しない。
- 独立監査・独立暗号レビュー・audit mapping は未了。Gate D の完了を主張しない。
- Poseidon output は単一 BLS12-381 `Fr` であり、generic collision bound は
  約 127.5-bit 以下。**strict 128-bit とは表示しない**。
- Merkle32 / Poseidon gadget の native/circuit equality は本 profile の
  自己生成 regression で確認しているが、第三者 KAT の代替ではない。
- 実資産用途、本番 release、consumer への配布は不可（Gate D 未了）。

---

## 7. Gate D residual risks

1. **setup / key provenance**: single-party dev setup のみ。ceremony、
   contribution verification、key pin 手順、release 承認が未整備。
2. **audit**: Neptune 13.0.0 / blstrs / arkworks 0.5 / 本 wrapper の exact
   commit に対する独立監査・audit mapping が未了。上流の広い利用実績を
   本 profile の監査とみなさない。
3. **independent KAT**: H0d の独立参照 PoC はあるが、product layer の
   `RCCIRB2` + `RCG16B2K` + setup/prove/verify を通した第三者 KAT は未取得。
4. **security margin**: 単一 Fr digest / Merkle root の collision bound は
   strict 128-bit 未満。multi-element digest や別 profile の要否を別途評価する。
5. **direction semantics**: input direction は Boolean slot として in-circuit
   booleanity を enforce し、raw 値は 0/1 のみ受け付ける。computed direction は
   booleanity + equality binding を追加する。この差分は constraint count と
   resource accounting に影響するため、外部 consumer 向け interface を固定する
   前に再レビューが必要。
6. **resource / performance**: `MAX_CONSTRAINTS = 32768` のため Merkle32 は
   最大 4 op。debug test は約 11 分。release p50/p95、peak RSS、WASM linear
   memory、ICP instructions/cycles、ingress は NOT MEASURED。
7. **wire format freeze**: `RCG16B2K` は experimental であり、外部監査・
   cross-runtime 検証前の format freeze を行わない。VK/proof は既存
   `RCG16B1V`/`RCG16B1P` を再利用しているため、v2 固有の profile/revision は
   PK envelope と circuit digest domain で binding している。この分離で十分かは
   外部レビュー対象。
8. **C ABI / Nim / WASM / ICP**: 未統合。verify-only closure、archive
   isolation、Browser Worker CSPRNG、ICP ingress/heap 制約は未検証。
9. **non-goals**: 独自 Poseidon parameter、BN254 定数変換、旧 proof/root の
   転用、host-only hash/PRF、PRF の新規設計は行っていない。PRF (H3) は本稿の
   対象外。
