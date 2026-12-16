# P1/P2 PRF 単体 real proof（S09a）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental / native Rust のみ実測**。本ドキュメントは S09a の
P1（Goldilocks / Plonky3）AIR 9 と P2（Pasta / Zakura）`0x2_0004` の
**PRF 単体** real keygen/setup/prove/verify と負例 matrix、独立参照の記録で
ある。composite（P1 AIR 8 / P2 `0x2_0003`）の real proof 回帰は別系列として
維持し、本作業では変更していない。

- 日付: 2026-12-12
- 対象: `examples/plonky3-external-air`、`examples/zakura-external-circuit`
- 関連: [goldilocks-prf](goldilocks-prf.md) / [pasta-prf](pasta-prf.md) /
  [prf-independent-kat](prf-independent-kat.md) /
  [prf-secret-handling](prf-secret-handling.md) /
  [p1-p2-prf-real-proof-matrix](p1-p2-prf-real-proof-matrix.md)
- ADR: ADR-0117 C（field-native PRF）/ ADR-0122（Goldilocks key space）/
  ADR-0124（full-digest multi-context）

数値は本作業で実行したテストの出力をそのまま記録した。**捏造した値はない**。
実測は native Rust debug ビルド（`cargo test --locked`）の 1 回の実行結果で
あり、性能統計ではない。

## 1. 何を追加したか

| 項目 | P1 | P2 |
|---|---|---|
| 新規 AIR / circuit | `prf_unit::PrfUnit`（AIR 9 / revision 1） | `prf::PrfCircuit` の `ApprovedCircuit`（`0x2_0004` / version 1） |
| real keygen/setup | `application::prove`（毎回の STARK setup を含む） | `prepare_external::<PrfCircuit>(8)` |
| real prove | `application::prove::<PrfUnit>` | `prove_external::<PrfCircuit>` |
| real verify | `application::verify` / `validate_proof` | `registry::verify` / `verify_pinned` |
| 新規テスト | `tests/prf_unit_real.rs`（9 tests） | `tests/prf_real.rs`（6 tests） |

どちらも AIR check 単独や `MockProver` 単独ではなく、real path の
prover/verifier を通した。P2 の acceptance path に `MockProver` は使っていない。

## 2. P1: AIR 9（Goldilocks multi-context PRF 単体）

### 2.1 statement と profile

```text
public  = prf_digest = PRF_multi(key, domain, context)
witness = key[0] || key[1] || key[2] || domain || context[0..4]
```

- profile revision: **3**（`PRF_MULTI_REVISION`、`prf_native_multi` /
  `eval_prf_multi`）。revision 2（単一 context の `prf_native` / `eval_prf`）は
  **別 profile** であり、AIR 9 は使わない。旧 revision 1（1 element key）も
  使わない。
- padding domain: `PRF_MULTI_DOMAIN = 0x5052_4633`（ASCII `PRF3`）。
- message: `[domain, context[0], context[1], context[2], context[3]]` を
  canonical order で 1 block に直接吸収する。4→1 線形圧縮・切詰めはない。
- key: 3 limb（各 canonical Goldilocks、約 192-bit の鍵空間）。
- capacity tag: `PRF_CAPACITY_TAGS`（`RCG-GOLDILOCKS-PRF-CAP/v2` 由来）。

### 2.2 public / witness

- public: `prf_digest`（`Digest4`、4 limb = 32 B）。`public_count = 4`、
  `public_bytes = 62 + 4 * 8 = 94`。
- witness: 64 B。すべて canonical little-endian Goldilocks。
  - `prf_key0..2`: 8 B × 3 = 24 B
  - `prf_domain`: 8 B
  - `prf_context0..3`: 8 B × 4 = 32 B

witness schema は `prf_key0`, `prf_key1`, `prf_key2`, `prf_domain`,
`prf_context0..3` の 8 個の `Field`。public schema は `prf_digest` のみ。

### 2.3 shape / descriptor（実測）

| 項目 | 値 |
|---|---|
| AIR id / revision | **9 / 1** |
| trace rows | **128** |
| trace width | **380**（key 3 + domain 1 + context 4 + sponge block 372） |
| public count | 4 |
| witness bytes | 64 |
| symbolic constraints | **376** |
| max constraint degree | **7** |
| quotient chunks | 16 |
| descriptor digest | `eccaad96dacb551919aec483b997db0bc632c2a779830ca0c726f77730ceee82` |
| proof bytes | **377,571 B** |

`max_constraint_degree = 7` は実測の symbolic maximum である。composite AIR 8
は degree-1 selector を 1 段掛けるため 8 になるが、AIR 9 は selector を持たず
S-box `x^7` がそのまま最大次数になる。descriptor には実測値を固定し、テスト
`honest_unit_prf_proves_and_verifies` が
`degree == descriptor.shape.max_constraint_degree` を assert している。

descriptor の provenance は AIR 8 と独立:

- `source_digest` / `dependency_digest`: build 由来 digest に別 tag
  (`0x3c` / `0xc3`) を XOR。AIR 8 の `0xa5` / `0x5a` と異なる。
- `layout_digest`: `p3-prf-unit-layout-v1-0000000000`
- `context_digest`: `rustcrypto-p3-prf-unit-layout-01`
- `air_id = 9` は AIR 1–8 と重複しない。

### 2.4 回路の関係

- 128 行すべてで `application_prf::eval_prf_multi` を適用する。honest fixture
  は同じ 1 行を 128 回繰り返す。selector は使わない。
- 1 行目で gadget の digest 4 limb を public 4 limb に等値拘束する。
- したがって key 3 limb、domain、context 4 limb、output 4 limb はすべて
  pinned Poseidon2 permutation と keyed capacity を通じて回路内で拘束される。
  host-only の事前検査や自由 witness では通らない。
- 遷移制約は持たない（`next_row_columns = []`）。行間で state を運ぶ
  composite ではないため。

### 2.5 独立参照

`tests/prf_unit_real.rs::reference_prf_multi` は、library の
`hash::permute`（pinned upstream permutation の wrapper）と、手書きの Pad10
framing だけで期待値を生成する。`SpongeBlock`、`eval_prf_multi`、
`write_prf_row_multi`、`prf_native_multi` は期待値生成に使わない。

一致確認:

- honest fixture の public 4 limb
- key limb 0/1/2 の `0`, `1`, `p-1`
- context limb 0..3 の `0`, `1`, `p-1`
- domain の `0`, `1`, `p-1`

これは同一リポジトリ内の**独立実装 KAT**（framing の別コードパス）であり、
第三者 KAT ではない。permutation 自体は upstream `p3-goldilocks` を共有する。

### 2.6 負例 matrix（real path / 制約）

| 負例 | 経路 | 結果 |
|---|---|---|
| public digest limb 0..3 の各 mutation | `application::verify` | `VerificationFailed` |
| key limb 0/1/2 の mutation | `application::prove` → 必要なら `verify` | `InvalidWitness` または verify 拒否 |
| domain mutation | 同上 | 同上 |
| context limb 0..3 の mutation | 同上 | 同上 |
| trace の key/domain/context/hash/digest cell 直接改変（row 0, row 10） | `check_all_constraints` | 拒否 |
| 旧線形 collision `[0,1,0,0]` vs `[2^32,0,0,0]` | `prf_native_multi` + 2 本の real proof | digest が異なる。各 proof は相手の public で `VerificationFailed` |
| tampered proof byte | `application::verify` | error |
| public envelope の truncate / 延長 | `validate_public` | `InvalidLength` |
| public body の非canonical limb | `validate_public` | `InvalidPublicValues` |
| public header（magic/version/profile/air/descriptor digest/body length） | `validate_public` | `ProofEncoding` / `InvalidParameter` / `InvalidLength` |
| 別 descriptor（air id +1 / revision +1） | `validate_public` / `validate_proof` / `verify` | `InvalidParameter` |
| 別 descriptor へ relabel した proof | `validate_proof` は成功、`verify` | `VerificationFailed` |
| 非canonical key/domain/context | `decode_witness` / `prove` | `InvalidWitness` |
| witness の 63 B / 65 B | `decode_witness` / `prove` | `InvalidLength` |

旧線形 collision の vector は、削除済み AIR 7 の
`leaf[0] + B*leaf[1] + B^2*leaf[2] + B^3*leaf[3]`（`B = 2^32`）で同一値になる
ことをテスト内で再確認したうえで、revision 3 では digest が分岐することを
固定している。両 leaf の honest proof はそれぞれの public でのみ verify する。

### 2.7 再現コマンド（P1）

```sh
cd /application/examples/plonky3-external-air
cargo test --locked --test prf_unit_real
cargo test --locked --test spend_u128_prf
cargo test --locked --test spend_u128_prf_matrix
cargo check --locked --lib
cargo check --locked --lib --features verify-only
cargo check --locked --target wasm32-unknown-unknown --lib

# 実測値を表示
cargo test --locked --test prf_unit_real \
  honest_unit_prf_proves_and_verifies -- --nocapture
```

本作業の結果: `prf_unit_real` **9 passed**、`spend_u128_prf` **7 passed**、
`spend_u128_prf_matrix` **8 passed**、3 つの check すべて成功。

## 3. P2: `0x2_0004`（Pasta PRF 単体）

### 3.1 statement と profile

```text
public  = expected = PRF(key, domain, context)
witness = key || domain || context      (各 canonical big-endian Fp 32 B)
```

- permutation: upstream `P128Pow5T3`（width 3、rate 2、capacity 1、
  `R_F = 8`、`R_P = 56`、`x^5`）。
- capacity: `state[2] = key + CAPACITY_TAG`。`CAPACITY_TAG` は
  `RCG-PASTA-PRF-CAP/v1` 由来。
- message: `[domain, context]` を rate lane 0/1 に加算し、1 回 permute。
  output は `state[0]` の単一 `Fp`。
- これは P1 の multi-context revision 3 とは別方式であり、単一 field 出力で
  ある。strict 128-bit を主張しない（generic bound 約 `2^-127.5`）。

`PrfCircuit::new` は `expected = prf_native(key, domain, context)` を設定する。
`ApprovedCircuit::from_witness` は 96 B を decode して `PrfCircuit::new` を返す
ため、circuit の expected は常に native reference である。`expected` は
advice cell として permutation 出力と instance に拘束される。

### 3.2 public / witness

- public: 1 値（`instance_columns = &[1]`）。`public_bytes = 68`
  （`RCZKURIN` envelope 込み）。
- witness: **96 B**。`key || domain || context` の 3 個の canonical
  big-endian `Fp`（各 32 B）。noncanonical（`>= p`）と長さ不正は
  `from_witness` で拒否する。

### 3.3 profile / 実測

| 項目 | 値 |
|---|---|
| circuit id | **`0x2_0004`** |
| version | 1 |
| circuit digest | **`[0x9f; 32]`** |
| k | **8**（`MIN_K = MAX_K = 8`） |
| custom constraints | **11** |
| gates | **4** |
| proof bytes | **2,848 B** |
| public values / columns | 1 / 1 |
| witness bytes | 96 |

composite `0x2_0003`（`TwoPathU128PrfCircuit`、k=14）とは circuit id、
circuit digest、witness layout、instance 数、proof bytes がすべて異なる。
`src/prf.rs` は `ApprovedCircuit` の追加のみで、既存の `PrfCircuit` の
constraint/gate 定義は変更していない。

### 3.4 負例 matrix（real prepare/prove/verify）

| 負例 | 経路 | 結果 |
|---|---|---|
| key mutation | `prove_external` → 必要なら `registry::verify` | real rejection |
| domain mutation | 同上 | real rejection |
| context mutation | 同上 | real rejection |
| wrong expected / public | `registry::verify` | `Ok(false)` |
| public envelope の truncate / 延長 | `registry::verify` | error |
| tampered proof byte | `registry::verify` | `Ok(false)` または error |
| wrong VK digest | `registry::verify_pinned` | `VerifyingKeyMismatch` |
| 別 circuit の handle（Square） | `verify` / `prove_external` | `VersionMismatch` |
| 別 circuit の instances | `registry::verify` | `VersionMismatch` |
| version 2 の profile | `validate_binding(8)` | `VersionMismatch` |
| 非canonical key/domain/context（0xff 埋め） | `from_witness` / `prove_external` | `InvalidFieldElement` |
| witness 95 B / 97 B | `prove_external` / `from_witness` | `InvalidLength` |

`prepare_external::<PrfCircuit>(8)` は keygen/setup を実行し、handle は
共有 registry の prepared key table に入る。real proof は `registry::verify`
と `registry::verify_pinned`（VK digest pin）の両方で検証した。

### 3.5 独立参照

P2 の native reference は `src/prf.rs::prf_native` で、`permute_native` を
使う。`permute_native` は upstream `P128Pow5T3::constants()` を使いつつ
full/partial round 構造を直接実装しており、circuit 側の `Pow5Chip` /
`PoseidonInstructions` を使わない。real proof の public instance はこの
`prf_native` の出力であり、circuit が instance に拘束されるため、in-circuit
出力と独立 native reference の一致が real path で確認される。

これは同一リポジトリ内の独立実装 reference であり、第三者 KAT ではない。

### 3.6 再現コマンド（P2）

```sh
cd /application/examples/zakura-external-circuit
cargo test --locked --test prf_real
cargo test --locked --test prf
cargo test --locked --test two_path_u128_prf
cargo test --locked --test ffi
cargo check --locked --lib

# 実測値を表示
cargo test --locked --test prf_real \
  honest_real_setup_prove_verify_and_native_equality -- --nocapture
```

本作業の結果: `prf_real` **6 passed**、`prf` **8 passed / 1 ignored**、
`two_path_u128_prf` **14 passed**、`ffi` **3 passed**、lib check 成功。

## 4. composite との区別

| 系列 | P1 | P2 |
|---|---|---|
| PRF 単体（本 doc） | AIR **9** / revision 1 | circuit **`0x2_0004`** |
| PRF composite（既存回帰） | AIR **8** / revision 1（`SpendU128Prf`） | circuit **`0x2_0003`**（`TwoPathU128PrfCircuit`） |
| 内容 | PRF 1 block のみ | 2 Merkle path + u128 保存則 + PRF 2 個 |
| real proof 実測 | 377,571 B | 2,848 B（単体）/ 既存 composite 7,744 B は別記録 |

本作業は composite のコード・descriptor・circuit id・proof を変更していない。
`spend_u128_prf` / `spend_u128_prf_matrix` / `two_path_u128_prf` / `ffi` の
回帰がすべて PASS したことをもって、composite real proof 回帰の維持を確認
した。

P1 の revision 2（単一 context）と revision 3（multi-context）は別 profile
である。AIR 8 と AIR 9 はともに revision 3 を使うが、AIR 8 は leaf digest を
context として 2 個の PRF を 1 つの composite に束ね、AIR 9 は 1 個の PRF
だけを証明する。AIR 8 の成果を AIR 9 の実測として流用していない。

## 5. 自己生成 fixture と第三者 KAT の区別

- P1 の honest fixture は `prf_native_multi` で生成した**自己生成**入力であり、
  固定の第三者 KAT ではない。独立参照は同じリポジトリ内の別 framing 実装で
  あり、`prf-independent-kat.md` の分類では "independent implementation KAT"
  に相当する。
- P2 の fixture も `prf_native` による自己生成入力である。`tests/prf.rs` の
  7 本の固定 hex は self-generated regression vector であり、第三者 KAT では
  ない。
- **第三者 KAT は未取得（NONE）**。外部 cryptanalysis・外部監査も未実施。
  これらは Gate D の残課題であり、本 doc は PRF の安全性や production 利用を
  保証しない。

## 6. Gate D / NOT MEASURED

以下は本作業の対象外であり、**NOT MEASURED / 未了**として明示する。

- **Gate D**: 第三者 KAT、独立 cryptanalysis、外部監査、ceremony /
  key provenance、release/production 承認。実資産利用は不可。
- **P1 AIR 9 / P2 `0x2_0004` の cross-runtime KAT**: S09b。native Rust 以外の
  Nim / Node / 実 Chromium Worker / WASI / PocketIC での direct KAT と
  cross-verify は本 doc では測定していない。S04/S05 の runtime 登録は AIR 6/8
  と `0x2_0003` が対象で、AIR 9 / `0x2_0004` は未登録である。
- **性能**: S08。warmup/反復分布、cold/prepare/prove/verify 分離、peak RSS /
  linear memory、IC instructions は未測定。本 doc の proof bytes は 1 回の
  実行結果であり、p50/p95 ではない。
- **P2 k の拡張**: profile は `k = 8` 固定。より大きい domain での挙動は
  測定していない。
- **P1 max degree 8 の再解釈**: 本 doc は実測 7 を記録する。AIR 8 の 8 は
  selector 由来であり、AIR 9 に selector を追加して 8 に合わせる設計は採らない
  （statement に不要な列・制約を増やさない）。

## 7. 変更ファイル

- `examples/plonky3-external-air/src/prf_unit.rs`（新規）
- `examples/plonky3-external-air/src/lib.rs`（`pub mod prf_unit;` のみ）
- `examples/plonky3-external-air/tests/prf_unit_real.rs`（新規）
- `examples/zakura-external-circuit/src/prf.rs`（`ApprovedCircuit` 追加）
- `examples/zakura-external-circuit/tests/prf_real.rs`（新規）
- `docs/engineering/prf-unit-real-proof.md`（本ファイル）

`src/ffi.rs`、Nim、`rustcrypto-ffi/src/*`、web、ci、`.agent/rules/*`、
`docs/README.md`、`p1-p2-prf-*.md` は変更していない。`git add` / `git commit`
は実行していない。
