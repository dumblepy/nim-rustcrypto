# branch 88 §9 R4: Range Lookup 複合回路の verify-only ICP 実測

このドキュメントは branch 88 §9.4–9.8 のうち **R4**（承認済み外部 circuit・
VK/PK revision・strict Params・verify-only static archive・PocketIC 統合と
負例・非回帰の確認）の成果物である。R1/R2 で追加された opt-in
`RangeLookupChip` を、既存のアプリケーション非依存 composite canister に
**新しい回路として追加**し、PocketIC 上で実測した。

- 対象: `halo2-axiom 0.5.3 (vendored) / BN254 G1 / Fr / IPA(BGH19) / Blake2b`
- SRS ceremony・trusted setup・KZG は導入していない
- 既存 4 回路（u128 bit-decomposition、2-path Merkle ×2、chained hash）は
  変更せず、測定順も維持している。数値はこの追加によって置き換えない
- **native の時間から ICP 命令数を換算していない。** ICP の値は canister 内
  `performance_counter` の verify 区間差分である

## 1. 成果物

| 種別 | パス |
|---|---|
| 回路 + canister | `examples/halo2-ipa-composite-ic-verifier/src/lib.rs` |
| fixture generator | `examples/halo2-ipa-composite-ic-verifier/examples/generate_fixture.rs` |
| wasm export list | `examples/halo2-ipa-composite-ic-verifier/link-canister.sh` |
| CI / PocketIC | `ci/test_ic_branch88_composite.sh` |
| PocketIC 計測 | `web/ic-branch88-composite/ic-smoke.cjs` |
| 本ドキュメント | `docs/engineering/ic-range-lookup-branch88.md` |

`rustcrypto-ffi/src/*.rs`、`RangeLookupChip` 本体、既存 benchmark、fixture、
他の docs、branch rule は変更していない。`RangeLookupChip` は
`rustcrypto-ffi::halo2_range_lookup` の公開 API をそのまま使う。

測定時の状態: commit `666dc10` を基準とし、未コミットの R1/R2
`RangeLookupChip` と本 R4 の変更を含む working tree で実行した。固定 commit
だけからの再現は R5 の統合時に確認する必要がある。

## 2. 追加した回路

### 2.1 論理 statement

既存 `U128Circuit` と同じ。

```text
secret : a, b (u128), cond (boolean)
public : [a + b, cond ? a : b]
制約   : a < 2^128、b < 2^128、a + b < 2^128（overflow 拒否）
```

差分は range check の実装だけである。既存回路は 1-bit 分解
（`GadgetConfig::range_check_u128`）を使い、新回路は固定 table の
`W`-bit lookup を使う。raw digit は instance に出さず、range check 済みの
`a + b` と選択結果だけを公開する。

### 2.2 Lookup の構成

```text
a_0     = 0
a_{i+1} = a_i + d_i * B^i          （custom gate, s_acc, degree 3）
a_m     = x                          （最終 accumulator を入力 Cell に copy）
d_i     ∈ {0, ..., B-1}              （lookup, q_range * d_i ∈ T_W）
B = 2^W, m = 128 / W
```

- table `T_W` は `{0, ..., 2^W - 1}` の固定値。`assign_table` で 1 回だけ
  load し、row 0 は `0`。未使用行は row 0 の `0` で埋まるため、inactive 行の
  lookup 入力 `0` は常に table 内にある。
- `q_range` は `complex_selector`。simple selector は lookup 入力に使えない
  （vendored API が panic する）。
- `B^i` は固定係数列であり witness ではない。
- `2^128 < p` なので、全 digit が範囲内で再構成が一致すれば整数 range の
  証明になる。
- 1 回路につき table は 1 個。3 回の `range_check_u128` で共有する。

### 2.3 レイアウト

`R = 128 / W + 1` 行を 1 回の u128 lookup が使う（`base ..= base + R - 1`）。

```text
0        .. R-1     range_check_u128(a)
R        .. 2R-1    range_check_u128(b)
2R                  add(a, b)
2R+1     .. 3R      range_check_u128(a + b)
3R+1                boolean cond
3R+2                select(cond, a, b)
3R+3                equality(a, b)
```

| variant | circuit id | W | table | 1 lookup 行数 | 合計 rows | 最小 k（承認 Params） |
|---|---:|---:|---:|---:|---:|---:|
| `RangeU128LookupCircuit<8>` | `0x10014` | 8 | 256 | 17 | 55 | **9** |
| `RangeU128LookupCircuit<4>` | `0x10015` | 4 | 16 | 33 | 103 | **8** |

- 8-bit は rows が 55 と小さいが、256 行 table のため
  `2^k >= 256 + blinding + 1` が必要で、この statement では k=9 を下回れない
  （k=8 では MockProver が `usable_rows` 超過で失敗することを確認）。
- 4-bit は rows 103 で、行数と table の計算上は k=7 にも収まる
  （MockProver k=7 = satisfied を確認）。ただし本リポジトリの承認済み
  Params artifact は k=8..15 であり、strict mode では k=7 を使えない。
  そのため本 R4 の profile / ICP は **k=8** を採用する。k=7 の実 proof /
  ICP は未検証である。
- `ConstraintSystem` の構成（実測値）: advice 18、fixed 5、
  selector 7（simple 5 + complex 2）、instance 1、lookup argument 1、
  gate degree 5、blinding factors 5。
- レイアウトは witness 非依存になるよう固定 offset で構成している。keygen は
  `without_witnesses()`（`C::default()`）、prove は witness ありで実行し、
  同じ VK で自己検証した。**VK バイト列の witness 有無での一致はこの追加
  回路では個別に比較していない**（R0 probe の範囲）。

## 3. 統合

- `ApprovedCircuit` を `RangeU128LookupCircuit<8>` / `<4>` に実装。
  circuit id は `0x1_0014` / `0x1_0015`（`0x1_0000` 以上）。
- profile:
  - witness 96 B（`a, b, cond` の canonical BE `Fr` × 3）
  - instance 1 column × 2 values
  - VK 256 KiB、PK 64 MiB、proof 2 MiB の上限
  - min k は 9 / 8、max k は 15
- 新しい verify-only C ABI:
  - `verify_range_lookup8`
  - `verify_range_lookup4`

  既存 composite canister と同じ pinned-VK 方式（`run_update::<C>`）で、
  caller から VK/params/witness/RNG を受け取らない。
- VK は build 時に次で固定する。

  ```text
  HALO2_IPA_COMPOSITE_RANGE_LOOKUP_VK    # W=8
  HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_VK   # W=4
  ```

- `link-canister.sh` の export に 2 メソッドを追加。canister は
  `halo2-ipa-verify-only` と
  `halo2-ipa-params-artifact-multi-verifier-only` を使い、k=8..15 の
  承認済み Params artifact を埋め込む。runtime の `ParamsIPA::new(k)`
  fallback は使わない。
- 旧 bit-decomposition の VK/PK/proof は流用しない。circuit id・VK digest・
  table/selector が異なるため、別回路として keygen し直している。

## 4. 再現コマンド

```bash
cd /application

# fixture のみ
cargo run --locked --release --example generate_fixture \
  --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml \
  -- --out-dir /tmp/opencode/ic-range-lookup

# fixture 生成 + wasm build/link + 記号検査 + PocketIC 計測（全体）
bash ci/test_ic_branch88_composite.sh /tmp/opencode/ic-branch88-composite-range

# host の型検査（wasm 用 env は不要）
cargo check --locked \
  --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml \
  --features canister,halo2-ipa-verify-only,halo2-ipa-params-artifact-multi-verifier-only

# スクリプト構文
bash -n ci/test_ic_branch88_composite.sh
node --check web/ic-branch88-composite/ic-smoke.cjs
```

CI スクリプトは fixture を書く前に、canister と同じ registry verifier
（`verify::<C>`）で各 proof を自己検証する。VK/PK/proof/instances/witness は
`--out-dir` に出力される。固定 seed は fixture 専用で、本番 prover の
CSPRNG ではない。vendored fork は vanishing argument の一部を
`rand::thread_rng()` から取るため、proof は run 間でバイト一致しない。
VK/PK/instances/witness は同じ k・同じ形状で決定的。

## 5. fixture（native、1 run）

```text
range_lookup8: circuit_id=0x10014 k=9 rows=55 witness_values=3 instance_values=2
  vk=1054 B (digest a9c9b3c43396ac8f66721a5d1bf09624458c168f866fea00a421d1124b4d887a),
  pk=1099066 B, proof=4428 B, instances=80 B, witness=96 B
range_lookup4: circuit_id=0x10015 k=8 rows=103 witness_values=3 instance_values=2
  vk=1054 B (digest 75f710cc20364eb11362138a6d900913c2381f70e66154bc877d5eb0b18d19e2),
  pk=550202 B, proof=4364 B, instances=80 B, witness=96 B
```

PK digest:

```text
range_lookup8  d06e8d2cbdccdec0232c0a8b79023b23f553befdf94110f895221cc18fb915a8
range_lookup4  451f502ce53be62fa70a2a7145d100fedd34187d9de3c76a828ae82fa7776897
```

`instance[0]`（`a + b`）は両 variant で既存 u128 fixture と同じ
`...3ade98ea`。論理 statement が同じであることを確認できる。
Params digest は k=9 が `d77ad031...786b89`、k=8 が `402b00d6...30bbce`。

既存 4 回路の VK digest は従来の記録と一致した
（u128 `10aea03d...1cc9e9`、merkle2 `fbb516ad...b390f6`、
merkle2_domain `66b5d650...4b797c`、chained `3cbaa93c...8865b4`）。
既存回路の形状・VK を変更していないことの確認である。

## 6. wasm

最終 CI の build/link 結果:

| 項目 | 値 |
|---|---:|
| wasm bytes | 7,101,867 |
| SHA-256 | `f926e1bafc52559861421c88c951d4b32f9f2864f65cf5376f47a8e97ca3060d` |
| functions | imported 5 / defined 611 / total 616 |
| exports | `memory` + 6 `canister_update verify_*` |
| imports | `ic0` 5 関数のみ |

import の内訳:

```text
ic0.msg_arg_data_size
ic0.msg_arg_data_copy
ic0.performance_counter
ic0.msg_reply_data_append
ic0.msg_reply
```

- filesystem / clock / network / threads / atomics / OS RNG /
  `crypto.getRandomValues` の import はない。`getrandom` は wasm32 で
  fail-closed stub。
- `llvm-nm` で 6 つの `canister_update verify_*` の存在と、
  `prepare` / `prove` / `keygen` / `create_proof` 系シンボル不在を確認した。
- 既存 4 回路の wasm は 7,077,476 B だった。今回の追加で +24,391 B
  （2 つの pinned VK と verifier adapter）。mainnet の module 上限を
  この計測だけで保証するものではない。

## 7. PocketIC 実測

環境: PocketIC 0.25.0、Node v24.22.1。release + fat LTO + strip。
`cold` は「その canister で初めてその回路を検証した呼出し」、`warm` は
同じ canister で再度検証した呼出し。instructions は canister 内
`performance_counter(0)` の verify 区間差分で、入力 copy は含まない。
update cycles は `getCyclesBalance` の差で、ingress/execution を含む参考値。
本計測では cold 呼出し前後の差だけを記録し、warm の update cycles は
取得していない。

### 7.1 既存 4 回路と同一 canister で測った値

既存回路の呼出し順は従来どおり
`chained → u128 → merkle2 → merkle2_domain`。新しい 2 回路はその後に
`range_lookup4 → range_lookup8` の順で追加した。したがって既存 4 回路の
cold/warm の意味は変えていない。

| 回路 | k | cold instructions | warm instructions | memory pages | memory bytes | cold update cycles |
|---|---:|---:|---:|---:|---:|---:|
| chained | 8 | 1,661,216,999 | 843,429,685 | 118 | 7,733,248 | 1,681,493,192 |
| u128 (bit) | 9 | 2,582,801,273 | 1,065,926,499 | 121 | 7,929,856 | 2,600,284,102 |
| merkle2 | 13 | 31,199,187,685 | 7,306,597,978 | 228 | 14,942,208 | 31,220,263,852 |
| merkle2_domain | 13 | 7,735,394,920 | 7,302,104,732 | 282 | 18,481,152 | 7,756,485,214 |
| range_lookup4 | 8 | 781,800,723 | 720,472,187 | 282 | 18,481,152 | 797,828,145 |
| range_lookup8 | 9 | 1,132,533,173 | 1,060,425,073 | 282 | 18,481,152 | 1,148,528,649 |

- この表の lookup 2 回路の cold は「VK は初回、Params は k=8/k=9 が既に
  cache 済み」の値である。Params artifact の k 依存 load は既存 u128 /
  chained の cold に含まれている。
- memory pages は canister の used wasm pages（1 page = 65,536 B）で、
  k=13 回路の heap 高水位を含む。lookup 回路単体の peak ではない。

### 7.2 同一 statement を fresh canister で分離した比較

heap 高水位の影響を除き、同じ論理 statement の 3 variant を 1 回路 1
canister で測り直した。各 cold はその k の Params artifact load を含む。

| 回路 | k | cold instructions | warm instructions | memory pages | memory bytes | cold update cycles |
|---|---:|---:|---:|---:|---:|---:|
| u128 (bit-decomposition) | 9 | 2,582,492,821 | 1,065,542,461 | 118 | 7,733,248 | 2,599,816,074 |
| range_lookup8 | 9 | 2,599,711,547 | 1,059,098,210 | 120 | 7,864,320 | 2,615,707,456 |
| range_lookup4 | 8 | 1,515,685,512 | 719,411,260 | 117 | 7,667,712 | 1,531,553,293 |

同一 k=9 での差分（warm）: 8-bit lookup は 1,059.1M 対 1,065.5M で
**約 -0.60%**。これは run 間のばらつきと同程度であり、改善と主張しない。
cold は Params load と VK decode を含み、8-bit は **約 +0.67%**。
一方 4-bit は k=8 に下がり、warm は **約 -32.49%**、cold は **約 -41.31%**。
memory は 117–120 pages（約 7.7–7.9 MB）で、8-bit が +2 pages。

### 7.3 同一 k=9 での proof/PK/VK 比較

| 回路 | k | rows | VK | PK | proof | instance |
|---|---:|---:|---:|---:|---:|---:|
| u128 (bit) | 9 | 418 | 830 B | 869,410 B | 5,100 B | 80 B |
| range_lookup8 | 9 | 55 | 1,054 B | 1,099,066 B | 4,428 B | 80 B |
| range_lookup4 | 8 | 103 | 1,054 B | 550,202 B | 4,364 B | 80 B |

- 8-bit は rows を 418 → 55（-87%）に減らすが、k は table のため 9 のまま。
  proof は -13.2%、PK は +26.4%、VK は +27.0%。
- 4-bit は k を 8 に下げ、proof -14.4%、PK -36.7%、warm verify -32.5%。
- PK が 8-bit で大きいのは、256 行 table を含む固定列・selector の
  key 材料が PK に含まれるためと推測する（PK の内訳は未計測）。
  table 行数と PK サイズの trade-off を分けて記録する。

## 8. 負例

per-circuit（6 回路すべて同じ検査）:

| 入力 | status | 意味 |
|---|---:|---|
| 改変 proof（末尾 1 bit） | 8 | `VERIFICATION_FAILED` |
| 改変 instances（末尾 1 bit） | 8 | 同上 |
| 非 canonical Fr（最後の 32 B を `0xff`） | 20 | `INVALID_FIELD_ELEMENT` |
| 末尾 1 byte 追加 | 9 | `INVALID_LENGTH` |

cross / framing:

| 入力 | status |
|---|---:|
| 別回路 proof（u128 proof を merkle2 で検証） | 8 |
| u128 bit proof を `verify_range_lookup8` で検証 | 8 |
| lookup8 proof を `verify_u128` で検証 | 8 |
| lookup8 proof を `verify_range_lookup4`（cross-width）で検証 | 8 |
| proof 長 `0xffffffff` の envelope | 22 (`INVALID_PROOF_FORMAT`) |
| V1 magic artifact（`RCH2IPV1`）を proof として送信 | 22 |
| 固定 VK artifact を proof として送信 | 22 |
| 過大引数（2,228,281 B、mock `ic0`）を `verify_u128` に送信 | 9、copy 前に拒否（`copied=false`） |
| 同 oversized を `verify_range_lookup8` に送信 | 9、copy 前に拒否（`copied=false`） |

失敗した proof / instance は prepared-VK cache に挿入されない
（registry の success-only 挿入）。VK / Params / witness / RNG を caller から
受け取る入口はない。pinned VK は proof copy 前に magic・circuit id・k 範囲・
payload 長を検査する。

## 9. 異なる VK / k の交互呼出し

同一 canister で、warm 後に次を順に実行した（すべて status 0）。
先頭 8 呼出しは既存の交互列で、その後に lookup 回路を追加している。

```text
u128 1,119,113,850 / merkle2 7,307,824,000 / chained 927,698,861 /
merkle2_domain 7,735,696,335 / u128 1,067,985,491 /
merkle2_domain 7,303,071,734 / chained 845,322,603 /
merkle2 7,308,373,676 / range_lookup8 1,133,739,472 /
u128 1,119,245,973 / range_lookup4 782,556,301 /
merkle2_domain 7,739,545,756 / range_lookup8 1,061,553,841
```

k=8/9/13 の 3 種類、6 VK を交互に呼んでも params cache（4 entries /
64 MiB）と prepared-VK cache（4 entries / 8 MiB）は thrashing せず、
各回路の warm 値程度に収まった。memory は 291 pages まで増加したが、
これは複数回路の heap 高水位であり OOM ではない。

## 10. 既存 bit-decomposition 回路との比較と採否

- **同じ k での比較**: k=9 の 8-bit lookup は warm verify がほぼ同等
  （-0.60%、ばらつき程度）、proof は小さいが PK/VK は大きい。この
  statement では 8-bit lookup の性能改善を主張しない。
- **最小 k の比較**: 4-bit lookup は table が 16 行のため k=8 に収まり、
  warm verify -32.5%、PK -36.7%、proof -14.4%。この小規模 composite では
  4-bit が有利である。
- 8-bit の利点は u128 あたり 17 行（4-bit は 33 行）と digit 数・lookup
  制約が少ないこと。ただし 256 行 table が k の下限を 9 に固定する。
  table 行数が既に他の大規模回路に埋もれる形状では 8-bit の行削減が
  効く可能性があるが、**本ドキュメントの小規模 statement の結果から
  大規模回路へ外挿しない**。§9.6 の 2-path Merkle + range 等は未計測。
- 既存 bit-decomposition 回路は削除・変更せず、比較用 control として
  残している。旧 VK/PK/proof は lookup 回路に流用していない。

## 11. セキュリティ上の注意

- table は固定定数のみから `assign_table` で 1 回だけ load する。
  witness や caller から table 値を受け取らない。row 0 は `0`。
- `q_range` は digit 行だけで有効。inactive 行の lookup 入力は `0` で、
  table に含まれる。
- digit は公開しない。最終 accumulator は equality-enabled な入力 Cell に
  copy 制約で接続し、入力 Cell の値の差し替えは permutation argument が
  拒否する。公開 instance は呼出し側が指定した `[a + b, cond ? a : b]`
  だけ。
- `a, b < 2^128`、`2^128 < p` なので、field 加算が wrap しない範囲では
  `sum` の range check が整数 overflow の拒否になる。
- VK は build 時 `include_bytes!(env!(...))` で固定。circuit id は
  `0x1_0014` / `0x1_0015` で、既存回路・他方式と衝突しない。
- 既存の `GadgetConfig` へ lookup 列を無条件に追加していない。opt-in の
  新回路だけが lookup を configure する。
- Lookup Argument は vendored `halo2-axiom 0.5.3` の実装をそのまま使う。
  独自の暗号算術・trusted setup・security parameter の変更はない。
- 本回路は合成ベンチ用で、Note / Nullifier / 台帳 / 金額保存則を含まない。
  **外部監査は未実施**であり、資産用途の安全性保証ではない。
- R4 の負例は「実 proof の改変・誤 instance・別回路/別 width・framing」で
  ある。回路内部の malicious witness（digit 差し替え、accumulator 改変、
  selector 無効化など）の正負は R2 の `RangeLookupChip` テストで確認済み
  という前提であり、本 crate に新しい tamper 経路を追加していない。

## 12. 未実施・残課題

1. **Nim staticlink ICP は未計測。** 本計測は Rust 製 verify-only canister
   のもので、Nim C ABI / staticlib 統合の代替ではない。Nim 側の
   `RangeLookupChip` 公開や staticlink の成功を主張しない。
2. **Browser Worker は未計測。** 同一 fixture の wasm32-unknown-unknown
   Browser prove/verify、PK 取得、peak memory は測っていない。
3. **同一回路の ICP k scaling は未計測。** min k（8/9）の 1 点のみ。
   k=10..15 へ載せた場合の scaling は別途必要。
4. **8-bit lookup の大規模 composite での効果は未計測。** 2-path Merkle +
   range/select、domain 付き hash、複数 range 回数 sweep は未実施。
   小規模結果から k 削減や verify 改善を外挿しない。
5. **cold の内訳分離は不完全。** `performance_counter` は verify 区間全体で、
   Params artifact parse、VK decode、instance commitment、transcript、
   最終 MSM を個別に分離していない。
6. **mainnet の cycle quote ではない。** PocketIC の update cycles 差は
   ingress/execution を含む参考値で、対象 subnet の実課金条件とは別。
7. **外部監査・第三者レビューは未実施。**
8. 4-bit / 8-bit 以外の幅（12/16-bit）と、u64 単独・limb 合成・checked
   addition の複合は本 R4 の対象外。

## 13. 非主張

- native / WASI の実行時間から ICP instructions を換算していない。
- 8-bit lookup が k を下げた、または verify を改善したとは主張しない。
  この statement では k は 9 のままで、warm の差はばらつき程度である。
- 4-bit の k=8 と warm -32.5% は、この特定の小規模 statement・この
  toolchain・この PocketIC 環境での実測であり、他の回路形状や本番資産へ
  一般化しない。
- 既存 4 回路の測定値・VK/PK/proof・安全性水準を変更していない。
- 本ドキュメントの数値は性能・安全性の最終判断ではなく、R4 統合と
  再現可能な測定の記録である。

## 14. 実行結果（CI 全体）

`bash ci/test_ic_branch88_composite.sh /tmp/opencode/ic-branch88-composite-range`
は exit code 0。ログ全文は
`/tmp/opencode/ic-range-lookup-ci.log`、生データは
`/tmp/opencode/ic-branch88-composite-range/ic-measurements.json`。

主要な標準出力（最終 run、抜粋ではなくサマリ全体）:

```text
[1/4] generating deterministic native fixtures
  Compiling halo2-ipa-composite-ic-verifier v0.1.0
  Finished `release` profile [optimized] target(s) in 2m 22s
wrote 6 fixture sets to /tmp/opencode/ic-branch88-composite-range
[2/4] building verify-only canister wasm
  Compiling halo2-ipa-composite-ic-verifier v0.1.0
  Finished `release` profile [optimized] target(s) in 14.31s
linked /tmp/opencode/ic-branch88-composite-range/composite.wasm (7101867 bytes)
[3/4] inspecting wasm symbols and imports
wasm symbols: 6 exports, six verifier update methods present, prover absent
[4/4] running PocketIC measurements

IC branch-88 composite verify measurements
  wasm: 7101867 bytes, 616 functions, imports: ic0.msg_arg_data_size, ic0.msg_arg_data_copy, ic0.performance_counter, ic0.msg_reply_data_append, ic0.msg_reply
  chained (id 0x10012, k=8): VK 1470 B, proof 6572 B, instances 80 B
    cold 1661216999 instructions, warm 843429685 instructions, memory 118 pages (7733248 B), update cycles 1681493192
    negative statuses: tampered-proof 8, wrong-instance 8, non-canonical 20, trailing 9
  u128 (id 0x10010, k=9): VK 830 B, proof 5100 B, instances 80 B
    cold 2582801273 instructions, warm 1065926499 instructions, memory 121 pages (7929856 B), update cycles 2600284102
    negative statuses: tampered-proof 8, wrong-instance 8, non-canonical 20, trailing 9
  merkle2 (id 0x10011, k=13): VK 1470 B, proof 6892 B, instances 80 B
    cold 31199187685 instructions, warm 7306597978 instructions, memory 228 pages (14942208 B), update cycles 31220263852
    negative statuses: tampered-proof 8, wrong-instance 8, non-canonical 20, trailing 9
  merkle2_domain (id 0x10013, k=13): VK 1470 B, proof 6892 B, instances 80 B
    cold 7735394920 instructions, warm 7302104732 instructions, memory 282 pages (18481152 B), update cycles 7756485214
    negative statuses: tampered-proof 8, wrong-instance 8, non-canonical 20, trailing 9
  range_lookup4 (id 0x10015, k=8): VK 1054 B, proof 4364 B, instances 80 B
    cold 781800723 instructions, warm 720472187 instructions, memory 282 pages (18481152 B), update cycles 797828145
    negative statuses: tampered-proof 8, wrong-instance 8, non-canonical 20, trailing 9
  range_lookup8 (id 0x10014, k=9): VK 1054 B, proof 4428 B, instances 80 B
    cold 1132533173 instructions, warm 1060425073 instructions, memory 282 pages (18481152 B), update cycles 1148528649
    negative statuses: tampered-proof 8, wrong-instance 8, non-canonical 20, trailing 9
  fresh-canister same-statement comparison (independent memory):
    u128 (id 0x10010, k=9): cold 2582492821, warm 1065542461, memory 118 pages (7733248 B), update cycles 2599816074
    range_lookup8 (id 0x10014, k=9): cold 2599711547, warm 1059098210, memory 120 pages (7864320 B), update cycles 2615707456
    range_lookup4 (id 0x10015, k=8): cold 1515685512, warm 719411260, memory 117 pages (7667712 B), update cycles 1531553293
  framing negatives: cross-circuit 8, cross-circuit-lookup 8, cross-circuit-bit 8, cross-width 8, bad-envelope 22, v1-magic 22, vk-artifact 22, oversized 9 (copied=false), oversized-lookup 9 (copied=false)
  alternating calls: u128=1119113850, merkle2=7307824000, chained=927698861, merkle2_domain=7735696335, u128=1067985491, merkle2_domain=7303071734, chained=845322603, merkle2=7308373676, range_lookup8=1133739472, u128=1119245973, range_lookup4=782556301, merkle2_domain=7739545756, range_lookup8=1061553841
Measurements: /tmp/opencode/ic-branch88-composite-range/ic-measurements.json
```

補助コマンドの結果:

```text
cargo check --locked --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml \
  --features canister,halo2-ipa-verify-only,halo2-ipa-params-artifact-multi-verifier-only
  → Finished (exit 0)

cargo fmt --manifest-path examples/halo2-ipa-composite-ic-verifier/Cargo.toml -- --check
  → clean

bash -n ci/test_ic_branch88_composite.sh
node --check web/ic-branch88-composite/ic-smoke.cjs
  → ok
```
