# S10c T-A05 — G2 subgroup / parallel PK decode の負例

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental test evidence（S10c T-A05）**。production の性能・安全性承認では
ない。独立監査は **NONE**。本書は追加した test と実行結果だけを記録し、実装・status・
cap・canonical/subgroup/infinity 検査を変更していない。

- 日付: 2026-12-14
- 対象 profile: `groth16-bls12381-rccirb2-rcg16b2`
  （`RCCIRB2`、PK `RCG16B2K`、proof `RCG16B2P`、VK `RCG16B2V`）
- 対象コード: `rustcrypto-ffi/src/groth16_bls12381_prover.rs` の `Reader`,
  `load_key`, `prepare`, `rustcrypto_groth16_bls12381_prepare`
- 対象 test: `rustcrypto-ffi/tests/groth16_bls12381_pk_decode_negative.rs`
- ブランチルール: [S10c T-A05](../../.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc)
- 関連: [PK decode profiling](groth16-pk-decode-profiling.md) /
  [prepared-key memory](groth16-prepared-key-memory.md) /
  [ADR-0123](../adr/ADR-0123-groth16-prepared-key-memory-budget.md)

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。fixture の鍵は本番鍵ではなく、
> ceremony の成果物でもない。

## 1. 目的と範囲

T-A05 の目的は、既存の PK decode 負例が G1 の on-curve / 非subgroup を検査する一方で、
**G2 は非canonical 座標と infinity しか検査していなかった**不足を埋めることである。

追加したのは次の 1 点に限定する。

- canonical、on-curve、非infinity、かつ **prime-order subgroup 外**の G2 点を固定
  fixture として構成し、arkworks の型/API で独立性を assert する。
- その点を `b_g2_query` と VK の `beta_g2` / `gamma_g2` / `delta_g2` に差し替え、
  `prepare` が `INVALID_CURVE_POINT` (21) で拒否し、handle を発行せず、R05 の
  予約/bytes/count が回復することを確認する。
- 同じ slot を正しい G2 点に差し替えれば decode が成功する positive control を置き、
  失敗が slot/layout ではなく点の subgroup 性に由来することを示す。
- serial と `groth16-bls12381-parallel`（prover を含む正規 feature 組合せ）の両方で
  PK decode / Prepared Key 回帰を実行する。

`rustcrypto-ffi/src/*` は変更していない。実装欠陥は本作業では見つかっていない。

## 2. 対象 slot と既存 status

`RCG16B2K` envelope の G2 は 96 B（compressed）で、`load_key` は
`take_g2(allow_infinity = true)` → 全点を保持 → `Reader::finish()` の
`G1Affine::batch_check` → `G2Affine::batch_check` で一括検証する。

| slot | offset の求め方 | 非subgroup G2 を置いたときの status |
|---|---|---|
| `b_g2_query` 1 点 | `b_g2_query` の count 直後 | `INVALID_CURVE_POINT` (21) |
| `beta_g2` | `56 + circuit_len + 48` | 同上 (21) |
| `gamma_g2` | `beta_g2 + 96` | 同上 (21) |
| `delta_g2` | `gamma_g2 + 96` | 同上 (21) |

`gamma_g2` / `delta_g2` / `beta_g2` は VK の点だが、非subgroup は infinity ではないため
`vk_has_infinity`（`INVALID_CIRCUIT_DATA` (25)）ではなく、点検証の
`INVALID_CURVE_POINT` (21) で落ちる。infinity の VK slot が 25、非subgroup の VK slot が
21 になる status の区別は既存実装のままであり、本 test はその区別を固定する。

失敗時は `handle` に何も書かれず（0 のまま）、`prepared_memory_bytes()`、
`prepared_count`、`prepared_bytes` がすべて 0 であることを毎回確認する。

## 3. G2 fixture の構成

### 3.1 圧縮 layout

`ark-bls12-381` 0.5.0 の G2 compressed は 96 B で、先頭 48 B が `x.c1`、後続 48 B が
`x.c0`、flag は先頭 byte の上位 3 bit（`0x80` = compressed、`0x40` = infinity、
`0x20` = lexicographically largest y）にある。`read_g2_compressed` は

```text
x = Fq2::new(x.c0, x.c1)          // bytes[48..96] が c0
y = get_point_from_x_unchecked(x, is_lexicographically_largest)?.y
```

の順で点を復元する。`get_point_from_x_unchecked` は `x^3 + b` が平方剰余でなければ
`None` を返すため、**on-curve は復元の成立そのもの**であり、unchecked 経路が省略する
のは subgroup check だけである。

### 3.2 決定的な導出

`derived_non_subgroup_g2()`（test 内）は arkworks の型/API だけで次を実行する。

1. `c = 1, 2, ...` に対し `x = Fq2::new(Fq::from(c), Fq::from(0))` を作る。
2. `G2Affine::get_point_from_x_unchecked(x, false)`（y は lexicographically largest
   でない方）が `Some` を返す最初の `c` を採る。
3. `!is_zero()` かつ `!is_in_correct_subgroup_assuming_on_curve()` を満たすことを
   確認する。探索上限は 4096。

最初に条件を満たしたのは `c = 2`、すなわち `x = (c0 = 2, c1 = 0)` である。固定
fixture（192 hex）は次のとおり。

```text
8000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000002
```

先頭 byte が `0x80`（compressed、非infinity、y は lexicographically largest でない）、
`x.c1 = 0`、`x.c0 = 2` である。

### 3.3 独立性 assert

`non_subgroup_g2_bytes()` は fixture を使う前に、decode 実装とは独立に次を assert する。

| assert | 内容 |
|---|---|
| flag | `bytes[0] & 0xc0 == 0x80`（compressed かつ非infinity） |
| unchecked decode | `deserialize_compressed_unchecked` が成功し、reader が空 |
| on-curve | `point.is_on_curve() == true` |
| 非infinity | `!point.is_zero()` |
| 非subgroup | `!point.is_in_correct_subgroup_assuming_on_curve()` |
| checked decode | `deserialize_compressed` は `Err`（unchecked 成功＋on-curve なので、差は subgroup check のみ） |
| batch check | `G2Affine::batch_check([fixture])` は `Err`、`[generator]` は `Ok` |
| canonical | `serialize_compressed` の再出力が fixture と byte 一致 |
| 再現性 | 固定 hex が §3.2 の導出結果と byte 一致 |

このため fixture は「単なるランダム不正 bytes」でも「curve check で先に落ちる点」でも
ない。unchecked decode は成功し、`Reader::finish` の G2 batch check だけが拒否する。

## 4. 負例と status

`non_subgroup_g2_points_are_rejected_in_query_and_vk_slots` が追加した負例:

| 入力 | 期待 status | 追加確認 |
|---|---|---|
| `b_g2_query` = 非subgroup G2 | `INVALID_CURVE_POINT` (21) | handle 0 / memory 0 / count 0 / bytes 0 |
| `beta_g2` = 非subgroup G2 | 21 | 同上 |
| `gamma_g2` = 非subgroup G2 | 21 | 同上 |
| `delta_g2` = 非subgroup G2 | 21 | 同上 |

同じ失敗を `repeated_invalid_pk_does_not_panic_or_leak` に 32 回追加し、panic せず
予約が漏れないこと、その後の正常 `prepare` が再び reservation をちょうど課金すること
（rollback の回復）を確認する。既存の非subgroup G1 64 回・非canonical 32 回は維持。

## 5. positive control

同じ test 内で、負例と同一 offset の slot を **subgroup 内の G2 generator** に
差し替える。`b_g2_query` / `beta_g2` / `gamma_g2` / `delta_g2` のすべてで

- status `RUSTCRYPTO_OK`
- `prepared_memory_bytes() == estimate_prepared_memory(...).reservation_bytes`
- `prepared_bytes() == envelope 長`
- `prepared_count() == 1`
- release 後に memory / count / bytes が 0

を確認する。これは「slot の offset や周辺構造が壊れているために負例が落ちた」のでは
ないことの制御である。reservation と envelope 長は API から取得し、固定値を
hardcode しない。

infinity の配置も維持する。

- 既存: VK `gamma_g2` / IC 点が infinity → `INVALID_CIRCUIT_DATA` (25)。
- 既存: VK 外の `beta_g1` が infinity → `OK`（decode の契約）。
- 追加: G2 query（`b_g2_query`）が infinity → `OK`。query 点の infinity は decode の
  契約上許可される。

## 6. 既存検査の維持・補強

- 非canonical: G1 query の `x = p`、G2 query の `c0 = p` は従来どおり
  `INVALID_CURVE_POINT` (21)。
- 非subgroup G1: a_query の on-curve 非subgroup 点は従来どおり 21。
- truncated: 末尾 1 B / 24 B 欠落、31 B 未満は `INVALID_CIRCUIT_DATA` (25)。
- trailing: 末尾に 1 B、および末尾に **well-formed な G2 infinity 96 B** を追加した
  場合も 25。trailing は点として解釈されず、末尾残存として拒否される。
- digest / circuit mismatch: digest 1 bit 改変と別 circuit は `VERSION_MISMATCH` (32)。
- rollback: すべての失敗で memory / count / bytes が 0。直後の正常 `prepare` が
  reservation を再課金し、release で 0 に戻る。

## 7. 実行結果

環境: `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)`、
native `x86_64-unknown-linux-gnu`、`--release`、`--locked --no-default-features`。
対象 commit は `907f693bcc5b2b286be6d3941ca56799de968562`（測定時 working tree は
本 test と他 S10c 作業の未コミット変更を含む dirty）。

```sh
cd /application/rustcrypto-ffi
cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --test groth16_bls12381_pk_decode_negative
cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --test groth16_bls12381_pk_decode_negative
cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --test groth16_bls12381_prepared_memory
cd /application && git diff --check
```

| command | 結果 |
|---|---|
| PK decode negative（serial） | **5 passed / 0 failed / 0 ignored**（0.50 s） |
| PK decode negative（prover + parallel） | **5 passed / 0 failed / 0 ignored**（0.65 s） |
| prepared memory（serial） | **5 passed / 0 failed / 0 ignored**（0.74 s） |
| `git diff --check` | PASS（whitespace error なし） |

serial と parallel で test 本体・fixture・期待 status は同一である。parallel feature が
変えるのは `ark-serialize` の `Valid::batch_check` が rayon 上で走る点だけで、
G2 非subgroup の拒否 status は両者で 21、rollback も両者で 0 に戻る。

## 8. 判明した実装欠陥

なし。G2 非subgroup は既存の unchecked decode + 一括 batch check で正しく
`INVALID_CURVE_POINT` になり、予約・handle・envelope bytes の rollback も正しく
回復した。本 test は実装を変更せず、検査能力を追加しただけである。

## 9. 残課題 / NOT MEASURED / 非主張

- **未実施（T-A06 の範囲）**: G2 subgroup check を無効化する mutation を作り、本 test が
  FAIL する（killed）ことの確認。T-A05 は fixture と負例の追加までを対象とする。
- G1/G2 のその他の配列（`alpha_g1`、IC 点、`a_query` / `h_query` / `l_query` の全点）は
  個別に非subgroup を注入していない。G1 は a_query の 1 点、G2 は `b_g2_query` と VK 3
  slot で共有の batch check 経路を代表させる。配列ごとの個別点注入は NOT MEASURED。
- WASM / WASI / ICP（PocketIC）の PK decode は本 test の対象外（NOT MEASURED）。
  parallel feature は wasm で使わない。
- 本 test は single machine・single run の機能回帰であり、性能値ではない。
- 第三者 KAT、独立 cryptanalysis、外部監査、ceremony / key provenance は **NONE** の
  まま（Gate D）。
