# S09b (BLS 部分): PRF 7 vector / Poseidon / Merkle32 の cross-runtime KAT

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental evidence**。本ドキュメントは #124 S09b のうち BLS12-381 /
Groth16 部分の KAT 一致を記録する。profile の承認、第三者 KAT、外部監査、
production 利用を意味しない。Gate D は未了のままである。

- 日付: 2026-12-12
- 対象: #124 S09b（BLS 部分）。P1（Goldilocks / Plonky3）と P2（Pasta /
  Zakura）は別担当・別ドキュメント。
- 対象 profile: `RCCIRB2/H3/Poseidon-keyed-sponge/v1`、BLS12-381 `Fr`、
  Poseidon `t=3` / `R_F=8` / `R_P=55` / `x^5` / domain tag `3`。
- KAT の出所: `rustcrypto-ffi/tests/groth16_bls12381_hash.rs` の
  `prf_kat_cases`（7 case）と Poseidon/Merkle の固定値（H0d / H3）。
- 関連: [t01-cross-runtime-kat.md](t01-cross-runtime-kat.md)、
  [prf-independent-kat.md](prf-independent-kat.md)、
  [h0d-independent-kat.md](h0d-independent-kat.md)、
  [h3-poseidon-prf.md](h3-poseidon-prf.md)。
- `docs/engineering/h6-t01-t14-evidence.md` は本作業では変更していない。
  最終的な証跡統合は S10 が行う。

## 1. 本ドキュメントの主張範囲

示すもの:

- Rust native、Rust R1CS gadget、Nim（canonical C ABI）、Node WASM、実
  Chromium Worker が、同じ canonical KAT 入力から同じ 32-byte `Fr` digest /
  root を出すこと。
- Nim では期待 digest を **public input に束縛した real prove/verify** を
  7 PRF vector、Poseidon 3 vector、Merkle32 参照 root で実行していること。
- Node / Chromium Worker では diagnostic export による **direct KAT** を
  実行し、Rust native の固定値と完全一致していること。

示さないもの:

- 第三者 KAT。**NOT FOUND** のままである（§5）。
- 暗号学的安全性、`R_P=55` の margin、profile 解釈の外部妥当性。
- P1/P2 の KAT（別担当）。proof の cross-runtime verify 行列（T13）は
  digest 一致の代替ではない。

## 2. 固定した PRF 7 vector

Rust test の literal は canonical **little-endian** hex。Nim / WASM の正規表現は
canonical **big-endian** hex。以下は同じ値を big-endian で示す（canonical 値の
byte 反転）。Rust native / 独立参照 `reference_prf` / R1CS gadget は元の
little-endian literal と比較している。

構築式（`ADR-0119`）:

```text
state  = [ key + CAP_TAG, domain, context ]
digest = Poseidon_filecoin(state)[1]
```

| # | label | key (BE) | domain (BE) | context (BE) | expected (BE) |
|---|---|---|---|---|---|
| 1 | `zero_key_and_inputs` | `00…00` | `00…00` | `00…00` | `2d760560a0179f6afb6c050cd4b7dfcf01e56eb7a388835356c2b6a62bf1c2b8` |
| 2 | `one_key` | `00…01` | `00…00` | `00…00` | `5dc82f0e980a0381665b6c1d5757dc25f2b367f93aca5f4e70229c0d27ff1666` |
| 3 | `p_minus_one_key` | `p-1` | `00…00` | `00…00` | `671cc2ad1cc7b58d50cac0f79db4c8312c2e665aa809f15e53757c075060a6ef` |
| 4 | `small_key_domain_context` | `00…01` | `00…02` | `00…03` | `5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048` |
| 5 | `negative_key_domain_context` | `p-1` | `00…01` | `p-2` | `0033af1f4f5c2e69e546dedde5a8c5e46fe2939bbd438df19b206ee13e59a80e` |
| 6 | `fixed_random_looking` | `0201eeddccbbaa998877665544332211edcba9876543210fd8b694725e3c1a8f` | `02695a4b3c2d1e0f1032547698badcfeffeeddccbbaa99887766554433221100` | `03695a4b3c2d1e0f1032547698badcfeffeeddccbbaa99887766554433221100` | `680a007072c8ac7ad00d5d35935be26a4702f60737347fca9da648ddf08cb321` |
| 7 | `negative_capacity_tag_key` | `33a9185a75ff290e6c5063073c45b20fca319fad6c6e62918ea8da98f9c7eea7` | `00…01` | `00…02` | `0106f5f58a687d47c68235834c3a46f843d253af0207f417409ad8e7db8d8e9b` |

`p` = `73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`。
`p-1` = `73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000`。
`p-2` = `73eda753299d7d483339d80809a1d80553bda402fffe5bfefffffffeffffffff`。
`CAP_TAG` は
`Fr::from_be_bytes_mod_order(b"RCG16B2/H3/Poseidon-keyed-sponge/PRF/capacity-tag/v1")`、
case 7 の key は `-CAP_TAG mod p`。

## 3. Poseidon / Merkle32 の参照値

Poseidon arity 2 は `permute([3, a, b])[1]`。H0d の固定 vector を big-endian で
示す。

| label | a (BE) | b (BE) | expected (BE) |
|---|---|---|---|
| `zeros` | `00…00` | `00…00` | `48fe0b1331196f6cdb33a7c6e5af61b76fd388e1ef1d3d418be5147f0e4613d4` |
| `one_two` | `00…01` | `00…02` | `6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be` |
| `p_minus_one_zero` | `p-1` | `00…00` | `552f67590dc235deab3edc5f6d3250a36580d241b01735290881d1902f017004` |

Merkle32 の参照 root は、既存 Nim `MerkleRootHex` と同じ固定 fixture:

```text
leaf       = 7
siblings   = [100, 101, ..., 131]        (level 0 first)
directions = 1 if level % 3 == 0 else 0  (0 = current left, 1 = current right)
root       = 7380346e644c7ac0783d8c80ce7bd2aa8697742d434e40db5966eb552faf78d6 (BE)
```

Rust の `native_merkle_root32` と R1CS `merkle_root32_var` が同じ fixture で
一致することは `merkle32_gadget_matches_native_for_all_left_all_right_and_mixed`
と `groth16_bls12381_hash_merkle32_matches_native` が確認している（all-left /
all-right / mixed を含む）。

## 4. runtime 別 matrix

| runtime | PRF 7 vector | Poseidon 3 vector | Merkle32 root | 比較方法 |
|---|---|---|---|---|
| Rust native (`native_prf` / `native_poseidon` / `native_merkle_root32`) | 一致 | 一致 | 一致 | test 内で LE hex literal と比較 |
| Rust R1CS gadget (`prf_keyed_sponge_var` / `poseidon_hash_var` / `merkle_root32_var`) | 一致 | 一致 | 一致 | gadget 出力 == native、`cs.is_satisfied()`、constraints 237 / 234 / 7584 |
| Rust 独立参照 (`reference_prf` / `reference_permute`) | 一致（7） | 下位 Poseidon 層は H0d で一致 | 下位 Poseidon 層で一致 | 同一 test 内の plain `Fr` 実装 |
| Nim（canonical C ABI の `prf` / `poseidon` / `merkle32` op） | 一致（7、real prove/verify） | 一致（3、real prove/verify） | 一致（real prove/verify） | 期待 digest を public input に固定し、prove 成功 + verifier 成功 |
| Node WASM（`prf_digest_hex` / `poseidon_digest_hex` / `merkle_root_hex`） | 一致（7） | 一致（3） | 一致 | `node-prove.cjs` が Rust native 固定値と完全一致を assert |
| Chromium Worker（同じ diagnostic export） | 一致（7） | 一致（3） | 一致 | `page.mjs` / `smoke.mjs` が Worker 実行で完全一致を assert |

補足:

- Rust R1CS は **proof ではない**。制約系の出力が native と一致し、
  `cs.is_satisfied()` であることを確認する制約レベル比較である。
- Nim は期待 digest を witness に注入していない。回路が `prf` / `poseidon` /
  `merkle32` の出力を計算し、それを public input と `enforceEqual` で束縛する。
  `prove` が成功し、canonical verifier が同じ public input で成功することを
  7 PRF / 3 Poseidon / 1 Merkle で確認する。
- Node / Chromium Worker は **direct KAT** であり、proof を生成・検証しない。
  diagnostic export は同じ Rust `native_prf` / `native_poseidon` /
  `native_merkle_root32` を呼ぶため、「WASM が同じ native 関数に到達できる」
  ことの確認であり、WASM 固有の別実装が独立に正しいことの証明ではない。
- `prf_digest_hex` / `poseidon_digest_hex` / `merkle_root_hex` は
  experimental browser prover crate の diagnostic/test export である。
  canonical C ABI（`docs/groth16-bls12381.h`）、`archives.json` の symbol
  所有、Nim wrapper、archive 分割には追加していない。`prove` / prepared-key
  cache（S08 の `verify` を含む）の semantics は変更していない。
- 引数・戻り値は canonical 32-byte big-endian hex。Poseidon は 2 個の `Fr`、
  Merkle は leaf 1 個 + siblings 32 個（1024 hex）+ directions 32 byte
  （`00`/`01`、64 hex）。長さ不正・非 hex・非canonical（`>= p`）・
  direction byte が 0/1 以外の場合は `JsValue` error になり、暗黙の mod p
  還元をしない。

## 5. KAT の分類（自己生成 / 同一 repo 別実装 / 第三者）

| 分類 | 本作業での例 | 第三者 KAT か |
|---|---|---|
| self-generated regression | Rust `prf_kat_cases` の 7 literal、Poseidon / Merkle の固定値 | **No** |
| independent implementation KAT | Rust test 内の `reference_prf` / `reference_permute`、`examples/bls12381-hash-poc` の独立参照 | **No**（同一リポジトリ内の別実装） |
| third-party KAT | なし | **NONE / NOT FOUND** |

したがって本 matrix は「同一 repo の複数 runtime と複数コードパスが同じ
canonical 値に到達する」ことの evidence であり、profile の外部妥当性や
安全性を第三者に保証するものではない。第三者 KAT、独立 cryptanalysis、外部
監査は Gate D の残課題である。

## 6. 実行した検証と結果

対象 HEAD: `b6a162e`（作業開始時点）。`git add` / `git commit` は実行していない。

| コマンド | 結果 |
|---|---|
| `cd web/groth16-bls12381-prover && cargo check --locked --target wasm32-unknown-unknown` | PASS（既存の `FR_LEN` unused warning のみ） |
| `bash ci/test_groth16_bls12381_web.sh` | PASS。Node WASM、Chromium 158 Worker、WASI、PocketIC 0.25.0 が実行され、T01 は 7 PRF + 3 Poseidon + Merkle で一致。NOT MEASURED なし。 |
| `bash ci/test_groth16_bls12381_prf_web.sh` | PASS。T10/H3 PRF fixture でも 7 PRF + 3 Poseidon + Merkle が一致し、cross-runtime matrix 9/9 PASS、`notMeasured: []`。 |
| `nim c -r --hints:off --warnings:off --path:src tests/algorithm/test_groth16_bls12381_prover.nim` | PASS（21 tests、0 failed）。7 PRF vector / Poseidon 3 vector / Merkle32 の real prove/verify を含む。 |
| `bash -n ci/test_groth16_bls12381_web.sh ci/test_groth16_bls12381_prf_web.sh` | PASS |
| `git diff --check` | PASS |

計測値は本実行のものであり、移植性や性能 SLA を意味しない。Node / WASM の
timing は browser の統計値ではなく、PocketIC は mainnet ではない。

## 7. 再現コマンド

```sh
# Rust native / R1CS / 独立参照（7 PRF + Poseidon + Merkle）
cd /application/rustcrypto-ffi
cargo test --locked --no-default-features --features groth16-bls12381-prover \
  --test groth16_bls12381_hash

# Nim（canonical C ABI、vendor archive の sync 後）
cd /application
nim c -r --hints:off --warnings:off --path:src \
  tests/algorithm/test_groth16_bls12381_prover.nim

# WASM compile
cd /application/web/groth16-bls12381-prover
cargo check --locked --target wasm32-unknown-unknown

# Node WASM / Chromium Worker / WASI / PocketIC（square fixture）
cd /application
bash ci/test_groth16_bls12381_web.sh

# T10/H3 PRF fixture でも同じ T01 KAT を記録
bash ci/test_groth16_bls12381_prf_web.sh
```

Nim の vendor archive が未同期の場合は、先に
`nim r --hints:off --warnings:off src/rustcrypto/tools/sync_local_rustcrypto_ffi.nim`
を実行する（`ci/test_groth16_bls12381.sh` は最終 gate でこれを行う）。

## 8. NOT MEASURED / 残課題

| 項目 | status |
|---|---|
| BLS PRF 7 vector（Rust native / R1CS / Nim / Node / Chromium Worker） | **一致**（本作業で実行） |
| Poseidon arity 2 の 0 / 1 / p-1（Rust / Nim / Node / Worker） | **一致**（本作業で実行） |
| Merkle32 参照 root（Rust / Nim / Node / Worker） | **一致**（本作業で実行） |
| expected public に束縛した real proof（Nim） | **一致**（7 PRF + 3 Poseidon + Merkle） |
| P1 / P2 の KAT | **別担当**（本ドキュメント対象外） |
| 第三者 KAT | **NOT FOUND**（Gate D 未了） |
| WASI / PocketIC での direct digest KAT | **NOT MEASURED**（両 runtime は proof verify のみ） |
| Chromium 以外の browser engine / mobile 実機 | **NOT MEASURED** |
| mainnet ICP | **NOT MEASURED**（PocketIC は local replica） |
| 暗号学的安全性・外部監査・ceremony/key provenance | **NOT CLAIMED**（Gate D） |

本ドキュメントは S09b の BLS 部分の完了 evidence であり、S09b 全体（P1/P2）や
PR Ready（G1–G5）を単独で完了させない。
