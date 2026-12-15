# T01: 同一 KAT の Rust native / Rust R1CS / Nim / WASM 直接比較

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental evidence**。R07 の作業成果物であり、profile の承認、第三者 KAT、
外部監査、production 利用を意味しない。Gate D は未了のままである。

- 日付: 2026-12-12
- 対象: #124 R07 / T01
- 対象 profile: `RCCIRB2/H3/Poseidon-keyed-sponge/v1`（BLS12-381 `Fr`）
- KAT の出所: `rustcrypto-ffi/tests/groth16_bls12381_hash.rs` の `prf_kat_cases`
  （Rust native 値。同 test 内の独立参照実装 `reference_prf` とも一致）
- 関連: [h0d-independent-kat.md](h0d-independent-kat.md)（下位の Poseidon 層）、
  [h3-poseidon-prf.md](h3-poseidon-prf.md)、
  [h3-cross-runtime-matrix.md](h3-cross-runtime-matrix.md)（proof の cross-runtime verify）

## 1. T01 の要求と本ドキュメントの主張範囲

T01 は「同一の独立 KAT を Rust native / Rust R1CS gadget / Nim / WASM で**直接比較**する」
ことを要求する。既存 proof を別 runtime で verify できたことは、digest 計算そのものの
一致を意味しないため、T01 の代替にしない。

本ドキュメントが示すもの:

- 同じ入力・同じ profile/domain/encoding から、4 経路が同じ 32-byte digest を出すこと。
- Rust では native と R1CS gadget を同じ test 内で比較していること。
- Nim と WASM は同じ KAT 期待値に直接到達していること。

本ドキュメントが示さないもの:

- **第三者 KAT は未取得**（`NOT FOUND`）。ここでの KAT は「リポジトリ内の独立実装
  KAT + 固定 regression vector」であり、外部実装・外部機関が公開した値ではない。
- proof の cross-runtime verify（Node/Worker × native/WASI/PocketIC）は T13 の evidence
  であり、T01 の代替ではない。
- 暗号学的安全性、`R_P=55` の margin、profile の正しさの再評価。

## 2. 固定した KAT（値は Rust test から引用）

入力・出力は BLS12-381 `Fr`。Rust test の literal は canonical **little-endian** hex、
Nim と WASM の正規表現は canonical **big-endian** hex である。canonical 値では
LE ↔ BE は単純な byte 反転であり、以下の表は同じ値を両表現で示す。

Rust test の `prf_kat_cases` は 7 case を固定している。うち 2 case を 4 runtime 共通の
比較対象にする（残り 5 case は Rust native / 独立参照 / R1CS gadget の 3 経路で比較）。

| # | label | key (BE, 先頭 8 byte) | domain | context | output (BE, 64 hex) |
|---|---|---|---|---|---|
| A | `small_key_domain_context` | `0000000000000000…01` | `…02` | `…03` | `5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048` |
| B | `zero_key_and_inputs` | `0000…0000` | `0000…0000` | `0000…0000` | `2d760560a0179f6afb6c050cd4b7dfcf01e56eb7a388835356c2b6a62bf1c2b8` |

同じ値の Rust literal（little-endian、`prf_kat_cases` の引用）:

| # | output (LE, 64 hex) |
|---|---|
| A | `48905a30ddc0baee75acc73102661d18b2c6d62f44dac27206621e2ccad78550` |
| B | `b8c2f12ba6b6c256538388a3b76ee501cfdfb7d40c056cfb6a9f17a06005762d` |

構築式（全 runtime 共通、`docs/adr/ADR-0119`）:

```text
state = [ key + CAP_TAG, domain, context ]
digest = Poseidon_filecoin(state)[1]      # t=3, R_F=8, R_P=55, x^5
```

`CAP_TAG = Fr::from_be_bytes_mod_order(b"RCG16B2/H3/Poseidon-keyed-sponge/PRF/capacity-tag/v1")`。
zero key は high-level key policy では拒否されるが、circuit と native は canonical key として
受理する（`validate_prf_key` は caller-side policy）。KAT B はその境界の固定でもある。

## 3. 4 runtime の直接比較 matrix

| runtime | 経路 | case A | case B | 比較方法 |
|---|---|---|---|---|
| Rust native | Neptune 13.0.0 native `native_prf` | 一致 | 一致 | test 内で LE hex を literal と比較 |
| Rust R1CS gadget | `prf_keyed_sponge_var`（arkworks `FpVar`） | 一致 | 一致 | gadget 出力 == native == literal、`cs.is_satisfied()`、constraints 237 |
| Nim | canonical C ABI の `prf` op（prover circuit） | 一致 | 一致 | 期待 digest を public input に固定し、prove 成功 + verifier 成功 |
| WASM（Node） | `prf_digest_hex` diagnostic export | 一致 | 一致 | `node-prove.cjs` が literal と完全一致を assert |
| WASM（Chromium Worker） | 同上（Worker `prfKat` op） | 一致 | 一致 | `page.mjs` / `smoke.mjs` が literal と完全一致を assert |

補足:

- Rust native / R1CS の 7 case は
  `groth16_bls12381_prf_independent_kat_native_and_r1cs_equality` と
  `prf_gadget_matches_native_kat_and_constraints`。後者は 7 case すべてで
  gadget 出力 == native を確認し、`PRF_CONSTRAINTS = 237` を検査する。
- Nim は `tests/algorithm/test_groth16_bls12381_prover.nim` の
  `PRF KAT roundtrip through the canonical verifier`。`PrfKatHex` / `PrfZeroKatHex`
  （上表の BE 値）を公開入力に固定し、witness `[domain, key, context]` から
  `prf` op を実行した proof が canonical verifier を通ることを確認する。期待値は
  witness に注入されず、回路の出力として拘束される。
- WASM の `prf_digest_hex` は experimental browser prover crate の
  **diagnostic/test export** である。canonical C ABI（`docs/groth16-bls12381.h`）にも
  `archives.json` の symbol 所有にも追加していない。`prove` / prepared-key cache の
  semantics は変更していない。
- WASM は引数・戻り値とも canonical 32-byte big-endian hex。長さ不正・非 hex・
  非canonical（`>= p`）は `JsValue` error になり、暗黙の mod p 還元をしない。
  Node/Worker の検査では `0xff`×32（非canonical）と長さ/hex 不正の拒否も確認する。

## 4. 再現コマンド

Rust native / R1CS / 独立参照 KAT:

```sh
cd /application/rustcrypto-ffi
cargo test --locked --features groth16-bls12381-prover --test groth16_bls12381_hash
```

Nim（`ci/test_groth16_bls12381.sh` と同じ build/リンク前提）:

```sh
cd /application
nim c -r --hints:off --warnings:off --path:src \
  tests/algorithm/test_groth16_bls12381_prover.nim
```

WASM のコンパイル検査（Node/Worker 実行は下の CI script が行う）:

```sh
cd /application/web/groth16-bls12381-prover
cargo check --locked --target wasm32-unknown-unknown
```

Node WASM / Chromium Worker / WASI / PocketIC（square fixture）:

```sh
cd /application
bash ci/test_groth16_bls12381_web.sh
```

T10/H3 PRF fixture で同じ Web pipeline と T01 KAT を記録する場合:

```sh
cd /application
bash ci/test_groth16_bls12381_prf_web.sh
```

`ci/test_groth16_bls12381_web.sh` は `node-measurements.json` の
`node.t01Kat` を検査し、Chromium が利用可能な場合は
`browser-measurements.json` の `t01Kat` も独立に検査する。
`ci/test_groth16_bls12381_prf_web.sh` は T10 evidence JSON に
`t01Kat.node` / `t01Kat.chromiumWorker` を記録し、Node は必須、Chromium は
実行された場合に一致を assert する。

## 5. 限界（未測定・未取得を明示）

| 項目 | status |
|---|---|
| Rust native vs literal（7 case） | **一致**（test 実行で確認） |
| Rust R1CS vs native（7 case、237 constraints） | **一致**（test 実行で確認） |
| Rust 独立参照 vs native（7 case） | **一致**（test 実行で確認） |
| Nim direct KAT（2 case） | **一致**（既存 test。本作業では変更なし） |
| WASM `prf_digest_hex` direct KAT（2 case） | **一致**（Node / Chromium Worker の CI 検査） |
| 第三者実装・第三者機関の KAT | **NOT FOUND**（Gate D 未了） |
| proof の cross-runtime verify | T13 の evidence。T01 の代替ではない |
| 性能・SLA | 対象外（本 KAT は digest 一致のみ） |
| production readiness / 監査 | **NOT CLAIMED** |

WASM の KAT は「ブラウザ prover crate が同じ native 関数を呼べる」ことの確認であり、
WASM 固有の最適化や別実装が独立に正しいことの証明ではない。第三者 KAT が得られるまで、
本 matrix は independent-implementation KAT の範囲に留まる。
