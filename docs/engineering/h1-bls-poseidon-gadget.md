# H1/H2: BLS12-381 Poseidon gadget core と Merkle32（experimental）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **V2-CUTOVER 追記（2026-12-11）:** 本文の `groth16-bls12381-hash` feature と
> v2 専用 module 名は履歴である。現在は [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md)
> により `RCCIRB2` / `RCG16B2K/P/V` が唯一の正規実装で、hash gadget は
> `groth16-bls12381-prover` feature に統合され `groth16_bls12381_hash` として
> 公開される。旧 feature/module は再導入しない。

状態: **experimental gadget core 実装済み / evidence のみ**。IR・capability・builder・
C ABI・Nim・WASM への統合は未実施であり、production / audit 済みという主張ではない。
`RCCIRB1` revision 1 の parser / semantics と既存 C ABI は変更していない。

- 日付: 2026-12-10
- 対象ブランチ: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- 関連: [ADR-0116](../adr/ADR-0116-experimental-hash-profile-selection.md)、
  [H0b](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md)、
  [H0d PoC](h0d-neptune-poc.md)、
  [H0d 独立実装 KAT](h0d-independent-kat.md)
- 実装:
  - `rustcrypto-ffi/src/groth16_bls12381_hash.rs`
  - `rustcrypto-ffi/tests/groth16_bls12381_hash.rs`
  - `rustcrypto-ffi/Cargo.toml`（`groth16-bls12381-hash` feature のみ追加）
  - `rustcrypto-ffi/src/lib.rs`（feature-gated module 宣言のみ）

## 1. スコープと非主張

実施したこと:

- 選定済み Filecoin / Neptune Poseidon profile の定数を `neptune 13.0.0` から取得し、
  `ark_bls12_381::Fr` に変換して固定した。
- permutation 全体を arkworks `FpVar` の square / multiply / add 制約で実装した。
  host 側で native hash を計算して witness に詰める経路は存在しない。
- 2 入力 hash gadget（`poseidon_hash_var`）と固定 depth 32 Merkle gadget
  （`merkle_root32_var`）を実装した。
- native Neptune との一致、R1CS satisfied、constraint 数、negative constraints、
  canonical 変換境界を integration test / unit test で確認した。
- 既存 default build（`full`）が壊れないことを `cargo check --locked --lib` で確認した。

主張しないこと:

- **IR / capability / typed builder / RCCIRB1 revision 2 / C ABI / Nim / WASM / ICP は
  未統合**。既存の `Circuit::poseidon` / `merkle_root` は引き続き
  `UnsupportedCapability` を返す（`groth16_circuit.rs` は未変更）。
- 新しい C ABI symbol は追加していない。prover archive の分割・manifest も未変更。
- 本実装は **独立した第三者 KAT ではない**。H0d の independent implementation KAT
  （同一リポジトリ内の別コードパス）を upstream evidence として利用している。
- 暗号学的 margin（`R_P=55` の 128-bit 再評価）、ADBK audit mapping、key ceremony、
  production 承認は Gate D の残課題であり、本ドキュメントはそれらを置き換えない。
- 性能・resource cap・cross-runtime は測定していない（constraint 数のみ記録）。

## 2. exact profile

`neptune 13.0.0` の
`PoseidonConstants::<blstrs::Scalar, U2>::new()` と一致する。

| 項目 | 値 |
|---|---|
| field | BLS12-381 scalar field `ark_bls12_381::Fr` |
| modulus | `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` |
| width `t` | 3（arity 2 + capacity 1） |
| full rounds `R_F` | 8（前半 4 + 後半 4） |
| partial rounds `R_P` | 55 |
| S-box | `x^5`（`alpha = 5`） |
| domain tag | 3（`HashType::MerkleTree`, `2^arity - 1`, padding なし） |
| output | `state[1]` |
| round constants | `(R_F + R_P) * t = 189` 個（Grain LFSR 生成） |
| MDS | Cauchy 行列 `M[i][j] = 1 / (i + 3 + j)` |

round ordering は Neptune の `hash_correct` と同じ:

```text
full round × 4
partial round × 55
full round × 4
```

- full round: 全 lane に round constant を加算 → 全 lane に `x^5` → MDS 乗算
- partial round: 全 lane に round constant を加算 → lane 0 のみ `x^5` → MDS 乗算

hash の初期状態は `[3, input0, input1]`、出力は `state[1]`。

## 3. 依存と provenance

`Cargo.toml` に experimental feature を 1 つ追加した。`full` には含めていない。

```toml
groth16-bls12381-hash = [
  "groth16-bls12381-prover",
  "dep:neptune",
  "dep:blstrs",
  "dep:generic-array",
  "dep:ark-r1cs-std",
]
```

- `neptune = { version = "=13.0.0", default-features = false, features = ["arity2"] }`
- `blstrs = { version = "0.7", default-features = false }`
- `generic-array = { version = "0.14", default-features = false, optional = true }`

`generic-array` は Neptune の constants 型が要求する `typenum::U2` を名前解決するためだけに
追加した（別途 `typenum` を直接依存にしない）。`generic-array` 自体は既存 lock に存在する
0.14.9 を再利用している。

`Cargo.lock` の差分は **追加のみ**（93 insertions / 0 deletions）。新規に解決された package:

| package | version | checksum |
|---|---|---|
| `neptune` | 13.0.0 | `06626c9ac04c894e9a23d061ba1309f28506cdc5fe64156d28a15fb57fc8e438` |
| `blstrs` | 0.7.1 | `7a8a8ed6fefbeef4a8c7b460e4110e12c5e22a5b7cf32621aae6ad650c4dcf29` |
| `bellpepper` | 0.4.1 | `9ae286c2cb403324ab644c7cc68dceb25fe52ca9429908a726d7ed272c1edf7b` |
| `bellpepper-core` | 0.4.0 | `1d8abb418570756396d722841b19edfec21d4e89e1cf8990610663040ecb1aea` |
| `blake2s_simd` | 1.0.5 | `2380c0236432f7b22a70229df30f218f5293870c056beb76f5ca068e3273a366` |
| `byte-slice-cast` | 1.2.3 | `7575182f7272186991736b70173b0ea045398f984bf5ebbb3804736ce1330c9d` |
| `trait-set` | 0.3.0 | `b79e2e9c9ab44c6d7c20d5976961b47e8f49ac199154daa514b77cd1ab536625` |

既存 package（`generic-array 0.14.9`, `ff 0.13.1`, `arrayvec`, `constant_time_eq`,
`pasta_curves`, `log`, `serde` など）の version は変更していない。

## 4. 実装経路

`FilecoinPoseidonParams::from_neptune()`:

1. `PoseidonConstants::<blstrs::Scalar, U2>::new()` を生成。
2. arity 2 / width 3 / `R_F=8` / `R_P=55` / half full rounds 4 /
   `HashType::MerkleTree` / domain tag 3 をすべて検証。1 つでも違えば
   `PoseidonGadgetError::InvalidProfile` で fail closed。
3. `round_constants`（189 個）と `mds_matrices.m`（3x3）を
   `Scalar::to_bytes_le()` → `Fr::from_le_bytes_mod_order` で変換。
4. 変換後の定数を `FilecoinPoseidonParams` に固定。

`poseidon_hash_var(cs, [a, b])`:

- `state = [FpVar::constant(3), a, b]`。
- full round: `(state[i] + rc)`, `x^2`, `x^4`, `x^5 = x^4 * x`、MDS。
- partial round: 全 lane に定数加算、`state[0]` のみ `x^5`、MDS。
- MDS の係数は定数なので `mul_constant` となり、linear combination のみで制約は増えない。
- 出力は constrained な `FpVar` で、`state[1]` を返す。
- 呼び出し側が `enforce_equal` で public input に束縛する。

`merkle_root32_var(leaf, siblings, directions)`:

```text
node = leaf
for i in 0..32:
    left  = directions[i].select(siblings[i], node)
    right = directions[i].select(node, siblings[i])
    node  = Poseidon([left, right])
root = node
```

- `directions[i] == 0`: current が左。
- `directions[i] == 1`: current が右。
- level 0 が leaf 隣接。
- `Boolean` の booleanity（`(1-d)*d = 0`）は arkworks の
  `Boolean::new_witness` が R1CS に追加する。`FpVar` を直接 direction として
  渡す API は型レベルで存在しない。

## 5. constraint 数（実測）

integration test で `ConstraintSystemRef::num_constraints()` を記録した。

| gadget | 条件 | constraints |
|---|---|---|
| Poseidon | 両入力を witness として割当 | **234** |
| Merkle32 | depth 32、siblings witness、directions を `Boolean::new_witness` | **7584** |

Poseidon の内訳:

- 名目値は `8 full * 3 lane * 3 mul + 55 partial * 3 = 237`。
- 最初の full round の lane 0 は初期値が定数 domain tag `3` のため、
  arkworks が S-box を定数畳み込みし **3 constraints を削減**する。
- したがって witness 入力時は 234。定数入力のみの場合は全演算が定数畳み込みされる
  （本テストでは測っていない）。

Merkle32 の内訳:

- 各 level: Poseidon 234 + left/right select 2 = 236。
- 32 level: 7552。
- 32 個の direction の booleanity 制約: 32。
- 合計 7584。

（旧 BN254 profile の cost table は流用していない。）

## 6. テスト

実行コマンドと結果:

```sh
cd /application/rustcrypto-ffi

cargo test --locked --no-default-features --features groth16-bls12381-hash \
  --test groth16_bls12381_hash
# running 6 tests ... test result: ok. 6 passed; 0 failed

cargo test --locked --no-default-features --features groth16-bls12381-hash \
  --lib groth16_bls12381_hash
# running 4 tests ... test result: ok. 4 passed; 0 failed

cargo check --locked --lib
# Finished `dev` profile ...（default `full` build に回帰なし）
```

integration test の内容:

| テスト | 内容 |
|---|---|
| `poseidon_gadget_matches_native_neptune` | `0/0`, `1/2`, `p-1/0`, 固定 random-looking 入力で gadget == native Neptune。出力は H0d KAT の canonical LE hex に一致。各ケースで satisfied / 234 constraints。 |
| `poseidon_gadget_rejects_wrong_output_and_wrong_input` | 誤った期待出力を `enforce_equal` → unsatisfied。誤入力を witness し、正しい入力の native hash に束縛 → unsatisfied。 |
| `merkle32_gadget_matches_native_for_all_left_all_right_and_mixed` | all-left / all-right / mixed で gadget root == native root。satisfied / 7584 constraints。 |
| `merkle32_gadget_rejects_wrong_sibling_direction_and_root` | 誤 sibling、1 level の誤 direction、誤 root を `enforce_equal` → それぞれ unsatisfied。 |
| `non_boolean_direction_is_rejected_by_boolean_constraints` | `FpVar` 値 2 に対する `(1-d)*d = 0` が unsatisfied。`Boolean` を 2 に束縛する経路も unsatisfied。API が `Boolean` のみを受け取ることを明記。 |
| `canonical_conversion_boundaries` | `0`, `1`, `p-1` の `Fr` ↔ `Scalar` roundtrip。`p` は canonical decoder が拒否（`None`）。 |

unit test（lib）:

- profile の rounds / domain tag / 189 constants / Cauchy MDS の一致
- gadget 出力と native の一致、234 constraints
- canonical 境界
- Merkle32 と native の一致、7584 constraints

## 7. upstream evidence（H0d KAT）

本実装の期待値は Neptune native と、H0d の independent implementation KAT に依拠する。

- [h0d-independent-kat.md](h0d-independent-kat.md): 公開仕様から別コードパスで書いた
  permutation / Cauchy MDS / Grain LFSR が Neptune 13.0.0 と一致。
  `0/0`, `0/1`, `1/2`, `2/3`, `p-1/0`, `p-1/p-1`, random-looking の
  canonical LE hex を固定。
- [h0d-neptune-poc.md](h0d-neptune-poc.md): Neptune native と bellpepper gadget、
  arkworks bridge の一致、canonical 変換境界、lifecycle / thread isolation。
- 実装: `examples/bls12381-hash-poc/`。

限界（H0d と同じ）:

- これは **third-party KAT ではない**。round constant の provenance は Neptune。
- 監査 mapping、`R_P=55` の 128-bit margin 再評価、production 承認は未了（Gate D）。

## 8. 未統合・残タスク

- 新 IR revision / capability bit / opcode と parser の fail-closed 対応。
- typed builder（Rust / Nim）と cost estimator。
- `RCCIRB1` revision 1 とは別の wire contract、PK/VK/circuit digest への
  field/hash/gadget semantics の束縛。
- C ABI、prover archive、manifest、verify-only archive isolation。
- Browser/WASM/Worker、WASI、ICP/PocketIC。
- H3 PRF、2 Merkle32 + 2 PRF + u128 value conservation の composite。
- T01–T14 の残り、性能・resource cap・cross-runtime 実測。
- Gate D（外部監査、独立暗号レビュー、ceremony/key provenance、release 承認）。

本ドキュメントの constraint 数と test 結果は、上記が未了の experimental gadget core に
対するものだけを示す。
