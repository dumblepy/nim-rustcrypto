# H3 T10: estimated / actual constraint counts（BLS12-381 `RCCIRB2`）

状態: **実装済み（experimental、evidence 記録）。** T10 composite の
`cs.num_constraints()` を fixture と evidence に自動記録する。production /
独立監査 / 実資産利用は未承認（Gate D）。

- 日付: 2026-12-11
- 対象ブランチ: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- 関連: [H3 Poseidon PRF](h3-poseidon-prf.md) /
  [ADR-0119](../adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md) /
  [H1/H2 RCCIRB2](h1-h2-rccirb2-experimental.md) /
  [T01–T14 evidence](h6-t01-t14-evidence.md)

## 1. 目的

T10（2 real Merkle32 + 2 PRF + u128 2-in/2-out conservation の単一 proof）は、
これまで fixture に **builder の estimated 値だけ**を出力していた。actual
`cs.num_constraints()` は test の frozen assert（21,212）と core 報告にしか
存在せず、生成物からは確認できなかった。

本変更では evidence/test 用の公開 helper を追加し、fixture 生成時に actual を
自動取得・記録する。これにより、fixture を見るだけで estimated と actual の
両方、および 32,768 cap の余裕を確認できる。

本 doc は constraint count の記録方法と実測値のみを扱う。benchmark の再測定や
性能値の更新は扱わない。

## 2. estimated と actual の意味

| 値 | 定義 | 用途 |
|---|---|---|
| estimated | `Circuit::estimated_constraints()`。builder が opcode ごとの保守的コスト（`PRF_CONSTRAINTS = 237`、`MERKLE32_CONSTRAINTS = 7,584`、range は 768 など）を加算した値 | 回路構築時の cap 判定。実際より大きくなる方向に保守的 |
| actual | `ConstraintSystem::num_constraints()`。`Assigned::generate_constraints` を実行した後の実制約数 | 実際の R1CS サイズ。setup/prove の domain と PK サイズに影響 |

estimated は builder が op 追加時に `MAX_CONSTRAINTS` を超えないことを保証する
ために使われ、actual は合成後の最終値である。actual が estimated を超える場合
は builder の保守性が破綻しているため、evidence として両方を記録する。

## 3. T10 実測値

| 項目 | 値 |
|---|---:|
| estimated (`Circuit::estimated_constraints()`) | **21,808** |
| actual (`cs.num_constraints()`) | **21,212** |
| cap (`MAX_CONSTRAINTS`) | **32,768** |
| cap までの余裕（actual） | **11,556** |

内訳（actual）:

- 2 × Merkle32: 2 × 7,584 = 15,168
- 2 × PRF: 2 × 237 = 474
- 2 × `bounded_sum`（u128）と 6 `equal` binding: 残り 5,570
- 合計 21,212

estimated との差 596 は、range gadget が保守的な 768-per-range 見積りより
安いことによる。全 lane が入力変数の PRF 単体（public binding なし）の actual は
**237** で、`PRF_CONSTRAINTS` と一致する。

### 3.1 PRF circuit（constant + PRF + equal）の actual

bench の `prf` case は、domain を回路定数にし、key/context を private、PRF
出力を public に 1 本 binding する回路である。builder estimate は **240**
（constant 1 + PRF 237 + equal 2）。実際に `circuit_constraint_count` で測ると
**235** になる。

| 要素 | estimated | 実測 actual | 差 |
|---|---:|---:|---:|
| constant（domain） | 1 | **0** | -1 |
| PRF（constant-domain keyed sponge） | 237 | **234** | -3 |
| public `equal` binding | 2 | **1** | -1 |
| 合計 | **240** | **235** | **-5** |

- constant op は `FpVar::Constant` を返すだけで R1CS 制約を追加しない（0）。
- PRF は domain lane が定数なので、最初の full round で domain lane の
  `x^5` が定数畳み込みされ、3 制約少ない **234** になる。以降の round は
  MDS 混合で lane が variable に戻るため、他の 2 lane と同じコストになる。
- `equal` は PRF 出力と public input の間の 1 本の線形制約で **1**。
- したがって estimated 240 は保守的で、actual 235 は cap 32,768 に対して
  十分な余裕がある。

## 4. fixture の新フィールド

`examples/groth16_bls12381_prf_fixture.rs` は次の行を出力する。既存の
`ESTIMATED_CONSTRAINTS` 行は互換性のため残す。

```text
ESTIMATED_CONSTRAINTS=21808
CONSTRAINTS_ESTIMATED=21808
CONSTRAINTS_ACTUAL=21212
```

- `CONSTRAINTS_ESTIMATED`: builder の conservative estimate。
- `CONSTRAINTS_ACTUAL`: `circuit_constraint_count` で取得した実測値。
- fixture 生成時は `estimated <= 32768`、`actual <= 32768`、
  `actual == 21212` を assert する。actual は T10 の frozen measurement であり、
  synthesis を変更した場合は意図的に更新する。

生成例（test-only、固定 seed）:

```sh
cd rustcrypto-ffi
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_prf_fixture -- \
  /tmp/opencode/h3_prf_fixture_constraints.hex
```

生成物の先頭:

```text
# WITNESS is test-only fixture data. Do not reuse any value.
PROFILE=rccirb2-h3-poseidon-keyed-sponge-prf
SETUP=development-fixed-seed-NOT-PRODUCTION
ESTIMATED_CONSTRAINTS=21808
CONSTRAINTS_ESTIMATED=21808
CONSTRAINTS_ACTUAL=21212
```

CIRCUIT 836 B / VK 676 B / PROOF 276 B / PK 6,203,284 B / INPUTS 160 B /
WITNESS 4,480 B は従来 fixture と同一。

## 5. helper API

`groth16_bls12381_prover` に次を追加した。

```rust
pub fn circuit_constraint_count(
    circuit: &Circuit,
    public: &[u8],
    private: &[u8],
) -> Result<usize>
```

- `public` / `private` は canonical 32-byte big-endian `Fr` の連結。
- 長さと canonical encoding は proving path と同じ `fields` /
  `secret_fields` で検証する。不正時は `RUSTCRYPTO_ERR_INVALID_LENGTH` または
  `RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT` を返す。
- 既存 `Assigned` を構築して `generate_constraints` を 1 回実行し、
  `cs.num_constraints()` を返す。合成失敗は
  `RUSTCRYPTO_ERR_INVALID_WITNESS`、cap 超過は
  `RUSTCRYPTO_ERR_RESOURCE_LIMIT`。
- witness は `Assigned` の `Drop` と `WipeAssignment` で zeroize する。呼び出し
  元が渡した `public` / `private` バッファの所有権・zeroize は呼び出し元の責任。
- **証明は生成しない。** setup/prove/verify、鍵 material、PK/VK/proof envelope
  には触れない。本番経路の挙動は変更しない。

### 主張しないこと

- この helper は evidence/test 用であり、証明生成・検証の代替ではない。
- actual count は「この回路定義とこの synthesis 実装」に対する測定値であり、
  将来の synthesis 変更に対して固定値ではない。
- 32,768 cap の安全性や production 承認を主張しない。
- T10 の証明生成・検証を再実行した evidence ではない（既存 T10 test の frozen
  assert を維持）。

## 6. 再現コマンドと結果

lib unit test（prover のみ）:

```sh
cd rustcrypto-ffi
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --lib groth16_bls12381_prover
```

結果: **10 passed; 0 failed**（152.43 s）。

helper の fast test（T10 は実行しない）:

```sh
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prover \
  prf_constraint_count_helper_matches_num_constraints
```

結果: **1 passed; 0 failed**（0.17 s）。PRF-only 回路で
`circuit_constraint_count` が直接合成した `cs.num_constraints()` と一致し、
`PRF_CONSTRAINTS = 237` であることを assert する。長さ不正も
`RUSTCRYPTO_ERR_INVALID_LENGTH` で拒否することを確認する。

bench `prf` case（constant + PRF + equal）の fast test:

```sh
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prover \
  prf_constant_circuit_constraint_count_matches_estimate
```

結果: **1 passed; 0 failed**（0.16 s）。estimated 240 / actual 235 と、
内訳（constant 0、constant-domain PRF 234、equal 1）を assert する。

fixture 生成:

```sh
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_prf_fixture -- \
  /tmp/opencode/h3_prf_fixture_constraints.hex
```

結果: `CONSTRAINTS_ESTIMATED=21808`、`CONSTRAINTS_ACTUAL=21212`。

T10 本体（`t10_two_merkle_two_prf_u128_conservation_single_proof`）は 30 分級
のため本変更では再実行しない。既存 test の `assert_eq!(actual, 21212)` は
そのまま維持する。
