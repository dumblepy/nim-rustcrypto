# H0d: 独立参照実装による Filecoin Poseidon KAT（BLS12-381 Fr）

状態: **evidence のみ**。ADR-0115 / H0d の技術検証の追加成果物であり、profile の承認、
production 利用、HP-5 の状態変更を意味しない。HP-5 は引き続き **unsupported**。

- 日付: 2026-12-11
- 対象 ADR: [ADR-0115 BLS12-381 hash profile の条件付き採用方針と技術検証](../adr/ADR-0115-bls12381-hash-profile-review.md)
- 親 evidence: [h0d-neptune-poc.md](h0d-neptune-poc.md)
- 実装: `examples/bls12381-hash-poc/src/reference.rs`、`tests/reference_kat.rs`
- 実装時点のリポジトリ HEAD: `65b3b78`

## 1. 何を「独立」と呼び、何を呼ばないか

本ドキュメントの KAT は **独立実装 KAT（independent implementation KAT）** である。
同じ profile を実装した 2 つの独立したコードパスが一致することを示すが、
**第三者機関・第三者実装が公開した KAT ではない**。

独立しているもの:

| 要素 | 実装 | 独立性 |
|---|---|---|
| permutation の round 関数 | `src/reference.rs` の `permute`（RC 加算 → S-box → MDS を仕様どおり逐次実行） | Neptune を呼ばない別コードパス |
| MDS 行列 | `filecoin_mds_matrix`（Cauchy 行列 `1/(i + t + j)` をローカル導出） | 定数表を Neptune からコピーしない |
| round constant 生成 | `GrainLfsr`（80-bit 初期化、再帰式、160 bit 破棄、self-shrinking、`>= p` 棄却）を仕様記述から実装 | Neptune の `generate_constants` を呼ばない |
| 入力 → 出力 | `permute([3, left, right])[1]` を自前で計算 | Neptune native / bellpepper gadget とは別経路 |

独立していないもの（意図的に共有・固定）:

- **parameter 選択**（`p`, `t=3`, `R_F=8`, `R_P=55`, `alpha=5`, domain tag 3）。
  これは Filecoin spec が定める profile であり、Neptune も同じ値を実装する。
  本 KAT は「別 profile の発見」ではなく「同じ profile の独立実装」である。
- **round constant の期待値の provenance は Neptune**。参照実装は Neptune の
  生成物を読まずに自前で 189 個を生成するが、その一致を確認する相手は
  Neptune 13.0.0 が生成した `PoseidonConstants::round_constants` である。
  したがって「round constant が Neptune から独立した第三者値である」とは主張しない。
- **canonical 変換**（`blstrs::Scalar` ↔ `arkworks::Fr`）は既存 PoC の
  `scalar_to_fr` / `fr_to_scalar` を共有する。KAT の比較は LE / BE hex でも
  固定しており、変換は比較の補助にすぎない。
- **暗号学的な安全性評価**は行っていない。round 数・margin の妥当性は
  [h0d-neptune-kat-audit.md](h0d-neptune-kat-audit.md) の担当で、本 KAT は
  「実装が一致する」ことだけを示す。

> 監査 mapping（ADBK 2020 → 13.0.0）、第三者 KAT、`R_P=55` の 128-bit margin 再評価は
> 本ドキュメントでも **NOT VERIFIED / NOT FOUND** のままである。本 KAT はそれらを
> 置き換えない。

## 2. 固定した profile

`neptune 13.0.0` の `PoseidonConstants::<blstrs::Scalar, U2>::new()` と一致する:

| 項目 | 値 |
|---|---|
| field | BLS12-381 scalar field `Fr` |
| modulus | `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` |
| width `t` | 3（arity 2 + capacity 1） |
| `R_F` / `R_P` | 8 / 55 |
| S-box | `x^5`（`alpha = 5`） |
| domain tag | 3（`2^2 - 1`, `HashType::MerkleTree`, padding なし） |
| output | permutation 後の `state[1]` |
| round constants | `(R_F + R_P) * t = 189` 個。Grain LFSR で生成 |
| MDS | Cauchy 行列 `M[i][j] = 1/(i + 3 + j)` |

round constant 生成の初期化（HadesHash `generate_parameters_grain` と同じ）:

- `field = 1`（2 bit）
- `sbox = 1`（4 bit、`x^5`）
- `n = 255`（12 bit）
- `t = 3`（12 bit）
- `R_F = 8`（10 bit）
- `R_P = 55`（10 bit）
- 30 bit の 1
- 再帰式 `b_{i+80} = b_{i+62} ⊕ b_{i+51} ⊕ b_{i+38} ⊕ b_{i+23} ⊕ b_{i+13} ⊕ b_i`
- 最初の 160 bit を破棄し、以降を self-shrinking で 1 bit ずつ出力
- 255 bit を big-endian 整数として読み、`>= p` なら棄却して次の候補へ

## 3. 実測した一致

### 3.1 round constants

独立実装が生成した 189 個を、Neptune の `round_constants` と index 0..188 で
全件比較し、**全一致**を確認した（`grain_lfsr_and_mds_match_neptune_generator`）。

- 先頭 (`rc[0]`) LE: `d8d36e9d000a32a7368b75a292ac1e50244abb1d8651bd237ae13afa4b069f66`
- 末尾 (`rc[188]`) LE: `5c5e3965e0abe00bb85b4dc28ee312ed84586e46057a911a3506ddd5a5bfdf60`

### 3.2 MDS 行列

`M = [[1/3, 1/4, 1/5], [1/4, 1/5, 1/6], [1/5, 1/6, 1/7]]` をローカル導出し、
Neptune の `mds_matrices.m` と全 9 要素が一致すること、および対称であることを確認した。

### 3.3 KAT（canonical little-endian hex）

入力は `Fr` の canonical little-endian 32 byte。出力も同じ表現。
`p-1` は `00000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73`。

| label | left (LE) | right (LE) | output (LE) |
|---|---|---|---|
| zeros | `0000…0000` | `0000…0000` | `d413460e7f14e58b413d1defe188d36fb761afe5c6a733db6c6f1931130bfe48` |
| zero_one | `0000…0000` | `0100…0000` | `ffe7029a363c202e9da6059d33a9fba661e1ef02d90f9e736ba5765ed7086539` |
| one_two | `0100…0000` | `0200…0000` | `bea95f3e83d91793d896586e724ec069769d6a43afcbab7b4d1f7f6506816f6d` |
| two_three | `0200…0000` | `0300…0000` | `9553565876a994af0f1951a6a9be1bee09395ca04b43807a335015eab3c05a1f` |
| p_minus_one_zero | `00000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73` | `0000…0000` | `0470012f90d18108293517b041d28065a350326d5fdc3eabde35c20d59672f55` |
| p_minus_one_p_minus_one | `00000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73` | 同左 | `db23584ec925eff92b24b7d749910d9cc8248dcccb70cbdb6c3206ac3c824c06` |
| random_looking_fixed | `8f1a3c5e7294b6d80f21436587a9cbed112233445566778899aabbccddee0102` | `00112233445566778899aabbccddeefffedcba98765432100f1e2d3c4b5a6902` | `fbedd3398d311f1c81870e930c1830b42f29755aa76cef1e956365f60d45af01` |

省略した `0000…0000` / `0100…0000` などは先頭 8 byte のみ表示したもので、
実際の test は 32 byte 全体を固定している（`tests/reference_kat.rs` の
`INDEPENDENT_KAT`）。

各 case について次を確認:

1. 独立参照実装の出力 == Neptune native の出力
2. 独立参照実装の出力 == bellpepper gadget を arkworks bridge に合成した出力
3. bridge の arkworks R1CS が satisfied
4. `permute([3, left, right])[1]` == `hash(left, right)`
5. canonical LE hex が上表に固定した値と一致

追加の conformance check: `hash(0, 1)` の big-endian 出力
`396508d75e76a56b739e0fd902efe161a6fba9339d05a69d2e203c369a02e7ff` は、
Neptune 13.0.0 の `hash_values_aux::<U2>` が固定している regression vector と一致する。
これは Neptune 自身の vector であり、第三者 KAT ではない。

## 4. 再現コマンドと実測結果

```sh
cd /application/examples/bls12381-hash-poc
cargo test --locked --test reference_kat
```

2026-12-11、rustc 1.99.1 / cargo 1.99.1、Linux x86_64 での実測:

- `tests/reference_kat.rs`: **3 passed / 0 failed**
  - `grain_lfsr_and_mds_match_neptune_generator`
  - `reference_matches_native_and_bridge_for_fixed_vectors`
  - `reference_kat_canonical_hex_is_pinned`
- warnings: 0

hex を再出力する場合:

```sh
cargo test --locked --test reference_kat -- --nocapture
```

## 5. 限界と NOT VERIFIED

| 項目 | status |
|---|---|
| 独立実装 KAT（本ドキュメント） | **AVAILABLE**（2 コードパス一致 + bridge 一致） |
| 第三者実装・第三者機関による KAT | **NOT FOUND**（本 KAT は該当しない） |
| round constant の第三者 provenance | **NOT VERIFIED**（期待値の比較相手は Neptune） |
| 監査 mapping（ADBK 2020 → 13.0.0 / HEAD） | **NOT VERIFIED**（未変更） |
| `t=3`, `R_P=55` の 128-bit margin 再評価 | **NOT VERIFIED**（未変更） |
| Nim 実装・Nim 側 KAT | **NOT VERIFIED** |
| WASM runtime / FFI | **NOT MEASURED**。今回の追加コードは native test のみ |
| release build の性能 SLA | **NOT CLAIMED**（参考値のみ、[h0d-neptune-poc.md](h0d-neptune-poc.md) 参照） |
| profile 承認・production readiness | **NOT CLAIMED** |

本 KAT の価値は「Neptune の native 実装と、仕様から別に書いた実装が同じ出力を出す」
ことの確認にある。Neptune のバグ・仕様解釈の誤り・監査上の問題を検出するものではない。
特に、両実装が同じ domain tag・同じ parameter 解釈を共有しているため、
profile 解釈そのものの正しさは依然として仕様・監査・第三者実装に依存する。

## 6. 参照

- 親 evidence: [h0d-neptune-poc.md](h0d-neptune-poc.md)
- 監査・残リスク: [h0d-neptune-kat-audit.md](h0d-neptune-kat-audit.md)
- ADR-0115: [ADR-0115 BLS12-381 hash profile の条件付き採用方針と技術検証](../adr/ADR-0115-bls12381-hash-profile-review.md)
- Poseidon paper: <https://eprint.iacr.org/2019/458>
- Filecoin Poseidon spec: <https://spec.filecoin.io/algorithms/crypto/poseidon>
- HadesHash parameter generator: <https://extgit.iaik.tugraz.at/krypto/hadeshash>
- Neptune 13.0.0: <https://github.com/lurk-lab/neptune/tree/bba4dc99e53e8a36b808afa8c2a80ffd4f7520b6>
