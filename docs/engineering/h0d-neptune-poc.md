# H0d — Neptune / Filecoin Poseidon 隔離 PoC（BLS12-381 Fr）

状態: **PoC 実施済み / evidence のみ**。ADR-0115 の H0d に対する技術検証の一部であり、
hash profile の採用承認、監査完了、production 利用、HP-5 の状態変更を意味しない。
HP-5 は引き続き **unsupported**。独立 KAT / 監査 mapping は別成果物
`h0d-neptune-kat-audit.md`（本ドキュメントの対象外）で扱う。

- 日付: 2026-12-10
- 対象 ADR: [ADR-0115 BLS12-381 hash profile の条件付き採用方針と技術検証](../adr/ADR-0115-bls12381-hash-profile-review.md)
- 実装: `examples/bls12381-hash-poc/`
- リポジトリ HEAD: `232a9219a076ae3c0d072d25768e3257ab3358e4`

## スコープと非主張

実施したこと:

- Neptune 13.0.0 の `PoseidonConstants::<blstrs::Scalar, U2>::new()` で exact profile を固定し、
  native hash と bellpepper R1CS の一致を確認した。
- bellpepper の制約を arkworks R1CS (`ark_bls12_381::Fr`) へ **live に mirror** する
  `ConstraintSystem` 実装を作り、同じ Poseidon gadget を arkworks 上で合成した。
- arkworks の公開 input として期待出力を割り当て、gadget 出力との等値制約を R1CS 内で
  強制した。正しい期待値は satisfied、誤った期待値は unsatisfied になることを確認した。
- `blstrs::Scalar` と `ark_bls12_381::Fr` の canonical little-endian 変換、および
  `0`, `1`, `p-1`, `p`, `p+1` の境界を確認した。

主張しないこと:

- 独立した第三者 KAT ではない。本ドキュメントの `[1, 2]` 出力は Neptune 自身が生成した
  **self-generated / upstream-parameter** vector である。
- ADBK 2020 監査の pinned HEAD への mapping、未監査差分、collision/preimage bound の再評価は
  本ドキュメントでは行っていない（`h0d-neptune-kat-audit.md` の担当）。
- WASM/FFI、Nim 統合、archive/feature、performance/資源上限、Merkle32、PRF、production は
  検証していない。製品 API も追加していない。
- constraint 数の一致は gadget の制約数が同じであることの確認であり、全制約の項単位一致を
  証明するものではない。satisfaction、出力一致、wrong-output rejection と組み合わせて判断する。

## 固定した依存関係

`examples/bls12381-hash-poc/Cargo.lock` を commit 対象とし、`cargo test --locked` で再現する。
crates.io の解決結果（checksum は `Cargo.lock` の値）:

| crate | version | checksum (Cargo.lock) |
|---|---|---|
| neptune | 13.0.0 | `06626c9ac04c894e9a23d061ba1309f28506cdc5fe64156d28a15fb57fc8e438` |
| blstrs | 0.7.1 | `7a8a8ed6fefbeef4a8c7b460e4110e12c5e22a5b7cf32621aae6ad650c4dcf29` |
| bellpepper-core | 0.4.0 | `1d8abb418570756396d722841b19edfec21d4e89e1cf8990610663040ecb1aea` |
| bellpepper | 0.4.1 | `9ae286c2cb403324ab644c7cc68dceb25fe52ca9429908a726d7ed272c1edf7b` |
| ff | 0.13.1 | `c0b50bfb653653f9ca9095b427bed08ab8d75a137839d9ad64eb11810d5b6393` |
| generic-array | 0.14.9 | `4bb6743198531e02858aeaea5398fcc883e71851fcbcb5a2f773e2fb6cb1edf2` |
| ark-bls12-381 | 0.5.0 | `3df4dcc01ff89867cd86b0da835f23c3f02738353aaee7dde7495af71363b8d5` |
| ark-ff | 0.5.0 | `a177aba0ed1e0fbb62aa9f6d0502e9b46dad8c2eab04c14258a1212d2557ea70` |
| ark-relations | 0.5.1 | `ec46ddc93e7af44bcab5230937635b06fb5744464dd6a7e7b083e80ebd274384` |
| ark-std | 0.5.0 | `246a225cc6131e9ee4f24619af0f19d67761fff15d7ccc22e42b80846e69449a` |
| blst | 0.3.17 | `c20659f9bbee16cbbd2f7393e40ab6309f5a98f76a2eb57a995ec508b72387fe` |

依存 feature:

- `neptune = { version = "=13.0.0", default-features = false, features = ["arity2"] }`。
  `bls` feature（`blstrs/gpu`）および CUDA/OpenCL は有効化していない。
- `blstrs = { version = "0.7", default-features = false }` を直接使用。
- arkworks は 0.5 系（`ark-bls12-381 0.5.0`, `ark-ff 0.5.0`, `ark-relations 0.5.1`）。

toolchain / host:

- rustc 1.99.1 (58cf8f9c3 2026-10-13)
- cargo 1.99.1 (5f94df478 2026-08-27)
- Linux x86_64 (Ubuntu 24.04 系 kernel 7.0.0-42-generic)

## Exact profile

`PoseidonConstants::<blstrs::Scalar, U2>::new()` の実測:

| 項目 | 値 |
|---|---|
| field | BLS12-381 scalar field `Fr`（`blstrs::Scalar` / `ark_bls12_381::Fr`） |
| modulus | `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` |
| security strength | Standard（Neptune `Strength::Standard`, `M = 128` bit 目標） |
| arity | 2 |
| width `t` | 3（arity + 1） |
| `full_rounds` `R_F` | 8 |
| `partial_rounds` `R_P` | 55 |
| half full rounds | 4 |
| S-box | quintic `x^5`（`alpha = 5`、Neptune `quintic_s_box`） |
| domain tag | 3（`2^arity - 1`, `HashType::MerkleTree`） |
| `hash_type` | `HashType::MerkleTree` |
| inputs / output | 2 Fr / 1 Fr |
| round constants | Neptune の `generate_constants`（Grain LFSR, self-shrinking mode）を実行時に生成 |

## Native self-generated vector（独立 KAT ではない）

入力 `[1, 2]`（Fr の canonical 値）に対する Neptune 13.0.0 native 出力:

- little-endian: `bea95f3e83d91793d896586e724ec069769d6a43afcbab7b4d1f7f6506816f6d`
- big-endian: `6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be`

同一入力で 2 回計算し一致することを test で確認している。この値は Neptune の parameter
生成と実装から得た **self-generated / upstream-parameter** vector であり、
第三者実装や独立 KAT ではない。test ではこの値を回帰用に固定している。

## 実測結果

### bellpepper R1CS

`TestConstraintSystem<blstrs::Scalar>` 上で private input 2 個を割り当て、
`neptune::circuit2::poseidon_hash_allocated` を実行:

- satisfaction: **true**
- gadget 出力 == native 出力: **true**
- `poseidon_hash_allocated` の constraint 数: **238**
- `poseidon_hash_num` の constraint 数: **237**（出力を未割当 `Num` で返すため 1 少ない）
- `poseidon_hash_num` の satisfaction と出力一致: **true**

### arkworks R1CS bridge

`ArkBridge` は bellpepper の `alloc` / `alloc_input` / `enforce` を arkworks の
`ConstraintSystemRef<Fr>` に即時反映する。variable mapping は次の通り:

- `Index::Input(0)`（`one()`）→ `ark Variable::One`
- `Index::Input(i > 0)` → `inputs[i - 1]`（arkworks の instance variable）
- `Index::Aux(i)` → `aux[i]`（arkworks の witness variable）

同じ Poseidon gadget を bridge 上で合成した結果:

| 項目 | 値 |
|---|---|
| gadget のみの arkworks constraint 数 | **238** |
| bellpepper gadget の constraint 数 | **238** |
| 期待出力を公開 input として等値束縛した後の constraint 数 | **239** |
| 正しい期待出力 | **satisfied = true** |
| 誤った期待出力（native + 1） | **satisfied = false** |
| gadget 出力（arkworks `Fr`） | native 出力と一致 |

誤った期待出力でも gadget 自体の出力は native と一致し、最後の公開 input との等値制約のみが
unsatisfied になる。これは host-only の事前検査ではなく、arkworks R1CS の制約充足判定で
wrong output を拒否していることを示す。

### Canonical field 境界

BLS12-381 scalar modulus の little-endian bytes を `p` とする:

- `0`: accepted
- `1`: accepted
- `p-1`: accepted（`-1` と一致、最大の canonical 値）
- `p`: **rejected**（`from_repr` が `None`）
- `p+1`: **rejected**
- `scalar_to_fr` → `fr_to_scalar` roundtrip: `0`, `1`, `p-1` すべて一致
- `ark_bls12_381::Fr` も同じ modulus bytes を 0 に写すことを確認

`scalar_to_fr` は常に canonical な `Scalar::to_repr()` を入力にするため、
`from_le_bytes_mod_order` による暗黙の剰余還元は起きない。逆方向 `fr_to_scalar` は
`Scalar::from_repr` を使い、非 canonical なら `None` を返す（silent reduce しない）。

### WASM / FFI / 性能

- `cargo check --locked --target wasm32-unknown-unknown` は **成功**（39.87s、
  rustc 1.99.1）。PoC の native / bellpepper / arkworks bridge は wasm32 で
  type check できる。これは runtime 実行・Browser Worker・WASI の PASS ではない。
- C ABI / FFI wrapper は本 PoC に含めていない。**FFI 互換性は NOT MEASURED**。
- prove/verify は PoC に存在しない（Poseidon hash / R1CS synthesis のみ）。
  性能・peak RSS・resource caps は **NOT MEASURED**。この PoC の test 実行時間を
  hash 性能の benchmark として扱わない。

## 実装上の finding: bellpepper `Send` と arkworks `Rc`

`bellpepper_core::ConstraintSystem` は `Self: Send` を要求するが、
`ark_relations::r1cs::ConstraintSystemRef<Fr>` は `Rc<RefCell<_>>` を含むため `Send` ではない。
したがって、bridge が `ConstraintSystemRef` を直接保持する設計は、`unsafe impl Send` なしには
コンパイルできない。

本 PoC では安全性を優先し、`unsafe` を使わずに次のように解決した:

- bridge は `id` と bellpepper/arkworks の variable mapping のみを保持する（`Send`）。
- 実際の `ConstraintSystemRef` は synthesis thread の thread-local registry が所有する。
- 各 `alloc` / `alloc_input` / `enforce` は同じ thread 上で **即時に** arkworks へ mirror する。
  遅延 replay や host-only 検証ではない。
- bridge を別 thread で使うと fail closed（panic）し、`Rc` を跨がせない。

この `Send` 不一致は、将来の production adapter では arkworks backend の `Send` 対応 wrapper、
または bellpepper 側の設計変更が必要になる可能性を示す H0d の finding である。
PoC の制約完全性検証自体はブロックしていない。

## Reproduction

```sh
cd /application/examples/bls12381-hash-poc
cargo test --locked
```

初回のみ lockfile が無い場合は `cargo generate-lockfile` を実行してから
`cargo test --locked` とする（本リポジトリには `Cargo.lock` を commit 済み）。

実測した test 結果（2026-12-10、上記 toolchain）:

- `src/lib.rs` unit tests: 0 passed / 0 failed
- `tests/neptune_poc.rs`: **4 passed / 0 failed**
  - `filecoin_profile_parameters_and_self_generated_vector`
  - `native_and_bellpepper_r1cs_agree`
  - `bellpepper_circuit_bridges_to_arkworks_r1cs`
  - `canonical_field_boundaries_are_enforced`
- doc-tests: 0 passed / 0 failed
- warnings: 0（最終 build）

## 参照

- [ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md)
- [H0b BLS12-381 hash 候補比較](h0b-bls-hash-candidates.md)
- [docs/hash-profiles.md](../hash-profiles.md)（HP-5 は unsupported）
- Neptune: <https://github.com/lurk-lab/neptune>
- Filecoin Poseidon spec: <https://spec.filecoin.io/algorithms/crypto/poseidon>
