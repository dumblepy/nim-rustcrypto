# H0d — Neptune / Filecoin Poseidon 隔離 PoC（BLS12-381 Fr）

状態: **PoC 実施済み / evidence のみ**。ADR-0115 の H0d に対する技術検証の一部であり、
hash profile の採用承認、監査完了、production 利用、HP-5 の状態変更を意味しない。
HP-5 は引き続き **unsupported**。監査 mapping と第三者 KAT の探索は別成果物
`h0d-neptune-kat-audit.md`（本ドキュメントの対象外）で扱う。

2026-12-11 追記: 仕様から独立に書いた参照実装による KAT、bridge の
lifecycle / reentrancy / thread isolation 試験、indicative な性能測定を追加した。
詳細は [h0d-independent-kat.md](h0d-independent-kat.md) と本文の該当節を参照。
追加分も **evidence のみ**で、第三者 KAT・監査完了・production readiness を意味しない。

- 日付: 初版 2026-12-10 / 更新 2026-12-11
- 対象 ADR: [ADR-0115 BLS12-381 hash profile の条件付き採用方針と技術検証](../adr/ADR-0115-bls12381-hash-profile-review.md)
- 実装: `examples/bls12381-hash-poc/`
- リポジトリ HEAD（初版）: `232a9219a076ae3c0d072d25768e3257ab3358e4`
- リポジトリ HEAD（2026-12-11 追加時点）: `65b3b78`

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
- （2026-12-11）公開仕様から独立に書いた参照実装（permutation、Cauchy MDS、
  Grain LFSR）を追加し、Neptune native / bellpepper / arkworks bridge と
  `0`, `1`, `2`, `p-1`、固定 random-looking 入力で一致することを確認した。
- （2026-12-11）bridge の複数同時保持、drop cleanup、reentrancy、並列 thread 分離、
  thread 跨ぎの fail-closed 挙動を試験し、実測挙動を記録した。
- （2026-12-11）native hash と bridge synthesis の indicative な時間を測定した。

主張しないこと:

- 独立した**第三者** KAT ではない。2026-12-11 に追加したのは、このリポジトリで
  仕様から別に書いた参照実装との一致（independent implementation KAT）である。
  round constant の期待値の provenance は Neptune であり、第三者実装による値ではない。
  詳細と限界は [h0d-independent-kat.md](h0d-independent-kat.md)。
- 本ドキュメントの `[1, 2]` 出力は Neptune 自身が生成した
  **self-generated / upstream-parameter** vector である。追加の参照実装はこの値を
  再現するが、vector の由来を独立にするものではない。
- ADBK 2020 監査の pinned HEAD への mapping、未監査差分、collision/preimage bound の再評価は
  本ドキュメントでは行っていない（`h0d-neptune-kat-audit.md` の担当）。
- WASM/FFI、Nim 統合、archive/feature、Merkle32、PRF、production は
  検証していない。performance は 2026-12-11 に indicative な参考値のみ測定した
  （SLA ではない）。製品 API も追加していない。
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
2026-12-11 に追加した独立参照実装もこの値を再現する（後述）。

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

## 独立参照実装 KAT（2026-12-11 追加）

`src/reference.rs` に、Neptune を呼ばない参照実装を追加した。詳細な主張範囲・
hex 表・限界は [h0d-independent-kat.md](h0d-independent-kat.md) に分離している。

独立に実装したもの:

- round 関数（RC 加算 → `x^5` S-box → MDS）を仕様どおり逐次実行
- MDS 行列（Cauchy `1/(i + 3 + j)`）のローカル導出
- Grain LFSR（80-bit 初期化、`b_{i+80}` の再帰式、160 bit 破棄、
  self-shrinking、`>= p` 棄却）と 189 個の round constants 生成
- `permute([3, left, right])[1]` による MerkleTree node hash

独立でないもの:

- parameter 選択（`p`, `t=3`, `R_F=8`, `R_P=55`, `alpha=5`, domain tag 3）は
  Filecoin profile を共有する。
- round constant の比較相手（期待値）は Neptune 13.0.0 の生成物である。
  参照実装はそれを読まずに生成するが、**第三者 provenance ではない**。
- canonical 変換は既存 PoC の関数を共有する。

実測（2026-12-11、`cargo test --locked --test reference_kat`、3 passed / 0 failed）:

- 独立 LFSR が生成した 189 個の round constants は Neptune の
  `round_constants` と全件一致。
- 独立導出した MDS 9 要素は Neptune の `mds_matrices.m` と一致し、対称。
- 7 入力（`0`, `0/1`, `1/2`, `2/3`, `p-1/0`, `p-1/p-1`, 固定 random-looking）で
  独立参照実装 == Neptune native == bellpepper/arkworks bridge。
- `hash(0, 1)` の BE 出力は Neptune の公開 regression vector
  `396508d75e76a56b739e0fd902efe161a6fba9339d05a69d2e203c369a02e7ff`
  と一致（追加の conformance check。第三者 KAT ではない）。

canonical hex（LE、抜粋。全表は独立 KAT ドキュメント）:

| 入力 `(left, right)` | output LE |
|---|---|
| `(0, 0)` | `d413460e7f14e58b413d1defe188d36fb761afe5c6a733db6c6f1931130bfe48` |
| `(0, 1)` | `ffe7029a363c202e9da6059d33a9fba661e1ef02d90f9e736ba5765ed7086539` |
| `(1, 2)` | `bea95f3e83d91793d896586e724ec069769d6a43afcbab7b4d1f7f6506816f6d` |
| `(p-1, 0)` | `0470012f90d18108293517b041d28065a350326d5fdc3eabde35c20d59672f55` |

## Bridge lifecycle / reentrancy / thread isolation（2026-12-11 追加）

`tests/bridge_lifecycle.rs` で実測した挙動（7 tests、すべて pass）:

| シナリオ | 実測挙動 |
|---|---|
| 同一 thread で bridge を複数同時に保持 | 各 bridge は独立した arkworks CS を持ち、出力・constraint 数が一致。片方の drop 後も他方は使用可能 |
| 同一 thread で drop | registry entry が即時に消える。id は単調増加し、drop 後に再利用されない（32 回の生成/破棄で確認） |
| reentrancy | 外側 bridge の synthesis 中に、内側で別 bridge を生成・合成・検証・drop できる。内側 drop 後は外側の entry のみ残る |
| 並列 thread | registry は thread-local。worker thread から main thread の bridge は見えない。id は全体で一意。main の bridge は join 後も使用可能 |
| 別 thread で bridge を使用 | `ark_cs()` が panic（`ArkBridge used on a different thread than it was created on`）し、fail closed。`Rc` を跨がせない |
| 別 thread で bridge を drop | **creator thread 側に stale な registry entry が残る**（下記 finding） |
| drop 後の使用 | safe Rust ではコンパイル不能。stale id を解決する API はなく、resurrect できない |

**Finding（新規）:** `Drop` は thread-local map に対して `remove(id)` するため、
bridge を **作成した thread 以外**で drop すると、作成側 map の entry が残る。
id は再利用されず、stale entry から bridge を復元する経路もないため、R1CS の
誤用には直結しないが、長時間生存する thread で bridge を跨いで drop すると
registry が単調に増える（メモリ保持）。production adapter では
「bridge は作成 thread で drop する」制約を明示するか、共有 registry と
明示的な所有権管理が必要になる。本 PoC は証拠目的のため挙動をそのまま記録する。

## 性能（indicative、2026-12-11 追加）

`tests/bridge_lifecycle.rs` の `indicative_performance_native_and_bridge_synthesis`
で `Instant` により測定。warmup 5 回 + 30 run。**SLA ではなく参考値**であり、
debug/release と VM のノイズで大きく変動する。

2026-12-11、rustc 1.99.1 / cargo 1.99.1、Linux x86_64:

| 測定 | build | min | p50 | p95 | max |
|---|---|---|---|---|---|
| native Neptune hash（`[1,2]`） | debug | 52.61 µs | 72.64 µs | 82.77 µs | 120.30 µs |
| bridge synthesis（bridge 生成 + gadget 238 制約 + satisfaction + 出力取得 + drop） | debug | 32.77 ms | 42.37 ms | 52.62 ms | 57.78 ms |
| native Neptune hash（`[1,2]`） | release | 18.81 µs | 19.20 µs | 44.72 µs | 47.40 µs |
| bridge synthesis（同上） | release | 2.84 ms | 3.63 ms | 6.92 ms | 8.58 ms |

- native は constants 生成を含まない（test 内で 1 回だけ生成して再利用）。
- bridge は bridge の生成・drop と arkworks 側の satisfaction 評価を含む。
- 数値は同一ホストでも run 間で変動する（debug の native p50 は別 run で
  52.6–78.7 µs を観測）。
- prove/verify、peak RSS、resource cap、長時間安定性は **NOT MEASURED**。
  この値を production の性能保証や hash 選定の根拠にしない。

### WASM / FFI

- `cargo check --locked --target wasm32-unknown-unknown` は **成功**（39.87s、
  rustc 1.99.1、2026-12-10 時点）。PoC の native / bellpepper / arkworks bridge は
  wasm32 で type check できる。これは runtime 実行・Browser Worker・WASI の PASS ではない。
  2026-12-11 に追加した `reference.rs` と新 test の wasm32 再チェックは
  **NOT VERIFIED**（native test のみ実施）。
- C ABI / FFI wrapper は本 PoC に含めていない。**FFI 互換性は NOT MEASURED**。
- prove/verify は PoC に存在しない（Poseidon hash / R1CS synthesis のみ）。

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
cargo test --locked --test reference_kat
cargo test --locked --test bridge_lifecycle
```

初回のみ lockfile が無い場合は `cargo generate-lockfile` を実行してから
`cargo test --locked` とする（本リポジトリには `Cargo.lock` を commit 済み）。

実測した test 結果:

2026-12-10（初版、上記 toolchain）:

- `src/lib.rs` unit tests: 0 passed / 0 failed
- `tests/neptune_poc.rs`: **4 passed / 0 failed**
  - `filecoin_profile_parameters_and_self_generated_vector`
  - `native_and_bellpepper_r1cs_agree`
  - `bellpepper_circuit_bridges_to_arkworks_r1cs`
  - `canonical_field_boundaries_are_enforced`
- doc-tests: 0 passed / 0 failed
- warnings: 0（最終 build）

2026-12-11（追加分、rustc 1.99.1 / cargo 1.99.1、Linux x86_64）:

- `tests/neptune_poc.rs`: **4 passed / 0 failed**（既存、変更なし）
- `tests/reference_kat.rs`: **3 passed / 0 failed**
  - `grain_lfsr_and_mds_match_neptune_generator`
  - `reference_matches_native_and_bridge_for_fixed_vectors`
  - `reference_kat_canonical_hex_is_pinned`
- `tests/bridge_lifecycle.rs`: **7 passed / 0 failed**
  - `multiple_live_bridges_in_one_thread_are_isolated`
  - `drop_removes_registry_entry_and_ids_are_not_reused`
  - `second_bridge_can_be_synthesized_reentrantly_while_first_is_active`
  - `parallel_threads_have_isolated_registries`
  - `bridge_used_on_foreign_thread_fails_closed_with_panic`
  - `cross_thread_drop_leaves_no_usable_bridge_but_a_stale_entry`
  - `indicative_performance_native_and_bridge_synthesis`
- `cargo test --locked` 合計: **14 passed / 0 failed**（unit 0 + 4 + 3 + 7、doc-test 0）
- warnings: 0（`cargo test` の compile）。`cargo clippy --tests` は既存
  `src/lib.rs` の `assign_op_pattern` 1 件のみを報告（追加コード由来ではない）
- `cargo fmt -- --check`: pass（追加ファイルを rustfmt 済み）

性能値のみ再出力する場合:

```sh
cargo test --locked --test bridge_lifecycle indicative_performance_native_and_bridge_synthesis -- --nocapture
cargo test --locked --release --test bridge_lifecycle indicative_performance_native_and_bridge_synthesis -- --nocapture
```

## 残る NOT VERIFIED / blocker

本追加分でも次は解消していない。ADR-0115 の Gate 条件・production readiness の
判断材料としては不十分である。

1. **第三者 KAT**: 独立実装 KAT は追加したが、このリポジトリ外の第三者実装・
   第三者機関が公開した KAT は依然 **NOT FOUND**。
2. **round constant の第三者 provenance**: LFSR は仕様から独立実装し Neptune と
   全件一致したが、比較相手は Neptune であり、第三者生成値での確認は **NOT VERIFIED**。
3. **監査 mapping**: ADBK 2020 → `neptune 13.0.0` / HEAD の差分監査は
   **NOT VERIFIED**（`h0d-neptune-kat-audit.md`）。
4. **`R_P=55` の安全性再評価**: 2023–2026 の解析に対する 128-bit margin は
   **NOT VERIFIED**。
5. **FFI / C ABI / Nim 統合 / WASM runtime**: **NOT MEASURED / NOT VERIFIED**。
   追加コードの wasm32 type check も未実施。
6. **performance / resource**: 参考値のみ。prove/verify、peak RSS、resource cap、
   長時間安定性は **NOT MEASURED**。
7. **bridge の thread 跨ぎ drop**: creator thread に stale entry が残る挙動を
   確認（finding）。production adapter での所有権設計は未解決。

## 参照

- [ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md)
- [H0b BLS12-381 hash 候補比較](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md)
- [H0d 独立参照実装 KAT](h0d-independent-kat.md)
- [H0d KAT audit / 残リスク](h0d-neptune-kat-audit.md)
- [docs/hash-profiles.md](../hash-profiles.md)（HP-5 は unsupported）
- Neptune: <https://github.com/lurk-lab/neptune>
- Filecoin Poseidon spec: <https://spec.filecoin.io/algorithms/crypto/poseidon>
