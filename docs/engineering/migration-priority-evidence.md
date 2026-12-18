# Migration priority evidence（#124 / ADR-0114）

> **0.4.0 breaking cutover 追記（#129、2026-12-18）:** 本書は Stage A/B/C 時点の
> 歴史的 evidence である。**Stage D は 0.4.0 breaking cutover（#129）で実装済み**:
> BN254 proof/hash backend と旧 features `bn254-legacy` / `bn254-field-only`・旧
> defines・旧 modules / C ABI / 7 archive IDs / 旧 assets は完全削除され、独立
> BN254 standalone（Cargo `bn254` / Nim `-d:rustcryptoBn254` / `bn254` + `bn254_field`
> archives / `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` / `fetchRustFfiBn254` /
> `buildRustFfiBn254` / `testBn254`）のみが残る。本文中の旧 opt-in 手順・旧 feature /
> define / asset・Stage D 未完了の記述は **Historical / superseded** であり現行手順
> ではない。現行契約は [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md)、
> 実行結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。

対象: BN254 廃止を最優先とし、Goldilocks（Plonky3）→ Pasta（Zakura）→
BLS12-381 fallback の順で移行先を評価する方針の実装証跡。

- Stage A / Stage B（2026-12-10、履歴）: §1–§3。当時の baseline の記録であり、
  現行 0.4.0 の状態ではない。
- Stage C（2026-12-15、0.4.0）: §4h。`full` / 標準 bundle から BN254 を除外し、
  明示 opt-in（別 asset / define / fetch task）へ移行した実装と契約。
- Stage D: 初版計画では earliest 0.5.0 / 未完了だったが、#129 の 0.4.0 breaking cutover で実装済み。現行は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照（本章の旧記述は歴史）。

設計判断は [ADR-0114](../adr/ADR-0114-migration-priority.md)、実行計画は
[BN254 Stage C–D migration plan](bn254-stage-c-d-plan.md)、consumer 向けは
[v0.4.0 release notes](../releases/v0.4.0.md) と
[BN254 field/hash migration guide](../migration-bn254-field-profiles.md) を参照する。
本ファイルは production 承認・独立監査・性能保証の記録ではない。BN254 の安全性警告、
AI-proof / PQ-safe でないこと、未監査・production 未承認は維持する（Stage D は #129 で実装済み）。

## 1. 固定した基準

| 項目 | 値 |
|---|---|
| 日付 | 2026-12-10 |
| HEAD | `0e21e66035b5c6fce11642516c94cf9d56a77ef8` |
| Branch | 124（BLS hash gadget は ADR-0113 で blocked） |
| Rust | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` |
| Nim | `Nim Compiler Version 2.2.12 [Linux: amd64]` |
| OS / arch | `Linux 7.0.0-42-generic x86_64` |

## 2. Stage A: BN254 境界の凍結（履歴、2026-12-10）

以下は Stage A / B 時点の履歴 evidence である。Stage C（0.4.0）では
`full` / 標準 bundle が BN254 を含まない状態へ反転しており、当時の記述は
現行状態を表さない。現行は §4h を参照する。

実装:

- `ci/test_migration_priority.sh`
- `ci/bn254_legacy_files.txt`
- `.github/workflows/test.yml`（`zkp-groth16-bls12381` job の step）
- `rustcrypto.nimble`（`testMigrationPriority` task）

検査内容:

1. `minimal,plonky3` / `minimal,zakura` / `minimal,groth16-bls12381` の
   dependency graph に `ark-bn254` が入らないこと。
2. `groth16-bls12381` が `default` / `full` に入らないこと。
3. `bn254-legacy` feature が存在し、現時点の `full` がそれを含むこと
   （Stage B の境界。Stage C で外す）。
4. `plonky3` / `zakura` / `groth16-bls12381` の feature 定義が BN254 依存を
   含まないこと。
5. `rustcrypto-ffi/src` の BN254 結合ファイルが allowlist 内であること。
   新しい BN254 結合ファイルは fail closed する。

実行結果:

```sh
cd /application
./ci/test_migration_priority.sh
```

- **PASS**: `minimal,plonky3` は `ark-bn254` を有効化しない
- **PASS**: `minimal,zakura` は `ark-bn254` を有効化しない
- **PASS**: `minimal,groth16-bls12381` は `ark-bn254` を有効化しない
- **PASS**: BLS fallback は opt-in。preferred features は BN254-free。
  `bn254-legacy` 境界が存在
- **PASS**: BN254 結合 source 17 ファイルが allowlist 内

allowlist には現在の BN254 legacy 結合ファイルを固定した。`groth16_prover_ffi.rs`
と `lib.rs` は現時点で検索マーカーに一致しないが、legacy の設定・C ABI 所有として
allowlist に残している。

## 3. Stage B: `bn254-legacy` feature 境界（履歴、2026-12-10）

以下は Stage B 時点の履歴 evidence である。当時は `full` が `bn254-legacy` を
含んでいたが、Stage C（0.4.0）で `full` と `bn254-field-only` の両方が既定から
除外された。現行は §4h を参照する。

実装:

- `rustcrypto-ffi/Cargo.toml`
  - `bn254-legacy` feature を追加。BN254 / Halo2 BN256 / PLONK BN254 /
    BN254 Poseidon の依存をここへ集約。
  - `full` は従来どおり `bn254-legacy` を含む（既定挙動は不変）。
  - `plonky2` / `qp-plonky2-verifier` は Goldilocks 側なので `full` に残す。
- `rustcrypto-ffi/src/lib.rs`
  - `bn254` / `groth16*` / `halo2*` / `plonk_bn254` / `poseidon*_halo2` /
    `poseidon2_gadget` / `fixture` を `bn254-legacy` で gate。
  - `bn254_field` / `poseidon` / `poseidon2` は
    `any(bn254-legacy, bn254-field-only)` で gate。
- `rustcrypto-ffi/src/groth16_bls12381.rs`
  - legacy BN254 との cross-reject test を `full` ではなく `bn254-legacy` で gate。

これにより、既定 `full` の挙動を変えずに、Stage C で `full` から
`bn254-legacy` を外すための module 境界ができた。**BN254 の削除は未完了**であり、
`full` はまだ BN254 legacy を含む。

### 3.1 compile check

```sh
cd /application/rustcrypto-ffi
cargo check --locked --lib
cargo check --locked --lib --no-default-features --features minimal,groth16-bls12381
cargo check --locked --lib --no-default-features --features minimal,plonky3
cargo check --locked --lib --no-default-features --features minimal,zakura
cargo check --locked --lib --no-default-features --features minimal,bn254-field-only
cargo check --locked --lib --no-default-features --features minimal,bn254-legacy
```

結果: すべて **成功**。既定 `full`、BLS fallback、Goldilocks、Pasta、
BN254 field-only、BN254 legacy の各構成が compile する。`minimal,bn254-legacy` は
legacy を明示 opt-in した構成として成立する。

### 3.2 default full / legacy / BLS gate の非回帰

```sh
cd /application/rustcrypto-ffi
cargo test --locked --lib
cargo test --locked --test groth16_prover

cd /application
bash ci/test_groth16_bls12381.sh
```

| 検証 | 結果 |
|---|---|
| `cargo test --locked --lib`（既定 `full`） | **327 passed / 0 failed** |
| `cargo test --locked --test groth16_prover`（legacy BN254） | **6 passed / 0 failed** |
| `bash ci/test_groth16_bls12381.sh` | **PASS**（8 summary items） |

`full` は `bn254-legacy` を含むため、既定の archive / wire / test は不変である。

## 4. 優先 profile の KAT

```sh
cd /application
RUN_PROFILE_TESTS=1 ./ci/test_migration_priority.sh
```

| profile | test | 結果 |
|---|---|---|
| Goldilocks（Plonky3、HP-4） | `cargo test --locked --no-default-features --features plonky3 --lib plonky3` | **45 passed / 0 failed** |
| Pasta（Zakura、HP-3） | `cargo test --locked --no-default-features --features zakura --lib zakura` | **49 passed / 0 failed** |
| BLS12-381（fallback、HP-5） | `cargo test --locked --no-default-features --features groth16-bls12381-prover --lib groth16` | **20 passed / 0 failed**（hash は 27 で拒否） |

これは「Goldilocks / Pasta が採用可能な候補として実装・KAT を持つ」ことの
確認であり、production 採用・監査完了・128-bit security の主張ではない。
BLS は fallback であり、hash gadget は引き続き unsupported である。

## 4b. H0a / H0b / H0c / H-FRI（2026-12-10）

| 作業 | 結果 | 証跡 |
|---|---|---|
| H0a: Goldilocks / Pasta の hash-bearing statement 評価 | Goldilocks は 2-path Merkle32 + u64 value conservation + secret witness + WASM、u128 range は Deposit。Pasta は single-path Merkle32 + u128 range + u64 conservation。**u128 2-in/2-out composite と PRF は両者に無い** | [H0a](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0a-goldilocks-pasta-evaluation.md) |
| H0b: BLS hash 候補比較 | Neptune/Filecoin Poseidon が最有力（native + bellpepper R1CS、2020 audit）だが型橋渡し・独立 KAT・audit mapping が未了。ark-crypto-primitives は exact BLS parameter なし / 0.5.0 yank。HorizenLabs は R1CS なし。Dusk は PLONK-only。SHA-256 は別 profile | [H0b](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md) |
| H0c: profile 承認 | **どの BLS hash profile も未承認**。HP-5 は unsupported のまま。maintainer 承認まで H1–H3 は BLOCKED | [ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md) |
| H-FRI: Plonky3 hash-bearing example | 2-path Merkle32 + value conservation、u128 range、PRF 非公開の end-to-end test 3 件 PASS。Pasta は `examples/zakura-external-circuit/` の compile-time external circuit example（`y=x^2`、PRF なし）を追加。u128 2-in/2-out composite は未提供 | [migration guide](groth16-to-plonky3-migration.md#103-h-fri-goldilocks-hash-bearing-example-status), [Pasta example](../../examples/zakura-external-circuit/README.md), `examples/plonky3-external-air/tests/hash_bearing_composite.rs` |

実行結果（2026-12-10、Linux x86_64）:

| 検証 | 結果 |
|---|---|
| `cd examples/plonky3-external-air && cargo test --locked spend --lib` | **20 passed / 0 failed** |
| `cargo test --locked deposit --lib`（同 example） | **11 passed / 0 failed** |
| `cargo test --locked merkle --lib`（同 example） | **5 passed / 0 failed** |
| `cargo test --locked --no-default-features --features plonky3 --lib plonky3` | **45 passed / 0 failed** |
| `cargo test --locked --no-default-features --features zakura --lib zakura` | **49 passed / 0 failed** |
| `cargo test --locked --release --test hash_bearing_composite`（同 example） | **3 passed / 0 failed**（6.94s） |
| `cd examples/zakura-external-circuit && cargo test --locked` | **2 passed / 0 failed**（0.76s。`prepare_prove_verify_roundtrip_and_negative_paths`、`from_witness_rejects_wrong_length_and_noncanonical_values`） |

新規 test:

- `spend_v2_two_memberships_and_value_conservation_reject_wrong_publics`
- `deposit_u128_range_rejects_wrong_and_inflated_amounts`
- `example_descriptors_expose_no_prf_capability`

これらは H-FRI の example 検証であり、production 採用・監査・性能の記録ではない。
PRF は H3 の独立 gate まで unsupported である。H0c の承認がないため H1–H3 は
BLOCKED のままである。

## 4c. H0d / H3（2026-12-10）

| 作業 | 結果 | 証跡 |
|---|---|---|
| H0d: Neptune / Filecoin Poseidon 隔離 PoC | native / bellpepper / arkworks bridge は 238 constraints で一致。wrong output は arkworks R1CS で unsatisfied。canonical 0/1/p-1 は accept、p/p+1 は reject。WASM は type check 成功 | [H0d PoC](h0d-neptune-poc.md), `examples/bls12381-hash-poc/` |
| H0d: 独立 KAT / audit mapping | 独立第三者 KAT は **NOT FOUND**。ADBK 2020 は `f08cc42` と fix commit のみで 13.0.0/HEAD への mapping は **NOT VERIFIED** | [H0d KAT/audit](h0d-neptune-kat-audit.md) |
| H3: PRF 評価 | keyed Poseidon / Poseidon2 / Pedersen / HMAC-SHA-256 を評価。承認済み construction はなく `prf` は **unsupported** | [H3](h3-prf-construction-evaluation.md) |

実行結果:

| 検証 | 結果 |
|---|---|
| `cd examples/bls12381-hash-poc && cargo test --locked` | **4 passed / 0 failed**（0.17s） |
| bellpepper `poseidon_hash_allocated` | 238 constraints / satisfied |
| bellpepper `poseidon_hash_num` | 237 constraints / satisfied |
| arkworks bridge gadget | 238 constraints / satisfied、native と一致 |
| expected output binding | 239 constraints、正しい値は satisfied、誤った値は unsatisfied |

H0d は PoC の範囲を超えて承認されていない。独立 KAT・audit mapping・
WASM/FFI・性能・maintainer 承認が残る。H3 の評価は PRF の承認ではない。

## 4d. P1 / P2 / P3 実装（2026-12-11）

| workstream | 実装 | テスト |
|---|---|---|
| P1 Goldilocks u128 AIR | `examples/plonky3-external-air/src/spend_u128.rs`（`SpendU128`, AIR id 6） | integration 7 passed、lib 3 passed |
| P2 Pasta two-path/u128 circuit | `examples/zakura-external-circuit/src/two_path_u128.rs`（external id `0x2_0002`） | 10 passed |
| P3 independent KAT / lifecycle | `examples/bls12381-hash-poc/src/reference.rs`、`tests/reference_kat.rs`、`tests/bridge_lifecycle.rs` | 3 + 7 passed、全体 14 passed |

P3 の主要 evidence:

- 独立 Grain LFSR が生成した 189 round constants が Neptune と全件一致
- 独立 MDS 9 要素が Neptune と一致
- 7 入力（0/0, 0/1, 1/2, 2/3, p-1/0, p-1/p-1, fixed random）で
  reference == native == bellpepper/arkworks bridge
- `hash(0,1)` が Neptune の regression vector と一致（conformance）
- lifecycle: 複数 bridge、drop cleanup、reentrancy、8 thread isolation を確認
- 別 thread drop で stale registry entry が残る finding（production adapter の設計制約）
- 性能（indicative）: release native hash p50 19.20 µs、bridge synthesis p50 3.63 ms

P1/P2 の未測定: proof bytes、prove/verify p50/p95、WASM/ICP、第三者監査、security proof。

## 4e. H1/H2 / H3 experimental implementation（2026-12-11）

| workstream | 実装 | テスト |
|---|---|---|
| H1/H2 BLS Poseidon/Merkle32 gadget core | `rustcrypto-ffi/src/groth16_bls12381_hash.rs`（feature `groth16-bls12381-hash`） | 4 lib + 6 integration passed。Poseidon 234 constraints、Merkle32 7584（237/level） |
| H1/H2 RCCIRB2 IR / setup-prove | `rustcrypto-ffi/src/groth16_circuit_v2.rs`, `groth16_bls12381_prover_v2.rs` | 6 integration + 7 + 5 lib passed。Poseidon/Merkle opcodes、v2 key envelope、proof 276B |
| H1/H2 RCCIRB2 C ABI | `groth16_bls12381_prover_v2.rs` C ABI、`docs/groth16-bls12381.h`、`archives.json` | 5 passed / 1 ignored、archive check-only PASS。v2 setup/prove roots は prover archive 所有 |
| H1/H2 RCCIRB2 Nim wrapper | `src/rustcrypto/algorithm/groth16_bls12381_prover_v2.nim`, `ffi/...`, `src/rustcrypto.nim` | 10 passed（Poseidon + Merkle32 roundtrip）。Nim define `rustcryptoGroth16Bls12381ProverV2` |
| H3 HMAC-SHA-256 PoC | `examples/hmac-sha256-poc/`（別 profile `RCCIRB1/H3/HMAC-SHA-256/v1`） | native 14 + R1CS 7 passed。profile 200,368 constraints |

H1/H2 の確認内容:

- Neptune 13.0.0 の 189 round constants / Cauchy MDS / domain tag 3 を `Fr` に固定
- `FpVar` の square/multiply/add のみで permutation を拘束
- native Neptune と 4 入力ケースで一致
- wrong output / input / sibling / direction / root を unsatisfied で reject
- 非 boolean direction を `(1-d)*d = 0` で reject
- 既存 `RCCIRB1` revision 1、C ABI、`full` graph は未変更

H3 の確認内容:

- RFC 4231 case 1/2/3/6 の native KAT
- domain/context/key 差分、framing、zero key、長さ上限、typed digest
- `ark-crypto-primitives 0.5.1` の `Sha256Gadget` で R1CS HMAC を実装
- wrong digest/domain/context/key を unsatisfied で reject
- product API / IR / Nim / FFI / WASM は未統合、監査・本番は未完了

## 4f. P1 / P2 native benchmark（2026-12-11）

| statement | proof bytes | public bytes | prove p50/p95 | verify p50/p95 |
|---|---:|---:|---:|---:|
| P1 `SpendU128` | 518,955 | 262 | 3,620.6 / 4,125.1 ms | 30.2 / 32.5 ms |
| P2 `TwoPathU128Circuit` | 7,232 | 164 | 2,063.6 / 2,312.1 ms | 45.3 / 55.2 ms |

- warmup 2 / runs 20、release、20/20 proofs verified。
- P1 symbolic constraints 2,043（descriptor bound 8,192）。
- P2 constraint view 41 custom constraint polynomials / 16 gates。
- 環境: AMD EPYC 8 vCPU、rustc 1.99.1、commit `7226085`。
- WASM/Browser/ICP/mobile/peak RSS は **NOT MEASURED**。
- 詳細は [P1/P2 benchmark](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/p1-p2-composite-benchmark.md)。SLA・本番保証ではない。

## 4g. V2-CUTOVER（2026-12-11、契約確定 / 実装進行中）

| 作業 | 結果 | 証跡 |
|---|---|---|
| V2 契約の決定 | `RCCIRB2` / `RCG16B2K` / `RCG16B2P` / `RCG16B2V` を唯一の正規実装とし、v1 と `_v2` / prepared-key API / `groth16-bls12381-hash` / `...ProverV2` を廃止（後方互換なし） | [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md) |
| v2-only 実装統合 | **PARTIAL（未検証）**。Rust / C header / archives / CI は source 更新済み。Nim / fixture / verifier 公開 doc は PENDING | [v2 cutover §2](v2-cutover.md#2-ファイル対応表) |
| build / Rust / Nim / FFI / archives | **NOT MEASURED** | [v2 cutover §10](v2-cutover.md#10-evidence) |
| v1 fail-closed（全入口） | **NOT MEASURED** | 同上 |
| WASM / Browser / ICP / 性能再測定 | **NOT MEASURED** | 同上 |

v1 の既存測定値・fixture・benchmark は履歴 evidence であり、v2-only 統合後の
結果を代替しない。旧 consumer は再ビルド・fresh setup・再証明・再 pin が必要である。

## 4h. Stage C（2026-12-15、release 0.4.0、このブランチ）

Stage C は breaking release **0.4.0** として実装した。標準配布から BN254 の
curve / field / proof archive を除外し、legacy BN254 を **0.4.x の migration window に
限り明示 opt-in** とする。**Stage D（完全削除）は未完了**であり、earliest 0.5.0・
consumer 移行 evidence（少なくとも 90 日 / 1 release cycle）後とする。

### 4h.1 C0（統合済み）

- [x] #124 の Stage A/B と fail-closed 回帰は main/current branch に統合済み
  （commit lineage に #124 / #125 / #126 / #127 を含む）。
- 以下 §2–§4g の Stage A/B・優先 profile の evidence は履歴として保持する。
  Stage C の変更で優先 3 profile（`plonky3` / `zakura` / `groth16-bls12381`）の
  経路を削除・弱体化させない。

### 4h.2 C1/C2/C3 実装内容と契約

| 項目 | 0.4.0 の実装 / 契約 |
|---|---|
| release | **0.4.0**（breaking）。migration window は **0.4.x**。Stage D は earliest **0.5.0**、consumer 移行 evidence（少なくとも 90 日 / 1 release cycle）後。Stage D 未完了 |
| Cargo default | `default = ["full"]` を維持（OD1） |
| Cargo `full` | `bn254-legacy` と `bn254-field-only` の両方を含まない（OD2）。標準の default bundle に BN254 curve / field / proof archive なし |
| Cargo legacy opt-in | `full,bn254-legacy` または `minimal,bn254-legacy` → legacy curve/proof + field/hash surface |
| Cargo field-only opt-in | `bn254-field-only` または `full,bn254-field-only` → `bn254_field` / `poseidon` / `poseidon2` のみ。curve / proof なし |
| optional archives | `archives.json` の 9 archive を `optional: true`: `bn254`, `bn254_field`, `poseidon`, `poseidon2`, `groth16`, `groth16_prover`, `plonk_bn254`, `halo2_kzg`, `halo2_ipa` |
| standard bundle | 上記 9 を除く **24 algorithm archive + `common`（計 25 archive）**。`field_profile`（純粋 codec。BN254 legacy profile ID 1 の codec validation のみ提供し、proof/curve backend ではない）と非 BN254 全方式を含む |
| opt-in release asset | `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`（+ `.sha256`）と `rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz`（+ `.sha256`）。標準 bundle には含めない |
| Nim define | `-d:rustcryptoBn254Legacy`（legacy curve/proof + field/hash）と `-d:rustcryptoBn254FieldOnly`（field/hash-only）。既定 `import rustcrypto` は BN254 module を公開せず、BN254 archive を要求しない |
| Nim fetch task | `nimble fetchRustFfiBn254Legacy` と `nimble fetchRustFfiBn254FieldOnly` |
| fail-closed (compile) | `rustcrypto/algorithm/bn254`, `groth16`, `plonk`, `halo2`, `halo2_ipa` の直接 import は `rustcryptoBn254Legacy` なしで compile-time fail closed。field-only module（`bn254_field`, `poseidon`, `poseidon2`）は `rustcryptoBn254Legacy` または `rustcryptoBn254FieldOnly` を要求する |
| fail-closed (link) | define があっても標準 bundle に対象 archive がなければ link resolver が fail closed。silent fallback / 集約 archive fallback なし |
| API / wire | 既存 API / wire の意味を暗黙変更しない。opt-in 時に legacy wire/API は従来どおり。field-only 分離と legacy hash compatibility を維持 |
| 禁止事項 | 旧 proof / root / PK / VK / SRS の再利用・変換・cast を禁止。cross-curve / cross-profile cast と silent fallback を禁止。旧 proof は履歴検証のみで新規発行・支出認可に使わない |

### 4h.3 除外される C ABI symbol 群（標準 bundle / default から）

0.4.0 の標準 bundle から以下が消える（opt-in bundle では従来どおり提供）:

- `rustcrypto_bn254_*`（curve / Fr legacy roots。field-only の `rustcrypto_bn254_field_*` も別途 opt-in）
- `rustcrypto_groth16_bn254_*` と legacy `rustcrypto_groth16_*`
  （BLS12-381 の `rustcrypto_groth16_bls12381_*` は別 opt-in で標準 bundle には含めない）
- `rustcrypto_plonk_*`
- `rustcrypto_halo2_kzg_*`
- `rustcrypto_halo2_ipa_*`
- `rustcrypto_poseidon_bn254_*`
- `rustcrypto_poseidon2_bn254_*`

標準の `field_profile` は `rustcrypto_field_profile_*` を提供する pure codec であり、
BN254 legacy profile ID 1 の validation を提供するが proof / curve backend ではない。
`rustcrypto_bn254_field_*` は `bn254_field` archive（opt-in）が所有する。

### 4h.4 期待される dependency closure

| 構成 | 期待 |
|---|---|
| 標準 `full` / default | `ark-bn254` / `ark-ec` / `ark-groth16` / `genshi-core` / `genshi-math` / `snark-verifier` / `light-poseidon` を含まない。BN254 archive / root なし |
| `full,bn254-legacy` / `minimal,bn254-legacy` | legacy 依存（`ark-bn254` 等）と legacy / field hash archives を有効化 |
| `bn254-field-only` / `full,bn254-field-only` | `ark-bn254` / `ark-ff` / `light-poseidon` のみを使う field/hash 構成。`ark-ec` / `ark-groth16` / `ark-r1cs-std` / `ark-relations` / `ark-serialize` / `genshi-*` / `halo2-axiom` / `snark-verifier` と curve/proof root を含まない |
| `minimal,plonky3` | `ark-bn254` 非依存を維持 |
| `minimal,zakura` | `ark-bn254` 非依存を維持 |
| `minimal,groth16-bls12381` | `ark-bn254` 非依存を維持 |

### 4h.5 CI gate / consumer / target scope

- CI: `ci/test_migration_priority.sh` の Stage B assertion を反転し、
  標準 `full` に `bn254-legacy` / `bn254-field-only` / `ark-bn254` が入らないこと、
  opt-in 構成が legacy / field-only を有効化すること、優先 3 profile の BN254 非依存、
  allowlist 非拡大を検査する。
- CI: 標準 bundle の実 archive / manifest / `nm` final symbol / release tarball に
  BN254 root が無いこと、opt-in asset に対象 archive があること、未指定 legacy の
  import / link が fail closed することを検査する。
- CI: `ci/test_release_consumer.sh` の標準 consumer を BN254 非依存に変更
  （既定で `halo2` / `poseidon` / `poseidon2` を要求しない）。BN254 consumer は
  opt-in 構成の別 test とする。
- CI: `ci/test_field_profiles.sh` は標準 vendor manifest に BN254 archive がない前提と、
  field-only opt-in 構成の分離を検査する。`ci/test_archive_split.sh` は標準 build に
  BN254 root が混入しないことを維持・追加検査する。
- legacy CI（`test_groth16_web.sh` / `test_poseidon2_wasm.sh` / `test_halo2_wasm.sh` /
  `test_halo2_ipa_*.sh` 等）は明示 opt-in 構成へ変更する。

target scope と実測状態（2026-12-15 統合検証。Linux x86_64、rustc 1.99.1、
Nim 2.2.12、基準 commit `70d366ccb8ebec67fcb5e0802ae5fd2954f5b314` + このブランチの
作業ツリー）:

| target / scope | Stage C の扱い | 検証状態 |
|---|---|---|
| Linux x86_64 | 標準 bundle + legacy / field-only opt-in + failure paths の native 検証対象 | **EXECUTED / PASS**（closure、compile check、standard/legacy/field-only 実 build/split/manifest/nm/tarball、Nim standard/opt-in consumer、fail-closed import/link） |
| `wasm32-unknown-unknown` | 標準 / opt-in archive 生成・manifest・listing・既存 wasm smoke の対象 | **PARTIAL / PASS（closure + check + bundle）**（default/full/preferred/prover の normal+build closure、`cargo check --lib`、標準 bundle 25 archive の policy validation PASS。既存 wasm runtime smoke は今回の統合検証では未再実行） |
| `wasm32-wasip1` | 同上 | **PARTIAL / PASS（closure + check + bundle）**（同上） |
| macOS arm64 | 標準 / opt-in archive 生成・manifest・listing / consumer 検証 scope | **NOT EXECUTED**（Linux ホスト。release workflow は標準 / legacy / field-only を同じ validator/listing policy で検証する構成へ更新） |
| ICP verify-only | 既存 ICP verify-only scope（Halo2 IPA / BN254 legacy）は opt-in legacy 構成の対象。Stage C は新規 ICP 実測を行っていない | **NOT EXECUTED**（Stage C での新規 runtime 実測なし。legacy ICP example/script の明示 opt-in は静的検査 PASS） |

統合検証の実行結果（2026-12-15、すべて Linux x86_64 上）:

| 検証 | 結果 |
|---|---|
| `bash ci/test_feature_contract.sh` | **PASS（29 checks, 0 failures）** |
| `RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh` | **PASS**。Goldilocks **59 passed**、Pasta **49 passed**、BLS (groth16-bls12381-prover lib の groth16 filter) **32 passed**。standard manifest 25 archive / 129 roots、legacy 34 archive / 159 roots、field-only 28 archive / 135 roots。standard consumer / tarball / resolver 拒否 PASS |
| `bash ci/test_bn254_legacy_optin.sh` | **PASS**（legacy / field-only の実 build・policy validation・tar staging・Nim consumer・legacy curve KAT） |
| `bash ci/test_release_consumer.sh` | **PASS**（3 target 標準 bundle、isolated Nimble install、`sha256` + `field_profile` consumer、BN254 archive 不在、direct legacy import 拒否） |
| `nimble test -y` | **PASS**（標準 vendor 0.4.0、BN254 module 非公開で全 suite 成功） |
| `bash ci/test_archive_split.sh` | **PASS**（標準 25 archive policy standard、3 consumer に BN254/legacy root なし） |
| `bash ci/test_field_profiles.sh` | **PASS**（field-only bundle 28 archive、Nim field/profile tests、fresh consumer symbol closure） |
| `bash ci/test_field_profiles_c_header.sh` | **PASS**（C11/C++17 header smoke、field-only symbol closure） |
| `bash ci/test_release_archive_staging.sh` | **PASS**（synthetic 全ケース + policy + real standard bundle smoke） |
| `bash ci/test_groth16_bls12381.sh` | **PASS**（verifier-only isolation、default full の BLS/BN254 不在、wasm check、Rust/Nim tests） |
| `cargo check --locked --lib` | **PASS** |
| `cargo test --locked --lib` | **PASS（157 passed / 0 failed）** |
| `cargo test --locked --lib --no-default-features --features full,bn254-legacy --test groth16_prover` | **PASS（327 lib + 6 integration passed / 0 failed）** |

> 重要: wasm runtime smoke と macOS arm64 / ICP runtime は今回の統合検証で再実行して
> いない。上記 PASS をそれらの runtime 検証成功として扱わない。release workflow は
> 新 policy で各 target の asset を検証する構成だが、実際の workflow 実行は CI 環境で
> 行われる。

安全性 caveat（維持）:

- 0.4.0 は production 承認・独立監査完了ではない。AI-proof / PQ-safe でもない。
- BN254 security warning は維持し、legacy は履歴検証のみに限定する。
- Goldilocks / Pasta の production 採用、監査完了、128-bit security を主張しない。
- BLS12-381 fallback も experimental / opt-in で、v2-only・監査未完了。pairing / DLP
  依存であり AI-safe / PQ-safe ではない。
- Stage D は未完了。BN254 の完全削除を完了したものではない。

## 5. BN254 legacy inventory（Stage A 時点、履歴）

`ark_bn254` / `crate::bn254` / Halo2 `bn256` / BN254 Poseidon / genshi /
snark-verifier に結合している source:

| 領域 | files |
|---|---|
| field codec | `bn254.rs`, `bn254_field.rs` |
| Groth16 / PLONK / Halo2 KZG・IPA | `groth16.rs`, `groth16_prover.rs`, `groth16_prover_ffi.rs`, `plonk_bn254.rs`, `halo2.rs`, `halo2_ipa.rs`, `halo2_ipa_params.rs`, `halo2_ipa_registry.rs`, `halo2_range_lookup.rs` |
| BN254 Poseidon | `poseidon.rs`, `poseidon2.rs`, `poseidon1_halo2.rs`, `poseidon2_chip.rs`, `poseidon2_gadget.rs`, `poseidon2_halo2.rs` |
| fixture / cfg | `fixture.rs`, `lib.rs` |

削除順序の候補（ADR-0114 Stage C/D）:

1. 既定 `full` / Nim 既定 bundle から `bn254-legacy` を外す（major release）。
2. BN254 legacy の C ABI / archive / fixture を deprecation 期間後に削除。
3. Halo2 IPA / BN254 と PLONK / BN254 は consumer の移行先（Pasta / Plonky3）を
   独立に決定してから削除する。
4. 旧 root / note / nullifier の変換は行わない。

## 6. NOT MEASURED / 未完了

- Stage D（legacy proof/curve/field-hash module / archive / fixture / C ABI の削除）は
  未完了。earliest 0.5.0、consumer 移行 evidence（少なくとも 90 日 / 1 release cycle）後。
- Stage C の最終統合検証結果は §4h.5 に記録済み（2026-12-15）。Linux x86_64 の
  closure / build / bundle / consumer / fail-closed は実行済み。wasm2 target は
  closure + check + 標準 bundle 検証まで、macOS arm64 と ICP runtime は NOT EXECUTED。
- BN254 legacy から Goldilocks / Pasta への自動移行は提供しない。
- Goldilocks / Pasta の production 採用、独立監査、性能 SLA は未完了。
- BLS12-381 の production 採用、hash gadget の残検証、独立監査は未完了。
- macOS arm64、ICP、mobile、fuzz、第三者監査は NOT MEASURED（Stage C での新規実測
  を含む）。§4g の v2-only 統合や既存 ICP / target の測定は履歴 evidence として残るが、
  Stage C 後の再測定を代替しない。

## 7. 再現コマンド

### 7.1 Stage C（0.4.0）検証用

最終結果は §4h.5 / plan §7.1.1 に記録済み（2026-12-15）。以下のコマンドは再現手順。

```sh
cd /application
./ci/test_migration_priority.sh
RUN_PROFILE_TESTS=1 ./ci/test_migration_priority.sh
bash ci/test_release_consumer.sh
bash ci/test_field_profiles.sh
bash ci/test_archive_split.sh

cd /application/rustcrypto-ffi
cargo tree --locked -e normal
cargo check --locked --lib
cargo test --locked --lib
cargo check --locked --lib --no-default-features --features minimal,bn254-legacy
cargo check --locked --lib --no-default-features --features full,bn254-legacy
cargo check --locked --lib --no-default-features --features bn254-field-only
cargo check --locked --lib --no-default-features --features full,bn254-field-only
```

### 7.2 Stage A/B・優先 profile の履歴コマンド

```sh
cd /application
./ci/test_migration_priority.sh
RUN_PROFILE_TESTS=1 ./ci/test_migration_priority.sh

cd /application/rustcrypto-ffi
cargo check --locked --lib
cargo test --locked --lib
bash ../ci/test_groth16_bls12381.sh
```

## 8. 参照

- [ADR-0114](../adr/ADR-0114-migration-priority.md)
- [v0.4.0 release notes](../releases/v0.4.0.md)
- [BN254 Stage C–D migration plan](bn254-stage-c-d-plan.md)
- [release artifacts](../release-artifacts.md)
- [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md)
- [Groth16/BLS12-381 v2 cutover](v2-cutover.md)
- [ADR-0113](../adr/ADR-0113-bls12381-hash-gadget-blocked.md)
- [ADR-0111](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [docs/hash-profiles.md](../hash-profiles.md)
- [docs/zkp-dependencies.md](../zkp-dependencies.md)
- [docs/migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md)
- `ci/test_migration_priority.sh`
- `ci/bn254_legacy_files.txt`
- `.github/workflows/test.yml`（`zkp-groth16-bls12381` job の step）
- `rustcrypto.nimble`（`testMigrationPriority` task）
