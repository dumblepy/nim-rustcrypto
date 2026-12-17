# PLONK/BN254（genshi KZG）廃止・Pasta IPA / Goldilocks FRI 移行 evidence（#120）

- 対象 branch rule:
  `.agent/rules/branch/120-security-設計実装-plonkbn254-genshi-kzg-の廃止と-plonkish-ipafri-への移行.mdc`
- 関連: [ADR-0131](../adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md) /
  [移行ガイド](plonk-bn254-migration-guide.md) /
  [docs/plonk-bn254.md](../plonk-bn254.md) /
  [docs/zakura.md](../zakura.md) /
  [docs/plonky3.md](../plonky3.md)
- 位置づけ: **experimental / 未監査 / production-blocked。**
  本書は旧 profile の固定事実、P2 の判断、negative / security matrix、実装 inventory、
  ローカル検証結果の置き場である。実行していないテスト・未統合の example・未計測の
  性能値を PASS として扱わない。

> **記入方針:** §1–§5 は設計・ソース・fixture の静的調査と固定仕様、§6 は 2026-12-17 に
> ローカル実行した Gate A–D の検証結果・実測値である。実行していない外部環境
> （GitHub Actions、macOS、Browser/JS/Node/ICP、外部監査、本番承認、公開 release）は
> 引き続き PASS ではない。

## 1. 環境・toolchain・範囲

- 作業環境: 開発用 Docker コンテナ内 Ubuntu（native Linux）。ローカル fixture /
  toolchain のみを使用し、Docker daemon・入れ子コンテナ・GitHub Actions・外部 runner・
  macOS 実機・Browser/JS/ICP/mobile runtime・外部監査は使用・実施しない。
- 固定 toolchain（[`ci/toolchain.env`](../../ci/toolchain.env)、正本）:
  - Rust / Cargo: `1.99.1`
  - Nim: `2.2.12`
  - WASI SDK: `35`
  - Wasmer: `7.6.0`
- 基準 commit / 作業ツリーは §6 の実行時に `git rev-parse HEAD` と `git status --short` で
  記録する。AGENTS.md により `git add` / `git commit` は行わない。
- 本 Issue のローカル完了範囲は Gate A（設計・legacy 隔離）、Gate B（新 profile の
  consumer / negative tests）、Gate C（Native / WASI 実行と Bare Wasm final link）、
  Gate D（ローカル差分・安全性レビューと evidence）。すべての実行結果は §6 と branch rule
  に記録し、未実行・未達を PASS としない。

## 2. P0 legacy v1 profile の固定（静的確認）

### 2.1 対象と隔離契約

| 対象 | 確認内容 |
|---|---|
| `rustcrypto-ffi/src/plonk_bn254.rs` | 固定 4-wire PLONKish / KZG / BN254 verifier。既存の wire / API 意味は変更しない。 |
| `src/rustcrypto/algorithm/plonk.nim` | marker type `PlonkBn254`。`-d:rustcryptoBn254Legacy` なしの直接 import は compile-time fail closed。 |
| `src/rustcrypto/algorithm/ffi/plonk_bn254.nim` | legacy opt-in define / archive link 契約。define なし import は fail closed。 |
| `tests/fixtures/plonk_bn254_v1.hex` | 旧 fixture は legacy regression 用に不変で維持。再生成・変換しない。 |
| `rustcrypto-ffi/tools/archives.json` | `plonk_bn254` は `optional: true`。標準 bundle / `full` に含めない。 |
| Cargo / Nim opt-in | Cargo `full,bn254-legacy`（または `minimal,bn254-legacy`）、Nim `-d:rustcryptoBn254Legacy` + `nimble fetchRustFfiBn254Legacy`、または legacy asset。 |
| 標準 build | 標準 default / `full` / 標準 bundle は 25 archives / 129 roots で `plonk_bn254` を含まない。新規の推奨 default build に genshi / KZG / plonk symbol が含まれてはならない。 |
| 移行禁止 | 旧 proof / VK / SRS / params / public inputs の再利用・変換・cast・reduce・truncate・再解釈、silent fallback、旧 proof による新規資産認可は禁止。BN254 rollback も禁止。 |

### 2.2 legacy v1 wire / fixture の固定表

| 種別 | 固定仕様 |
|---|---|
| Implementation | `genshi-core` / `genshi-math` 0.3.0（MIT OR Apache-2.0、Cargo.lock pin）、固定 4-wire PLONKish / KZG / BN254、verifier-only |
| Curve / field | BN254 `Fr` / `Fq` |
| PCS / transcript | KZG universal SRS / genshi Keccak-based transcript（`b"genshi_plonk"`） |
| VK | **1148 bytes**: magic `RCPLK1\0\0`（8 B）+ SRS G2 `[1]_2`（128 B）+ SRS G2 `[tau]_2`（128 B）+ `vk_len` u32 BE（4 B、必ず 880）+ genshi vk blob 880 B |
| proof | `1028 + 64 * num_t_comms` bytes。`num_t_comms` は offset 320 の u32 LE、上限 1024、trailing bytes 拒否 |
| public inputs | canonical 32-byte big-endian BN254 `Fr` の配列、最大 4096 個、個数は VK の `num_public_inputs` と一致必須 |
| fixture | `tests/fixtures/plonk_bn254_v1.hex`: 小規模 addition circuit `a=3, b=5`, public `c=8`、genshi の insecure test SRS、verifier-only |

- 旧 fixture の proof / VK / public inputs は新 profile の proof / key / public 値として
  再利用しない。`a=3,b=5,c=8` は移行例で Pasta `Fp` 上の同じ公開値の statement として
  再記述するが、旧 bytes / SRS / VK は共有しない。
- 旧 proof の検証成功は履歴互換のみであり、新規発行・支出認可・残高・root / nullifier の
  根拠にしない。旧 proof の再帰ラップで安全性は回復しない。

## 3. P2 KZG 維持要否の判断（NOT ADOPTED / unsupported）

- リポジトリ内の既存 consumer / example / gate を確認した結果、KZG / SRS / gnark 相互
  運用を必須とする consumer evidence は存在しない。
- したがって条件付き要件に従い、本 Issue では BLS12-381 KZG backend / PoC / 新 SRS /
  新 archive / 新曲線 crate を実装しない。外部 legacy BLS12-381 KZG は
  **NOT ADOPTED / unsupported** とする。新規依存・新規ライセンスは追加しない。
- genshi の BN254 / KZG は BN254 の field / group / pairing / KZG types・transcript・
  serialization に結合しており、curve だけを BLS12-381 に単純 swap できない。
  BLS12-381 は従来型の pairing 候補であり、PQ / AI-safe の保証ではない。
- 将来 KZG / PLONK 相互運用が不可欠と evidence で判断された場合のみ、別 ADR の adoption
  gate として次を要求する: upstream generic backend の license / MSRV / Rust native・
  WASM 互換レビュー、新 trusted SRS ceremony と provenance / params digest、codec と
  外部 producer の相互運用仕様、subgroup / identity / transcript / serialization の監査、
  独立監査、Native / WASI 実行と Bare Wasm final link の実証、本番承認。条件未達なら
  新 KZG profile を追加しない。
- 旧 `RCPLK1` の SRS / VK / proof を新 backend で解釈・再利用してはならない。新 profile に
  問題が生じても BN254 へ rollback しない。

## 4. 新 profile の実装 inventory（設計・実装対象）

### 4.1 Pasta / Zakura IPA 移行例（`examples/plonk-bn254-migration`）

consumer-owned crate。compile-time `ApprovedCircuit` / `ExternalCircuitProfile` を登録し、
runtime の回路ロードや任意 VK bytes 受理を行わない。

| circuit | id / version | 名前 | witness | public instance column | 制約 / fixture |
|---|---|---|---|---|---|
| `AddCircuit` | `0x2_2001` / 1 | `plonk-bn254-add-ipa-migration` | private canonical `Fp` `a, b`（64 B、big-endian） | `[1]` = `[c]` | `c=a+b`、copy constraint で `a` を第 2 gate でも再利用。fixture `a=3, b=5, c=8` |
| `MulAddCircuit` | `0x2_2002` / 1 | `plonk-bn254-muladd-ipa-migration` | private canonical `Fp` `a, b`（64 B、big-endian） | `[1]` = `[c]` | `c=a*b+a`、copy constraint で `a` を第 2 gate でも再利用。fixture `a=3, b=5, c=18` |
| `ConservationU128Circuit` | `0x2_2003` / 1 | `plonk-bn254-u128-conservation-ipa-migration` | LE u128 `in0, in1, out0, out1`（64 B） | `[2]` = `[total_in, total_output]` | 8×16-bit limb 分解 + boolean bit 再構成 range、checked addition の boolean carry chain と先頭 / 最終 carry zero（overflow 拒否）、`total_in==total_output`。fixture `7+11=5+13 -> [18,18]`、invalid 1 増額 `[18,19]` 拒否、`max+max` overflow 拒否 |

- 新 circuit ID は既存 registry と衝突せず `>= 0x10000`。
- 独立 `vk_digest` / `params_digest` pin、`from_witness` の非 canonical / trailing / wrong
  length 拒否、`prepare -> prove -> verifyPinned` lifecycle、verify-only の prover root 不在。
- 旧 `RCPLK1` VK / proof / public inputs の構造的拒否、新 proof の旧 legacy verifier 拒否。
- 実装・fixture digest 実値・テスト件数は §6 と branch rule に記録済み。fixture は
  `tests/fixtures/plonk_bn254_migration/` に public-only（proof / instances / vk_digest /
  params_digest / manifest）で配置し、witness / PK / secret / legacy bytes を含めない。

### 4.2 Goldilocks / Plonky3 external AIR 移行例

`examples/plonky3-external-air/src/plonk_bn254_migration.rs`。consumer-owned AIR であり、
core library の固定 AIR registry / 標準 bundle へ追加しない。

| AIR | id / rev | 名前 | public | witness | 制約 / fixture |
|---|---:|---:|---|---|---|
| addition | 11 | 1 | `PlonkBn254Add` | Field `c` | Field `a, b`（16 B LE Goldilocks）、`c=a+b` + copy-equality による `a` 再利用 gate。fixture `a=3, b=5, c=8` |
| mul-add | 12 | 1 | `PlonkBn254MulAdd` | Field `c` | Field `a, b`（16 B LE）、`m=a*b`、copy した `a` と `m` を第 2 gate `c=m+a` で再利用。fixture `a=3, b=5, c=18` |
| u128 conservation | 13 | 1 | `PlonkBn254U128` | 2 個の U128 field `total_in, total_output`（16 Goldilocks fields） | 4 個の U128 `in0, in1, out0, out1`（64 B）、8×16-bit range decomposition / recomposition、checked add の boolean carry chain、total equality。fixture `[18,18]` |

- Goldilocks / Hiding FRI application profile。AIR id / revision と descriptor の source /
  layout / dependency digest を consumer が pin し、expected public を proof 外部から供給する。
- proof / key / descriptor を Pasta / Zakura や legacy `RCPLK1` と共有しない。旧 `RCPLK1`
  proof / VK bytes は新 AIR codec で拒否する。
- `examples/plonky3-external-air/build.rs` の既存共有 `SOURCE_DIGEST` は #121 FRI
  v1/v2 fixture の immutable な descriptor pin を維持するため既存値のまま固定し、#120 の
  新 AIR は追加分を含む current source digest を別フィールドで使用する。
- Hiding FRI の本番 gate（full-ZK、soundness、第三者 KAT、独立監査）は別途の experimental
  gate である。

## 5. negative / security test matrix（2026-12-17 ローカル実行結果）

| ケース | Pasta / Zakura IPA 移行例 | Plonky3 AIR 移行例 | legacy v1 | 状態 |
|---|---|---|---|---|
| 正例 fixture / statement | `0x2_2001` `3,5,8`、`0x2_2002` `3,5,18`、`0x2_2003` `[18,18]` の fixture verify / verifyPinned / fresh prove | AIR `(11,1)` / `(12,1)` / `(13,1)` の honest prove / verify / `check_all_constraints` | `plonk_bn254_v1.hex` 正例 verify | PASS |
| wrong selector / copy / gate | `tests/constraints.rs` で copy / reuse gate / selector 負例 | `tests/plonk_bn254_migration.rs` で selector / copy / gate / padding tamper 負例 | 旧 wire 意味不変 | PASS |
| public input order / unexpected public | 列数・順序・値の改変拒否 | 固定 schema / 期待値改変・順序 tamper 拒否 | public count / canonical 検査 | PASS |
| 非 canonical field / wrong length / trailing / oversize | `from_witness` と envelope の拒否（Nim consumer で wrong public / tamper も確認） | witness / proof / public codec の拒否 | VK / proof / public decoder の拒否 | PASS |
| range bit tamper / 非 boolean / recomposition | `0x2_2003` `MockProver` constraint-level 負例 | AIR `(13,1)` range bit / 非 boolean / carry tamper 負例 | 旧 circuit に range なし（混同しない） | PASS |
| overflow / conservation 不一致 | `[18,19]` 拒否、`max+max` overflow 拒否 | checked add carry / total equality 負例 | — | PASS |
| 旧 proof / VK / instances → 新 profile | `RCPLK1` 構造的拒否（Rust + Nim consumer 275 checks） | `RCPLK1` proof / VK / inputs codec 拒否 | — | PASS |
| 新 profile proof → 旧 legacy verifier | legacy Rust integration test で `RCZKURPF` proof / `RCZKURIN` instances 拒否 | 新 AIR proof は旧 genshi proof 形式でないことを確認 | cross-profile 拒否 | PASS |
| 独立 pinned digest / params / expected public | `vk_digest` / `params_digest` 不一致拒否、caller expected public | descriptor digest / schema / limit / public 改変拒否 | — | PASS |
| verify-only capability / closure | 15 roots 保持（3 prove stubs は status 27）、archive に prover internals 不在、Native/WASI/Bare final で prove roots GC | Rust verify-only 4 tests PASS、verify-only archive/check PASS | legacy opt-in のみ | PASS |
| Native / WASI 共通 Nim suite / fresh consumer | Native checks=265 / WASI checks=275（prover）、verify-only 各 268、Native↔WASI 双方向 fresh proof 検証 | Native/WASI 共通 suite 各 4 cases PASS（inventory validator PASS、WASI wasm 6,002,404 B） | legacy delta 回帰（Nim 9 cases） | PASS |
| Bare Wasm final link（link-only、実行しない） | verify-only final link `1,388,045 B` / sha256 `d5bbac101123d74a...` / imports 0 / exports 2 / roots 13 / prove stubs 0 | verify-only build/check/bundle closure PASS（既存 #128 Bare gate は不変、実行なし） | legacy opt-in Bare 回帰は既存 gate 維持 | PASS |

その他の確認事項:

- 標準 / default / `full` build の dependency closure・archive manifest / symbol ownership・
  final link に genshi / KZG / plonk symbol が含まれないこと（legacy gate PASS、標準
  bundle 25 archives / 129 roots）。
- 旧 fixture `tests/fixtures/plonk_bn254_v1.hex` と旧 API / wire 意味が不変であること
  （sha256 `568868deda064833a28bcb6c1178bbad14cd6ffa381ed5c647aabe237cb62392`）。
- 新 profile の独立 expected public inputs を proof 外部から供給し、proof 内自己申告を
  承認根拠にしないこと（Rust / Nim tests で確認）。
- 旧 BN254 資産承認への rollback 禁止、新 KZG 未実装（NOT ADOPTED）、新規依存なし。

## 6. ローカル検証結果（2026-12-17 実行済み）

### 6.1 実行環境・provenance

| 項目 | 記録値 |
|---|---|
| base commit / worktree | `4341c0c915ce5b993aba20b9d2df459d1a9806ba`（未コミット作業ツリー。AGENTS.md により git add/commit なし） |
| Rust / Cargo | `1.99.1 (58cf8f9c3 2026-10-13)` / `1.99.1 (5f94df478 2026-08-27)` |
| Nim | `2.2.12` |
| WASI SDK / Wasmer | `35.0+m (LLVM 23.1.6)` / `7.6.0` |
| コンテナ / target | Ubuntu x86_64 コンテナ、Native / `wasm32-wasip1` / `wasm32-unknown-unknown` |
| `rustcrypto-ffi/Cargo.lock` SHA-256 | `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672` |
| 検証ログ path | `/tmp/opencode/plonk_migration_gate2.log`、`/tmp/opencode/plonk_legacy_gate2.log`（リポジトリ外） |

### 6.2 実行コマンドと結果

```sh
cd /application

# Gate A / P0: legacy opt-in 回帰、標準 build の genshi/KZG/plonk symbol 不在、fixture 不変
bash ci/test_plonk_bn254_legacy.sh
# exit 0: fixture sha256 568868de...、cargo test --lib plonk 2 passed、
# plonk_bn254_legacy 8 passed、plonk_fixture 完全一致、Nim test_plonk 9 cases、
# Nim define fail-closed、legacy bundle 34 archives/159 roots、
# fresh standard bundle 25 archives/129 roots で genshi/KZG/plonk symbol 不在

# Gate A–D 統合 gate（legacy gate を除く実行ログは /tmp/opencode/plonk_migration_gate2.log）
PLONK_BN254_SKIP_LEGACY_GATE=1 bash ci/test_plonk_bn254_migration.sh
# exit 0:
#   Rust pbm-prover 13 passed / pbm-verify-only 5 passed
#   Rust Plonky3 migration AIR 10 passed / verify-only 4 passed
#   Nim Pasta/IPA Native checks=265 / WASI checks=275（fresh proof 双方向交換 PASS）
#   Nim verify-only Native checks=268 / WASI checks=268（stub27 PASS）
#   Plonky3 共通 Nim suite Native/WASI 各 4 cases PASS（WASI wasm 6,002,404 B）
#   verify-only archives Native/WASI/Bare: 15 roots + release closure PASS
#   Bare manifest negative cases PASS、Bare final link 1,388,045 B / sha256 d5bbac10... /
#   imports 0 / exports memory+nim_probe_plonk_bn254_migration_verifyonly / roots 13 /
#   prove_stubs 0 / verify_report OK（link-only、未実行）
#   Plonky3 verify-only bundles wasm32-wasip1/unknown-unknown + cargo check PASS

# 全 gate を legacy 込みで実行する場合（既定）
bash ci/test_plonk_bn254_migration.sh

# 参考: 汎用 helper 回帰（#121/#128 既存 gate の非破壊確認）
PYTHONPATH=ci/wasm python3 -m unittest test_verify_only_policy test_verify_report  # 57 tests OK
python3 ci/test_validate_test_cases.py                                           # 10 tests OK
python3 ci/audit_test_entrypoints.py                                             # modules=70 cases=549 entries=29 PASS
```

### 6.3 Gate A–D 結果

| Gate | 対象 | 結果 / 実測 |
|---|---|---|
| A: design / legacy isolation | P0 固定、standard build symbol 不在、legacy opt-in 回帰、fixture 不変、Nim define fail-closed | **PASS**: legacy gate exit 0、standard 25 archives/129 roots、legacy 34/159、plonk fixture 正例 + 8 integration tests |
| B: new profile / consumer / negative | Pasta IPA `0x2_2001`–`0x2_2003`、Plonky3 AIR `(11,1)`–`(13,1)`、constraint-level / 相互拒否 | **PASS**: Zakura Rust 13+5、Plonky3 Rust 10+4、fixture manifest sha256 `30e21fb4...`、public-only |
| C: Native / WASI + Bare link | 共通 Nim suite の Native / Wasmer WASI 実行、fresh consumer、`wasm32-unknown-unknown` final link / symbol closure（link-only） | **PASS**: Native checks=265、WASI checks=275、verify-only 各 268、Plonky3 common suite 各 4、Bare final `1,388,045 B` sha256 `d5bbac101123d74a2cab50f30e2f8715a0dc789b47c13a2907a4c50282c71111`、imports 0 / exports 2 / roots 13 / prove stubs 0 |
| D: local diff / security review & evidence | 差分・security レビュー、再現コマンド、toolchain、未実行/制限の明示 | **PASS（ローカル）**: 本書 / ADR-0131 / guide / branch rule 同期、未実行外部環境を PASS 扱いしない |

### 6.4 Native / WASI 性能実測（`runs=20`, `warmup=2`, 全 proof 検証済み）

`docs/engineering/plonk-bn254-migration-benchmark.jsonl` に生データ（6 records）。
toolchain は §6.1、同一 synthetic statement、CSPRNG proof。Native は `cargo run --release --example bench`、
WASI は同じ Rust example を `wasm32-wasip1` へ build し Wasmer 7.6.0 で実行。
Native child max RSS `30,576 KiB`、WASI child（Wasmer 実行を含む）max RSS `181,888 KiB`。

| circuit | target | prove p50 / p95 ms | verify p50 / p95 ms | proof B | instances B |
|---|---|---:|---:|---:|---:|
| add (`0x2_2001`, k=8) | Native | 36.923 / 56.993 | 2.263 / 12.171 | 1,760 | 68 |
| add (`0x2_2001`, k=8) | WASI | 313.058 / 338.392 | 23.965 / 26.387 | 1,760 | 68 |
| mul_add (`0x2_2002`, k=8) | Native | 35.520 / 46.842 | 3.193 / 5.811 | 2,016 | 68 |
| mul_add (`0x2_2002`, k=8) | WASI | 326.833 / 361.238 | 23.389 / 30.867 | 2,016 | 68 |
| u128_conservation (`0x2_2003`, k=9) | Native | 148.194 / 206.594 | 6.050 / 12.784 | 8,064 | 100 |
| u128_conservation (`0x2_2003`, k=9) | WASI | 1,324.094 / 1,422.860 | 46.370 / 52.538 | 8,064 | 100 |

- warm p95 は全 statement で設計参考値 5 秒以下（Native/WASI とも）。
- profile / params / vk digest は fixture manifest と一致し、proof 改ざん / wrong public /
  wrong pin / 旧 RCPLK1 は拒否（Rust / Nim / AIR tests）。
- 容器内 Native/WASI のみの実測であり、Browser/JS/ICP/mobile/macOS/外部環境の性能保証ではない。
- Plonky3 新 AIR の proof bytes は各 AIR descriptor の限度内（Rust tests で `<= max_proof_bytes` と
  `experimental_security_bits >= 127` を確認）。Bare は build-only のためサイズのみ記録し実行 PASS としない。

### 6.5 既知の未実行・対象外

- GitHub Actions / PR / merge、macOS arm64 実機、Browser/JS/Node/Web Crypto/ICP/mobile runtime、
  外部実環境 consumer、外部監査、管理者承認、公開 release/tag/asset upload は対象外で未実施・PASS ではない。
- Bare Wasm は build/link 検証のみで実行 PASS としない。新 KZG は実装しない
  （NOT ADOPTED / unsupported）。BN254 への rollback は禁止する。
- 本 Issue のローカル完了後も **experimental / 未監査 / production-blocked** を維持する。
