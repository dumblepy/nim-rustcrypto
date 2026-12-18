# PLONK/BN254（genshi KZG）廃止・Pasta IPA / Goldilocks FRI 移行 evidence（#120）

> **0.4.0 breaking cutover（#129、2026-12-18）追記 — Historical evidence:** PLONK/BN254
> （genshi KZG / `RCPLK1`）、`plonk_bn254` archive / C ABI / fixture と旧
> `bn254-legacy` / `rustcryptoBn254Legacy` 経路は **完全削除（REMOVED）** された。
> 本文の旧 legacy fixture / legacy opt-in / `test_plonk_bn254_legacy.sh` 記録は
> historical であり現行手順ではない。現行の移行例 gate 結果・退役拒否結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。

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

> **記入方針:** §1–§5 は設計・ソース・fixture の静的調査と固定仕様、§6 は 2026-12-17 の
> 一次検証（履歴）、§7–§10 は 2026-12-18 再監査 T09–T14 の最終ローカル検証結果・実測・
> requirement mapping である。T06–T08 は §6 時点では部分実績として再 OPEN され、§7–§10
> の完了後に再判定した。実行していない外部環境（GitHub Actions、macOS、Browser/JS/Node/ICP、
> 外部監査、本番承認、公開 release）は引き続き PASS ではない。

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

## 6. ローカル検証結果（2026-12-17 一次検証・履歴）

> 2026-12-18 再監査で T06/T07/T08 は再 OPEN された。以下の 12/17 実績は実行済み範囲の
> 履歴として保持し、最終判定は §7–§10 を参照する。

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


## 7. 2026-12-18 再監査 T09–T14 実装・検証結果（現行最終）

基準: HEAD `c06c3d4da53baad35cbb3c4b839d82d5bb97649a` + 未コミット作業ツリー（AGENTS.md
により git add/commit なし）。環境・toolchain は §6.1 と同じ（Rust/Cargo 1.99.1、Nim 2.2.12、
WASI SDK 35.0+m / LLVM 23.1.6、Wasmer 7.6.0、Ubuntu x86_64）。Cargo.lock SHA-256:
core `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`、
IPA example `9d77394b693fee6d5bc4f3975e4cfb0dc599356e7753089387f06e344f1115c0`、
Plonky3 example `340acda92684921067aa055efe634c78a3e3c83a6883fa4c22c140f5f7354ff1`。

### 7.1 T09: FRI AIR (11,1)/(12,1)/(13,1) Native↔WASI fresh proof exchange

- Driver: `tests/interop/plonk_bn254_migration_fri_interop.nim`。producer は 3 AIR の fresh
  CSPRNG proof を生成し、`add/mul_add/u128` の public-only proof/public + `metadata.txt`
  （origin/profile/air_id/revision/descriptor_digest/bytes/sha256/case_count/exit_status）を
  exchange へ出力。verifier は別 target/別 profile（`plonky3-app-verify-only`）で独立 pin・
  独立 expected public・metadata/checksum を検査。witness はメモリ内のみで非出力。
- 正負: 両方向で 3 AIR の fresh proof を検証。proof tamper/truncation/trailing/oversize、
  wrong expected public、wrong profile/revision/AIR/descriptor、ARM mix、旧 RCPLK1/IPA
  wire 混用を拒否。structured inventory case=9、prove/setup/secret RNG 非混入を確認。
- 実行結果:
  - `bash ci/test_proof_interop.sh --profile plonk-bn254-migration-fri` → exit 0
    `PASS proof interop profile=plonk-bn254-migration-fri cases=9 native->wasi=9 wasi->native=9 fresh_proofs_per_direction=3`
  - `bash ci/test_proof_interop.sh --contract-selftest` → PASS
  - `ci/test_proof_interop.sh --profile all` への profile 追加済み（全 profile 一括再実行は
    T14b の #120 対象外。既存 #121 full gate と個別 profile を回帰確認）。

### 7.2 T10: FRI verify-only S1/S2 + public-only fixture/pin

- Fixture: `tests/fixtures/plonk_bn254_migration/fri/`（manifest sha256
  `a3d119e5ee0deff033546eaf7930848a0e99725710ddf1a3dfdb4e112392e89b`、revision
  `plonk-bn254-migration-fri-fixtures-v1`、13 files = manifest + 3×(proof/public/descriptor/
  descriptor.sha256)）。witness/PK/secret/legacy bytes を非包含。generator:
  `examples/plonky3-external-air/examples/export_plonk_bn254_migration_fixture.rs`。
- Reviewed descriptor pins（`plonk_bn254_migration_fri_pin.nim` / manifest）:
  - add (11,1): descriptor 261 B sha256 `7662a223aaf53cdc2e476256d2da4e5bea6ad3ba4aa40df4912a7ec58db67771`、
    proof 142203 B sha256 `c4f345b30164cda2322702ed07db413153c32c248892f8a51c466650013b73e7`、
    public 70 B sha256 `0fbd33a8843007f0e3be1ee6ddd37769f50518b7c1c73a4c2882dec6d76c6713`
  - mul_add (12,1): descriptor 257 B sha256 `4ab3e5802e624534aa2ae189c2b918b372e8df796a8571873e9566eb51b5634d`、
    proof 169995 B sha256 `89e8b90c182e57dc506d0de04ea7e0bf1b8085a25343085ec4245a95bd0ec82c`、
    public 70 B sha256 `4300906058b204d27b2cdb70d44a95c735636b3465f3ae3eb20611cee26372ee`
  - u128 (13,1): descriptor 1102 B sha256 `d01cd8ac88b6c2a65ae55e154d8822a6c59da1678fc13b39d7b11e91134650cd`、
    proof 235531 B sha256 `474224e89e4273081775f7164e0457e8a4da24cff07010d5b6dddd7523849058`、
    public 190 B sha256 `881ef68ec08b56cb17db3d3e68e83a0d41296c84e832db84acce2b1d086156bb`
- 共通 verify-only suite: `tests/algorithm/test_plonk_bn254_migration_fri_verify_only.nim`
  （9 cases、`tests/wasi/plonk_bn254_migration_fri_verify_only_suite.nim` wrapper）。
  positive/negative は descriptor pin/schema/limit relabel、public/wrong AIR/revision、
  proof header/codec/tamper/truncation/trailing/oversize、非 canonical Goldilocks/u128 limb、
  旧 RCPLK1 VK/proof/inputs、cross-AIR 混用を含む。
- 実行結果:
  - Native: `ci/validate_test_cases.py` `cases=9` PASS、2 回反復 structured events 9 件一致、
    binary 8,534,448 B sha256 `cf08053cb2cd800eb6d998e95244d7f47c8ed25bd86138401dc2dbc9da02b47c`
  - WASI/Wasmer: `ci/test_wasi.sh` formal wrapper profile `plonky3-app-verify-only` で
    `cases=9` PASS、2 回反復一致、`random_get` import なし、wasm 5,411,880 B sha256
    `b0da707d76b47abf9949af3890abe4e175cf4df398678ca43a5165fb88377315`
  - prove capability: verify-only compile は `attempting to call undeclared routine: 'prove'`
    で fail、prover profile compile は exit 0。
  - closure: `audit_halo2_kzg_migration_fri_closure.py` は 3 targets で verify-only/prover
    feature・archive・final root closure PASS（verify-only archive roots=12、final
    required roots=9、prove/forbidden/getrandom/random_cb 不在、WASM verify-only archive
    closure PASS）。既存 Rust tests は prover 10 / verify-only 4 passed。

### 7.3 T11: FRI verify-only S3 Bare final link（link-only、未実行）

- Probe: `examples/plonky3-external-air/nim/plonk_bn254_migration_fri_bare_probe.nim`
  （AIR 11/12/13 の descriptor pin、public/proof validation、verify を独立再エンコード
  public で呼び出し、結果を戻り値へ合算）。#121 の local manifest generator/resolver/
  report/audit/closure helper を無改造で再利用。
- 実行結果:
  - `FRI_BARE_FINAL PASS`: wasm **2,492,749 B** sha256
    `7f808d791aeca66955a9dee86bfa58340002b065032eef7c451eb46a446fcebf`、manifest sha256
    `95d90f6a5cfb4cabd77472b943ea32d8d75b75f6a20950565952e5af2fbbf57f`、
    target `wasm32-unknown-unknown` / profile `plonky3-app-verify-only` / linkOrder
    `plonky3_app,common` / roots=12、required final roots=10、imports 0 / exports 2
    (`memory`, `nim_probe_plonk_bn254_migration_fri`)、defined=554 / undefined=0、
    `undefined_weak` なし、`--gc-sections` / `--strip-debug` あり、prover/secret RNG/
    genshi/KZG/未許可 imports なし、`verify_report` OK、`audit_halo2_kzg_migration_fri_bare.py`
    PASS。
  - archives: `plonky3_app` 4,289,872 B sha256
    `aa3dfa58c7c5b1ebaeb94c41472f0c8a8ecb0af46c941359ecc3af395b6021fd`、`common`
    11,724,706 B sha256 `ffa876f28f6977366632db1704d15fc5869fdd2b3dbb149977f04327aeaa9f3e`。
  - negatives: 共有 resolver 39 cases、report 15 cases、#120 専用 manifest/report
    32 negative cases（baseline positive 2 含む）すべて fail-closed PASS。
  - Bare は build/link/static validation のみで実行していない。

### 7.4 T12/T13: 比較可能な Native/WASI benchmark v2（12 records）

- 正式出力: `docs/engineering/plonk-bn254-migration-benchmark-v2.jsonl`
  （12 records = IPA 6 + FRI 6、sha256 `2a6ee64586d603ff90596901505df0831804d467f5531ac2d26e431615638a03`）。
  旧 v1 `plonk-bn254-migration-benchmark.jsonl`（6 records）は不変（sha256
  `899cb8ef7dd415c2bf5af186196342d53aedf44c10b6d46796aa78c9ebc95a3f`）。
- 正式実行: `PLONK_BN254_BENCH_RUNS=20 PLONK_BN254_BENCH_WARMUP=2 bash ci/bench_plonk_bn254_migration.sh`
  → exit 0（約 10 分 35 秒、T12 full run）。`python3 ci/validate_plonk_bn254_bench.py
  docs/engineering/plonk-bn254-migration-benchmark-v2.jsonl --complete-12` → PASS
  （backend 2 × target 2 × statement 3 の全 12 組、runs/warmup/cold/invalid 下限、
  p95>=p50、非負/有限、identity/fixture/descriptor pin、duplicate/missing/invalid accepted
  等の negative validator tests も PASS）。
- 計測定義: warm は setup/prepare 後 warmup>=2 + runs>=20 の valid sample を全件 proof
  検証。cold は IPA「fresh prepare_external + 初回 prove/verify」、FRI「fresh descriptor
  inspect + pin 再検証 + fresh CSPRNG prove + verifyPinned」の独立 >=20 sample（process/
  Wasmer 起動は操作 timing から除外し、cold_definition に明記）。invalid は tampered proof
  を独立 >=20 回検証し全件拒否（valid sample に混入しない）。setup/prepare/keygen/params/
  VK/PK/SRS のうち透明統計/API 非提供のものは実測または null + `na_reasons` で明示。
  peak RSS は target ごとの child whole-invocation max RSS（Native 30,576 KiB、WASI
  host 186,848 KiB 等、JSON record に scope/unit を明記）。WASI linear memory は FRI のみ
  sampled capacity を別記録。
- FRI 実測サマリ（Nim typed API layer、ms p50/p95、proof bytes は hiding randomness で範囲）:
  - native add 989.913/1579.498 prove、12.437/13.450 verify、cold prove 979.314/1561.719、
    invalid 0.228/0.287、proof 136507–145211 B、RSS 35132 KiB
  - native mul_add 1047.970/1558.365 prove、13.244/14.703 verify、cold prove
    1019.355/1545.293、invalid 0.311/0.345、proof 162347–172075 B
  - native u128 1672.802/1853.738 prove、16.976/19.031 verify、cold prove 1706.417/2823.872、
    invalid 0.530/1.001、proof 230987–239979 B
  - wasi add 1304.622/2017.345 prove、17.752/22.607 verify、cold prove 1412.848/1858.593、
    invalid 0.287/0.332、proof 135739–146075 B、wasm 5,910,174 B
  - wasi mul_add 1618.623/2585.634 prove、18.469/20.328 verify、cold prove
    1559.324/1979.645、invalid 0.275/0.313、proof 163211–171819 B、wasm 5,910,174 B
  - wasi u128 2141.504/2682.689 prove、22.651/27.086 verify、cold prove 2283.744/3055.507、
    invalid 0.432/0.529、proof 232235–239947 B、wasm 5,910,174 B
  - FRI warm p95 は全 AIR/target で 5 秒参考値以下。FRI は setup p50/p95 0.015–0.051 ms
    程度、descriptor bytes 261/257/1102、public bytes 70/70/190。
- IPA 実測サマリ（Rust example public `rust_crypto_ffi::zakura` API layer、v2 12 records 内の
  6 records; 別 layer のため FRI と直接同等比較しない）: warm prove p50/p95 は native add
  69.543/74.618、mul_add 75.219/82.653、u128 296.560/337.953、wasi add 326.957/372.440、
  mul_add 329.756/432.059、u128 1355.035/1998.351 ms；invalid rejection p50 約 3.9–51.5 ms、
  proof 1760/2016/8064 B、params artifact 16516/16516/32900 B、RSS native 14752 KiB /
  wasi 186848 KiB（scope 詳細は JSONL）。
- 精度・制限: measurement layer は IPA が Rust example 公開 API、FRI が Nim consumer typed
  API で異なる。cold は process-cold ではなく定義済み fresh-handle/fresh-inspect cold。
  FRI proof 長は CSPRNG/hiding randomness で変動。FRI security は透明 HidingFRI/Poseidon2
  の experimental/未監査パラメータで classical 128-bit target を設計目標とし、IPA の
  Pasta/Vesta IPA 古典仮定とは別物。どちらも PQ/AI-safe を主張しない。制約/rounds/query/
  security parameter は性能のため弱めていない。

### 7.5 T14b: 正規 gate・回帰・helper 実行結果

すべてローカルコンテナで実行し、ログは `/tmp/opencode/`（リポジトリ外）:

- `bash ci/test_plonk_bn254_legacy.sh`（full gate 先頭で実行）→ exit 0（legacy Rust lib 2 /
  integration 8、Nim `test_plonk` 9、fixture sha256 `568868de...`、standard 25 archives/
  129 roots に genshi/KZG/plonk symbol 不在）。
- `WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer
  bash ci/test_plonk_bn254_migration.sh` → exit 0（IPA Rust 13+5、FRI Rust 10+4、IPA
  Native/WASI consumer 265/275・verify-only 268/268、IPA Bare final 1,388,045 B、
  FRI verify-only Native/WASI 9 cases 各、T09 interop 9×両方向、FRI Bare final 2,492,749 B、
  negative 32/39/15、`PLONK_BN254_MIGRATION_GATE PASS`）。
- `nimble test -y` → exit 0（common/Native suite 全 PASS、structured events validator PASS）。
- `nimble testWasi` → exit 0（algorithm 220 cases / roots 20 cases、Wasmer 7.6.0、
  WASI SDK 35.0+m、failed 0）。
- `nimble buildWasm` → exit 0（default standard Bare probe 145,382 B、imports 0、
  exports memory+3 probes、manifest standard 25 archives/129 roots、report OK）。
- `nimble benchPlonkBn254Migration` の実体 `ci/bench_plonk_bn254_migration.sh` を T12 が
  full run 実行（上記 §7.4、exit 0・validator PASS・12 records）。旧 v1 不変。
- `bash ci/test_halo2_kzg_migration_fri.sh`（#121 共有 helper/runner 回帰）→ exit 0
  （prover/verify-only suite、interop、closure、Bare final 2,110,902 B、resolver 39/report 15）。
- `bash ci/test_halo2_kzg_migration_legacy.sh` → exit 0（lib_halo2 117、multi 1、robustness 12、
  migration 3 passed）。
- `bash ci/test_zakura_consumer.sh` → exit 0（Zakura consumer PASS）。
- `WASI_SDK_PATH=... WASMER=... bash ci/test_zakura_verifyonly.sh` → exit 0（Native/WASI
  verify-only checks=63、Bare external verify-only final link OK、closure PASS）。※未設定
  環境での初回は fail-closed toolchain 検査で失敗したため、正規固定 env を渡して再実行した。
- `python3 ci/test_validate_test_cases.py` → 10 tests OK、`python3 ci/audit_test_entrypoints.py`
  → `PASS modules=72 cases=567 entries=31`、`PYTHONPATH=ci/wasm python3 -m unittest
  test_verify_only_policy test_verify_report` → 57 tests OK、`python3 ci/test_ci_consolidation.py`
  → 15 tests OK、`python3 ci/test_contract_cleanup.py` → 7 tests OK。
- changed script `bash -n`、Python `py_compile`、`git diff --check` → すべて OK。
- 未実行/対象外: `ci/test_proof_interop.sh --profile all` の一括実行（#120 profile 単体と
  contract selftest、#121 full gate は PASS）、GitHub Actions、macOS、Browser/JS/Node/
  Web Crypto/ICP/mobile、外部監査、本番承認、公開 release。Bare Wasm は link-only で実行
  しない。

## 8. T14a: Issue/branch 要件 → evidence 対応表

| 要件 / checklist | 実装・fixture | 実行した検証（command / case / exit） | 証跡・状態 |
|---|---|---|---|
| P0 legacy opt-in 隔離、標準 build の genshi/KZG/plonk symbols 不在 | `archives.json`、`src/.../plonk*`、`tests/fixtures/plonk_bn254_v1.hex` | `ci/test_plonk_bn254_legacy.sh`: fixture sha256、Cargo tree default/full vs legacy、Rust lib 2 + integration 8、Nim 9 + compile fail、標準 25/129 roots symbol 不在、exit 0 | §2, §6, §7.5 / PASS |
| P1/P2 Zakura/Pasta IPA 3 回路 (add/mul-add/u128 conservation) | `examples/plonk-bn254-migration/src/{add,mul_add,u128_conservation,ffi}.rs`、Cargo.toml、public-only fixtures manifest | Rust prover 13 / verify-only 5、constraint-level `MockProver`、Nim Native checks=265 / WASI checks=275、verify-only 268/268、Native↔WASI fresh proofs、Bare final 1,388,045 B、exit 0 | §4.1, §6, §7.5 / PASS |
| P1 Plonky3 AIR (11,1)/(12,1)/(13,1) と Full-ZK/FRI 制約 | `examples/plonky3-external-air/src/plonk_bn254_migration.rs`、narrow AIR registry、fixtures `tests/fixtures/plonk_bn254_migration/fri/` | Rust prover 10 / verify-only 4、constraint-level negative（selector/copy/range/carry/overflow/public order/padding tamper）、Nim verify-only 9 cases Native/WASI + determinism runs=2、interop 9×両方向（fresh 3/AIR/direction）、Bare final 2,492,749 B、exit 0 | §4.2, §7.1–§7.3 / PASS |
| PLONK statement/gate/public schema、独立 public input、descriptor/circuit digest pin | docs §1/§2/§4、pin modules、fixture manifest、expected public encoder | descriptor pin 不一致/relabel/schema/limit/AIR/revision/public 改変の negative 拒否（Rust/Nim/interop/verify-only）、proof 外 expected public 供給、fixture hash/digest 照合、exit 0 | §4, §7.1–§7.2 / PASS |
| 旧 RCPLK1/BN254 proof/VK/SRS/public inputs の再利用禁止・新 profile 相互拒否 | legacy/新 example tests、interop/verify-only negative | legacy fixture 正例と新 proof 拒否、新 profile が RCPLK1 VK/proof/inputs 拒否、逆方向 legacy verifier が新 proof/instances 拒否、ARM/IPA/FRI 混用拒否 | §5, §6, §7.1–§7.2 / PASS |
| P2 KZG 維持要否 / BLS12-381 条件付き不採用 | `docs/adr/ADR-0131...`、`docs/zkp-dependencies.md` | consumer evidence なし → NOT ADOPTED / unsupported、新規依存/SRS/KZG backend なし、rollback 禁止を docs 監査 | §3, §8 / PASS（設計判断） |
| Native/WASI/Bare の正規 gate と fail-closed | `ci/test_plonk_bn254_migration.sh`、`ci/test_plonk_bn254_legacy.sh`、`ci/test_proof_interop.sh`、`ci/bench_plonk_bn254_migration.sh`、`ci/wasm/*` | 上記 §7.5 全 exit 0、toolchain/archive/fixture/manifest/checksum/zero-case/timeout/forbidden/missing negative を拒否、Bare は link/static のみ | §6, §7.5 / PASS |
| 性能・サイズ・セキュリティ evidence | `examples/.../bench`、`ci/bench_plonk_bn254_migration.sh`、`ci/validate_plonk_bn254_bench.py`、v2 JSONL | 12 records coverage（IPA 6 + FRI 6 = backend2×target2×statement3）、runs/warmup/cold/invalid >=20/>=2、all valid proofs verified、validator PASS、旧 v1 sha256 不変 | §7.4 / PASS |
| entropy/secret handling/fixture public-only | generators/exporter/preflight、Nim/Rust tests、docs | witness はメモリのみ、fixture/log/exchange に witness/PK/secret/legacy bytes なし、CSPRNG proof を毎回検証、verify-only は secret RNG/prover roots 不在、seed fallback なし。既存 crate の Miri/fuzz/zeroization 契約は #122/#128 の shared gates を維持（本 Issue で新規外部 audit は未実施） | §7.1–§7.4 / PASS（ローカル契約） |
| malformed/trailing/oversize/panic/FFI/resource | Rust legacy integration 8、Plonky3/AIR codec tests、Zakura FFI/param tests | malformed/truncated/trailing/oversize/noncanonical/null pointer/wrong count/overflow/panic containment を FFI/raw/Rust/Nim で確認。resource/limit は既存 bounded-size/alloc 上限を維持（新規 lookup backend なし） | §5–§7 / PASS |
| upstream version/license/SBOM/audit status | Cargo.lock/Cargo.toml、`docs/zkp-dependencies.md`、ADR-0131 | genshi 0.3.0 / ark BN254 0.5 / Zakura 4.0.0 / p3 0.8.0 等の既存 pin を維持し新規依存なし、upstream の独立監査未確認を捏造せず experimental/未監査を明記 | §1–§3, §8 / PASS（記録） |
| fresh consumer / local staging / #121/#122/#128 非破壊 | migration consumers、interop、`ci/test_zakura_consumer.sh`、`ci/test_halo2_kzg_migration_*`、`nimble test/testWasi/buildWasm` | consumer PASS、#121 full gate exit 0、#122 verify-only consumer checks=63 PASS、#128 `nimble test`/`testWasi`/`buildWasm` exit 0、inventory 72/567 audit PASS | §7.5 / PASS |
| 範囲外・残制限の明示 | 本 evidence / ADR / guide / branch rule | GitHub Actions、PR/merge、macOS 実機、Browser/JS/Node/Web Crypto/ICP/mobile、外部監査、本番承認、公開 release は未実施・PASS ではない。Bare 未実行。IPA/FRI の measurement layer・cold 定義・RSS scope の差を明記 | §6.5, §7.4–§7.5 / 明示 |

## 9. 2026-12-18 T09–T14 判定まとめ

- **T09 PASS:** FRI AIR (11,1)/(12,1)/(13,1) の Native↔WASI fresh proof 交換（両方向 9 cases /
  各 3 fresh proof、negative 込み）。
- **T10 PASS:** public-only fixtures/pin、verify-only Native/WASI 9 cases + determinism +
  prove 非公開 + archive/feature/root closure。
- **T11 PASS:** FRI verify-only Bare Nim final link（link-only、2,492,749 B）、resolver/report
  共有 + #120 専用 negative 32 cases。
- **T12 PASS:** FRI Native/WASI benchmark（3 AIR × 2 target、v2 JSONL 6 records）。
- **T13 PASS:** IPA benchmark cold/prepare/invalid/size/RSS/schema 補完・実測（v2 6 records）。
- **T14 PASS（ローカル）:** 全正規 gate・helper 回帰・docs 同期・最終監査完了。T06–T08 は
  T09–T14 完了により再判定 PASS、上位 P2 も充足。**experimental / 未監査 /
  production-blocked** と **BLS12-381 KZG NOT ADOPTED** を維持。外部環境・独立監査・
  本番承認・公開 release は対象外・未実施・PASS ではない。


> **0.4.0 Stage D 追記（2026-12-18、#129）:** 退役依存・feature の削除により
> `rustcrypto-ffi/Cargo.toml` / `Cargo.lock` が変化し、`examples/plonky3-external-air`
> の `DEPENDENCY_DIGEST` が更新された。これに伴い現行 FRI fixture / pin を
> exporter で再生成した（manifest sha256 `4de8ccbf...`、descriptor pins add
> `ad5dcba0...` / mul_add `7fff79ca...` / u128 `cd3a0658...`）。本文中の旧 pin・
> 旧 proof bytes・旧 benchmark JSONL は 2026-12-17 時点の historical 記録であり、
> 現行 fixture を表さない。現行値は `plonk_bn254_migration_fri_pin.nim` と
> `tests/fixtures/plonk_bn254_migration/fri/manifest.json` を参照する。
