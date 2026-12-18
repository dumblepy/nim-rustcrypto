# ADR 0114 — ZKP 移行の優先順位: BN254 廃止 → Goldilocks / Pasta → BLS12-381 fallback

> **2026-12-11 規範的追補:** P0–P3 は維持する。[ADR-0115](ADR-0115-bls12381-hash-profile-review.md) に従い監査済み → 広く利用・継続保守 → 技術的採用可能の順で選定し experimental 実装・統合・試験を進める。P3 は並行整備可。外部監査/個別承認待ちによる停止は廃止する。Gate D と BN254 廃止は独立。
>
> **2026-12-15 追補（Stage C / 0.4.0、歴史）:** 初版 0.4.0 では `full` から `bn254-legacy` / `bn254-field-only` を外し、legacy/field-only を 0.4.x migration window の明示 opt-in とする段階計画を記録した。この migration window プランは **下記 2026-12-18 追補により superseded** である。
>
> **2026-12-18 追補（Stage D 完了 / 0.4.0 breaking cutover、#129）:** Branch 129 は maintainer 承認済みの 0.4.0 breaking cutover として **Stage D を実装した**。BN254 proof/hash backend（Groth16/BN254 verifier・prover、PLONK/BN254 genshi KZG、Halo2 KZG/BN254 SHPLONK、Halo2 IPA/BN254、Poseidon/BN254、Poseidon2/BN254、関連 circuit/gadget/Merkle/PRF）と、退役 Cargo features `bn254-legacy` / `bn254-field-only` / `halo2-ipa-*`、Nim defines `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、退役 modules / C ABI roots / archive IDs（7 ID）/ assets を現行 tree と全配布物から **完全削除** した。BN254 は独立 opt-in の standalone 基本機能（Fr canonical codec と G1/G2 canonical validation）だけを保持する: Cargo feature `bn254`（`minimal,bn254` 最小）、Nim `-d:rustcryptoBn254`、modules `bn254.nim` / `bn254_field.nim`、archives `bn254` + `bn254_field`（独立 minimal は共有 `field_profile` + `common` の計 4 archive）、asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` + `.sha256`、Nimble `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`、target Native/WASI/Bare。既存の Fr 32B BE canonical codec・G1/G2 encoding・point-at-infinity・on-curve/subgroup・error contract は不変であり、新規 arithmetic / pairing / 署名 / proof API は追加しない。`field_profile` ID=1 は標準 bundle の純粋な canonical codec として残り、BN254 backend を import/link しない。旧 opt-in 経路・動作する legacy shim・silent fallback・旧 asset は存在しない。正規移行先は Plonky3 HP-4、Zakura HP-3、BLS12-381 v2（experimental fallback）。詳細は [Stage D inventory](../engineering/bn254-stage-d-inventory.md)、[Stage D evidence](../engineering/bn254-stage-d-evidence.md)、[v0.4.0 release notes](../releases/v0.4.0.md)、[migration guide](../migration-bn254-field-profiles.md) を参照する。


状態: **Accepted direction（Stage A / B / C は歴史、Stage D は 0.4.0 breaking cutover（#129）で実装済み。production 承認ではない）**

日付: 2026-12-10

関連:

- 親 Issue #115（BN254 廃止・移行の共通方針）
- #119（Groth16/BLS12-381 の hash-free profile）、#123（field / hash 契約）
- #124（BLS12-381 の hash-dependent gadget。experimental 実装許可）
- [ADR 0110](ADR-0110-groth16-bls12381.md)（Groth16/BLS12-381 experimental profile）
- [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)（v2-only cutover。v1 廃止）
- [v2 cutover 実装・再生成記録](../engineering/v2-cutover.md)
- [ADR 0111](ADR-0111-bn254-field-only-and-hash-profiles.md)（BN254 field-only と hash profile registry）
- [ADR 0113](ADR-0113-bls12381-hash-gadget-blocked.md)（BLS12-381 hash gadget の条件付き不採用）
- [docs/hash-profiles.md](../hash-profiles.md)（HP-3 Pasta / HP-4 Goldilocks / HP-5 BLS）
- [docs/zkp-dependencies.md](../zkp-dependencies.md)（backend / dependency matrix）
- [docs/migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md)
- [v0.4.0 release notes](../releases/v0.4.0.md)
- [docs/engineering/bn254-stage-c-d-plan.md](../engineering/bn254-stage-c-d-plan.md)
- [docs/engineering/migration-priority-evidence.md](../engineering/migration-priority-evidence.md)
- [docs/engineering/bls12381-hash-gadget-evidence.md](../engineering/bls12381-hash-gadget-evidence.md)

## Context

2026-12-06 の BN254 security warning を受け、本リポジトリは BN254 を新規資産の
安全性前提にしない方針を採っている。一方で、既存の BN254 legacy（Groth16/BN254、
PLONK/BN254、Halo2 KZG/BN254、Halo2 IPA/BN254、BN254 Poseidon/Poseidon2）は
履歴 proof の検証互換のために残っている。BN254 の廃止は、単に BLS12-381 の
hash gadget を追加することではなく、**新規用途を BN254 非依存の profile へ移し、
legacy の依存と配布を段階的に縮小する**ことである。

利用可能な移行先は次の 3 系統である。

| 系統 | field / proof | 現状 | BN254 依存 |
|---|---|---|---|
| Goldilocks / Plonky3 | Goldilocks + FRI（transparent） | `plonky3` opt-in。HP-4 Poseidon2、application sponge / Merkle / AIR が実装済み | なし（`minimal,plonky3` の dependency graph に `ark-bn254` なし） |
| Pasta / Zakura | Pasta + Halo2 IPA（transparent） | `zakura` opt-in。HP-3 Poseidon `P128Pow5T3`、circuit / Nim digest が実装済み | なし（`minimal,zakura` の dependency graph に `ark-bn254` なし） |
| BLS12-381 / Groth16 | BLS12-381 + pairing | `groth16-bls12381` / `-prover` opt-in。**v2-only**（`RCCIRB2` / `RCG16B2K/P/V`。v1 は ADR-0118 で廃止）。Poseidon / Merkle32 / PRF は experimental、監査・production 未承認 | なし（`minimal,groth16-bls12381` の dependency graph に `ark-bn254` なし） |

#123 は BLS12-381 `Fr` hash（HP-5）を unsupported とし、#124 は
[ADR-0113](ADR-0113-bls12381-hash-gadget-blocked.md) で blocked / 条件付き不採用を
記録した。したがって、BLS12-381 を hash-dependent statement の第一候補にすると、
未承認 profile の完成を待つ間、BN254 廃止が遅れる。優先順位を明示する必要がある。

## Decision

### 1. BN254 廃止を最優先（P0）

- 新規の資産・note・state・circuit・proof は BN254 を安全性前提にしない。
- 新しい module / feature / archive / test が BN254 への依存を追加してはならない。
  追加が必要な場合は、legacy 互換の範囲と削除計画を ADR で明示する。
- 既存 BN254 legacy は **履歴 proof の検証互換** に限定し、新規発行・支出認可の
  根拠にしない。旧 proof の再帰ラップで安全性は回復しない。
- BN254 の廃止は一度に削除するのではなく、境界の凍結 → feature 分離 →
  既定 bundle からの除外 → 削除、の段階で行う。

### 2. Goldilocks / Pasta を優先（P1 / P2）

- hash-dependent または transparent な statement は、**Goldilocks（Plonky3、HP-4）**
  を第一候補、**Pasta（Zakura、HP-3）** を第二候補とする。
- 採用可否は、statement の表現力、field 演算、hash profile、proof size、target
  （native / wasm / ICP）、監査・性能 gate で個別に判断する。優先順位は
  「無条件の採用」ではなく、**BN254 より先に評価する**という順序である。
- 既存の Plonky3 / Zakura 実装を再利用し、新しい独自 permutation / PCS /
  Fiat–Shamir を設計しない。

### 3. BLS12-381 は fallback（P3）

- BLS12-381 / Groth16 は、Goldilocks / Pasta が statement・target・security の
  要件を満たせない場合の fallback とする。実験的・opt-in の位置づけを維持する。
  wire / API は v2 専用（`RCCIRB2` / `RCG16B2K/P/V`）であり、v1 は
  [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md) で廃止する。
- BLS12-381 の hash-dependent gadget は ADR-0115 に従い experimental 実装を進める。監査・独立 KAT の残検証は並行、production は別 gate。
- BLS12-381 を採用する場合も、BN254 legacy を暗黙に有効化しない。

### 4. 相互運用と変換の禁止

- profile / field / proof / VK / root / digest の暗黙変換、silent fallback、
  旧 BN254 root の再解釈を行わない。
- Goldilocks / Pasta / BLS12-381 の間で proof や digest を相互運用しない。
- consumer は profile ID / revision、circuit / VK digest、domain separation を
  独立に pin する。

### 5. BN254 廃止の段階計画

| Stage | 内容 | 状態 |
|---|---|---|
| A | BN254 境界の凍結。legacy 参照の allowlist、優先 profile の BN254 非依存検査、CI gate、inventory | 実装済み。main/current branch に統合済み（#124/#125/#126/#127） |
| B | `bn254-legacy` feature を導入し、BN254 module を `full` から分離可能にする。当時は `full` が `bn254-legacy` を含んだ | 実装済み（Stage C 前の履歴）。main/current branch に統合済み（#124/#125/#126/#127） |
| C | 既定 `full` / Nim 既定 bundle から BN254 を外し、legacy / field-only を明示 opt-in にする。breaking release **0.4.0**、release notes、migration guide、opt-in assets / defines | **歴史（superseded）**: 初版 0.4.0 の Stage C 記録。legacy/field-only opt-in は #129 で削除された |
| D | legacy module / archive / fixture / C ABI を削除する | **0.4.0 breaking cutover（#129）で実装済み**。独立 BN254 opt-in のみ保持し、BN254 依存 proof/hash backend・旧 feature/define/ID/asset を完全削除。詳細は [Stage D inventory](../engineering/bn254-stage-d-inventory.md) / [evidence](../engineering/bn254-stage-d-evidence.md) |

> **以下 Stage A / B / C の実装記述は歴史（superseded by #129）である。旧 feature / define / asset は現行手順ではない。**

Stage A の実装（歴史）:

- `ci/test_migration_priority.sh`: 優先 profile の dependency graph に
  `ark-bn254` がないこと、BN254 参照ファイルが allowlist 内であることを検査する。
  `.github/workflows/test.yml` と `nimble testMigrationPriority` に配線した。
- `ci/bn254_legacy_files.txt`: 現時点で BN254 に結合している legacy ファイルの
  allowlist。新規ファイルの追加はレビューなしに通さない。
- `docs/engineering/migration-priority-evidence.md`: 実行結果と inventory。

Stage B の実装（Stage C 前の履歴。0.4.0 では `full` から除外済み）:

- `bn254-legacy` feature を追加し、BN254 / Halo2 BN256 / PLONK BN254 /
  BN254 Poseidon の依存を集約した。
- `src/lib.rs` の BN254 module を `bn254-legacy` で gate した。`full` は
  `bn254-legacy` を含むため既定挙動は変わらない。Stage C でこの 1 行を外すことで
  既定 bundle から BN254 を除外できる。
- `bn254_field` / `poseidon` / `poseidon2` は
  `any(bn254-legacy, bn254-field-only)` で gate し、field-only consumer を維持する。
- `minimal,bn254-legacy` は legacy の明示 opt-in 構成として compile する。
  Stage B 時点の既定 `full` の依存・wire・test は変更しなかった（履歴）。

Stage C の実装（初版 0.4.0、歴史 / superseded by #129）:

- `default = ["full"]` を維持し、`full` から `bn254-legacy` と
  `bn254-field-only` の両方を外した。標準 default bundle は BN254 の
  curve / field / proof archive を含まない。
- `bn254-legacy` / `bn254-field-only` feature 定義は 0.4.x の opt-in 用に残す。
  Cargo の opt-in は `full,bn254-legacy` / `minimal,bn254-legacy`（legacy 全体）と
  `bn254-field-only` / `full,bn254-field-only`（`bn254_field` / `poseidon` /
  `poseidon2` のみ、curve / proof なし）。
- `archives.json` の 9 archive（`bn254`, `bn254_field`, `poseidon`, `poseidon2`,
  `groth16`, `groth16_prover`, `plonk_bn254`, `halo2_kzg`, `halo2_ipa`）を
  `optional: true` とし、標準 bundle から除外した。標準 bundle は残りの
  24 algorithm archive + `common`（計 25 archive）で、`field_profile`
  （純粋な codec。BN254 legacy profile ID 1 の codec validation のみ対応し、
  proof/curve backend ではない）を含む。
- 標準と別に opt-in release asset を公開する:
  `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`（+ `.sha256`）と
  `rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz`（+ `.sha256`）。
  標準 bundle には含めない。
- Nim は `-d:rustcryptoBn254Legacy`（legacy curve/proof + field/hash）と
  `-d:rustcryptoBn254FieldOnly`（field/hash-only）で opt-in する。既定の
  `import rustcrypto` は BN254 module を公開せず、BN254 archive を要求しない。
  `rustcrypto/algorithm/bn254`, `groth16`, `plonk`, `halo2`, `halo2_ipa` の
  直接 import は `rustcryptoBn254Legacy` なしで compile-time fail closed、
  field-only module（`bn254_field`, `poseidon`, `poseidon2`）はどちらかの define を
  要求する。define があっても標準 bundle に archive がなければ link resolver が
  fail closed し、silent fallback しない。
- Nimble に opt-in fetch task `nimble fetchRustFfiBn254Legacy` と
  `nimble fetchRustFfiBn254FieldOnly` を追加する。
- 歴史（Stage C 初版）: 既存 API / wire の意味は暗黙変更しない前提で legacy/field-only
  opt-in を残した。現行 #129 ではこれを superseded し、旧 API / feature / define /
  asset を完全削除した。優先 3 profile（`plonky3` / `zakura` / `groth16-bls12381`）の
  `ark-bn254` 非依存経路は維持する。
- `ci/test_migration_priority.sh` の `full` 期待値を反転し、`full` に
  `bn254-legacy` / `bn254-field-only` / `ark-bn254` が入らないこと、
  opt-in 構成が legacy / field-only を有効化すること、優先 profile が BN254
  非依存であることを検査する。release bundle / fresh consumer も標準 bundle に
  BN254 が入らない前提へ更新する。

### Stage C–D 実行チェックリスト（#115 / #124 / #129）

詳細な履歴計画は [BN254 Stage C–D migration plan](../engineering/bn254-stage-c-d-plan.md)、
0.4.0 の確定契約は [Stage D inventory](../engineering/bn254-stage-d-inventory.md) を
参照する。Stage A/B/C の記述と旧 opt-in 手順（`bn254-legacy` / `bn254-field-only` /
`rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly` / 旧 asset）は **歴史であり
現行手順ではない**。

Stage D（0.4.0 breaking cutover、Branch 129 / #129 で実装）:

- [x] 0.4.0 独立 BN254 opt-in 契約を確定: Cargo `bn254`（`minimal,bn254`）、Nim
  `-d:rustcryptoBn254`、modules `bn254` / `bn254_field`、archives `bn254` /
  `bn254_field`（+ shared `field_profile` / `common`）、asset
  `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` + `.sha256`、Nimble
  `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`、Native/WASI/Bare。
- [x] BN254 dependency の完全排除: Groth16/BN254、PLONK/BN254、Halo2 KZG/BN254、
  Halo2 IPA/BN254、Poseidon/BN254、Poseidon2/BN254 と関連 circuit/gadget/Merkle/PRF、
  退役 Cargo features / Nim defines / modules / C ABI roots / 7 archive IDs / 旧 assets
  を削除。非 BN254 profile の dependency closure から `ark-bn254` と退役専用依存を除去。
- [x] 旧 define は warning + 明示 compile-time error、旧 module は removed 診断、
  旧 feature は unknown feature、旧 C ABI root の link は失敗。旧 ID / wire / status
  の再割当なし、silent fallback なし。
- [x] 正規移行先 API（Plonky3 HP-4 `Plonky3Backend[P]`、Zakura HP-3、Groth16/BLS12-381
  v2）と consumer-owned 移行例、migration guide を整備。
- [x] `field_profile` ID=1 を standard pure codec として保持（BN254 backend 非依存）。
- [x] 設計・API 文書・ADR・release notes・inventory・migration guide を 0.4.0 現行仕様へ
  同期（本書は契約を記録し、実行結果は
  [Stage D evidence](../engineering/bn254-stage-d-evidence.md) を参照）。
- [ ] 実行検証（S1/S2/S3・依存/archive/symbol closure・negatives・fresh consumer・
  staging）の最終記録は lead が [Stage D evidence](../engineering/bn254-stage-d-evidence.md)
  に記入する。未検証項目を完了扱いしない。

### Open decisions（解決済み、2026-12-15）

| ID | 決定事項 | 決定 |
|---|---|---|
| OD1 | Stage C の release version と `default` | **0.4.0** の breaking release。`default = ["full"]` を維持する。`full` の中身だけを変更する。 |
| OD2 | `full` に `bn254-field-only` を残すか | **残さない。** `bn254-legacy` と `bn254-field-only` の両方を `full` / default から除外する。field/hash（`bn254_field` / `poseidon` / `poseidon2`）は opt-in 時のみ提供し、legacy hash compatibility は opt-in で維持する。標準の `field_profile` は codec validation のみで proof/curve backend ではない。 |
| OD3 | migration window と Stage D の earliest release | 歴史（superseded by #129）: 初版は migration window 0.4.x / Stage D earliest 0.5.0 / 未完了とした。0.4.0 breaking cutover（#129）で Stage D を実装済み（独立 BN254 opt-in のみ保持、旧 opt-in 経路は削除）。 |
| OD4 | Nim の opt-in 名と方式 | `-d:rustcryptoBn254Legacy`（legacy curve/proof + field/hash）と `-d:rustcryptoBn254FieldOnly`（field/hash-only）。専用 release asset `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz` / `rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz`（各 `.sha256` 付き）と fetch task `nimble fetchRustFfiBn254Legacy` / `nimble fetchRustFfiBn254FieldOnly`。標準 bundle には混ぜない。 |
| OD5 | consumer / archive の所有者と承認 | **#115 maintainer** が方針・release 判断を所有し、**release owner** が opt-in asset / checksum / 保持期間（0.4.x migration window）を運用する。consumer は自アプリの profile / VK / 資産移行を独立に承認・実施する。rollback は明示 opt-in または前回 release への pin であり、default 再有効化ではない。 |

補足: `default = ["full"]` は維持されるが、0.4.0 の `full` は `bn254-legacy` も
`bn254-field-only` も含まない。`full,bn254-legacy` は legacy 全体（field-only を
含む）の明示 opt-in、`bn254-field-only`（または `full,bn254-field-only`）は
`bn254_field` / `poseidon` / `poseidon2` のみの明示 opt-in である。C ABI / wire は
opt-in 時に従来どおりで、暗黙の API/wire 変更・cross-curve cast / fallback はない。

## Capability matrix

| Profile | 用途 | 状態 | 優先度 | 備考 |
|---|---|---|---|---|
| BN254 standalone | Fr canonical codec / G1/G2 validation | **独立 opt-in（0.4.0）**: Cargo `bn254` / Nim `-d:rustcryptoBn254` / 独立 bundle | 維持（限定範囲） | 新規 arithmetic / pairing / proof / hash は追加しない。`field_profile` ID=1 は standard pure codec |
| BN254 legacy backends | Groth16 / PLONK / Halo2 KZG / Halo2 IPA / Poseidon / Poseidon2 | **REMOVED in 0.4.0（#129）** | 削除済み（旧 opt-in / shim / asset なし） | 正規移行先は次行以降。旧 proof/digest/ID/wire の再利用・変換禁止 |
| Goldilocks (Plonky3) | FRI / Poseidon2 / Merkle / AIR | implemented（opt-in） | **P1** | HP-4。BN254 非依存。監査・128-bit は独立評価 |
| Pasta (Zakura) | Halo2 IPA / Poseidon `P128Pow5T3` | implemented（opt-in） | **P2** | HP-3。BN254 非依存。Pasta IPA の security は別評価 |
| BLS12-381 (Groth16) | pairing / Groth16 | experimental（opt-in） | **P3 fallback** | v2（`RCCIRB2`）で Poseidon / Merkle32 を experimental 実装。PRF は unsupported。v1 は廃止。ADR-0118 |

ADR-0115 の改訂で experimental 実装を包括承認した。HP-5 は v2（`RCCIRB2`）で
Poseidon / Merkle32 を実装済み、PRF は未対応。独立 KAT・audit mapping・
runtime/FFI/性能は残検証（[ADR-0118](ADR-0118-groth16-bls12381-v2-cutover.md)）。

## Non-goals / non-claims

- Stage D（BN254 依存 proof/hash backend の完全削除）は 0.4.0 breaking cutover
  （#129）で実装済み。独立 BN254 は Fr canonical codec と G1/G2 validation の限定
  opt-in のみを保持し、互換 shim や旧配布物は提供しない。検証状態は
  [Stage D evidence](../engineering/bn254-stage-d-evidence.md) を参照する。
- 0.4.0 の実装をもって production 承認、独立監査完了、AI-proof / PQ-safe、
  128-bit security を主張しない。BN254 の安全性警告は維持する。
- Goldilocks / Pasta の production 採用、監査完了、128-bit security を主張しない。
- BLS12-381 の採用・本番承認、hash gadget の提供を主張しない。BLS12-381 も
  pairing / DLP 依存であり PQ-safe / AI-safe ではない。
- 旧 BN254 資産・note・root・nullifier・proof・PK・VK・SRS の移行・再利用・変換・
  cast を本ライブラリで実行しない。
- 性能を理由に暗号パラメータ、depth、range、制約を弱めない。

## Consequences

### 正の影響

- BN254 廃止を最優先にしつつ、既存の Goldilocks / Pasta profile を先に評価できる。
- 新規コードが BN254 へ結合することを CI で検出でき、廃止作業が後退しない。
- BLS12-381 hash の未承認を理由に BN254 を継続する判断を防げる。

### 負の影響・制約

- 0.4.0 は breaking release であり、BN254 依存 proof/hash backend、C ABI symbol、
  archive、旧 feature/define/asset が現行 tree から消える。consumer は Goldilocks /
  Pasta / BLS12-381 などへの移行が必要になる。独立 BN254 基本機能のみ opt-in。
- BN254 依存 backend は完全削除済みであり、旧 API への rollback 経路はない
  （履歴参照は過去固定版の隔離使用に限る）。
- Goldilocks / Pasta はそれぞれ別の proof system・wire・監査 scope を持ち、
  BN254 からの自動移行はできず、旧 proof / root / PK / VK / SRS の再利用・変換・
  cast は禁止される。
- BLS12-381 fallback は experimental / opt-in であり、hash gadget の残検証と
  audit が別 gate。BN254 からの暗黙移行や安全性の自動回復はない。

## References

- [ADR 0113](ADR-0113-bls12381-hash-gadget-blocked.md)
- [ADR 0115](ADR-0115-bls12381-hash-profile-review.md)（H0c: BLS hash profile は未承認）
- [ADR 0111](ADR-0111-bn254-field-only-and-hash-profiles.md)
- [ADR 0110](ADR-0110-groth16-bls12381.md)
- [docs/hash-profiles.md](../hash-profiles.md)
- [docs/zkp-dependencies.md](../zkp-dependencies.md)
- [docs/migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md)
- [v0.4.0 release notes](../releases/v0.4.0.md)
- [BN254 Stage C–D migration plan](../engineering/bn254-stage-c-d-plan.md)
- [docs/engineering/h0a-goldilocks-pasta-evaluation.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0a-goldilocks-pasta-evaluation.md)
- [docs/engineering/h0b-bls-hash-candidates.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0b-bls-hash-candidates.md)
- [docs/engineering/migration-priority-evidence.md](../engineering/migration-priority-evidence.md)
- [docs/engineering/groth16-to-plonky3-migration.md](../engineering/groth16-to-plonky3-migration.md)
- `ci/test_migration_priority.sh`
- `ci/bn254_legacy_files.txt`
