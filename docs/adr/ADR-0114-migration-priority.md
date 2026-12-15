# ADR 0114 — ZKP 移行の優先順位: BN254 廃止 → Goldilocks / Pasta → BLS12-381 fallback

> **2026-12-11 規範的追補:** P0–P3 は維持する。[ADR-0115](ADR-0115-bls12381-hash-profile-review.md) に従い監査済み → 広く利用・継続保守 → 技術的採用可能の順で選定し experimental 実装・統合・試験を進める。P3 は並行整備可。外部監査/個別承認待ちによる停止は廃止する。Gate D と BN254 廃止は独立。
>
> **2026-12-15 追補（Stage C / 0.4.0）:** breaking release **0.4.0** で Stage C を実装する。`default = ["full"]` は維持し、`full` から `bn254-legacy` と `bn254-field-only` の両方を外す。標準 bundle に BN254 の curve/field/proof archive を含めず、legacy BN254 は **0.4.x の migration window に限り明示 opt-in** とする。Stage D は earliest **0.5.0**、かつ consumer の移行 evidence（少なくとも 90 日 / 1 release cycle）が揃った後に限り実施する。**Stage D は未完了であり、BN254 の完全削除を完了したものではない。** 詳細な決定は下記「Stage C 実装と解決済み決定」「Open decisions」および [v0.4.0 release notes](../releases/v0.4.0.md) を参照する。


状態: **Accepted direction（Stage A / B / C 実装済み。Stage C は 0.4.0 の breaking release。Stage D は未完了。production 承認ではない）**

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
| C | 既定 `full` / Nim 既定 bundle から BN254 を外し、legacy / field-only を明示 opt-in にする。breaking release **0.4.0**、release notes、migration guide、opt-in assets / defines | **0.4.0 で実装**（このブランチ。#115）。2026-12-15 に Linux x86_64 統合検証 PASS、詳細と未実行範囲は evidence §4h.5 を参照 |
| D | migration window 後に legacy module / archive / fixture / C ABI を削除する | **未完了**（#115）。earliest 0.5.0、consumer 移行 evidence（少なくとも 90 日 / 1 release cycle）後 |

Stage A の実装:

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

Stage C の実装（0.4.0、このブランチ）:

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
- 既存 API / wire の意味は暗黙変更しない。opt-in で有効化した legacy API / wire は
  従来どおりで、field-only 分離と legacy hash 互換も維持する。優先 3 profile
  （`plonky3` / `zakura` / `groth16-bls12381`）の `ark-bn254` 非依存経路は維持する。
- `ci/test_migration_priority.sh` の `full` 期待値を反転し、`full` に
  `bn254-legacy` / `bn254-field-only` / `ark-bn254` が入らないこと、
  opt-in 構成が legacy / field-only を有効化すること、優先 profile が BN254
  非依存であることを検査する。release bundle / fresh consumer も標準 bundle に
  BN254 が入らない前提へ更新する。

### Stage C–D 実行チェックリスト（#115 / #124）

詳細な実行計画（preconditions、変更対象、rollback、verification matrix、
risk register、解決済み決定）は [BN254 Stage C–D migration plan](../engineering/bn254-stage-c-d-plan.md)
を正規情報源とする。本 ADR の決定は変更しない。以下は進捗確認用であり、
Stage D の完了を主張しない。Stage C の実装チェックは [x]、最終統合検証の
確定待ち項目は [ ] とする。

Stage C（既定 `full` / Nim 既定 bundle から legacy と field-only を外す。breaking release 0.4.0）:

- [x] P1/P2 consumer の移行先候補と BLS12-381 fallback の制約を記録し、
  migration guide / release notes を整備する（[v0.4.0 release notes](../releases/v0.4.0.md)）。
- [x] `minimal,bn254-legacy` / `full,bn254-legacy` の opt-in build と
  field-only opt-in、優先 3 profile（`plonky3` / `zakura` / `groth16-bls12381`）の
  `ark-bn254` 非依存を CI で検査する。最終統合テスト結果は evidence を参照。
- [x] `full` から `bn254-legacy` と `bn254-field-only` を外し、
  `default = ["full"]` を維持した（OD1 / OD2）。
- [x] `archives.json`、Nim vendor sync、release bundle、CI、consumer test、
  opt-in assets / fetch task / defines を同時更新する（OD4）。
- [x] Cargo の明示 opt-in は `full,bn254-legacy` / `minimal,bn254-legacy`、
  Nim の opt-in は `-d:rustcryptoBn254Legacy` と
  `nimble fetchRustFfiBn254Legacy`、field-only は `-d:rustcryptoBn254FieldOnly` と
  `nimble fetchRustFfiBn254FieldOnly`。
- [x] `ci/test_migration_priority.sh` の `full` 期待値を反転し、
  `full` に `bn254-legacy` / `bn254-field-only` が入らないこと、
  opt-in 構成が legacy / field-only を有効化することを検査する。
- [x] migration window を 0.4.x、Stage D の earliest release を 0.5.0
  （consumer 移行 evidence が少なくとも 90 日 / 1 release cycle 揃った後）と決定する（OD3）。
- [ ] Stage C の最終統合検証（CI gate / fresh consumer / bundle listing /
  各 target の結果）を evidence に記録する。**未検証項目を完了扱いしない。**

Stage D（migration window 後の削除。未完了）:

- [ ] migration window、deprecation notice、release notes、consumer checklist を満たす。
  0.4.0 時点では notice / notes / consumer checklist を提供済みだが、window と
  移行 evidence は未完了。
- [ ] BN254 module / archive / fixture / C ABI を削除し、manifest と
  `ci/bn254_legacy_files.txt` を更新する。silent fallback を作らない。
- [ ] 旧 proof / root / PK / VK の再利用・変換を禁止し、旧 profile の検証要求を
  fail closed にする。

ロールバック（0.4.0）: default/full に `bn254-legacy` を戻さない。問題があれば
consumer を明示 opt-in 構成（`full,bn254-legacy` + legacy asset / define）へ切り替えるか、
0.3.x 等の前回 release に pin する。ロールバック後も `bn254-legacy` は履歴 proof の
検証目的に限り、新規発行・支出認可・note/root 生成には使わない。

### Open decisions（解決済み、2026-12-15）

| ID | 決定事項 | 決定 |
|---|---|---|
| OD1 | Stage C の release version と `default` | **0.4.0** の breaking release。`default = ["full"]` を維持する。`full` の中身だけを変更する。 |
| OD2 | `full` に `bn254-field-only` を残すか | **残さない。** `bn254-legacy` と `bn254-field-only` の両方を `full` / default から除外する。field/hash（`bn254_field` / `poseidon` / `poseidon2`）は opt-in 時のみ提供し、legacy hash compatibility は opt-in で維持する。標準の `field_profile` は codec validation のみで proof/curve backend ではない。 |
| OD3 | migration window と Stage D の earliest release | migration window は **0.4.x**。Stage D は earliest **0.5.0** で、consumer 移行 evidence（少なくとも 90 日 / 1 release cycle）が揃った後に限る。Stage D は未完了。 |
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
| BN254 legacy | Groth16 / PLONK / Halo2 KZG / Halo2 IPA / Poseidon / Poseidon2 | deprecated legacy **opt-in**（0.4.0 以降は標準 bundle に含めない。0.4.x migration window） | **廃止対象（P0、Stage D 未完了）** | 履歴検証のみ。新規資産に使わない。`bn254-legacy` / `bn254-field-only` の明示 opt-in と専用 asset / define が必要 |
| Goldilocks (Plonky3) | FRI / Poseidon2 / Merkle / AIR | implemented（opt-in） | **P1** | HP-4。BN254 非依存。監査・128-bit は独立評価 |
| Pasta (Zakura) | Halo2 IPA / Poseidon `P128Pow5T3` | implemented（opt-in） | **P2** | HP-3。BN254 非依存。Pasta IPA の security は別評価 |
| BLS12-381 (Groth16) | pairing / Groth16 | experimental（opt-in） | **P3 fallback** | v2（`RCCIRB2`）で Poseidon / Merkle32 を experimental 実装。PRF は unsupported。v1 は廃止。ADR-0118 |

ADR-0115 の改訂で experimental 実装を包括承認した。HP-5 は v2（`RCCIRB2`）で
Poseidon / Merkle32 を実装済み、PRF は未対応。独立 KAT・audit mapping・
runtime/FFI/性能は残検証（[ADR-0118](ADR-0118-groth16-bls12381-v2-cutover.md)）。

## Non-goals / non-claims

- 本 ADR は BN254 の完全削除が完了したことを主張しない。**Stage C（0.4.0）は
  実装済みだが Stage D は未完了**であり、legacy module / archive / fixture / C ABI は
  0.4.x の opt-in として残る。完全削除は earliest 0.5.0 で別判断とする。
- Stage C の実装をもって production 承認、独立監査完了、AI-proof / PQ-safe、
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

- 0.4.0 は breaking release であり、既定 `full` / 標準 bundle から BN254 archive と
  C ABI symbol が消える。consumer は Goldilocks / Pasta などへの移行、または
  明示 opt-in（feature / define / fetch task / 別 asset）が必要になる。
- BN254 legacy の **完全削除**（Stage D）は未完了で、0.4.x の migration window と
  consumer 移行 evidence に依存する。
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
- [docs/engineering/h0a-goldilocks-pasta-evaluation.md](../engineering/h0a-goldilocks-pasta-evaluation.md)
- [docs/engineering/h0b-bls-hash-candidates.md](../engineering/h0b-bls-hash-candidates.md)
- [docs/engineering/migration-priority-evidence.md](../engineering/migration-priority-evidence.md)
- [docs/engineering/groth16-to-plonky3-migration.md](../engineering/groth16-to-plonky3-migration.md)
- `ci/test_migration_priority.sh`
- `ci/bn254_legacy_files.txt`
