# ADR 0114 — ZKP 移行の優先順位: BN254 廃止 → Goldilocks / Pasta → BLS12-381 fallback

> **2026-12-11 規範的追補:** P0–P3 は維持する。[ADR-0115](ADR-0115-bls12381-hash-profile-review.md) に従い監査済み → 広く利用・継続保守 → 技術的採用可能の順で選定し experimental 実装・統合・試験を進める。P3 は並行整備可。外部監査/個別承認待ちによる停止は廃止する。Gate D と BN254 廃止は独立。


状態: **Accepted direction（Stage A / Stage B 実装済み。Stage C–D は未完了。production 承認ではない）**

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
| BLS12-381 / Groth16 | BLS12-381 + pairing | `groth16-bls12381` / `-prover` opt-in。hash-free `RCCIRB1` revision 1 | なし（`minimal,groth16-bls12381` の dependency graph に `ark-bn254` なし） |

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
| A | BN254 境界の凍結。legacy 参照の allowlist、優先 profile の BN254 非依存検査、CI gate、inventory | **このブランチで実装** |
| B | `bn254-legacy` feature を導入し、BN254 module を `full` から分離可能にする。既定の `full` は互換のため当面 `bn254-legacy` を含める | **このブランチで実装**（既定 `full` の挙動は不変） |
| C | 既定 `full` / Nim 既定 bundle から BN254 を外し、legacy を明示 opt-in にする。major release と migration guide が必要 | 未完了（#115） |
| D | migration window 後に legacy module / archive / fixture を削除する | 未完了（#115） |

Stage A の実装:

- `ci/test_migration_priority.sh`: 優先 profile の dependency graph に
  `ark-bn254` がないこと、BN254 参照ファイルが allowlist 内であることを検査する。
  `.github/workflows/test.yml` と `nimble testMigrationPriority` に配線した。
- `ci/bn254_legacy_files.txt`: 現時点で BN254 に結合している legacy ファイルの
  allowlist。新規ファイルの追加はレビューなしに通さない。
- `docs/engineering/migration-priority-evidence.md`: 実行結果と inventory。

Stage B の実装:

- `bn254-legacy` feature を追加し、BN254 / Halo2 BN256 / PLONK BN254 /
  BN254 Poseidon の依存を集約した。
- `src/lib.rs` の BN254 module を `bn254-legacy` で gate した。`full` は
  `bn254-legacy` を含むため既定挙動は変わらない。Stage C でこの 1 行を外すことで
  既定 bundle から BN254 を除外できる。
- `bn254_field` / `poseidon` / `poseidon2` は
  `any(bn254-legacy, bn254-field-only)` で gate し、field-only consumer を維持する。
- `minimal,bn254-legacy` は legacy の明示 opt-in 構成として compile する。
  既定 `full` の依存・wire・test は変更しない。

### Stage C–D 実行チェックリスト（#115 / #124）

詳細な実行計画（preconditions、変更対象、rollback、verification matrix、risk register、
open decisions）は [BN254 Stage C–D migration plan](../engineering/bn254-stage-c-d-plan.md)
を正規情報源とする。本 ADR の決定は変更しない。以下は進捗確認用であり、
Stage C/D の完了を主張しない。

Stage C（既定 `full` / Nim 既定 bundle から legacy を外す。breaking release）:

- [ ] P1/P2 consumer を特定し、BLS12-381 fallback が hash-dependent statement を
  代替できないことを #115 で記録する。
- [ ] `minimal,bn254-legacy` / `full,bn254-legacy` の opt-in build と、
  優先 3 profile（`plonky3` / `zakura` / `groth16-bls12381`）の `ark-bn254` 非依存を再確認する。
- [ ] `full` から `bn254-legacy` を外す。`default = ["full"]` を維持するか、
  `bn254-field-only` を既定に残すかを決定し、互換影響を記録する。
- [ ] `archives.json`、Nim vendor sync、release bundle、CI、consumer test を同時更新する。
- [ ] Cargo の明示 opt-in は既存の `full,bn254-legacy` を使う。Nim 側の opt-in 名は
  未実装であり、実装前に確定する（`-d:rustcryptoBn254Legacy` は候補名であって現行仕様ではない）。
- [ ] `ci/test_migration_priority.sh` の `full` 期待値を Stage C（`full` に
  `bn254-legacy` を含まない）へ更新し、`full,bn254-legacy` が legacy を有効化することを検査する。

Stage D（migration window 後の削除）:

- [ ] migration window、deprecation notice、release notes、consumer checklist を満たす。
- [ ] BN254 module / archive / fixture / C ABI を削除し、manifest と
  `ci/bn254_legacy_files.txt` を更新する。silent fallback を作らない。
- [ ] 旧 proof / root / PK / VK の再利用・変換を禁止し、旧 profile の検証要求を
  fail closed にする。

ロールバック: `bn254-legacy` を履歴 proof の検証目的に限り再有効化する。
新規発行・支出認可・note/root 生成には使わない。

## Capability matrix

| Profile | 用途 | 状態 | 優先度 | 備考 |
|---|---|---|---|---|
| BN254 legacy | Groth16 / PLONK / Halo2 KZG / Halo2 IPA / Poseidon | deprecated legacy | **廃止対象（P0）** | 履歴検証のみ。新規資産に使わない |
| Goldilocks (Plonky3) | FRI / Poseidon2 / Merkle / AIR | implemented（opt-in） | **P1** | HP-4。BN254 非依存。監査・128-bit は独立評価 |
| Pasta (Zakura) | Halo2 IPA / Poseidon `P128Pow5T3` | implemented（opt-in） | **P2** | HP-3。BN254 非依存。Pasta IPA の security は別評価 |
| BLS12-381 (Groth16) | pairing / Groth16 | experimental（opt-in） | **P3 fallback** | v2（`RCCIRB2`）で Poseidon / Merkle32 を experimental 実装。PRF は unsupported。v1 は廃止。ADR-0118 |

ADR-0115 の改訂で experimental 実装を包括承認した。HP-5 は v2（`RCCIRB2`）で
Poseidon / Merkle32 を実装済み、PRF は未対応。独立 KAT・audit mapping・
runtime/FFI/性能は残検証（[ADR-0118](ADR-0118-groth16-bls12381-v2-cutover.md)）。

## Non-goals / non-claims

- 本 ADR は BN254 の完全削除が完了したことを主張しない。Stage C–D は未完了であり、
  #115 の major release 判断に引き渡す。
- Goldilocks / Pasta の production 採用、監査完了、128-bit security を主張しない。
- BLS12-381 の採用・本番承認、hash gadget の提供を主張しない。
- 旧 BN254 資産・note・root・nullifier の移行を本ライブラリで実行しない。
- 性能を理由に暗号パラメータ、depth、range、制約を弱めない。

## Consequences

### 正の影響

- BN254 廃止を最優先にしつつ、既存の Goldilocks / Pasta profile を先に評価できる。
- 新規コードが BN254 へ結合することを CI で検出でき、廃止作業が後退しない。
- BLS12-381 hash の未承認を理由に BN254 を継続する判断を防げる。

### 負の影響・制約

- BN254 legacy の削除は major release と consumer の移行を伴う。
- Goldilocks / Pasta はそれぞれ別の proof system・wire・監査 scope を持ち、
  BN254 からの自動移行はできない。
- BLS12-381 fallback は hash-dependent statement をまだ提供できない。

## References

- [ADR 0113](ADR-0113-bls12381-hash-gadget-blocked.md)
- [ADR 0115](ADR-0115-bls12381-hash-profile-review.md)（H0c: BLS hash profile は未承認）
- [ADR 0111](ADR-0111-bn254-field-only-and-hash-profiles.md)
- [ADR 0110](ADR-0110-groth16-bls12381.md)
- [docs/hash-profiles.md](../hash-profiles.md)
- [docs/zkp-dependencies.md](../zkp-dependencies.md)
- [docs/migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md)
- [docs/engineering/h0a-goldilocks-pasta-evaluation.md](../engineering/h0a-goldilocks-pasta-evaluation.md)
- [docs/engineering/h0b-bls-hash-candidates.md](../engineering/h0b-bls-hash-candidates.md)
- [docs/engineering/migration-priority-evidence.md](../engineering/migration-priority-evidence.md)
- [docs/engineering/groth16-to-plonky3-migration.md](../engineering/groth16-to-plonky3-migration.md)
- `ci/test_migration_priority.sh`
- `ci/bn254_legacy_files.txt`
