# BN254 Stage C–D migration plan（#115 / #124）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **状態（0.4.0 breaking cutover、Branch 129 / #129、2026-12-18 更新）: Stage D は
> 0.4.0 で実装済み。**
> - BN254 依存の proof/hash backend（Groth16/BN254、PLONK/BN254、Halo2 KZG/BN254、
>   Halo2 IPA/BN254、Poseidon/BN254、Poseidon2/BN254、関連 circuit/gadget/Merkle/PRF）
>   は現行 tree と全配布物から完全削除された。旧 Cargo features
>   `bn254-legacy` / `bn254-field-only` / `halo2-ipa-*`、旧 Nim defines
>   `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 modules / C ABI roots /
>   退役 7 archive IDs / 旧 assets は削除済みで、動作する legacy shim / silent fallback は
>   存在しない。
> - 独立 BN254 は opt-in の standalone 基本機能のみ保持する: **Cargo feature `bn254`**
>   （最小 `--no-default-features --features minimal,bn254`）、Nim define
>   `-d:rustcryptoBn254`、modules `bn254.nim` / `bn254_field.nim`、archives `bn254` /
>   `bn254_field`（独立 minimal は共有 `field_profile` / `common` と計 4 archive）、
>   asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` + `.sha256`、Nimble
>   `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`、Native/WASI/Bare。
>   Fr 32B BE canonical codec と G1/G2 validation の既存契約は不変。新規 arithmetic /
>   pairing / 署名 / proof API は追加しない。
> - 標準 bundle は **24 algorithm archive + `common` = 25 archive** で BN254 archive を
>   含まない。`field_profile` ID=1 は標準の pure canonical codec として残り BN254
>   backend を import/link しない。
> - 正規移行先は Plonky3 HP-4（第一候補）、Zakura HP-3（第二候補）、BLS12-381 v2
>   （experimental fallback）。
> - 本書の Stage A/B/C と初版 0.4.0 の legacy/field-only opt-in 手順・実測は
>   **歴史（superseded）** である。現行確定契約は
>   [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md)、実行結果は
>   [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md)、release は
>   [v0.4.0 release notes](../releases/v0.4.0.md)、移行は
>   [migration guide](../migration-bn254-field-profiles.md) を参照する。
> - production 承認・独立監査完了・未実行検証の PASS は主張しない。

- 親 Issue: #115（BN254 廃止・移行の共通方針、Stage C/D の所有者）
- 計画 Issue: #124（Stage C/D の計画・evidence・consumer migration steps）
- 基準 ADR: [ADR-0114](../adr/ADR-0114-migration-priority.md)
- 関連: #119（Groth16/BLS12-381 hash-free）、#123（field / hash 契約）
- release notes: [v0.4.0](../releases/v0.4.0.md)
- 基準 commit / 実測は [migration-priority-evidence.md](migration-priority-evidence.md) を参照。
  Stage A/B の baseline は履歴、現行状態は §2.0 と §2.1 に記載する。

## 1. Scope and non-claims

### 1.1 Scope

- Stage C（0.4.0: 既定 `full` / Nim 既定 bundle から BN254 legacy と field-only を外し、
  明示 opt-in に変える）の変更対象、解決済み決定、検証、ロールバックを記録する。
- Stage D（legacy module / archive / fixture / C ABI の削除）は 0.4.0 breaking cutover
  （#129）で実装済み。本書の該当節は設計履歴として保持する。独立 BN254 は opt-in
  feature `bn254` のみ保持し、既存 Fr/G1/G2 契約を維持する。
- #115 の release 判断で決定した OD1–OD5（version、default feature、window、opt-in 名、
  所有者）を記録する。

### 1.2 Non-claims（明示的に主張しないこと）

- §1.2 の旧記述（Stage D 未完了）は **歴史** である。0.4.0 breaking cutover（#129）で
  Stage D の BN254 依存 backend 削除と独立 BN254 opt-in を実装した。実行検証の成否・
  未実行範囲は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照し、
  未実行項目を PASS と扱わない。
- 最終統合検証の結果を未実行のまま PASS と記載しない。検証結果は §7.1 / evidence で更新する。
- consumer の移行完了、production 利用の承認、独立監査完了を主張しない。
- BN254 legacy の安全性を再評価・向上させるものではない。field-only 分離も BN254 の
  安全性を向上させない（[ADR-0111](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)）。
- 旧 proof / root / nullifier / PK / VK / SRS の再利用・変換・再解釈・cast を許可しない。
- BLS12-381 / Goldilocks / Pasta の production 採用、監査完了、128-bit security、
  AI-proof / PQ-safe を主張しない。
- 本計画は #124 の H1–H6 完了を待たない。P0 は独立して進める（branch rule 2026-12-11 方針）。

## 2. Baseline と現行状態

### 2.0 Stage C 時点の状態（歴史 / superseded by #129 Stage D）

> **歴史注記:** 以下は初版 0.4.0 Stage C 時点の記録である。`bn254-legacy` /
> `bn254-field-only`、`rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 asset、
> Stage D 未完了等の記述は現行仕様ではない。現行は冒頭の 0.4.0 Stage D 契約と
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md) を参照する。

| 項目 | 0.4.0 の状態 | 根拠 |
|---|---|---|
| release | **0.4.0 breaking release**。migration window は 0.4.x、Stage D は earliest 0.5.0（少なくとも 90 日 / 1 release cycle の consumer 移行 evidence 後） | ADR-0114 OD3、v0.4.0 release notes |
| `default` | `default = ["full"]` を維持 | `rustcrypto-ffi/Cargo.toml` |
| `full` | `bn254-legacy` も `bn254-field-only` も含まない。標準 default bundle に BN254 curve/field/proof archive なし | `rustcrypto-ffi/Cargo.toml`、`archives.json` |
| Cargo legacy opt-in | `full,bn254-legacy` / `minimal,bn254-legacy` → legacy curve/proof + field/hash | `rustcrypto-ffi/Cargo.toml` |
| Cargo field-only opt-in | `bn254-field-only` / `full,bn254-field-only` → `bn254_field` / `poseidon` / `poseidon2` のみ（curve/proof なし） | 同上 |
| archive manifest | BN254 系 9 archive を `optional: true`。標準 bundle は残り 24 algorithm archive + `common`（計 25 archive）。`field_profile` は標準に含む純粋 codec（BN254 legacy profile ID 1 の codec validation のみ、proof/curve backend ではない） | `rustcrypto-ffi/tools/archives.json` |
| opt-in release asset | `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`（+ `.sha256`）と `rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz`（+ `.sha256`）。標準 bundle には含めない | release workflow / [release artifacts](../release-artifacts.md) |
| Nim define | `-d:rustcryptoBn254Legacy`（legacy curve/proof + field/hash）、`-d:rustcryptoBn254FieldOnly`（field/hash-only）。既定 `import rustcrypto` は BN254 module を公開せず archive を要求しない | `src/rustcrypto.nim` |
| Nim fetch task | `nimble fetchRustFfiBn254Legacy`、`nimble fetchRustFfiBn254FieldOnly` | `rustcrypto.nimble` |
| fail-closed | `bn254` / `groth16` / `plonk` / `halo2` / `halo2_ipa` の直接 import は `rustcryptoBn254Legacy` なしで compile-time fail closed。field-only module はどちらかの define が必要。define ありでも標準 bundle に archive がなければ resolver が fail closed（silent fallback なし） | `src/rustcrypto/algorithm/*`、`src/rustcrypto/ffi/link.nim` |
| 優先 profile | `minimal,plonky3` / `minimal,zakura` / `minimal,groth16-bls12381` は `ark-bn254` 非依存を維持 | `ci/test_migration_priority.sh` |
| allowlist | BN254 結合 source の allowlist は Stage D まで維持 | `ci/bn254_legacy_files.txt` |

### 2.1 Stage A/B 時点の baseline（履歴、2026-12-10）

以下は Stage C 前の Stage A/B baseline の記録である。現行 0.4.0 の状態ではない。

| 項目 | 当時（Stage A/B） | 根拠 |
|---|---|---|
| `default` | `default = ["full"]` | `rustcrypto-ffi/Cargo.toml` |
| `full` | `"bn254-legacy"` を含んだ | 同上 |
| legacy 境界 | `bn254-legacy` feature が BN254 / Halo2 / PLONK / Poseidon 依存を集約 | 同上 |
| module gate | BN254 module は `bn254-legacy`、`bn254_field` / `poseidon` / `poseidon2` は `any(bn254-legacy, bn254-field-only)` | `rustcrypto-ffi/src/lib.rs` |
| 明示 opt-in build | `minimal,bn254-legacy` は compile した | `ci/test_migration_priority.sh` |
| CI の期待値 | `full` が `bn254-legacy` を含むことを assert | `ci/test_migration_priority.sh` |
| 優先 profile | `minimal,plonky3` / `minimal,zakura` / `minimal,groth16-bls12381` は `ark-bn254` 非依存 | 同 script |
| allowlist | BN254 結合 source を凍結 | `ci/bn254_legacy_files.txt` |
| archive manifest | BN254 系 archive は `optional: false` | `rustcrypto-ffi/tools/archives.json` |
| Nim 既定 bundle | release の既定 `full` build を vendor へ同期。BN254 archive を含んだ | `rustcrypto.nimble`、`src/rustcrypto/tools/fetch_rustcrypto_ffi.nim` |
| Nim の legacy define | 存在しなかった（Stage B 時点） | `src/rustcrypto.nim` |

### 2.2 BN254 に結合する配布 surface（9 archive、0.4.0 で opt-in / 標準除外）

`archives.json` の ID と source。0.4.0 でこれら 9 archive はすべて `optional: true`
かつ標準 bundle から除外され、明示 opt-in 時のみビルド・リンクする。

| archive ID | source | 区分 | 0.4.0 |
|---|---|---|---|
| `bn254` | `src/bn254.rs` | curve / G1 / G2（proof なし） | optional（legacy opt-in） |
| `bn254_field` | `src/bn254_field.rs` | field-only（Fr codec） | optional（legacy または field-only opt-in） |
| `poseidon` | `src/poseidon.rs` | field-only hash | optional（legacy または field-only opt-in） |
| `poseidon2` | `src/poseidon2.rs` | field-only hash | optional（legacy または field-only opt-in） |
| `groth16` | `src/groth16.rs` | legacy verifier | optional（legacy opt-in） |
| `groth16_prover` | `src/groth16_prover_ffi.rs` | legacy prover | optional（legacy opt-in） |
| `plonk_bn254` | `src/plonk_bn254.rs` | legacy verifier | optional（legacy opt-in） |
| `halo2_kzg` | `src/halo2.rs` | legacy verifier | optional（legacy opt-in） |
| `halo2_ipa` | `src/halo2_ipa.rs` | legacy verifier / prover | optional（legacy opt-in） |

`bn254_field` / `poseidon` / `poseidon2` は proof/curve に依存しないが、
`ark-bn254` と `light-poseidon` を使う。OD2 の決定により、これらも default/full には
含めず、field-only opt-in（`bn254-field-only` / `full,bn254-field-only`）でのみ提供する。
legacy hash compatibility は legacy opt-in または field-only opt-in で維持する。
標準の `field_profile` は複数 field の canonical codec であり、BN254 legacy profile ID 1
の validation を提供するが proof/curve backend ではなく、BN254 archive を必要としない。

### 2.3 Stage C で更新される consumer / gate（実装済み）

- `ci/test_release_consumer.sh`: 標準 bundle の consumer は BN254 非依存（sha256 等）へ
  変更し、既定で `halo2` を link しない。legacy consumer は明示 opt-in の別 test にする。
- `ci/test_field_profiles.sh`: 既定 vendor manifest に BN254 archive がない前提へ更新し、
  field-only opt-in 構成で `bn254_field` / `poseidon` / `poseidon2` の境界と
  `field_profile` の独立性を検査する。
- `ci/test_groth16_web.sh` / `ci/test_poseidon2_wasm.sh` / `ci/test_halo2_wasm.sh` /
  `ci/test_halo2_ipa_*.sh`: BN254/legacy を `full,bn254-legacy` または
  `--no-default-features --features ...` の明示 opt-in 構成へ切り替える。
- `tests/algorithm/*` と C header smoke: BN254 を import するテストは legacy 構成でのみ実行する。
- `ci/test_archive_split.sh`: sha256 consumer の未使用 symbol 検査と、標準 bundle に
  BN254 root が入らない検査を維持・追加する。

## 3. Preconditions（Stage C 着手 gate、履歴と解決状況）

以下は Stage C 着手時の gate として記録していたもの。2026-12-15 時点で C1 の決定と
Stage C 実装により解消/記録済みである。最終統合検証の結果は §7.1 を参照する。

### P1. P1/P2 consumer の特定と BLS fallback の理解

- `bn254-legacy` を実際に使う consumer の使用 profile（Groth16/BN254、PLONK、
  Halo2 KZG/IPA、Poseidon）と移行先候補（Goldilocks / Pasta）を release notes /
  migration guide に記録した。consumer 固有の資産移行・承認は consumer 責務である。
- BLS12-381 は **hash-dependent statement の汎用代替にならない**。BLS12-381 /
  Groth16 は experimental / opt-in の fallback（v2-only、ADR-0118）であり、
  hash gadget は experimental 実装を持つが残検証・監査 gate がある
  （[ADR-0113](../adr/ADR-0113-bls12381-hash-gadget-blocked.md) は履歴、
  [ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md)、
  [ADR-0116](../adr/ADR-0116-experimental-hash-profile-selection.md)）。
  旧 BN254 proof/root/PK/VK/SRS を BLS に変換・再利用しない。
- 移行先がない consumer は、Stage C の opt-in legacy bundle（0.4.x migration window）で
  履歴検証を継続できる。新規発行・支出認可には使わない。

**Evidence:** release notes / migration guide / 本計画の consumer checklist。

### P2. `bn254-legacy` opt-in build が動く

```sh
cd /application/rustcrypto-ffi
cargo check --locked --lib --no-default-features --features minimal,bn254-legacy
cargo check --locked --lib --no-default-features --features full,bn254-legacy
cargo check --locked --lib --no-default-features --features bn254-field-only
cargo check --locked --lib --no-default-features --features full,bn254-field-only
```

0.4.0 の `full` は `bn254-legacy` / `bn254-field-only` を含まないため、
`full,bn254-legacy` は明示 opt-in 形式として機能する。field-only は
`bn254_field` / `poseidon` / `poseidon2` のみを有効化し、curve / proof archive を含まない。

### P3. 優先 profile が `ark-bn254` 非依存

```sh
cd /application/rustcrypto-ffi
for f in minimal,plonky3 minimal,zakura minimal,groth16-bls12381; do
  cargo tree --locked --no-default-features --features "$f" -e normal | grep -E 'ark-bn254' && exit 1 || true
done
```

`ci/test_migration_priority.sh` の検査と `RUN_PROFILE_TESTS=1` の KAT を維持する。
最終結果は §7.1 を参照。

### P4. archive / manifest / consumer docs の inventory が最新

- `rustcrypto-ffi/tools/archives.json` の BN254 系 9 entry を `optional: true` とし、
  標準 bundle から除外した。`field_profile` は標準に残す。
- `ci/bn254_legacy_files.txt` が現行 source と一致（Stage D まで維持）。
- `docs/engineering/migration-priority-evidence.md` の Stage C 節と inventory を同期。
- `docs/migration-bn254-field-profiles.md`、`docs/zkp-dependencies.md`、
  release notes、README の deprecation / migration / opt-in 記述を同期。
- release owner が opt-in asset と checksum を 0.4.x migration window 中維持する（OD5）。

**Evidence:** `./ci/test_migration_priority.sh` の結果、manifest と allowlist の diff、
docs 更新。

## 4. Stage C: 既定 bundle から legacy と field-only を外す（0.4.0 で実装）

Stage C は **0.4.0 の breaking change** であり、#115 の release としてこのブランチで
実装した。以下の C1–C10 は実装内容とチェックリストである。最終統合検証の結果は
§7.1 と [migration-priority-evidence.md](migration-priority-evidence.md) に記録する。

### C1. 判断の記録（実装前）

- [x] `default = ["full"]` を維持するか、新しい default を選ぶか決定する（OD1）。
  → **維持**。release は **0.4.0**。
- [x] `full` に `bn254-field-only` を残すか決定する（OD2）。
  → **残さない**。`bn254-legacy` と `bn254-field-only` の両方を default/full から除外し、
  field/hash は opt-in 時のみ提供する。
- [x] legacy の opt-in 名（Cargo は `bn254-legacy` 固定。Nim は OD4）を決定する。
  → Cargo は `full,bn254-legacy` / `minimal,bn254-legacy`、field-only は
  `bn254-field-only` / `full,bn254-field-only`。Nim は `-d:rustcryptoBn254Legacy` /
  `-d:rustcryptoBn254FieldOnly` と `nimble fetchRustFfiBn254Legacy` /
  `nimble fetchRustFfiBn254FieldOnly`。
- [x] migration window と Stage D の earliest release を決定する（OD3）。
  → migration window は **0.4.x**。Stage D は earliest **0.5.0**、consumer 移行 evidence
  （少なくとも 90 日 / 1 release cycle）後。Stage D は未完了。
- [x] 決定を ADR-0114 の追記または #115 の release note に記録する。
  → [ADR-0114](../adr/ADR-0114-migration-priority.md)、
  [v0.4.0 release notes](../releases/v0.4.0.md)。

### C2. `full` から `bn254-legacy` と `bn254-field-only` を外す

`rustcrypto-ffi/Cargo.toml` の 0.4.0 構成:

```toml
default = ["full"]
full = [
  # ...
  # "bn254-legacy",      # removed in Stage C (0.4.0)
  # "bn254-field-only",  # removed in Stage C (0.4.0)
  # ...
]
```

- `bn254-legacy` feature 定義は 0.4.x の migration window 中は残す（opt-in 用）。
  これは `ark-bn254` / `ark-ec` / `ark-ff` / `ark-groth16` / `ark-r1cs-std` /
  `ark-relations` / `ark-serialize` / `genshi-*` / `halo2-axiom` / `light-poseidon` /
  `snark-verifier` と legacy RNG 依存を集約し、legacy curve/proof + field/hash を
  有効化する。
- `bn254-field-only` feature 定義も残す。`ark-bn254` / `ark-ff` / `light-poseidon`
  のみを有効化し、`bn254_field` / `poseidon` / `poseidon2` の field/hash surface を
  提供する。curve module / proof backend は含めない。
- `full` は `ark-bn254` を含まない（標準 bundle に BN254 archive / 依存なし）。
  `field_profile` は BN254 非依存の pure codec として標準に残る。

### C3. default feature と互換影響

- `default = ["full"]` を維持する。利用者の `--features full` の意味だけが変わるため、
  default 名の変更より影響範囲が小さい。
- 0.4.0 は **breaking release** として、既定 `full` / 標準 bundle から消える
  archive / C ABI symbol / Nim module を [v0.4.0 release notes](../releases/v0.4.0.md) に
  列挙する。
- 既存 API / wire の意味は暗黙変更しない。opt-in で有効化した legacy API / wire は
  従来どおりで、field-only 分離と legacy hash 互換は維持する。旧 proof / root / PK /
  VK / SRS の再利用・変換・cast は禁止し、cross-curve fallback も作らない。

### C4. `archives.json` と build の更新

- BN254 系 9 archive（`bn254`, `bn254_field`, `poseidon`, `poseidon2`, `groth16`,
  `groth16_prover`, `plonk_bn254`, `halo2_kzg`, `halo2_ipa`）を `optional: true` とし、
  標準 default build / manifest から除外した。
- 標準 bundle は残り 24 algorithm archive + `common`（計 25 archive）。
  `field_profile` は標準に含み、BN254 legacy profile ID 1 の codec validation を提供する。
  これは proof/curve backend ではなく、BN254 archive を必要としない。
- `rustcrypto-ffi/tools/build_archives.py` の `optional` 挙動
  （必須 archive 欠落は fail、optional 欠落は許容）を標準 / opt-in build で確認する。
- 旧集約 `librust_crypto_ffi.a` を配布しない規約（SYW-BUILD-001）を維持する。

### C5. Nim vendor sync / bundle と opt-in 経路

- 既定の `nimble fetchRustFfi` と `before install` は 0.4.0 の標準 bundle を取得する。
  標準 bundle に BN254 archive は含まれない。
- `src/rustcrypto/tools/fetch_rustcrypto_ffi.nim` /
  `src/rustcrypto/tools/sync_local_rustcrypto_ffi.nim` /
  `ci/validate_rustcrypto_ffi_bundle.sh` の期待 archive を更新し、旧 vendor bundle からの
  stale BN254 archive が残らないよう同期時に削除・fail-closed 検査する。
- OD4 の決定に基づく opt-in 経路を実装した:
  - legacy: `-d:rustcryptoBn254Legacy` + `nimble fetchRustFfiBn254Legacy`
    + release asset `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`
    （+ `.sha256`）。
  - field-only: `-d:rustcryptoBn254FieldOnly` + `nimble fetchRustFfiBn254FieldOnly`
    + release asset `rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz`
    （+ `.sha256`）。
  - どちらの asset も標準 bundle には含めない。
- 既定の `import rustcrypto` は BN254 module を公開せず、BN254 archive を要求しない。
  `rustcrypto/algorithm/bn254`, `groth16`, `plonk`, `halo2`, `halo2_ipa` の直接 import は
  `rustcryptoBn254Legacy` なしで compile-time fail closed する。field-only module
  （`bn254_field`, `poseidon`, `poseidon2`）は `rustcryptoBn254Legacy` または
  `rustcryptoBn254FieldOnly` を要求する。define があっても標準 bundle に archive が
  なければ link resolver が fail closed し、silent fallback しない。

### C6. release workflow / bundle

`.github/workflows/release.yml`:

- 標準 bundle は `cargo build --locked --release --lib`（`default = ["full"]`）のまま。
  C2 の変更により BN254 archive が標準 bundle から消える。
- opt-in bundle を別 asset として build する:
  - legacy は `--features full,bn254-legacy` 相当でビルドし、
    `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`（+ `.sha256`）として公開。
  - field-only は `--features full,bn254-field-only` 相当でビルドし、
    `rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz`（+ `.sha256`）として公開。
  - zakura / lean / BLS の opt-in bundle と同じく、標準 bundle には混ぜない。
- `ci/check_release_archive_listing.sh` と `ci/validate_rustcrypto_ffi_bundle.sh` の
  expected inventory を 0.4.0 用に更新する。
- 標準 bundle の tar listing に BN254 9 archive が無いこと、opt-in bundle に
  対象 archive があること、checksum / manifest / 旧集約 archive 不在を検査する。

### C7. CI gate の更新

`ci/test_migration_priority.sh` の Stage C 版:

```python
if "bn254-legacy" not in features:
    raise SystemExit("FAIL: keep the bn254-legacy opt-in feature during the migration window")
if "bn254-legacy" in features.get("full", []):
    raise SystemExit("FAIL: Stage C requires full to exclude bn254-legacy")
if "bn254-field-only" in features.get("full", []):
    raise SystemExit("FAIL: Stage C requires full to exclude bn254-field-only")
if "groth16-bls12381" in features.get("default", []):
    raise SystemExit("FAIL: groth16-bls12381 must remain opt-in")
```

追加チェック（実装済み、最終結果は §7.1）:

- [x] 既定 `full` の `cargo tree` が legacy 依存
  （`ark-ec` / `ark-groth16` / `genshi-core` / `snark-verifier` / `light-poseidon`）
  および `ark-bn254` を含まない。
- [x] `full,bn254-legacy` の `cargo tree` が `ark-bn254` を含む（opt-in が機能する）。
- [x] `minimal,bn254-legacy` と `bn254-field-only` / `full,bn254-field-only` の
  compile check を追加・維持する。
- [x] `minimal,plonky3` / `minimal,zakura` / `minimal,groth16-bls12381` の
  `ark-bn254` 非依存を維持する。
- [x] allowlist は Stage C ではまだ空にしない（Stage D で空にする）。
- [x] `RUN_PROFILE_TESTS=1` の KAT を維持する。
- [x] 標準 bundle / manifest / Nim import の fail-closed（未指定 legacy の
  import/link が失敗すること）を検査する。

### C8. consumer test / fixture の更新

- [x] `ci/test_release_consumer.sh`: 標準 consumer を BN254 非依存へ変更し、既定で
  `halo2` / `poseidon` / `poseidon2` を link しない。BN254 consumer は明示 opt-in の
  別 test にする。
- [x] `ci/test_field_profiles.sh`: 標準 vendor manifest に BN254 archive がない前提と、
  field-only opt-in 構成での `bn254_field` / `poseidon` / `poseidon2` の境界・
  `field_profile` の独立性を検査する。
- [x] `ci/test_groth16_web.sh` / `ci/test_poseidon2_wasm.sh` / `ci/test_halo2_wasm.sh` /
  `ci/test_halo2_ipa_*.sh`: `full,bn254-legacy` または明示 feature へ切り替える。
- [x] Nim の BN254 import テスト / C header smoke: legacy 構成でのみ実行する。
- [x] `ci/test_archive_split.sh`: sha256 consumer に BN254 symbol が混入しないこと、
  標準 bundle に BN254 root が含まれないことを維持・検査する。

### C9. 文書・deprecation notice

- [x] README の機能 summary / migration priority 段落に Stage C の変更（既定 bundle から
  BN254 を除外）と security warning を反映。
- [x] `docs/README.md` の index、`docs/zkp-dependencies.md`、
  `docs/migration-bn254-field-profiles.md`、各 BN254/legacy guide に deprecation notice と
  opt-in 手順を追記。
- [x] [v0.4.0 release notes](../releases/v0.4.0.md) に以下を明記:
  - 既定 `full` から消える archive / C ABI symbol / Nim module
  - `full,bn254-legacy` / `bn254-field-only`（Cargo）による明示 opt-in
  - Nim の opt-in 手順（`-d:rustcryptoBn254Legacy` / `-d:rustcryptoBn254FieldOnly`、
    fetch task、opt-in asset）
  - 旧 proof / root / PK / VK / SRS の再利用・変換・cast が禁止であること
  - 履歴検証以外の用途に使わないこと
  - migration window（0.4.x）と Stage D（earliest 0.5.0、未完了）
  - 安全性 caveat（未監査・production 未承認、BN254 security warning、
    AI-proof / PQ-safe の非主張）

### C10. Stage C の完了条件

以下は実装チェックと最終統合検証チェックを分けて記録する。未検証項目を PASS と
みなさない。

- [x] 既定 build に `bn254-legacy` も `bn254-field-only` も入らない。
- [x] `full,bn254-legacy` / `minimal,bn254-legacy` と field-only opt-in が build・test
  できるよう構成・CI を更新する。
- [x] 優先 3 profile が `ark-bn254` 非依存のまま。
- [x] 既定 manifest / archive / Nim vendor に BN254 archive が無い構成へ更新。
- [x] 標準 release tarball の listing / checksum / manifest の期待値を更新し、
  opt-in asset を別公開する構成にする。
- [x] docs / release notes / deprecation notice / migration guide が同期済み。
- [x] 最終統合検証（`ci/test_migration_priority.sh`、consumer test、bundle validator /
  listing、Nim default / opt-in / fail-closed、各 target）の結果を evidence に記録する
  （2026-12-15 実行、§7.1.1 および [migration-priority-evidence.md](migration-priority-evidence.md) §4h.5）。
- [ ] #115 の release 承認記録がある（release 判断は #115 maintainer、asset 運用は
  release owner。OD5）。実装・検証は完了しており、tag 公開判断はこのブランチでの
  コード変更範囲外。

## 5. Stage D: legacy module / archive / fixture / C ABI の削除（2026-12-18 #129 で実装済み）

> **現行:** Stage D は 0.4.0 breaking cutover（Branch 129 / #129）で実装済みである。
> BN254 依存の proof/hash backend、旧 features `bn254-legacy` / `bn254-field-only` /
> `halo2-ipa-*`、旧 defines `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧
> modules / C ABI roots / 退役 7 archive IDs / 旧 assets / fixtures は完全削除された。
> 独立 BN254 は opt-in feature `bn254`（Nim `-d:rustcryptoBn254`、archives `bn254` /
> `bn254_field`、asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz`、Nimble
> `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`）だけを保持する。以下 D1–D3
> の初版 migration-window 前提記述は **歴史（superseded）** であり、現行契約は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md)、実行結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。

### D1. window と deprecation

- [ ] Stage C release の時点で deprecation notice を出す（README / docs / release notes）。
- [ ] 「Stage D で削除する」対象（feature / archive / C ABI / Nim module / fixture）を列挙する。
- [ ] consumer に移行完了の報告を求め、未移行 consumer を #115 で追跡する。
- [ ] window 中は legacy opt-in bundle を保持し、履歴検証の手段を維持する。

### D2. consumer checklist（削除前に必須）

- [ ] consumer が BN254 依存を除去した、または「履歴検証のみ」に限定したことを確認。
- [ ] 新規発行・支出認可・note/root 生成に BN254 を使っていないことを確認。
- [ ] 移行先 profile の circuit / VK / wire / domain を独立に pin した evidence がある。
- [ ] 旧 proof / root / PK / VK を変換・再利用していないことを確認。
- [ ] legacy bundle を使う consumer が、削除後の代替手段（過去 release の保持）を理解している。

### D3. 削除順序（各 PR で build 可能にする）

1. [ ] legacy を参照する test / fixture / example を削除または legacy 専用ディレクトリへ隔離。
2. [ ] BN254 C ABI root を削除（`rustcrypto_bn254_*`、`rustcrypto_groth16_bn254_*`、
   `rustcrypto_plonk_*`、Halo2 BN254 roots）。呼び出し側は明示的な unsupported を返すか、
   symbol 不在で link error にする。silent fallback は禁止。
3. [ ] Rust module を削除（`bn254.rs`、`groth16*`、`plonk_bn254.rs`、`halo2*`、
   BN254 Poseidon/Halo2 gadget、`fixture.rs` の BN254 部分）。
4. [ ] Nim wrapper / export / vendor 参照を削除。
5. [ ] `archives.json` の entry と manifest 期待値を削除。
6. [ ] `bn254-legacy` feature と `ark-bn254` 等の依存を削除。
7. [ ] `ci/bn254_legacy_files.txt` を空にし、allowlist 検査を「新規 BN254 参照ゼロ」へ変更。
8. [ ] docs / release notes / migration guide を最終状態へ更新。

0.4.x では `bn254_field` / `poseidon` / `poseidon2` も field-only opt-in として残る。
branch rule 上の Stage D 削除対象は legacy proof / curve / field hash の module・
archive・C ABI・fixture を含む。field-only Fr/Poseidon を将来も別 profile として
維持する場合は、Stage D とは別に ADR で明示的に決定し、BN254 の安全性向上や
「BN254 廃止完了」と表現しない。

### D4. 禁止事項の検証

- [ ] 旧 proof / root / nullifier / PK / VK の再利用・変換・再解釈がコードに存在しない。
- [ ] 旧 wire / profile ID を新しい profile として解釈しない。
- [ ] 削除済み profile の verify 要求は、未知 profile / unsupported として fail closed。
- [ ] BN254 への silent fallback がない（BLS/Goldilocks/Pasta の失敗時に BN254 へ戻らない）。
- [ ] 削除後に旧 proof を検証する手段は、過去 release / legacy bundle の保持のみ。

### D5. Stage D の完了条件

- [ ] 既定・legacy 構成のどちらにも BN254 curve/proof module / archive / C ABI が無い。
- [ ] `cargo tree` に `ark-bn254` / `ark-groth16` / `genshi-core` / `snark-verifier` が無い
  （field-only を残す場合は `ark-bn254` の残存を明示）。
- [ ] allowlist が空、または削除済み。新規 BN254 参照は CI で fail。
- [ ] 旧 proof の検証要求が明示的に失敗し、silent fallback がない。
- [ ] fresh consumer が既定 bundle で build/run できる。
- [ ] release artifact / manifest / checksum / 過去 release の保持が確認済み。
- [ ] docs から「Stage C/D 未完了」の記述を削除し、削除完了を正確に記述。

## 6. Rollback

### 6.1 0.4.x の rollback

- 0.4.x では **既定 `full` / 標準 bundle に `bn254-legacy` や `bn254-field-only` を
  戻さない**。問題がある consumer は、明示 opt-in（Cargo `full,bn254-legacy` または
  `bn254-field-only`、Nim `-d:rustcryptoBn254Legacy` / `-d:rustcryptoBn254FieldOnly`、
  対応 fetch task / asset）へ切り替えるか、前回 release（0.3.x）へ pin する。
- opt-in legacy bundle は 0.4.x migration window 中は release owner が保持する。
- rollback の用途は **履歴 proof の検証互換のみ**。新規発行・支出認可・
  note/root 生成に使ってはならない。
- rollback 後も「BN254 は deprecated / legacy opt-in」の表現を維持し、
  silent fallback を作らない。旧 proof / root / PK / VK / SRS の再利用・変換・cast は
  禁止する。

### 6.2 Stage D の rollback

- in-tree の rollback は行わない。削除後に再有効化する場合は新しい ADR と release が必要。
- 履歴検証は、削除前の最終 release / 保持した legacy bundle を使う。
- 旧 proof / root / PK / VK の変換による「復旧」は禁止。

### 6.3 rollback trigger

- P1/P2 consumer の移行未完了による重大な破壊（ただし対応は明示 opt-in または
  0.3.x pin であり、default 再有効化ではない）。
- archive / manifest / checksum の不整合、または symbol ownership の欠陥。
- legacy opt-in bundle の欠落・取得不能。
- セキュリティ上の理由で legacy の隔離を強める必要が生じた場合（逆に rollback しない）。

## 7. Verification matrix

### 7.1 Stage C

期待値は 0.4.0 の実装契約（OD1 / OD2 解決済み）。実際の統合検証結果は §7.1.1 を
参照する（未実行項目は NOT EXECUTED / NOT MEASURED のまま記録する）。

| # | 検査 | コマンド / 方法 | 期待 / 0.4.0 契約 |
|---|---|---|---|
| C-V1 | 既定 `full` の依存 | `cd rustcrypto-ffi && cargo tree --locked -e normal` | `bn254-legacy` / `bn254-field-only` の依存なし。`ark-bn254` / `ark-ec` / `ark-groth16` / `genshi-core` / `snark-verifier` / `light-poseidon` なし |
| C-V2 | legacy opt-in の依存 | `cargo tree --locked --no-default-features --features full,bn254-legacy -e normal` | `ark-bn254` を含む（legacy + field/hash） |
| C-V3 | 優先 profile | `cargo tree --locked --no-default-features --features minimal,plonky3` ほか 2 つ | `ark-bn254` なし |
| C-V4 | 既定 build/test | `cargo check --locked --lib` / `cargo test --locked --lib` | PASS。BN254 非依存 test のみ。**結果: 157 passed（§7.1.1）** |
| C-V5 | legacy build/test | `cargo check --locked --lib --no-default-features --features full,bn254-legacy` / `cargo test ... --test groth16_prover` | PASS。**結果: 327 lib + 6 integration passed（§7.1.1）** |
| C-V6 | `nm` symbol | `nm -g --defined-only` で default archive / legacy archive / field-only archive を検査 | 標準に BN254 symbol なし。legacy にあり。field-only に curve/proof root なし |
| C-V7 | manifest | `python3 rustcrypto-ffi/tools/build_archives.py --target linux-x86_64 --profile release` | 標準 manifest は 24 algorithm + `common`（BN254 9 archive なし、`field_profile` あり）。旧集約なし。checksum 一致 |
| C-V8 | bundle 検証 | `bash ci/validate_rustcrypto_ffi_bundle.sh <bundle> <target> <version> release` | PASS（欠落・余剰・checksum 不一致なし） |
| C-V9 | release listing | `bash ci/check_release_archive_listing.sh <tarball> <target> <bundle>` | 標準 bundle に BN254 archive なし。legacy / field-only opt-in asset には対象 archive あり |
| C-V10 | Nim 既定 | `./test.sh` / `nimble testMigrationPriority` | PASS。既定 `import rustcrypto` で BN254 module / archive を要求しない |
| C-V11 | Nim opt-in | `-d:rustcryptoBn254Legacy` + `nimble fetchRustFfiBn254Legacy`、または `-d:rustcryptoBn254FieldOnly` + `nimble fetchRustFfiBn254FieldOnly` で consumer を build | legacy は履歴検証、field-only は hash のみ。define なし直接 import は compile-time fail closed。archive 欠落は resolver fail closed |
| C-V12 | fresh consumer | `bash ci/test_release_consumer.sh` | 標準 consumer が BN254 非依存（halo2 / poseidon / poseidon2 なし）で PASS。legacy consumer は別途 PASS |
| C-V13 | field-only opt-in | `bash ci/test_field_profiles.sh` | `bn254_field` / `poseidon` / `poseidon2` の境界維持、curve/proof 不在。`field_profile` は標準で BN254 archive 非依存 |
| C-V14 | archive split | `bash ci/test_archive_split.sh` | 未使用 BN254 symbol が link されない。標準 bundle に BN254 root なし |
| C-V15 | 優先 KAT | `RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh` | Goldilocks / Pasta / BLS hash-reject が PASS |
| C-V16 | opt-in asset / target | release workflow / `stage` / listing / validator | Linux x86_64 / wasm32-unknown-unknown / wasm32-wasip1 / macOS arm64 で標準 bundle と opt-in asset を別々に検証。ICP verify-only は legacy opt-in の対象として別記録 |

#### 7.1.1 検証結果（2026-12-15 統合検証）

実行環境: Linux x86_64、rustc 1.99.1 (58cf8f9c3 2026-10-13)、
Nim 2.2.12 [Linux: amd64]、基準 commit `70d366ccb8ebec67fcb5e0802ae5fd2954f5b314`
にこのブランチの未コミット変更を加えた作業ツリー。以下は実際に実行した結果のみを
記載する。未実行のものは NOT EXECUTED / NOT MEASURED のままにする。

| # | 結果 | 実行したコマンド / 内容 |
|---|---|---|
| C-V1 | **PASS** | `ci/test_migration_priority.sh` の `cargo tree -e normal,build`: default / full に `ark-bn254` / `ark-ec` / `ark-ff` / `ark-groth16` / `ark-r1cs-std` / `ark-relations` / `ark-serialize` / `genshi-core` / `genshi-math` / `halo2-axiom` / `light-poseidon` / `snark-verifier` なし |
| C-V2 | **PASS** | 同 script: `full,bn254-legacy` に全 legacy 依存あり。`minimal,bn254-field-only` は direct 依存が `ark-bn254` / `ark-ff` / `light-poseidon` のみで proof backend なし |
| C-V3 | **PASS** | 同 script: `minimal,plonky3` / `minimal,zakura` / `groth16-bls12381` / `groth16-bls12381-prover` に BN254 依存なし |
| C-V4 | **PASS** | `cargo check --locked --lib` PASS、`cargo test --locked --lib` **157 passed / 0 failed** |
| C-V5 | **PASS** | `cargo check --locked --lib --no-default-features --features full,bn254-legacy` PASS、`cargo test --locked --lib --no-default-features --features full,bn254-legacy --test groth16_prover` **327 lib + 6 integration passed / 0 failed** |
| C-V6 | **PASS** | migration gate / opt-in gate の `nm` 検査: 標準 25 archive (129 roots) に BN254/legacy root なし。legacy 34 archive (159 roots) に 9 archive あり。field-only 28 archive (135 roots) に curve/proof root なし |
| C-V7 | **PASS** | 標準 manifest 25 archive（24 algorithm + common、`field_profile` あり、BN254 9 なし）、legacy manifest 34 archive、field-only manifest 28 archive。旧集約 `librust_crypto_ffi.a` なし、checksum 一致 |
| C-V8 | **PASS** | `validate_rustcrypto_ffi_bundle.sh` policy `standard` / `legacy` / `field-only` 検証 PASS（`test_release_archive_staging.sh` の real bundle smoke 含む） |
| C-V9 | **PASS** | `stage_rustcrypto_ffi_release.sh` + `check_release_archive_listing.sh`: 標準 tarball に BN254 archive なし、legacy / field-only tarball にそれぞれ対象 archive あり（migration gate / opt-in gate / staging tests） |
| C-V10 | **PASS** | `nimble test -y`（標準 vendor 0.4.0、BN254 module 非公開）全 suite PASS。`ci/test_release_consumer.sh` の fresh standard consumer PASS |
| C-V11 | **PASS** | `ci/test_bn254_legacy_optin.sh`（migration gate 内でも実行）: `-d:rustcryptoBn254Legacy` + legacy bundle で BN254 consumer と `test_bn254` KAT PASS、`-d:rustcryptoBn254FieldOnly` + field-only bundle で BN254-free field/hash consumer PASS。define なし direct import と標準 manifest での legacy link は fail closed |
| C-V12 | **PASS** | `ci/test_release_consumer.sh`: 3 target の標準 bundle 同期 + isolated Nimble install + `sha256` + `field_profile` consumer PASS、9 BN254 archive 不在、直 import 拒否を確認 |
| C-V13 | **PASS** | `ci/test_field_profiles.sh` PASS（field-only bundle 28 archive、Nim field/profile tests、fresh consumer）。`ci/test_field_profiles_c_header.sh` PASS |
| C-V14 | **PASS** | `ci/test_archive_split.sh` PASS（標準 manifest policy `standard`、sha256-only / multi / umbrella consumer に BN254/legacy root なし） |
| C-V15 | **PASS** | `RUN_PROFILE_TESTS=1 ci/test_migration_priority.sh`: Goldilocks **59 passed**、Pasta **49 passed**、BLS (groth16-bls12381-prover lib の groth16 filter) **32 passed**、0 failed |
| C-V16 | **PASS（Linux / wasm bundle） / NOT EXECUTED（macOS / ICP runtime）** | Linux x86_64 の標準・legacy・field-only 実 build/split/stage PASS。wasm32-unknown-unknown と wasm32-wasip1 は closure + `cargo check --lib` + 標準 bundle 生成/検証 PASS。macOS arm64 は Linux ホストのため未実行（release workflow の同 policy 検証に委譲）。ICP verify-only runtime は今回未実行（既存 gate は明示 opt-in 構成へ更新済み） |

追加の実行結果:

- `bash ci/test_feature_contract.sh`: **PASS（29 checks / 0 failures）**
- `bash ci/test_release_archive_staging.sh`: **PASS（synthetic + policy + real standard bundle smoke）**
- `bash ci/test_groth16_bls12381.sh`: **PASS**（verifier-only / default full BN254-free / wasm32 check / Rust / Nim の全 summary PASS）
- `bash ci/test_bn254_legacy_optin.sh`: **PASS**
- `ci/test_migration_priority.sh` の scope summary: Linux x86_64 は実行済み、wasm2 target は target closure + check 実行済み、macOS arm64 と ICP verify-only runtime は NOT EXECUTED として明記。

target scope:

| target / scope | 検証状態 |
|---|---|
| Linux x86_64 | **EXECUTED / PASS**（standard / legacy / field-only build・manifest・nm・tarball・Nim consumer） |
| `wasm32-unknown-unknown` | **PARTIAL**（正常 closure + `cargo check --lib` + 標準 bundle 生成/検証 PASS。既存 wasm runtime smoke は今回の統合検証では未再実行） |
| `wasm32-wasip1` | **PARTIAL**（同上） |
| macOS arm64 | **NOT EXECUTED**（Linux ホスト。release workflow は標準 / legacy / field-only を同じ policy で検証する構成へ更新） |
| ICP verify-only | **NOT EXECUTED**（Stage C では runtime 再測定なし。legacy ICP example/script の明示 opt-in を静的検査） |

### 7.2 Stage D

| # | 検査 | コマンド / 方法 | 期待 |
|---|---|---|---|
| D-V1 | source 参照ゼロ | `grep -rE 'ark_bn254\|crate::bn254\|halo2curves::bn256\|light_poseidon\|genshi_core\|snark_verifier\|bn254_x5' rustcrypto-ffi/src` | 一致なし（field-only を残す場合は対象を明示） |
| D-V2 | allowlist | `ci/bn254_legacy_files.txt` | 空、または削除済み。CI は新規参照で fail |
| D-V3 | feature / deps | `cargo tree --locked -e normal` / `Cargo.toml` | `bn254-legacy` / BN254 依存なし |
| D-V4 | symbol | `nm -g --defined-only` 全 archive | BN254 / legacy proof symbol なし |
| D-V5 | manifest | `archives.json` / `manifest.json` | BN254 archive ID なし。checksum 一致 |
| D-V6 | 旧 proof 拒否 | 旧 proof / VK / root を verify に渡す negative test | 未知 profile / unsupported で fail。fallback なし |
| D-V7 | fresh consumer | 既定 bundle で新規 consumer を build/run | PASS。legacy import は link error |
| D-V8 | release | tarball listing / checksum / install-to-cache | PASS。過去 release は保持 |
| D-V9 | docs | grep / review | 「Stage C/D 未完了」の記述がなく、削除完了と制約が正確 |

## 8. Risk register

| Risk | 影響 | Mitigation | Owner / trigger |
|---|---|---|---|
| P1/P2 consumer が BN254 に残る | 既定 bundle 変更で build/verify 不能 | P1 inventory、legacy opt-in bundle、window 中は併存 | #115 / consumer 連絡 |
| Nim 既定 bundle の破壊 | `nimble install` / `fetchRustFfi` 後の consumer が link 不能 | C5 の vendor 更新、fresh install test、stale archive 削除 | #115 / release |
| legacy bundle の欠落 | 履歴検証不能・rollback 不能 | C6 で別 asset を公開、checksum / retention を検証 | release owner |
| archive ownership / manifest 不整合 | checksum 不一致、余剰 archive、link error | C4/C7 の manifest 検査、`validate_rustcrypto_ffi_bundle.sh` | CI owner |
| CI gate の更新順序ミス | Stage C 前に gate が赤、または古い期待値が残る | C2→C7 を同一 PR 系列で更新、C-V1/V2 を先に追加 | CI owner |
| field-only の扱いが曖昧 | 既定 bundle に `ark-bn254` が残り「BN254 非依存」と誤認 | OD2 を先に決定し、release note と CI の表現を分岐 | #115 maintainer |
| docs / release note の drift | consumer が opt-in 手順を誤解 | C9 の checklist、README/docs index 同期 | docs owner |
| rollback が新規利用を再開させる | 廃止方針の後退 | rollback は履歴検証限定。ADR と release note に明記 | #115 maintainer |
| BLS fallback を hash 移行先と誤認 | 未実装 capability への依存 | P1 で BLS の制約を記録。P1/P2 を第一候補に固定 | #124 / #115 |
| Stage D の早すぎる削除 | 履歴 proof の検証不能 | D1 window、consumer checklist、過去 release 保持 | #115 maintainer |

## 9. Open decisions（解決済み、2026-12-15）

| ID | 決定事項 | 決定 / 0.4.0 契約 |
|---|---|---|
| OD1 | Stage C の release version と `default` | **0.4.0** の breaking release。`default = ["full"]` を維持し、`full` から `bn254-legacy` / `bn254-field-only` を外す |
| OD2 | `full` に `bn254-field-only`（Fr codec / Poseidon / Poseidon2）を残すか | **残さない。** field/hash は `bn254-field-only` / `full,bn254-field-only` または legacy opt-in 時のみ提供。legacy hash compatibility は opt-in で維持。標準の `field_profile` は codec validation のみで proof/curve backend ではない |
| OD3 | migration window の長さと Stage D の earliest release | 歴史（superseded by #129）: 初版は migration window 0.4.x / Stage D earliest 0.5.0 / 未完了とした。0.4.0 breaking cutover（#129）で Stage D を実装済み（独立 BN254 opt-in のみ保持、旧 opt-in 経路は削除）。 |
| OD4 | Nim の legacy opt-in 名と方式 | `-d:rustcryptoBn254Legacy`（legacy curve/proof + field/hash）と `-d:rustcryptoBn254FieldOnly`（field/hash-only）。fetch task は `nimble fetchRustFfiBn254Legacy` / `nimble fetchRustFfiBn254FieldOnly`。専用 asset は `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz` / `rustcrypto-ffi-bn254-field-only-v<version>-<target>.tar.gz`（各 `.sha256` 付き）。標準 bundle には混ぜない |
| OD5 | consumer / archive の所有者と承認 | #115 maintainer が方針・release 判断を所有。release owner が opt-in asset / checksum / 0.4.x window 中の保持と rollback 運用を担当。consumer が自アプリの profile / VK / 資産移行を独立に承認・実施する |

補足: Cargo 側の opt-in 名は `bn254-legacy` / `bn254-field-only` をそのまま使う。
0.4.0 の `full` はどちらも含まないため、`full,bn254-legacy` と
`bn254-field-only` / `full,bn254-field-only` は明示 opt-in として機能する。
Nim 側は define と専用 asset / fetch task の両方を要求し、archive 欠落時は
resolver が fail closed する（silent fallback なし）。

## 10. References

- [ADR-0114: ZKP 移行の優先順位](../adr/ADR-0114-migration-priority.md)
- [ADR-0111: BN254 field-only と hash profile registry](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [ADR-0115: BLS12-381 hash / PRF の experimental 採用方針](../adr/ADR-0115-bls12381-hash-profile-review.md)
- [ADR-0116: Experimental hash profile selection](../adr/ADR-0116-experimental-hash-profile-selection.md)
- [ADR-0113: BLS12-381 hash gadget の条件付き不採用](../adr/ADR-0113-bls12381-hash-gadget-blocked.md)
- [ADR-0097: 方式別 FFI archive](../adr/ADR-0097-per-algorithm-ffi-archives.md)
- [v0.4.0 release notes](../releases/v0.4.0.md)
- [migration-priority evidence](migration-priority-evidence.md)
- [BN254 field profiles migration guide](../migration-bn254-field-profiles.md)
- [release artifacts](../release-artifacts.md)
- [hash profiles](../hash-profiles.md)
- [ZKP dependencies](../zkp-dependencies.md)
- `ci/test_migration_priority.sh`
- `ci/bn254_legacy_files.txt`
- `ci/test_release_consumer.sh`
- `ci/test_field_profiles.sh`
- `ci/test_archive_split.sh`
- `ci/validate_rustcrypto_ffi_bundle.sh`
- `ci/check_release_archive_listing.sh`
- `rustcrypto-ffi/Cargo.toml`
- `rustcrypto-ffi/tools/archives.json`
- `rustcrypto-ffi/tools/build_archives.py`
- `rustcrypto.nimble`
- `.github/workflows/release.yml`
- `src/rustcrypto/tools/fetch_rustcrypto_ffi.nim`
- `src/rustcrypto/tools/sync_local_rustcrypto_ffi.nim`
