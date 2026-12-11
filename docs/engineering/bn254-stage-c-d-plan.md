# BN254 Stage C–D migration plan（#115 / #124）

> **状態: 計画のみ。Stage C/D は未実施。削除・破壊的変更・production 承認のいずれも行っていない。**
> 本書は #115（破壊的 release の所有者）と #124（計画・evidence・consumer 向け手順）の
> 実行準備を目的とする。Stage A/B は実装済みだが、`full` は今も `bn254-legacy` を含む。

- 親 Issue: #115（BN254 廃止・移行の共通方針）
- 計画 Issue: #124（Stage C/D の計画・evidence・consumer migration steps）
- 基準 ADR: [ADR-0114](../adr/ADR-0114-migration-priority.md)
- 関連: #119（Groth16/BLS12-381 hash-free）、#123（field / hash 契約）
- 基準 commit / 実測は [migration-priority-evidence.md](migration-priority-evidence.md) を参照。
  本書作成時点の実装確認は `rustcrypto-ffi/Cargo.toml` の `full` と
  `ci/test_migration_priority.sh` の現行 assertion に基づく。

## 1. Scope and non-claims

### 1.1 Scope

- Stage C（既定 `full` / Nim 既定 bundle から `bn254-legacy` を外し、明示 opt-in に変える）
  の具体的な変更対象、順序、検証、ロールバックを定義する。
- Stage D（migration window 後に legacy module / archive / fixture / C ABI を削除する）
  の前提、削除順序、consumer checklist、検証を定義する。
- #115 の release 判断に必要な未決事項（version、default feature、window、opt-in 名）を列挙する。

### 1.2 Non-claims（明示的に主張しないこと）

- 本書は Stage C/D が完了したことを主張しない。コード・Cargo・CI・bundle は変更していない。
- 既定 feature の変更、release の実施、consumer の移行完了、production 利用の承認を主張しない。
- BN254 legacy の安全性を再評価・向上させるものではない。field-only 分離も BN254 の
  安全性を向上させない（[ADR-0111](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)）。
- 旧 proof / root / nullifier / PK / VK の再利用・変換・再解釈を許可しない。
- BLS12-381 / Goldilocks / Pasta の production 採用、監査完了、128-bit security を主張しない。
- 本計画は #124 の H1–H6 完了を待たない。P0 は独立して進める（branch rule 2026-12-11 方針）。

## 2. 現行 baseline（Stage A/B の事実）

| 項目 | 現状 | 根拠 |
|---|---|---|
| `default` | `default = ["full"]` | `rustcrypto-ffi/Cargo.toml` |
| `full` | `"bn254-legacy"` を含む | 同上 |
| legacy 境界 | `bn254-legacy` feature が BN254 / Halo2 / PLONK / Poseidon 依存を集約 | 同上 |
| module gate | BN254 module は `bn254-legacy`、`bn254_field` / `poseidon` / `poseidon2` は `any(bn254-legacy, bn254-field-only)` | `rustcrypto-ffi/src/lib.rs` |
| 明示 opt-in build | `minimal,bn254-legacy` は compile する | `ci/test_migration_priority.sh` 2b |
| CI の期待値 | `full` が `bn254-legacy` を含むことを assert | `ci/test_migration_priority.sh` 68–71 行 |
| 優先 profile | `minimal,plonky3` / `minimal,zakura` / `minimal,groth16-bls12381` は `ark-bn254` 非依存 | 同 script 1 |
| allowlist | BN254 結合 19 source を凍結 | `ci/bn254_legacy_files.txt` |
| archive manifest | BN254 系 archive は `optional: false` | `rustcrypto-ffi/tools/archives.json` |
| Nim 既定 bundle | release の既定 `full` build を vendor へ同期。BN254 archive を含む | `rustcrypto.nimble`、`src/rustcrypto/tools/fetch_rustcrypto_ffi.nim` |
| Nim の legacy define | **存在しない**。現行 define は `rustcryptoZakura` 等のみ | `src/rustcrypto.nim` |

### 2.1 現在 BN254 に結合している配布 surface

`archives.json` の ID と source:

| archive ID | source | 区分 |
|---|---|---|
| `bn254` | `src/bn254.rs` | curve / G1 / G2（proof なし） |
| `bn254_field` | `src/bn254_field.rs` | field-only（Fr codec） |
| `poseidon` | `src/poseidon.rs` | field-only hash |
| `poseidon2` | `src/poseidon2.rs` | field-only hash |
| `groth16` | `src/groth16.rs` | legacy verifier |
| `groth16_prover` | `src/groth16_prover_ffi.rs` | legacy prover |
| `plonk_bn254` | `src/plonk_bn254.rs` | legacy verifier |
| `halo2_kzg` | `src/halo2.rs` | legacy verifier |
| `halo2_ipa` | `src/halo2_ipa.rs` | legacy verifier / prover |

`bn254_field` / `poseidon` / `poseidon2` は proof/curve に依存しないが、
`ark-bn254` と `light-poseidon` を使う。Stage C でこれらを既定 `full` に残すかは
**未決事項 OD2** であり、既定 bundle の BN254 依存の有無を左右する。

### 2.2 Stage C 後に影響を受ける既存 consumer / gate

- `ci/test_release_consumer.sh`: 既定 bundle で **sha256 + halo2** を link/run している。
  Stage C 後は既定 bundle に `halo2` が無いため、consumer の変更または legacy bundle の
  明示利用が必要。
- `ci/test_field_profiles.sh`: 既定 vendor manifest に `bn254` / `bn254_field` /
  `poseidon` / `poseidon2` があることを前提にしている。OD2 の決定に合わせて更新が必要。
- `ci/test_groth16_web.sh` / `ci/test_poseidon2_wasm.sh` / `ci/test_halo2_wasm.sh` /
  `ci/test_halo2_ipa_*.sh`: BN254/legacy を既定 build で前提にしているものは
  `full,bn254-legacy` または `--no-default-features --features ...` へ切り替える。
- `tests/algorithm/*` と C header smoke: BN254 を import するテストは legacy 構成へ分離する。
- `ci/test_archive_split.sh`: sha256 consumer の未使用 symbol 検査は維持する。

## 3. Preconditions（Stage C 着手 gate）

Stage C は以下をすべて満たすまで着手しない。満たさない項目は #115 の記録に残し、
依存のない文書・CI 準備だけを先に進める。

### P1. P1/P2 consumer の特定と BLS fallback の理解

- `bn254-legacy` を実際に使う consumer（Synoria Wallet 等）を #115 で列挙し、
  各 consumer の使用 profile（Groth16/BN254、PLONK、Halo2 KZG/IPA、Poseidon）と
  移行先候補（Goldilocks / Pasta）を記録する。
- BLS12-381 は **hash-dependent statement の代替にならない**ことを確認する。
  現行 runtime の HP-5 hash は unsupported であり、H1–H3 は未統合
  （[ADR-0113](../adr/ADR-0113-bls12381-hash-gadget-blocked.md)、
  [ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md)、
  [ADR-0116](../adr/ADR-0116-experimental-hash-profile-selection.md)）。
- 移行先がない consumer は、Stage C の opt-in legacy bundle で継続できることを確認する。
  新規発行・支出認可には使わない。

**Evidence:** consumer inventory（issue comment / table）、各 consumer の連絡・同意、
BLS fallback の capability 制約の記録。

### P2. `bn254-legacy` opt-in build が動く

```sh
cd /application/rustcrypto-ffi
cargo check --locked --lib --no-default-features --features minimal,bn254-legacy
cargo check --locked --lib --no-default-features --features full,bn254-legacy
```

`full,bn254-legacy` は現時点では `full` が既に含むため冗長だが、Stage C 後の
明示 opt-in 形式として先に検証しておく。

### P3. 優先 profile が `ark-bn254` 非依存

```sh
cd /application/rustcrypto-ffi
for f in minimal,plonky3 minimal,zakura minimal,groth16-bls12381; do
  cargo tree --locked --no-default-features --features "$f" -e normal | grep -E 'ark-bn254' && exit 1 || true
done
```

`ci/test_migration_priority.sh` の 1 と `RUN_PROFILE_TESTS=1` の KAT が PASS すること。

### P4. archive / manifest / consumer docs の inventory が最新

- `rustcrypto-ffi/tools/archives.json` の BN254 系 entry と `optional` の意味を確認済み。
- `ci/bn254_legacy_files.txt` が現行 source と一致（stale/unknown がない）。
- `docs/engineering/migration-priority-evidence.md` §5 の inventory が最新。
- `docs/migration-bn254-field-profiles.md`、`docs/zkp-dependencies.md`、README の
  deprecation / migration 記述が現行実装と一致。
- release asset の保持期間・rollback 用 tag の所有者を #115 で決定済み。

**Evidence:** `./ci/test_migration_priority.sh` の PASS、manifest と allowlist の diff、
docs の更新 PR。

## 4. Stage C: 既定 bundle から legacy を外す

Stage C は **breaking change** であり、#115 の major release として実施する。
1 つの巨大 PR にせず、以下の順で積み上げる（各段階で build 可能にする）。

### C1. 判断の記録（実装前）

- [ ] `default = ["full"]` を維持するか、新しい default を選ぶか決定する（OD1）。
- [ ] `full` に `bn254-field-only` を残すか決定する（OD2）。
- [ ] legacy の opt-in 名（Cargo は `bn254-legacy` 固定。Nim は OD4）を決定する。
- [ ] migration window と Stage D の earliest release を決定する（OD3）。
- [ ] 決定を ADR-0114 の追記または #115 の release note に記録する。

### C2. `full` から `bn254-legacy` を外す

`rustcrypto-ffi/Cargo.toml`:

```toml
full = [
  # ...
  # "bn254-legacy",   # Stage C: default bundle no longer includes legacy BN254
  # ...
]
```

- `bn254-legacy` feature 定義は migration window 中は残す（opt-in 用）。
- OD2 で field-only を既定に残す場合のみ、`full` に `bn254-field-only` を明示追加する。
  その場合 `full` は `ark-bn254` / `light-poseidon` を依然として含むため、
  「BN254 非依存の既定」とは表現しない。既定から外すのは **legacy の curve/proof surface**。
- OD2 で field-only も既定から外す場合、`full` は `ark-bn254` を含まない。

### C3. default feature と互換影響

- 推奨: `default = ["full"]` を維持する。利用者の `--features full` の意味だけが変わるため、
  default 名の変更より影響範囲が小さい。
- 代替: `default = ["minimal"]` 等へ変更する場合は、暗号機能が既定で消えるため
  consumer の build 設定が広く壊れる。major release note で明示し、fresh consumer test を追加する。
- いずれの場合も、`full` から消える legacy module / archive / symbol を release note に列挙する。

### C4. `archives.json` と build の更新

- legacy-only archive を既定 build で必須にしない。`optional: true` にするか、
  Stage C の default manifest から除外する。
  - 対象: `bn254`（curve）、`groth16`、`groth16_prover`、`plonk_bn254`、
    `halo2_kzg`、`halo2_ipa`。
  - OD2 で field-only を残す場合: `bn254_field` / `poseidon` / `poseidon2` は
    既定 manifest に残し、依存（`ark-bn254` / `light-poseidon`）を明記する。
  - OD2 で field-only も外す場合: 上記 3 つも optional / 除外対象にする。
- `rustcrypto-ffi/tools/build_archives.py` の `optional` 挙動
  （必須 archive 欠落は fail、optional 欠落は許容）を Stage C の default build で確認する。
- 旧集約 `librust_crypto_ffi.a` を配布しない規約（SYW-BUILD-001）を維持する。

### C5. Nim vendor sync / bundle の更新

- 既定の `nimble fetchRustFfi` と `before install` は Stage C の release bundle を取得する。
  Stage C 後は BN254 archive が vendor に存在しないことを前提に更新する。
- `src/rustcrypto/tools/fetch_rustcrypto_ffi.nim` /
  `src/rustcrypto/tools/sync_local_rustcrypto_ffi.nim` /
  `ci/validate_rustcrypto_ffi_bundle.sh` の期待 archive を更新する。
- 旧 vendor bundle からの stale BN254 archive が残らないよう、同期時に削除する
  （既存の集約 archive 削除と同様の fail-closed 検査）。
- legacy を Nim から使う経路は **未実装**。以下のいずれかを OD4 で決定するまで、
  `-d:rustcryptoBn254Legacy` のような define を実装済みとして文書化しない。
  - (a) legacy 専用 release asset + fetch task（`fetchRustFfiZakura` と同型。名前 TBD）
  - (b) consumer が `full,bn254-legacy` でローカル build し、vendor へ同期
  - (c) Nim define で import を切り替える（名前 TBD。現時点で未実装）

### C6. release workflow / bundle

`.github/workflows/release.yml`:

- 既定 bundle は `cargo build --locked --release --lib`（`default = ["full"]`）のまま。
  C2 の変更により BN254 legacy archive が自然に消える。
- legacy 継続用に opt-in bundle を別 asset として build する（名前 TBD）。
  例: `--features full,bn254-legacy` で native + wasm を build し、
  `ci/validate_rustcrypto_ffi_bundle.sh` で検証して tar + sha256 を公開する。
  zakura / lean の opt-in bundle と同じく、標準 bundle には混ぜない。
- `ci/check_release_archive_listing.sh` と `ci/validate_rustcrypto_ffi_bundle.sh` の
  expected inventory を Stage C 用に更新する。
- 標準 bundle の tar listing に BN254 legacy archive が無いこと、legacy bundle には
  あることを検査する。checksum / manifest / 旧集約 archive 不在も維持する。

### C7. CI gate の更新

`ci/test_migration_priority.sh` の Stage C 版:

```python
if "bn254-legacy" not in features:
    raise SystemExit("FAIL: keep the bn254-legacy opt-in feature during the migration window")
if "bn254-legacy" in features.get("full", []):
    raise SystemExit("FAIL: Stage C requires full to exclude bn254-legacy")
if "groth16-bls12381" in features.get("default", []):
    raise SystemExit("FAIL: groth16-bls12381 must remain opt-in")
# OD2 で field-only も既定から外す場合:
# if "bn254-field-only" in features.get("full", []):
#     raise SystemExit(...)
```

追加チェック:

- [ ] 既定 `full` の `cargo tree` が legacy 依存
  （`ark-ec` / `ark-groth16` / `genshi-core` / `snark-verifier` / `light-poseidon`）を
  含まない（OD2 の範囲に応じて `ark-bn254` の扱いを分岐）。
- [ ] `full,bn254-legacy` の `cargo tree` が `ark-bn254` を含む（opt-in が機能する）。
- [ ] `minimal,bn254-legacy` の compile check を維持する。
- [ ] `minimal,plonky3` / `minimal,zakura` / `minimal,groth16-bls12381` の
  `ark-bn254` 非依存を維持する。
- [ ] allowlist は Stage C ではまだ空にしない（Stage D で空にする）。
- [ ] `RUN_PROFILE_TESTS=1` の KAT を維持する。

### C8. consumer test / fixture の更新

- `ci/test_release_consumer.sh`: 既定 consumer を BN254 非依存（例: sha256 + plonky3 または
  zakura）へ変更する。BN254 consumer は legacy bundle を明示して別 test にする。
  「既定で halo2 が link できる」という暗黙の互換を残さない。
- `ci/test_field_profiles.sh`: OD2 に合わせて期待 archive を更新する。
  field-only を既定に残す場合は `bn254_field` / `poseidon` / `poseidon2` の
  symbol / dependency 検査を維持し、curve / proof archive の不在を追加検査する。
- `ci/test_groth16_web.sh` / `ci/test_poseidon2_wasm.sh` / `ci/test_halo2_wasm.sh` /
  `ci/test_halo2_ipa_*.sh`: `full,bn254-legacy` または明示 feature へ切り替える。
- Nim の BN254 import テスト / C header smoke: legacy 構成でのみ実行する。
- `ci/test_archive_split.sh`: sha256 consumer に BN254 symbol が混入しないことを維持する。

### C9. 文書・deprecation notice

- README の migration priority 段落に Stage C の変更（既定 bundle から legacy を除外）を追記。
- `docs/README.md` の index、`docs/zkp-dependencies.md`、`docs/migration-bn254-field-profiles.md`、
  各 BN254/legacy guide に deprecation notice と opt-in 手順を追記。
- release notes に以下を明記:
  - 既定 `full` から消える feature / archive / C ABI symbol
  - `full,bn254-legacy`（Cargo）による明示 opt-in
  - Nim の opt-in 手順（OD4 で確定。未確定なら TBD と書かない）
  - 旧 proof / root / PK / VK の再利用・変換が禁止であること
  - 履歴検証以外の用途に使わないこと

### C10. Stage C の完了条件

- [ ] 既定 build に `bn254-legacy` が入らない（OD2 の field-only 判断を反映）。
- [ ] `full,bn254-legacy` / `minimal,bn254-legacy` が build・test できる。
- [ ] 優先 3 profile が `ark-bn254` 非依存のまま。
- [ ] 既定 manifest / archive / Nim vendor に legacy proof/curve archive が無い。
- [ ] 標準 release tarball の listing / checksum / manifest が期待どおり。
- [ ] legacy opt-in bundle が公開され、履歴検証に使える。
- [ ] CI gate と consumer test が新構成で PASS。
- [ ] docs / release notes / deprecation notice が同期済み。
- [ ] #115 の release 承認記録がある。

## 5. Stage D: migration window 後の削除

Stage D は Stage C の release から **migration window** を置いた後の release で行う。
window の長さは OD3 で決定する（例: 1 major cycle / 90 日。TBD）。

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

`bn254_field` / `poseidon` / `poseidon2` を OD2 で残す判断をした場合、Stage D の
「BN254 削除」は **curve/proof legacy の削除**であり、field-only Fr/Poseidon は
別 profile として維持する。この場合も「BN254 廃止完了」と表現しない。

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

### 6.1 Stage C の rollback

- 既定 `full` に `bn254-legacy` を戻す hotfix を出せるようにしておく。
- ただし rollback の用途は **履歴 proof の検証互換のみ**。新規発行・支出認可・
  note/root 生成に使ってはならない。
- Nim 既定 bundle も同時に戻す。legacy bundle の取得経路は維持する。
- consumer は previous minor/major へ pin するか、明示 opt-in に切り替える。
- rollback 後も「BN254 は deprecated」の表現を維持し、silent fallback を作らない。

### 6.2 Stage D の rollback

- in-tree の rollback は行わない。削除後に再有効化する場合は新しい ADR と release が必要。
- 履歴検証は、削除前の最終 release / 保持した legacy bundle を使う。
- 旧 proof / root / PK / VK の変換による「復旧」は禁止。

### 6.3 rollback trigger

- P1/P2 consumer の移行未完了による重大な破壊。
- archive / manifest / checksum の不整合、または symbol ownership の欠陥。
- legacy bundle の欠落・取得不能。
- セキュリティ上の理由で legacy の隔離を強める必要が生じた場合（逆に rollback しない）。

## 7. Verification matrix

### 7.1 Stage C

| # | 検査 | コマンド / 方法 | 期待 |
|---|---|---|---|
| C-V1 | 既定 `full` の依存 | `cd rustcrypto-ffi && cargo tree --locked -e normal` | `bn254-legacy` の依存（`ark-ec` / `ark-groth16` / `genshi-core` / `snark-verifier`）なし。OD2 に応じ `ark-bn254` の有無を記録 |
| C-V2 | legacy opt-in の依存 | `cargo tree --locked --no-default-features --features full,bn254-legacy -e normal` | `ark-bn254` を含む |
| C-V3 | 優先 profile | `cargo tree --locked --no-default-features --features minimal,plonky3` ほか 2 つ | `ark-bn254` なし |
| C-V4 | 既定 build/test | `cargo check --locked --lib` / `cargo test --locked --lib` | PASS。BN254 非依存 test のみ |
| C-V5 | legacy build/test | `cargo check --locked --lib --no-default-features --features full,bn254-legacy` / `cargo test ... --test groth16_prover` | PASS |
| C-V6 | `nm` symbol | `nm -g --defined-only` で default archive / legacy archive を検査 | default に `rustcrypto_bn254_*` / `rustcrypto_groth16_bn254_*` / `rustcrypto_plonk_*` なし。legacy にはあり |
| C-V7 | manifest | `python3 rustcrypto-ffi/tools/build_archives.py --target linux-x86_64 --profile release` | archive ID が期待どおり。旧集約なし。checksum 一致 |
| C-V8 | bundle 検証 | `bash ci/validate_rustcrypto_ffi_bundle.sh <bundle> <target> <version> release` | PASS（欠落・余剰・checksum 不一致なし） |
| C-V9 | release listing | `bash ci/check_release_archive_listing.sh <tarball> <target> <bundle>` | 標準 bundle に legacy archive なし。legacy bundle にはあり |
| C-V10 | Nim 既定 | `./test.sh` / `nimble testMigrationPriority` | PASS。既定で BN254 を要求しない |
| C-V11 | Nim legacy | OD4 の opt-in 手順（TBD）で legacy consumer を build | PASS（履歴検証のみ） |
| C-V12 | fresh consumer | `bash ci/test_release_consumer.sh` | 既定 consumer が BN254 非依存で PASS。legacy consumer は別途 PASS |
| C-V13 | field-only（OD2 で残す場合） | `bash ci/test_field_profiles.sh` | `bn254_field` / `poseidon` / `poseidon2` の境界維持、curve/proof 不在 |
| C-V14 | archive split | `bash ci/test_archive_split.sh` | 未使用 BN254 symbol が link されない |
| C-V15 | 優先 KAT | `RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh` | Goldilocks / Pasta / BLS hash-reject が PASS |

### 7.2 Stage D

| # | 検査 | コマンド / 方法 | 期待 |
|---|---|---|---|
| D-V1 | source 参照ゼロ | `grep -rE 'ark_bn254|crate::bn254|halo2curves::bn256|light_poseidon|genshi_core|snark_verifier|bn254_x5' rustcrypto-ffi/src` | 一致なし（field-only を残す場合は対象を明示） |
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

## 9. Open decisions（#115 / maintainer）

| ID | 決定事項 | 選択肢 | 推奨 / 影響 |
|---|---|---|---|
| OD1 | Stage C の release version と `default` | `default = ["full"]` を維持 / 新 default | `default = ["full"]` 維持を推奨。`full` の中身だけ変える |
| OD2 | `full` に `bn254-field-only`（Fr codec / Poseidon / Poseidon2）を残すか | 残す / 外す | 残す場合は既定 bundle に `ark-bn254` が残る。外す場合は BN254 完全非依存に近づくが、field-only consumer の移行が必要 |
| OD3 | migration window の長さと Stage D の earliest release | 1 major cycle / 90 日 / その他 | consumer の移行 evidence が揃うまで削除しない。期間は TBD |
| OD4 | Nim の legacy opt-in 名と方式 | 専用 bundle asset / `-d:rustcryptoBn254Legacy` / ローカル build | 現行実装に define は無い。`-d:rustcryptoBn254Legacy` は **未実装の候補名**であり、実装前に文書で確定しない。専用 asset + fetch task が既存 zakura と同型で低リスク |
| OD5 | consumer / archive の所有者と承認 | #115 maintainer / consumer 代表 / release owner | P1 inventory の承認者、legacy bundle の保持期間、rollback 判断者を明記する |

補足: Cargo 側の opt-in 名は既存の `bn254-legacy` をそのまま使う。
`full,bn254-legacy` は Stage C 後の明示 opt-in 形式であり、現時点では `full` が
既に含むため冗長である。Nim 側には現時点で対応する define が存在しないため、
`-d:rustcryptoBn254Legacy` を実装済みとして扱わない。

## 10. References

- [ADR-0114: ZKP 移行の優先順位](../adr/ADR-0114-migration-priority.md)
- [ADR-0111: BN254 field-only と hash profile registry](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [ADR-0115: BLS12-381 hash / PRF の experimental 採用方針](../adr/ADR-0115-bls12381-hash-profile-review.md)
- [ADR-0116: Experimental hash profile selection](../adr/ADR-0116-experimental-hash-profile-selection.md)
- [ADR-0113: BLS12-381 hash gadget の条件付き不採用](../adr/ADR-0113-bls12381-hash-gadget-blocked.md)
- [ADR-0097: 方式別 FFI archive](../adr/ADR-0097-per-algorithm-ffi-archives.md)
- [migration-priority evidence](migration-priority-evidence.md)
- [BN254 field profiles migration guide](../migration-bn254-field-profiles.md)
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
