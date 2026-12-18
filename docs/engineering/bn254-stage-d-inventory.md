# BN254 Stage D inventory / 0.4.0 独立化設計（#129）

> 状態: **現行（0.4.0 breaking cutover の確定契約。実装・検証結果は evidence を参照）**。
> 本書は Branch 129 / Issue #129 の T01 成果物であり、0.4.0 の独立 BN254
> opt-in と非 BN254 backend からの BN254 依存完全排除のための path / symbol /
> feature / archive / API inventory を固定する。実装・検証結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。

## 1. 基準と方針

- 基準 commit: `7820b38dd55051408be3069b6d07c0876b9a4db2`（Branch 129 開始時）。
- 対象 release: **0.4.0 breaking release**。maintainer の breaking cutover 着手許可は
  Issue #129 で提供済みであり、再承認を待たず実装する。
- 前提として統合済みの実装: #119（Groth16/BLS12-381 v2）、#122（Zakura/Pasta IPA）、
  #120（PLONK → Pasta IPA / Plonky3 FRI migration example）、#121（Halo2 KZG →
  Pasta IPA / FRI migration example）、#124（BLS Poseidon/Merkle32/PRF gadget）、
  #128（Nim centered S1/S2/S3 test platform）。
- 廃止 API / ABI / wire / feature / asset の後方互換性は提供しない。実行可能な
  legacy shim / opt-in fallback は残さない。

## 2. 独立 BN254 の確定契約

| Surface | 0.4.0 の契約 |
|---|---|
| Cargo feature | `bn254` を新設。`minimal,bn254` が単体最小構成。`default`/`full` は `bn254` を含まない |
| Rust module | `rustcrypto-ffi/src/bn254.rs` / `bn254_field.rs` を `feature = "bn254"` で保持。`ark-bn254` / `ark-ff` / `ark-ec` は `bn254` でのみ有効 |
| Nim define | `rustcryptoBn254`。`src/rustcrypto/algorithm/bn254.nim` / `bn254_field.nim` を直接 import または opt-in umbrella（`import rustcrypto` + define）から利用可能 |
| Nim raw binding | `ffi/bn254.nim` / `ffi/bn254_field.nim`。`linkRustCryptoArchive("bn254" / "bn254_field")` |
| ABI roots | 現存 `rustcrypto_bn254_fr_validate` / `_g1_validate` / `_g2_validate`、`rustcrypto_bn254_field_fr_validate` / `_profile_id` / `_codec_version`。引数・戻り値・status は不変 |
| Archive | `bn254` と `bn254_field` の 2 archive。最小構成では共有 `field_profile` と `common` のみを併用 |
| 配布 bundle | 独立 BN254 bundle `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` + `.sha256`。profile label は `bn254`。Nimble task `fetchRustFfiBn254` |
| Nimble build/test | `buildRustFfiBn254`（独立 build/sync）と `testBn254`（独立 Native/WASI/Bare 検証入口）。`fetchRustFfiBn254Legacy` / `fetchRustFfiBn254FieldOnly` は削除 |
| Target | Native / WASI / Bare Wasm の standalone build/test/link 契約を維持（S1/S2/S3） |
| field_profile | ID=1 は pure codec として標準構成に維持。`field_profile.rs` は BN254 backend を import/link しない |

### 2.1 廃止する Cargo features / Nim defines / modules

- 廃止 Cargo features: `bn254-legacy`, `bn254-field-only`, `halo2-ipa-verify-only`,
  `halo2-ipa-params-cache`, `halo2-ipa-params-artifact`,
  `halo2-ipa-params-artifact-multi`, `halo2-ipa-params-artifact-required`,
  `halo2-ipa-params-artifact-multi-verifier-only`。指定時は Cargo の unknown feature
  として失敗させる。
- 廃止 Nim defines: `rustcryptoBn254Legacy`, `rustcryptoBn254FieldOnly`。
  指定時は deprecated/removed warning と具体的な代替（`-d:rustcryptoBn254`、
  `nimble fetchRustFfiBn254`）を示した上で明示 compile-time error にし、
  `-d:rustcryptoBn254` との同時指定でも成功させない。
- 廃止 Nim modules: `algorithm/groth16`, `groth16_prover`, `plonk`, `halo2`,
  `halo2_ipa`, `poseidon`, `poseidon2` と対応する `ffi/groth16*`, `ffi/plonk_bn254`,
  `ffi/halo2_kzg`, `ffi/halo2_ipa`, `ffi/poseidon*`。旧 FFI binding・暗号コード・
  正常値を返す shim は保持しない。診断用の最小 module は warn/error のみを出力する。
- 退役 C ABI roots: `rustcrypto_groth16_bn254_*`, `rustcrypto_plonk_bn254_*`,
  `rustcrypto_halo2_kzg_bn254_*`, `rustcrypto_halo2_ipa_*`（BN254）,
  `rustcrypto_poseidon_bn254_*`, `rustcrypto_poseidon2_bn254_*` を削除する。

## 3. 廃止 backend と除去対象 file inventory

分類: `KEEP_STANDALONE`（独立 BN254 保持） / `KEEP_SHARED`（非 BN254 共有保持） /
`DELETE`（退役 backend） / `EDIT`（境界・配線変更） / `REPLACE_API`（新方式へ置換済み） /
`HISTORY`（履歴記録のみ）。

### 3.1 Rust source

| path | 分類 | 備考 |
|---|---|---|
| `rustcrypto-ffi/src/bn254.rs` | KEEP_STANDALONE | G1/G2 + Fr validation。`bn254` feature のみ |
| `rustcrypto-ffi/src/bn254_field.rs` | KEEP_STANDALONE | Fr canonical codec。`bn254` feature のみ |
| `rustcrypto-ffi/src/field_profile.rs` | KEEP_SHARED | pure codec。BN254 backend 非依存 |
| `rustcrypto-ffi/src/groth16.rs` | DELETE | Groth16/BN254 verifier |
| `rustcrypto-ffi/src/groth16_prover.rs` | DELETE | Groth16/BN254 R1CS/prover |
| `rustcrypto-ffi/src/groth16_prover_ffi.rs` | DELETE | Groth16/BN254 prover C ABI |
| `rustcrypto-ffi/src/plonk_bn254.rs` | DELETE | genshi KZG PLONK/BN254 |
| `rustcrypto-ffi/src/halo2.rs` | DELETE | Halo2 KZG/BN254 (shplonk) |
| `rustcrypto-ffi/src/halo2_ipa.rs` | DELETE | Halo2 IPA/BN254 |
| `rustcrypto-ffi/src/halo2_ipa_params.rs` | DELETE | Halo2 IPA/BN254 params |
| `rustcrypto-ffi/src/halo2_ipa_registry.rs` | DELETE | Halo2 IPA/BN254 circuit registry |
| `rustcrypto-ffi/src/halo2_range_lookup.rs` | DELETE | Halo2 IPA/BN254 gadget |
| `rustcrypto-ffi/src/poseidon.rs` | DELETE | Poseidon/BN254 native |
| `rustcrypto-ffi/src/poseidon2.rs` | DELETE | Poseidon2/BN254 native |
| `rustcrypto-ffi/src/poseidon1_halo2.rs` | DELETE | BN254 Halo2 comparison gate |
| `rustcrypto-ffi/src/poseidon2_chip.rs` | DELETE | BN254 Halo2 chip |
| `rustcrypto-ffi/src/poseidon2_gadget.rs` | DELETE | BN254 R1CS gadget |
| `rustcrypto-ffi/src/poseidon2_halo2.rs` | DELETE | BN254 Halo2 circuit |
| `rustcrypto-ffi/src/fixture.rs` | DELETE | BN254 Groth16/PLONK fixture encoder |
| `rustcrypto-ffi/src/lib.rs` | EDIT | module/feature gate・定数整理 |
| `rustcrypto-ffi/src/groth16_bls12381*.rs` | KEEP_SHARED | Groth16/BLS12-381 v2 verifier/prover |
| `rustcrypto-ffi/src/groth16_circuit.rs` | KEEP_SHARED | BLS prover circuit |
| `rustcrypto-ffi/src/plonky3/**` | KEEP_SHARED | Goldilocks/Plonky3 HP-4・FRI |
| `rustcrypto-ffi/src/zakura/**` | KEEP_SHARED | Pasta/Zakura HP-3・IPA |
| `rustcrypto-ffi/src/plonky2.rs` | KEEP_SHARED | Plonky2/Goldilocks |
| `rustcrypto-ffi/src/bulletproofs_r1cs*.rs` | KEEP_SHARED | 既存方式 |
| `rustcrypto-ffi/third_party/halo2-axiom-0.5.3/**` | DELETE | 退役 backend 専用 patch |
| `rustcrypto-ffi/src/bin/**` | EDIT/DELETE | 退役 proof/hash の generator を除去 |

### 3.2 Cargo / archive / distribution

| path / item | 分類 | 操作 |
|---|---|---|
| `rustcrypto-ffi/Cargo.toml` `bn254-legacy`, `bn254-field-only`, `halo2-ipa-*` | DELETE | feature と専用依存を削除し `bn254` を追加 |
| `genshi-core`, `genshi-math`, `snark-verifier`, `halo2-axiom`, `light-poseidon` | DELETE | 退役 backend 専用依存 |
| `[patch.crates-io] halo2-axiom` | DELETE | third_party 削除と同時 |
| `rustcrypto-ffi/Cargo.lock` | EDIT | 退役 entry 除去。無関係な version upgrade なし |
| `rustcrypto-ffi/tools/archives.json` `poseidon`, `poseidon2`, `groth16`, `groth16_prover`, `plonk_bn254`, `halo2_kzg`, `halo2_ipa` | DELETE | 7 archive ID を削除。`bn254`, `bn254_field` は保持 |
| `rustcrypto-ffi/tools/archives.json` `bn254`, `bn254_field`, `field_profile` 等 | EDIT | ownership / forbidden prefix を新境界へ同期 |
| `rustcrypto-ffi/examples/` BN254 legacy examples | DELETE | 退役 backend/API の example |
| `rustcrypto-ffi/examples/groth16_bls12381*`, `zakura_*`, `plonky2_*`, `bulletproofs_*` | KEEP_SHARED | 非 BN254 |
| `rustcrypto-ffi/tests/` legacy BN254 tests | DELETE | `groth16_prover`, `halo2_*`, `plonk_bn254_legacy` 等 |
| `tests/fixtures/{groth16_bn254_v1,plonk_bn254_v1,halo2_ipa_bn254,halo2_ipa_external_chain,halo2_ipa_poseidon2,halo2_ipa_poseidon2_arity12,halo2_kzg_bn254_v1,halo2_kzg_bn254_multi_v1}.hex` | DELETE | 退役 backend fixture |
| `tests/fixtures/{halo2_kzg_migration,plonk_bn254_migration}` | KEEP_SHARED | 新方式 migration fixture |
| `rustcrypto.nimble` | EDIT | `fetchRustFfiBn254`, `buildRustFfiBn254`, `testBn254` を整備し退役 task を削除 |
| `src/rustcrypto/tools/fetch_bn254_ffi.nim` | EDIT | 独立 `bn254` bundle 取得へ置換 |
| `src/rustcrypto/tools/{fetch_rustcrypto_ffi,sync_local_rustcrypto_ffi}.nim` | EDIT | profile/bundle 契約を同期 |
| `src/rustcrypto/tools/rustcrypto_ffi_{bundle,paths}.nim` | EDIT | `bn254` profile と退役 asset 拒否 |
| `.github/workflows/{test,release}.yml` | EDIT | legacy/field-only job/asset を削除し bn254 bundle へ |
| `ci/*` BN254 legacy / Poseidon / Halo2 BN254 scripts | EDIT/DELETE | 退役拒否 + standalone positive gate へ再編 |
| `ci/bn254_legacy_files.txt` | EDIT | 独立 BN254 と pure codec / 診断 / test の限定 allowlist へ再定義 |

### 3.3 Nim source

| path | 分類 | 操作 |
|---|---|---|
| `src/rustcrypto.nim` | EDIT | `rustcryptoBn254` umbrella 対応、旧 define 診断、退役 import/export 削除 |
| `src/rustcrypto/algorithm/bn254.nim` / `bn254_field.nim` | KEEP_STANDALONE | `rustcryptoBn254` gate へ変更 |
| `src/rustcrypto/algorithm/ffi/bn254.nim` / `bn254_field.nim` | KEEP_STANDALONE | gate 更新 |
| `src/rustcrypto/algorithm/ffi.nim` | EDIT | `rustcryptoBn254` のみで BN254 raw binding を import/export |
| `src/rustcrypto/algorithm/ffi/link.nim` | EDIT | 旧 define の warning + error、`rustcryptoBn254` 既定 profile |
| `src/rustcrypto/algorithm/ffi/types.nim` | EDIT | 退役定数を削除（BN254 単体/field_profile 定数は保持） |
| `src/rustcrypto/algorithm/ffi/field_profile.nim` | KEEP_SHARED | BN254 非依存 |
| `src/rustcrypto/algorithm/field_profile.nim` | KEEP_SHARED | ID=1 pure codec |
| `src/rustcrypto/algorithm/{groth16,plonk,halo2,halo2_ipa,poseidon,poseidon2}.nim` | DELETE/診断 | removed 診断 module のみ許可 |
| `src/rustcrypto/algorithm/ffi/{groth16,plonk_bn254,halo2_kzg,halo2_ipa,poseidon,poseidon2}.nim` | DELETE | 旧 FFI binding 除去 |
| `src/rustcrypto/algorithm/{groth16_bls12381*,plonky3_app*,zakura}.nim` | KEEP_SHARED | 新方式正規 API |
| `src/rustcrypto/algorithm/ffi/{groth16_bls12381*,zakura}.nim` | KEEP_SHARED | 新方式 FFI |

### 3.4 Test / fixture / documentation

| path / 群 | 分類 | 操作 |
|---|---|---|
| `tests/algorithm/test_bn254.nim`, `test_bn254_field.nim`, `test_field_profile.nim` | KEEP_STANDALONE | `rustcryptoBn254` gate、standalone positive/negative を維持・拡充 |
| `tests/algorithm/test_{groth16,plonk,halo2,halo2_ipa,poseidon,poseidon2,zkp_scheme_separation}.nim` 等 | DELETE | 退役 backend tests |
| `tests/wasi/bn254_legacy_suite.nim` | DELETE | standalone suite へ置換 |
| `tests/wasi/bn254_field_suite.nim` | DELETE/EDIT | `bn254_suite.nim`（standalone）へ |
| `tests/interop/{groth16_bn254,halo2_ipa}_interop.nim` | DELETE | 退役 interop |
| `tests/inventory/*.json`, `tests/wasi/inventory.nim` | EDIT | standalone BN254 profile と capability row へ更新 |
| `tests/wasi/{shared,root}_suite.nim`, `tests/test_algorithm.nim` | EDIT | 退役 test import を除去 |
| `ci/wasm/{bn254_legacy_probe,bn254_field_probe,archive_probes}.nim` | EDIT | 独立 `bn254` probe へ |
| `docs/releases/v0.4.0.md`, `docs/release-artifacts.md`, `docs/migration-bn254-field-profiles.md`, `docs/hash-profiles.md`, `docs/zkp-dependencies.md`, `docs/field-profiles.md`, `docs/bn254.md`, `docs/poseidon*-bn254.md`, `docs/{groth16-bn254,plonk-bn254,halo2-kzg,halo2-ipa}.md` | EDIT | 0.4.0 現行仕様へ同期。退役 API は removed + 移行先を明記 |
| `docs/adr/ADR-0114-migration-priority.md`, `ADR-0111-...`, `ADR-0127`, `ADR-0130`, `ADR-0131`, `docs/engineering/bn254-stage-c-d-plan.md` | EDIT | Stage D 完了状態へ整合（履歴節は保持） |
| `docs/engineering/test-migration.md`, `wasi-capability-table.md`, `hash-profile-kat.md` | EDIT | #128 coverage/capability を新境界へ同期 |
| `docs/engineering/bn254-stage-d-evidence.md` | NEW | 実行 command / 結果 / 制約を記録 |

## 4. 旧公開 API → 新 API 対応表

| 廃止対象 | 0.4.0 の扱い | 代替 / 正規 API | 非対応・制約 |
|---|---|---|---|
| `Bn254` G1/G2 validation (`Bn254.isValidG1/G2`) | 維持（独立 BN254 opt-in） | `bn254.nim` + `-d:rustcryptoBn254` / Cargo `minimal,bn254` | encoding・infinity・subgroup 契約不変。新 arithmetic/pairing は追加しない |
| `Bn254Field` / `Bn254Fr` codec | 維持（独立 BN254 opt-in） | `bn254_field.nim` / `rustcrypto_bn254_field_*` | 32B BE canonical 不変。field_profile ID=1 は pure codec として別途標準維持 |
| `field_profile` ID=1 | 維持（標準） | `FieldProfile.validate(fpBn254FrLegacy, ...)` | pure codec のみ。hash/proof/curve 受理を意味しない |
| `Groth16Bn254` / `Groth16Bn254Prover` | 削除。旧 import/define/ABI は拒否 | `Plonky3Backend[P]` external AIR（Goldilocks/HP-4、第一候補）または `Groth16Bls12381` / `Groth16Bls12381Prover` v2 | 旧 proof/VK/PK/params の cast/reuse 禁止。BLS hash gadget は experimental |
| `PlonkBn254` | 削除 | 構造維持なら `Zakura` ApprovedCircuit + pinned VK/params、または Plonky3 external AIR | genshi/KZG wire・SRS 互換なし |
| `Halo2KzgBn254` | 削除 | Plonky3 external AIR または `Zakura` | data-only KZG VK/SRS/SHPLONK 互換なし |
| `Halo2IpaBn254` | 削除 | `Zakura` proof/instances/params/ApprovedCircuit | BN254 wire と非互換 |
| `PoseidonBn254` | 削除 | HP-4 `Plonky3Backend[P].sponge/merkle` / application hash（第一候補）、HP-3 `Zakura.poseidonPreimageDigest`（第二候補） | framing/profile が異なる。digest 相互変換禁止 |
| `Poseidon2Bn254` | 削除 | 同上（HP-4 Poseidon2 width 12 / HP-3 Pasta Poseidon） | 旧 sponge/constants と非互換 |
| BN254 Halo2 Poseidon2 circuits / gadgets / Merkle / PRF | 削除 | Plonky3 application AIR / Zakura circuits / BLS v2 PRF gadget | 成立しない capability は明示非対応。BN254 fallback なし |

新方式 API 型一覧（既存 #119-#124 実装を再利用）:

- Goldilocks/Plonky3: `Plonky3Backend[P]` (`plonky3_app.nim`)、provider 契約
  (`plonky3_app_provider.nim`)、external AIR fixtures (`examples/plonky3-external-air`)。
- Pasta/Zakura: `Zakura` marker namespace (`zakura.nim`)、`ZakuraCircuit` 12 回路、
  `ZakuraPreparedKeys` / `ZakuraProof` / `ZakuraInstances` / `ZakuraDigest`。
- BLS12-381: `Groth16Bls12381` verifier、`Groth16Bls12381Prover` v2、prepared key
  lifecycle、`RCCIRB2` prover circuit。
- 移行 example: `examples/plonky3-external-air`, `examples/zakura-external-circuit`,
  `examples/plonk-bn254-migration`, `examples/halo2-kzg-migration`,
  `examples/groth16-bls12381-ic-verifier`。

## 5. 依存境界と検証 gate 設計

- 非 BN254 profile（default/full/minimal/minimal+plonky3/minimal+zakura/
  minimal+groth16-bls12381 等）の Cargo normal/build/target closure に
  `ark-bn254` が存在してはならない。`bn254` profile の `ark-bn254` は正当。
- BLS12-381 が共有する `ark-ec` / `ark-ff` / `ark-groth16` / `ark-serialize` /
  `ark-relations` / `ark-r1cs-std` は保持する。退役 backend 専用
  `genshi-core` / `genshi-math` / `snark-verifier` / `halo2-axiom` /
  `light-poseidon` は lock / tree / vendor から除去する。
- `ci/bn254_legacy_files.txt` は「独立 BN254 実装・pure codec・診断・negative
  test・gate の禁止語」に限定した小さい allowlist とし、production source 全体を
  覆う blanket allowlist にしない。`ci/test_migration_priority.sh` は
  (a) 独立 BN254 positive、(b) 非 BN254 dependency-zero positive、
  (c) 退役 feature/define/module/API/archive/asset negative を検査する。
- archive policy:
  - `standard`: `bn254` / `bn254_field` 及び退役 7 archive とその root を禁止。
  - `bn254`: `bn254`, `bn254_field`, `field_profile`, `common` のみを許可・必須。
    退役 backend や他方式 archive を含まない。
  - 退役 7 ID（`poseidon`, `poseidon2`, `groth16`, `groth16_prover`,
    `plonk_bn254`, `halo2_kzg`, `halo2_ipa`）は manifest / dist / asset / workflow
    から消滅し、混入時は fail closed。
