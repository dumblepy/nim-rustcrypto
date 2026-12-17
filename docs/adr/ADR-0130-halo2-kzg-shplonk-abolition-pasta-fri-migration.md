# ADR-0130: Halo2 KZG/BN254 SHPLONK の新規用途廃止と Pasta IPA / Goldilocks FRI 移行（#121）

- Status: **Accepted（#121 のローカル Gate A–D scope。experimental / 未監査 / production-blocked）**
- Date: 2026-12-16
- Related:
  - Branch rule
    `.agent/rules/branch/121-security-設計実装-halo2-kzgbn254-shplonk-の廃止と-pasta-ipafri-への移行.mdc`
  - [ADR-0114](ADR-0114-migration-priority.md)（BN254 廃止と P0–P3 の優先順位）
  - [ADR-0126](ADR-0126-nim-centered-test-platform.md)（Native / Wasmer WASI / Bare Wasm build）
  - [ADR-0127](ADR-0127-zakura-pasta-migration.md)（Halo2 IPA/BN254 から Zakura/Pasta IPA への移行）
  - [ADR-0105](ADR-0105-zakura.md)（Zakura/Pasta namespace）
  - [ADR-0091](ADR-0091-plonky3.md) / [ADR-0108](ADR-0108-plonky3-air-framework-boundary.md) /
    [ADR-0109](ADR-0109-plonky3-air-framework-ownership.md)（Plonky3 / AIR framework）
  - [docs/halo2-kzg.md](../halo2-kzg.md)（legacy v1 profile の現行仕様）
  - [docs/zakura.md](../zakura.md) / [docs/plonky3.md](../plonky3.md)
  - [外部 producer 移行ガイド](../engineering/halo2-kzg-migration-guide.md)
  - [移行 evidence](../engineering/halo2-kzg-migration-evidence.md)
  - [Groth16/R1CS → Plonky3 migration guide](../engineering/groth16-to-plonky3-migration.md)
  - [Plonky3 application AIR profile 仕様](../engineering/plonky3-application-spec.md)

## Context

[ADR-0114](ADR-0114-migration-priority.md) は BN254 を新規資産の安全性前提にせず、
P0 で BN254 legacy を標準構成から外し、P1 の Goldilocks / Plonky3 FRI と P2 の
Pasta / Zakura IPA を移行先候補として位置づけた。#115 Stage C（0.4.0）以降、
Halo2 KZG/BN254 SHPLONK（`snark-verifier` 0.2.7 + vendored `halo2-axiom` 0.5.3、
`KzgAs<Bn254, Bdfg21>`、Blake2b transcript、data-only `PlonkProtocol`）は
deprecated legacy opt-in であり、標準 bundle / `full` から `halo2_kzg` archive は
除外済みである。明示 opt-in 時の既存 API / wire の意味は変更していない。

一方で、旧 KZG profile には次の未整理・未文書化項目が残っていた。

1. **K0:** 現行 legacy v1 profile（params/VK/instances/proof、fixture の instance
   shape/bounds、error status、SRS point checks）の固定と、0.4.0 legacy opt-in /
   標準 bundle 除外の事実確認。
2. **K1/K2:** 旧 KZG の data-only 外部 VK 受理 capability と、Zakura/Pasta IPA の
   compile-time `ApprovedCircuit` + pinned VK/params との差を明示し、単一/複数
   instance fixture の外部 circuit 移行例を用意すること。
3. **K3:** KZG interop が本当に必要な場合に BLS12-381 backend を採用できるかの
   証拠付き判断。
4. **K4:** Plonky3 external AIR への移行例（同一 multi-public schema、copy/equality、
   arithmetic gate、明示的 range decomposition、Hiding FRI、descriptor digest pin）。
5. **K5:** 旧 proof と新 profile proof の非相互運用・混用拒否、negative test、
   Native / WASI / Bare の検証計画と evidence。

旧 KZG verifier は proof 検証の履歴互換を維持するが、BN254 security warning と
[ADR-0114](ADR-0114-migration-priority.md) の方針により新規資産・新規 circuit・
新規 proof の移行先ではない。旧 proof / VK / params / instances / SRS の cast・
reduce・truncate・再解釈、silent fallback、旧 proof による新規認可は禁止される。

## Decision

### K0. Legacy v1 profile を固定し、既存 codec と legacy isolation を変更しない

現行 legacy v1 profile は次のとおり固定する（詳細と行番号は
[docs/halo2-kzg.md](../halo2-kzg.md) と
[evidence](../engineering/halo2-kzg-migration-evidence.md) §2）。

- params: 正確に 328 bytes、magic `RCH2P1\0\0`、`[1]_1` (G1 64B)、`[1]_2` (G2 128B)、
  `[tau]_2` (G2 128B)。座標は canonical big-endian Fq（G2 は `c0 || c1`）。
  非無限点は on-curve かつ prime-order subgroup。現行 parser は all-zero を
  identity として受理する（`allow_infinity=true` 相当）。点エラーは
  `INVALID_CURVE_POINT` (21)、長さ/magic 不一致は `INVALID_LENGTH` (9)。
- VK: magic `RCH2V1\0\0` + `protocol_len` (u32 BE, 1..=2 MiB) +
  `bincode(PlonkProtocol<G1Affine>)`（bincode 1.3.3 fixed-int、trailing bytes 拒否、
  2 MiB limit）。protocol shape 検査（instance/witness/challenge/query 上限、
  duplicate query/evaluation key、rotation 上限、accumulator index、preprocessed /
  instance-committing G1 の on-curve/subgroup）を維持する。
- instances: magic `RCH2I1\0\0` + `column_count` (u32 BE, <=64) +
  各列 `value_count` (u32 BE) + canonical big-endian Fr × `value_count`。
  合計値数 <= `2^20`。proof の `num_instance` と列数・各列長が完全一致しなければ
  `INVALID_PUBLIC_INPUT_COUNT` (24)。
- proof: halo2 `Blake2bWrite` transcript の raw bytes（SHPLONK）。上限 16 MiB、
  counting reader で trailing bytes 拒否（`INVALID_PROOF_FORMAT` (22)）。
- single fixture `tests/fixtures/halo2_kzg_bn254_v1.hex`: `k=8`、advice 1 列、
  instance 1 列 1 値 `[42]`、seeded test-only SRS。PARAMS 328B / VK 1,524B
  （protocol 1,512B）/ PROOF 544B / INSTANCES 48B。
- multi fixture `tests/fixtures/halo2_kzg_bn254_multi_v1.hex`: `k=10`、advice 2 列、
  instance 2 列 × 2 値、列 0 `[1, 2]`、列 1 `[2, 4]`、256 constrained rows、
  gate `advice1 = 2 * advice0`、先頭 2 行を各 instance 列に拘束、seeded test-only SRS。
  PARAMS 328B / VK 2,784B（protocol 2,772B）/ PROOF 960B / INSTANCES 148B。
- 既存の legacy proof parser / VK codec / Nim API の意味・wire は変更しない。
  0.4.0 の legacy opt-in（Cargo `bn254-legacy`、Nim `-d:rustcryptoBn254Legacy`、
  `nimble fetchRustFfiBn254Legacy`、別 asset）と標準 bundle 除外は実装済みであり、
  本 ADR はそれを維持する。vendored `halo2-axiom` patch も #122 と整合して維持する。

### K1. 単一/複数 instance statement を Pasta/Vesta Fp IPA の外部 ApprovedCircuit に移行する

`examples/halo2-kzg-migration` を consumer-owned の移行例として実装・検証する（実測は
evidence §6 に記録する）。

- circuit 0x2_1001（single）: Pasta `Fp`、witness は canonical 32-byte big-endian
  `x`、public instance は 1 列 `[x]`。移行例の既定 witness は `x = 42`、public `[42]`。
  旧 single fixture と同じ「advice cell = public instance」の論理関係を Pasta field 上で
  再記述する。
- circuit 0x2_1002（multi）: witness は `start`（既定 1）、256 rows、advice 2 列、
  instance columns `[2, 2]`（`col0 = [1, 2]`、`col1 = [2, 4]`）、
  `advice1 = 2 * advice0` と next-row の算術進行（`advice0[r+1] = advice0[r] + 1`）を
  selector gate で拘束し、先頭 2 行を instance 列に equality で拘束する。
- `ApprovedCircuit` / `ExternalCircuitProfile` を compile-time に登録し、runtime の
  回路ロードや任意 VK bytes 受理は行わない。keygen は upstream の決定的
  `prepare_external` / `Params::new(k)` 経由、検証は `verify_pinned` 相当で独立に
  固定した `vk_digest` を先に照合する。公開 params は `RCZKURPS` artifact の
  strict load / pinned load を使い、承認済み `params_digest` を独立に pin する。
  digest の実値は統合後に evidence へ記録し、proof 内の自己申告を承認根拠にしない。
- wire は旧 `RCH2P1` / `RCH2V1` / `RCH2I1` / raw Blake2b SHPLONK と完全に別の
  Zakura/Pasta envelope（proof `RCZKURPF`、instances `RCZKURIN`、params
  `RCZKURPS`、C ABI `rustcrypto_zakura_*`、example 固有 roots
  `zakura_halo2_kzg_{single,multi}_*`）を使う。旧 profile と新 profile の proof /
  VK / params / instances は相互変換・再解釈しない。

### K2. data-only VK 受理 capability は再現せず、非対応を明示する

旧 KZG verifier の data-only 外部 VK import（caller が任意の bincode
`PlonkProtocol` bytes を渡す capability）は新 profile で再現しない。新 profile は
compile-time `ApprovedCircuit` と pinned digest を正規経路とし、任意の旧 VK bytes を
受理しない。data-only 外部 VK が必須の場合は別 capability gate（新 ADR・独立レビュー・
鍵 provenance / serialization の安全設計）を要求する。

| 観点 | 旧 KZG/BN254 v1 | Pasta/Vesta Fp IPA（Zakura） | Goldilocks Plonky3 AIR |
|---|---|---|---|
| 外部 circuit/VK 受理 | caller 供給の bincode `PlonkProtocol`（data-only） | compile-time `ApprovedCircuit` + circuit digest / pinned VK digest | consumer-owned AIR + descriptor/source/dependency digest pin |
| 任意の旧 VK bytes 取込 | 旧 profile のみ（legacy opt-in） | **非対応（拒否）** | **非対応（拒否）** |
| field / PCS / transcript | BN254 Fr / KZG SHPLONK / Blake2b | Pasta Fp / Vesta IPA / upstream Blake2b | Goldilocks / Hiding FRI |
| trusted setup | universal KZG SRS（caller 供給） | 不要（決定的 `Params::new(k)`） | 不要 |
| key/params provenance | caller 責任（SRS/VK pin は consumer） | compile-time descriptor + pinned `vk_digest` / `params_digest` | trusted `AirDescriptor` + digest pin |
| 旧 proof の受理 | legacy 履歴検証のみ | 拒否 | 拒否 |
| 元 circuit を提供できない consumer | 新 profile へ変換不可、legacy history verification のみ | 同左 | 同左 |
| rollback | 禁止（新規用途で BN254 に戻さない） | 禁止 | 禁止 |

旧 proof / VK / params / instances の cast・reduce・truncate・endian 反転・再解釈は
禁止する。旧 proof 検証成功は履歴互換に限定し、新資産の認可根拠にしない。新 profile は
旧 KZG blob の再解釈を明示的に拒否するテストを持つ。

### K3. 外部 legacy BLS12-381 KZG は **NOT ADOPTED / unsupported**（本 Issue では実装しない）

ローカル依存 source の確認結果:

- `snark-verifier 0.2.7` の `src/pcs/kzg.rs`、
  `src/pcs/kzg/accumulation.rs`、`src/verifier/plonk.rs` は `CurveAffine` /
  `MultiMillerLoop` 等の generic trait 上にあり、KZG/SHPLONK verifier 自体は
  特定曲線に固定されていない。
- `halo2curves-axiom 0.7.3` には `src/bls12_381/` モジュールが存在する。
- しかし pinned `halo2-axiom 0.5.3` の `Cargo.toml` は `halo2curves`（package
  `halo2curves-axiom`）に `bits` / `bn256-table` / `derive_serde` のみを有効化し、
  KZG/compile path とテストは BN254（`Bn256`）指向である。generic BLS12-381 対応には
  未監査の fork / feature / serialization 変更が必要になる。

加えて、新規 KZG を採用するには新しい承認済み SRS ceremony、params digest、
transcript / subgroup / identity handling、独立監査 evidence、Native / WASI verify と
Bare Wasm final-link の実測が必要だが、これらは存在しない。既存 SRS の再利用は禁止する。
既存の Groth16/BLS12-381 は pairing を使う別の experimental profile であり、
Halo2 KZG を提供しない。

KZG interop は本 Issue の必須要件ではないため、**新規 KZG は実装せず、外部
legacy BLS12-381 KZG を non-adopted / unsupported とする**。新 profile に問題が
あっても BN254 へ rollback しない。詳細と crate checksum は
[evidence](../engineering/halo2-kzg-migration-evidence.md) §3 に記録する。

### K4. Plonky3 external AIR 移行例を追加する（実装・検証済み）

`examples/plonky3-external-air/src/halo2_kzg_migration.rs` に、multi statement の
論理関係を Goldilocks / Plonky3 application profile（`0x5033_0003` / revision 1、
Hiding FRI）へ再記述する移行例を置く（Native 11 tests / verify-only 4 tests PASS、
実測は evidence §6.3）。

- public schema は旧 multi instance を平坦化した
  `[col0_0, col0_1, col1_0, col1_1] = [1, 2, 2, 4]`。
- 先頭行の copy/equality binding（advice 列の先頭 2 行を対応 public 値へ equality
  で束縛）、`advice1 = 2 * advice0` の制約、明示的な range decomposition 制約
  （witness decoder だけの検査ではなく、limb/bit の boolean と再構成を AIR 制約で
  拘束する）を備える。
- `AirDescriptor` の source / dependency / layout digest を trusted 定数として pin し、
  descriptor manifest を transcript に束縛する。Hiding FRI / profile パラメータは
  変更しない。
- 既存の [Groth16/R1CS → Plonky3 migration guide](../engineering/groth16-to-plonky3-migration.md)
  と [Plonky3 application AIR profile 仕様](../engineering/plonky3-application-spec.md)
  の境界（field 変換禁止、limb/carry/boolean、public 値の外部供給、descriptor pin、
  experimental / production-blocked）に従う。

### K5. 検証計画と gate

- 既存 legacy 回帰: `tests/algorithm/test_halo2.nim`、`test_halo2_multi.nim`、
  `test_halo2_umbrella.nim`、Rust `tests/halo2_multi_fixture.rs`、
  `tests/halo2_robustness.rs`、`ci/test_bn254_legacy_optin.sh`、
  `ci/test_migration_priority.sh` を維持する。R10.5 の記録では legacy delta は
  Native 114 / WASI 110 cases、Bare は bn254-legacy final link（217,884 bytes、
  imports 0、実行しない）である。旧 `ci/test_halo2_wasm.sh` の Node/JS smoke は
  ADR-0126 により historical / superseded である。
- 新規 gate（実行済み・実測は evidence §6 へ記録）:
  `ci/test_halo2_kzg_migration.sh` と `ci/test_halo2_kzg_migration_legacy.sh`。
  single/multi の Pasta IPA external circuit 正負、Plonky3 AIR 正負、Native/WASI
  相互検証（対応 profile）、Bare Wasm final link / symbol closure、pinned digest と
  独立 expected public input の照合を対象とする。
- 必須 negative cases: instance 列数違い / 列交換 / 長さ違い、wrong `k` / VK / params、
  malformed bincode protocol、非 canonical scalar、wrong subgroup / identity、
  trailing bytes / oversize、旧 KZG proof/VK/params/instances が新 IPA/FRI で拒否される
  こと、新 IPA/FRI が旧 legacy verifier で拒否されること。Nim API の false /
  `ValueError` と raw status の区別を維持する。
- Browser / JS / Node / ICP / mobile runtime の実行は本 Issue の完了条件に含めない。
  Wasmer/WASI の成功を Browser / Web Crypto / ICP host API の実行保証としない。

## Acceptance Gates（ローカル完了の定義）

- **Gate A = design / legacy isolation:** K0 固定、K2 capability 差と非対応の明記、
  K3 証拠付き不採用、ADR-0130 / ガイド / evidence、legacy opt-in と標準 bundle 除外の
  維持確認。
- **Gate B = local new profile / consumer / negative tests:** K1 Pasta IPA 外部 circuit
  例と K4 Plonky3 AIR 例、独立 public inputs / pinned digest / negative cases、
  旧 KZG と新 profile の相互拒否。
- **Gate C = Ubuntu Native / WASI + Bare link:** コンテナ内 Ubuntu x86_64 で
  Native / Wasmer WASI の共通機能テスト（対応 profile）と `wasm32-unknown-unknown` の
  Bare final link / static validation（実行しない）。
- **Gate D = local diff / security review & evidence:** ローカル差分・安全性レビュー、
  再現コマンド・toolchain・ケース数・実測値・未実行/未達の明示を
  [evidence](../engineering/halo2-kzg-migration-evidence.md) に記録。

Gate A–D のローカル完了は **本 Issue のローカル完了**であり、独立監査・本番承認・
公開 release・第三者検証を意味しない。`experimental / 未監査 / production-blocked`
表示を維持する。

## Consequences

- Halo2 KZG/BN254 SHPLONK は「新規用途では廃止（abolished for new use）」であり、
  0.4.x の明示 legacy opt-in における履歴検証互換のみを維持する。Stage D（完全削除）の
  判断は #115 の別ゲートであり、本 ADR は変更しない。
- 旧 data-only VK import は新 profile で提供されない。外部 producer は回路コード・
  instance schema・descriptor / circuit digest を承認登録し、独立に trusted config と
  expected public inputs を供給する必要がある。
- BLS12-381 KZG は本 Issue では採用しない。KZG interop が将来不可欠と判明した場合は、
  新 ADR、未監査 fork の扱い、新しい SRS ceremony、監査、target 実測を別 Issue で
  要求する。BN254 への rollback は禁止する。
- Pasta IPA / Goldilocks FRI の移行例・ガイドは consumer の再実装を支援するが、
  資産・note・root・nullifier・台帳の移行や本番承認を行わない。
- ローカル検証のテスト件数・性能・digest 実値は evidence §6 に記録する。
  実行していない検証（GitHub Actions、macOS arm64、外部監査等）を PASS と扱わない。

## References

- [ADR-0114: migration priority](ADR-0114-migration-priority.md)
- [ADR-0126: Nim centered test platform](ADR-0126-nim-centered-test-platform.md)
- [ADR-0127: Halo2 IPA/BN254 → Zakura/Pasta IPA](ADR-0127-zakura-pasta-migration.md)
- [docs/halo2-kzg.md](../halo2-kzg.md)
- [Halo2 KZG migration guide](../engineering/halo2-kzg-migration-guide.md)
- [Halo2 KZG migration evidence](../engineering/halo2-kzg-migration-evidence.md)
- [docs/zakura.md](../zakura.md) / [docs/plonky3.md](../plonky3.md)
- [Groth16/R1CS → Plonky3 migration guide](../engineering/groth16-to-plonky3-migration.md)
- [Plonky3 application AIR profile spec](../engineering/plonky3-application-spec.md)
- [v0.4.0 release notes](../releases/v0.4.0.md)
