# ADR-0130: Halo2 KZG/BN254 SHPLONK の新規用途廃止と Pasta IPA / Goldilocks FRI 移行（#121）

- Status: **Accepted（ローカル設計・検証完了・最終ローカル受入完了: 2026-12-17 に T01–T12 を実装・検証し、commit `c98b6cbe95fb03f001ca570d99e1407b01b89d22` の正式 committed clean checkout PASS を記録。T12a–T12d / T12 完了、#121 最終ローカル受入完了、Gate A–D 最終ローカル完了。ローカル受入のみで experimental / 未監査 / production-blocked。外部監査・本番承認・公開 release・Browser/JS/ICP/macOS 等の外部検証は対象外で未実施・PASS ではない）**。**0.4.0（#129、2026-12-18）追補:** Halo2 KZG/BN254 SHPLONK は完全削除された（module / archive `halo2_kzg` / C ABI / feature `bn254-legacy` / define `rustcryptoBn254Legacy` / asset / fixtures なし）。本文中の legacy opt-in 維持・Stage D 未完了の記述は歴史であり、現行では削除済み。移行例（Pasta/Zakura IPA、Goldilocks/Plonky3 FRI AIR）と正規 API は維持される。
- Date: 2026-12-16
- Updated: 2026-12-17（T09–T12 追補: T10 single-call prove 解決、T11 逐次契約 + atomic publish 採用 / 完全 immutable snapshot 隔離は DEFERRED、T12 候補 snapshot 検証は履歴として保持、正式 committed clean checkout PASS を §8 に記録。T09–T12 全完了・#121 最終ローカル受入完了・Gate A–D 最終ローカル完了。T01–T08 の履歴は保持）; 2026-12-18（#129 0.4.0 breaking cutover: retired Halo2 KZG backend 完全削除を反映）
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
Pasta / Zakura IPA を移行先候補として位置づけた。初版 0.4.0 の Stage C では
Halo2 KZG/BN254 SHPLONK（`snark-verifier` 0.2.7 + vendored `halo2-axiom` 0.5.3、
`KzgAs<Bn254, Bdfg21>`、Blake2b transcript、data-only `PlonkProtocol`）を legacy
opt-in として残したが、**0.4.0 breaking cutover（#129、2026-12-18）で完全削除された**
（archive / C ABI / Nim module / feature / define / 依存 crate / patch / fixture なし。
旧 opt-in / legacy 維持の記述は歴史）。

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

`examples/halo2-kzg-migration` を consumer-owned の移行例として実装・検証済み
（2026-12-17 T01/T05/T06。現行実測は evidence §7、旧 2026-12-16 v1 実測の §6.2 は履歴）。

- circuit 0x2_1001（single、version 1 不変）: Pasta `Fp`、witness は canonical 32-byte big-endian
  `x`、public instance は 1 列 `[x]`。移行例の既定 witness は `x = 42`、public `[42]`。
  旧 single fixture と同じ「advice cell = public instance」の論理関係を Pasta field 上で
  再記述する。
- circuit 0x2_1002（multi、**version 2**）: 共通 multi statement。witness は canonical `Fp`
  `s`（fixture `s = 1`、`0..=65280`）、256 logical rows、advice 2 列 `a`/`b`、
  instance columns `[2, 2]`（`col0 = [1, 2]`、`col1 = [2, 4]`、public `[a0,a1,b0,b1]`）。
  `r=0..254` の next-row progression `a[r+1] = a[r] + 1`（終端→先頭 wrap なし）、
  全行 gate `b[r] = 2 * a[r]`、先頭 2 行の copy/equality、全行の `a[r]` を 16 個の
  boolean advice bit と再構成 gate で 16-bit unsigned に拘束する（lookup table 不使用）。
  `b` は整数 `0..=131070`（16-bit ではなく、Pasta modulus より十分小さいため mod reduction
  なし）。historical v1 は `history/multi_v1.*` に保全し version 2 で拒否する。
- `ApprovedCircuit` / `ExternalCircuitProfile` を compile-time に登録し、runtime の
  回路ロードや任意 VK bytes 受理は行わない。keygen は upstream の決定的
  `prepare_external` / `Params::new(k)` 経由、検証は `verify_pinned` 相当で独立に
  固定した `vk_digest` を先に照合する。公開 params は `RCZKURPS` artifact の
  strict load / pinned load を使い、承認済み `params_digest` を独立に pin する。
  digest の実値は evidence §7 と fixture manifest に記録し、proof 内の自己申告を
  承認根拠にしない。
- wire は旧 `RCH2P1` / `RCH2V1` / `RCH2I1` / raw Blake2b SHPLONK と完全に別の
  Zakura/Pasta envelope（proof `RCZKURPF`、instances `RCZKURIN`、params
  `RCZKURPS`、C ABI `rustcrypto_zakura_*`、example 固有 roots
  `zakura_halo2_kzg_{single,multi}_*`）を使う。旧 profile と新 profile の proof /
  VK / params / instances は相互変換・再解釈しない。fixture は現行
  `single_v1.*` / `multi_v2.*` と historical `history/multi_v1.*`、revision
  `halo2-kzg-migration-pasta-ipa-fixtures-v2`（public-only）。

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

### K4. Plonky3 external AIR 移行例を追加する（2026-12-17 T01c/T02–T04 で AIR `(10,2)` rev2 を再実装・再検証済み。2026-12-16 の rev1 は履歴）

`examples/plonky3-external-air/src/halo2_kzg_migration.rs` に、共通 multi statement の
論理関係を Goldilocks / Plonky3 application profile（`0x5033_0003` / revision 1、
Hiding FRI）上の **AIR `(10, 2)` revision 2** として再記述する移行例を置く
（現行実測 Rust example 14 tests / verify-only 6 tests、raw FFI 8 / verify-only 5、
詳細は evidence §7。2026-12-16 時点の rev1 128-row / Rust 11 tests / verify-only 4 tests は
§6.3 の履歴）。

- shape / limits: 256 logical rows、`committed_degree_bits = 9`、trace width 21、
  `next_row_columns = [0, 3, 4]`、public 4 fields（94 B）、witness 16 B、max constraint
  degree 2、constraint count bound 64、quotient chunks 4、max proof bytes 262,144。
  public schema は旧 multi instance を平坦化した
  `[col0_0, col0_1, col1_0, col1_1] = [1, 2, 2, 4]`。
- witness は 2 個の canonical little-endian Goldilocks 要素で、`advice0_start = s` と
  冗長な `advice1_start = b_start = 2s` を保持する。`s in 0..=65280` を consumer/FFI
  境界で検証し（`s=0/1/65280` 正例、`s=65281` 負例）、`b_start` は AIR 制約で
  `advice1 = 2 * advice0` により必ず拘束される。
- 制約: 先頭 2 行の copy/equality binding（advice 2 列の先頭 2 行を 4 public field へ
  束縛）、全行 `b[r] = 2*a[r]` gate、`r=0..254` の next-row progression
  `a[r+1] = a[r] + 1`（最終行→先頭 wrap なし）、全行の 16-bit range decomposition
  （16 個の boolean bits と再構成不一致を AIR 制約で拘束し、witness decoder のみに
  依存しない）。`b` は最大 131070 の整数（16-bit ではない）。Hiding FRI / profile
  パラメータは変更しない。
- FFI registry（`examples/plonky3-external-air/src/ffi.rs`）: `application_air_dispatch!`
  に `(10,2) => Halo2KzgMigration` を登録し、既存 7 AIR `(3,1),(3,2),(4,1),(4,2),(6,1),
  (8,1),(9,1)` は維持、historical `(10,1)` rev1 は未登録で unknown/revision 拒否。
  `rustcrypto_plonky3_app_max_proof_len` は全 8 登録 descriptor の最大値から導出し、
  新 C ABI は追加しない。raw FFI 8 tests（verify-only 5）で dispatch/descriptor/
  malformed・valid-but-false 区別/跨 AIR・旧 KZG・IPA 拒否を確認する。
- consumer Nim API: consumer-owned `Halo2KzgMigrationFri`（`nim/halo2_kzg_migration_fri.nim`）が
  `inspect` / `validatePublicValues` / `validateProof` / `prove` / `verify` /
  `verifyPinned` / `expectedPublicValues` を提供する。descriptor manifest `RCP3AIR2`
  （334 B、canonical descriptor digest
  `35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d`）を source /
  layout / dependency / context digest と独立に pin し、profile / AIR identity /
  schema 順序 / shape / limits を verify 前に検査する。proof 内の自己申告 digest を
  承認根拠にしない。historical `(10,1)` source は `src/halo2_kzg_migration_v1.rs`、
  fixture は `tests/fixtures/halo2_kzg_migration/fri/v1/*` に保全し未登録。現行
  `fri/v2/*` は public-only（proof 168,755 B、public 94 B、descriptor 334 B）で
  witness/PK/secret を含まない。
- 検証 / S3: Rust example 14 passed / verify-only 6 passed、raw FFI 8 / verify-only 5。
  Native/WASI 共通の prover suite 各 11 cases（WASI wasm 6,482,034 B）、Native↔WASI
  fresh proof interop 3 cases×両方向、verify-only suite Native/WASI 各 9 cases
  （Native 2 回反復で structured events 一致、WASI wasm 5,191,552 B、`random_get`
  import なし、prove は compile-negative で prover profile は exit 0）。verify-only
  archive / final artifact は prover roots（`rustcrypto_plonky3_app_prove` 等）不在を
  closure audit で確認。Bare は consumer-owned Nim verify-only final link
  （**link-only、実行しない**）1,921,876 B / SHA-256 `7b54fcaf...`、imports 0 /
  exports 2、required roots 10、defined 531 / undefined 0 / sections 13、local manifest
  負例 39 / report 負例 15 PASS。prover-enabled Bare は build 契約上必須でなく未構築・
  PASS 主張なし。
- 性能注記（T07、非ブロッカー follow-up）: 同一 common statement の FRI rev2 warm prove
  p95 は Native 11,713.828 ms / WASI 18,959.847 ms で 5 s 設計参考値を超過する。
  原因は既存 typed API の prove 出力 buffer が 4096 B から倍々 grow し、C ABI が
  `OUTPUT_TOO_SHORT` でも full proof を再計算するため約 165 KiB proof で ~7 回の
  proving が走ること。SLO ではなく、制約・blinding・security parameter は弱めておらず、
  API/バッファ最適化を follow-up として記録する（benchmark 文書、evidence §7）。
- 既存の [Groth16/R1CS → Plonky3 migration guide](../engineering/groth16-to-plonky3-migration.md)
  と [Plonky3 application AIR profile 仕様](../engineering/plonky3-application-spec.md)
  の境界（field 変換禁止、limb/carry/boolean、public 値の外部供給、descriptor pin、
  experimental / production-blocked）に従う。

### K5. 検証計画と gate

- 既存 legacy 回帰: `tests/algorithm/test_halo2.nim`、`test_halo2_multi.nim`、
  `test_halo2_umbrella.nim`、Rust `tests/halo2_multi_fixture.rs`、
  `tests/halo2_robustness.rs`、`ci/test_bn254_legacy_optin.sh`、
  `ci/test_migration_priority.sh` を維持する。最終 2026-12-17 実測では legacy delta は
  Native 114 / WASI 110 cases PASS、legacy gate は `lib_halo2` 117 / `halo2_multi_fixture`
  1 / `halo2_robustness` 12 / `halo2_kzg_migration` 3 tests、Bare は bn254-legacy final link
  961,304 bytes（`halo2_kzg` archive + Halo2 KZG 4 roots を含む、imports 0、link-only・
  実行しない）。旧 `ci/test_halo2_wasm.sh` の Node/JS smoke は ADR-0126 により
  historical / superseded である。
- 新規 gate（2026-12-17 実行済み・実測は evidence §7。§6 は旧 revision の履歴）:
  `ci/test_halo2_kzg_migration.sh`、`ci/test_halo2_kzg_migration_fri.sh`、
  `ci/test_halo2_kzg_migration_legacy.sh`。IPA single v1 / multi v2（256 rows、16-bit
  boolean+recomposition range）と FRI AIR `(10,2)` rev2（256 rows、同共通 relation）の
  正負・constraint-level 負例、Native/WASI 相互検証（対応 profile）、verify-only Native/WASI
  実行、Bare Wasm final link / symbol closure、pinned digest と独立 expected public input の
  照合を対象とする。Bare は link-only で実行 PASS とはしない。
- 必須 negative cases: instance 列数違い / 列交換 / 長さ違い、wrong `k` / VK / params、
  malformed bincode protocol、非 canonical scalar、wrong subgroup / identity、
  trailing bytes / oversize、historical IPA v1 / FRI rev1 の拒否、旧 KZG proof/VK/params/
  instances が新 IPA/FRI で拒否されること、新 IPA/FRI が旧 legacy verifier で拒否される
  こと。Nim API の false / `ValueError` と raw status の区別を維持する。
- Browser / JS / Node / ICP / mobile runtime の実行は本 Issue の完了条件に含めない。
  Wasmer/WASI の成功を Browser / Web Crypto / ICP host API の実行保証としない。
- FRI benchmark の warm prove p95 は 5 s 設計参考値を超過する（原因・follow-up は K4
  と evidence §7 に記録）。制約・blinding・security parameter を弱めない。

## 2026-12-17 再監査: 共通 multi statement と revision 差分（T01）

本節は branch rule
`.agent/rules/branch/121-security-設計実装-halo2-kzgbn254-shplonk-の廃止と-pasta-ipafri-への移行.mdc`
の「2026-12-17 再監査・残タスク実装仕様」を正規仕様として、ADR-0130 の旧完了表示を
上書きする。旧節の K0 設計、K2/K3 の採否判断は成立済みとして維持し、旧 K1/K4 の
「実装・検証済み」および Gate A–D の「ローカル完了」という記述は 2026-12-16 時点の
履歴として保存するが、2026-12-17 再監査による新 revision・新 archive・新実行経路の
PASS には流用しない。再監査開始時点では Gate A の legacy 設計と K2/K3 は確立済み、
K1/K4/K5 と Gate B/C/D は T01–T08 の検証待ちだったが、2026-12-17 に T01–T08 を
すべて実装・検証し、§4 と Acceptance Gates のとおり **Gate B/C/D をローカル完了と
再判定**した（現行実測は evidence §7）。

### 1. 旧 fixture と新共通関係の実際の差分（互換性主張の限定）

- **旧 legacy Halo2 KZG multi fixture**（`rustcrypto-ffi/examples/halo2_fixture_multi.rs`）:
  論理 256 rows、全行で `b = 2a`、先頭 2 行を 2 つの instance 列へ copy 拘束する。
  `a = row + 1` は witness 生成時の値であり、transition 制約ではない。
  旧 multi fixture に range 制約・lookup 制約は存在しない。legacy の range fixture は
  別 statement であり、multi fixture に range があったと記述してはならない。
- **既存 IPA v1（circuit `0x2_1002` version 1）**:
  論理 256 rows、全行 `b = 2a` gate、`r = 0..254` の next-row
  `a[r+1] = a[r] + 1`（終端→先頭の wraparound は拘束しない）、先頭 2 行 copy を備えるが、
  **range 制約を持たない**。
- **既存 FRI rev1（AIR `(10,1)`）**:
  論理 128 rows、16-bit range・copy・`b = 2a` を備えるが、`a = row + start` は
  `build_trace` の計算値のみであり、transition selector schedule はあるものの
  `a` の transition 制約は AIR に存在しない。
- **新規共通 multi relation**（IPA v2 と FRI rev2 で共有する比較用 synthetic statement）:
  旧 core relation の再記述に明示的な強化条件を加えるものであり、旧 proof との完全互換や
  任意 witness 集合の等価性を主張しない。強化条件は IPA/FRI の比較用 fixture の設計であり、
  一般ライブラリや利用者の statement へ強制しない。

| 項目 | 新共通 multi relation（IPA v2 / FRI rev2） |
|---|---|
| 論理行数 N | 256（IPA の domain `2^k` と FRI の committed domain / blinding は方式固有） |
| public | `p = [a0, a1, b0, b1]`。IPA は instance columns `[2,2]`、FRI は固定 flatten 順序（IPA と同一順序） |
| witness | `s` は canonical field 整数で `0..=65280`。FRI で `b_start` を残す場合は `b_start = 2s` を必ず制約し、冗長であることを文書化する |
| copy | `a[0] = p0`、`a[1] = p1`、`b[0] = p2`、`b[1] = p3` |
| gate | 全論理行 `r` で `b[r] = 2*a[r]` |
| transition | `r = 0..254` で `a[r+1] = a[r] + 1`（終端→先頭は拘束しない） |
| range | 全論理行の `a[r]` を 16-bit unsigned として拘束する。16 個の boolean bits と再構成（または実際の lookup）で拘束し、witness decoder のみで済ませない。`b` は最大 131070 の整数であり 16-bit ではない |
| fixture | `s = 1`、public `[1,2,2,4]`。境界 `s = 0` / `s = 65280` は正例、`s = 65281` は負例 |
| 比較範囲 | multi 共通のみ。既存 IPA single は維持し、FRI single の新設は本タスクの必須ではない |

`a` の 16-bit unsigned 上界と `b` の整数上界（最大 131070）はいずれも Goldilocks
および Pasta field modulus より十分小さく、mod reduction を伴う移行は存在しない。
FRI の blinding / committed domain と論理 rows（N = 256）を混同せず、Hiding FRI と
既存 soundness / ZK パラメータを弱めない。

### 2. TDD / negative matrix（制約レベル検証）

witness decoder や入力エンコード拒否のみを range soundness の証明としない。共通 matrix:

- 中間の trace row（public に直接拘束されない行）を改変し、`b = 2a` と 16-bit 表現は
  整合させたまま progression `a[r+1] = a[r] + 1` を壊すと制約失敗になること。
- range 外値、bit の非 boolean、bit 再構成不一致、copy selector 無効化、public 列順変更、
  gate 不成立、最終行・境界（`s=0` / `s=65280`）、wraparound の各負例。
- これらを witness decoder ではなく IPA の constraint checker / Plonky3 `MockProver`
  等の制約レベルで確認する。
- 既存の cubic / u128 / Merkle32 / conservation / composite の共通試験は #122 と
  Plonky3 既存 gate の具体 case で coverage mapping を作り、未充足分のみ独立試験で補う。

### 3. versioning / wire / digest pin

- **IPA**: 新 multi は circuit id `0x2_1002` の **version 2** とする。既存 registry と
  衝突しないことを確認し、旧 version 1 は履歴として上書きしない。
- **FRI**: 新 AIR は **`(10,2)`** を原則採用し、旧 rev1 `(10,1)` は FFI registry に
  登録せず unknown/revision として拒否する。既存の登録済み AIR `(3,1),(3,2),(4,1),
  (4,2),(6,1),(8,1),(9,1)` は削除・再割当しない。
- **旧 fixture と旧 revision**: 既存 legacy KZG `RCH2*`、IPA v1 / FRI rev1 の fixture は
  version 別の履歴として保全し、新 revision 側で明示的に拒否する。新しい fixture は
  public、proof、pin、manifest、artifact hash のみをコミットし、秘密 witness / PK は
  コミットしない。digest / proof bytes を推測・手書きしない。
- **IPA circuit digest**: IPA v1 の例示 digest `[0xB2;32]` を新 revision の永続 pin に
  流用してはならない。新規 canonical framing の DOMAIN 文字列（ASCII bytes、`\0` は
  0x00 byte、末尾 newline なし）を次で固定し、`circuit_digest = SHA-256(DOMAIN の
  正確なバイト列)` とする。

```
rustcrypto-zakura-external-circuit-v2\0halo2-kzg-multi-ipa-migration\0id=0x2_1002\0version=2\0scheme=zakura-vesta-ipa\0curve=vesta\0field=pasta-fp\0transcript=blake2b-challenge255\0k=10..=12\0witness=canonical-fp-32\0instance-columns=2,2\0rows=256\0constraints=copy-row0-row1;gate-b=2a-all-rows;transition-a[r+1]=a[r]+1-r0..254;range-a-16bit-boolean-recompose-all-rows
```

  実 digest 値は実装・テスト・fixture manifest・evidence で pin し、本 ADR では推測値を
  記載しない。VK / params pin は #122 の cryptographic identity 経路で独立に取得し、
  proof の自己申告を承認根拠にしない。
- **FRI descriptor pin**: canonical descriptor manifest `RCP3AIR2` の SHA-256 を独立に
  pin する。`source_digest` / `dependency_digest` について、
  `examples/plonky3-external-air/build.rs` は `src/*.rs` 全体を source digest に含めるため、
  AIR module や `ffi.rs` の追加・変更は全 example AIR の `SOURCE_DIGEST` / descriptor
  digest に波及する。既存の committed fixture が同一 descriptor digest を黙って主張して
  はならず、影響する全 example fixture / Nim pin / provider / consumer registry / interop を
  洗い出して再生成・差分調査し、既存 registry 全回帰を実行する（T01d）。pin 検証を無効化
  したり proof 自身の digest を期待値に採用したりしない。
- **FFI 最小変更**: `rustcrypto-ffi/src/zakura/external.rs` は外部 circuit_version に
  非ゼロを許可する（version 0 は予約・拒否）よう最小変更し、v2 が v1 と共存できる
  ようにする。descriptor binding / collision check は維持する。

### 4. T01–T08 mapping / status（2026-12-17 最終判定）

2026-12-17 再監査の T01–T08 は全 subtask を実装・検証済み。実測・再現コマンド・
toolchain・残制限は [evidence §7](../engineering/halo2-kzg-migration-evidence.md) と
branch rule（進捗正本）に記録する。以下の完了状態は 2026-12-16 の旧 revision には
適用しない。

| Task | 内容 | 状態 / evidence |
|---|---|---|
| T01a | 旧 KZG と新 IPA/FRI の実際の制約・互換性差分を ADR に固定（本節） | 完了（本 ADR §2026-12-17 再監査） |
| T01b | 共通 multi statement の IPA 回路・制約レベル負例（`0x2_1002` v2、256 rows、16-bit boolean+recomposition、新 digest `9972b56b...`） | 完了（Rust 20 / verify-only 14、§7.2–§7.3） |
| T01c | 共通 multi statement の FRI AIR `(10,2)` rev2・制約レベル負例（historical rev1 退避、descriptor 334 B / pin `35ef1898...`） | 完了（14 / verify-only 6、§7.2–§7.3） |
| T01d | version / digest / fixture 更新・旧 revision 拒否・既存 AIR pin 影響調査（IPA v2 / FRI rev2 fixture revision） | 完了（現行 2 circuits + historical 4 files / `fri/v1,v2`、§7.2） |
| T02 | FRI external AIR の consumer registry / FFI 登録（`(10,2)` 登録・`(10,1)` 未登録・max proof len 全 8 descriptor） | 完了（raw FFI 8 / verify-only 5、§7.3） |
| T03 | FRI Nim typed consumer / 共通 suite（`Halo2KzgMigrationFri`、fixture public-only、negative、inventory） | 完了（Nim prover 11 / verify-only 9、§7.3/§7.5） |
| T04 | FRI Native ↔ WASI proof 相互検証（fresh proof 3 cases×両方向、改変拒否） | 完了（§7.2–§7.3） |
| T05 | IPA / FRI verify-only Native / WASI 実行（prove stub 27、pinned/fresh、feature/archive/final closure） | 完了（IPA 360/372、FRI 9 cases×Native/WASI、§7.3） |
| T06 | IPA / FRI Nim Bare Wasm final link（schemaVersion 2 local manifest、resolver 負例、link-only） | 完了（IPA 1,301,833 B / FRI 1,921,876 B、§7.3） |
| T07 | 共通 statement の Native / WASI ベンチマーク（IPA v2 / FRI rev2、10 records、p95 注記） | 完了（旧 v1 4 + 新 6 records、p95 follow-up 記録、§7.4） |
| T08 | 正規 task 統合 / 全体回帰 / 最終監査・Gate B/C/D 再判定 | 完了（T08a/b/c、Tier-1/Tier-2 全必須 gate PASS、§7.1/§7.5–§7.7） |

### 5. K2 / K3 の維持（変更なし）

K2（data-only 外部 VK import の再現拒否、任意の旧 VK bytes を受理しない compile-time
`ApprovedCircuit` + pinned digest 正規経路）および K3（外部 legacy BLS12-381 KZG は
**NOT ADOPTED / unsupported**、新規 KZG を実装しない）の判断は 2026-12-17 再監査でも
変更しない。BN254 への rollback は引き続き禁止する。

### 6. T10 performance follow-up outcome（2026-12-17 追補、履歴・最終 status は不変）

T07 で記録した FRI warm prove p95 5 s 参考値超過（非ブロッカー follow-up）に対し、
generic adapter の bounded single-call prove を実装・検証した。変更は
`Plonky3Backend[P].prove` が検証済み `info.maxProofLen`（<= 1 MiB）を一度だけ確保し
`providerProve` を 1 回だけ呼ぶことのみで、`OUTPUT_TOO_SHORT` 再試行・部分返却を廃止し、
status `OK` は `written != 0 && written <= capacity` を fail-closed 検証して論理長だけを返す。
C ABI / Rust prove / descriptor / source_digest / wire / security parameter / entropy /
blinding / pin / lock は変更せず、verify-only compile/link 契約と既存 AIR registry を維持する。

- 回帰: synthetic provider suite に 1 call / 初期 capacity / OUTPUT_TOO_SHORT 再試行なし /
  malformed written fail-closed / invalid metadata・input で provider call=0 の負例を追加し
  Native/WASI 各 17 cases PASS。application / WASI / Halo2KzgMigrationFri / proof interop の
  既存必須 gate はすべて PASS（evidence §8）。
- 再測定（同一 statement / toolchain / runs=20 / warmup=2、既存 10 records を byte-for-byte
  保持 + T10 6 records 追記）: FRI Native prove p50/p95 10,329.503/11,713.828 →
  **1,501.219/1,835.291 ms**、WASI 15,879.491/18,959.847 → **2,079.302/3,001.274 ms**。
  `warm_p95_over_5s_count=0`。性能比は同条件実測の参考値であり保証値ではない。
- メモリ開示: 初期出力 buffer は validated maxProofLen 1,048,576 B（上限 1 MiB、旧 4096 B
  からの grow を廃止）。~165 KiB proof fit 時の旧 256 KiB 比で最大 +786,432 B の一時
  allocation 増。実測でも RSS / sampled linear memory の増分を benchmark 文書・evidence §8 に
  明記し、隠さない。制約・blinding・security は弱めていない。
- 本追補は T10 のローカル結果のみを記録し、T11/T12 の状態、Gate 判定、既存履歴、
  `experimental / 未監査 / production-blocked` の最終 status を変更しない。
  （この段落は T10 時点の履歴。現行の T11/T12/Gate 判定は次節 §7 を優先する。）

### 7. T09–T12 outcome（2026-12-17 追補。候補 snapshot 検証の履歴。正式最終判定は §8）

詳細な実測・再現コマンド・artifact hash は
[evidence](../engineering/halo2-kzg-migration-evidence.md) §9（候補 snapshot 検証の履歴）・
§10（正式 committed clean checkout の最終判定）と branch rule を正本とする。本節は候補
snapshot 検証時点の記録を保持するものであり、当時の T12d pending / 未完了表記は §8 の
正式 committed clean checkout PASS（commit `c98b6cbe95fb03f001ca570d99e1407b01b89d22`）で
解消済みである。§6 の T10 時点記述および §4 の T01–T08 mapping は履歴として保持する。

- **T09（静的完了）**: FRI fixture 8 files を `tests/fixtures/halo2_kzg_migration/fri/{v1,v2}/`
  配下の拡張子付き `fixture.proof` / `.public` / `.descriptor` / `.descriptor.sha256` へ
  改名・追跡（commit `a0975c4`、current base `f842131a...`）。旧拡張子なし path は禁止、
  v1 の履歴 bytes/hash は不変、manifest/pin/wire も不変。GitHub 上の 8 blobs 照合は
  branch rule に履歴記録し、T12a preflight / T12 候補 snapshot で 9 tracked paths と
  bytes 不変を確認した（正式 committed clean checkout でも §8 / evidence §10 で同様に
  9 paths・bytes 不変を確認）。
- **T10（性能 follow-up 解決）**: generic `Plonky3Backend.prove` を検証済み
  `info.maxProofLen`（<= 1,048,576 B）の bounded 1 回確保 + `providerProve` 単発呼出しに
  変更し、`OUTPUT_TOO_SHORT` 再試行・部分返却を廃止した。provider suite は 9→17 cases
  （`.010`–`.017`）、inventory は 537→545 cases（69 modules）。FRI warm prove p50/p95 は
  Native 10,329.503/11,713.828 → **1,501.219/1,835.291 ms**、WASI
  15,879.491/18,959.847 → **2,079.302/3,001.274 ms**（参考値）、`warm_p95_over_5s_count=0`。
  初期 capacity 1,048,576 B・1 call/invocation・一時 allocation 増（最大 +786,432 B）を
  開示。benchmark 16 records は `f842131` + dirty 30-path worktree の実測であり clean
  commit の性能証明ではない（T12 候補 snapshot および §8 の正式 committed clean checkout
  検証では benchmark を再実行せず、correctness / closure gates を PASS）。JSONL は不変。
  §6 の旧 5 s 超過は T07 baseline 履歴。
- **T11（実装・検証完了、完全隔離は DEFERRED）**: `ci/lib/shared_archive_lock.sh` の
  再入可能・refcounted flock（key: `rustcrypto-ffi/dist/.shared-archive.lock`、mkdir
  fallback、timeout、stale PID recovery）と staging → validate → atomic publish /
  rollback / recovery を #121 各 gate に統合し、**#121 スコープの逐次実行契約 + atomic
  publish を採用**した。完全な immutable gate snapshot 隔離は common resolver/provider/
  example/dist path の再設計が必要なため **DEFERRED**（別の共通基盤 Issue 向け）。
  残リスク: global lock による並列性低下、未更新 script（archive_split / migration_priority
  等）は lock 対象外で無制御並列は unsafe、lock 無視 reader や swap 中 SIGKILL は次回
  publish の fail-closed で検出され得る。完全並列安全性は PASS と主張しない。
  `ci/test_shared_archive_concurrency.py` 10 tests、実 gate 並行実行（両 exit 0、lock 待機/
  取得、6 bundle 再監査）、関連回帰は PASS。lock file は 0-byte flock placeholder であり
  active/stale lock ではない（T12 候補 snapshot 全実行後および §8 の正式 clean checkout
  全実行後の両方で確認）。
- **T12a（preflight 実装・負例完了）**: `ci/halo2_kzg_migration_fri_fixture_preflight.py`
  を FRI gate の toolchain 検証後・lock/build 前に統合。manifest schema/allowlist/hash/pin/
  descriptor/symlink/secret/negative 検査、Git tracked mode と
  `--mode snapshot --tracked-inventory PATH` を提供し、`HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE` /
  `HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY` で指定する。unittest 44 tests OK、実 snapshot
  正例 `mode=snapshot tracking=inventory` PASS。`.gitignore` 不変。
- **T12 候補 snapshot 検証（履歴・PASS）**: base `f842131a4896d30fb245b27fb11009a17904e395` +
  reviewed 36 paths（modified 32 + new 4、candidate patch hash sha256
  `8818042ccfcce23e5df71623d4221689652bacf9a37b7063b1aaa55c1394a19b`）から `.git` なしの
  候補 snapshot を構築し、T12b/T12c の必須 gate・S3 report/closure・helper/local
  distribution 回帰を sequential に全て exit 0 で完走した。当時の IPA Bare final 1,301,945 B
  (`3501fd77...`)、FRI Bare final 1,922,114 B (`335b1e16...`、T10 dirty 記録の 1,921,876 B
  とは 238 B 差を実測として記録)、S3 verify_report / policy / audit_summary は全 PASS
  （Bare は link-only で未実行）。baseline 1,288 source files と fixture hash は不変、
  生成物 31,020 は許可領域のみ。明示 SKIP は `external-git-consumer`（公開 SHA/network
  未設定）と任意 preferred-profile KAT（`RUN_PROFILE_TESTS` 未設定）、明示非対応の
  `groth16-bn254` WASI producer は PASS に数えない。これらの値は候補 snapshot の歴史値で
  あり、正式値は §8 / evidence §10 を参照する。
  透明化（候補検証時点の履歴）: `ci/lib/prepared_bundle.py` が Git metadata を必須とするため、
  `.git` なし snapshot の初回 IPA gate が `unable to determine git source revision` で失敗した
  （source 失敗ではない）。候補検証では `/application/.git` metadata を一時コピーし
  `GIT_DIR`/`GIT_WORK_TREE` を snapshot へ向けて identity のみ取得した。preflight は
  Git metadata 不使用の snapshot inventory mode。正式 clean checkout は実 Git repository
  metadata で再検証し、§8 / evidence §10 で実施済みである（候補検証の workaround は正式証跡に
  流用していない）。
- **T12d 正式 provenance（候補時点の pending は履歴・§8 で解消済み）**:
  §7 執筆時点（候補 snapshot 検証）では AGENTS.md の `git add` / `git commit` 禁止により、
  clean commit 後の正式 clean checkout 検証は未実施であり、T12d / T12 parent を未チェック、
  #121 最終ローカル受入を未完了として扱っていた（いずれも候補時点の履歴）。その後、maintainer による clean commit
  `c98b6cbe95fb03f001ca570d99e1407b01b89d22` を対象に、§9.11 と同型の隔離 committed
  clean checkout（実 `.git`、full local clone、remote 削除、detached HEAD、tracked inventory
  9 paths、固定 toolchain、repo-local 生成物非流用、sequential gate / S3 / helper 回帰）を
  実行し、**§8 の正式 committed clean checkout PASS** を記録した。これにより T12a–T12d / T12 は
  すべて完了、T12d / T12 parent は `[x]`、#121 最終ローカル受入は完了、Gate A–D の最終
  ローカル完了も最新正式 source commit `c98b6cb` で確認済みである。外部監査・本番承認・公開
  release は引き続き未実施・PASS ではない。

### 8. T12d 正式 committed clean checkout 検証 outcome（2026-12-17、最終）

**最終判定: 正式 committed clean checkout PASS**（対象 commit
`c98b6cbe95fb03f001ca570d99e1407b01b89d22`）。T12a / T12b / T12c / T12d / T12 はすべて
完了し、T09（静的完了）+ T10 / T11 採用変更回帰 + T12 正式 clean checkout PASS が揃ったため
**#121 最終ローカル受入は完了**、**Gate A–D の最終ローカル完了**も最新正式 source commit
`c98b6cbe95fb03f001ca570d99e1407b01b89d22` で確認した。ローカル受入のみであり
**experimental / 未監査 / production-blocked** を維持する。外部監査・本番承認・公開 release・
GitHub Actions・macOS・Browser/JS/ICP は対象外で未実施・PASS ではない。§7 の候補 snapshot
検証と候補時点の pending 表記は歴史であり、本節が正式最終判定として上書き・解消する。
詳細・全 table・再現コマンド・ログ path は
[evidence §10](../engineering/halo2-kzg-migration-evidence.md) と branch rule 最終現行判定節を
正本とする。

- **正式 provenance / 環境:** clone `/tmp/opencode/t12-formal/repo` は実 Git の full local
  clone（`git clone --no-hardlinks --no-checkout`）、remote 削除、detached HEAD、実 `.git`
  を持ち、初期・最終 `git status --porcelain --untracked-files=all` は空。repo-local
  `target/dist/vendor/build` は初期に存在せず、`/application` の build artifact/worktree は
  入力にしていない（`GIT_DIR`/`GIT_WORK_TREE` workaround 不使用）。FRI tracked inventory は
  `/tmp/opencode/t12-formal/fri-tracked-inventory.txt` の **9 paths**、baseline は **1,288
  tracked files** で全 sha256 不変。固定 env は `WASI_SDK_PATH=/tmp/opencode/wasi-sdk`、
  `WASMER=/tmp/opencode/wasmer-extract/bin/wasmer`、`TMPDIR=/tmp/opencode/t12-formal/tmp`、
  `PATH` の wasmer extract prefix、`HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE=snapshot`、
  `HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY=/tmp/opencode/t12-formal/fri-tracked-inventory.txt`、
  `CARGO_TARGET_DIR` / reuse 系 / `GIT_DIR` / `GIT_WORK_TREE` 系は unset。toolchain は
  Rust/Cargo 1.99.1、Nim 2.2.12、Wasmer 7.6.0、WASI SDK 35.0+m / LLVM 23.1.6、Python 3.14.4。
  T11 契約に従い全 gate を sequential 実行し、全必須 gate exit 0。ログは
  `/tmp/opencode/t12-formal/logs/`（`*.log/.status/.duration`）、成果物は
  `/tmp/opencode/t12-formal/artifacts/`、provenance は
  `/tmp/opencode/t12-formal/provenance.json`（tmp のみ・未コミット）。
- **T12a:** preflight PASS（`mode=snapshot tracking=inventory`、files=8+manifest、v1
  historical / V2 current air10 rev1/2）、unittest **44 tests OK**。fixture 9 paths と
  `.gitignore`（sha256 `0b0e2bf357dc346bda8cd9a41ff5d9741924c07ba06e13711162a60ceca538d0`）は
  不変、拡張子なし FRI file 0 件。
- **T12b（すべて exit 0）:** `nimble testHalo2KzgMigration`（1086s）は Rust prover 20 /
  verify-only 14、legacy 117/1/12/3、Native/WASI consumer checks emit 356 / cross 354、
  verify-only archives roots 10 / prove_stubs 2、pinned 360 / fresh prover proofs 372
  Native/WASI、Bare Nim final **1,301,875 B** sha256
  `4c98dc1c828e11f538ab39a44b571ca2f8edc20ca8f43785edaae3a8688ab8d1`（imports 0 / exports 2 /
  required roots 9 / final prove stubs 0 / forbidden absent、**link-only・未実行**）、manifest
  negatives 20、supplemental Rust Bare probe 1,276,918 B sha256 `5f508deb...`。
  `nimble testHalo2KzgMigrationFri`（506s）は preflight PASS before build、prover Native/WASI
  11 各、interop 3×両方向、verify-only 9 各（determinism runs=2 identical、structured_events=9）、
  compile-negative PASS、closure feature/archive 3 targets（verify roots 12 / prover roots 13）/
  closure audit PASS、manifest negatives 39 / report negatives 15、Bare final **1,921,975 B**
  sha256 `c4a3bec24a1936df190f5c8bd68ed5241410ce9a6fb56fb41dbd00d9cbcda3ff`（imports 0 /
  exports 2 / required roots 10 / forbidden・getrandom・random_cb absent、**link-only・未実行**）。
  `nimble testProofInterop`（`--profile all`、1326s）は bls 4×両方向、zakura 12×両方向、
  plonky3-app 3×両方向、bulletproofs-r1cs 2×両方向、halo2-ipa 2×両方向、groth16-bn254 2
  native→wasi（wasi→native は明示 unsupported）、`implemented=6/6 directions=9`。FRI supplement
  `--profile halo2-kzg-migration-fri`（57s）は 3×両方向。Plonky3 application（896s）は PASS 20 /
  SKIP 1（`external-git-consumer` は `PLONKY3_EXTERNAL_GIT_SHA` 未設定の既存明示 SKIP、local
  fresh consumer は実行）、provider Native 17、app 26 / typed 13 / coexistence 3 / verify-only 2 /
  air smoke 3。WASI（200s）は app 26 / typed 13 / provider 17 / coexistence 3 / verify-only 2 /
  air_smoke 3、prepared identity strict PASS。
- **T12c S3（Bare は link-only・未実行）:** IPA は archive 17,450,842 B sha256
  `47de5a10eb7b9070c81fe3ba25fe16ea38465446e44f3629476830b0160800dd`、manifest 2,977 B sha256
  `38728d3fad19c7d72753fbe380096885d22f156afef2c2eb28d685d3cb27ee81`、wasm 1,301,875 B sha256
  `4c98dc1c...`、report 6,489 B sha256 `57cd883e...`、audit_summary 3,461 B sha256 `d5dab89a...`、
  `verify_report: OK symbols=9`、policy sha256
  `158e59f5b1997775e3995021ff89a05e3d4e7f2153ebfad81c4b3ccf68ccf69d`、imports 0 / exports
  `memory` + `nim_probe_halo2_kzg_migration_verifyonly`、required roots 9 present、final prove
  stubs / forbidden absent、defined_symbols_full 602 / nm lines 924 / undefined 0、
  `all_checks_pass=true`。FRI は app archive 3,901,316 B sha256 `7b5ade40...`、common archive
  11,724,928 B sha256 `9bf322b7...`、manifest 4,156 B sha256 `6c39dd82...`、wasm 1,921,975 B
  sha256 `c4a3bec2...`、report 6,869 B sha256 `cd5bc88e...`、audit_summary 3,921 B sha256
  `1cc14208...`、`verify_report: OK symbols=10`、policy sha256
  `e3aaea5ff60c947f3750039ce5b78070bd10ba735b377b572403cb2bea331c36`、imports 0 / exports
  `memory` + `nim_probe_halo2_kzg_migration_fri`、required roots 10 present、forbidden /
  getrandom absent、defined_symbols_full 531 / nm lines 847 / undefined 0、FRI bare audit PASS /
  `all_checks_pass=true`、`FRI_VERIFYONLY_FEATURE_CLOSURE PASS` / archive closure 3 targets /
  `FRI_VERIFYONLY_CLOSURE_AUDIT PASS`、manifest negatives 39 / report negatives 15。
- **T12c helper / local distribution（13 gates 全 exit 0）:** test_validate 10 tests OK、
  entrypoint audit modules 69 / cases 545 / entries 28、consolidation+cleanup 22 tests、prepared
  bundle contract 30 cases、shared archive concurrency 10 tests、ci/wasm 78 tests、fail-closed
  contract ALL PASS、archive split native standard 25 archives / 129 roots (BN254 なし)、
  release consumer 3 targets 25/129 isolated install `verification: true` legacy BN254 rejected、
  release staging 20 cases + real 3 targets、migration priority PASS（任意 preferred-profile KAT
  は明示 SKIP）、halo2 IPA codec robustness 14+11 passed、zakura entropy 3+3+3+3 passed + 6 targets
  nm ok。
- **source integrity / lock:** HEAD は `c98b6cbe95fb03f001ca570d99e1407b01b89d22` 不変、
  `git status --porcelain --untracked-files=all` 空、`git diff` / `git diff --cached` exit 0、
  baseline 1,288 tracked files 全 sha256 不変、FRI 9 paths 不変、`.gitignore` 不変、拡張子なし
  FRI file 0。ignored generated 31,020 は許可領域（`target/dist/vendor/build/nimcache/
  __pycache__/test_bn254`）のみ。logs に `/application/` パス参照 0。lock は 0-byte placeholder
  `rustcrypto-ffi/dist/.shared-archive.lock` のみで `.dir` / owner / PID stale なし、
  `flock_free=yes`。
- **明示 SKIP / 非対応 / 対象外:** `groth16-bn254` WASI producer は明示 unsupported、
  Plonky3 `external-git-consumer` SKIP 1（`PLONKY3_EXTERNAL_GIT_SHA` unset、local fresh
  consumer 実行）、migration priority 任意 KAT SKIP（`RUN_PROFILE_TESTS` unset）、Bare IPA/FRI
  は link-only 未実行。いずれも PASS に数えない。外部監査・本番承認・公開 release・GitHub
  Actions・macOS・Browser/JS/ICP は対象外で未実施・PASS ではない。
- **benchmark:** T10 performance records は引き続き `f842131` + dirty 30-path worktree の
  実測参考値であり clean commit の性能証明ではない。正式 T12 は benchmark を再実行せず、
  correctness / closure gates が正式 PASS した。JSONL 16 records は不変。

## Acceptance Gates（ローカル完了の定義）

> **履歴注記（superseded）:** 2026-12-16 時点の Gate A–D 完了記録は旧 revision
> （IPA v1 / FRI rev1）に対するものであり、2026-12-17 再監査で Gate B/C/D を再開した。
> 以下の Gate A–D は T01–T08 時点（evidence §7）のローカル判定として保持する。
> T09–T12 追補の最新 source に対する最終判定は直後の小節と evidence §10・§8 を優先する。

- **Gate A = design / legacy isolation（確立済み）:** K0 固定、K2 capability 差と非対応の
  明記、K3 証拠付き不採用、ADR-0130 / ガイド / evidence、legacy opt-in と標準 bundle 除外
  （25 archives / 129 roots、no BN254）の維持確認。
- **Gate B = local new profile / consumer / negative tests（2026-12-17 ローカル完了）:**
  K1 Pasta IPA 外部 circuit（single v1 / multi v2）と K4 Plonky3 AIR `(10,2)` rev2 例、
  独立 public inputs / pinned digest / constraint-level negative cases、historical v1/rev1
  拒否、旧 KZG と新 profile の相互拒否。T01–T04 / T08 の必須 gate 成功。
- **Gate C = Ubuntu Native / WASI + Bare link（2026-12-17 ローカル完了）:** コンテナ内
  Ubuntu x86_64 で Native / Wasmer WASI の共通機能テスト（IPA prover/verify-only、
  FRI prover/verify-only、両方向 fresh proof interop）と `wasm32-unknown-unknown` の
  Bare final link / static validation（link-only、実行しない。IPA 1,301,833 B /
  FRI 1,921,876 B）。T04–T08 の必須 gate 成功。
- **Gate D = local diff / security review & evidence（2026-12-17 ローカル完了）:**
  ローカル差分・安全性レビュー、再現コマンド・toolchain・ケース数・実測値・未実行/未達の
  明示を [evidence](../engineering/halo2-kzg-migration-evidence.md) §7（現行）と §6
  （履歴）に記録。T08 の Tier-1/Tier-2 回帰、lock/deps 不変、witness/PK 非コミット、
  制約・blinding・security 不変、未検証/ブロッカー 0 を確認。

上記 T01–T08 時点の Gate A–D のローカル完了は **本 Issue のローカル設計・検証の完了**
であり、独立監査・本番承認・公開 release・第三者検証・外部環境（GitHub Actions、macOS、
Browser/JS/Node/Web Crypto/ICP/mobile）の実行を意味しない。
`experimental / 未監査 / production-blocked` 表示を維持する。

### 最新 source（T09–T12）に対する Gate 最終判定（2026-12-17、正式 committed clean checkout `c98b6cb`）

- 基準: commit `c98b6cbe95fb03f001ca570d99e1407b01b89d22` の正式 committed clean checkout
  （実 `.git` を持つ full local clone、remote 削除、detached HEAD、FRI tracked inventory 9
  paths、baseline 1,288 tracked files 不変、固定 toolchain、sequential gate）。
- **Gate A（確立済み・維持・最終ローカル完了）**: legacy isolation / K0 / K2 / K3 不採用 /
  BN254 rollback 禁止は変更しない。
- **Gate B（最終ローカル完了）**: T10 single-call prove（provider 17 / inventory 69 modules
  545 cases）、T11 shared archive lock 回帰、T12b の IPA/FRI/Plonky3/interop、T12c の
  helper/local distribution 13 gates 回帰がすべて exit 0（§8 / evidence §10）。
- **Gate C（最終ローカル完了）**: Native/WASI 共通 suite・両方向 interop、S3
  verify_report / policy / closure audit（Bare は link-only で未実行。IPA Bare final
  1,301,875 B `4c98dc1c...` / FRI Bare final 1,921,975 B `c4a3bec2...`、S3 audit all PASS）が
  PASS（§8 / evidence §10）。
- **Gate D（最終ローカル完了）**: T12d で evidence §10 / 本 ADR §7–§8 / benchmark
  provenance note / guide / runbook / capability table / branch rule を同期し、正式 diff の
  スコープ・public-only fixture・lock/dependency/ABI/wire 不変・source/fixture hash 不変・
  clean status・lock 正常を監査した。正式 clean checkout PASS と最終 diff 監査が完了したため、
  **Gate A–D の最終ローカル受入を確定し、#121 最終ローカル受入完了を宣言する**。ローカル
  受入のみであり、外部監査・本番承認・公開 release は引き続き未実施・PASS ではない。
- **候補 snapshot 時点の判定（履歴・§7 / evidence §9）**: base `f842131` + reviewed 36
  paths（candidate patch hash `8818042c...`）の候補 snapshot では Gate B/C は条件付き PASS、
  Gate D は最終確定 pending だった。候補値（IPA Bare 1,301,945 B / FRI Bare 1,922,114 B 等）
  は歴史であり、正式値は §8 / evidence §10 を参照する。

## Consequences

- Halo2 KZG/BN254 SHPLONK は 0.4.0（#129）で **完全削除（REMOVED）** された。
  旧 legacy opt-in・C ABI・archive・fixture・依存 crate（`snark-verifier` /
  `halo2-axiom` 等）は現行 tree に存在せず、旧 proof / VK / params / SRS は受理されない。
  Pasta/Zakura IPA と Goldilocks/Plonky3 FRI の移行先・移行例は現行契約として維持される
  （experimental / 未監査 / production-blocked）。
- 旧 data-only VK import は新 profile で提供されない。外部 producer は回路コード・
  instance schema・descriptor / circuit digest を承認登録し、独立に trusted config と
  expected public inputs を供給する必要がある。
- BLS12-381 KZG は本 Issue では採用しない。KZG interop が将来不可欠と判明した場合は、
  新 ADR、未監査 fork の扱い、新しい SRS ceremony、監査、target 実測を別 Issue で
  要求する。BN254 への rollback は禁止する。
- Pasta IPA / Goldilocks FRI の移行例・ガイドは consumer の再実装を支援するが、
  資産・note・root・nullifier・台帳の移行や本番承認を行わない。
- ローカル検証のテスト件数・性能・digest 実値は evidence §10（2026-12-17 正式 committed
  clean checkout の最終判定）、§7–§9（T01–T12 の実装・候補 snapshot 履歴）、§6（2026-12-16
  の履歴）に記録する。実行していない検証（GitHub Actions、macOS arm64、Browser/JS/ICP、
  外部監査等）を PASS と扱わない。#121 最終ローカル受入は完了したが experimental / 未監査 /
  production-blocked を維持する。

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
