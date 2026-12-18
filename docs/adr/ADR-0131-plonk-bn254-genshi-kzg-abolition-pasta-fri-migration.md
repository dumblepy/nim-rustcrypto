# ADR-0131: PLONK/BN254（genshi KZG / RCPLK1）の新規用途廃止と Pasta IPA / Goldilocks FRI 移行（#120）

- Status: **Accepted（2026-12-18 再監査 T09–T14 完了・ローカル最終受入 PASS: FRI interop 9×両方向、verify-only Native/WASI 9 cases、Bare final link 2,492,749 B link-only、Native/WASI benchmark v2 12 records/validator PASS、正規 gate・既存 regression PASS。ローカル受入のみで experimental / 未監査 / production-blocked。外部監査・本番承認・公開 release・Browser/JS/ICP/macOS/GitHub Actions は対象外で未実施・PASS ではない）**。**0.4.0（#129、2026-12-18）追補:** PLONK/BN254（genshi KZG / `RCPLK1`）は完全削除された（module / archive `plonk_bn254` / C ABI / feature `bn254-legacy` / define `rustcryptoBn254Legacy` / asset / fixture / `genshi-*` 依存なし）。本文中の legacy opt-in 維持・旧 fixture 不変維持・Stage D 未完了の記述は歴史であり、現行では削除済み。移行例と正規 API は維持される。
- Date: 2026-12-17（更新: 2026-12-18）
- Related:
  - Branch rule
    `.agent/rules/branch/120-security-設計実装-plonkbn254-genshi-kzg-の廃止と-plonkish-ipafri-への移行.mdc`
  - [ADR-0114](ADR-0114-migration-priority.md)（BN254 廃止と P0–P3 の優先順位）
  - [ADR-0126](ADR-0126-nim-centered-test-platform.md)（Native / Wasmer WASI / Bare Wasm build）
  - [ADR-0127](ADR-0127-zakura-pasta-migration.md) / [ADR-0105](ADR-0105-zakura.md)（Zakura/Pasta namespace）
  - [ADR-0091](ADR-0091-plonky3.md) / [ADR-0108](ADR-0108-plonky3-air-framework-boundary.md) /
    [ADR-0109](ADR-0109-plonky3-air-framework-ownership.md)（Plonky3 / AIR framework）
  - [ADR-0130](ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md)（Halo2 KZG 廃止の先行判断）
  - [docs/plonk-bn254.md](../plonk-bn254.md)（legacy v1 profile の仕様）
  - [移行ガイド](../engineering/plonk-bn254-migration-guide.md)
  - [移行 evidence](../engineering/plonk-bn254-migration-evidence.md)
  - [docs/zakura.md](../zakura.md) / [docs/plonky3.md](../plonky3.md)
  - [Plonky3 application AIR profile 仕様](../engineering/plonky3-application-spec.md)

## Context

[ADR-0114](ADR-0114-migration-priority.md) は BN254 を新規資産の安全性前提にせず、P0 で
BN254 legacy を標準構成から外し、P1 の Goldilocks / Plonky3 FRI と P2 の Pasta / Zakura IPA
を移行先候補として位置づけた。初版 0.4.0 の Stage C では fixed PLONKish/KZG/BN254
verifier（`genshi-core` / `genshi-math` 0.3.0、KZG universal SRS、Keccak transcript、
`RCPLK1` v1）を legacy opt-in として残したが、**0.4.0 breaking cutover（#129、
2026-12-18）で完全削除された**（module / archive / C ABI / feature / define / asset /
fixture / `genshi-*` 依存なし。旧 opt-in / legacy 維持の記述は歴史）。

一方で、旧 PLONK/BN254 profile には未整理・未文書化の項目が残っていた。

1. **P0:** legacy v1 profile（VK / proof / public inputs / fixture）の固定、legacy opt-in
   契約、標準 build からの genshi / KZG / plonk symbol 不在の確認、旧 fixture の不変維持。
2. **P1:** 旧 PLONK statement（addition、mul-add、u128 range / 2-in/2-out value
   conservation、copy constraint）を Pasta / Zakura IPA の compile-time
   `ApprovedCircuit` と Goldilocks / Plonky3 external AIR に再記述する移行例。
3. **P2:** KZG / SRS / gnark 相互運用を維持する必要があるかの評価と、BLS12-381 KZG
   backend を追加する条件の明示。
4. **P1–P2 security:** 旧 proof / VK / public inputs の非相互運用・混用拒否、非 canonical
   encoding、trailing bytes、selector/copy/gate/public 順序、range bit / overflow tamper の
   constraint-level 負例、Native / WASI / Bare の検証計画と evidence。

旧 PLONK/BN254 verifier は proof 検証の履歴互換を維持するが、BN254 security warning と
[ADR-0114](ADR-0114-migration-priority.md) の方針により新規資産・新規 circuit・新規 proof の
移行先ではない。旧 proof / VK / SRS / params / public inputs の cast・reduce・truncate・
再解釈、silent fallback、旧 proof による新規認可は禁止される。旧 proof の再帰ラップで
安全性は回復しない。

## Decision

### P0. Legacy PLONK/BN254 profile を固定し、明示 legacy opt-in の履歴互換に限定する

現行 legacy v1 profile は次のとおり固定する（詳細は
[docs/plonk-bn254.md](../plonk-bn254.md) と
[evidence](../engineering/plonk-bn254-migration-evidence.md)）。

| 種別 | 固定仕様（新 profile へ転用しない） |
|---|---|
| Implementation | `genshi-core` / `genshi-math` 0.3.0、固定 4-wire PLONKish / KZG / BN254、verifier-only |
| Curve / field | BN254 `Fr` / `Fq` |
| PCS / transcript | KZG universal SRS / genshi Keccak-based transcript（`b"genshi_plonk"`） |
| VK | **1148 bytes**: magic `RCPLK1\0\0`（8 B）+ SRS G2 `[1]_2`（128 B）+ SRS G2 `[tau]_2`（128 B）+ `vk_len` u32 BE（4 B、必ず 880）+ genshi vk blob 880 B |
| proof | `1028 + 64 * num_t_comms` bytes。`num_t_comms` は offset 320 の u32 LE、上限 1024、trailing bytes 拒否 |
| public inputs | canonical 32-byte big-endian BN254 `Fr` の配列。最大 4096 個、個数は VK の `num_public_inputs` と一致必須 |
| fixture | `tests/fixtures/plonk_bn254_v1.hex`。小規模 addition circuit `a=3, b=5, public c=8`、genshi の insecure test SRS、verifier-only |

- `PlonkBn254` / `rustcrypto-ffi/src/plonk_bn254.rs` / Nim wrapper の既存 API / wire の意味は
  変更しない。旧 fixture `tests/fixtures/plonk_bn254_v1.hex` は legacy regression 用に
  不変で維持する。
- **歴史（superseded by #129）:** 初版 0.4.0 Stage C では `plonk_bn254` を明示 legacy
  opt-in として維持した。現行 0.4.0 breaking cutover では `plonk_bn254` archive、
  module、C ABI、fixture、`genshi-*` 依存、feature `bn254-legacy`、define
  `rustcryptoBn254Legacy`、旧 asset / fetch task をすべて削除した。旧 opt-in 経路は
  存在せず、旧 module import は removed 診断、旧 define は compile-time error、旧 C ABI
  root の link は失敗する。
- 新規の推奨 default build に genshi / KZG / plonk 関連 symbol が含まれないことは
  dependency closure・archive manifest / symbol ownership・最終 link / closure gate で
  確認する。実行結果は [Stage D evidence](../engineering/bn254-stage-d-evidence.md) を
  参照する。旧 `ci/test_plonk_bn254_legacy.sh` 等の legacy 回帰記録は歴史である。
- 旧 proof / VK / SRS / public inputs は現行 tree で受理されず、再利用・変換・cast・
  再解釈できない。旧 proof 検証成功を新規発行・支出認可・残高・root / nullifier の
  根拠にしない。BN254 への rollback も禁止する。

### P1. Pasta / Zakura IPA 移行例（consumer-owned ApprovedCircuit）

`examples/plonk-bn254-migration` に、旧 PLONK statement を Pasta `Fp` / Vesta IPA 上の
consumer-owned 外部 circuit として再記述する移行例を置く。標準 bundle や library 固定
registry の一部ではなく、新たな `PlonkX` marker や genshi clone、別 PLONK namespace を
作らない。回路は compile-time の `ApprovedCircuit` / `ExternalCircuitProfile` として登録し、
runtime の動的 circuit / 任意 VK bytes ロードを行わない。

| circuit | id / version | 名前 | witness | public instance column | 制約と fixture |
|---|---|---|---|---|---|
| `AddCircuit` | `0x2_2001` / 1 | `plonk-bn254-add-ipa-migration` | private canonical `Fp` `a, b`（64 B、big-endian） | `[1]` = `[c]`、`c = a + b` | copy constraint で `a` を第 2 gate でも再利用。正例 fixture `a=3, b=5, c=8`（旧 legacy addition と同じ公開値の statement を Pasta `Fp` 上で再記述。旧 bytes は再利用しない） |
| `MulAddCircuit` | `0x2_2002` / 1 | `plonk-bn254-muladd-ipa-migration` | private canonical `Fp` `a, b`（64 B、big-endian） | `[1]` = `[c]`、`c = a*b + a` | copy constraint で `a` を第 2 gate でも再利用。正例 fixture `a=3, b=5, c=18` |
| `ConservationU128Circuit` | `0x2_2003` / 1 | `plonk-bn254-u128-conservation-ipa-migration` | little-endian u128 4 値 `in0, in1, out0, out1`（64 B） | `[2]` = `[total_in, total_output]` | 8×16-bit limb 分解と boolean bit 再構成による range check、checked addition の boolean carry chain、先頭 / 最終 carry の zero 拘束（overflow 拒否）、`total_in == total_output` の conservation。正例 `7+11 = 5+13 -> [18,18]`、invalid 1 増額 `[18,19]` 拒否、`max+max` overflow 拒否 |

- 新 circuit ID は既存 registry と衝突せず `>= 0x10000` を満たす。旧 VK / proof / instances
  の selector / permutation commitment から回路を逆算せず、原 source statement / gate /
  public schema を上記と移行ガイドに固定する。
- `vk_digest` / `params_digest` は proof の自己申告ではなく、fixture manifest / consumer
  pin / trusted config で独立に固定する。`from_witness` は非 canonical field、trailing
  bytes、長さ不一致、unknown profile を拒否する。
- lifecycle は compile-time profile の `prepare -> prove -> verifyPinned`。verify-only
  profile は prover roots を含まず、`prove` を capability 不在として拒否する。
- 旧 `RCPLK1` VK / proof / public inputs は新 profile で構造的に拒否する。新 proof /
  VK / instances を旧 legacy verifier に渡しても拒否される。cast / reduce / reinterpret /
  silent fallback / 旧 proof による新規認可を禁止する。

### P1. Goldilocks / Plonky3 external AIR 移行例

`examples/plonky3-external-air/src/plonk_bn254_migration.rs` に、同じ statement 群を
Goldilocks / Hiding FRI application profile 上の consumer-owned AIR として再記述する移行例を
置く。core library の固定 AIR registry や標準 bundle へ追加しない。既存の
[Plonky3 application AIR profile 仕様](../engineering/plonky3-application-spec.md) と
[Groth16/R1CS → Plonky3 migration guide](../engineering/groth16-to-plonky3-migration.md) の
境界（field 直接読替禁止、limb/carry/boolean、public の外部供給、descriptor pin）に従う。

| AIR | id / revision | 名前 | public | witness / 制約 | fixture |
|---|---|---|---|---|---|
| `PlonkBn254Add` | `(11, 1)` | — | Field `c` | witness Field `a, b`（16 B LE Goldilocks）。`c = a + b` gate + copy-equality による `a` の再利用 gate | `a=3, b=5, c=8` |
| `PlonkBn254MulAdd` | `(12, 1)` | — | Field `c` | witness Field `a, b`。`m = a*b` gate、copy した `a` と `m` を第 2 gate `c = m + a` で再利用 | `a=3, b=5, c=18` |
| `PlonkBn254U128` | `(13, 1)` | — | 2 個の U128 field `total_in, total_output`（16 Goldilocks fields） | witness 4 個の U128 `in0, in1, out0, out1`（64 B）。8×16-bit range decomposition / recomposition、checked addition の boolean carry chain、`total_in == total_output` | `[18, 18]` |

- AIR id / revision と descriptor の source / layout / dependency digest を consumer 側で
  pin し、verifier caller が proof 外部で独立に構築した expected public values を渡す。
  proof 内の自己申告 digest / public 値を承認根拠にしない。
- Hiding FRI の本番 gate（full-ZK、soundness、第三者 KAT、独立監査）は別途の experimental
  gate であり、本移行例の proof / key / descriptor を Pasta / Zakura や legacy PLONK
  と共有しない。旧 `RCPLK1` proof / VK bytes は新 AIR codec で拒否する。
- 既存 #121 FRI v1/v2 fixture の descriptor pin を不変に保つため、`build.rs` の既存共有
  `SOURCE_DIGEST` は互換値に固定し、#120 の新 AIR は current source digest を別途使用する
  （既存 fixture の bytes/hash は変更しない）。
- 性能・テスト件数・descriptor digest 実値などの実測は evidence と branch rule に記録し、
  推測値や未実行結果を PASS と表示しない。

### P2. External legacy BLS12-381 KZG は **NOT ADOPTED / unsupported**（本 Issue では実装しない）

リポジトリ内の既存 consumer / example / gate を確認した結果、KZG / SRS / gnark 相互運用を
必須とする consumer evidence は存在しない。したがって条件付き要件に従い、本 Issue では
BLS12-381 KZG backend / PoC / 新 SRS / 新 archive / 新曲線 crate を実装しない。

- genshi の BN254 / KZG 実装は BN254 の field / group / pairing / KZG types・transcript・
  serialization に結合しており、curve だけを BLS12-381 に単純 swap できない。固定
  4-wire PLONKish の selector / permutation commitment / domain generator / SRS も
  そのまま流用できない。
- BLS12-381 は pairing ベースの従来型候補であり、耐量子 / AI-safe の保証ではない。
- 将来 KZG / PLONK 相互運用が不可欠と evidence で判断された場合のみ、別 ADR の adoption
  gate として、(1) upstream generic backend / license / MSRV / Rust native・WASM 互換の
  レビュー、(2) 新 trusted SRS ceremony と provenance / params digest、(3) codec と
  外部 producer の相互運用仕様、(4) subgroup / identity / transcript / serialization の
  監査、(5) Native / WASI 実行と Bare Wasm final link の実証、(6) 独立監査・本番承認を
  要求する。条件未達なら新 KZG profile を追加しない。
- 旧 `RCPLK1` の SRS / VK / proof を新 backend で解釈・再利用してはならない。新 profile に
  問題が生じても BN254 へ rollback しない。

### 検証計画・Gate A–D（ローカル完了の定義）

本 Issue のローカル完了は次の Gate A–D を満たすこととする。2026-12-17 の一次検証は
[evidence](..&#47;engineering/plonk-bn254-migration-evidence.md) §6 の履歴とし、2026-12-18
再監査で T06–T08 を再 OPEN したうえで T09–T14 を実装・検証し、最終ローカル判定を
§「2026-12-18 再監査」および evidence §7–§10 に記録した。

- **Gate A = design / legacy isolation:** P0 legacy v1 profile の固定、standard build の
  genshi / KZG / plonk symbol 不在、legacy opt-in 回帰、旧 fixture 不変、Nim define
  fail-closed、本 ADR / guide / evidence。
- **Gate B = local new profile / consumer / negative tests:** Pasta IPA circuits
  `0x2_2001`–`0x2_2003` と Plonky3 AIR `(11,1)`–`(13,1)` の正負、constraint-level 負例、
  独立 pinned digest / expected public inputs、旧 `RCPLK1` と新 profile の相互拒否。
  必須負例（実行済み）: wrong selector / copy / gate / public input order、非 canonical
  field、trailing bytes / oversize / wrong length、range bit tamper / 非 boolean /
  recomposition 不一致、overflow / conservation 不一致、旧 proof + VK の拒否。
- **Gate C = Ubuntu Native / WASI + Bare link:** 開発コンテナ内 Native（Ubuntu x86_64）と
  same Nim suite の wasm32-wasip1 / Wasmer 実行（対応 profile）、fresh consumer、
  `wasm32-unknown-unknown` の Bare final link と verify-only symbol closure（link-only、
  実行しない）。
- **Gate D = local diff / security review & evidence:** ローカル差分・安全性レビュー、
  再現コマンド、toolchain、対象 target / profile、ケース数、実測サイズ / 性能、残制限、
  未実行・非対応の明示。

**範囲外・非主張:** Browser / JS / Node / Web Crypto / ICP / mobile runtime / macOS 実機 /
GitHub Actions 実行 / 外部監査 / 本番承認 / 公開 release は本 Issue の完了条件に含めず、
未実施を PASS や安全証明として扱わない。本移行例と新 profile は **experimental / 未監査 /
production-blocked** を維持し、旧 BN254 の資産承認へ rollback しない。

## 2026-12-18 再監査・最終ローカル完了（T09–T14、Gate C/D 最終再判定）

2026-12-18 追補（branch rule 2026-12-18 節）を正規仕様として T09–T14 を実装・検証し、
T06–T08 を再判定した。詳細・全コマンド・実測値・requirement mapping は
[evidence](../engineering/plonk-bn254-migration-evidence.md) §7–§10 と branch rule を正本とする。

- **T09 PASS:** FRI AIR `(11,1)`/`(12,1)`/`(13,1)` の Native↔WASI fresh proof exchange。
  `tests/interop/plonk_bn254_migration_fri_interop.nim` と `ci/test_proof_interop.sh
  --profile plonk-bn254-migration-fri`: 両方向 9 cases、fresh 3 proofs/AIR/direction、
  public-only metadata/hash、wrong public/profile/revision/AIR/descriptor/tamper/
  truncation/trailing/oversize、旧 RCPLK1/IPA 混用拒否。`PASS ... cases=9
  native->wasi=9 wasi->native=9 fresh_proofs_per_direction=3`。
- **T10 PASS:** `tests/fixtures/plonk_bn254_migration/fri/` public-only fixtures
  （manifest sha256 `4de8ccbf...`、descriptor pins add `ad5dcba0...` / mul_add `7fff79ca...`
  / u128 `cd3a0658...`）、typed pin API、verify-only suite 9 cases を Native/WASI/Wasmer で
  実行、structured validator PASS、2 回反復一致、prove compile-negative、closure audit PASS。
- **T11 PASS:** FRI verify-only Bare Nim final link（link-only、未実行）。wasm 2,492,749 B
  sha256 `7f808d791aeca66955a9dee86bfa58340002b065032eef7c451eb46a446fcebf`、imports 0、
  exports `memory` + `nim_probe_plonk_bn254_migration_fri`、required roots 10、
  prover/secret RNG/genshi/KZG/undefined_weak 不在、共有 resolver 39 + report 15 +
  #120 専用 32 negative cases PASS。
- **T12/T13 PASS:** `docs/engineering/plonk-bn254-migration-benchmark-v2.jsonl` に
  backend 2 × target 2 × statement 3 = 12 records（IPA 6 + FRI 6、sha256
  `2a6ee645...`）、旧 v1 は不変。cold/warm/invalid >=20、全 proof 検証、validator
  `--complete-12` PASS。IPA は Rust example 公開 API layer、FRI は Nim typed API layer で
  あり直接同等比較しない。cold は定義済み fresh-handle/fresh-inspect cold、RSS scope/
  measurement limitation は JSONL/evidence に明記。warm p95 は全組 5 秒参考値以下。
- **T14 PASS（ローカル）:** `bash ci/test_plonk_bn254_migration.sh`（legacy 含む）exit 0、
  `nimble test -y` / `nimble testWasi` / `nimble buildWasm` exit 0、`ci/test_halo2_kzg_migration_fri.sh`
  と legacy regression exit 0、`ci/test_zakura_consumer.sh` / `ci/test_zakura_verifyonly.sh`
  exit 0、inventory 72 modules / 567 cases / 31 entries audit PASS、Python/bash/diff check PASS。
  docs（本 ADR / evidence / guide / test-migration / README / docs index / release-artifacts /
  zkp-dependencies）を同期。T06–T08 と上位 P2 を充足として再判定し、Gate C/D を最終
  ローカル完了とする。

**最終制限:** 本完了は Docker コンテナ内 Ubuntu x86_64 のローカル検証・ローカル evidence に
限定する。GitHub Actions、PR/merge、macOS 実機、Browser/JS/Node/Web Crypto/ICP/mobile runtime、
外部実環境 consumer、外部監査、本番承認、公開 release/tag/asset upload は対象外・未実施・
PASS ではない。Bare Wasm は link/static validation のみで実行しない。新 BLS12-381 KZG は
NOT ADOPTED / unsupported、BN254 rollback は禁止、**experimental / 未監査 /
production-blocked** を維持する。
