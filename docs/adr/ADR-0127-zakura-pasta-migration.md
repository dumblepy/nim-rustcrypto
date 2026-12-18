# ADR-0127: Halo2 IPA/BN254 から Zakura/Pasta IPA への移行（#122）

- Status: **Accepted（#122 のローカル Gate A–D scope。experimental / 未監査。production / 実資産用途は blocked）**。**0.4.0（#129）追補:** Halo2 IPA/BN254 は完全削除され、Zakura/Pasta IPA は正規移行先（HP-3）として現行契約に組み込まれた。旧 BN254 legacy opt-in / `full,bn254-legacy` / `-d:rustcryptoBn254Legacy` は削除済みで現行手順ではない。
- Date: 2026-12-16（更新: 2026-12-18）
- Related:
  - Branch rule
    `.agent/rules/branch/122-security-設計実装-halo2-ipabn254-を-zakura-pasta-ipa-に移行し外部回路nativewasi-性能wasm-build-を整備.mdc`
  - [ADR-0105](ADR-0105-zakura.md)（独立 Zakura namespace の初期設計）
  - [ADR-0114](ADR-0114-migration-priority.md)（BN254 廃止と P0–P3 の優先順位）
  - [ADR-0125](ADR-0125-p2-icp-verify-only-scope.md)（ICP verify-only の代表経路）
  - [ADR-0126](ADR-0126-nim-centered-test-platform.md)（Native / Wasmer WASI / Bare Wasm build）
  - [docs/zakura.md](../zakura.md)（公開 API・wire/profile）
  - [docs/engineering/zakura-capability-audit.md](../engineering/zakura-capability-audit.md)
  - [docs/engineering/zakura-security-review.md](../engineering/zakura-security-review.md)
  - [docs/engineering/zakura-migration-guide.md](../engineering/zakura-migration-guide.md)
  - [docs/engineering/zakura-evidence-122.md](../engineering/zakura-evidence-122.md)

## Context

[ADR-0114](ADR-0114-migration-priority.md) は BN254 を新規資産の安全性前提にせず、
P0 で BN254 legacy を標準構成から外し、P2 の Pasta / Zakura Halo2 IPA を Goldilocks /
Plonky3 FRI に次ぐ移行先候補として位置づけた。初版 0.4.0 の Stage C では BN254 Halo2 IPA
（`halo2-axiom` 0.5.3、BN254 G1/Fr、IPA-BGH19）を legacy opt-in として残したが、
**0.4.0 breaking cutover（#129、2026-12-18）で BN254 Halo2 IPA は完全削除された**
（archive / C ABI / module / feature / define / asset / fixture なし。旧 opt-in 手順は
歴史）。新しい資産・circuit・proof を BN254 へ移行することは禁止されている。

既存の Zakura namespace（[ADR-0105](ADR-0105-zakura.md)）は #105 で Vesta/IPA、
Pasta `Fp`、Poseidon `P128Pow5T3`、組み込み 11 回路、compile-time 外部回路
adapter、process-local handle、verify-only archive を実装した。一方で次の未整備・
未文書化項目が残っていた。

1. 旧 Halo2 IPA との capability parity の棚卸し（Z0）。
2. 公開 params artifact の strict load / pin と bounded cache の契約（Z1/Z2）。
3. VK identity digest の枠組みと、canonical VK/PK artifact が upstream に存在しない
   ことによる永続鍵の blocker の明文化。
4. 外部回路 descriptor / circuit digest の信頼境界、negative test、ローカル
   セキュリティレビュー（Z1/Z3/Z5）。
5. Native / WASI / Bare Wasm build の target matrix と性能証跡の整理（Z4/Z5）。
6. consumer 向け移行ガイド、FRI 代替経路、rollback policy、evidence report。

本 ADR は #122 の P2 共通 Plonkish/IPA 基盤の決定を記録する。実装完了・ローカル
検証完了は、独立監査・本番承認・公開 release を意味しない。

## Decision

### 1. 正規移行先は既存 Zakura namespace とし、新しい namespace を作らない

- Rust: `rustcrypto_ffi::zakura`（`rustcrypto-ffi/src/zakura/`）。
- C ABI prefix: `rustcrypto_zakura_*`。
- Nim: `rustcrypto/algorithm/zakura`（marker type `Zakura`、type-first API）、
  raw wrapper は `rustcrypto/algorithm/ffi/zakura`。
- Umbrella export: `-d:rustcryptoZakura`。
- Profile id: **1**（`PROFILE_VESTA_IPA`）、codec version: **1**。
- 暗号 profile: Vesta commitment / Pasta `Fp`（32B canonical big-endian）/
  upstream IPA / Blake2b transcript / `SingleVerifier`。trusted setup は不要で、
  `Params::new(k)` は決定的に再生成可能な公開値である。
- upstream pin は `zakura-halo2-proofs` / `zakura-halo2-gadgets` /
  `zakura-halo2-poseidon` の 4.0.0（詳細は [docs/zakura.md](../zakura.md) と
  [docs/engineering/zakura-dependencies.md](../engineering/zakura-dependencies.md)）。

BN254 の proof / root / nullifier / VK / PK / params を Pasta の値へ cast・reduce・
truncate・endian 反転・再解釈してはならない。旧 `RCH2IP*` wire と新 `RCZKUR*` wire
は相互変換しない。未知 profile や別 profile の値を既定 profile へ silent fallback
しない。旧 API の意味・wire は変更しない。

### 2. API / capability parity を明示し、非対応は fail closed にする

[docs/engineering/zakura-capability-audit.md](../engineering/zakura-capability-audit.md)
に、旧 Halo2 IPA/BN254 と Zakura の Rust / C ABI / Nim、params、prepared key、
pinned verify、外部回路、Poseidon、range/lookup、Merkle32、select、composite、
Native/WASI、verify-only、Bare Wasm/ICP 境界、相互運用の比較表を固定する。

- 組み込み回路は 11 個（id 1–11）をコンパイル時固定で提供する。circuit id・
  version・`k` 範囲・witness/instance schema は `zakura/profile.rs` を正本とする。
- 外部回路は upstream の実行時ロードを行わず、consumer crate が
  `external::ApprovedCircuit` と `external_circuit_ffi!` を compile-time に登録する。
  external circuit id は `0x1_0000` 以上とし、組み込み ID を shadow できない。
  raw `rustcrypto_zakura_prepare` は外部 ID を引き続き
  `UNSUPPORTED_PROFILE` (27) で拒否する。
- `circuitInfo` / instance codec / handle lifecycle / resource limits / verify-only を
  旧 profile と比較可能な形で維持する。旧 profile の Poseidon2 arity 0..=12 は
  Zakura の `P128Pow5T3` fixed arity 2（`ConstantLength<2>`）と同一 hash ではなく、
  自動対応付けを提供しない。
- verify-only build（`zakura-verify-only`）は PK を作らず、`prove` を
  `UNSUPPORTED_PROFILE` (27) で拒否し、capability bit から `ZAKURA_CAP_PROVE` を落とす。
- `ZAKURA_CAP_KEY_ARTIFACTS`（bit 4）は永続 VK/PK artifact 非対応を表し 0 のまま、
  公開 params artifact は別 capability bit **`ZAKURA_CAP_PARAMS_ARTIFACT = 1 << 5`** で
  表す。

### 3. 公開 params artifact の strict schema と pin（本ブランチ実装）

公開 params は trusted SRS ではなく、`k` から決定的に再生成できる公開値である。
runtime の cold 費用を下げるため、独立に承認・pin した公開 params artifact を
strict に検証してロードできるようにする。任意の点列や caller 自己申告の params を
受理してはならない。

wire schema（全整数 big-endian）:

```text
offset  size  field
0       8     magic "RCZKURPS" (8)
8       4     format_version u32 BE = 1
12      4     profile u32 BE = 1
16      4     derivation_revision u32 BE = 1
20      4     upstream_encoding_version u32 BE = 1
24      4     k u32 BE
28      4     body_len u32 BE
32      32    sha256(body)
64      body  upstream Params::write のバイト列
```

- `body_len` は `4 + (((1 << k) * 2) + 2) * 32` と完全一致しなければならない。
- strict load は magic / 各 version / profile / `k` 範囲 / `body_len` / body 長不一致・
  truncation・trailing bytes・noncanonical encoding・`sha256(body)` 不一致を
  すべて拒否する。失敗時は部分的な params を返さず、キャッシュにも挿入しない。
- pinned load は既存の `params_digest` と比較する。この digest は
  `SHA256("RCZKURPA" || k_be(4) || body)` であり、`body` が
  `upstream Params::write` と一致することを前提に、artifact の内容と `k` を
  bind する。
- C ABI は次を追加する。
  - `rustcrypto_zakura_params_artifact`
  - `rustcrypto_zakura_params_artifact_validate`
  - `rustcrypto_zakura_params_artifact_load`
- capability は `ZAKURA_CAP_PARAMS_ARTIFACT`（`1 << 5`）で公開する。
- params cache はエントリ数上限 **4** に加えて総バイト上限 **16 MiB** の
  byte-bounded LRU とする。eviction は公開・決定的再生成可能な params にのみ
  影響し、認可判断や鍵 identity を変えない。
- artifact は独立に信頼した manifest / 配布経路で pin し、`params_digest` または
  同等の承認済み digest と照合する。invalid artifact の load 失敗を、検証済み
  承認済み artifact として扱わない。artifact を使わない経路は従来どおり
  deterministic `Params::new(k)` を基盤とし、不正 artifact を silent に
  受け入れる fallback は作らない。
- Rust の実装 API は `zakura::registry::{params_artifact,
  validate_params_artifact, load_params_artifact, params_cache_stats}`、
  定数 `MAX_PARAMS_CACHE = 4` / `MAX_PARAMS_CACHE_BYTES = 16 * 1024 * 1024`。
  C ABI / Rust unit tests の実行結果は evidence report で未測定項目と区別する。

### 4. VK identity digest の framed domain と限界

現行 `vk_digest` は次の framed domain で導出する承認済み VK binding digest である。

```text
params_digest = SHA-256("RCZKURPA" || k_be(4) || Params::write(k))
vk_digest     = SHA-256("RCZKURVK" || header20 || params_digest
                        || Debug(vk.pinned()))
pk_digest     = SHA-256("RCZKURPK" || header20 || vk_digest)
```

`header20` は `(codec_version=1, profile=1, circuit_id, circuit_version, k)` の
20 byte big-endian ヘッダである。

- `Debug(vk.pinned())` は upstream の識別ビューであり、canonical な VK wire
  serialization ではない。upstream のバージョン・ビルド・Debug 実装変更で値が
  変わり得る。
- `pk_digest` は PK バイトの hash ではなく、header と VK digest から導く
  記述子 digest である。PK の同一性保証に使わない。
- 決定論的 keygen と固定 upstream/version/build/target の下では fresh process でも
  同一 digest が再現する。`ci/test_zakura_identity.sh` が process A の `emit` と
  process B の `verify` を分離して、vk/params digest 一致・pinned 検証・改ざん拒否を
  確認する。
- ただし Debug 表現依存のため **canonical VK wire serialization ではなく**、
  upstream バージョン/ビルド/ターゲット間の不変性や永続 VK/PK artifact の鍵 identity
  としては扱わない。consumer は独立配布した承認済み `vk_digest` とビルド provenance を
  pin し、compile-time 固定の回路型から deterministic keygen を再実行して照合する。
- バージョン/ターゲットを跨ぐ安定した承認済み VK/PK artifact が必要な場合は、
  upstream が安全な checked serialization と canonical key identity を提供したうえで
  独立監査された artifact codec を使わなければならない。
- upstream 4.0.0 は公開 VK/PK serialization を持たないため、canonical VK/PK
  artifact の生成・load・cross-process 配布と、それに基づく prepared VK/PK
  cache は **production-blocked** とする。非 upstream の Debug / メモリダンプ /
  bincode を鍵 artifact として発明しない。

### 5. handle と cache の lifecycle

- `prepare` は process-local `u64` handle（最大 64 個）を返し、wire artifact に
  しない。`release` は明示的な破棄であり、二重 release・release 後利用は
  `INVALID_PARAMETER` (15) で fail closed する。
- `PreparedKeys` は profile / `k` / `Arc<Params>` / VK /（prover build のみ）PK /
  digests を保持し、秘密 witness を保持しない。
- lookup は `Arc` snapshot を取り、暗号処理中に global mutex を保持しない。
- params cache は profile / `k` / derivation / digest をキーとし、count 4 +
  16 MiB の LRU とする。VK/PK の永続 cache は canonical VK/PK artifact が
  存在しないため提供しない。
- cache miss / eviction は検証結果や認可判断を変えない。

### 6. Target matrix と検証境界

| Target | prover / verify | 境界 |
|---|---|---|
| Native Linux x86_64（コンテナ内 Ubuntu） | 実行・正負検証 | S1。Nim 公開 API の共通 suite と Rust 内部テスト |
| `wasm32-wasip1` + Wasmer 7.6.0 | 実行・正負検証、Native↔WASI proof 交換 | S2。`wasi_snapshot_preview1` のみ。Browser/ICP 実行保証ではない |
| `wasm32-unknown-unknown` | **build/link/静的検証のみ（実行しない）** | S3。verify-only の prover symbol 不在と import/export closure を含む |
| Browser / JS / ICP / mobile runtime | 本 Issue の実行受入範囲外 | 下流 consumer の別責務。既存記録は historical / superseded |

- Native / WASI は同じ Nim suite・fixture・期待値を共有する（[ADR-0126](ADR-0126-nim-centered-test-platform.md)）。
- Bare Wasm と ICP 対応 verify-only build は link/closure の確認であり、実行 PASS
  や ICP host API の実行保証ではない。
- Native/WASI の性能は同一 statement / security target で cold/warm、p50/p95、
  proof/params/Wasm bytes、peak memory を測る。未測定値は保証せず、既存の
  2026-12-08 native 計測はノイズを含む履歴値として扱う。
- 外部監査・第三者 KAT・cross-impl differential は本 Issue のローカル Gate に
  含めず、残 blocker とする。

### 7. FRI 代替経路、rollback、production 非承認

- 長期の新規資産用途では EC-DLP 非依存の full-ZK FRI を優先する。[Plonky3](../plonky3.md)
  と Plonky3 application profile（[ADR-0101](ADR-0101-plonky3-application.md)、
  [ADR-0107](ADR-0107-plonky3-application-profile-r1-cutover.md)、
  [application spec](../engineering/plonky3-application-spec.md)）は別 profile・
  別ハッシュ・別 security assumptions であり、Zakura の drop-in 置換ではない。
- rollback policy: 新規発行・新規 asset・新規 circuit のために BN254 legacy へ
  rollback してはならない。BN254 legacy は履歴 proof の検証互換に限定し、
  0.4.x migration window の明示 opt-in 以外で有効化しない。問題発生時は新 profile
  の利用を停止するか前回 release へ pin し、BN254 を新規用途へ復帰させない。
- 本 ADR の Accepted は #122 のローカル実装・文書化 scope を指す。Zakura / Pasta
  IPA と wrapper は experimental / 未監査であり、本番・実資産用途の承認ではない。
  本番利用可能・監査済み・AI 耐性・耐量子安全性を主張しない。

## Alternatives considered

| 案 | 判定 | 理由 |
|---|---|---|
| 既存 BN254 Halo2 IPA の内部を Pasta/Zakura へ差し替える | 不採用 | 曲線・体・transcript・wire・鍵が非互換。旧 profile の意味と履歴互換を壊す |
| BN254 の proof/VK/root を新 profile へ変換する | 禁止 | 暗号学的意味を保存しない。silent migration / fallback になる |
| 新たに第三の ZKP namespace を作る | 不採用 | 既存 `Zakura` が正規移行先。二重実装を避ける |
| upstream の VK/PK Debug 表現を永続 artifact にする | 不採用 | 安定 wire ではなく canonical identity でもない。相互運用・監査不能 |
| VK/PK artifact ができるまで params も整備しない | 不採用 | 公開 params は trusted SRS ではなく content digest で独立に検証できる |
| 性能のため `k` 上限・range・制約・VK pin を緩和する | 不採用 | 安全性・制約を性能のために弱めない |
| BN254 proof/hash backend へ rollback する | 不採用（0.4.0 #129 で REMOVED。履歴参照は過去固定版 artifact の隔離使用のみ） | 新規資産を削除済み BN254 へ戻さない |

## Consequences

- consumer は `Zakura` marker type と `-d:rustcryptoZakura`、別途取得した
  `zakura` archive bundle へ移行し、旧 BN254 proof / 鍵 / wire を再利用しない。
- 公開 params artifact により cold 費用を下げられるが、artifact は独立 pin と
  strict validation が必須で、count 4 + 16 MiB cache の範囲で管理される。
- 承認済み VK binding は同一 pinned upstream/build/target で fresh process 間の
  digest 再現と pinned 検証を確認したが、canonical VK/PK artifact が無いため
  永続 VK/PK の配布・prepared VK/PK cache・バージョン跨ぎの cold-start 鍵 load は
  引き続き blocked である。verifier も deterministic keygen（または compile-time 回路 +
  固定 `k`）を実行する必要がある。
- verify-only の archive 閉包はローカル CI の policy / symbol 検査で確認するが、
  独立監査や外部 runtime の証明ではない。
- 0.4.0（#129）で旧 BN254 Halo2 IPA API / wire / archive は削除済みである。
  本 ADR の Zakura/Pasta 移行先・evidence は現行の正規移行経路として維持される
  （ただし experimental / 未監査 / production-blocked）。旧 BN254 wire / proof / VK /
  params は受理されず、再利用・変換・cast は禁止する。

## References

- [ADR-0105](ADR-0105-zakura.md) / [ADR-0114](ADR-0114-migration-priority.md) /
  [ADR-0125](ADR-0125-p2-icp-verify-only-scope.md) /
  [ADR-0126](ADR-0126-nim-centered-test-platform.md)
- [docs/zakura.md](../zakura.md) / [docs/halo2-ipa.md](../halo2-ipa.md)
- T01–T20 追補: [ADR-0128](ADR-0128-zakura-hardening-and-u128-conservation.md) /
  [ADR-0129](ADR-0129-zakura-highload-optin-profile.md)
- [docs/engineering/zakura-capability-audit.md](../engineering/zakura-capability-audit.md)
- [docs/engineering/zakura-security-review.md](../engineering/zakura-security-review.md)
- [docs/engineering/zakura-migration-guide.md](../engineering/zakura-migration-guide.md)
- [docs/engineering/zakura-evidence-122.md](../engineering/zakura-evidence-122.md)
- [docs/engineering/pasta-prf.md](../engineering/pasta-prf.md) /
  [docs/engineering/pasta-prf-composite.md](../engineering/pasta-prf-composite.md) /
  [docs/engineering/pasta-prf-target-runtime.md](../engineering/pasta-prf-target-runtime.md)
- [docs/plonky3.md](../plonky3.md) /
  [docs/engineering/plonky3-application-spec.md](../engineering/plonky3-application-spec.md)
