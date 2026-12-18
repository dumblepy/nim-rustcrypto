# Zakura / Pasta IPA capability audit（#122 Z0）

> **0.4.0 breaking cutover（#129、2026-12-18）追記:** 比較対象の旧 Halo2 IPA/BN254 は
> **完全削除（REMOVED）** された（`halo2_ipa` archive / `rustcrypto_halo2_ipa_bn254_*` /
> `Halo2IpaBn254` / 旧 feature `bn254-legacy` / define `rustcryptoBn254Legacy` / 旧
> asset なし）。本表の旧 Halo2 列は移行元の **Historical baseline** であり現行 API では
> ない。Zakura / Pasta IPA は現行の正規移行先（HP-3、experimental / 未監査 /
> production-blocked、古典的仮定依存で PQ-safe ではない）。旧 Halo2 の legacy delta
> 件数・旧 wire / proof / VK / params は再利用・変換できない。


- 対象: #122 の Z0。旧 Halo2 IPA/BN254（deprecated legacy opt-in）と
  Zakura/Pasta IPA（profile id 1 / codec 1）の capability parity 棚卸し。
- 基準日: 2026-12-16
- 結論: **Zakura は experimental / 未監査であり、本番・実資産用途は未承認。**
  この表は「旧 profile と同等の API 契約を確認する」ものであり、安全性・
  第三者監査・性能・cross-impl 互換の保証ではない。
- **履歴と現行:** §1–§6 は Z0 / T01–T12 時点の監査・追補記録を基準 revision の履歴として
  保持する。T13–T20 の現行 capability 件数・仕様・制限は §7（2026-12-16）を参照する。

## 1. 監査対象と証跡

| 区分 | 旧 Halo2 IPA/BN254（deprecated opt-in） | Zakura / Pasta |
|---|---|---|
| Rust core | `rustcrypto-ffi/src/halo2_ipa.rs`, `halo2_ipa_params.rs`, `halo2_ipa_registry.rs`, `poseidon2_halo2.rs`, `poseidon2_chip.rs`, `poseidon2_gadget.rs`, `halo2_range_lookup.rs` | `rustcrypto-ffi/src/zakura/{mod,profile,codec,circuits,gadget_circuits,external,registry,ffi}.rs` |
| C ABI | `rustcrypto_halo2_ipa_bn254_*`、外部 adapter macro 生成 | `rustcrypto_zakura_*`、`external_circuit_ffi!` 生成 |
| Nim | `src/rustcrypto/algorithm/halo2_ipa.nim`, `ffi/halo2_ipa.nim` | `src/rustcrypto/algorithm/zakura.nim`, `ffi/zakura.nim` |
| 公開ドキュメント | `docs/halo2-ipa.md`, `docs/zakura.md` | `docs/zakura.md`, `docs/zakura.h`, ADR-0105 / ADR-0127 |
| テスト / CI | `tests/algorithm/test_halo2_ipa*.nim`, `tests/interop/halo2_ipa_interop.nim`, `ci/test_halo2_ipa_*`, `ci/halo2_ipa_params_artifacts.sh` | `tests/algorithm/test_zakura.nim`, `tests/wasi/zakura_suite.nim`, `tests/interop/zakura_interop.nim`, `ci/test_zakura*.sh`, `examples/zakura-external-circuit/` |
| profile / wire | BN254 G1/Fr、`RCH2IPVK` / `RCH2IPPK` / `RCH2IPPF` / `RCH2IPIN` | Vesta / Pasta `Fp`、`RCZKURPF` / `RCZKURIN` / `RCZKURPA` / `RCZKURVK` / `RCZKURPK`、params artifact `RCZKURPS` |
| 状態 | deprecated legacy opt-in（#115 Stage C。標準 bundle に含まない） | experimental opt-in（`zakura` / `-d:rustcryptoZakura`、標準 bundle に含まない） |

旧 Halo2 IPA の直接 import は `-d:rustcryptoBn254Legacy` + 別 asset
（旧 legacy opt-in asset（0.4.0 で REMOVED））
がないと compile / link で fail closed する。Zakura は
`nimble fetchRustFfiZakura` と `-d:rustcryptoZakura` が必要で、標準 bundle
では fail closed する。どちらも silent fallback しない。

## 2. Capability parity 表

凡例: **同等** = 同じ契約概念を Zakura に実装（暗号方式・wire は非互換）。
**一部** = 一部のみ実装、または consumer 側責務。**非対応** = 提供しない。
**blocked** = upstream / 監査 / 外部依存により未完了。

| Capability | 旧 Halo2 IPA/BN254 | Zakura / Pasta IPA | 非対応理由 / 代替 / production blocker | 根拠ファイル |
|---|---|---|---|---|
| Rust / C ABI / Nim 公開面 | marker `Halo2IpaBn254`、`rustcrypto_halo2_ipa_bn254_*`、Nim type-first + raw FFI | marker `Zakura`、`rustcrypto_zakura_*`、Nim type-first + raw FFI | 両者とも FFI 入口は `catch_unwind`、caller-owned buffer、既存 status code。profile/wire は非互換 | `docs/halo2-ipa.md`, `docs/zakura.md`, `docs/zakura.h`, `src/rustcrypto/algorithm/{halo2_ipa,zakura}.nim` |
| prepare / prove / verify | Rust/C ABI/Nim で提供。`prepare` は VK/PK envelope を返し、`prove` は PK+witness+instances、`verify` は caller VK を信頼 | Rust/C ABI/Nim で提供。`prepare` は process-local handle、`prove` は handle+witness+instances、`verify` は handle の VK を信頼 | Zakura は鍵を永続 envelope にせず bounded handle 化。verify は unpinned 低レベル関数 | `rustcrypto-ffi/src/zakura/{registry,ffi}.rs`, `docs/zakura.md` |
| 公開 params artifact strict load / pin | `RCH2PAR1`（magic/profile/derivation/codec/k/kind/flags/payload_len/payload/sha256）、feature `halo2-ipa-params-artifact*`。通常は `ParamsIPA::new(k)` へ fallback、`...-required` は strict fail closed。C ABI/Nim は caller から artifact を受け取らず埋め込み feature | `RCZKURPS`（magic/format_version/profile/derivation_revision/upstream_encoding_version/k/body_len/sha256(body)/body）。strict load が不一致・切捨て・末尾余剰・非canonical を拒否。pinned load は `params_digest = SHA256("RCZKURPA" || k_be || body)` と照合。C ABI `rustcrypto_zakura_params_artifact` / `_validate` / `_load`。capability bit `1<<5` | 両者とも params は trusted SRS ではなく決定的公開値。Zakura は任意点列・非canonical encoding を受理しない。Rust/C ABI 実装（`params_artifact` / `validate_params_artifact` / `load_params_artifact`、`ZAKURA_CAP_PARAMS_ARTIFACT`）と Rust unit tests が存在。実行結果は evidence の未測定表示に従う | `rustcrypto-ffi/src/zakura/{codec,ffi,registry}.rs`, `docs/adr/ADR-0127-zakura-pasta-migration.md` |
| params cache | thread-local bounded LRU 最大 4 エントリ / 64 MiB。hit は `Rc` clone。strict mode は承認済み artifact のみキャッシュ | process-global bounded cache、`MAX_PARAMS_CACHE = 4` + `MAX_PARAMS_CACHE_BYTES = 16 MiB` の byte-bounded LRU。hit は `Arc` clone。`ParamsCacheStats` を公開。eviction は公開・再生成可能 params のみ。count/byte cap の LRU unit tests あり | 上限値とスコープは profile ごとに異なる。両者とも承認判断を cache に依存させない | `rustcrypto-ffi/src/zakura/registry.rs`（`params_artifact_roundtrip_and_strict_corruptions`, `params_cache_evicts_by_count_and_lru`, `params_cache_evicts_by_byte_cap`）, `rustcrypto-ffi/src/halo2_ipa.rs`, ADR-0127 |
| prepared PK / VK / cache | canonical VK/PK envelope あり（`RCH2IPVK/PK`）。prepare が blob を返す。検証成功後だけ bounded VK cache（4 / 8 MiB LRU）へ挿入。one-shot prover cache は witness 等を `Drop` で zeroize | VK/PK は process-local handle（最大 64）のみ。`PreparedKeys` は `Arc<Params>` / VK /（prover のみ）PK / digest を保持。prepared VK/PK cache はなし。`prepare` は決定的 keygen | **永続 VK/PK artifact と prepared VK/PK cache は production-blocked**（upstream 4.0.0 に公開 VK/PK serialization がない）。非 upstream codec を発明しない。代替は compile-time 回路 + deterministic keygen + 独立 pin | `rustcrypto-ffi/src/zakura/registry.rs`, `docs/zakura.md`, ADR-0105 / ADR-0127 |
| pinned verify | complete VK envelope の SHA-256 を pin。digest 照合を VK decode / params 生成より前に実施。`verifyPinned` / `vk_validate_pinned` | `vk_digest` を pin。`digest_eq` で照合後、instances decode / proof 検証を実施。`verifyPinned` / `validateVkPinned`。`vk_digest = SHA-256("RCZKURVK" \|\| header20 \|\| params_digest \|\| Debug(vk.pinned()))` | Zakura の `vk_digest` は同一 pinned upstream/build/target の cross-process 再現を probe で確認した承認済み VK binding だが、`Debug(vk.pinned())` 依存のため canonical VK identity / 永続 VK artifact ではない。独立 pin + provenance が必要で、永続 identity は blocked。digest framing は ADR-0127 で固定 | `rustcrypto-ffi/src/zakura/{registry,codec}.rs`, `docs/zakura.md` |
| external circuit（compile-time） | `halo2_ipa_registry::{CircuitProfile, ApprovedCircuit}`（BN254 `Fr`）、`halo2_ipa_export_circuit!` / `..._verifier!`、`examples/halo2-ipa-external-circuit` | `zakura::external::{ExternalCircuitProfile, ApprovedCircuit}`（`Fp`）、`external_circuit_ffi!`、`examples/zakura-external-circuit`（`0x2_0001`–`0x2_0004`）。ID `>= 0x1_0000`、version 1、`validate` / `validate_binding` / `checked_external_handle` | 実行時 descriptor / 回路コードのロードは両者ともなし。ID の衝突は独立 crate 間で runtime 検出不能なため consumer 責任。descriptor / circuit digest の信頼は source provenance と out-of-band pin が必須。未監査 | `rustcrypto-ffi/src/zakura/external.rs`, `rustcrypto-ffi/src/halo2_ipa_registry.rs`, `examples/zakura-external-circuit/` |
| Poseidon / hash gadget | Poseidon2 BN254 `Fr`、width 4 / rate 3、arity `0..=12`（circuit id `0x100 + arity`）、`Poseidon2Chip`（instance 列を触らず秘密入力 gadget 化）、gadget 部品 | Pasta `P128Pow5T3`、width 3 / rate 2 / capacity 1。組み込み preimage は固定 arity 2（`ConstantLength<2>`、id 2）。note commitment は `ConstantLength<4>`（id 9）、nullifier は `ConstantLength<3>`（id 10）。外部回路は upstream `Pow5Chip` / gadget を利用可能 | **旧 Poseidon2 arity 0..=12 と同一 hash ではない**（field・permutation・rate・domain/padding が異なる）。Zakura に汎用 arity 0..=12 公開 API はなく、必要な arity/domain は新規 external circuit として定義（#123 の HP-3 契約に従う）。digest の相互変換不可。T12/T20c: P-128Pow5T3 arity 2 の independent local reference KAT の承認範囲は `ConstantLength<2>` のみで、note/nullifier の `<4>`/`<3>` と外部 PRF は別 profile/experimental、arity 2 検証は他 arity/PRF を承認せず、新しい hash API も追加しない | `rustcrypto-ffi/src/zakura/{circuits,gadget_circuits,external}.rs`, `docs/hash-profiles.md`, `docs/engineering/pasta-prf.md`, `docs/engineering/zakura-poseidon-verification.md` |
| range u64 / range u128 | 公開組み込み circuit は cubic と Poseidon2 のみ。u128/range は外部 composite example（`halo2-ipa-composite-ic-verifier` の `U128Circuit` 等）や standalone `RangeLookupChip`（Rust module）で構築 | 組み込み `range-u64`（id 3、k>=8）、`range-u128`（id 6、k>=9）、`value-conservation-2x2`（id 4、u64 4 値、k>=9）。u128 は 128-bit boolean 分解と running-sum。外部例では 16-bit limb + carry の u128 | Zakura の組み込み range は lookup chip ではなく boolean decomposition。T05 で新規 built-in circuit ID 12 `u128-conservation-2x2-domain`（k=11..=15、u128 2-in/2-out、domain-bound arity-2 Poseidon commitment、over 2^128 reject）を追加し、既存 u64 id 4 は変更しない。T10 で 4/8-bit lookup range prototype を opt-in `zakura::range_lookup` に実装したが同一 k で prove が遅く proof も大きいため既定不採用。C ABI/Nim には未接続 | `rustcrypto-ffi/src/zakura/{circuits,profile,gadget_circuits}.rs`, `rustcrypto-ffi/src/halo2_range_lookup.rs`, `examples/zakura-external-circuit/src/two_path_u128.rs` |
| lookup / range gadget | Rust 公開 module `halo2_range_lookup`（4/8-bit table、`RangeLookupChip`、lookup argument）。C ABI/Nim の独立 root ではない | `zakura::range_lookup` に experimental opt-in prototype（4/8-bit table、u64/u128/remainder、running-sum/recomposition、table row 0 zero/disabled row 契約）を実装。built-in/default は boolean decomposition を維持 | 同一 statement/k=9 で lookup は prove が遅く proof も大きいため既定採用しない。consumer が外部 ApprovedCircuit で opt-in 評価する場合も experimental/未監査扱い。旧 lookup API の置き換えとして見せない | `rustcrypto-ffi/src/halo2_range_lookup.rs`, `rustcrypto-ffi/src/zakura/circuits.rs` |
| Merkle32 | 外部例 `TwoPathMerkleCircuit<32>` 等（Poseidon2 BN254、depth 32、gadget 組み合わせ）。組み込み Nim/C ABI 回路ではない | 組み込み `merkle-membership-32`（id 5、depth 32、`P128Pow5T3`）と `arbitrary-depth-merkle`（id 11、depth 1..=32、unused level canonical zero padding）。外部例 `two_path_u128` は 2 path | ハッシュ・field が異なるため root の再利用は禁止。組み込み Merkle は単一 path であり、2-path 共有 root や複合 statement は external circuit 側で構成する。dummy path / 重複防止 / nullifier 一意性は consumer 責務 | `rustcrypto-ffi/src/zakura/{circuits,gadget_circuits,profile}.rs`, `examples/zakura-external-circuit/src/{two_path_u128,two_path_u128_prf}.rs` |
| conditional select / comparison | 外部例で `GadgetConfig` / `Poseidon2Chip` 等を組み合わせて実装（例: composite example）。汎用公開 C ABI/Nim circuit はない | 組み込み `conditional-select`（id 7、boolean bit）、`equality-nonzero`（id 8、inverse witness で equality と non-zero を公開 instance 化）。外部例にも存在 | 旧 example の proof/circuit を再利用せず、新 profile で新規に回路を構成する。equality の `inv` witness は caller が用意し、回路は inversion をしない | `rustcrypto-ffi/src/zakura/{gadget_circuits,profile}.rs` |
| composite（Merkle + u128 + conservation + PRF） | 外部例 `halo2-ipa-composite-ic-verifier`（u128 / two-path Merkle / secret hash chain）。P2 側の PRF は別 example | 組み込み `value-conservation-2x2`（u64）。外部例 `0x2_0002`（2-path Merkle32 + u128 2x2）、`0x2_0003`（+ PRF×2、k=14）、`0x2_0004`（PRF 単体、k=8）。`note-commitment`（id 9）と `nullifier`（id 10）は分離回路 | PRF は single `Fp` 出力で generic bound 約 `2^-127.5`（strict 128-bit ではない）。`0x2_0003` の ICP verify-only は k=14 init 時間により blocked（ADR-0125）、代表は `0x2_0004`。Note semantics / leaf=commitment 束縛 / ownership は consumer 責務 | `examples/zakura-external-circuit/tests/`, `docs/engineering/pasta-prf*.md`, `docs/adr/ADR-0125-p2-icp-verify-only-scope.md` |
| Native 実行 | S1: Native Linux x86_64 / macOS arm64 対象。legacy delta Native 114 tests（記録値） | S1: Native Linux x86_64。T13–T20 現行は Nim prover suite 13 cases、verify-only suite 9 cases、Rust lib 146 passed / 1 ignored、verify-only lib 122 passed、core prover 5 / verify-only 2 integration targets、external 9 required targets（`descriptor_binding` 含む）、T15 entropy gate を `ci/test_zakura.sh` / `ci/test_zakura_verifyonly.sh` / `ci/test_zakura_entropy_fault.sh` で確認。macOS arm64 は未実行 | 性能・suite の実測値は evidence report で日付・再実行状態を明示する。未実行を PASS としない | `tests/algorithm/test_zakura.nim`, `ci/test_zakura.sh`, `ci/test_zakura_entropy_fault.sh`, `docs/engineering/zakura-evidence-122.md` §10 |
| WASI 実行 | S2: Wasmer 7.6.0 / wasm32-wasip1。Zakura と同様に同じ Nim suite を compile/link/run | S2: T16/T20 現行は `tests/wasi/zakura_suite.nim` 13 cases、verify-only suite 9 cases（全12 built-in fixture 60 files + manifest）、Native↔WASI fresh proof interop 全12回路 × 各方向12 cases、external 3 profile prover consumer（Native/WASI）と verify-only consumer（63 checks×2 target、15 roots）を Wasmer で PASS。T15 entropy failure 3 tests / verify-only 3 tests を Native/WASI で実行。T14 internal trailing 拒否を両 target で確認 | Wasmer/WASI の成功は Browser / Web Crypto / ICP host API / PocketIC の保証ではない。外部 circuit の library interop は consumer-owned のため対象外 | `tests/wasi/zakura_suite.nim`, `tests/wasi/zakura_verifyonly_suite.nim`, `tests/interop/zakura_interop.nim`, `ci/test_zakura_external_verifyonly.sh`, `docs/engineering/proof-interop-coverage.md`, `docs/engineering/zakura-verifyonly-coverage-122.md` |
| verify-only | `halo2-ipa-verify-only` で prover/keygen を除去、C ABI の verify/validate は残す。params artifact feature 併用可 | `zakura-verify-only` で PK を作らず `prove` は 27、`ZAKURA_CAP_PROVE` を落とす。T16 現行は全12 built-in public fixture 60 files + manifest を Native/WASI 9 cases で検証し、external 3 profile は専用 consumer で Native/WASI 63 checks×2（15 ABI roots、prove 3 は status 27 stub）、Bare は 19 roots / 1,819,567 bytes final link と external 3 profile link-only。T14 internal trailing は false / status 8 で拒否 | ローカル CI policy / symbol closure の確認であり、外部監査ではない。prove root 自体は ABI 互換のため残り呼ぶと 27 を返す。T15 で Native/WASI の entropy failure 実行と 3 target の test hook symbol 不在を確認。upstream keygen_vk の共有 SynthesisBackend 由来で `plonk::prover::AdviceWitness/WitnessCollection` helper や compiler drop-glue 1 symbol が残る場合があるが create_proof/keygen_pk/PK/RNG ではない。allowlist は緩和せず forbidden token と scoped 規則を final に整合。canonical VK artifact が無いため verifier は prepare で VK keygen する | `rustcrypto-ffi/src/zakura/{ffi,registry}.rs`, `ci/test_zakura_verifyonly.sh`, `ci/test_zakura_entropy_fault.sh`, `ci/wasm/verify_only_policy.py`, `tests/fixtures/zakura/verifyonly/` |
| Bare Wasm / ICP build 境界 | BN254 legacy も Bare Build-only と ICP verify-only の既存契約を持つが deprecated legacy | `wasm32-unknown-unknown` は final link / import/export / symbol closure の **Build-only**（実行しない）。T16 現行 verify-only probe は 19 roots / 1,819,567 bytes、external 3 profile も final link のみ。verify-only closure は policy で検査。既存例の ICP canister build（IC verifier）は consumer-owned example の範囲 | Bare は実行 PASS ではない。ICP host API・PocketIC 実行は本 Issue の受入範囲外（既存記録は historical / superseded）。`0x2_0003` k=14 ICP は blocked。Browser/JS/ICP 固有 adapter 実装は別 consumer scope | `ci/build_bare_wasm_profiles.sh`, `ci/test_zakura_verifyonly_wasm.sh`, `ci/test_zakura_external_verifyonly.sh`, `ci/wasm/`, `docs/engineering/wasi-capability-table.md`, `examples/zakura-external-circuit-ic-verifier*/` |
| interop（Native↔WASI） | `tests/interop/halo2_ipa_interop.nim`: cubic / Poseidon2 arity 3 の 2 cases 各方向 | `tests/interop/zakura_interop.nim`: 全 12 built-in（ID12 u128 conservation 含む）の 12 cases 各方向。pinned `interop_expected.json` の VK/params digest/instances hash/params artifact hash を照合し、params artifact を validate/load pinned、witness は交換しない | cross-impl / 別 curve / 旧 BN254 との proof 交換は禁止。固定 vector の第三者 KAT ではない | `tests/interop/zakura_interop.nim`, `ci/test_proof_interop.sh` |

## 3. digest 生成入力の精査（Z0 要件）

コード上の生成入力を確認した結果は次のとおり。

| digest | 入力 | 意味 / 限界 |
|---|---|---|
| `params_digest(k)` | `SHA-256("RCZKURPA" \|\| k_be(4) \|\| Params::write(k))` | 決定的公開 params の内容と `k` を bind する。公開 params artifact の pinned load に使えるが、独自の信任 root ではなく独立配布した承認済み digest と照合する必要がある |
| `vk_digest` | `SHA-256("RCZKURVK" \|\| header20 \|\| params_digest \|\| Debug(vk.pinned()))` | upstream `PinnedVerificationKey` の Debug 表現に依存する framed identity。同一 pinned upstream 4.0.0・同一ビルド/feature/target の fresh process 間で一致することを `ci/test_zakura_identity.sh` で確認するが、canonical VK の hash ではなく、バージョン/ビルド/ターゲット間不変や永続 VK artifact としての利用を保証しない。独立 pin と build provenance を併用し、永続 VK/PK artifact は blocked |
| `pk_digest` | `SHA-256("RCZKURPK" \|\| header20 \|\| vk_digest)` | PK バイトを被覆しない記述子 digest。PK の同一性保証に使わない |

参照: `rustcrypto-ffi/src/zakura/registry.rs` の `params_digest_for` /
`compute_vk_digest` / `compute_pk_digest`、`docs/zakura.md`。
旧 Halo2 IPA の `params_digest(k)` は domain + `k` の識別子であり params 内容の
digest ではない点も異なる（旧 profile では artifact payload SHA-256 が content pin）。

## 4. 非対応・production blocker の総括

1. **canonical VK/PK artifact（blocked / upstream）**: upstream 4.0.0 が公開
   VK/PK serialization を持たないため、永続鍵・cross-process 鍵共有・prepared
   VK/PK cache は提供しない。process-local handle を wire artifact にしない。
   承認済み VK binding は compile-time 回路 + deterministic keygen + 独立 pin した
   `vk_digest` で代替する。同一 pinned upstream 4.0.0・同一ビルド/feature/target では
   fresh process で同一 digest が得られることを `ci/test_zakura_identity.sh` で確認するが、
   `vk_digest` は Debug 表現依存であり canonical VK serialization ではないため、
   バージョン/ターゲットを跨ぐ永続 pin と VK/PK artifact 配布は blocked のまま。
2. **外部監査・第三者 KAT（未実施）**: upstream 3 crate、wrapper、本プロジェクトの
   回路・example は独立監査を受けていない。自己生成 regression vector を第三者
   KAT と表現しない。
3. **Poseidon 互換（非対応）**: 旧 Poseidon2 arity 0..=12 と Zakura
   `P128Pow5T3` fixed arity 2 / note arity 4 / nullifier arity 3 は同一 hash では
   ない。旧 digest/root/commitment/nullifier を流用しない。
4. **汎用 lookup gadget（非対応）**: 旧 `RangeLookupChip` 相当の汎用 lookup API は
   Zakura に無い。range は boolean decomposition。必要なら consumer の外部回路で
   新規構成する。
5. **ICP / Browser / JS 実行（別 scope / 未保証）**: #128 以降、実行検証は
   Native Nim と Wasmer WASI、Bare Wasm は build/link のみ。ICP verify-only の
   実測記録は historical であり、`0x2_0003` の k=14 init は blocked
   （ADR-0125）。本 Issue では新 PocketIC / JS 実行 gate を追加しない。
6. **性能証跡（未測定項目あり）**: Native の 2026-12-08 計測は単一プロセス・
   小サンプルの履歴値。WASI の正式 p50/p95・peak memory 等は evidence report で
   未測定/別途更新として管理し、測定値を捏造しない。
7. **Note-specific semantics（consumer 責務）**: note commitment / nullifier
   circuit は汎用部品であり、wallet ownership、nullifier 一意性、replay 防止、
   leaf=commitment 束縛、台帳/資産移行を保証しない。

## 5. 関連文書

- [ADR-0127: Zakura/Pasta migration](../adr/ADR-0127-zakura-pasta-migration.md)
- [docs/zakura.md](../zakura.md) / [docs/halo2-ipa.md](../halo2-ipa.md)
- [docs/engineering/zakura-security-review.md](zakura-security-review.md)
- [docs/engineering/zakura-migration-guide.md](zakura-migration-guide.md)
- [docs/engineering/zakura-evidence-122.md](zakura-evidence-122.md)
- [docs/engineering/wasi-capability-table.md](wasi-capability-table.md)


## 6. T01–T12 追加実装による更新（2026-12-16）

- **T01 external descriptor binding**: `PreparedKeys` が built-in/external descriptor identity
  （id/version/circuit_digest/shape/k）を保持し、typed/FFI 経路は解決済み `Arc` snapshot で
  共通照合する。同一 process の同一 id/version で digest/shape 衝突は `VersionMismatch` (32)、
  built-in shadow は `InvalidParameter` (15)。既存 VK/params digest framing は不変で、承認済み
  identity は (descriptor pin + params pin + VK digest) の組として扱う。
- **T02 params canonical pin**: `k=8..=15` の `Params::new(k)` canonical digest を pin し、
  strict validate は構文的に正しい非生成 artifact（点並べ替え等）を curve decode 前に拒否する。
  cache key は profile/derivation/encoding/k/canonical digest、on-miss single-flight、
  同一 slot の別 digest 拒否、失敗 load 非変更を保証する。
- **T03 lifecycle**: handle は keygen 前に RAII reservation 予約し live+pending<=64。
  `MAX_CONCURRENT_KEYGEN=1` admission + single-flight。16 MiB は serialized params body cap であり
  RSS/PK/VK/Arc 上限ではないと明記。
- **T04 zeroize/entropy**: `SecretWitness` を `Zeroizing` RAII 化し成功/error/unwind drop で zeroize。
  built-in/external 共通 RNG helper で失敗は `RandomFailed` (19)、test-only hook は製品 export 外。
- **T05 circuit 12**: 新 ID12 `u128-conservation-2x2-domain`（k=11..=15）と固定 arity-2 Pasta
  Poseidon chain による domain-bound statement commitment を追加。ID4 の警告は維持。
- **T06 interop/external**: 全 12 回路の Native↔WASI interop、external 3 profile の Native/WASI
  Nim consumer（15 C ABI roots、fixture 独立 pin、witness 非保存）を追加。
- **T07 hardening**: checked conversion/arithmetic、structured corpus、raw FFI canary/sizing/NULL
  負例、`field_to_u64` NULL output の `NULL_OUTPUT` 統一。既存 status/wire 不変。
- **T08/T09 evidence**: 全 12 built-in + external 3 profile の Native/WASI p50/p95、Wasmer 実 RSS、
  sampled linear memory pages、lifecycle/eviction を expanded docs に記録。external k=14 は 5s 参考目標
  超過として理由と非保証を明記。
- **T10 lookup**: opt-in prototype 実装・実測のうえ既定不採用（boolean decomposition 維持）。
- **T11 optimization**: Native 既定は upstream multicore（`RAYON_NUM_THREADS=1` が single-thread
  control）、orbits 既定不採用、Udon/Bento は PoC 隔離を維持。
- **T12 Poseidon**: 独立ローカル参照 KAT を追加（第三者 KAT/監査ではない）。arity 2 のみ承認済み。

詳細は [ADR-0128](../adr/ADR-0128-zakura-hardening-and-u128-conservation.md) と各 T 別 docs を参照。

## 7. T13–T20 現行 capability 更新（2026-12-16）

§1–§6 の旧件数（T06 時点の prover 12 / verify-only 6 等）は基準時点の履歴であり、現行値は
本節を正本とする（詳細は [`zakura-evidence-122.md`](zakura-evidence-122.md) §10）。

| 項目 | 現行 capability / 検証状況（T13–T20） | 根拠 |
|---|---|---|
| Native prover / verify-only | Nim prover suite **13 cases**、verify-only suite **9 cases**、Rust lib **146 passed / 1 ignored**、verify-only lib **122 passed**。core prover 5 integration targets + verify-only 2 targets、external 9 required targets（parser 回帰21 tests）、`ci/test_zakura.sh` 経由で `ci/test_ci_consolidation.py` 13 tests。T14 internal transcript trailing は false / status 8、malformed envelope は別 status。 | `ci/test_zakura.sh`, `ci/parse_zakura_external_log.py`, `ci/test_parse_zakura_external_log.py`, `tests/algorithm/test_zakura.nim`, `tests/wasi/zakura_verifyonly_suite.nim` |
| WASI | 同一 Nim source で prover **13 cases**、verify-only **9 cases**（全12 built-in fixture 60 files + manifest）、interop 全12回路 **各方向12 cases**、external prover / verify-only consumer 3 profile（verify-only **63 checks×Native/WASI**、15 roots）。T15 で Native/WASI entropy failure 3 tests と verify-only 3 tests を実実行（Native/WASI とも exit 0、`RANDOM_FAILED` 19 / `UNSUPPORTED_PROFILE` 27）。 | `tests/wasi/zakura_suite.nim`, `tests/wasi/zakura_verifyonly_suite.nim`, `tests/interop/zakura_interop.nim`, `ci/test_zakura_entropy_fault.sh` |
| verify-only fixtures / Bare | `tests/fixtures/zakura/verifyonly/` 60 public files + manifest（608,216 bytes、proof 30,528 bytes、witness/PK なし）、validator `circuits=12 files=60` exit 0。Bare built-in probe 19 roots / 1,819,567 bytes / imports 0 / 実行しない、external 3 profile Bare link-only、IC canister 2 種 link-only。policy の allowlist は緩和せず forbidden token（secret RNG / uppercase Prover）と scoped 規則を final に整合。 | `ci/generate_zakura_verifyonly_fixtures.sh`, `ci/validate_zakura_verifyonly_fixtures.py`, `ci/test_zakura_verifyonly.sh`, `ci/test_zakura_external_verifyonly.sh`, `docs/engineering/zakura-verifyonly-coverage-122.md` |
| T17 Native 実行モデル | Native default は upstream multicore / rayon global pool を維持。single-worker control は `RAYON_NUM_THREADS=1`（2 worker は 2、4 worker は 4 が別プロセス）。観測最大 OS threads は 1/2/4/default で **2/3/5/9**。strict serial Native は CLI 選択不可で一時検証のみ（製品経路にしない）。WASI は serial build / Wasmer、Bare は build/link-only。cross-mode interop 1↔default 両方向 exit 0。Cargo.toml/Cargo.lock 変更なし。 | `docs/engineering/zakura-native-execution-modes.md`, `ci/bench_zakura_execution_modes.sh` |
| T18 heavy k=14 opt-in | `0x2_0002` / `0x2_0003` は k=14 の重い opt-in external profile。T18 phase / gates 16/17 / constraints 41/42 / max_rows 2,624/2,706 / MockProver min feasible k=12（既存 `min_k=14` 契約は不変）。Native default multicore formal candidate prove p50/p95 1,396/1,849 ms・1,556/1,784 ms（T08 1-worker baseline 7,122/7,713 ms・7,767/8,474 ms）。5s warm p95 は参考値で SLO ではなく、WASI / single-worker では超過。orbits k>=13 decline・既定不採用、Udon/Bento PoC 隔離維持。 | `docs/adr/ADR-0129-zakura-highload-optin-profile.md`, `docs/engineering/zakura-profiling-optimization-122.md` |
| T19 resource admission | 既定 weighted budget **1024 units**（`k_weight=1<<(k-8)`、prepared prover 4x / verify-only 1x、transient params 1x、prove 2x / verify 1x）。超過 / checked overflow は `RESOURCE_LIMIT` (28) で高価な処理前に拒否。64 handles と params cache 4 entries / 16 MiB serialized-body cap は別上限。after lifecycle Native peak 49,044 KiB / Wasmer 191,108 KiB / 629 pages / 68 records exit 0、k=13 built-in / k=14 external 単発成功。budget units は RSS 保証ではなく allocator abort / OS OOM / guest grow trap を捕捉しない。 | `docs/engineering/zakura-resource-admission.md`, `rustcrypto-ffi/src/zakura/{registry,external}.rs` |
| T20c hash/commitment 警告 | #123 field/hash 契約参照。P128Pow5T3 **arity 2 (`ConstantLength<2>`) のみ** independent local reference KAT の承認範囲で、第三者 KAT/監査ではない。note/nullifier の `ConstantLength<4>` / `<3>` と外部 PRF は別 profile/experimental、arity 2 検証は他 arity/PRF を承認しない。新 hash API / 既存回路意味変更なし。ID4 `domain_tag` 非拘束警告を維持。ID12 commitment は決定的で低 entropy 金額の秘匿を単独保証しない。 | `docs/engineering/zakura-poseidon-verification.md`, `docs/zakura.md`, `docs/zakura.h` |
| 変更しない blocked / 対象外 | canonical VK/PK 永続 artifact（upstream 4.0.0 に serialization なし）、第三者監査・第三者 KAT・cross-implementation、production 承認、公開 release、Browser/Node/JS/ICP/mobile 実行（旧記録は historical/superseded）、Bare 実行 PASS 主張。experimental / production-blocked を維持。 | §4、`docs/engineering/zakura-evidence-122.md` §10.3 |
