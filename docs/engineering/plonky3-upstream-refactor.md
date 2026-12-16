# Plonky3 Upstream First リファクタリング設計・再利用棚卸し（Issue 103）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


- 対象: branch `103-設計実装-plonky3-upstream-first-リファクタリング独自暗号演算の削減air再設計thin-ffinim-api刷新`
- 対象コード: `rustcrypto-ffi/src/plonky3/`
- 関連: [ADR 0103](../adr/ADR-0103-plonky3-upstream-first.md)、
  [ADR 0091](../adr/ADR-0091-plonky3.md)、
  [ADR 0101](../adr/ADR-0101-plonky3-application.md)、
  [ADR 0108](../adr/ADR-0108-plonky3-air-framework-boundary.md)、
  [docs/plonky3.md](../plonky3.md)
- 測定記録: [plonky3-upstream-measurements-103.md](plonky3-upstream-measurements-103.md)
- 位置づけ: Phase A（upstream 調査・ベースライン・依存設計）、Phase D（profile /
  engine / descriptor / security）、Phase G（配布・CI・性能測定）の設計資料。
  実装済み・検証済みと、目標設計・未検証を分離して記録する。独立監査でも
  本番承認でもない。

## 1. 原則

1. 暗号演算は上流 `p3-*` の公開 API に委譲する。
2. 上流に同等機能がない、または AIR 制約構築に適合しない場合だけローカル
   実装を残し、理由・上流 SHA・テスト・監査範囲を記録する。
3. 後方互換性は設計制約にしない。旧 wire / hash / root / API を新形式として
   受理しない。変更時は新 profile / revision / descriptor を付与する。
4. C ABI は薄く保ち、Nim は型安全な API に集中する。Rust を仕様の正本とする。
5. experimental / production blocked を維持する。独立監査、full-ZK、
   総合 128-bit、Wallet E2E を完了したと宣言しない。

## 2. 測定コマンドと観測結果

すべて `/application/rustcrypto-ffi` で実行した。`--locked` を付け、
offline registry の固定版だけを解決する。

### 2.1 依存ツリー

```sh
cd /application/rustcrypto-ffi
cargo tree --locked --no-default-features --features plonky3,minimal
cargo tree --locked --no-default-features --features plonky3,minimal \
  | grep -oE 'p3-[a-z0-9-]+ v[0-9.]+' | sort -u
```

観測（2026-12-02）:

```text
p3-air v0.8.0
p3-challenger v0.8.0
p3-commit v0.8.0
p3-dft v0.8.0
p3-field v0.8.0
p3-fri v0.8.0
p3-goldilocks v0.8.0
p3-keccak v0.8.0
p3-matrix v0.8.0
p3-maybe-rayon v0.8.0
p3-mds v0.8.0
p3-merkle-tree v0.8.0
p3-poseidon1 v0.8.0
p3-poseidon2 v0.8.0
p3-security v0.8.0
p3-symmetric v0.8.0
p3-uni-stark v0.8.0
p3-util v0.8.0
```

`p3-poseidon2` は `rustcrypto-ffi/Cargo.toml` の optional 直接依存であり、
`plonky3` feature に含まれる。

### 2.2 metadata

```sh
cargo metadata --locked --offline --format-version 1 \
  --no-default-features --features plonky3,minimal
```

観測:

- p3 系 18 package。すべて `0.8.0`。
- source はすべて `registry+https://github.com/rust-lang/crates.io-index`。
- license はすべて `MIT OR Apache-2.0`。
- `rust_version` は未宣言（`None`）。
- `p3-poseidon2` の checksum は
  `3950061c69b220c60f76c72e6de54be97e2e5dc169a5374e9b57d6118114c8cf`。
- `p3-poseidon2-air` は `Cargo.lock` に存在しない。

### 2.3 重複

```sh
cargo tree -d --locked --no-default-features --features plonky3,minimal
cargo tree -d --locked --no-default-features --features plonky3,minimal \
  | grep -E '^p3-' || true
```

観測:

- p3 系の重複 version / source は **なし**。
- 非 p3 の dev 依存には既存の重複がある
  （`block-buffer` 0.10.4 / 0.12.0、`digest` 0.10.7 / 0.11.2 等）。
  これらは Plonky3 の runtime 依存ではなく、本 Issue の p3 整合性とは別である。

### 2.4 upstream source

ローカル registry の `.cargo_vcs_info.json` を確認した。

```text
p3-poseidon2: a21e3ed42905040ad49c519e402f018381c12d0c (poseidon2)
p3-goldilocks: a21e3ed42905040ad49c519e402f018381c12d0c (goldilocks)
p3-air:       a21e3ed42905040ad49c519e402f018381c12d0c (air)
```

上流 README（2026-12-02 取得）は、v0.9.0 以降の deprecated crate に
`p3-poseidon2-air` を含め、将来削除予定としている。本環境の固定 offline
registry の cache/src には `p3-poseidon2-air` が存在せず（測定記録では
index 照会とネットワーク取得も失敗）、B1 スパイクをビルドできない。

## 3. モジュール分類の要約

分類の意味:

- **上流直接**: 上流の型・関数をそのまま使う。暗号演算の再実装がない。
- **必須 adapter**: profile / wire / AIR 合成 / C ABI の境界として必要な
  薄いローカルコード。暗号 primitive 自体は上流。
- **重複**: 同等機能が上流にある、またはローカル内で複数実装がある。
  統合・削除の候補。
- **削除候補**: 後方互換不要のため置換・削除する。

| 分類 | モジュール |
|---|---|
| 上流直接 | `config.rs`、`security.rs`（薄い adapter を含む）、`hash.rs`（permutation 部分） |
| 必須 adapter | `air.rs`、`registry.rs`、`application.rs`、`ffi.rs`、`application_ffi.rs`、`descriptor.rs`、`profile.rs`、`application_uint.rs`、`codec.rs` |
| 重複・統合候補（解消済み） | `application_hash.rs`（上流 sponge 化）、`uint.rs` / `gadget.rs`（`application_uint.rs` へ統合）。Merkle 1-path/2-path は意味が異なるため分離維持。 |
| 削除候補 | `codec.rs` の bincode read path、旧 linear layer（削除済み） |

## 4. 関数単位の再利用表

各行は「そのモジュールが上流の何を使い、何を独自に残すか」を示す。
上流 API 名は p3 0.8.0 の公開 API に限定する。

| モジュール | 責務 | 分類 | 上流の直接利用 | 残存独自実装と理由 |
|---|---|---|---|---|
| `air.rs` | Poseidon2 permutation の AIR 制約と trace | 必須 adapter（旧線形層は削除済み） | `p3_poseidon2::GenericPoseidon2LinearLayers`、`p3_goldilocks::GenericPoseidon2LinearLayersGoldilocks::{external_linear_layer, internal_linear_layer}`、`GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL/INTERNAL/FINAL`、`p3_air::{Air, AirBuilder, BaseAir, WindowAccess}`、`p3_matrix::dense::RowMajorMatrix` | `permute_state` / `apply_round` / `permutation_states` / `eval_hash_core` / `write_hash_row_at` / `Poseidon2PreimageAir` は AIR レイアウトと制約構築。`sbox7` は上流 `PrimeCharacteristicRing::exp_u64(7)` に委譲する。`rc_external` は上流定数の型変換のみ。 |
| `hash.rs` | ネイティブ Poseidon2 compression | 上流直接 + 薄い adapter | `p3_goldilocks::{Goldilocks, Poseidon2Goldilocks, default_goldilocks_poseidon2_12}`、`p3_symmetric::Permutation::permute_mut` | `compress` は rate 8 + capacity domain tag + digest 4 lanes のアプリ statement。`capacity_is_canonical` と KAT はプロファイル固有。permutation 自体の独自実装はない。 |
| `application_hash.rs` | 可変長 sponge と ordered Merkle compressor | 必須 adapter（上流 `Pad10Sponge` + AIR 拘束） | `p3_symmetric::{Pad10Sponge, Increment, CryptographicHasher}`、`p3_air::AirBuilder`、`air::{eval_hash_core, permutation_states}`、`hash::permutation` | `SpongeLayout`、`SpongeBlock`、`sponge` / `sponge_bytes`、`merkle_compress` / `merkle_compress_bytes`。ネイティブ digest は上流 `Pad10Sponge::hash_iter`。domain は IV ではなく domain ごとの `Increment` derangement。AIR は overwrite 吸収、sentinel、容量パディング、全ラウンド、block linkage、digest を拘束する。 |
| `application_merkle.rs` | 単一路径 membership core | 上流に同等の汎用 path gadget なし | `p3_air::AirBuilder`、`application_hash::SpongeLayout` | `MerklePathLayout`（current/sibling/direction/ordered hash）、`MerkleSchedule<DEPTH>`（step/active/terminal）、`POLICY` 予約列。2 path・共有 root・dummy の policy は example の `merkle_pair.rs` が所有する。上流 `p3-merkle-tree` の MMCS は STARK 内部 commitment 用で、アプリの membership statement を直接提供しない。 |
| `merkle.rs` | 登録 AIR id 3（2-path membership） | 必須 adapter / 重複候補（merkle1 とレイアウト共有） | `p3_air::{Air, AirBuilder, BaseAir, WindowAccess}`、`p3_matrix::dense::RowMajorMatrix`、`air::{eval_hash_core, write_hash_row_at}`、`merkle_periodic` | `Merkle2Air`（width 762）、`eval_merkle2`、`merkle2_trace`、`merkle2_root` / `try_merkle2_root`。direction-select、periodic active window、next-row binding、public root はアプリ固有。上流 MMCS とは statement が異なる。 |
| `merkle1.rs` | 登録 AIR id 2（1-path 最適化） | 重複候補（merkle2 と共通 hash core を共有） | `p3_air` の各 trait、`p3_matrix`、`air::{eval_hash_core, write_hash_row_at}`、`merkle::merkle_periodic` | `Merkle1Air`（width 381）、`merkle1_trace`、`merkle1_root`。1 lane 分の current/sibling/direction を保持する最適化。depth 32 と active window は periodic column で固定。 |
| `chain.rs` | 登録 AIR id 8（8-permutation secret hash chain） | 必須 adapter | `p3_air` の各 trait、`p3_matrix`、`air::{eval_hash_core, write_hash_row_at}`、`chain_periodic` | `ChainAir`（width 372）、`CHAIN_LEN=8`、`CHAIN_DOMAIN=6`、`chain_trace`、`chain_public`。固定長チェーンと最終 digest binding はアプリ statement。上流に同等 AIR はない。 |
| `composite.rs` | 登録 AIR id 4（Merkle2 + u128 gadget） | 必須 adapter | `p3_air` の各 trait、`gadget::{GADGET_WIDTH, U128Witness, eval_gadget}`、`merkle::{Merkle2Witness, eval_merkle2, ...}` | `CompositeAir`（width 1476）、`CompositeWitness`、`composite_trace`、`composite_public_values`。leaf0 を gadget の `[x_lo, x_hi, out_lo, out_hi]` に固定し、2 path の共通 root と public 8 elements を束縛する合成 statement。 |
| `uint.rs` | 登録 AIR id 6/7/9（u64 add、u80 add、u64 sub） | 必須 adapter + 共通 `application_uint` 使用 | `p3_air` の各 trait、`p3_matrix::{Matrix, dense::RowMajorMatrix}`、`p3_field::{Field, PrimeCharacteristicRing, PrimeField64}` | 16-bit limb 分解、carry/borrow chain、non-zero OR + inverse、canonical u64 `< p`、u64 221 列 / u80 275 列のレイアウト。上流に lookup-free の整数 AIR gadget はない。field の剰余で整数 overflow を隠さないため独自制約が必要。 |
| `gadget.rs` | 登録 AIR id 5（u128 select/add/nonzero/canonical） | 必須 adapter + 共通 `application_uint` 使用 | `p3_air` の各 trait、`p3_matrix::{Matrix, dense::RowMajorMatrix}`、`p3_field` | `GADGET_*` 列レイアウト（width 714）、`eval_gadget`、`U128GadgetAir`、`write_gadget_row`、`u128_trace`。8 limb × 16 bit、carry `c0=c8=0`、`b != 0`、canonical u64 binding。上流に同等 gadget はない。 |
| `application_uint.rs` | 整数・byte 制約 helper の単一層 | 必須 adapter（統合済み） | `p3_air::AirBuilder`、`p3_field::{Field, PrimeCharacteristicRing}`、`p3_matrix::{Matrix, dense::RowMajorMatrix}` | `LIMB_BITS`、`write_limbs` / `write_bits` / `eval_limb_bits`、`to_limbs` / `from_limbs` / `recompose_limbs`、`eval_add_chain` / `eval_nonzero_limbs` / `eval_canonical_u64`、既存の `UIntColumns` / `decode_limbs` / `encode_limbs` / `fill_*` / `assert_*`。u64/u80/u128 の共通 relation を集約し、borrow/subtract と u128 statement は各 AIR に残す。 |
| `codec.rs` | 固定 envelope と bounded proof body decoder | 必須 adapter（単一 codec） | `p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof}`、`p3_merkle_tree::PrunedMerklePaths`、`p3_symmetric::MerkleCap`、`p3_uni_stark::{Commitments, OpenedValues, Proof}` | 26-byte envelope、`ProofShape`、checked `Reader`、`try_reserve` / allocation budget、exact vector length、canonical field 検査、`encode_proof` の bincode は encode 専用。上流 serde/bincode は入力長だけでは巨大 Vec 確保を防げないため read 側では使わない。旧 `codec_v2.rs` は削除し本モジュールへ統合。 |
| `descriptor.rs` | AIR descriptor / manifest / schema / public encoding | 必須 adapter（上流に同等なし） | `p3_field::PrimeField64`、`sha2::Sha256`（RustCrypto） | `AirDescriptor`（source/layout/dependency/context digest、public/witness schema、shape、limits）、`AirShape`、`AirLimits`、`ValueEncoding`、`manifest`、`digest`、`resolve_descriptor`。承認・上限・schema・provenance はアプリ policy。path 依存の共有 AIR/gadget 変更を source digest が検出する設計は未完了。 |
| `registry.rs` | 固定 v1 の AIR registry と prove/verify | 必須 adapter | `p3_uni_stark::{prove, verify}` | `AirKind`、`AirSpec`、9 個の `*_SPEC`、`lookup`、`prove_with_os_entropy` / `prove_with_seed`、`verify_proof`、`validate_proof_bytes` / `validate_public_bytes`。compile-time 承認、witness schema、status 写像はアプリ policy。 |
| `engine.rs` | registration / constraint / security / prove / verify の単一 typed core | 必須 adapter（共有 core） | `p3_air::{AirLayout, SymbolicAirBuilder, SymbolicExpr, get_symbolic_constraints, DebugConstraintBuilder, check_all_constraints}`、`p3_security::{fri::FriRegime, grinding::GrindingSites}`、`p3_uni_stark::{OpeningShape, ProvenSecurity, StarkSecurityParams, VerifierConstraintFolder, QuotientAir, num_batched_openings}` | `Registration` / `RegistrationLimits` / `register` / `prove_body` / `verify_body`。legacy registry と application engine の双方が利用し、本番コードの `p3_uni_stark::prove/verify` はここだけ。 |
| `application.rs` | 外部 AIR の typed adapter | 必須 adapter | `engine::{register, prove_body, verify_body}`、`p3_air::{AirLayout, SymbolicAirBuilder, VerifierConstraintFolder}`、`p3_uni_stark::QuotientAir` | `ApprovedAir` / `ProverAir`、descriptor digest の transcript 束縛、registration cache、descriptor shape/security の再照合、`inspect` / `encode_public_values` / `verify` / `prove`。AIR 承認と descriptor 照合はアプリ policy。 |
| `ffi.rs` | 固定 v1 の C ABI | 必須 adapter（C ABI は上流外） | 直接の p3 API なし。`registry` 経由で上流 prove/verify を呼ぶ | `rustcrypto_plonky3_profile_id` / `_profile_revision` / `_max_proof_len` / `_prove` / `_verify` / `_proof_validate` / `_public_values_validate` / `_error_name`、panic guard、pointer/length/上限検査。`INVALID_WITNESS` / `UNSUPPORTED_PROFILE` / `RESOURCE_LIMIT` を追加済み。 |
| `application_ffi.rs` | 外部 AIR 向け C ABI helper / dispatch | 必須 adapter（C ABI は上流外） | 直接の p3 API なし。`application::prove/verify` を呼ぶ | `inspect_entry`、`verify_entry`、`validate_proof_entry`、`validate_public_entry`、`prove_entry`、`application_air_dispatch!`、`sponge_entry`、`merkle_entry`。app-owned symbol と固定 registry dispatch はアプリ側責務。 |
| `config.rs` | 固定 profile の Plonky3 構成 | 上流直接 | `p3_challenger::DuplexChallenger`、`p3_commit::ExtensionMmcs`、`p3_dft::Radix2Dit`、`p3_field::extension::BinomialExtensionField`、`p3_fri::{FriParameters, HidingFriPcs}`、`p3_goldilocks::Goldilocks`、`p3_merkle_tree::MerkleTreeHidingMmcs`、`p3_symmetric::{PaddingFreeSponge, TruncatedPermutation}`、`p3_uni_stark::StarkConfig` | `FriSettings`、seed / OS entropy の配線、descriptor digest の challenger observe。profile 選択と entropy 方針はアプリ policy。 |
| `profile.rs` | profile 定数と canonical encoding の正本 | 必須 adapter（定数の正本） | `p3_field::PrimeField64`、`p3_goldilocks::Goldilocks` | profile ID/revision、AIR ID、width/rate/capacity/digest、rounds、FRI、hiding、trace 上限、domain tag、`decode_field_elem` / `encode_field_elem` 等。値はアプリの固定仕様。Rust を正本とし Nim へ生成・同期する設計は未完了。 |
| `security.rs` | proven / conjectured security の会計 | 上流直接 + 薄い adapter | `p3_security::fri::FriRegime`、`p3_security::grinding::GrindingSites`、`p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams, num_batched_openings}` | `CONSERVATIVE_CONSTRAINTS=1024`、`MAX_CONSTRAINT_DEGREE=7`、quotient chunks、width ごとの `StarkSecurityParams`。上流分析への入力パラメータはアプリ profile 固有。 |

### 4.1 `air.rs` / `hash.rs` の関数対応

中核モジュールは関数単位でも分類する。

| 関数 | 分類 | 上流 API / ローカルの理由 |
|---|---|---|
| `air::rc_external` | adapter | 上流 `GOLDILOCKS_POSEIDON2_RC_12_*` の `Goldilocks` を generic な `F` へ変換するだけ。 |
| `air::sbox7` | 上流べき乗 API | `PrimeCharacteristicRing::exp_u64(7)` に委譲。`add_rc_and_sbox_generic` の `InjectiveMonomial<7>` bound を generic な `AB::Expr` に課せないため、ラウンド合成だけをローカルに残す。 |
| `air::external_linear` | 上流直接 | `GenericPoseidon2LinearLayersGoldilocks::external_linear_layer`。旧 `mat4` は削除済み。 |
| `air::internal_linear` | 上流直接 | `GenericPoseidon2LinearLayersGoldilocks::internal_linear_layer`。旧 diagonal + sum は削除済み。 |
| `air::external_round` / `internal_round` | ローカル合成 | round 定数加算 → `sbox7` → 上流線形層。上流 helper の generic bound が合わないための最小合成。 |
| `air::permute_state` | ローカル AIR ミラー | 上流ネイティブは `hash::permute`（`default_goldilocks_poseidon2_12`）。AIR 側は同じ定数・線形層で trace を再現。 |
| `air::apply_round` | ローカル | AIR の round index（0–29）と external/internal の境界を固定する。 |
| `air::permutation_states` | ローカル | 31 state の trace 生成。上流 AIR 非採用のため。 |
| `air::eval_hash_core` | ローカル | 30 round の制約を行内で構築。 |
| `air::write_hash_row` / `write_hash_row_at` | ローカル | 列 offset 付き trace 書き込み。Merkle/chain と共有。 |
| `air::Poseidon2PreimageAir` / `preimage_trace` | ローカル | 登録 AIR id 1 の statement と 372 列レイアウト。 |
| `hash::Perm` / `permutation` | 上流直接 | `Poseidon2Goldilocks<12>` / `default_goldilocks_poseidon2_12()`。 |
| `hash::permute` | 上流直接 | `Permutation::permute_mut`。 |
| `hash::compress` | adapter | rate 8 + capacity domain tag + digest 4 lanes のアプリ statement。 |
| `hash::capacity_is_canonical` | ローカル | witness schema の構造検査用。 |
| `hash::KAT_*` | ローカル fixture | profile の hash 変更を検出する固定ベクトル。 |

### 4.2 テスト専用モジュール

| モジュール | 役割 |
|---|---|
| `fixtures.rs` | 共有 fixture / sample witness。 |
| `constraint_tests.rs` | 登録 AIR の直接 constraint 検査。 |
| `codec_fuzz_tests.rs` | codec の malformed / truncated / arbitrary input 回帰。 |
| `e2e_tests.rs` | prove/verify、AIR relabel、公開値不一致などの end-to-end。 |
| `upstream_refactor_tests.rs` | Issue 103 の横断回帰（sponge 境界、Merkle direction、整数境界、AIR 368/degree 7、FFI status）。10 tests passed。 |

## 5. 残存独自実装と根拠

### 5.1 Sponge の吸収・padding（上流 `Pad10Sponge` へ置換済み）

`application_hash.rs` は上流 `p3_symmetric::Pad10Sponge` をネイティブ経路に
採用した。現行 application profile（`0x5033_0003` / revision 1）の
statement は次のとおり。

```text
initial state = 0
increment = domain_u32 + 1（Merkle は Goldilocks p-1）
absorb: rate[lane] = message[position]（position < len、overwrite）
        position == len のとき increment（d(0) sentinel）
        position > len のとき 0
最終 full block（len が非ゼロの RATE 倍数）:
        state[RATE] = previous[RATE] + increment（容量パディング）
permute after every block
digest = state[0..4]
```

- ネイティブ digest は `Pad10Sponge::hash_iter` をそのまま呼ぶ。AIR は
  overwrite 吸収、sentinel、容量パディング、全ラウンド、ブロック連結、
  最終 digest を同一 statement として拘束する。
- domain 分離は容量 IV ではなく、domain ごとに異なる `Increment`
  derangement で行う。Merkle は u32 domain のどの `d+1` とも一致しない
  `p-1` を使う。
- ブロック数は空メッセージ 1、それ以外 `ceil(len / RATE)`。長さが RATE の
  倍数のときは終端ブロックを追加せず容量パディングで区別する。
- 外部 AIR のメッセージ長 7/9/13/25 と Merkle 8 ではブロック数・幅が
  従来と同じであることをテストで確認している。KAT と fixture は
  Pad10Sponge 実装に合わせて再生成した。
- 旧 application identity（`0x5033_0002` / 1、`0x5033_0002` / 2、
  `0x5033_0003` / 3）の proof / public / Merkle root / fixture は受理しない。

### 5.2 AIR レイアウト

- 1 permutation を 1 行に置き、入力状態 + 30 round 後状態 = 31 states ×
  12 lanes = **372 columns**。preimage AIR の symbolic constraint は
  `30 × 12 + 4 + 4 = 368`、最大 degree 7。
- すべての制約を行内で閉じるため、preimage AIR の
  `main_next_row_columns` は空。Merkle/chain は next-row で入力と出力を
  連結する。
- `p3-poseidon2-air` は v0.9.0 以降 deprecated で、固定 offline registry にも
  存在しない。上流の `pub(crate)` eval や列 offset を公開 API だけで
  安全に複合 AIR へ埋め込めることを確認していない。
- S-box `x^7` は上流 `PrimeCharacteristicRing::exp_u64(7)` に委譲する。
  `add_rc_and_sbox_generic` は `A: InjectiveMonomial<D>` を要求するが、
  `Air<AB>` の generic な `AB::Expr` にはその bound を課していないため、
  ラウンド合成（RC 加算 → 上流べき乗 → 上流線形層）のみをローカルに残す。
  `p3_air::SymbolicExpression` 自体は `F: InjectiveMonomial<N>` のとき
  `InjectiveMonomial<N>` を実装する。

B2 の妥当性は、AIR trace の最終状態と上流ネイティブ permutation の一致で
拘束する。境界値（0、1、p−1、混合）と決定的乱数 10,000 状態を比較する
テストを実行済みである。

### 5.3 整数 gadget

- 16-bit limb に分解し、各 limb を 16 boolean 列で再構成する。
- u64 は 4 limb、u80 は 5 limb、u128 は 8 limb。
- checked add は `c0 = 0`、最終 carry = 0。checked sub は borrow chain の
  最終 borrow = 0。field の剰余で整数 overflow/underflow を隠さない。
- `b != 0` は limb ごとの non-zero flag の OR と inverse で拘束する。
- 公開 u64 は canonical（`< p`）を要求し、`[p, 2^64)` の alias を拒否する。
- 上流 `p3-air` に lookup-free の u64/u80/u128 整数 AIR gadget はない。
  lookup 導入は full-ZK/別評価が必要なため自動採用しない。
- 16-bit limb の trace 書き込み・bit 分解・range 制約・limb 変換・
  加算carry・non-zero・canonical helper は `application_uint.rs` に統合し、
  `limb.rs` を削除した。borrow/subtract と u128 statement は意味が異なる
  ため各 AIR に残す。
- Merkle の 1-path/2-path は statement と path layout が異なるため、
  ハッシュ core（`air::eval_hash_core`）のみ共有し、AIR 型は分離する。

### 5.4 Merkle membership

- depth 32、binary path、direction bit、periodic な active window、
  next-row の current node binding、最終 row の public root binding を持つ。
- `p3-merkle-tree` の MMCS は STARK 内部 commitment 用であり、salt/hiding を
  含む。アプリの membership AIR は leaf/node の domain separation、
  direction、dummy、path 長を別 statement として拘束するため、MMCS を
  そのまま membership 証明に置き換えない。
- `merkle.rs`（2 lane、width 762）、`merkle1.rs`（1 lane、width 381）は
  legacy feature の固定 AIR であり、`application_merkle.rs` の単一路径 core と
  example `merkle_pair.rs` の 2 path policy に membership の責務を集約した。

### 5.5 Descriptor provenance

- `AirDescriptor` は `air_id`、`air_revision`、`source_digest`、
  `layout_digest`、`dependency_digest`、`context_digest`、public/witness
  schema、shape、limits を持つ。
- canonical manifest は magic `RCP3AIR2` と SHA-256 を持ち、digest は
  `RCP3AIR2` prefix + 16 個の little-endian u16 limbs として challenger に
  observe される。
- 上流に descriptor / manifest の同等機能はない。承認済み AIR の選択、
  上限、schema、provenance はアプリ policy である。
- 実施済み: 外部 AIR の `build.rs` が `Cargo.lock` だけでなく共有
  `rustcrypto-ffi/src/plonky3` の AIR/gadget 源（air/hash/profile/
  application_hash/descriptor/gadget/uint/…）を `dependency_digest` に含め、
  ディレクトリを含む `rerun-if-changed` を出力する。`dependency_digest` が
  lockfile-only の SHA-256 と異なることを test で拘束する。
- 残り: prover/verifier が同一 descriptor digest を配布 artifact から
  読み込む E2E と、ファイル追加/削除を検出する CI 変異試験は未実施。

### 5.6 Codec と C ABI

- envelope の magic/version/profile/AIR/revision/body 長、canonical field、
  exact length、trailing bytes 禁止は上流にないアプリ wire 仕様である。
- `codec.rs` の checked reader は、上流型の vector 長を decode 前に
  shape と残り byte へ照合し、確保量を制限する。上流 serde/bincode は
  encode 専用であり、decode には使わない。`codec_v2.rs` は削除済み。
- C ABI は pointer/length/status の境界であり、上流外である。入力上限、
  overlap、NULL、panic 境界、caller-owned buffer はアプリの契約。
- 実施済み: 単一 bounded codec、`validateEncoding` と `verify` の分離、
  `INVALID_WITNESS` / `UNSUPPORTED_PROFILE` / `RESOURCE_LIMIT` の status 分離。

## 6. テストマトリクス

### 6.1 本作業で実行した

| コマンド | 結果 |
|---|---|
| `cargo tree --locked --no-default-features --features plonky3,minimal` | p3 系 18 crate、すべて 0.8.0。`p3-poseidon2` を含む。 |
| `cargo metadata --locked --offline --format-version 1 --no-default-features --features plonky3,minimal` | p3 系 18 package、crates.io 単一 source、`MIT OR Apache-2.0`。 |
| `cargo tree -d --locked --no-default-features --features plonky3,minimal` | p3 系の重複なし。非 p3 の既存 dev 依存重複のみ。 |
| `cargo test --locked --release --lib --no-default-features --features plonky3,minimal plonky3::air` | 4 passed。`air_round_function_matches_upstream_permutation`、`trace_rows_are_valid_and_first_row_digest_matches_compress`、`air_trace_matches_upstream_for_boundary_and_random_states`（境界 + 10,000 状態）、`symbolic_constraint_count_and_degree_match_the_layout`（368 constraints、degree 7、width 372）。 |
| `cargo test --locked --release --lib --no-default-features --features plonky3,minimal` | 146 passed（最終）。 |
| `cargo test --locked --release --lib --no-default-features --features plonky3-verify-only,minimal` | 112 passed。 |
| `cargo test --locked --release --lib`（default full） | 314 passed（非Plonky3回帰）。 |
| `application_uint.rs` / `uint.rs` / `gadget.rs` tests | limb roundtrip、boolean bit拒否、u64/u80/u128 prove/verify を含めて成功。 |

### 6.2 実行したが Plonky3 以外の要因で失敗した

```sh
cargo test --locked --release --no-default-features --features plonky3,minimal
```

`--lib` を付けない全 target 実行では、既存の integration test
（`tests/groth16_prover.rs`、`tests/halo2_*` 等）が minimal feature で
`ark_ff`、`ark_r1cs_std`、`light_poseidon` 等を要求し、コンパイルに失敗する。
これは Plonky3 lib test の失敗ではなく、feature 構成と test target の
既存不整合である。Plonky3 の lib test は `--lib` で実行する。

### 6.3 CI / host 測定（実行済み）

| 項目 | 結果 |
|---|---|
| `ci/test_plonky3.sh`（benchmark 無効） | PASS。WASI smoke、web(node) verify/prove、Nim wrapper を含む。 |
| `ci/test_plonky3_application.sh` | PASS 13項目。web-worker、PocketIC verify-only、fresh consumer、bundle tamper、typed Nim wrapper を含む。 |
| `ci/test_plonky3_minimal_deps.sh` | PASS 17 / FAIL 0。web wasm 2.703 MiB（4 MiB budget 内）。 |
| `ci/test_plonky3_fresh_consumer.sh` / `ci/test_plonky3_bundle_tamper.sh` | PASS。 |
| prove/verify p50/p95、RSS、WASM サイズ、ICP instructions/cycles | `docs/engineering/plonky3-upstream-measurements-103.md` に記録。 |
| 実 Chromium Worker / PocketIC | 実行済み。Worker 4 fixture の prove/verify と PocketIC `status=0` を確認。 |
| fuzz | `codec_fuzz_tests.rs` の property/truncation 回帰は実行。cargo-fuzz 等の長時間キャンペーンは未実行。 |
| WASM サイズの厳密 A/B | 変更前 artifact 不在のため未実施。変更後 2.703 MiB のみ記録。 |
| 独立監査、full-ZK、総合 union bound、Wallet 実台帳 E2E | 未実施。 |

## 7. 未完了・引き継ぎ

| 項目 | 状態 | 次の作業 |
|---|---|---|
| `p3-poseidon2` 直接依存と線形層委譲 | 実装済み・検証済み | 上流更新時に version/SHA/KAT を再照合する。 |
| `p3-poseidon2-air` 採用 | 不採用（B2） | 上流が保守された公開 AIR API を出した場合だけ再評価する。 |
| 単一 bounded codec | 実装済み・検証済み | `codec_v2.rs` を削除し、bincode read path を撤去。codec 16 tests passed。 |
| 上流 `Pad10Sponge` | 実装済み・検証済み | 現行 application profile `0x5033_0003` / revision 1。ネイティブは `Pad10Sponge::hash_iter`、AIR は sentinel/容量パディング/連結を拘束。 |
| 単一 typed engine | 実装済み・検証済み | `engine.rs` の `register` / `prove_body` / `verify_body` を legacy registry と application が共用。本番 `p3_uni_stark::prove/verify` は engine の1箇所。 |
| 整数helper統合 | 実装済み・検証済み | `application_uint.rs` に limb/range/carry/nonzero/canonical helper を集約し `limb.rs` を削除。borrow/u128 statement のみローカル。 |
| FFI status 分離 | 実装済み・検証済み | 3 status を追加し `InvalidWitness` の写像を撤去。Rust/Nim 定数を更新。 |
| Nim typed API | 部分実装 | `Plonky3Proof` / `Plonky3PublicInputs` / `Plonky3Digest` と typed prove/verify/validate を追加。`profile_id`/`revision`/`header_len`/`digest_len`/`max_public_fields` を C ABI introspection し、`abiMatchesRust` で Rust 正本と照合。実証明 Nim E2E と定数の自動生成は未完了。 |
| Merkle/整数 gadget の共通化 | 実装済み | 整数helperは `application_uint.rs` に完全統合。Merkle は hash core を共有し、意味の異なる 1-path/2-path statement は分離維持（branch rule の「無理に統合しない」に従う）。 |
| descriptor provenance | 実装済み・一部検証 | 共有 AIR/gadget 源とディレクトリ watch を追加し、lockfile-only でないことを test。prover/verifier 一致の E2E は未実施。 |
| 性能・配布・host 測定 | 実施（WASM A/Bのみ未実施） | native/verify-only/非Plonky3/外部AIR/Nim 試験、`ci/test_plonky3.sh`、`ci/test_plonky3_application.sh`（Chromium Worker + PocketIC）、fresh consumer、bundle tamper を実行。WASM 2.703 MiB。変更前 artifact 不在のため WASM サイズ A/B のみ未実施。 |

## 8. 再現手順

```sh
cd /application/rustcrypto-ffi

# 依存の整合性
cargo tree --locked --no-default-features --features plonky3,minimal \
  | grep -oE 'p3-[a-z0-9-]+ v[0-9.]+' | sort -u
cargo tree -d --locked --no-default-features --features plonky3,minimal \
  | grep -E '^p3-' || true
cargo metadata --locked --offline --format-version 1 \
  --no-default-features --features plonky3,minimal

# AIR / Poseidon2 の回帰
cargo test --locked --release --lib \
  --no-default-features --features plonky3,minimal plonky3::air -- --nocapture

# Plonky3 lib 全体（integration test target は feature 構成の都合で除外）
cargo test --locked --release --lib \
  --no-default-features --features plonky3,minimal
```

本資料の数値と test 結果は 2026-12-02 の作業ツリー時点である。他の
workstream がテストを追記しているため、件数は再実行時に変わり得る。
未実行の CI・Browser・ICP・性能測定を成功扱いしない。

## 9. AIR framework boundary（Branch 107 / ADR-0108 追補）

本節は §2–§5 のモジュール棚卸しを所有権の観点で更新する。行単位の実装履歴は
書き換えず、今後の標準構成を定義する。決定は
[ADR 0108](../adr/ADR-0108-plonky3-air-framework-boundary.md) を参照する。

- 通常の `plonky3` は汎用 AIR framework である。engine、application、
  descriptor、bounded codec、profile r1、config、security、再利用可能な
  `application_hash` / `application_uint` / `application_merkle` gadget、
  generic FFI / Nim 型を library に残す。
- 完成した `impl Air`、固定 registry、固定 witness/public schema、fixture は
  library に残さない。§4 の `air.rs`（`Poseidon2PreimageAir`）、`merkle.rs`、
  `merkle1.rs`、`chain.rs`、`composite.rs`、`gadget.rs`、`uint.rs` の完成 AIR
  と、`registry.rs` の `AirKind` / `AirSpec` / 9 `*_SPEC` は、独立
  `examples/plonky3-legacy-air` package へ移した。`fixtures.rs` は通常 crate から
  外した。
- 固定 v1 `0x5033_0001` / revision 1、9 AIR、`RCP3PRF1` / `RCP3PUB1` は
  独立 `examples/plonky3-legacy-air` package が所有する。library の
  `plonky3-legacy` feature は削除した。legacy は regression / compatibility 用で
  あり、新しい consumer の標準経路ではない。
- `examples/plonky3-external-air` の DepositLike / Spend と
  `examples/plonky3-nim-ic-verifier` の sample adapter は example / consumer
  所有である。`librust_crypto_ffi_plonky3_app.a` は example bundle であり、
  標準配布物ではない。
- `application_hash` / `application_uint` / `application_merkle` は gadget と
  して library に残すが、特定の 2-path / dummy / 共有 root / 深さ 32 の
  statement は consumer policy として分離する（§5.4 の方向を維持）。
- 新しい AIR の追加・変更は、library のソース変更、固定 ID 追加、Nim の
  case 分岐追加、example bundle の再配布を要求しない。consumer は自分の
  AIR ID / revision / schema / registry / C ABI を所有する。独立 consumer の
  native / Nim verify-only / real WASM 検証は ADR-0108 Phase B と F4 の gate で
  実行し、結果は ADR-0109 に記録する。
- `plonky3` の通常 build と標準 release artifact に固定 AIR / fixture /
  example C ABI が含まれないことは、F4 の boundary gate で検査する。

## 10. F4 — 配布境界・Git consumer・real WASM

Branch 107 の F4 は、上記の所有権を release gate に落とす。最終判断は
[ADR 0109](../adr/ADR-0109-plonky3-air-framework-ownership.md) を参照する。

- `rustcrypto-ffi` の `plonky3-legacy` feature を削除し、固定 v1 の
  AIR / registry / envelope / fixture / C ABI / examples / tests を
  `examples/plonky3-legacy-air` に物理移動した。
- 標準 `rustcrypto-ffi/tools/archives.json` から `plonky3` legacy entry を外した。
  legacy / application / fresh consumer の archive は各 package の extra config
  と明示的な bundle script だけで生成する。
- `ci/test_plonky3_framework_boundary.sh` が package list、feature graph、
  non-test source、archive manifest、Nim install inventory を fail-closed で
  監査する。
- `ci/test_plonky3_external_git_consumer.sh <full-sha>` が公開 Git commit を
  out-of-tree consumer に解決し、`--locked` / `--locked --offline` の native /
  verify-only / Nim verify-only を検査する。ローカル未公開 commit は path gate
  で検証し、Git gate の代用にしない。
- `ci/test_plonky3_fresh_consumer_web.sh` が headless Chromium で fresh AIR の
  proof を生成し、native Rust / Nim verify-only / WASM verifier の相互運用、
  wrong public / wrong AIR / wrong revision / digest mismatch / tamper /
  entropy failure、verify-only artifact の prove export / prover entropy import
  不在を検査する。
- 実装・検証結果は ADR 0109 の Verification status に記録する。未実行の項目を
  成功として扱わない。
