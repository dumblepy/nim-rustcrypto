# ADR 0111 — BN254 field-only 境界と hash profile registry

> **2026-12-11 追補:** #123 の HP-5 unsupported は現行 runtime の状態であり開発禁止ではない。[ADR-0115](ADR-0115-bls12381-hash-profile-review.md) が #124 の experimental 選定・実装を許可する。既存 field/profile ID・codec・legacy 安全性境界は不変。
>
> **2026-12-15 追補（Stage C / 0.4.0、歴史）:** 初版 0.4.0 では `bn254_field` /
> `poseidon` / `poseidon2` を標準 bundle 外の opt-in とし、`field_profile` は pure
> codec として ID=1 validation を提供するとした。この opt-in 構成は下記追補により
> superseded である。
>
> **2026-12-18 追補（Stage D 完了 / 0.4.0 breaking cutover、#129）:** Branch 129 は
> BN254 の独立 opt-in と BN254 依存 backend の完全削除を実装した。現行契約は次のとおり:
> - **field-only legacy は REMOVED:** Cargo feature `bn254-field-only` / `bn254-legacy`、
>   Nim define `rustcryptoBn254FieldOnly` / `rustcryptoBn254Legacy`、modules
>   `poseidon` / `poseidon2`、archives `poseidon` / `poseidon2` と退役 C ABI / R1CS /
>   Halo2 gadget / fixture / asset は削除済み。旧 define は warning + 明示 compile-time
>   error、旧 module は removed 診断、旧 feature は unknown feature、旧 C ABI root の
>   link は失敗する。動作する legacy shim / silent fallback はない。
> - **ID=1 pure codec は標準に保持:** `field_profile` archive / C ABI は ECDLP 非依存の
>   純粋な canonical codec として標準 bundle に残り、BN254 Fr 32B BE の profile ID=1
>   validation を提供する。`field_profile.rs` は BN254 backend / `ark-bn254` /
>   `bn254` / `bn254_field` archive を import・link・呼び出しず、hash / curve / proof
>   backend ではない。ID=1 validation は退役 proof/hash profile の受理を意味しない。
> - **HP-1 / HP-2 は REMOVED:** Poseidon/BN254 と Poseidon2/BN254 は削除され、現行の
>   hash 選択肢ではない。新規 hash/Merkle/PRF/circuit は **HP-4 Goldilocks/Plonky3
>   `Plonky3Backend[P]`** を第一候補、**HP-3 Pasta/Zakura**（`Zakura.poseidonPreimageDigest`
>   等）を第二候補とする。HP-5 BLS12-381 hash は experimental / provisional で未検証
>   項目がある。旧 BN254 digest を新 profile へ cast / reduce / truncate / 反転 /
>   再解釈してはならない。
> - **独立 BN254 基本機能のみ保持:** Cargo `bn254`（`minimal,bn254` 最小）、Nim
>   `-d:rustcryptoBn254`、modules `bn254` / `bn254_field`、archives `bn254` /
>   `bn254_field`（独立 minimal は共有 `field_profile` + `common` の計 4 archive）、
>   asset `rustcrypto-ffi-bn254-v<version>-<target>.tar.gz` + `.sha256`、Nimble
>   `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`。既存 Fr/G1/G2 canonical
>   契約は不変、新規 arithmetic / pairing / 署名 / proof API は追加しない。
> - 正規移行先は Plonky3 HP-4、Zakura HP-3、BLS12-381 v2（experimental fallback）。
>   詳細は [v0.4.0 release notes](../releases/v0.4.0.md)、
>   [migration guide](../migration-bn254-field-profiles.md)、
>   [Stage D inventory](../engineering/bn254-stage-d-inventory.md)、
>   [Stage D evidence](../engineering/bn254-stage-d-evidence.md)、
>   [hash-profiles.md](../hash-profiles.md)、[field-profiles.md](../field-profiles.md)。
> - 本文中の `bn254-field-only` feature、`poseidon` / `poseidon2` archive、327 passed、
>   full 構成等は 2026-12-10 時点の **歴史的設計記録** であり現行仕様ではない。


状態: **Historical design（Branch 123、2026-12-10） + 2026-12-18 追補で 0.4.0 Stage D 削除契約へ更新。production / 実資産用途は未承認、独立監査なし）**

日付: 2026-12-10（更新: 2026-12-18）

関連:

- Branch 123 ルール
  `123-security-共通設計実装-bn254-field-only-poseidonposeidon2-と-curve-proof-依存の分離新-profile-のハッシュ移行`
- 親 Issue #115（BN254 廃止・移行の共通方針）
- #119（Groth16 の採否）、#122（Pasta IPA capability）
- [docs/field-profiles.md](../field-profiles.md)（field profile の規範表）
- [docs/hash-profiles.md](../hash-profiles.md)（hash profile matrix）
- [docs/migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md)（consumer 向け移行ガイド）
- [docs/engineering/bn254-field-hash-inventory.md](../engineering/bn254-field-hash-inventory.md)（H0 棚卸し）
- [docs/engineering/hash-profile-kat.md](../engineering/hash-profile-kat.md)（KAT schema と実行状態）
- [docs/engineering/bn254-field-only-evidence.md](../engineering/bn254-field-only-evidence.md)（コマンド・結果 evidence）
- [docs/bn254.md](../bn254.md) / [docs/poseidon-bn254.md](../poseidon-bn254.md) / [docs/poseidon2-bn254.md](../poseidon2-bn254.md)
- [docs/zkp-dependencies.md](../zkp-dependencies.md)
- [ADR 0097](ADR-0097-per-algorithm-ffi-archives.md)（方式別 archive 分割）
- [ADR 0110](ADR-0110-groth16-bls12381.md)（BLS12-381 の experimental profile）
- H4 FRI の外部 hash / transcript 分離は ADR-0112（別 ADR、本 ADR の対象外）が担当する。本 ADR は H4 を決定しない。

参照基準 commit: `d44f2c348607f07e69f1f94812bd60fc3f49278e`（以下 `d44f2c3`）。

## Context

2026-12-06 に Ethereum Foundation は BN254 の安全性に関する警告を公開した
（`https://blog.ethereum.org/en/2026/12/06/bn254-security-warning`）。本リポジトリは
この警告を、AI による具体的な攻撃手法や BN254 の完全解読が公開実証されたという
主張としてではなく、**BN254 を新規資産用途の安全性前提にしない**という予防的な
移行判断として扱う。

重要な区別:

- BN254 の G1/G2 上の ECDLP と pairing に依存する proof（Groth16、PLONK、KZG など）と、
  BN254 `Fr` 上の hash（Poseidon / Poseidon2）は同じ攻撃面ではない。
- Poseidon/Poseidon2 の permutation は field 演算と定数で定義され、**曲線の ECDLP を
  使わない**。したがって「BN254 曲線への警告」だけを理由に、既存の BN254 `Fr` hash の
  出力を破壊された・無効であると宣言しない。
- 一方で、BN254 を新規資産の安全性根拠にすることはしない。hash が ECDLP 非依存で
  あることは、Poseidon の代数解析、capacity、arity、domain separation、実装の正しさ、
  独立監査を代替しない。
- field-only の分離は、**curve/proof backend をリンクせずに field codec と hash を
  使えるようにする依存境界**の設計であり、暗号学的な安全性の向上を意味しない。

`d44f2c3` 時点の実装では、`rustcrypto-ffi/src/bn254.rs` が `Fr` / `Fq` / G1 / G2 を
同じ module と `bn254` archive に持ち、`poseidon` / `poseidon2` archive はその
`bn254` archive に依存する。Poseidon2 の Halo2 回路は `halo2_ipa` archive が所有し、
Pasta Poseidon と Plonky3 Poseidon2 は opt-in の proof namespace に属する。
この構造では、hash だけを必要とする consumer も curve 検証 object と同じ archive
closure を引き受ける。本 ADR は、この closure を**契約として分離**し、legacy KAT と
既存 wire を維持したまま新しい field/hash profile を追加する。

## Status and non-claims

- 本 ADR と関連文書は **experimental** な設計契約である。
- **production-ready、監査済み、mainnet 承認済みではない。** Gate D
  （独立暗号レビュー・第三者監査・実回路監査・release approval）は未了である。
- 本 ADR は、BN254 の既存 proof API を新しい方式へ暗黙に切り替えない。
- BN254 Fr hash が ECDLP 非依存であることは、128-bit security の証明ではない。
- 単一の約 254/255-bit field element を digest とする構成の generic collision 上限は
  約 127.5 bit である。128-bit の厳格要件を主張するには、出力長・capacity・
  パラメータ・代数解析・実装を分けて独立に評価する。preimage/PRF の困難性と
  collision の困難性を混同しない。
- 本 ADR に性能測定値、fuzz 結果、cross-profile の実行結果、独立監査結果は含まれない。
  実行していない検証を PASS と記さない。
- 基準 commit `d44f2c3` の追跡ファイルには、本 ADR が固定する新しい
  `bn254-field-only` feature、`bn254_field` / `field_profile` archive、新しい C ABI は
  まだ存在しない。本ブランチで **Rust / Nim / archive / tests に実装済み** であり、
  実行した検証は [engineering/hash-profile-kat.md](../engineering/hash-profile-kat.md)
  に記録する。未実行の target・fuzz・独立監査を PASS として扱わない。

## Decision（Branch 123 設計記録 — 2026-12-18 追補で現行仕様は上記のとおり）

### 1. feature / ABI / archive の境界（歴史: `bn254-field-only` は削除済み）

1. 新 Cargo feature `bn254-field-only` を追加する。field-only ビルドの正規コマンドは
   次とする。

   ```sh
   cd rustcrypto-ffi
   cargo build --locked --release --lib --no-default-features \
     --features bn254-field-only
   ```

   `bn254-field-only` は BN254 `Fr` の canonical codec と Poseidon/Poseidon2 hash を
   提供し、BN254 G1/G2、Groth16、PLONK、Halo2、Plonky3、Zakura の proof root を
   含めない。

2. 新 archive `bn254_field` と `field_profile` を追加する。
   - `bn254_field`: BN254 `Fr` の field-only codec/validation roots。
   - `field_profile`: 複数 field の canonical length/validation roots。
   - Poseidon/Poseidon2 の archive は `bn254_field` に依存してよいが、`bn254`
     （G1/G2 を含む curve archive）や Groth16/Halo2 の archive に依存してはならない。
   - `bn254_field` は `bn254` に依存しない。`bn254` 側が `bn254_field` の helper を
     再利用する場合も、依存方向は curve → field の一方向に固定する。

3. 新 C ABI を追加する。既存 status 番号を再利用せず、追加のみ行う。

   ```c
   int rustcrypto_bn254_field_fr_validate(const uint8_t *input, size_t input_len);
   uint32_t rustcrypto_bn254_field_profile_id(void);      /* == 1 */
   uint32_t rustcrypto_bn254_field_codec_version(void);   /* == 1 */
   size_t rustcrypto_field_profile_canonical_len(uint32_t profile_id);
   int rustcrypto_field_profile_validate(
       uint32_t profile_id, const uint8_t *input, size_t input_len);
   ```

   `rustcrypto_bn254_field_fr_validate` は既存
   `rustcrypto_bn254_fr_validate` と同じ受理意味を持つが、curve archive を要求しない。
   既存 root の意味・wire・status は変更しない。

### 2. canonical codec と field profile

BN254 `Fr` の canonical codec は **32 byte big-endian**、modulus は

```text
0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
```

である。値が modulus 以上、負数（符号付き表現）、長さ不正、trailing bytes は拒否し、
**暗黙の mod reduction を行わない**。reduction が必要な場合は、validate とは別の
明示 API として設計する。validate/canonical codec の内部で reduction してはならない。

Field profile registry を次で固定する。modulus・encoding・length の完全な表は
[docs/field-profiles.md](../field-profiles.md) を single source of truth とする。

| ID | field | encoding | length | 状態 |
|---:|---|---|---:|---|
| 1 | BN254 `Fr` legacy | 32B big-endian | 32 | supported |
| 2 | Pasta `Fp` | 32B big-endian | 32 | supported |
| 3 | BLS12-381 scalar | 32B big-endian | 32 | supported |
| 4 | Goldilocks | 8B little-endian | 8 | supported |
| その他 | 未知 profile | — | — | unsupported / fail closed |

未知 profile は `unsupported profile` として fail closed する。`canonical_len` は
未知 profile に対して `0` を返す。profile 間の暗黙変換、endianness の自動判定、
別 profile の modulus での再解釈を行わない。

### 3. Hash profile registry

既存実装を維持し、新規の自作ハッシュを追加しない。registry は次の 5 項目を
文書上で固定する。完全な matrix は [docs/hash-profiles.md](../hash-profiles.md) を
single source of truth とする。

| HashProfile ID | profile | 状態 | 推奨用途 |
|---:|---|---|---|
| 1 | Poseidon BN254 / Circom-compatible `light-poseidon` 0.4.1 `bn254_x5` | implemented（native Rust/Nim/WASM） | legacy Circom/BN254 互換。新規資産の安全性根拠にしない |
| 2 | Poseidon2 BN254 / Noir/Barretenberg（`t=4`, rate 3, capacity 1, `R_F=8`, `R_P=56`） | implemented（native Rust/Nim/WASM/R1CS/Halo2） | legacy Noir/Barretenberg 互換。新規資産の安全性根拠にしない |
| 3 | Poseidon Pasta `P128Pow5T3`（Zakura upstream、width 3 / rate 2、既存固定 arity 2 circuit） | implemented（opt-in `zakura`; native Rust + circuit、Nim FFI digest） | Pasta IPA 系の条件付き候補。独立評価と監査が前提 |
| 4 | Poseidon2 Goldilocks（Plonky3 p3 0.8.0、width 12 / rate 8 / capacity 4、digest 4、8+22 rounds） | implemented（opt-in `plonky3`; native Rust + constraints） | Plonky3/FRI 系の条件付き候補。128-bit は独立評価 |
| 5 | BLS12-381 `Fr` hash | **unsupported** | 上流の reviewed parameter set + gadget が確認できないため提供しない。#119 の採否に反映する |

Hash profile は、field modulus/encoding、permutation、width/rate/capacity、出力長、
exponent/rounds、定数 provenance、padding/arity/domain separation、byte→field の
単射性、security assumption、native/circuit adapter、version を固定する。
同じ field でも profile が異なれば digest は相互運用できない。

BLS12-381 `Fr` hash は現行 runtime で unsupported。#124 は ADR-0115 に従い上流 profile を選定して experimental 実装する。BN254 定数の変換、round 削減、独自 sponge は禁止。

### 4. Legacy の維持

- 既存 Circom/Noir/Barretenberg KAT、既存 wire、既存 C ABI、既存 Nim API の意味を
  変更しない。legacy field profile（ID 1）で維持する。
- 旧 profile は明示 legacy opt-in であり、新 profile へ silent fallback しない。
- 既存 BN254 proof API は deprecated な legacy であり、旧 proof の検証成功は
  **履歴互換**であって、新規発行・支出認可の根拠にしない。旧 proof の再帰ラップで
  安全性は回復しない。
- `full` の互換性切替・削除は #115 の責務であり、本 ADR は行わない。

### 5. 推奨 profile と禁止事項

- 新規 ZKP では、その proof system が実際に検証する field/curve/circuit 固有の
  hash profile を使う。BN254 Poseidon の digest を別 field の値として cast/reduce
  しない。
- Pasta は既存 upstream `P128Pow5T3` を優先し、未検証の手製 sponge を追加しない。
  既存 arity/domain を拡張する場合は upstream API と仕様に従う。
- Goldilocks は既存 Plonky3 Poseidon2（width 12 / rate 8 / capacity 4、digest 4）
  を baseline として維持し、最新解析・hiding/soundness を別途レビューする。
- BN254 定数の modulus 変換、独自パラメータ、round 削減を禁止する。
- 128-bit を名乗る場合は、出力/容量・generic collision bound・代数解析・量子コストを
  分けて評価する。単一 field element digest の 127.5-bit generic bound を
  128-bit と表示しない。

## Consequences

### 正の影響

- hash だけを必要とする consumer が、G1/G2・proof backend・prover RNG を
  archive closure に含めずに済む。verify-only / browser / canister の依存監査が
  小さくなる。
- field codec の受理規則が profile ごとに明示され、endianness や modulus の
  暗黙変換による cross-profile 混用を防げる。
- legacy KAT を維持したまま、Pasta/Goldilocks の既存 upstream 実装を
  条件付き候補として公開できる。
- BLS12-381 `Fr` hash の未提供理由を明示し、未レビューの parameter set を
  実装してしまうリスクを避けられる。

### 負の影響・制約

- archive と feature が増え、manifest・symbol ownership・link order の検証対象が
  増える。`bn254_field` と `bn254` の重複 root を作らないよう、ownership を
  一意に保つ必要がある。
- field profile ごとに canonical 規則が異なるため、consumer は入力の profile を
  明示する必要がある。誤った profile の指定は fail closed になり、旧 API の
  「同じ 32 bytes だから通る」という運用はできない。
- Poseidon/Poseidon2 の digest は profile/domain/arity に依存する。note commitment、
  nullifier、Merkle root、state の互換性は自動では保たれない。
- 128-bit の厳格要件は、既存の単一 field digest だけでは満たせない可能性がある。
  別 upstream profile や出力拡張が必要になる場合がある。

## H0 inventory 要約

詳細は [docs/engineering/bn254-field-hash-inventory.md](../engineering/bn254-field-hash-inventory.md)
を参照する。基準 commit `d44f2c3` の静的棚卸しの要約:

- `rustcrypto-ffi/src/bn254.rs`: `Fr` codec は field only、`Fq` / G1 / G2 は
  curve proof 側。現状は同一 module/archive のため、hash consumer も curve object を
  引き受ける。
- `rustcrypto-ffi/src/poseidon.rs`: field only の BN254 Poseidon1。`bn254.rs` の
  `Fr` helper と `light-poseidon` に依存する。
- `rustcrypto-ffi/src/poseidon2.rs`: field only の BN254 Poseidon2。定数は vendoring
  済みで runtime の `pso-poseidon` 依存はない。
- `poseidon1_halo2.rs` / `poseidon2_chip.rs` / `poseidon2_gadget.rs` /
  `poseidon2_halo2.rs`: circuit/fixture 側。production の field-only API ではない。
- `zakura/*`: Pasta proof/circuit 側。opt-in `zakura`。Poseidon `P128Pow5T3` は
  upstream gadget と circuit に属する。
- `plonky3/*`: Goldilocks STARK/Poseidon2 側。opt-in `plonky3`。hash native 実装と
  constraint 実装を持つが、proof backend と同じ feature/archive に属する。
- Nim `src/rustcrypto/algorithm/ffi/*`: raw FFI 宣言。`poseidon` / `poseidon2` は
  現在 `bn254` archive を link する。新 field-only では `bn254_field` に付け替える。
- archive ownership: `bn254` は G1/G2 を含む curve archive、`poseidon` /
  `poseidon2` はそれを共有する。`halo2_ipa` は Poseidon2 Halo2 circuit root を所有し、
  `plonky3` / `zakura` は optional bundle である。

基準 commit 時点の `cargo metadata` / `cargo tree` / `nm` は本 ADR 作成では
実行していない（**NOT RUN**）。表の分類は追跡ファイルの静的読解に基づく。
実行結果を装わない。

## H1–H3 / H5 / H6 の実装・検証範囲

### H1 field abstraction（実装済み）

- 明示 `FieldProfile`（Rust `src/field_profile.rs`、Nim `algorithm/field_profile`）
  と checked decode/encode helper を追加した。
- BN254 `Fr` 32B BE、Pasta `Fp` 32B BE、BLS12-381 scalar 32B BE、Goldilocks
  8B LE を固定した。
- modulus 以上、負数、長さ不正、trailing bytes、limb overflow を拒否する。
- reduction API と validate API を分離した。validate は reduction しない。
- 新 field-only feature/archive は G1/G2 と proof roots を必要としない。
  `src/bn254_field.rs` を分離し、`poseidon` / `poseidon2` の参照を
  `bn254_field` に付け替えた。
- `ark-bn254` が field-only ビルドに残る理由は、BN254 `Fr` の field arithmetic と
  `light-poseidon` の型互換のためである。crate 名の禁止ではなく、**reachable な
  curve/proof code を archive closure から除く**ことで分離を判定した。

### H2 hash profile

- [docs/hash-profiles.md](../hash-profiles.md) の matrix を固定する。
- 既存の Poseidon1 BN254、Poseidon2 BN254、Pasta `P128Pow5T3`、Poseidon2
  Goldilocks を維持する。
- BLS12-381 `Fr` hash は unsupported とする。
- profile 間の cross-rejection と cast/reduce 禁止を明記する。

### H3 KAT / API（実装・実行済みの範囲）

- [docs/engineering/hash-profile-kat.md](../engineering/hash-profile-kat.md) の
  schema を固定した。
- 既存 KAT の所在を記録し、新 field profile の edge case（0, 1, p-1, p, p+1、
  wrong endian/arity/domain、all-zero、wrong profile、limb overflow）を Rust/Nim に
  追加した。実行結果は KAT 文書に記録する。
- native と gadget が同じバグを持ち得るため、upstream が独立に生成した vector または
  differential test を必須とする。自己生成 vector だけで一致を主張しない。
- 旧 Circom/Noir vector は更新せず legacy regression として維持した。
- field-specific marker は既存の `PoseidonBn254` / `Poseidon2Bn254` を維持し、
  `Bn254Field` / `FieldProfile` を追加した。Pasta は既存 `Zakura`、Goldilocks は
  既存 `Plonky3Backend` の profile を使う。対応 field/operation がない場合
  （BLS12-381 `Fr` hash）は unsupported とする。

### H5 regression

既存の regression 対象を維持する。実行コマンドはリポジトリの既存 script の引数と
prerequisites を確認してから使う。

```sh
# Rust
cd rustcrypto-ffi
cargo test --locked --lib poseidon
cargo test --locked --lib poseidon2

# Nim（repo root）
nimble test -y   # 既存 workflow の正規コマンド。部分実行を PASS としない

# archive / wasm / isolation
bash ci/test_archive_split.sh
bash ci/test_poseidon2_wasm.sh
bash ci/test_poseidon2_halo2_wasm.sh
bash ci/test_plonky3.sh
bash ci/test_plonky3_framework_boundary.sh
bash ci/test_plonky3_minimal_deps.sh
bash ci/test_zakura_isolation.sh
```

新 field-only consumer が curve/prover archive をリンクしないことは、manifest の
dependencies/linkOrder と final symbols（`nm` / `llvm-nm`）の両方で確認する。

2026-12-10 に実行した範囲:

- `cargo test --locked --lib`: **327 passed / 0 failed**（default `full`）。
- `cargo test --locked --no-default-features --features bn254-field-only --lib`:
  **42 passed / 0 failed**。
- `cargo check --locked --lib --no-default-features --features bn254-field-only
  --target wasm32-unknown-unknown`: **成功**。
- `cargo build --locked --release --lib --no-default-features
  --features bn254-field-only --target wasm32-wasip1`: **成功**。
- `ci/test_poseidon1_wasm.sh` の field-only `wasm32-wasip1` Node WASI KAT:
  **成功**（HP-1）。
- `nimble test -y`: **全 suite 成功**。
- `bash ci/test_archive_split.sh`: **passed**（native / wasm manifests、
  sha256-only / multi-algorithm / umbrella consumers）。
- `bash ci/test_field_profiles.sh`: **passed**。manifest で `poseidon` /
  `poseidon2` が `bn254_field` に依存し `bn254` に依存しないこと、archive と fresh
  field-only consumer に G1/G2・Groth16・Halo2・PLONK root が無いことを確認。
- `cargo test --locked --features zakura --lib zakura`: **49 passed / 0 failed**
  （HP-3 の native / circuit）。
- `cargo test --locked --no-default-features --features plonky3 --lib plonky3`:
  **45 passed / 0 failed**（HP-4 の native / constraint）。
- `bash ci/test_poseidon2_wasm.sh`: **passed**（HP-2 の native smoke、
  `wasm32-wasip1` Node WASI、`wasm32-unknown-unknown` WebAssembly）。
- `bash ci/test_poseidon1_wasm.sh`: **passed**（HP-1 の native / WASI /
  `wasm32-unknown-unknown`）。
- `bash ci/test_zakura_isolation.sh`: **passed**（minimal,zakura の archive 分離）。
- `bash ci/test_zakura.sh`: **passed**（Rust 74+33+4+1、Nim 11/11、Poseidon
  preimage prove/verify）。
- `bash ci/test_plonky3_application.sh`: **20 PASS / 0 FAIL / 1 SKIP**
  （Nim application、real Web Worker、PocketIC、WASM、fresh consumer）。
  SKIP は external Git consumer のみ（`PLONKY3_EXTERNAL_GIT_SHA` 未設定）。
- `bash ci/test_plonky3_minimal_deps.sh`: **17 PASS / 0 FAIL / 0 SKIP**。
- `bash ci/test_release_consumer.sh`: **passed**（3 target を isolated Nimble install し、
  `sha256 + halo2` consumer が `verification: true`）。
- macOS arm64 と性能値（desktop/mobile/ICP の p50/p95、instructions、cycles）は
  NOT MEASURED。機能 PASS を性能保証として扱わない。
  実行していない target を PASS としない。既存文書の過去の測定を今回の PASS として
  流用しない。

### H6 migration guide

- [docs/migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md) を
  公開する。
- note commitment、nullifier、Merkle root、state は field/hash 変更で変わる。
- 旧 digest を新 field に cast/reduce しない。
- 新しい pool/profile/tree/domain と独立した承認・移行根拠は consumer が設計する。
- ライブラリの責務は canonical codec、fixture、descriptor/domain spec、
  fail-closed verification まで。資産移行の実装・旧 proof 単独承認・自動 root 変換は
  行わない。

### H4（参照のみ）

FRI の外部 PCS Merkle / Fiat–Shamir を SHA-256/Keccak 等へ分離する PoC は
ADR-0112（別 ADR、本 ADR の対象外）の担当である。
本 ADR は Poseidon2 Goldilocks の hash profile を維持するだけで、FRI の
transcript/hash 構成を決定しない。H4 の新 profile は独立 review 前は experimental
であり、本 ADR の field-only 分離と混同しない。

## 未完了・NOT MEASURED

実装済み: `bn254-field-only` feature、`bn254_field` / `field_profile` archive、
新 C ABI、Nim `Bn254Field` / `FieldProfile` API、canonical edge case の Rust/Nim
テスト、archive / fresh consumer の symbol 分離。

未完了・未測定:

- macOS arm64、ICP verify-only での本 feature の実測。field-only の
  wasm32-wasip1 は HP-1 runtime KAT までで、他 operation は未実行。
- performance 値（desktop/mobile/ICP の p50/p95、instructions、heap、cycles、
  proof/public bytes）。PocketIC / Chromium Worker の機能 PASS はあるが、
  性能目標の測定ではない。
- `cargo metadata --locked` と `cargo tree --locked --no-default-features -e features`
  は実行済み。証跡は
  [bn254-field-only-evidence.md](../engineering/bn254-field-only-evidence.md) に要約。
- fuzz、resource exhaustion、malformed 入力の長時間試験。
- HP-3 の WASM/browser/ICP、HP-4 の macOS/mobile、HP-1/2 の追加 cross-target。
- 128-bit 厳格要件の独立評価、Poseidon/Poseidon2 の最新代数解析、
  preimage/PRF と collision の分離評価。
- 独立暗号レビュー、第三者監査、実回路監査、Gate D。
- BLS12-381 `Fr` hash の reviewed parameter set / gadget の確認。#119 の採否判断。

**NOT MEASURED / NOT RUN を PASS と表示しない。**

## Rollout / rollback

### Rollout

1. 既存 legacy はそのまま opt-in で維持する。既定 `full` の切替は #115 で行う。
2. 新 profile は `bn254-field-only` または方式別 opt-in feature で明示的に選ぶ。
3. consumer は profile ID/version、field modulus/encoding、hash profile、
   domain separation、arity、circuit/params/VK digest を manifest に固定する。
4. 新規発行・新規 pool・新規 tree は新 profile のみを使う。旧 root との
   自動変換・silent fallback を行わない。
5. 監査・性能・cross-target の gate が完了するまで experimental と表示する。

### Rollback

- 新 profile に問題が見つかった場合、その profile の利用を停止し、legacy へ
  **暗黙に戻さない**。呼出側が明示的に legacy を選ぶ。
- legacy への rollback は履歴 proof の検証互換のためであり、新規発行・支出認可の
  根拠にはしない。
- 旧 digest を新 field に cast/reduce したデータを rollback で再利用しない。
- 資産・note/root/nullifier の移行 rollback は consumer の独立した手順と承認で行う。
  ライブラリは移行を実行しない。

## References

- Ethereum Foundation, BN254 security warning, 2026-12-06.
- CFRG pairing-friendly curves draft-16
  （`https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/`）。
  従来推定の参照であり、別曲線の無条件の安全を主張しない。
- `light-poseidon` 0.4.1（crates.io、Apache-2.0）。
- Noir `bn254_blackbox_solver` tag `v1.0.0-beta.22`（Apache-2.0）。
- `pso-poseidon` 0.5.0（MIT、定数の取得元。runtime 依存ではない）。
- `p3-*` 0.8.0（MIT OR Apache-2.0、Plonky3）。
- `zakura-halo2-*` 4.0.0（MIT OR Apache-2.0、Pasta/Poseidon `P128Pow5T3`）。
- 本リポジトリの [docs/zkp-dependencies.md](../zkp-dependencies.md) と
  `rustcrypto-ffi/Cargo.lock`。
