# BN254 field/hash inventory（H0 棚卸し）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **履歴記録（基準 commit `d44f2c3`、Stage C 前）:** 本文の 34 archives /
> default full 327 passed は当時の値。0.4.0 breaking cutover（#129）では BN254
> proof/hash backend（`poseidon` / `poseidon2` 等）と旧 `bn254-field-only` /
> `bn254-legacy` 経路は**完全削除**され、独立 BN254 standalone（Fr codec + G1/G2
> validation のみ）が opt-in で残る。標準 bundle は 24 algorithm + `common`
> （25 archive）。現行契約は [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md)、
> 実行結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。

基準 commit: `d44f2c348607f07e69f1f94812bd60fc3f49278e`（`d44f2c3`）

この文書は Branch 123 / 親 Issue #115 の **H0 棚卸し** である。BN254 field と
Poseidon/Poseidon2、curve、circuit、Nim FFI、archive ownership を
「curve proof / field only / fixture / transitive-unused」に分類し、field-only
分離の対象と、現行 archive closure の事実を記録する。

## 0. 方法と限界

- 基準 commit の **追跡ファイルの静的読解** に基づく。
- 本作業中に作業ツリーへ並行実装が追加されている場合があるが、本棚卸しは
  基準 commit `d44f2c3` の追跡内容を対象とし、並行変更の完成を前提にしない。
- 次は **実行していない（NOT RUN）**。
  - `cargo metadata --locked --format-version 1`
  - `cargo tree --locked --no-default-features -e features`
  - `nm` / `llvm-nm` による final symbol closure
  - `cargo test` / `nimble test` / archive split script
- したがって、依存の到達可能性や symbol の最終的な有無は、静的な import /
  module / archive 定義からの**推定**であり、実測値ではない。実測と書かない。
- 本作業では Rust/Nim の KAT を PASS 確認していない。実行状態は
  [hash-profile-kat.md](hash-profile-kat.md) に NOT RUN として記録する。

分類の意味:

| 分類 | 意味 |
|---|---|
| curve proof | G1/G2、pairing、curve 検証、または proof backend（Halo2/Groth16/Pasta IPA/STARK）に到達する code。field-only archive から除外する対象 |
| field only | field arithmetic / canonical codec / field hash。curve G1/G2 や proof root を必要としない |
| fixture | 回路、gadget、テスト vector、比較用 demo。production の field-only API ではない |
| transitive-unused | 現行 closure には含まれるが、その consumer の意味的な処理では使われないもの。分離後に落とす候補 |

## 1. Rust source inventory

| path | 主な内容 | 分類 | 現行 archive / feature | 備考 |
|---|---|---|---|---|
| `rustcrypto-ffi/src/bn254.rs` | BN254 `Fr` / `Fq` codec、G1/G2 validation、legacy `rustcrypto_bn254_*_validate` | `Fr` は field only、`Fq` / G1 / G2 は curve proof | `bn254`（`full`） | 1 module に field と curve が同居。`Fr` helper は Poseidon/Poseidon2 が利用。`Fq` は G1/G2 の座標用 |
| `rustcrypto-ffi/src/poseidon.rs` | Poseidon1 BN254 / `light-poseidon` 0.4.1 `bn254_x5`、C ABI `rustcrypto_poseidon_bn254_hash` | field only | `poseidon`（`full`） | `bn254.rs` の `fr_from_be` / `fr_to_be` と `light-poseidon` に依存。curve G1/G2 は使わない |
| `rustcrypto-ffi/src/poseidon2.rs` | Poseidon2 BN254（width 4 / rate 3 / capacity 1、`R_F=8`、`R_P=56`）、Noir sponge、vendored constants、C ABI permute/hash | field only | `poseidon2`（`full`） | 定数は `pso-poseidon` 0.5.0 経由で vendoring。runtime の `pso-poseidon` 依存なし。curve G1/G2 は使わない |
| `rustcrypto-ffi/src/poseidon1_halo2.rs` | Poseidon1 の Halo2 comparison gate | fixture | `full` / `halo2_ipa` | 登録済み production circuit ではない。比較用 |
| `rustcrypto-ffi/src/poseidon2_chip.rs` | Poseidon2 Halo2 chip | fixture / circuit | `full` / `halo2_ipa` | Halo2 proof backend 側 |
| `rustcrypto-ffi/src/poseidon2_gadget.rs` | Poseidon2 の R1CS gadget | fixture / circuit | `full` | native hash と同じ定数・round を使う。proof 側の adapter |
| `rustcrypto-ffi/src/poseidon2_halo2.rs` | Poseidon2 Halo2 circuit、arity `0x100+n` | fixture / circuit | `halo2_ipa` | `poseidon2` archive ではなく `halo2_ipa` が root を所有する |
| `rustcrypto-ffi/src/zakura/circuits.rs` | Pasta IPA の cubic / Poseidon preimage / Merkle 等、`P128Pow5T3` | curve proof（Pasta IPA circuit） | `zakura`（opt-in） | width 3 / rate 2、preimage は `ConstantLength<2>`、native digest helper あり |
| `rustcrypto-ffi/src/zakura/gadget_circuits.rs` | note commitment / nullifier / Merkle 等の Pasta gadget circuit | curve proof（Pasta IPA circuit） | `zakura`（opt-in） | `ConstantLength<3>` / `<4>` 等。HP-3 の fixed arity 2 と混同しない |
| `rustcrypto-ffi/src/zakura/codec.rs` / `profile.rs` / `registry.rs` / `ffi.rs` | Pasta IPA の codec、profile、circuit registry、FFI | curve proof | `zakura`（opt-in） | Pasta field/curve と proof 形式を含む |
| `rustcrypto-ffi/src/plonky3/hash.rs` | Goldilocks Poseidon2 width 12 permutation（p3 0.8.0） | field only（primitive） | `plonky3`（opt-in） | native primitive は field 的だが、新 field-only archive には含めない。proof feature と同居 |
| `rustcrypto-ffi/src/plonky3/poseidon2_constraints.rs` | Poseidon2 width 12 の constraint core | fixture / circuit | `plonky3`（opt-in） | STARK/AIR 側 |
| `rustcrypto-ffi/src/plonky3/application_hash.rs` | application sponge / Merkle compression、domain increment | curve proof（STARK backend 依存） | `plonky3`（opt-in） | Goldilocks hash を proof backend の framing で使う |
| `rustcrypto-ffi/src/plonky3/profile.rs` / `config.rs` / `security.rs` / `engine.rs` 等 | STARK profile、FRI、security accounting、engine | curve proof（STARK backend） | `plonky3`（opt-in） | H4 の FRI 分離は ADR-0112 の担当 |
| `rustcrypto-ffi/src/lib.rs` | module gating と C ABI 定数 | 境界 | `full` / optional features | 基準 commit では `bn254` / `poseidon` / `poseidon2` は `full` gate。新 field-only feature は未反映 |

補足:

- `plonky3` の個別ファイルの分類は次のとおり。`profile.rs` は profile 定数/
  descriptor、`config.rs` は FRI/PCS config、`security.rs` は security accounting、
  `poseidon2_constraints.rs` は circuit constraint、`application_hash.rs` は
  application sponge/Merkle、`hash.rs` は native Poseidon2 permutation である。
  いずれも opt-in `plonky3` bundle に属し、新 field-only BN254 archive には
  含めない。
- `bn254.rs` の `Fr` は field-only の canonical codec として分離対象である。
  ただし現行ファイルは `ark_bn254::{Fq, Fq2, G1Affine, G2Affine}` と `ark-ec` を
  import するため、**file 全体を field-only archive に置くことはできない**。
  field-only では `bn254_field.rs` のような分離 module と、`ark-ff` /
  `ark_bn254::Fr` の範囲に閉じた code が必要になる。
- `poseidon.rs` / `poseidon2.rs` は意味的には curve 非依存だが、基準 commit では
  `bn254` archive の `Fr` helper を共有するため、archive closure は `bn254` を
  含む。`transitive-unused` として G1/G2/Fq の curve object を引き受ける。
- `poseidon2_halo2.rs` の C ABI root は `halo2_ipa` archive が所有する。
  `poseidon2` archive は Halo2 proof backend を含まない。
- Plonky3 の `hash.rs` は Goldilocks Poseidon2 の native primitive だが、
  `plonky3` feature 全体（STARK/FRI）と同じ bundle にある。field-only の
  BN254 hash とは別 profile であり、相互運用しない。

## 2. C ABI roots

| root | 意味 | 所有者（基準 commit / 契約） | 分類 |
|---|---|---|---|
| `rustcrypto_bn254_fr_validate` | legacy BN254 `Fr` canonical validate | `bn254` | field only（curve archive 内） |
| `rustcrypto_bn254_g1_validate` | BN254 G1 validate | `bn254` | curve proof |
| `rustcrypto_bn254_g2_validate` | BN254 G2 validate | `bn254` | curve proof |
| `rustcrypto_poseidon_bn254_hash` | Poseidon1 BN254 hash | `poseidon` | field only |
| `rustcrypto_poseidon2_bn254_permute` | Poseidon2 BN254 permute | `poseidon2` | field only |
| `rustcrypto_poseidon2_bn254_hash` | Poseidon2 BN254 hash | `poseidon2` | field only |
| `rustcrypto_zakura_*` | Pasta IPA circuit / proof / digest | `zakura`（opt-in） | curve proof |
| `rustcrypto_plonky3_*` | Goldilocks STARK / Poseidon2 / Merkle | `plonky3`（opt-in） | curve proof（STARK backend） |
| `rustcrypto_bn254_field_fr_validate` | 新 field-only `Fr` validate | `bn254_field`（契約） | field only |
| `rustcrypto_bn254_field_profile_id` | field-only profile ID = 1 | `bn254_field`（契約） | field only |
| `rustcrypto_bn254_field_codec_version` | field-only codec version = 1 | `bn254_field`（契約） | field only |
| `rustcrypto_field_profile_canonical_len` | profile ごとの canonical length | `field_profile`（契約） | field only |
| `rustcrypto_field_profile_validate` | profile ごとの canonical validate | `field_profile`（契約） | field only |

契約上の新 root は、基準 commit の追跡コードにはまだ存在しない。実装時に
`archives.json` の ownership と `forbiddenSymbolPrefixes` を更新し、各 root が
ちょうど 1 archive に属することを検証する。

## 3. Archive ownership（基準 commit）

`rustcrypto-ffi/tools/archives.json` の静的読解:

| archive | files（抜粋） | optional | 分類 | 意味上の役割 | field-only 分離後の扱い |
|---|---|---:|---|---|---|
| `bn254` | `src/bn254.rs` | no | curve proof（`Fr` 部分は field only） | BN254 `Fr` / `Fq` / G1 / G2 | curve archive。`Fr` は `bn254_field` へ移し、`bn254` は curve のみ（または field に依存） |
| `poseidon` | `src/poseidon.rs` | no | field only | Poseidon1 BN254 hash | `bn254_field` に依存。`bn254` curve を要求しない |
| `poseidon2` | `src/poseidon2.rs` | no | field only | Poseidon2 BN254 permute/hash | `bn254_field` に依存。Halo2/Groth16 を要求しない |
| `halo2_ipa` | Halo2 IPA + Poseidon2 Halo2 circuit roots | no | curve proof | BN254 IPA proof backend | field-only に含めない |
| `halo2_kzg` | Halo2 KZG verifier | no | curve proof | BN254 KZG proof backend | field-only に含めない |
| `groth16` / `groth16_prover` | Groth16 BN254 | no | curve proof | proof backend / prover | legacy proof。field-only に含めない |
| `plonk_bn254` | genshi PLONK | no | curve proof | BN254 PLONK verifier | field-only に含めない |
| `plonky3` | Plonky3 STARK（`plonky3` feature） | yes | curve proof（STARK backend） | Goldilocks STARK/Poseidon2 | optional proof bundle。field-only BN254 archive とは別 |
| `zakura` | Pasta IPA / Poseidon `P128Pow5T3` | yes | curve proof（Pasta IPA circuit） | Pasta proof backend | optional proof bundle。field-only BN254 archive とは別 |
| `common` | shared runtime | no | 境界 | 共通 object | public C ABI root を持たない。ZKP の fallback にしない |
| `bn254_field` | （契約）`src/bn254_field.rs` | no | field only | BN254 `Fr` field-only | 新設。curve/proof を含めない |
| `field_profile` | （契約）`src/field_profile.rs` | no | field only | 複数 field の canonical codec | 新設。curve/proof を含めない |

`archives.json` 自体には明示的な `dependencies` 配列がない。`build_archives.py` は
未定義 symbol から archive 間の依存と link order を導出する。したがって
「`poseidon` が `bn254` に依存する」は、基準 commit では `bn254.rs` の `Fr` helper と
`poseidon.rs` の参照に基づく**意味的な依存**であり、manifest の最終 `dependencies`
を実測したものではない。実装後は manifest の `dependencies` / `linkOrder` と
`nm` の両方で確認する。

## 4. Nim / FFI inventory

| path | 内容 | 分類 | 現行 link | 備考 |
|---|---|---|---|---|
| `src/rustcrypto/algorithm/ffi/bn254.nim` | `bn254` archive の raw FFI（Fr/G1/G2 validate） | field + curve | `bn254` | legacy。新 field-only では `bn254_field` の raw module を別に用意する |
| `src/rustcrypto/algorithm/ffi/poseidon.nim` | Poseidon1 hash raw FFI | field only | `poseidon` | 現行 `poseidon` は `bn254` を共有 |
| `src/rustcrypto/algorithm/ffi/poseidon2.nim` | Poseidon2 permute/hash raw FFI | field only | `poseidon2` | 現行 `poseidon2` は `bn254` を共有 |
| `src/rustcrypto/algorithm/ffi/field_profile.nim`（契約） | 新 field profile raw FFI | field only | `field_profile` / `bn254_field`（契約） | 提供予定。現行ファイルではない |
| `src/rustcrypto/algorithm/bn254.nim` | `Bn254Fr` / `Bn254G1` / `Bn254G2` と validate | field + curve | `ffi/bn254` | legacy API。意味を変更しない |
| `src/rustcrypto/algorithm/poseidon.nim` | `PoseidonBn254.hash` | field only | `ffi/poseidon` | 入力 1..12、`ValueError` |
| `src/rustcrypto/algorithm/poseidon2.nim` | `Poseidon2Bn254.permute/hash` | field only | `ffi/poseidon2` | 入力 0..12 |
| `src/rustcrypto/algorithm/zakura.nim` | Pasta IPA / Poseidon digest / circuit | curve proof | `ffi/zakura` | opt-in `zakura` |
| `src/rustcrypto/algorithm/plonky3_app.nim` | Goldilocks digest / application backend | curve proof（STARK backend） | `ffi/plonky3` | opt-in `plonky3` |
| `src/rustcrypto/algorithm/ffi/link.nim` | manifest 解決と archive link 登録 | 境界 | — | 新 archive はここに登録する。手動 `passL` を要求しない |

Nim 高水準 API は、field-only でも `PoseidonBn254` / `Poseidon2Bn254` のように
marker type で profile を固定する。field profile の Nim `FieldProfile` API は
並行実装中の**提供予定契約**であり、本棚卸し時点で import 可能とは主張しない。

## 5. 現行 closure の分類結果

### field only（curve/proof を必要としない意味）

- BN254 `Fr` canonical codec / validate（`bn254.rs` の `Fr` 部分）。
- `poseidon.rs` の Poseidon1 BN254 hash。
- `poseidon2.rs` の Poseidon2 BN254 permute/hash。
- 新 `bn254_field` / `field_profile`（契約）。
- Nim `poseidon.nim` / `poseidon2.nim` の高水準 API と raw FFI。

### curve proof（field-only から除外）

- `bn254.rs` の `Fq` / G1 / G2 validation。
- Groth16 / PLONK / Halo2 KZG / Halo2 IPA の verifier/prover。
- `poseidon2_halo2.rs` / `poseidon2_chip.rs` / `poseidon2_gadget.rs` /
  `poseidon1_halo2.rs`（circuit/fixture 側）。
- Zakura Pasta IPA の circuit / proof / codec。
- Plonky3 STARK / FRI / application AIR。
- Nim `groth16*` / `plonk*` / `halo2*` / `zakura` / `plonky3_app`。

### fixture

- Rust の Poseidon/Poseidon2 Halo2 comparison gate と gadget test。
- Nim の KAT、circuit fixture、`tests/fixtures/*`。
- `ci/test_poseidon2_wasm.sh` / `test_poseidon2_halo2_wasm.sh` /
  `test_plonky3*.sh` / `test_zakura*.sh` の smoke/fixture。

### transitive-unused（現行 closure に含まれるが意味的には不要）

- Poseidon1/Poseidon2 consumer が `bn254` archive 経由で引き受ける `Fq` / G1 / G2
  object。hash は G1/G2 を呼ばない。
- `ark-ec` の curve code / curve serialization。`ark-bn254` の `Fr` arithmetic は
  field-only でも必要だが、`ark-ec` crate は `ark-bn254` の transitive dependency と
  して残り得る。field-only で不要なのは **reachable な G1/G2/curve 検証 code** であり、
  crate 名の不在を分離条件にしない。
- manifest の `linkOrder` に現れる可能性がある Halo2/Groth16 archive。
  これは `common` の共有 object 参照による保守的な link input であり、
  Poseidon2 の意味的な依存ではない。実測は NOT RUN。

## 6. 分離後の期待 closure（契約）

`bn254-field-only` の期待 closure:

```text
rustcrypto-ffi (staticlib)
  └─ bn254_field
  └─ field_profile
  └─ poseidon   （Poseidon1 を使う場合）
  └─ poseidon2  （Poseidon2 を使う場合）
  └─ common     （共有 runtime。ZKP root は持たない）
```

含めてはならないもの:

- `bn254`（G1/G2/Fq curve validation）
- `groth16` / `groth16_prover`
- `groth16_bls12381` / `groth16_bls12381_prover`
- `plonk_bn254`
- `halo2_kzg` / `halo2_ipa`
- `plonky3` / `zakura`（明示的に別 profile を選ばない限り）
- prover RNG / keygen / setup roots

検証は manifest の `dependencies` / `linkOrder` と final symbols の両方で行う。
`cargo tree` の crate 名だけでは不十分であり、reachable code と archive ownership を
確認する。

## 7. 実装後 addendum（2026-12-10、Linux x86_64）

上記 §0–§6 は基準 commit `d44f2c3` の静的棚卸しである。本ブランチの実装後に
次を実行し、契約との一致を確認した。

| check | measured result |
|---|---|
| default `cargo test --locked --lib` | 327 passed / 0 failed |
| `--no-default-features --features bn254-field-only` lib tests | 42 passed / 0 failed |
| `rustcrypto-ffi` release archive split | 34 archives + manifest.json |
| `bn254_field` manifest deps | `common` のみ |
| `poseidon` manifest deps | `bn254_field`, `common`（`bn254` なし） |
| `poseidon2` manifest deps | `bn254_field`, `common`（`bn254` なし） |
| `bn254` manifest deps | `bn254_field`, `common`（curve → field の一方向） |
| `nm` on `poseidon.a` / `poseidon2.a` | G1/G2/Groth16/Halo2/PLONK root なし |
| field-only fresh Nim consumer | G1/G2/Groth16/Halo2/PLONK root なし。Poseidon2 KAT と FieldProfile 判定は成功 |
| `nimble test -y` | 全 suite 成功 |
| `bash ci/test_archive_split.sh` | passed |
| `bash ci/test_field_profiles.sh` | passed |
| `cargo check ... --target wasm32-unknown-unknown`（field-only） | 成功（compile check） |
| `bash ci/test_poseidon2_wasm.sh` | **passed**（native smoke、wasm32-wasip1 Node WASI、wasm32-unknown-unknown WebAssembly） |
| wasm bundle native/vendor 同期後の `ci/test_archive_split.sh` | **passed**（3 target、34 archives / 159 roots） |

未測定は次のとおり。

## 8. 未完了 / NOT MEASURED

- `cargo metadata --locked` と `cargo tree --locked --no-default-features
  --features bn254-field-only -e features` は実行済み。`ark-bn254` は
  `ark-ec` を crate 依存として含むが、`bn254_field` archive の reachable roots に
  G1/G2 は含まれない（archive manifest / nm で確認済み）。証跡ファイルとしての
  保存は未了。
- `bash ci/test_release_consumer.sh` の実行。
- `bn254-field-only` の wasm32-wasip1 build、macOS arm64 build、ICP verify-only。
- field profile の fuzz / resource exhaustion。
- 独立監査 / Gate D。

**NOT RUN / NOT MEASURED を PASS と表示しない。**

## 9. 関連

- [ADR-0111](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [field-profiles.md](../field-profiles.md)
- [hash-profiles.md](../hash-profiles.md)
- [hash-profile-kat.md](hash-profile-kat.md)
- [migration-bn254-field-profiles.md](../migration-bn254-field-profiles.md)
- [zkp-dependencies.md](../zkp-dependencies.md)
- [bn254-field-only-evidence.md](bn254-field-only-evidence.md)
