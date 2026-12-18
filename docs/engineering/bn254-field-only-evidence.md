# BN254 field-only / hash profile evidence（2026-12-10）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **履歴記録（Branch 123、Stage C 前）:** 本文の 34 archives / default full 327 passed は
> 当時の値。0.4.0 breaking cutover（#129）では BN254 proof/hash backend（`poseidon` /
> `poseidon2` 等）と旧 `bn254-field-only` / `bn254-legacy` 経路は**完全削除**され、
> 独立 BN254 standalone（Fr codec + G1/G2 validation のみ）が opt-in で残る。標準
> bundle は 24 algorithm + `common`（25 archive）。現行契約は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md)、実行結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) を参照する。

Branch 123 の実装・検証 evidence。基準 commit は
`d44f2c348607f07e69f1f94812bd60fc3f49278e`（`d44f2c3`）で、本作業ツリーは未 commit。
数値と PASS は実行したコマンドに対応する。実行していない target は
NOT RUN / NOT MEASURED と明記する。

## 1. 環境

| item | value |
|---|---|
| host | Linux x86_64 |
| rustc | `1.99.1 (58cf8f9c3 2026-10-13)` |
| cargo | rustup stable（`cargo --version` は上記 toolchain） |
| Nim | 2.2.12（choosenim） |
| Node | v24.22.1 |
| archive split LLVM | `llvm-nm` / `llvm-ar` 21 系 |
| Cargo target | `rustcrypto-ffi/target`（明示した場合を除く） |

## 2. Field-only 分離

```sh
cd rustcrypto-ffi
cargo build --locked --release --lib
python3 tools/build_archives.py --target linux-x86_64 --profile release \
  --staging target/release/librust_crypto_ffi.a
```

結果:

- `34 archives + manifest.json`
- `bn254_field` deps: `["common"]`
- `field_profile` deps: `["common"]`
- `poseidon` deps: `["bn254_field", "common"]`
- `poseidon2` deps: `["bn254_field", "common"]`
- `bn254` deps: `["bn254_field", "common"]`（curve → field の一方向）
- `nm -g --defined-only` で `poseidon.a` / `poseidon2.a` に
  `rustcrypto_bn254_g1_validate`、`g2_validate`、`rustcrypto_groth16_*`、
  `rustcrypto_halo2_*`、`rustcrypto_plonk_*` がないことを確認
- `bn254_field.a` に `rustcrypto_bn254_field_fr_validate` /
  `profile_id` / `codec_version` があることを確認

`cargo metadata --locked --format-version 1` と
`cargo tree --locked --no-default-features --features bn254-field-only -e features`
も実行した。`ark-bn254` は `ark-ec` を crate 依存として含むが、
`bn254_field` archive の reachable roots に curve validation はない。
crate 名ではなく archive ownership と final symbols で判定する。

## 3. Rust tests

```sh
cd rustcrypto-ffi
cargo test --locked --lib
cargo test --locked --no-default-features --features bn254-field-only --lib
cargo test --locked --features zakura --lib zakura
cargo test --locked --no-default-features --features plonky3 --lib plonky3
cargo check --locked --lib --no-default-features --features bn254-field-only \
  --target wasm32-unknown-unknown
cargo build --locked --release --lib --no-default-features \
  --features bn254-field-only --target wasm32-wasip1
cargo test --locked --test field_profile_boundaries
cargo test --locked --no-default-features --features bn254-field-only \
  --test field_profile_boundaries
```

| command | result |
|---|---|
| `cargo test --locked --lib` | 327 passed / 0 failed |
| field-only lib | 42 passed / 0 failed |
| zakura lib | 49 passed / 0 failed |
| plonky3 lib | 45 passed / 0 failed |
| field-only wasm32-unknown-unknown | check 成功 |
| field-only wasm32-wasip1 | build 成功 |
| `field_profile_boundaries`（default / field-only） | 9 passed / 0 failed（各） |
| C header smoke（`ci/test_field_profiles_c_header.sh`） | passed（C11 + C++17 header、link、symbol closure） |

field profile の negative test は BN254 Fr / Pasta Fp / BLS12-381 scalar /
Goldilocks の `0, 1, p-1, p, p+1`、31/33 byte、Goldilocks 7/9 byte、
未知 profile、NULL、cross-profile を含む。

## 4. Nim / archive / WASM

```sh
cd /application
nimble test -y
bash ci/test_field_profiles.sh
bash ci/test_archive_split.sh
bash ci/test_poseidon2_wasm.sh
bash ci/test_poseidon1_wasm.sh
bash ci/test_field_profiles_c_header.sh
bash ci/test_zakura.sh
bash ci/test_zakura_isolation.sh
bash ci/test_plonky3_application.sh
bash ci/test_plonky3_minimal_deps.sh
bash ci/test_release_consumer.sh
```

| gate | result |
|---|---|
| `nimble test -y` | 全 suite 成功 |
| `ci/test_field_profiles.sh` | passed。manifest deps、archive symbols、Nim 5 suites、fresh consumer の final symbols |
| `ci/test_archive_split.sh` | passed（linux-x86_64 / wasm32-unknown-unknown / wasm32-wasip1、34 archives / 159 roots） |
| `ci/test_poseidon2_wasm.sh` | passed（native / Node WASI / WebAssembly） |
| `ci/test_poseidon1_wasm.sh` | passed（HP-1 native / Node WASI / WebAssembly + field-only wasm32-wasip1） |
| `ci/test_field_profiles_c_header.sh` | passed（docs/field-profiles.h を C11/C++17 で compile、archive link、symbol closure） |
| `ci/test_zakura.sh` | passed（Rust 74 + 33 + 4 + 1、Nim `test_zakura.nim` 11/11、Poseidon preimage prove/verify） |
| `ci/test_zakura_isolation.sh` | passed（minimal,zakura の 5 archives、foreign ZK root 不在） |
| `ci/test_plonky3_application.sh` | 20 PASS / 0 FAIL / 1 SKIP（Nim application、real Web Worker、PocketIC、WASM、fresh consumer。SKIP は external Git SHA 未設定） |
| `ci/test_plonky3_minimal_deps.sh` | 17 PASS / 0 FAIL / 0 SKIP（tree 194 lines / 62 packages、web wasm 2.124 MiB） |
| `tests/algorithm/test_plonky3_app.nim` 恒久固定 KAT | PASS（sponge domain 42、Merkle、domain 43 分離。fixture あり/なし） |
| `ci/test_release_consumer.sh` | passed（3 target を isolated Nimble install し、`sha256 + halo2` consumer が `verification: true` で実行） |

fresh field-only consumer は `bn254_field` / `field_profile` / `poseidon2` だけを
import し、最終 executable に G1/G2・Groth16・Halo2・PLONK root がないことを
`nm` で確認した。Poseidon2 の `[1,2,3]` KAT と FieldProfile の canonical /
unsupported 判定も実行した。

## 5. NOT RUN / NOT MEASURED

- macOS arm64 build / runtime。field-only wasm32-wasip1 は HP-1 の runtime KAT を
  実行済みだが、他 operation の field-only runtime は未実行
- ICP canister の性能値（instructions / heap / cycles）。PocketIC の機能 PASS は
  `ci/test_plonky3_application.sh` で確認済みだが、性能目標の測定は未実施
- mobile。real Browser Worker の機能 PASS は application CI で確認済みだが、
  COOP/COEP/SharedArrayBuffer の MT 性能は未測定
- fuzz / resource exhaustion / 長時間 adversarial test
- 独立暗号レビュー、第三者監査、Gate D
- FRI 外部 hash/transcript 分離の end-to-end 実装（ADR-0112 で research BLOCKED）

これらを PASS と表示しない。performance 目標（desktop/mobile/ICP）は未測定であり、
本 evidence は性能保証ではない。

## 6. 関連

- [ADR-0111](../adr/ADR-0111-bn254-field-only-and-hash-profiles.md)
- [field-profiles.md](../field-profiles.md)
- [hash-profiles.md](../hash-profiles.md)
- [hash-profile-kat.md](hash-profile-kat.md)
- [bn254-field-hash-inventory.md](bn254-field-hash-inventory.md)
