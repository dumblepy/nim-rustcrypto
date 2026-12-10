# BN254 field-only / hash profile evidence（2026-12-10）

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
```

| command | result |
|---|---|
| `cargo test --locked --lib` | 327 passed / 0 failed |
| field-only lib | 42 passed / 0 failed |
| zakura lib | 49 passed / 0 failed |
| plonky3 lib | 45 passed / 0 failed |
| field-only wasm32-unknown-unknown | check 成功 |
| field-only wasm32-wasip1 | build 成功 |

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
bash ci/test_zakura_isolation.sh
```

| gate | result |
|---|---|
| `nimble test -y` | 全 suite 成功 |
| `ci/test_field_profiles.sh` | passed。manifest deps、archive symbols、Nim 5 suites、fresh consumer の final symbols |
| `ci/test_archive_split.sh` | passed（linux-x86_64 / wasm32-unknown-unknown / wasm32-wasip1、34 archives / 159 roots） |
| `ci/test_poseidon2_wasm.sh` | passed（native / Node WASI / WebAssembly） |
| `ci/test_poseidon1_wasm.sh` | passed（HP-1 native / Node WASI / WebAssembly） |
| `ci/test_zakura_isolation.sh` | passed（minimal,zakura の 5 archives、foreign ZK root 不在） |

fresh field-only consumer は `bn254_field` / `field_profile` / `poseidon2` だけを
import し、最終 executable に G1/G2・Groth16・Halo2・PLONK root がないことを
`nm` で確認した。Poseidon2 の `[1,2,3]` KAT と FieldProfile の canonical /
unsupported 判定も実行した。

## 5. NOT RUN / NOT MEASURED

- macOS arm64 build / runtime
- ICP canister（PocketIC / local IC）の instructions / heap / cycles
- mobile、実 Browser Worker（COOP/COEP/SharedArrayBuffer）
- HP-3 Pasta の Nim KAT（`ci/test_zakura.sh`）と HP-4 Goldilocks の Nim/WASM KAT
  （application bundle）。Rust native / circuit は実行済み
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
